use std::sync::Mutex;

use base64::Engine;
use cadenza_chamber::{
    canonical_bytes, ActivationAuthority, ActivationAuthorityReader,
    ActorMutationCommitRequest, ActorMutationCommitResult, ActorMutationOutcomeRequest,
    ActorMutationOutcomeResult, ActorStateHydrationRequest, ActorStateHydrationResult,
    AuthorityGatewayInvocation, ChamberError, ChamberFailureCode,
    CurrentActivationAssignment, OperationalActivationGrant,
};
use postgres::{Client, NoTls};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    ActivationIssueRequest, ActorAssignment, ActorAssignmentRelinquishRequest,
    ActorAssignmentRelinquishResult, ActorOwnerResolutionRequest, ActorOwnerResolver,
    ActorStatePersistenceProvider, AuthorityGatewayProvider,
    AuthorityMountPromotionReceipt, AuthorityMountPromotionRequest,
    CellConvergenceProjection, CellError, CellFailureCode, CellGenerationIdentity,
    CellGenerationLifecycle, CellGenerationObservation, ConvergenceAuthority,
    DistributionAuthorityReader, DistributionCell, ReplicaDistributionProjection,
    ReplicaMemberResidency, RouteMember, RuntimeSliceProjection,
    VerifiedCellEnrollmentProof,
};

struct ReconnectingPostgresClient {
    parameters: Option<String>,
    client: Mutex<Client>,
}

impl ReconnectingPostgresClient {
    fn connect(parameters: &str) -> Result<Self, postgres::Error> {
        Ok(Self {
            parameters: Some(parameters.to_owned()),
            client: Mutex::new(Client::connect(parameters, NoTls)?),
        })
    }

    fn from_client(client: Client) -> Self {
        Self {
            parameters: None,
            client: Mutex::new(client),
        }
    }

    fn run<T, E>(
        &self,
        mut operation: impl FnMut(&mut Client) -> Result<T, postgres::Error>,
        lock_error: impl FnOnce() -> E,
        query_error: impl Fn(postgres::Error) -> E,
    ) -> Result<T, E> {
        let mut client = self.client.lock().map_err(|_| lock_error())?;
        match operation(&mut client) {
            Ok(value) => Ok(value),
            Err(error) if reconnectable_postgres_error(&error) => {
                let Some(parameters) = self.parameters.as_deref() else {
                    return Err(query_error(error));
                };
                *client = Client::connect(parameters, NoTls).map_err(&query_error)?;
                operation(&mut client).map_err(query_error)
            }
            Err(error) => Err(query_error(error)),
        }
    }
}

fn reconnectable_postgres_error(error: &postgres::Error) -> bool {
    reconnectable_sql_state(
        error
            .as_db_error()
            .map(|database_error| database_error.code().code()),
    )
}

fn reconnectable_sql_state(sql_state: Option<&str>) -> bool {
    match sql_state {
        None => true,
        Some(code) => {
            code.starts_with("08") || matches!(code, "57P01" | "57P02" | "57P03")
        }
    }
}

pub struct PostgresActorOwnerResolver {
    client: ReconnectingPostgresClient,
}

impl PostgresActorOwnerResolver {
    pub fn connect(parameters: &str) -> Result<Self, CellError> {
        Ok(Self {
            client: ReconnectingPostgresClient::connect(parameters)
                .map_err(|_| actor_authority_unavailable())?,
        })
    }

    pub fn from_client(client: Client) -> Self {
        Self {
            client: ReconnectingPostgresClient::from_client(client),
        }
    }
}

impl ActorOwnerResolver for PostgresActorOwnerResolver {
    fn resolve_owner(
        &self,
        request: &ActorOwnerResolutionRequest,
    ) -> Result<ActorAssignment, CellError> {
        let value = serde_json::to_value(request).map_err(|_| {
            CellError::new(
                CellFailureCode::ActorAuthorityInvalid,
                "actor owner request is not serializable",
            )
        })?;
        let row = self.client.run(
            |client| {
                client
                    .query_one("SELECT cadenza_actor.resolve_owner($1::jsonb)", &[&value])
            },
            actor_authority_unavailable,
            actor_provider_error,
        )?;
        let response = row
            .get::<_, Option<Value>>(0)
            .ok_or_else(actor_authority_unavailable)?;
        serde_json::from_value(response).map_err(|_| {
            CellError::new(
                CellFailureCode::ActorAuthorityInvalid,
                "actor owner response violates the assignment contract",
            )
        })
    }

    fn relinquish_owner_assignments(
        &self,
        request: &ActorAssignmentRelinquishRequest,
    ) -> Result<ActorAssignmentRelinquishResult, CellError> {
        let value = serde_json::to_value(request).map_err(|_| {
            CellError::new(
                CellFailureCode::ActorAuthorityInvalid,
                "actor relinquishment request is not serializable",
            )
        })?;
        let row = self.client.run(
            |client| {
                client.query_one(
                    "SELECT cadenza_actor.relinquish_owner_assignments($1::jsonb)",
                    &[&value],
                )
            },
            actor_authority_unavailable,
            actor_provider_error,
        )?;
        let response = row
            .get::<_, Option<Value>>(0)
            .ok_or_else(actor_authority_unavailable)?;
        serde_json::from_value(response).map_err(|_| {
            CellError::new(
                CellFailureCode::ActorAuthorityInvalid,
                "actor relinquishment response violates its contract",
            )
        })
    }
}

pub struct PostgresActorStateProvider {
    hydration_client: ReconnectingPostgresClient,
    commit_client: ReconnectingPostgresClient,
    outcome_client: ReconnectingPostgresClient,
}

impl PostgresActorStateProvider {
    pub fn connect(
        hydration_parameters: &str,
        commit_parameters: &str,
        outcome_parameters: &str,
    ) -> Result<Self, CellError> {
        Ok(Self {
            hydration_client: ReconnectingPostgresClient::connect(hydration_parameters)
                .map_err(|_| actor_state_unavailable())?,
            commit_client: ReconnectingPostgresClient::connect(commit_parameters)
                .map_err(|_| actor_state_unavailable())?,
            outcome_client: ReconnectingPostgresClient::connect(outcome_parameters)
                .map_err(|_| actor_state_unavailable())?,
        })
    }

    pub fn from_clients(
        hydration_client: Client,
        commit_client: Client,
        outcome_client: Client,
    ) -> Self {
        Self {
            hydration_client: ReconnectingPostgresClient::from_client(hydration_client),
            commit_client: ReconnectingPostgresClient::from_client(commit_client),
            outcome_client: ReconnectingPostgresClient::from_client(outcome_client),
        }
    }
}

impl ActorStatePersistenceProvider for PostgresActorStateProvider {
    fn hydrate(
        &self,
        request: &ActorStateHydrationRequest,
    ) -> Result<ActorStateHydrationResult, CellError> {
        actor_state_query(
            &self.hydration_client,
            "SELECT cadenza_actor.hydrate_state($1::jsonb)",
            request,
        )
    }

    fn commit(
        &self,
        request: &ActorMutationCommitRequest,
    ) -> Result<ActorMutationCommitResult, CellError> {
        actor_state_query(
            &self.commit_client,
            "SELECT cadenza_actor.commit_mutation($1::jsonb)",
            request,
        )
    }

    fn resolve_outcome(
        &self,
        request: &ActorMutationOutcomeRequest,
    ) -> Result<ActorMutationOutcomeResult, CellError> {
        actor_state_query(
            &self.outcome_client,
            "SELECT cadenza_actor.resolve_mutation_outcome($1::jsonb)",
            request,
        )
    }
}

fn actor_state_query<I: Serialize, O: for<'de> Deserialize<'de>>(
    client: &ReconnectingPostgresClient,
    statement: &str,
    request: &I,
) -> Result<O, CellError> {
    let value = serde_json::to_value(request).map_err(|_| {
        CellError::new(
            CellFailureCode::ActorAuthorityInvalid,
            "actor persistence request is not serializable",
        )
    })?;
    let row = client.run(
        |client| client.query_one(statement, &[&value]),
        actor_state_unavailable,
        actor_state_provider_error,
    )?;
    let response = row
        .get::<_, Option<Value>>(0)
        .ok_or_else(actor_state_unavailable)?;
    serde_json::from_value(response).map_err(|_| {
        CellError::new(
            CellFailureCode::ActorAuthorityInvalid,
            "actor persistence response violates its exact contract",
        )
    })
}

fn actor_provider_error(error: postgres::Error) -> CellError {
    match error.as_db_error().map(|value| value.code().code()) {
        Some("55000") => CellError::new(
            CellFailureCode::ActorAuthorityStale,
            "PostgreSQL rejected stale actor ownership authority",
        ),
        Some("54000") => CellError::new(
            CellFailureCode::ActorPressureExceeded,
            "PostgreSQL actor owner candidate pressure bound was exceeded",
        ),
        Some("22023" | "23505" | "40001" | "42501") => CellError::new(
            CellFailureCode::ActorAuthorityInvalid,
            "PostgreSQL rejected the actor ownership request",
        ),
        _ => actor_authority_unavailable(),
    }
}

fn actor_authority_unavailable() -> CellError {
    CellError::new(
        CellFailureCode::ActorAuthorityUnavailable,
        "actor ownership authority is unavailable",
    )
}

fn actor_state_provider_error(error: postgres::Error) -> CellError {
    match error.as_db_error().map(|value| value.code().code()) {
        Some("55000") => CellError::new(
            CellFailureCode::ActorAuthorityStale,
            "PostgreSQL rejected stale actor state authority",
        ),
        Some("40001" | "23505") => CellError::new(
            CellFailureCode::ActorConflict,
            "PostgreSQL rejected a conflicting actor mutation",
        ),
        Some("54000") => CellError::new(
            CellFailureCode::ActorPressureExceeded,
            "PostgreSQL rejected actor persistence pressure",
        ),
        Some("22023" | "42501") => CellError::new(
            CellFailureCode::ActorStateInvalid,
            "PostgreSQL rejected invalid actor state or persistence authority",
        ),
        _ => actor_state_unavailable(),
    }
}

fn actor_state_unavailable() -> CellError {
    CellError::new(
        CellFailureCode::ActorAuthorityUnavailable,
        "actor state persistence is unavailable",
    )
}

#[cfg(target_os = "linux")]
pub fn spawn_postgres_convergence_notifier(
    parameters: &str,
    environment_key: String,
    cell_key: String,
) -> Result<std::os::unix::net::UnixStream, CellError> {
    use fallible_iterator::FallibleIterator;
    use std::io::Write;

    let mut client = Client::connect(parameters, NoTls).map_err(connect_error)?;
    client
        .batch_execute("LISTEN cadenza_cell_convergence")
        .map_err(convergence_provider_error)?;
    let (reader, mut writer) =
        std::os::unix::net::UnixStream::pair().map_err(|_| provider_unavailable())?;
    reader
        .set_nonblocking(true)
        .map_err(|_| provider_unavailable())?;
    writer
        .set_nonblocking(true)
        .map_err(|_| provider_unavailable())?;
    std::thread::spawn(move || {
        let exact = format!("{environment_key}:{cell_key}");
        let wildcard = format!("{environment_key}:*");
        let mut notifications = client.notifications();
        let mut iterator = notifications.blocking_iter();
        while let Ok(Some(notification)) = iterator.next() {
            if matches!(notification.payload(), payload if payload == exact || payload == wildcard)
            {
                match writer.write(&[1]) {
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => return,
                }
            }
        }
    });
    Ok(reader)
}

#[cfg(target_os = "linux")]
pub fn spawn_postgres_reconciliation_notifier(
    parameters: &str,
    environment_key: String,
) -> Result<std::os::unix::net::UnixStream, CellError> {
    use fallible_iterator::FallibleIterator;
    use std::io::Write;

    let mut client = Client::connect(parameters, NoTls).map_err(connect_error)?;
    client
        .batch_execute("LISTEN cadenza_reconciliation_changed")
        .map_err(convergence_provider_error)?;
    let (reader, mut writer) =
        std::os::unix::net::UnixStream::pair().map_err(|_| provider_unavailable())?;
    reader
        .set_nonblocking(true)
        .map_err(|_| provider_unavailable())?;
    writer
        .set_nonblocking(true)
        .map_err(|_| provider_unavailable())?;
    std::thread::spawn(move || {
        let mut notifications = client.notifications();
        let mut iterator = notifications.blocking_iter();
        while let Ok(Some(notification)) = iterator.next() {
            if notification.payload() == environment_key {
                match writer.write(&[1]) {
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => return,
                }
            }
        }
    });
    Ok(reader)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalActivationReservation {
    pub reservation_request_key: String,
    pub grant: Value,
    pub grant_canonical_bytes: Vec<u8>,
    pub issuer_key_id: String,
    pub issuer_public_key_ref: String,
    pub issuer_public_key_digest: String,
}

pub struct PostgresOperationalActivationIssuer {
    client: ReconnectingPostgresClient,
}

impl PostgresOperationalActivationIssuer {
    pub fn connect(parameters: &str) -> Result<Self, CellError> {
        Ok(Self {
            client: ReconnectingPostgresClient::connect(parameters)
                .map_err(connect_error)?,
        })
    }

    pub fn from_client(client: Client) -> Self {
        Self {
            client: ReconnectingPostgresClient::from_client(client),
        }
    }

    pub fn reserve(
        &self,
        request: &ActivationIssueRequest,
    ) -> Result<OperationalActivationReservation, CellError> {
        validate_activation_issue_request(request)?;
        let reservation_request_key = format!("reserve.{}", request.request_key);
        let operation = serde_json::json!({
            "contract": "cadenza.runtime-convergence-operation",
            "version": "0.1.0",
            "environment_key": request.environment_key,
            "request_key": reservation_request_key,
            "idempotency_key": format!("activation.{}", request.request_key),
            "operation": "reserve_activation",
            "payload": {
                "cell_key": request.cell_key,
                "cell_generation_key": request.cell_generation_key,
                "replica_key": request.replica_key,
                "assignment_epoch": request.assignment_epoch,
                "slice_key": request.slice_key,
                "deadline_unix_ms": request.deadline_unix_ms
            }
        });
        let value = self.call(
            "SELECT cadenza_runtime_convergence.reserve_operational_activation($1::jsonb)",
            &operation,
        )?;
        let response: ReservationResponse =
            serde_json::from_value(value).map_err(|_| {
                projection_error("activation reservation response is invalid")
            })?;
        let canonical = base64::engine::general_purpose::STANDARD
            .decode(&response.grant_canonical_base64)
            .map_err(|_| projection_error("activation reservation bytes are invalid"))?;
        if canonical_base64(&response.grant)? != response.grant_canonical_base64 {
            return Err(projection_error(
                "activation reservation canonical bytes disagree with the grant",
            ));
        }
        Ok(OperationalActivationReservation {
            reservation_request_key,
            grant: response.grant,
            grant_canonical_bytes: canonical,
            issuer_key_id: response.issuer_key_id,
            issuer_public_key_ref: response.issuer_public_key_ref,
            issuer_public_key_digest: response.issuer_public_key_digest,
        })
    }

    pub fn record_signature(
        &self,
        environment_key: &str,
        reservation: &OperationalActivationReservation,
        signature: &str,
    ) -> Result<OperationalActivationGrant, CellError> {
        let grant_digest = reservation
            .grant
            .get("grant_digest")
            .and_then(Value::as_str)
            .ok_or_else(|| projection_error("activation reservation digest is absent"))?;
        let operation = serde_json::json!({
            "contract": "cadenza.runtime-convergence-operation",
            "version": "0.1.0",
            "environment_key": environment_key,
            "request_key": operation_key("record.activation", grant_digest)?,
            "idempotency_key": operation_key("signature.activation", grant_digest)?,
            "operation": "record_activation_signature",
            "payload": {
                "reservation_request_key": reservation.reservation_request_key,
                "grant_digest": grant_digest,
                "signing_key_id": reservation.issuer_key_id,
                "algorithm": "ed25519",
                "signature": signature
            }
        });
        let value = self.call(
            "SELECT cadenza_runtime_convergence.record_operational_activation_signature($1::jsonb)",
            &operation,
        )?;
        let response: SignedGrantResponse = serde_json::from_value(value)
            .map_err(|_| projection_error("signed activation response is invalid"))?;
        let grant_value = serde_json::to_value(&response.grant).map_err(|_| {
            projection_error("signed activation grant is not serializable")
        })?;
        if canonical_base64(&grant_value)? != response.grant_canonical_base64 {
            return Err(projection_error(
                "signed activation canonical bytes disagree with the grant",
            ));
        }
        Ok(response.grant)
    }

    pub fn promote_authority_mount(
        &self,
        request: &AuthorityMountPromotionRequest,
    ) -> Result<AuthorityMountPromotionReceipt, CellError> {
        validate_authority_mount_promotion_request(request)?;
        let operation = serde_json::json!({
            "contract": "cadenza.runtime-convergence-operation",
            "version": "0.1.0",
            "environment_key": request.environment_key,
            "request_key": format!("promote.{}", request.request_key),
            "idempotency_key": format!("authority-mount.{}", request.request_key),
            "operation": "promote_authority_mount",
            "payload": {
                "cell_key": request.cell_key,
                "cell_generation_key": request.cell_generation_key,
                "replica_key": request.replica_key,
                "assignment_epoch": request.assignment_epoch,
                "slice_key": request.slice_key,
                "member_chamber_key": request.member_chamber_key,
                "image_digest": request.image_digest,
                "image_epoch": request.image_epoch,
                "capability_mount_key": request.capability_mount_key,
                "residency_digest": request.residency_digest,
                "deadline_unix_ms": request.deadline_unix_ms
            }
        });
        let value = self.call(
            "SELECT cadenza_runtime_convergence.promote_operational_authority_mount($1::jsonb)",
            &operation,
        )?;
        serde_json::from_value(value).map_err(|_| {
            projection_error("authority-mount promotion response is invalid")
        })
    }

    fn call(&self, statement: &str, request: &Value) -> Result<Value, CellError> {
        let row = self.client.run(
            |client| client.query_one(statement, &[request]),
            || projection_error("activation issuer lock is poisoned"),
            convergence_provider_error,
        )?;
        row.get::<_, Option<Value>>(0)
            .ok_or_else(|| projection_error("activation issuer response is unavailable"))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReservationResponse {
    grant: Value,
    grant_canonical_base64: String,
    issuer_key_id: String,
    issuer_public_key_ref: String,
    issuer_public_key_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedGrantResponse {
    grant: OperationalActivationGrant,
    grant_canonical_base64: String,
}

fn validate_activation_issue_request(
    request: &ActivationIssueRequest,
) -> Result<(), CellError> {
    let keys = [
        request.request_key.as_str(),
        request.environment_key.as_str(),
        request.cell_key.as_str(),
        request.cell_generation_key.as_str(),
        request.replica_key.as_str(),
        request.slice_key.as_str(),
    ];
    if keys.iter().any(|value| {
        value.is_empty()
            || !value.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'-')
            })
    }) || request.assignment_epoch == 0
        || request.deadline_unix_ms == 0
    {
        return Err(projection_error(
            "activation issue request identity or deadline is invalid",
        ));
    }
    Ok(())
}

fn validate_authority_mount_promotion_request(
    request: &AuthorityMountPromotionRequest,
) -> Result<(), CellError> {
    let keys = [
        request.request_key.as_str(),
        request.environment_key.as_str(),
        request.cell_key.as_str(),
        request.cell_generation_key.as_str(),
        request.replica_key.as_str(),
        request.slice_key.as_str(),
        request.member_chamber_key.as_str(),
        request.capability_mount_key.as_str(),
    ];
    if keys.iter().any(|value| {
        value.is_empty()
            || !value.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'-')
            })
    }) || request.assignment_epoch == 0
        || request.image_epoch == 0
        || request.deadline_unix_ms == 0
        || !valid_digest(&request.image_digest)
        || !valid_digest(&request.residency_digest)
    {
        return Err(projection_error(
            "authority-mount promotion identity, digest, or deadline is invalid",
        ));
    }
    Ok(())
}

pub struct PostgresConvergenceReader {
    client: ReconnectingPostgresClient,
    generation: CellGenerationIdentity,
    slot_capacity: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellSupplyLifecycleDirective {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub cell_key: String,
    pub cell_generation_key: String,
    pub directive_key: String,
    pub directive_epoch: u64,
    pub target_disposition: String,
    pub cell_lifecycle: CellGenerationLifecycle,
}

pub struct PostgresCellSupplyLifecycleReader {
    client: ReconnectingPostgresClient,
    generation: CellGenerationIdentity,
}

impl PostgresCellSupplyLifecycleReader {
    pub fn connect(
        parameters: &str,
        generation: CellGenerationIdentity,
    ) -> Result<Self, CellError> {
        if generation.environment_key.is_empty()
            || generation.cell_key.is_empty()
            || generation.cell_generation_key.is_empty()
        {
            return Err(projection_error(
                "cell supply lifecycle identity must be complete",
            ));
        }
        Ok(Self {
            client: ReconnectingPostgresClient::connect(parameters)
                .map_err(connect_error)?,
            generation,
        })
    }

    pub fn read(&self) -> Result<CellSupplyLifecycleDirective, CellError> {
        let row = self
            .client
            .run(
                |client| {
                    client.query_one(
                        "SELECT cadenza_reconciliation.read_cell_supply_lifecycle_directive($1, $2, $3, clock_timestamp())",
                        &[
                            &self.generation.environment_key,
                            &self.generation.cell_key,
                            &self.generation.cell_generation_key,
                        ],
                    )
                },
                || projection_error("cell supply lifecycle reader lock is poisoned"),
                convergence_provider_error,
            )?;
        let value: Value = row.get(0);
        let directive: CellSupplyLifecycleDirective = serde_json::from_value(value)
            .map_err(|_| {
                projection_error("cell supply lifecycle directive is invalid")
            })?;
        if directive.contract != "cadenza.cell-supply-lifecycle-directive"
            || directive.version != "0.1.0"
            || directive.environment_key != self.generation.environment_key
            || directive.cell_key != self.generation.cell_key
            || directive.cell_generation_key != self.generation.cell_generation_key
            || directive.directive_key.is_empty()
            || directive.directive_epoch == 0
            || !matches!(
                directive.target_disposition.as_str(),
                "running" | "draining" | "stopped"
            )
        {
            return Err(projection_error(
                "cell supply lifecycle directive identity is invalid",
            ));
        }
        Ok(directive)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerationRequiredProjection {
    contract: String,
    version: String,
    environment_key: String,
    cell_key: String,
    cell_generation_key: String,
    slot_capacity: u64,
    projection_revision: u64,
}

impl PostgresConvergenceReader {
    pub fn connect(
        parameters: &str,
        generation: CellGenerationIdentity,
        slot_capacity: u64,
    ) -> Result<Self, CellError> {
        let client =
            ReconnectingPostgresClient::connect(parameters).map_err(connect_error)?;
        Self::from_reconnecting_client(client, generation, slot_capacity)
    }

    pub fn from_client(
        client: Client,
        generation: CellGenerationIdentity,
        slot_capacity: u64,
    ) -> Result<Self, CellError> {
        if generation.environment_key.is_empty()
            || generation.cell_key.is_empty()
            || generation.cell_generation_key.is_empty()
            || slot_capacity == 0
        {
            return Err(projection_error(
                "convergence reader identity and capacity must be complete",
            ));
        }
        Self::from_reconnecting_client(
            ReconnectingPostgresClient::from_client(client),
            generation,
            slot_capacity,
        )
    }

    fn from_reconnecting_client(
        client: ReconnectingPostgresClient,
        generation: CellGenerationIdentity,
        slot_capacity: u64,
    ) -> Result<Self, CellError> {
        if generation.environment_key.is_empty()
            || generation.cell_key.is_empty()
            || generation.cell_generation_key.is_empty()
            || slot_capacity == 0
        {
            return Err(projection_error(
                "convergence reader identity and capacity must be complete",
            ));
        }
        Ok(Self {
            client,
            generation,
            slot_capacity,
        })
    }

    pub fn read_authority(&self) -> Result<ConvergenceAuthority, CellError> {
        let row = self
            .client
            .run(
                |client| {
                    client.query_one(
                        "SELECT cadenza_runtime_convergence.read_cell_convergence_projection($1, $2, $3)",
                        &[
                            &self.generation.environment_key,
                            &self.generation.cell_key,
                            &self.generation.cell_generation_key,
                        ],
                    )
                },
                || projection_error("convergence reader lock is poisoned"),
                convergence_provider_error,
            )?;
        let Some(value) = row.get::<_, Option<Value>>(0) else {
            return Err(projection_error(
                "cell convergence authority returned no generation requirement",
            ));
        };
        if value.get("contract").and_then(Value::as_str)
            == Some("cadenza.cell-generation-required")
        {
            let required: GenerationRequiredProjection = serde_json::from_value(value)
                .map_err(|_| projection_error("generation requirement is invalid"))?;
            if required.contract != "cadenza.cell-generation-required"
                || required.version != "0.1.0"
                || required.environment_key != self.generation.environment_key
                || required.cell_key != self.generation.cell_key
                || required.cell_generation_key != self.generation.cell_generation_key
                || required.slot_capacity != self.slot_capacity
                || required.projection_revision == 0
            {
                return Err(projection_error(
                    "generation requirement identity, capacity, or revision drifted",
                ));
            }
            return Ok(ConvergenceAuthority::GenerationRequired {
                environment_key: required.environment_key,
                cell_key: required.cell_key,
                cell_generation_key: required.cell_generation_key,
                slot_capacity: required.slot_capacity,
                projection_revision: required.projection_revision,
            });
        }
        let projection: CellConvergenceProjection = serde_json::from_value(value)
            .map_err(|error| {
                projection_error(format!(
                    "cell convergence projection is invalid: {error}"
                ))
            })?;
        if projection.environment_key != self.generation.environment_key
            || projection.cell.cell_key != self.generation.cell_key
            || projection.cell.cell_generation_key != self.generation.cell_generation_key
            || projection.cell.slot_capacity != self.slot_capacity
        {
            return Err(projection_error(
                "cell convergence projection identity or capacity drifted",
            ));
        }
        Ok(ConvergenceAuthority::Current(Box::new(projection)))
    }
}

pub struct PostgresConvergenceObservationAppender {
    client: ReconnectingPostgresClient,
}

impl PostgresConvergenceObservationAppender {
    pub fn connect(parameters: &str) -> Result<Self, CellError> {
        Ok(Self {
            client: ReconnectingPostgresClient::connect(parameters)
                .map_err(connect_error)?,
        })
    }

    pub fn from_client(client: Client) -> Self {
        Self {
            client: ReconnectingPostgresClient::from_client(client),
        }
    }

    pub fn append_generation(
        &self,
        observation: &CellGenerationObservation,
    ) -> Result<Value, CellError> {
        let observation_value = serde_json::to_value(observation).map_err(|_| {
            projection_error("generation observation is not serializable")
        })?;
        let request = serde_json::json!({
            "contract": "cadenza.reconciliation-operation-request",
            "version": "0.1.0",
            "request_key": operation_key("request.generation", &observation.observation_digest)?,
            "idempotency_key": operation_key("idempotency.generation", &observation.observation_digest)?,
            "operation": "publish_generation",
            "environment_key": observation.environment_key,
            "deadline_unix_ms": observation.expires_at_unix_ms,
            "payload": {
                "observation": observation_value,
                "canonical_base64": canonical_base64(&serde_json::to_value(observation)
                    .map_err(|_| projection_error("generation observation is not serializable"))?)?,
                "verified_transport_public_key_ref": observation.attestation.transport_public_key_ref,
                "verified_transport_key_digest": observation.transport_key_digest,
                "verified_at_unix_ms": observation.observed_at_unix_ms
            }
        });
        self.call(
            "SELECT cadenza_reconciliation.publish_cell_generation_observation($1::jsonb)",
            &request,
        )
    }

    pub fn append_residency(
        &self,
        observation: &ReplicaMemberResidency,
    ) -> Result<Value, CellError> {
        let observation_value = serde_json::to_value(observation)
            .map_err(|_| projection_error("residency observation is not serializable"))?;
        let request = serde_json::json!({
            "contract": "cadenza.runtime-convergence-operation",
            "version": "0.1.0",
            "environment_key": observation.environment_key,
            "request_key": operation_key("request.residency", &observation.residency_digest)?,
            "idempotency_key": operation_key("idempotency.residency", &observation.residency_digest)?,
            "operation": "publish_residency",
            "payload": {
                "observation": observation_value,
                "canonical_base64": canonical_base64(&serde_json::to_value(observation)
                    .map_err(|_| projection_error("residency observation is not serializable"))?)?,
                "verified_transport_public_key_ref": observation.attestation.transport_public_key_ref
            }
        });
        self.call(
            "SELECT cadenza_runtime_convergence.publish_replica_member_residency_observation($1::jsonb)",
            &request,
        )
    }

    fn call(&self, statement: &str, request: &Value) -> Result<Value, CellError> {
        let row = self.client.run(
            |client| client.query_one(statement, &[request]),
            || projection_error("convergence appender lock is poisoned"),
            convergence_provider_error,
        )?;
        row.get::<_, Option<Value>>(0).ok_or_else(|| {
            projection_error("convergence operation response is unavailable")
        })
    }
}

fn canonical_base64(value: &Value) -> Result<String, CellError> {
    let bytes = canonical_bytes(value)
        .map_err(|_| projection_error("convergence observation is not canonical"))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

fn operation_key(prefix: &str, digest: &str) -> Result<String, CellError> {
    let suffix = digest
        .strip_prefix("sha256:")
        .filter(|value| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .ok_or_else(|| projection_error("convergence observation digest is invalid"))?;
    Ok(format!("{prefix}.{suffix}"))
}

fn convergence_provider_error(error: postgres::Error) -> CellError {
    match error.as_db_error().map(|value| value.code().code()) {
        Some("22023" | "23505" | "40001" | "42501" | "54000" | "55000") => {
            projection_error("PostgreSQL convergence authority rejected the operation")
        }
        _ => provider_unavailable(),
    }
}

pub struct PostgresDistributionReader {
    client: ReconnectingPostgresClient,
}

impl PostgresDistributionReader {
    pub fn connect(parameters: &str) -> Result<Self, CellError> {
        Ok(Self {
            client: ReconnectingPostgresClient::connect(parameters)
                .map_err(connect_error)?,
        })
    }

    pub fn from_client(client: Client) -> Self {
        Self {
            client: ReconnectingPostgresClient::from_client(client),
        }
    }

    fn read_value<T: for<'de> Deserialize<'de>>(
        &self,
        statement: &str,
        parameters: &[&(dyn postgres::types::ToSql + Sync)],
        label: &str,
    ) -> Result<T, CellError> {
        let row = self.client.run(
            |client| client.query_one(statement, parameters),
            || projection_error("distribution reader lock is poisoned"),
            |_| provider_unavailable(),
        )?;
        let value = row
            .get::<_, Option<Value>>(0)
            .ok_or_else(|| projection_error(format!("{label} is unavailable")))?;
        serde_json::from_value(value)
            .map_err(|error| projection_error(format!("{label} is invalid: {error}")))
    }
}

impl DistributionAuthorityReader for PostgresDistributionReader {
    fn read_cell(
        &self,
        environment_key: &str,
        cell_key: &str,
    ) -> Result<DistributionCell, CellError> {
        self.read_value(
            "SELECT cadenza_distribution.read_cell($1, $2)",
            &[&environment_key, &cell_key],
            "cell distribution projection",
        )
    }

    fn cell_generation_is_current_ready(
        &self,
        environment_key: &str,
        cell_key: &str,
        cell_generation_key: &str,
        at_unix_ms: u64,
    ) -> Result<bool, CellError> {
        let at_unix_ms = i64::try_from(at_unix_ms).map_err(|_| {
            projection_error("generation verification time exceeds PostgreSQL bigint")
        })?;
        let row = self.client.run(
            |client| {
                client.query_one(
                    "SELECT cadenza_reconciliation.cell_generation_is_current_ready($1, $2, $3, $4)",
                    &[&environment_key, &cell_key, &cell_generation_key, &at_unix_ms],
                )
            },
            || projection_error("distribution reader lock is poisoned"),
            |_| provider_unavailable(),
        )?;
        Ok(row.get(0))
    }

    fn read_runtime_slice(
        &self,
        environment_key: &str,
        slice_key: &str,
    ) -> Result<RuntimeSliceProjection, CellError> {
        self.read_value(
            "SELECT cadenza_distribution.read_runtime_slice($1, $2)",
            &[&environment_key, &slice_key],
            "runtime-slice projection",
        )
    }

    fn read_replica_projection(
        &self,
        environment_key: &str,
        replica_key: &str,
    ) -> Result<ReplicaDistributionProjection, CellError> {
        self.read_value(
            "SELECT cadenza_distribution.read_replica_projection($1, $2)",
            &[&environment_key, &replica_key],
            "replica distribution projection",
        )
    }

    fn read_route_members(
        &self,
        environment_key: &str,
        responsibility_kind: &str,
        responsibility_key: &str,
        route_epoch: u64,
    ) -> Result<Vec<RouteMember>, CellError> {
        if route_epoch == 0 || !matches!(responsibility_kind, "task" | "signal") {
            return Err(projection_error("route-member request is invalid"));
        }
        let route_epoch = i64::try_from(route_epoch)
            .map_err(|_| projection_error("route epoch exceeds PostgreSQL bigint"))?;
        let members: Vec<RouteMember> = self.read_value(
            "SELECT cadenza_distribution.read_route_members($1, $2, $3, $4, clock_timestamp())",
            &[&environment_key, &responsibility_kind, &responsibility_key, &route_epoch],
            "route-member projection",
        )?;
        if members.iter().any(|member| {
            member.route_epoch != route_epoch as u64
                || member.responsibility_kind != responsibility_kind
                || member.responsibility_key != responsibility_key
        }) {
            return Err(projection_error("route-member projection identity drifted"));
        }
        Ok(members)
    }
}

pub struct PostgresActivationReader {
    client: ReconnectingPostgresClient,
    cell_key: String,
    operational_basis: Option<OperationalActivationAuthorityBasis>,
}

struct OperationalActivationAuthorityBasis {
    assignment: CurrentActivationAssignment,
    grant_key: String,
}

impl PostgresActivationReader {
    pub fn connect(parameters: &str, cell_key: String) -> Result<Self, CellError> {
        if cell_key.trim().is_empty() {
            return Err(CellError::new(
                CellFailureCode::IdentityInvalid,
                "activation reader cell identity must not be empty",
            ));
        }
        Ok(Self {
            client: ReconnectingPostgresClient::connect(parameters)
                .map_err(connect_error)?,
            cell_key,
            operational_basis: None,
        })
    }

    pub fn connect_operational(
        parameters: &str,
        cell_key: String,
        assignment: CurrentActivationAssignment,
        grant_key: String,
    ) -> Result<Self, CellError> {
        if assignment.assignment_epoch == 0
            || assignment.cell_generation_key.trim().is_empty()
            || assignment.replica_key.trim().is_empty()
            || assignment.member_chamber_key.trim().is_empty()
            || grant_key.trim().is_empty()
        {
            return Err(CellError::new(
                CellFailureCode::IdentityInvalid,
                "operational activation authority identity must be complete",
            ));
        }
        let mut reader = Self::connect(parameters, cell_key)?;
        reader.operational_basis = Some(OperationalActivationAuthorityBasis {
            assignment,
            grant_key,
        });
        Ok(reader)
    }

    pub fn from_client(client: Client, cell_key: String) -> Result<Self, CellError> {
        if cell_key.trim().is_empty() {
            return Err(CellError::new(
                CellFailureCode::IdentityInvalid,
                "activation reader cell identity must not be empty",
            ));
        }
        Ok(Self {
            client: ReconnectingPostgresClient::from_client(client),
            cell_key,
            operational_basis: None,
        })
    }
}

impl ActivationAuthorityReader for PostgresActivationReader {
    fn read_activation_authority(
        &self,
        environment_key: &str,
        slice_key: &str,
    ) -> Result<ActivationAuthority, ChamberError> {
        let row = if let Some(basis) = &self.operational_basis {
            let assignment_epoch = i64::try_from(basis.assignment.assignment_epoch)
                .map_err(|_| {
                    ChamberError::new(
                        ChamberFailureCode::AuthorityStale,
                        "activation assignment epoch exceeds PostgreSQL bigint",
                    )
                })?;
            self.client.run(
                |client| {
                    client.query_opt(
                        "SELECT cadenza_runtime_convergence.read_operational_activation_authority(\
                         $1, $2, $3, $4, $5, $6, $7, $8)",
                        &[
                            &environment_key,
                            &self.cell_key,
                            &basis.assignment.cell_generation_key,
                            &basis.assignment.replica_key,
                            &assignment_epoch,
                            &slice_key,
                            &basis.assignment.member_chamber_key,
                            &basis.grant_key,
                        ],
                    )
                },
                chamber_provider_lock_error,
                provider_error,
            )
        } else {
            self.client.run(
                |client| {
                    client.query_opt(
                        "SELECT cadenza_activation.read_activation_authority($1, $2, $3)",
                        &[&environment_key, &self.cell_key, &slice_key],
                    )
                },
                chamber_provider_lock_error,
                provider_error,
            )
        }
            ?
            .ok_or_else(|| {
                ChamberError::new(
                    ChamberFailureCode::AuthorityStale,
                    "activation authority is unavailable for this environment and cell",
                )
            })?;
        let value = row.get::<_, Option<Value>>(0).ok_or_else(|| {
            ChamberError::new(
                ChamberFailureCode::AuthorityStale,
                "activation authority is unavailable for this exact assignment",
            )
        })?;
        parse_activation_authority(&value, environment_key, slice_key)
    }
}

pub struct PostgresAuthorityBroker {
    client: ReconnectingPostgresClient,
}

impl PostgresAuthorityBroker {
    pub fn connect(parameters: &str) -> Result<Self, CellError> {
        Ok(Self {
            client: ReconnectingPostgresClient::connect(parameters)
                .map_err(connect_error)?,
        })
    }

    pub fn from_client(client: Client) -> Self {
        Self {
            client: ReconnectingPostgresClient::from_client(client),
        }
    }

    pub fn record_cell_enrollment_proof(
        &self,
        proof: &VerifiedCellEnrollmentProof,
    ) -> Result<Value, CellError> {
        let value = serde_json::to_value(proof).map_err(|_| {
            projection_error("verified enrollment proof cannot be serialized")
        })?;
        let row = self.client.run(
            |client| {
                client.query_one(
                    "SELECT cadenza_gateway.record_cell_enrollment_proof($1::jsonb)",
                    &[&value],
                )
            },
            provider_unavailable,
            |_| provider_unavailable(),
        )?;
        Ok(row.get(0))
    }
}

impl AuthorityGatewayProvider for PostgresAuthorityBroker {
    fn invoke_gateway(
        &mut self,
        invocation: &AuthorityGatewayInvocation,
    ) -> Result<Value, ChamberError> {
        let statement = operation_statement(&invocation.operation)?;
        let value = serde_json::to_value(invocation).map_err(|error| {
            ChamberError::new(
                ChamberFailureCode::AdapterProtocolInvalid,
                format!("authority invocation cannot be serialized: {error}"),
            )
        })?;
        let row = self.client.run(
            |client| client.query_one(statement, &[&value]),
            chamber_provider_lock_error,
            provider_error,
        )?;
        Ok(row.get(0))
    }
}

pub struct PostgresReconciliationControl {
    client: ReconnectingPostgresClient,
}

impl PostgresReconciliationControl {
    pub fn connect(parameters: &str) -> Result<Self, CellError> {
        Ok(Self {
            client: ReconnectingPostgresClient::connect(parameters)
                .map_err(connect_error)?,
        })
    }

    pub fn from_client(client: Client) -> Self {
        Self {
            client: ReconnectingPostgresClient::from_client(client),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StemRecoveryLease {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub lease_epoch: u64,
    pub owner_cell_key: String,
    pub owner_cell_generation_key: String,
    pub acquired_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StemRecoveryResolution {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub outcome: String,
    pub lease: Option<StemRecoveryLease>,
    pub recovery_reason: Option<String>,
    pub takeover_evidence_key: Option<String>,
    pub takeover_evidence_digest: Option<String>,
}

pub struct PostgresStemRecoveryResolver {
    client: ReconnectingPostgresClient,
}

impl PostgresStemRecoveryResolver {
    pub fn connect(parameters: &str) -> Result<Self, CellError> {
        Ok(Self {
            client: ReconnectingPostgresClient::connect(parameters)
                .map_err(connect_error)?,
        })
    }

    pub fn from_client(client: Client) -> Self {
        Self {
            client: ReconnectingPostgresClient::from_client(client),
        }
    }

    pub fn resolve(
        &self,
        generation: &CellGenerationIdentity,
    ) -> Result<StemRecoveryResolution, CellError> {
        let row = self.client.run(
            |client| {
                client.query_one(
                    "SELECT cadenza_reconciliation.resolve_stem_recovery($1, $2, $3)",
                    &[
                        &generation.environment_key,
                        &generation.cell_key,
                        &generation.cell_generation_key,
                    ],
                )
            },
            provider_unavailable,
            convergence_provider_error,
        )?;
        let value: Value = row.get(0);
        let resolution: StemRecoveryResolution = serde_json::from_value(value)
            .map_err(|_| projection_error("stem recovery resolution is invalid"))?;
        validate_stem_recovery_resolution(&resolution, generation)?;
        Ok(resolution)
    }
}

fn validate_stem_recovery_resolution(
    resolution: &StemRecoveryResolution,
    generation: &CellGenerationIdentity,
) -> Result<(), CellError> {
    if resolution.contract != "cadenza.stem-recovery-resolution"
        || resolution.version != "0.1.0"
        || resolution.environment_key != generation.environment_key
    {
        return Err(projection_error("stem recovery identity is invalid"));
    }
    let exact_lease = |lease: &StemRecoveryLease| {
        lease.contract == "cadenza.stem-reconciliation-lease"
            && lease.version == "0.1.0"
            && lease.environment_key == generation.environment_key
            && lease.lease_epoch > 0
            && lease.owner_cell_key == generation.cell_key
            && lease.owner_cell_generation_key == generation.cell_generation_key
            && lease.acquired_at_unix_ms > 0
            && lease.expires_at_unix_ms > lease.acquired_at_unix_ms
    };
    match resolution.outcome.as_str() {
        "standby"
            if resolution.lease.is_none()
                && resolution.recovery_reason.is_none()
                && resolution.takeover_evidence_key.is_none()
                && resolution.takeover_evidence_digest.is_none() => {}
        "owner"
            if resolution.lease.as_ref().is_some_and(exact_lease)
                && resolution.recovery_reason.is_none()
                && resolution.takeover_evidence_key.is_none()
                && resolution.takeover_evidence_digest.is_none() => {}
        "takeover_committed"
            if resolution.lease.as_ref().is_some_and(exact_lease)
                && matches!(
                    resolution.recovery_reason.as_deref(),
                    Some("lease_expired" | "owner_generation_unavailable")
                )
                && resolution
                    .takeover_evidence_key
                    .as_deref()
                    .is_some_and(|value| !value.is_empty() && value.len() <= 256)
                && resolution
                    .takeover_evidence_digest
                    .as_deref()
                    .is_some_and(valid_sha256_digest) => {}
        _ => {
            return Err(projection_error(
                "stem recovery outcome claims contradictory authority",
            ));
        }
    }
    Ok(())
}

fn valid_sha256_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|suffix| {
        suffix.len() == 64
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

impl crate::ReconciliationControlAuthority for PostgresReconciliationControl {
    fn invoke_control(
        &mut self,
        operation: &str,
        request: &Value,
    ) -> Result<Value, ChamberError> {
        let statement = reconciliation_control_statement(operation)?;
        let row = self.client.run(
            |client| client.query_one(statement, &[request]),
            chamber_provider_lock_error,
            provider_error,
        )?;
        Ok(row.get(0))
    }
}

fn reconciliation_control_statement(
    operation: &str,
) -> Result<&'static str, ChamberError> {
    match operation {
        "read_work" => Ok(
            "SELECT cadenza_reconciliation.read_reconciliation_work($1::jsonb)",
        ),
        "renew_lease" => {
            Ok("SELECT cadenza_reconciliation.renew_stem_lease($1::jsonb)")
        }
        "issue_snapshot" => Ok(
            "SELECT cadenza_reconciliation.issue_reconciliation_snapshot($1::jsonb)",
        ),
        "commit_plan" => Ok(
            "SELECT cadenza_reconciliation.commit_reconciliation_plan($1::jsonb)",
        ),
        "record_action_failure" => Ok(
            "SELECT cadenza_reconciliation.record_reconciliation_action_failure($1::jsonb)",
        ),
        "close_action" => Ok(
            "SELECT cadenza_reconciliation.close_reconciliation_action($1::jsonb)",
        ),
        _ => Err(ChamberError::new(
            ChamberFailureCode::CapabilityDenied,
            "reconciliation operation is not in the fixed provider surface",
        )),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeAuthorityEvidence {
    pub evidence_key: String,
    pub environment_key: String,
    pub evidence_type: RuntimeAuthorityEvidenceType,
    pub cell_key: String,
    pub chamber_key: String,
    pub image_digest: String,
    pub image_epoch: u64,
    pub artifact_key: String,
    pub artifact_digest: String,
    pub expected_authority_revision: u64,
    pub recorded_by: String,
    pub facts: Value,
    pub evidence_digest: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeAuthorityEvidenceType {
    Containment,
    Materialization,
    Readiness,
    BootstrapOwnerRetirement,
}

impl RuntimeAuthorityEvidenceType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Containment => "containment",
            Self::Materialization => "materialization",
            Self::Readiness => "readiness",
            Self::BootstrapOwnerRetirement => "bootstrap_owner_retirement",
        }
    }
}

impl crate::RuntimeEvidencePublisher for PostgresRuntimeEvidencePublisher {
    fn append_runtime_evidence(
        &self,
        evidence: &RuntimeAuthorityEvidence,
    ) -> Result<RuntimeAuthorityEvidenceReceipt, ChamberError> {
        self.append(evidence)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeAuthorityEvidenceReceipt {
    pub evidence_key: String,
    pub authority_revision_before: u64,
    pub authority_revision_after: u64,
    pub evidence_digest: String,
}

pub struct PostgresRuntimeEvidencePublisher {
    client: ReconnectingPostgresClient,
}

impl PostgresRuntimeEvidencePublisher {
    pub fn connect(parameters: &str) -> Result<Self, CellError> {
        Ok(Self {
            client: ReconnectingPostgresClient::connect(parameters)
                .map_err(connect_error)?,
        })
    }

    pub fn from_client(client: Client) -> Self {
        Self {
            client: ReconnectingPostgresClient::from_client(client),
        }
    }

    pub fn append(
        &self,
        evidence: &RuntimeAuthorityEvidence,
    ) -> Result<RuntimeAuthorityEvidenceReceipt, ChamberError> {
        validate_runtime_evidence(evidence)?;
        let image_epoch = i64::try_from(evidence.image_epoch).map_err(|_| {
            malformed_runtime_evidence("image_epoch exceeds PostgreSQL bigint")
        })?;
        let expected_revision = i64::try_from(evidence.expected_authority_revision)
            .map_err(|_| {
                malformed_runtime_evidence(
                    "expected_authority_revision exceeds PostgreSQL bigint",
                )
            })?;
        let row = self.client.run(
            |client| {
                client.query_one(
                    "SELECT cadenza_gateway.append_runtime_evidence($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, $13)",
                    &[
                        &evidence.evidence_key,
                        &evidence.environment_key,
                        &evidence.evidence_type.as_str(),
                        &evidence.cell_key,
                        &evidence.chamber_key,
                        &evidence.image_digest,
                        &image_epoch,
                        &evidence.artifact_key,
                        &evidence.artifact_digest,
                        &expected_revision,
                        &evidence.recorded_by,
                        &evidence.facts,
                        &evidence.evidence_digest,
                    ],
                )
            },
            chamber_provider_lock_error,
            provider_error,
        )?;
        let value = row.get::<_, Value>(0);
        serde_json::from_value(value).map_err(|error| {
            ChamberError::new(
                ChamberFailureCode::AdapterProtocolInvalid,
                format!("runtime evidence receipt is invalid: {error}"),
            )
        })
    }
}

fn operation_statement(operation: &str) -> Result<&'static str, ChamberError> {
    match operation {
        "Version.CreateInitialObject" => Ok(
            "SELECT cadenza_gateway.version_create_initial_object($1::jsonb)",
        ),
        "Version.CreateNextVersion" => Ok(
            "SELECT cadenza_gateway.version_create_next_version($1::jsonb)",
        ),
        "Version.SetCurrent" => {
            Ok("SELECT cadenza_gateway.version_set_current($1::jsonb)")
        }
        "Tag.Assign" => Ok("SELECT cadenza_gateway.tag_assign($1::jsonb)"),
        "Tag.Remove" => Ok("SELECT cadenza_gateway.tag_remove($1::jsonb)"),
        "Tag.RecomputeEffectiveForObject" => Ok(
            "SELECT cadenza_gateway.tag_recompute_effective_for_object($1::jsonb)",
        ),
        "Policy.EvaluateResourceAction" => Ok(
            "SELECT cadenza_gateway.policy_evaluate_resource_action($1::jsonb)",
        ),
        "Policy.EvaluateTagAction" => Ok(
            "SELECT cadenza_gateway.policy_evaluate_tag_action($1::jsonb)",
        ),
        "Environment.RequestOperationalTransition" => Ok(
            "SELECT cadenza_gateway.environment_request_operational_transition($1::jsonb)",
        ),
        "RuntimeSlice.Register" => {
            Ok("SELECT cadenza_gateway.runtime_slice_register($1::jsonb)")
        }
        "RuntimeSlice.Revoke" => {
            Ok("SELECT cadenza_gateway.runtime_slice_revoke($1::jsonb)")
        }
        "Cell.Enroll" => Ok("SELECT cadenza_gateway.cell_enroll($1::jsonb)"),
        "Cell.Suspend" => Ok("SELECT cadenza_gateway.cell_suspend($1::jsonb)"),
        "Cell.Revoke" => Ok("SELECT cadenza_gateway.cell_revoke($1::jsonb)"),
        "Placement.DefineUnit" => {
            Ok("SELECT cadenza_gateway.placement_define_unit($1::jsonb)")
        }
        "Placement.DefineReplica" => {
            Ok("SELECT cadenza_gateway.placement_define_replica($1::jsonb)")
        }
        "Placement.AssignReplica" => {
            Ok("SELECT cadenza_gateway.placement_assign_replica($1::jsonb)")
        }
        "Placement.PublishResidency" => {
            Ok("SELECT cadenza_gateway.placement_publish_residency($1::jsonb)")
        }
        "Reconciliation.ExecuteAction" => {
            Ok("SELECT cadenza_gateway.reconciliation_execute_action($1::jsonb)")
        }
        _ => Err(ChamberError::new(
            ChamberFailureCode::CapabilityDenied,
            "authority operation is not in the fixed broker surface",
        )),
    }
}

fn parse_activation_authority(
    value: &Value,
    expected_environment_key: &str,
    expected_slice_key: &str,
) -> Result<ActivationAuthority, ChamberError> {
    let root = object(value, "activation authority")?;
    let trust_root = child(root, "trust_root")?;
    let cell = child(root, "cell")?;
    let slice = child(root, "slice")?;
    let artifact = slice
        .get("handler_artifact")
        .and_then(Value::as_object)
        .unwrap_or(slice);
    let policy = child(root, "activation_policy")?;
    let runtime = child(root, "runtime_requirement")?;
    let environment_key = text(root, "environment_key")?;
    let slice_key = text(slice, "slice_key")?;
    if environment_key != expected_environment_key || slice_key != expected_slice_key {
        return Err(ChamberError::new(
            ChamberFailureCode::TrustMismatch,
            "activation reader returned a different environment or slice identity",
        ));
    }
    Ok(ActivationAuthority {
        environment_key,
        authority_revision: positive_integer(root, "authority_revision")?,
        trust_root_key_id: text(trust_root, "root_key_id")?,
        trust_root_version: positive_integer(trust_root, "trust_root_version")?,
        trust_root_public_key_ref: text(trust_root, "root_public_key_ref")?,
        trust_root_status: text(trust_root, "status")?,
        cell_key: text(cell, "cell_key")?,
        cell_public_key_ref: text(cell, "cell_public_key_ref")?,
        cell_trust_profile: text(cell, "trust_profile")?,
        cell_status: text(cell, "status")?,
        slice_key,
        slice_trust_profile: text(slice, "trust_profile")?,
        slice_version_key: text(slice, "version_key")?,
        slice_status: text(slice, "status")?,
        artifact_key: text(artifact, "artifact_key")?,
        artifact_digest: text(artifact, "artifact_digest")?,
        runtime_id: text(runtime, "runtime_id")?,
        adapter_version: text(runtime, "adapter_version")?,
        activation_policy_ref: text(policy, "policy_key")?,
        activation_allowed: text(policy, "effect")? == "allow",
        artifact_revoked: boolean(slice, "artifact_revoked")?,
        activation_assignment: root
            .get("activation_assignment")
            .map(|value| {
                let assignment = object(value, "activation assignment")?;
                Ok(CurrentActivationAssignment {
                    cell_generation_key: text(assignment, "cell_generation_key")?,
                    replica_key: text(assignment, "replica_key")?,
                    assignment_epoch: positive_integer(assignment, "assignment_epoch")?,
                    member_chamber_key: text(assignment, "member_chamber_key")?,
                })
            })
            .transpose()?,
    })
}

fn chamber_provider_lock_error() -> ChamberError {
    ChamberError::new(
        ChamberFailureCode::HostUnavailable,
        "PostgreSQL authority provider lock is poisoned",
    )
}

fn object<'a>(
    value: &'a Value,
    label: &str,
) -> Result<&'a Map<String, Value>, ChamberError> {
    value.as_object().ok_or_else(|| malformed(label))
}

fn child<'a>(
    value: &'a Map<String, Value>,
    field: &str,
) -> Result<&'a Map<String, Value>, ChamberError> {
    object(value.get(field).unwrap_or(&Value::Null), field)
}

fn text(value: &Map<String, Value>, field: &str) -> Result<String, ChamberError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| malformed(field))
}

fn positive_integer(
    value: &Map<String, Value>,
    field: &str,
) -> Result<u64, ChamberError> {
    value
        .get(field)
        .and_then(Value::as_u64)
        .filter(|item| *item > 0)
        .ok_or_else(|| malformed(field))
}

fn boolean(value: &Map<String, Value>, field: &str) -> Result<bool, ChamberError> {
    value
        .get(field)
        .and_then(Value::as_bool)
        .ok_or_else(|| malformed(field))
}

fn malformed(field: &str) -> ChamberError {
    ChamberError::new(
        ChamberFailureCode::AdapterProtocolInvalid,
        format!("activation authority field {field} is invalid"),
    )
}

fn provider_error(error: postgres::Error) -> ChamberError {
    let code = match error.as_db_error().map(|value| value.code().code()) {
        Some("40001") => ChamberFailureCode::AuthorityStale,
        Some("22023" | "23505" | "42501") => ChamberFailureCode::CapabilityDenied,
        _ => ChamberFailureCode::HostUnavailable,
    };
    let message = match code {
        ChamberFailureCode::AuthorityStale => {
            "current authority changed before provider execution"
        }
        ChamberFailureCode::CapabilityDenied => "authority provider rejected request",
        _ => "authority provider is unavailable",
    };
    ChamberError::new(code, message)
}

fn validate_runtime_evidence(
    evidence: &RuntimeAuthorityEvidence,
) -> Result<(), ChamberError> {
    let identities = [
        &evidence.evidence_key,
        &evidence.environment_key,
        &evidence.cell_key,
        &evidence.chamber_key,
        &evidence.artifact_key,
        &evidence.recorded_by,
    ];
    if identities
        .iter()
        .any(|value| value.is_empty() || value.chars().any(char::is_whitespace))
        || evidence.image_epoch == 0
        || evidence.expected_authority_revision == 0
        || !valid_digest(&evidence.image_digest)
        || !valid_digest(&evidence.artifact_digest)
        || !valid_digest(&evidence.evidence_digest)
        || !evidence.facts.is_object()
    {
        return Err(malformed_runtime_evidence(
            "runtime evidence identity, revision, digest, or facts are invalid",
        ));
    }
    Ok(())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn malformed_runtime_evidence(message: impl Into<String>) -> ChamberError {
    ChamberError::new(ChamberFailureCode::AdapterProtocolInvalid, message)
}

fn connect_error(_: postgres::Error) -> CellError {
    provider_unavailable()
}

fn provider_unavailable() -> CellError {
    CellError::new(
        CellFailureCode::ProviderUnavailable,
        "PostgreSQL authority provider is unavailable",
    )
}

fn projection_error(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::ProjectionInvalid, message)
}

#[cfg(test)]
mod tests {
    use super::{
        operation_statement, parse_activation_authority,
        reconciliation_control_statement, reconnectable_sql_state,
        validate_runtime_evidence, validate_stem_recovery_resolution,
        RuntimeAuthorityEvidence, RuntimeAuthorityEvidenceType, StemRecoveryLease,
        StemRecoveryResolution,
    };
    use crate::CellGenerationIdentity;
    use serde_json::json;

    #[test]
    fn operation_surface_is_exhaustive_and_has_no_generic_fallback() {
        let operations = [
            "Version.CreateInitialObject",
            "Version.CreateNextVersion",
            "Version.SetCurrent",
            "Tag.Assign",
            "Tag.Remove",
            "Tag.RecomputeEffectiveForObject",
            "Policy.EvaluateResourceAction",
            "Policy.EvaluateTagAction",
            "Environment.RequestOperationalTransition",
            "RuntimeSlice.Register",
            "RuntimeSlice.Revoke",
            "Cell.Enroll",
            "Cell.Suspend",
            "Cell.Revoke",
            "Placement.DefineUnit",
            "Placement.DefineReplica",
            "Placement.AssignReplica",
            "Placement.PublishResidency",
            "Reconciliation.ExecuteAction",
        ];
        for operation in operations {
            let statement = operation_statement(operation).unwrap();
            assert!(statement.starts_with("SELECT cadenza_gateway."));
            assert!(statement.ends_with("($1::jsonb)"));
        }
        assert!(operation_statement("SELECT * FROM cadenza.environment").is_err());
        assert!(operation_statement("gateway.invoke").is_err());
    }

    #[test]
    fn reconciliation_control_surface_is_fixed_and_has_no_generic_fallback() {
        for operation in [
            "read_work",
            "renew_lease",
            "issue_snapshot",
            "commit_plan",
            "record_action_failure",
            "close_action",
        ] {
            let statement = reconciliation_control_statement(operation).unwrap();
            assert!(statement.starts_with("SELECT cadenza_reconciliation."));
            assert!(statement.ends_with("($1::jsonb)"));
        }
        assert!(reconciliation_control_statement("execute_sql").is_err());
        assert!(reconciliation_control_statement("execute_action").is_err());
    }

    #[test]
    fn reconnects_transport_and_administrator_termination_without_retrying_semantics() {
        assert!(reconnectable_sql_state(None));
        assert!(reconnectable_sql_state(Some("08006")));
        assert!(reconnectable_sql_state(Some("57P01")));
        assert!(reconnectable_sql_state(Some("57P02")));
        assert!(reconnectable_sql_state(Some("57P03")));
        assert!(!reconnectable_sql_state(Some("40001")));
        assert!(!reconnectable_sql_state(Some("42501")));
    }

    #[test]
    fn stem_recovery_resolution_cannot_claim_another_generation_or_readiness() {
        let generation = CellGenerationIdentity {
            environment_key: "environment.test".to_owned(),
            cell_key: "cell.test.2".to_owned(),
            cell_generation_key: "cell-generation.test.2.0001".to_owned(),
        };
        let lease = StemRecoveryLease {
            contract: "cadenza.stem-reconciliation-lease".to_owned(),
            version: "0.1.0".to_owned(),
            environment_key: generation.environment_key.clone(),
            lease_epoch: 2,
            owner_cell_key: generation.cell_key.clone(),
            owner_cell_generation_key: generation.cell_generation_key.clone(),
            acquired_at_unix_ms: 1_000,
            expires_at_unix_ms: 301_000,
        };
        let owner = StemRecoveryResolution {
            contract: "cadenza.stem-recovery-resolution".to_owned(),
            version: "0.1.0".to_owned(),
            environment_key: generation.environment_key.clone(),
            outcome: "owner".to_owned(),
            lease: Some(lease.clone()),
            recovery_reason: None,
            takeover_evidence_key: None,
            takeover_evidence_digest: None,
        };
        assert!(validate_stem_recovery_resolution(&owner, &generation).is_ok());

        let mut premature = owner.clone();
        premature.outcome = "takeover_committed".to_owned();
        assert!(validate_stem_recovery_resolution(&premature, &generation).is_err());

        let mut foreign = owner;
        foreign.lease.as_mut().unwrap().owner_cell_key = "cell.test.1".to_owned();
        assert!(validate_stem_recovery_resolution(&foreign, &generation).is_err());

        let standby = StemRecoveryResolution {
            contract: "cadenza.stem-recovery-resolution".to_owned(),
            version: "0.1.0".to_owned(),
            environment_key: generation.environment_key.clone(),
            outcome: "standby".to_owned(),
            lease: Some(lease),
            recovery_reason: None,
            takeover_evidence_key: None,
            takeover_evidence_digest: None,
        };
        assert!(validate_stem_recovery_resolution(&standby, &generation).is_err());
    }

    #[test]
    fn maps_the_fixed_activation_reader_shape() {
        let value = json!({
            "environment_key": "environment.test",
            "authority_revision": 7,
            "trust_root": {
                "root_key_id": "key.root.1",
                "trust_root_version": 1,
                "root_public_key_ref": "keyref://root/1",
                "status": "active"
            },
            "cell": {
                "cell_key": "cell.test.1",
                "cell_public_key_ref": "keyref://cell/1",
                "trust_profile": "trusted_control",
                "status": "active"
            },
            "slice": {
                "slice_key": "slice.authority-access.v0",
                "trust_profile": "privileged",
                "version_key": "version.slice.authority-access.0001",
                "status": "active",
                "artifact_revoked": false,
                "handler_artifact": {
                    "artifact_key": "artifact.cadenza.authority-gateway",
                    "artifact_digest": format!("sha256:{}", "a".repeat(64))
                }
            },
            "activation_policy": {
                "policy_key": "policy.activate",
                "required_capability_key": "authority_access",
                "required_capability_mode": "admin",
                "effect": "allow"
            },
            "runtime_requirement": {
                "runtime_id": "cadenza.runtime.typescript",
                "adapter_version": "0.1.0"
            },
            "activation_assignment": {
                "cell_generation_key": "cell-generation.test.0001",
                "replica_key": "replica.test.0001",
                "assignment_epoch": 3,
                "member_chamber_key": "chamber.test.0001"
            }
        });
        let authority = parse_activation_authority(
            &value,
            "environment.test",
            "slice.authority-access.v0",
        )
        .unwrap();
        assert!(authority.activation_allowed);
        assert!(!authority.artifact_revoked);
        assert_eq!(authority.authority_revision, 7);
        assert_eq!(authority.cell_key, "cell.test.1");
        assert_eq!(
            authority.activation_assignment.unwrap().member_chamber_key,
            "chamber.test.0001"
        );
    }

    #[test]
    fn runtime_evidence_accepts_only_the_fixed_contract_shape() {
        let mut evidence = RuntimeAuthorityEvidence {
            evidence_key: "evidence.runtime.containment.0001".to_owned(),
            environment_key: "environment.test".to_owned(),
            evidence_type: RuntimeAuthorityEvidenceType::Containment,
            cell_key: "cell.test.1".to_owned(),
            chamber_key: "chamber.test.1".to_owned(),
            image_digest: digest('a'),
            image_epoch: 1,
            artifact_key: "artifact.cadenza.authority-gateway".to_owned(),
            artifact_digest: digest('b'),
            expected_authority_revision: 1,
            recorded_by: "actor.runtime.principal".to_owned(),
            facts: json!({"proof_ref": "proofref://containment"}),
            evidence_digest: digest('c'),
        };
        validate_runtime_evidence(&evidence).unwrap();

        evidence.facts = json!([]);
        assert!(validate_runtime_evidence(&evidence).is_err());
        evidence.facts = json!({});
        evidence.image_digest = "sha256:ABC".to_owned();
        assert!(validate_runtime_evidence(&evidence).is_err());
    }

    fn digest(character: char) -> String {
        format!("sha256:{}", character.to_string().repeat(64))
    }
}
