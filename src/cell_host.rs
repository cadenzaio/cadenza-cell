use std::fs::File;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use cadenza_chamber::{
    canonical_bytes, DelegationOutcome, DelegationRequest, SignalRequest,
};
use cadenza_chamber::{BootstrapKeyResolution, CapabilityMount, RuntimeComponentDigests};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::{
    cell_host_activation::{
        valid_chamber_containment_lifetime_ms, JournalHostObservationSink,
    },
    cell_host_convergence::{CellHostConvergenceRuntime, ConvergenceExecutionContext},
    spawn_postgres_convergence_notifier, spawn_postgres_reconciliation_notifier,
    ActivationIssuerClient, CellError, CellFailureCode, CellGenerationIdentity,
    CellGenerationLifecycle, CellHostObservation, CellHostRuntimeContainment,
    CellOrchestrator, CellTransportIdentity, DistributionAuthorityReader,
    Ed25519CellSigner, EvidenceJournal, EvidenceJournalIdentity, EvidenceJournalPolicy,
    HostMetaAuthority, LauncherClient, PeerCertificate, PeerTransportEvidence,
    PeerTransportEvidenceSink, PostgresActorOwnerResolver, PostgresActorStateProvider,
    PostgresCellSupplyLifecycleReader, PostgresConvergenceObservationAppender,
    PostgresConvergenceReader, PostgresDistributionReader,
    PostgresExecutionEvidenceLedger, PostgresStemRecoveryResolver, TlsPeerRouteTransport,
    TlsPeerServer,
};

const HOST_CONTRACT: &str = "cadenza.cell-host-config";
const HOST_VERSION: &str = "0.1.0";
const CONTROL_CONTRACT: &str = "cadenza.cell-host-control";
pub(crate) const CELL_HOST_CUSTODY_PENDING_CODE: &str = "CustodyPending";
const MAXIMUM_CONFIG_BYTES: u64 = 1_048_576;
const MAXIMUM_CERTIFICATE_BYTES: u64 = 65_536;
const MAXIMUM_PRIVATE_KEY_BYTES: u64 = 16_384;
const MAXIMUM_DATABASE_CREDENTIAL_BYTES: u64 = 16_384;
const MAXIMUM_CONTROL_FRAME_BYTES: usize = 65_536;
const MAXIMUM_LAUNCHER_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAXIMUM_ISSUER_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const CONVERGENCE_SAFETY_CADENCE_MS: i32 = 5_000;
const MAXIMUM_CONVERGENCE_EFFECTS_PER_PASS: usize = 1_024;
const DISABLED_PRIVILEGED_CREDENTIAL: &str = "disabled";
const RECONCILIATION_STEM_SUBJECT: &str = "actor.cadenza.reconciliation-stem";
const RECONCILIATION_RUNTIME_PRINCIPAL: &str = "actor.cadenza.reconciliation-runtime";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellHostPeerConfig {
    pub cell_key: String,
    pub transport_public_key_ref: String,
    pub certificate_der_base64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellHostConfig {
    pub contract: String,
    pub version: String,
    pub generation: CellGenerationIdentity,
    pub transport_public_key_ref: String,
    pub peers: Vec<CellHostPeerConfig>,
    pub convergence: CellHostConvergenceConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellHostConvergenceConfig {
    pub root_public_key: BootstrapKeyResolution,
    pub runtime_components: RuntimeComponentDigests,
    pub containment: CellHostRuntimeContainment,
    #[serde(default)]
    pub capability_mounts: Vec<CapabilityMount>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellHostDescriptors {
    pub config: RawFd,
    pub certificate: RawFd,
    pub transport_key: RawFd,
    pub database_credential: RawFd,
    pub convergence_database_credential: RawFd,
    pub observation_database_credential: RawFd,
    pub ledger_database_credential: RawFd,
    pub authority_gateway_database_credential: RawFd,
    pub reconciliation_database_credential: RawFd,
    pub supply_lifecycle_database_credential: RawFd,
    pub stem_recovery_database_credential: RawFd,
    pub actor_assignment_database_credential: RawFd,
    pub actor_hydration_database_credential: RawFd,
    pub actor_commit_database_credential: RawFd,
    pub actor_outcome_database_credential: RawFd,
    pub listener: RawFd,
    pub control: RawFd,
    pub journal_directory: RawFd,
    pub evidence_signing_key: RawFd,
    pub control_signing_key: RawFd,
    pub launcher: RawFd,
    pub activation_issuer: RawFd,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum CellHostControl {
    Delegate {
        contract: String,
        version: String,
        request_key: String,
        cell_generation_key: String,
        chamber_key: String,
        request: Box<DelegationRequest>,
    },
    Drain {
        contract: String,
        version: String,
        cell_generation_key: String,
        directive_key: String,
        directive_epoch: u64,
    },
    Stop {
        contract: String,
        version: String,
        cell_generation_key: String,
        supply_directive: Option<SupplyLifecycleControlAuthority>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupplyLifecycleControlAuthority {
    pub directive_key: String,
    pub directive_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CellHostStatus {
    Ready {
        contract: String,
        version: String,
        cell_generation_key: String,
        listener: String,
    },
    DelegationCompleted {
        contract: String,
        version: String,
        request_key: String,
        cell_generation_key: String,
        outcome: DelegationOutcome,
    },
    Failed {
        contract: String,
        version: String,
        request_key: String,
        cell_generation_key: String,
        code: String,
        message: String,
    },
    Draining {
        contract: String,
        version: String,
        cell_generation_key: String,
        directive_key: String,
        directive_epoch: u64,
    },
    LifecycleRejected {
        contract: String,
        version: String,
        cell_generation_key: String,
        directive_key: String,
        directive_epoch: u64,
        code: String,
    },
    Stopped {
        contract: String,
        version: String,
        cell_generation_key: String,
    },
}

struct DescriptorPeerEvidenceSink {
    observations: Arc<JournalHostObservationSink>,
}

impl PeerTransportEvidenceSink for DescriptorPeerEvidenceSink {
    fn append_peer_transport_evidence(
        &self,
        evidence: &PeerTransportEvidence,
    ) -> Result<(), CellError> {
        self.observations
            .append(&CellHostObservation::PeerTransport {
                evidence: evidence.clone(),
            })
    }
}

pub fn serve_cell_host(host: CellHostDescriptors) -> Result<(), CellError> {
    if unsafe { libc::geteuid() } == 0 {
        return Err(denied("cell host must not run as root"));
    }
    let descriptors = [
        host.config,
        host.certificate,
        host.transport_key,
        host.database_credential,
        host.convergence_database_credential,
        host.observation_database_credential,
        host.ledger_database_credential,
        host.authority_gateway_database_credential,
        host.reconciliation_database_credential,
        host.supply_lifecycle_database_credential,
        host.stem_recovery_database_credential,
        host.actor_assignment_database_credential,
        host.actor_hydration_database_credential,
        host.actor_commit_database_credential,
        host.actor_outcome_database_credential,
        host.listener,
        host.control,
        host.journal_directory,
        host.evidence_signing_key,
        host.control_signing_key,
        host.launcher,
        host.activation_issuer,
    ];
    if descriptors.iter().any(|descriptor| *descriptor < 0)
        || descriptors
            .iter()
            .enumerate()
            .any(|(index, descriptor)| descriptors[index + 1..].contains(descriptor))
    {
        return Err(denied(
            "cell host descriptors must be valid and pairwise distinct",
        ));
    }
    let config_bytes = read_owned_fd(host.config, MAXIMUM_CONFIG_BYTES, "host config")?;
    let journal_directory = unsafe { OwnedFd::from_raw_fd(host.journal_directory) };
    let config: CellHostConfig = parse_canonical(&config_bytes, "host config")?;
    validate_config(&config)?;
    let certificate_der = read_owned_fd(
        host.certificate,
        MAXIMUM_CERTIFICATE_BYTES,
        "transport certificate",
    )?;
    let transport_key = read_owned_fd(
        host.transport_key,
        MAXIMUM_PRIVATE_KEY_BYTES,
        "transport private key",
    )?;
    let database_credential = read_owned_fd(
        host.database_credential,
        MAXIMUM_DATABASE_CREDENTIAL_BYTES,
        "database credential",
    )?;
    let database_credential = std::str::from_utf8(&database_credential)
        .map_err(|_| denied("database credential is not UTF-8"))?;
    if database_credential.is_empty()
        || database_credential.contains('\0')
        || database_credential.ends_with('\n')
        || database_credential.ends_with('\r')
    {
        return Err(denied("database credential framing is invalid"));
    }
    validate_database_transport(database_credential, "runtime")?;
    let convergence_database_credential = read_owned_fd(
        host.convergence_database_credential,
        MAXIMUM_DATABASE_CREDENTIAL_BYTES,
        "convergence reader database credential",
    )?;
    let convergence_database_credential =
        std::str::from_utf8(&convergence_database_credential)
            .map_err(|_| denied("convergence reader credential is not UTF-8"))?;
    validate_separate_database_credential(
        convergence_database_credential,
        database_credential,
        "convergence reader",
    )?;
    validate_database_transport(convergence_database_credential, "convergence reader")?;
    let observation_database_credential = read_owned_fd(
        host.observation_database_credential,
        MAXIMUM_DATABASE_CREDENTIAL_BYTES,
        "convergence observation database credential",
    )?;
    let observation_database_credential =
        std::str::from_utf8(&observation_database_credential)
            .map_err(|_| denied("convergence observation credential is not UTF-8"))?;
    validate_separate_database_credential(
        observation_database_credential,
        database_credential,
        "convergence observation",
    )?;
    validate_separate_database_credential(
        observation_database_credential,
        convergence_database_credential,
        "convergence observation",
    )?;
    validate_database_transport(
        observation_database_credential,
        "convergence observation",
    )?;
    let ledger_database_credential = read_owned_fd(
        host.ledger_database_credential,
        MAXIMUM_DATABASE_CREDENTIAL_BYTES,
        "ledger database credential",
    )?;
    let ledger_database_credential = std::str::from_utf8(&ledger_database_credential)
        .map_err(|_| denied("ledger database credential is not UTF-8"))?;
    validate_ledger_database_credential(ledger_database_credential, database_credential)?;
    validate_database_transport(ledger_database_credential, "ledger")?;
    let authority_gateway_database_credential = read_owned_fd(
        host.authority_gateway_database_credential,
        MAXIMUM_DATABASE_CREDENTIAL_BYTES,
        "authority gateway database credential",
    )?;
    let authority_gateway_database_credential =
        std::str::from_utf8(&authority_gateway_database_credential)
            .map_err(|_| denied("authority gateway credential is not UTF-8"))?;
    if authority_gateway_database_credential != DISABLED_PRIVILEGED_CREDENTIAL {
        for existing in [
            database_credential,
            convergence_database_credential,
            observation_database_credential,
            ledger_database_credential,
        ] {
            validate_separate_database_credential(
                authority_gateway_database_credential,
                existing,
                "authority gateway",
            )?;
        }
        validate_database_transport(
            authority_gateway_database_credential,
            "authority gateway",
        )?;
    }
    let reconciliation_database_credential = read_owned_fd(
        host.reconciliation_database_credential,
        MAXIMUM_DATABASE_CREDENTIAL_BYTES,
        "reconciliation control database credential",
    )?;
    let reconciliation_database_credential =
        std::str::from_utf8(&reconciliation_database_credential)
            .map_err(|_| denied("reconciliation control credential is not UTF-8"))?;
    if reconciliation_database_credential != DISABLED_PRIVILEGED_CREDENTIAL {
        for existing in [
            database_credential,
            convergence_database_credential,
            observation_database_credential,
            ledger_database_credential,
            authority_gateway_database_credential,
        ] {
            validate_separate_database_credential(
                reconciliation_database_credential,
                existing,
                "reconciliation control",
            )?;
        }
        validate_database_transport(
            reconciliation_database_credential,
            "reconciliation control",
        )?;
    }
    let supply_lifecycle_database_credential = read_owned_fd(
        host.supply_lifecycle_database_credential,
        MAXIMUM_DATABASE_CREDENTIAL_BYTES,
        "cell supply lifecycle database credential",
    )?;
    let supply_lifecycle_database_credential =
        std::str::from_utf8(&supply_lifecycle_database_credential)
            .map_err(|_| denied("cell supply lifecycle credential is not UTF-8"))?;
    if supply_lifecycle_database_credential != DISABLED_PRIVILEGED_CREDENTIAL {
        for existing in [
            database_credential,
            convergence_database_credential,
            observation_database_credential,
            ledger_database_credential,
            authority_gateway_database_credential,
            reconciliation_database_credential,
        ] {
            validate_separate_database_credential(
                supply_lifecycle_database_credential,
                existing,
                "cell supply lifecycle",
            )?;
        }
        validate_database_transport(
            supply_lifecycle_database_credential,
            "cell supply lifecycle",
        )?;
    }
    let stem_recovery_database_credential = read_owned_fd(
        host.stem_recovery_database_credential,
        MAXIMUM_DATABASE_CREDENTIAL_BYTES,
        "stem recovery database credential",
    )?;
    let stem_recovery_database_credential =
        std::str::from_utf8(&stem_recovery_database_credential)
            .map_err(|_| denied("stem recovery credential is not UTF-8"))?;
    if stem_recovery_database_credential != DISABLED_PRIVILEGED_CREDENTIAL {
        for existing in [
            database_credential,
            convergence_database_credential,
            observation_database_credential,
            ledger_database_credential,
            authority_gateway_database_credential,
            reconciliation_database_credential,
            supply_lifecycle_database_credential,
        ] {
            validate_separate_database_credential(
                stem_recovery_database_credential,
                existing,
                "stem recovery",
            )?;
        }
        validate_database_transport(stem_recovery_database_credential, "stem recovery")?;
    }
    let established_database_credentials = [
        database_credential,
        convergence_database_credential,
        observation_database_credential,
        ledger_database_credential,
        authority_gateway_database_credential,
        reconciliation_database_credential,
        supply_lifecycle_database_credential,
        stem_recovery_database_credential,
    ];
    let actor_assignment_database_credential = read_separate_database_credential(
        host.actor_assignment_database_credential,
        "actor assignment",
        &established_database_credentials,
    )?;
    let actor_hydration_database_credential = read_separate_database_credential(
        host.actor_hydration_database_credential,
        "actor hydration",
        &[
            &established_database_credentials[..],
            &[actor_assignment_database_credential.as_str()],
        ]
        .concat(),
    )?;
    let actor_commit_database_credential = read_separate_database_credential(
        host.actor_commit_database_credential,
        "actor commit",
        &[
            &established_database_credentials[..],
            &[
                actor_assignment_database_credential.as_str(),
                actor_hydration_database_credential.as_str(),
            ],
        ]
        .concat(),
    )?;
    let actor_outcome_database_credential = read_separate_database_credential(
        host.actor_outcome_database_credential,
        "actor outcome",
        &[
            &established_database_credentials[..],
            &[
                actor_assignment_database_credential.as_str(),
                actor_hydration_database_credential.as_str(),
                actor_commit_database_credential.as_str(),
            ],
        ]
        .concat(),
    )?;
    let control_seed =
        read_owned_fd(host.control_signing_key, 32, "cell control signing key")?;
    let control_seed: [u8; 32] = control_seed
        .try_into()
        .map_err(|_| denied("cell control signing key must be exactly 32 bytes"))?;
    let evidence_seed =
        read_owned_fd(host.evidence_signing_key, 32, "cell evidence signing key")?;
    let evidence_seed: [u8; 32] = evidence_seed
        .try_into()
        .map_err(|_| denied("cell evidence signing key must be exactly 32 bytes"))?;

    let identity = Arc::new(CellTransportIdentity::from_pkcs8(
        config.generation.clone(),
        config.transport_public_key_ref.clone(),
        certificate_der,
        transport_key,
    )?);
    let peers = decode_peers(&config.peers)?;
    let reader = Arc::new(PostgresDistributionReader::connect(database_credential)?);
    let local_authority = reader.read_cell(
        &config.generation.environment_key,
        &config.generation.cell_key,
    )?;
    if local_authority.trust_profile == "trusted_control" {
        if authority_gateway_database_credential == DISABLED_PRIVILEGED_CREDENTIAL
            || reconciliation_database_credential == DISABLED_PRIVILEGED_CREDENTIAL
            || stem_recovery_database_credential == DISABLED_PRIVILEGED_CREDENTIAL
        {
            return Err(denied(
                "trusted-control cell requires purpose-separated privileged credentials",
            ));
        }
    } else if authority_gateway_database_credential != DISABLED_PRIVILEGED_CREDENTIAL
        || reconciliation_database_credential != DISABLED_PRIVILEGED_CREDENTIAL
        || stem_recovery_database_credential != DISABLED_PRIVILEGED_CREDENTIAL
    {
        return Err(denied(
            "standard cell must not receive privileged database credentials",
        ));
    }
    if local_authority.transport_public_key_ref != identity.transport_public_key_ref
        || local_authority.transport_key_digest != identity.transport_key_digest
    {
        return Err(denied(
            "transport identity differs from current cell enrollment authority",
        ));
    }
    let journal = Arc::new(std::sync::Mutex::new(
        EvidenceJournal::open_with_historical_replay(
            journal_directory,
            EvidenceJournalIdentity {
                environment_key: config.generation.environment_key.clone(),
                cell_key: config.generation.cell_key.clone(),
                cell_generation_key: config.generation.cell_generation_key.clone(),
                evidence_public_key_ref: local_authority.evidence_public_key_ref.clone(),
                evidence_key_digest: local_authority.evidence_key_digest.clone(),
            },
            evidence_seed,
            EvidenceJournalPolicy::default(),
            Box::new(PostgresExecutionEvidenceLedger::new(
                ledger_database_credential,
            )),
        )?,
    ));
    let listener = unsafe { TcpListener::from_raw_fd(host.listener) };
    let listener_address = listener
        .local_addr()
        .map_err(|_| unavailable("cell listener descriptor is invalid"))?;
    if local_authority.internal_endpoint != listener_address.to_string() {
        return Err(denied(
            "inherited listener differs from current cell enrollment authority",
        ));
    }
    listener
        .set_nonblocking(false)
        .map_err(|_| unavailable("cell listener blocking mode cannot be established"))?;
    let mut control = unsafe { File::from_raw_fd(host.control) };
    let observations = Arc::new(JournalHostObservationSink::new(journal));
    let evidence: Arc<dyn PeerTransportEvidenceSink> =
        Arc::new(DescriptorPeerEvidenceSink {
            observations: Arc::clone(&observations),
        });
    let peer_transport = TlsPeerRouteTransport::new(
        Arc::clone(&identity),
        Arc::clone(&reader),
        peers.clone(),
        Arc::clone(&evidence),
    )?;
    let mut orchestrator = CellOrchestrator::new(
        HostMetaAuthority::new(config.generation.clone())?,
        Box::new(peer_transport),
        observations.clone(),
    );
    orchestrator.install_actor_lifecycle_evidence_sink(observations.clone());
    orchestrator.install_actor_owner_resolver(Box::new(
        PostgresActorOwnerResolver::connect(&actor_assignment_database_credential)?,
    ))?;
    orchestrator.install_actor_state_persistence(Box::new(
        PostgresActorStateProvider::connect(
            &actor_hydration_database_credential,
            &actor_commit_database_credential,
            &actor_outcome_database_credential,
        )?,
    ));
    let signer = Ed25519CellSigner::from_seed(
        local_authority.cell_public_key_ref.clone(),
        control_seed,
    );
    let mut launcher = LauncherClient::from_owned_fd(
        unsafe { OwnedFd::from_raw_fd(host.launcher) },
        MAXIMUM_LAUNCHER_RESPONSE_BYTES,
    )?;
    let mut activation_issuer = ActivationIssuerClient::from_owned_fd(
        unsafe { OwnedFd::from_raw_fd(host.activation_issuer) },
        MAXIMUM_ISSUER_RESPONSE_BYTES,
    )?;
    let convergence_reader = PostgresConvergenceReader::connect(
        convergence_database_credential,
        config.generation.clone(),
        local_authority.slot_capacity,
    )?;
    let observation_appender =
        PostgresConvergenceObservationAppender::connect(observation_database_credential)?;
    let supply_lifecycle_authority =
        if supply_lifecycle_database_credential == DISABLED_PRIVILEGED_CREDENTIAL {
            None
        } else {
            Some(PostgresCellSupplyLifecycleReader::connect(
                supply_lifecycle_database_credential,
                config.generation.clone(),
            )?)
        };
    let mut convergence_notification = spawn_postgres_convergence_notifier(
        convergence_database_credential,
        config.generation.environment_key.clone(),
        config.generation.cell_key.clone(),
    )
    .ok();
    let stem_recovery_authority = if local_authority.trust_profile == "trusted_control" {
        Some(PostgresStemRecoveryResolver::connect(
            stem_recovery_database_credential,
        )?)
    } else {
        None
    };
    let mut reconciliation_notification = if stem_recovery_authority.is_some() {
        spawn_postgres_reconciliation_notifier(
            stem_recovery_database_credential,
            config.generation.environment_key.clone(),
        )
        .ok()
    } else {
        None
    };
    let mut reconciliation_pending = false;
    let mut reconciliation_notification_pending = false;
    let mut next_reconciliation_attempt = Instant::now();
    let mut next_reconciliation_safety_tick =
        Instant::now() + Duration::from_millis(CONVERGENCE_SAFETY_CADENCE_MS as u64);
    let mut convergence = CellHostConvergenceRuntime::new(&config.generation);
    observations.ensure_normal_capacity()?;
    publish_cell_lifecycle(
        CellGenerationLifecycle::Starting,
        &mut convergence,
        &convergence_reader,
        &observation_appender,
        &config,
        &local_authority,
        database_credential,
        authority_gateway_database_credential,
        reconciliation_database_credential,
        ledger_database_credential,
        identity.as_ref(),
        &signer,
        &mut activation_issuer,
        &mut launcher,
        Arc::clone(&observations),
        &mut orchestrator,
    )?;
    publish_cell_lifecycle(
        CellGenerationLifecycle::Ready,
        &mut convergence,
        &convergence_reader,
        &observation_appender,
        &config,
        &local_authority,
        database_credential,
        authority_gateway_database_credential,
        reconciliation_database_credential,
        ledger_database_credential,
        identity.as_ref(),
        &signer,
        &mut activation_issuer,
        &mut launcher,
        Arc::clone(&observations),
        &mut orchestrator,
    )?;
    let mut next_convergence_attempt = Instant::now();
    let mut supply_draining = false;
    let mut supply_drain_directive: Option<(String, u64)> = None;
    let mut server =
        TlsPeerServer::new(Arc::clone(&identity), Arc::clone(&reader), peers, evidence)?;
    write_control_frame(
        &mut control,
        &CellHostStatus::Ready {
            contract: CONTROL_CONTRACT.to_owned(),
            version: HOST_VERSION.to_owned(),
            cell_generation_key: config.generation.cell_generation_key.clone(),
            listener: listener_address.to_string(),
        },
    )?;

    loop {
        let mut descriptors = [
            libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: control.as_raw_fd(),
                events: libc::POLLIN | libc::POLLHUP,
                revents: 0,
            },
            libc::pollfd {
                fd: convergence_notification
                    .as_ref()
                    .map_or(-1, AsRawFd::as_raw_fd),
                events: libc::POLLIN | libc::POLLHUP,
                revents: 0,
            },
            libc::pollfd {
                fd: reconciliation_notification
                    .as_ref()
                    .map_or(-1, AsRawFd::as_raw_fd),
                events: libc::POLLIN | libc::POLLHUP,
                revents: 0,
            },
        ];
        let next_reconciliation_wake = if reconciliation_pending {
            next_reconciliation_safety_tick.min(next_reconciliation_attempt)
        } else {
            next_reconciliation_safety_tick
        };
        let next_host_wake = next_reconciliation_wake.min(next_convergence_attempt);
        let poll_timeout = next_host_wake
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(CONVERGENCE_SAFETY_CADENCE_MS as u128) as i32;
        let ready = unsafe { libc::poll(descriptors.as_mut_ptr(), 4, poll_timeout) };
        if ready < 0 {
            return Err(unavailable("cell host descriptor poll failed"));
        }
        if descriptors[1].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            let command: CellHostControl = read_control_frame(&mut control)?;
            if !valid_control_identity(&command, &config.generation.cell_generation_key) {
                return Err(denied("cell host control identity differs"));
            }
            match command {
                CellHostControl::Delegate {
                    request_key,
                    chamber_key,
                    request,
                    ..
                } => match if supply_draining {
                    Err(denied("cell is draining and rejects new delegation"))
                } else {
                    observations.ensure_normal_capacity().and_then(|()| {
                        orchestrator.delegate_to_chamber(&chamber_key, *request)
                    })
                } {
                    Ok(outcome) => write_control_frame(
                        &mut control,
                        &CellHostStatus::DelegationCompleted {
                            contract: CONTROL_CONTRACT.to_owned(),
                            version: HOST_VERSION.to_owned(),
                            request_key,
                            cell_generation_key: config
                                .generation
                                .cell_generation_key
                                .clone(),
                            outcome,
                        },
                    )?,
                    Err(error) => write_failure_status(
                        &mut control,
                        &request_key,
                        &config.generation.cell_generation_key,
                        error,
                    )?,
                },
                CellHostControl::Drain {
                    cell_generation_key,
                    directive_key,
                    directive_epoch,
                    ..
                } => {
                    if let Err(error) = require_supply_lifecycle_authority(
                        supply_lifecycle_authority.as_ref(),
                        &directive_key,
                        directive_epoch,
                        "draining",
                        CellGenerationLifecycle::Ready,
                    ) {
                        eprintln!("cadenza-cell supply drain rejected: {error}");
                        write_control_frame(
                            &mut control,
                            &CellHostStatus::LifecycleRejected {
                                contract: CONTROL_CONTRACT.to_owned(),
                                version: HOST_VERSION.to_owned(),
                                cell_generation_key,
                                directive_key,
                                directive_epoch,
                                code: format!("{:?}", error.code),
                            },
                        )?;
                        continue;
                    }
                    if supply_draining {
                        if supply_drain_directive.as_ref()
                            == Some(&(directive_key.clone(), directive_epoch))
                        {
                            write_control_frame(
                                &mut control,
                                &CellHostStatus::Draining {
                                    contract: CONTROL_CONTRACT.to_owned(),
                                    version: HOST_VERSION.to_owned(),
                                    cell_generation_key,
                                    directive_key,
                                    directive_epoch,
                                },
                            )?;
                        } else {
                            write_control_frame(
                                &mut control,
                                &CellHostStatus::LifecycleRejected {
                                    contract: CONTROL_CONTRACT.to_owned(),
                                    version: HOST_VERSION.to_owned(),
                                    cell_generation_key,
                                    directive_key,
                                    directive_epoch,
                                    code: "LifecycleInvalid".to_owned(),
                                },
                            )?;
                        }
                        continue;
                    }
                    if !convergence.is_empty() {
                        next_convergence_attempt = Instant::now();
                        write_control_frame(
                            &mut control,
                            &CellHostStatus::LifecycleRejected {
                                contract: CONTROL_CONTRACT.to_owned(),
                                version: HOST_VERSION.to_owned(),
                                cell_generation_key,
                                directive_key,
                                directive_epoch,
                                code: CELL_HOST_CUSTODY_PENDING_CODE.to_owned(),
                            },
                        )?;
                        continue;
                    }
                    publish_cell_lifecycle(
                        CellGenerationLifecycle::Draining,
                        &mut convergence,
                        &convergence_reader,
                        &observation_appender,
                        &config,
                        &local_authority,
                        database_credential,
                        authority_gateway_database_credential,
                        reconciliation_database_credential,
                        ledger_database_credential,
                        identity.as_ref(),
                        &signer,
                        &mut activation_issuer,
                        &mut launcher,
                        Arc::clone(&observations),
                        &mut orchestrator,
                    )?;
                    supply_draining = true;
                    supply_drain_directive =
                        Some((directive_key.clone(), directive_epoch));
                    write_control_frame(
                        &mut control,
                        &CellHostStatus::Draining {
                            contract: CONTROL_CONTRACT.to_owned(),
                            version: HOST_VERSION.to_owned(),
                            cell_generation_key,
                            directive_key,
                            directive_epoch,
                        },
                    )?;
                }
                CellHostControl::Stop {
                    cell_generation_key,
                    supply_directive,
                    ..
                } => {
                    if let Some(authority) = supply_lifecycle_authority.as_ref() {
                        let supplied = supply_directive.as_ref().ok_or_else(|| {
                            denied("supply-managed stop requires directive authority")
                        })?;
                        if !supply_draining {
                            return Err(denied(
                                "supply-managed cell must drain before stop",
                            ));
                        }
                        if let Err(error) = require_supply_lifecycle_authority(
                            Some(authority),
                            &supplied.directive_key,
                            supplied.directive_epoch,
                            "stopped",
                            CellGenerationLifecycle::Draining,
                        ) {
                            write_control_frame(
                                &mut control,
                                &CellHostStatus::LifecycleRejected {
                                    contract: CONTROL_CONTRACT.to_owned(),
                                    version: HOST_VERSION.to_owned(),
                                    cell_generation_key,
                                    directive_key: supplied.directive_key.clone(),
                                    directive_epoch: supplied.directive_epoch,
                                    code: format!("{:?}", error.code),
                                },
                            )?;
                            continue;
                        }
                        publish_cell_lifecycle(
                            CellGenerationLifecycle::Stopped,
                            &mut convergence,
                            &convergence_reader,
                            &observation_appender,
                            &config,
                            &local_authority,
                            database_credential,
                            authority_gateway_database_credential,
                            reconciliation_database_credential,
                            ledger_database_credential,
                            identity.as_ref(),
                            &signer,
                            &mut activation_issuer,
                            &mut launcher,
                            Arc::clone(&observations),
                            &mut orchestrator,
                        )?;
                    } else if supply_directive.is_some() {
                        return Err(denied(
                            "unmanaged cell must not receive supply directive authority",
                        ));
                    }
                    orchestrator.stop_all()?;
                    write_control_frame(
                        &mut control,
                        &CellHostStatus::Stopped {
                            contract: CONTROL_CONTRACT.to_owned(),
                            version: HOST_VERSION.to_owned(),
                            cell_generation_key,
                        },
                    )?;
                    return Ok(());
                }
            }
        }
        if descriptors[0].revents & libc::POLLIN != 0 {
            let (stream, _) = listener
                .accept()
                .map_err(|_| unavailable("cell peer accept failed"))?;
            if supply_draining {
                drop(stream);
            } else if let Err(error) = server.serve_connection(stream, &mut orchestrator)
            {
                eprintln!("cadenza-cell rejected peer connection: {error}");
            }
        }
        if descriptors[2].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            let mut notifications = [0_u8; 256];
            let mut disconnected = descriptors[2].revents & libc::POLLHUP != 0;
            if let Some(notification) = convergence_notification.as_mut() {
                loop {
                    match notification.read(&mut notifications) {
                        Ok(0) => {
                            disconnected = true;
                            break;
                        }
                        Ok(_) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            break
                        }
                        Err(_) => {
                            disconnected = true;
                            break;
                        }
                    }
                }
            }
            if disconnected {
                convergence_notification = None;
            } else {
                next_convergence_attempt = Instant::now();
            }
        }
        if descriptors[3].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            let disconnected = drain_notification(reconciliation_notification.as_mut());
            if disconnected {
                reconciliation_notification = None;
            } else {
                reconciliation_pending = true;
                reconciliation_notification_pending = true;
                next_reconciliation_attempt = Instant::now();
            }
        }
        if Instant::now() >= next_reconciliation_safety_tick {
            reconciliation_pending = true;
            next_reconciliation_attempt = Instant::now();
            next_reconciliation_safety_tick = Instant::now()
                + Duration::from_millis(CONVERGENCE_SAFETY_CADENCE_MS as u64);
        }
        if Instant::now() >= next_convergence_attempt {
            let result = if supply_draining {
                publish_cell_lifecycle(
                    CellGenerationLifecycle::Draining,
                    &mut convergence,
                    &convergence_reader,
                    &observation_appender,
                    &config,
                    &local_authority,
                    database_credential,
                    authority_gateway_database_credential,
                    reconciliation_database_credential,
                    ledger_database_credential,
                    identity.as_ref(),
                    &signer,
                    &mut activation_issuer,
                    &mut launcher,
                    Arc::clone(&observations),
                    &mut orchestrator,
                )
            } else {
                run_convergence_pass(
                    &mut convergence,
                    &convergence_reader,
                    &observation_appender,
                    &config,
                    &local_authority,
                    database_credential,
                    authority_gateway_database_credential,
                    reconciliation_database_credential,
                    ledger_database_credential,
                    identity.as_ref(),
                    &signer,
                    &mut activation_issuer,
                    &mut launcher,
                    Arc::clone(&observations),
                    &mut orchestrator,
                )
            };
            if let Err(error) = result {
                eprintln!("cadenza-cell convergence deferred: {error}");
            }
            next_convergence_attempt = Instant::now()
                + Duration::from_millis(CONVERGENCE_SAFETY_CADENCE_MS as u64);
        }
        if reconciliation_pending && Instant::now() >= next_reconciliation_attempt {
            if let Some(authority) = stem_recovery_authority.as_ref() {
                let trigger_kind = if reconciliation_notification_pending {
                    "authority_changed"
                } else {
                    "safety_tick"
                };
                match deliver_reconciliation_trigger(
                    authority,
                    &config.generation,
                    trigger_kind,
                    &mut orchestrator,
                ) {
                    Ok(true) => {
                        reconciliation_pending = false;
                        reconciliation_notification_pending = false;
                    }
                    Ok(false) => {}
                    Err(error) => {
                        eprintln!(
                            "cadenza-cell reconciliation trigger deferred: {error}"
                        );
                    }
                }
                if reconciliation_pending {
                    next_reconciliation_attempt = Instant::now()
                        + Duration::from_millis(CONVERGENCE_SAFETY_CADENCE_MS as u64);
                }
            }
        }
    }
}

fn drain_notification(notification: Option<&mut std::os::unix::net::UnixStream>) -> bool {
    let mut bytes = [0_u8; 256];
    let Some(notification) = notification else {
        return true;
    };
    loop {
        match notification.read(&mut bytes) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return false,
            Err(_) => return true,
        }
    }
}

fn require_supply_lifecycle_authority(
    reader: Option<&PostgresCellSupplyLifecycleReader>,
    directive_key: &str,
    directive_epoch: u64,
    target_disposition: &str,
    cell_lifecycle: CellGenerationLifecycle,
) -> Result<(), CellError> {
    let reader = reader.ok_or_else(|| {
        denied("cell drain requires purpose-separated supply lifecycle authority")
    })?;
    let authority = reader.read()?;
    if authority.directive_key != directive_key
        || authority.directive_epoch != directive_epoch
    {
        return Err(denied("cell supply directive identity differs"));
    }
    if authority.target_disposition != target_disposition {
        return Err(denied("cell supply target disposition differs"));
    }
    if authority.cell_lifecycle != cell_lifecycle {
        return Err(denied("cell supply generation lifecycle differs"));
    }
    Ok(())
}

fn deliver_reconciliation_trigger(
    authority: &PostgresStemRecoveryResolver,
    generation: &CellGenerationIdentity,
    trigger_kind: &str,
    orchestrator: &mut CellOrchestrator,
) -> Result<bool, CellError> {
    let resolution = authority.resolve(generation)?;
    if resolution.outcome != "owner" {
        return Ok(false);
    }
    let lease_epoch = resolution
        .lease
        .ok_or_else(|| denied("stem owner resolution omitted its exact lease"))?
        .lease_epoch;
    let trace_key = crate::execution_identity::random_execution_key("trace")?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| unavailable("system clock is outside supported range"))?;
    let now = u64::try_from(now.as_millis())
        .map_err(|_| unavailable("system clock is outside supported range"))?;
    let outcome = orchestrator.deliver_reconciliation_stem_signal(SignalRequest {
        ingress_key: trace_key.clone(),
        signal: format!("cadenza.reconciliation.{trigger_kind}"),
        context: serde_json::json!({
            "contract": "cadenza.reconciliation-trigger",
            "version": "0.1.0",
            "trigger_kind": trigger_kind,
            "wake_key": trace_key.clone(),
            "lease_epoch": lease_epoch,
        }),
        initiating_subject: RECONCILIATION_STEM_SUBJECT.to_owned(),
        runtime_principal: RECONCILIATION_RUNTIME_PRINCIPAL.to_owned(),
        trace_key: trace_key.clone(),
        creates_trace: true,
        source_graph_execution_key: None,
        source_effect_key: None,
        source_signal_emission_key: None,
        distribution_execution_key: None,
        transport_attempt_key: None,
        idempotency_key: trace_key,
        deadline_unix_ms: now + 30_000,
    })?;
    Ok(outcome.accepted)
}

#[allow(clippy::too_many_arguments)]
fn run_convergence_pass(
    runtime: &mut CellHostConvergenceRuntime,
    reader: &PostgresConvergenceReader,
    observation_appender: &PostgresConvergenceObservationAppender,
    config: &CellHostConfig,
    cell: &crate::DistributionCell,
    activation_database_parameters: &str,
    authority_gateway_database_parameters: &str,
    reconciliation_database_parameters: &str,
    ledger_database_parameters: &str,
    transport_identity: &CellTransportIdentity,
    control_signer: &Ed25519CellSigner,
    issuer: &mut ActivationIssuerClient,
    launcher: &mut LauncherClient,
    observations: Arc<JournalHostObservationSink>,
    orchestrator: &mut CellOrchestrator,
) -> Result<(), CellError> {
    for _ in 0..MAXIMUM_CONVERGENCE_EFFECTS_PER_PASS {
        observations.ensure_normal_capacity()?;
        let authority = reader.read_authority()?;
        let now_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|duration| u64::try_from(duration.as_millis()).ok())
            .ok_or_else(|| unavailable("system clock is outside supported range"))?;
        let Some(effect) = runtime.decide(&authority, now_unix_ms)? else {
            return Ok(());
        };
        runtime.execute(
            effect,
            now_unix_ms,
            ConvergenceExecutionContext {
                generation: &config.generation,
                cell,
                root_public_key: &config.convergence.root_public_key,
                runtime_components: &config.convergence.runtime_components,
                containment: &config.convergence.containment,
                capability_mounts: &config.convergence.capability_mounts,
                activation_database_parameters,
                authority_gateway_database_parameters,
                reconciliation_database_parameters,
                ledger_database_parameters,
                transport_identity,
                control_signer,
                issuer,
                launcher,
                observations: Arc::clone(&observations),
                observation_appender,
                orchestrator,
            },
        )?;
    }
    Err(unavailable(
        "convergence pass exceeded its bounded effect count",
    ))
}

#[allow(clippy::too_many_arguments)]
fn publish_cell_lifecycle(
    lifecycle: CellGenerationLifecycle,
    runtime: &mut CellHostConvergenceRuntime,
    reader: &PostgresConvergenceReader,
    observation_appender: &PostgresConvergenceObservationAppender,
    config: &CellHostConfig,
    cell: &crate::DistributionCell,
    activation_database_parameters: &str,
    authority_gateway_database_parameters: &str,
    reconciliation_database_parameters: &str,
    ledger_database_parameters: &str,
    transport_identity: &CellTransportIdentity,
    control_signer: &Ed25519CellSigner,
    issuer: &mut ActivationIssuerClient,
    launcher: &mut LauncherClient,
    observations: Arc<JournalHostObservationSink>,
    orchestrator: &mut CellOrchestrator,
) -> Result<(), CellError> {
    let authority = reader.read_authority()?;
    let (slot_capacity, projection_revision) = match authority {
        crate::ConvergenceAuthority::GenerationRequired {
            slot_capacity,
            projection_revision,
            ..
        } => (slot_capacity, projection_revision),
        crate::ConvergenceAuthority::Current(projection) => (
            projection.cell.slot_capacity,
            projection
                .cell
                .projection_revision
                .checked_add(1)
                .ok_or_else(|| unavailable("generation projection revision overflow"))?,
        ),
    };
    let effect =
        runtime.generation_effect(lifecycle, slot_capacity, projection_revision)?;
    let now_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .ok_or_else(|| unavailable("system clock is outside supported range"))?;
    runtime.execute(
        effect,
        now_unix_ms,
        ConvergenceExecutionContext {
            generation: &config.generation,
            cell,
            root_public_key: &config.convergence.root_public_key,
            runtime_components: &config.convergence.runtime_components,
            containment: &config.convergence.containment,
            capability_mounts: &config.convergence.capability_mounts,
            activation_database_parameters,
            authority_gateway_database_parameters,
            reconciliation_database_parameters,
            ledger_database_parameters,
            transport_identity,
            control_signer,
            issuer,
            launcher,
            observations,
            observation_appender,
            orchestrator,
        },
    )
}

fn valid_control_identity(command: &CellHostControl, generation_key: &str) -> bool {
    let (contract, version, command_generation) = match command {
        CellHostControl::Delegate {
            contract,
            version,
            cell_generation_key,
            ..
        }
        | CellHostControl::Drain {
            contract,
            version,
            cell_generation_key,
            ..
        }
        | CellHostControl::Stop {
            contract,
            version,
            cell_generation_key,
            ..
        } => (contract, version, cell_generation_key),
    };
    contract == CONTROL_CONTRACT
        && version == HOST_VERSION
        && command_generation == generation_key
}

fn write_failure_status(
    control: &mut File,
    request_key: &str,
    generation_key: &str,
    error: CellError,
) -> Result<(), CellError> {
    write_control_frame(
        control,
        &CellHostStatus::Failed {
            contract: CONTROL_CONTRACT.to_owned(),
            version: HOST_VERSION.to_owned(),
            request_key: request_key.to_owned(),
            cell_generation_key: generation_key.to_owned(),
            code: format!("{:?}", error.code),
            message: error.message,
        },
    )
}

fn validate_config(config: &CellHostConfig) -> Result<(), CellError> {
    if config.contract != HOST_CONTRACT
        || config.version != HOST_VERSION
        || config.peers.is_empty()
        || config.peers.len() > 256
        || config.convergence.root_public_key.algorithm != "ed25519"
        || config.convergence.root_public_key.public_key_ref.is_empty()
        || config
            .convergence
            .root_public_key
            .public_key_spki_base64
            .is_empty()
        || !valid_chamber_containment_lifetime_ms(
            config.convergence.containment.maximum_lifetime_ms,
        )
        || config.convergence.capability_mounts.len() > 256
    {
        return Err(denied("cell host config contract or bounds are invalid"));
    }
    let mut previous: Option<&str> = None;
    for peer in &config.peers {
        if previous.is_some_and(|cell_key| cell_key >= peer.cell_key.as_str()) {
            return Err(denied("cell host peers must be sorted and duplicate-free"));
        }
        previous = Some(&peer.cell_key);
    }
    Ok(())
}

fn validate_separate_database_credential(
    credential: &str,
    other: &str,
    label: &str,
) -> Result<(), CellError> {
    let shares_database_principal = credential != DISABLED_PRIVILEGED_CREDENTIAL
        && other != DISABLED_PRIVILEGED_CREDENTIAL
        && postgres::Config::from_str(credential)
            .ok()
            .and_then(|config| config.get_user().map(str::to_owned))
            == postgres::Config::from_str(other)
                .ok()
                .and_then(|config| config.get_user().map(str::to_owned));
    if credential.is_empty()
        || credential.contains('\0')
        || credential.ends_with('\n')
        || credential.ends_with('\r')
        || credential == other
        || shares_database_principal
    {
        return Err(denied(format!(
            "{label} database credential is not a separate bounded capability"
        )));
    }
    Ok(())
}

fn read_separate_database_credential(
    descriptor: RawFd,
    label: &str,
    existing: &[&str],
) -> Result<String, CellError> {
    let bytes = read_owned_fd(
        descriptor,
        MAXIMUM_DATABASE_CREDENTIAL_BYTES,
        &format!("{label} database credential"),
    )?;
    let credential = String::from_utf8(bytes)
        .map_err(|_| denied(format!("{label} database credential is not UTF-8")))?;
    for other in existing {
        validate_separate_database_credential(&credential, other, label)?;
    }
    validate_database_transport(&credential, label)?;
    Ok(credential)
}

fn validate_database_transport(parameters: &str, label: &str) -> Result<(), CellError> {
    let config = postgres::Config::from_str(parameters).map_err(|_| {
        denied(format!(
            "{label} database credential contains an invalid connection config"
        ))
    })?;
    if config.get_hosts().is_empty()
        || config.get_hosts().iter().any(|host| match host {
            postgres::config::Host::Tcp(host) => {
                !matches!(host.as_str(), "127.0.0.1" | "::1" | "localhost")
            }
            postgres::config::Host::Unix(path) => {
                path != std::path::Path::new("/run/postgresql")
                    && path != std::path::Path::new("/var/run/postgresql")
            }
        })
    {
        return Err(denied(
            "NoTls database custody is restricted to an explicit Unix socket or loopback host",
        ));
    }
    Ok(())
}

fn decode_peers(
    configs: &[CellHostPeerConfig],
) -> Result<Vec<PeerCertificate>, CellError> {
    configs
        .iter()
        .map(|peer| {
            let certificate_der = base64::engine::general_purpose::STANDARD
                .decode(&peer.certificate_der_base64)
                .map_err(|_| denied("peer certificate base64 is invalid"))?;
            if certificate_der.is_empty()
                || certificate_der.len() > MAXIMUM_CERTIFICATE_BYTES as usize
            {
                return Err(denied("peer certificate exceeds host bounds"));
            }
            PeerCertificate::from_der(
                peer.cell_key.clone(),
                peer.transport_public_key_ref.clone(),
                certificate_der,
            )
        })
        .collect()
}

fn read_owned_fd(fd: RawFd, maximum: u64, label: &str) -> Result<Vec<u8>, CellError> {
    let mut file = unsafe { File::from_raw_fd(fd) };
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable(format!("{label} descriptor read failed")))?;
    if bytes.is_empty() || bytes.len() as u64 > maximum {
        return Err(denied(format!("{label} exceeds host bounds")));
    }
    Ok(bytes)
}

fn parse_canonical<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
    label: &str,
) -> Result<T, CellError> {
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|_| denied(format!("{label} is invalid JSON")))?;
    let canonical = canonical_bytes(&value)
        .map_err(|_| denied(format!("{label} is not canonical")))?;
    if canonical != bytes {
        return Err(denied(format!("{label} is not canonical JSON")));
    }
    let decoded: T = serde_json::from_value(value)
        .map_err(|_| denied(format!("{label} contract is invalid")))?;
    let decoded_value = serde_json::to_value(&decoded)
        .map_err(|_| denied(format!("{label} contract cannot be normalized")))?;
    let decoded_canonical = canonical_bytes(&decoded_value)
        .map_err(|_| denied(format!("{label} contract cannot be canonicalized")))?;
    if decoded_canonical != bytes {
        return Err(denied(format!(
            "{label} contains unknown or non-contract fields"
        )));
    }
    Ok(decoded)
}

fn write_control_frame<T: Serialize>(
    control: &mut File,
    value: &T,
) -> Result<(), CellError> {
    write_canonical_frame(control, value, MAXIMUM_CONTROL_FRAME_BYTES, "host control")
}

fn write_canonical_frame<T: Serialize>(
    output: &mut impl Write,
    value: &T,
    maximum: usize,
    label: &str,
) -> Result<(), CellError> {
    let bytes = canonical_bytes(
        &serde_json::to_value(value)
            .map_err(|_| denied(format!("{label} is not serializable")))?,
    )
    .map_err(|_| denied(format!("{label} is not canonical")))?;
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(denied(format!("{label} exceeds frame bounds")));
    }
    let length = u32::try_from(bytes.len())
        .map_err(|_| denied(format!("{label} is too large")))?;
    output
        .write_all(&length.to_be_bytes())
        .and_then(|()| output.write_all(&bytes))
        .and_then(|()| output.flush())
        .map_err(|_| unavailable(format!("{label} write failed")))
}

fn read_control_frame<T: DeserializeOwned + Serialize>(
    control: &mut File,
) -> Result<T, CellError> {
    let mut length = [0_u8; 4];
    control
        .read_exact(&mut length)
        .map_err(|_| unavailable("host control read failed"))?;
    let length = usize::try_from(u32::from_be_bytes(length))
        .map_err(|_| denied("host control length is invalid"))?;
    if length == 0 || length > MAXIMUM_CONTROL_FRAME_BYTES {
        return Err(denied("host control frame exceeds bounds"));
    }
    let mut bytes = vec![0_u8; length];
    control
        .read_exact(&mut bytes)
        .map_err(|_| unavailable("host control frame is truncated"))?;
    parse_canonical(&bytes, "host control")
}

fn denied(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::HostAuthorityInvalid, message)
}

fn validate_ledger_database_credential(
    ledger_database_credential: &str,
    authority_database_credential: &str,
) -> Result<(), CellError> {
    validate_separate_database_credential(
        ledger_database_credential,
        authority_database_credential,
        "ledger",
    )
}

fn unavailable(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::ProviderUnavailable, message)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn host_config_requires_canonical_json_and_exact_fields() {
        let value = serde_json::to_value(test_config(vec![test_peer()])).unwrap();
        let bytes = canonical_bytes(&value).unwrap();
        let config: CellHostConfig = parse_canonical(&bytes, "host config").unwrap();
        validate_config(&config).unwrap();

        let mut noncanonical = bytes.clone();
        noncanonical.push(b'\n');
        assert!(parse_canonical::<CellHostConfig>(&noncanonical, "host config").is_err());

        let mut unknown = value;
        unknown
            .as_object_mut()
            .unwrap()
            .insert("unknown".to_owned(), json!(true));
        assert!(parse_canonical::<CellHostConfig>(
            &canonical_bytes(&unknown).unwrap(),
            "host config"
        )
        .is_err());

        let mut nested_unknown = serde_json::to_value(config).unwrap();
        nested_unknown["generation"]
            .as_object_mut()
            .unwrap()
            .insert("unknown".to_owned(), json!(true));
        assert!(parse_canonical::<CellHostConfig>(
            &canonical_bytes(&nested_unknown).unwrap(),
            "host config"
        )
        .is_err());
    }

    #[test]
    fn host_config_rejects_duplicate_or_unsorted_peer_identity() {
        let peer = test_peer();
        let config = test_config(vec![peer.clone(), peer]);

        assert!(validate_config(&config).is_err());
    }

    #[test]
    fn host_config_enforces_the_chamber_containment_lifetime_ceiling() {
        let mut config = test_config(vec![test_peer()]);
        config.convergence.containment.maximum_lifetime_ms =
            crate::MAXIMUM_CHAMBER_CONTAINMENT_LIFETIME_MS;
        validate_config(&config).unwrap();

        config.convergence.containment.maximum_lifetime_ms =
            crate::MAXIMUM_CHAMBER_CONTAINMENT_LIFETIME_MS + 1;
        assert!(validate_config(&config).is_err());

        config.convergence.containment.maximum_lifetime_ms = 0;
        assert!(validate_config(&config).is_err());
    }

    #[test]
    fn host_database_reader_rejects_remote_plaintext_transport() {
        validate_database_transport("host=/run/postgresql user=cadenza", "test").unwrap();
        validate_database_transport("host=127.0.0.1 user=cadenza", "test").unwrap();
        assert!(
            validate_database_transport("host=db.example.test user=cadenza", "test")
                .is_err()
        );
        assert!(validate_database_transport("user=cadenza", "test").is_err());
    }

    #[test]
    fn ledger_database_credential_must_be_separate_and_exactly_framed() {
        let authority = "host=/run/postgresql user=cadenza_authority";
        validate_ledger_database_credential(
            "host=/run/postgresql user=cadenza_ledger",
            authority,
        )
        .unwrap();
        assert!(validate_ledger_database_credential(authority, authority).is_err());
        assert!(validate_ledger_database_credential(
            "host=/run/postgresql user=cadenza_authority application_name=ledger",
            authority,
        )
        .is_err());
        assert!(validate_ledger_database_credential("", authority).is_err());
        assert!(validate_ledger_database_credential("ledger\n", authority).is_err());
        assert!(
            validate_ledger_database_credential("ledger\0credential", authority).is_err()
        );
    }

    fn test_peer() -> CellHostPeerConfig {
        CellHostPeerConfig {
            cell_key: "cell.local.target.1".to_owned(),
            transport_public_key_ref: "keyref://cell/target/transport".to_owned(),
            certificate_der_base64: "Y2VydA==".to_owned(),
        }
    }

    fn test_config(peers: Vec<CellHostPeerConfig>) -> CellHostConfig {
        let digest =
            |character: char| format!("sha256:{}", character.to_string().repeat(64));
        CellHostConfig {
            contract: HOST_CONTRACT.to_owned(),
            version: HOST_VERSION.to_owned(),
            generation: CellGenerationIdentity {
                environment_key: "environment.local.primary".to_owned(),
                cell_key: "cell.local.source.1".to_owned(),
                cell_generation_key: "cell-generation.local.source.0001".to_owned(),
            },
            transport_public_key_ref: "keyref://cell/source/transport".to_owned(),
            peers,
            convergence: CellHostConvergenceConfig {
                root_public_key: BootstrapKeyResolution {
                    public_key_ref: "keyref://environment/root/1".to_owned(),
                    algorithm: "ed25519".to_owned(),
                    public_key_spki_base64:
                        "MCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                            .to_owned(),
                },
                runtime_components: RuntimeComponentDigests {
                    chamber_artifact_digest: digest('1'),
                    node_artifact_digest: digest('2'),
                    core_artifact_digest: digest('3'),
                    adapter_artifact_digest: digest('4'),
                    dependency_lock_digest: digest('5'),
                },
                containment: CellHostRuntimeContainment {
                    runsc_digest: digest('6'),
                    runsc_platform: "ptrace".to_owned(),
                    rootfs_digest: digest('7'),
                    limits: crate::ContainmentLimits {
                        memory_limit_bytes: 268_435_456,
                        cpu_quota_micros: 100_000,
                        pids_limit: 64,
                        maximum_stderr_bytes: 65_536,
                        maximum_frame_bytes: 1_048_576,
                    },
                    maximum_lifetime_ms: 60_000,
                },
                capability_mounts: Vec::new(),
            },
        }
    }
}
