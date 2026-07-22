use std::str::FromStr;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use cadenza_chamber::canonical_bytes;
use postgres::{Client, NoTls};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};

use crate::{
    CellError, CellFailureCode, CellSupplyObservation, CellSupplySupervisorConfig,
    SupplyProviderAuthority, SupplyProviderGenerationObservation,
    SupplyProviderProjection,
};

pub struct PostgresCellSupplyProvider {
    parameters: String,
    client: Mutex<Client>,
    environment_key: String,
}

impl PostgresCellSupplyProvider {
    pub fn connect(
        parameters: &str,
        config: &CellSupplySupervisorConfig,
    ) -> Result<Self, CellError> {
        validate_database_credential(parameters)?;
        Ok(Self {
            parameters: parameters.to_owned(),
            client: Mutex::new(
                Client::connect(parameters, NoTls).map_err(provider_error)?,
            ),
            environment_key: config.environment_key.clone(),
        })
    }

    pub fn read_authority(
        &self,
        provider_key: &str,
    ) -> Result<SupplyProviderAuthority, CellError> {
        self.operation(
            "read_supply_provider_authority",
            json!({"provider_key": provider_key}),
            "SELECT cadenza_reconciliation.read_cell_supply_provider_authority($1::jsonb)",
        )
    }

    pub fn acquire_generation(
        &self,
        observation: &SupplyProviderGenerationObservation,
        public_key_digest: &str,
    ) -> Result<Value, CellError> {
        self.publish_generation(
            "acquire_supply_provider_generation",
            "SELECT cadenza_reconciliation.acquire_cell_supply_provider_generation($1::jsonb)",
            observation,
            public_key_digest,
        )
    }

    pub fn renew_generation(
        &self,
        observation: &SupplyProviderGenerationObservation,
        public_key_digest: &str,
    ) -> Result<Value, CellError> {
        self.publish_generation(
            "renew_supply_provider_generation",
            "SELECT cadenza_reconciliation.renew_cell_supply_provider_generation($1::jsonb)",
            observation,
            public_key_digest,
        )
    }

    pub fn stop_generation(
        &self,
        observation: &SupplyProviderGenerationObservation,
        public_key_digest: &str,
    ) -> Result<Value, CellError> {
        self.publish_generation(
            "stop_supply_provider_generation",
            "SELECT cadenza_reconciliation.stop_cell_supply_provider_generation($1::jsonb)",
            observation,
            public_key_digest,
        )
    }

    pub fn read_projection(
        &self,
        provider_key: &str,
        provider_generation_key: &str,
        generation_epoch: u64,
    ) -> Result<SupplyProviderProjection, CellError> {
        self.operation(
            "read_supply_provider_projection",
            json!({
                "provider_key": provider_key,
                "provider_generation_key": provider_generation_key,
                "generation_epoch": generation_epoch
            }),
            "SELECT cadenza_reconciliation.read_cell_supply_provider_projection($1::jsonb)",
        )
    }

    pub fn publish_observation(
        &self,
        observation: &CellSupplyObservation,
        public_key_digest: &str,
    ) -> Result<Value, CellError> {
        let payload = signed_payload(observation, public_key_digest)?;
        self.operation(
            "publish_supply_observation",
            payload,
            "SELECT cadenza_reconciliation.publish_cell_supply_observation($1::jsonb)",
        )
    }

    fn publish_generation(
        &self,
        operation: &str,
        query: &str,
        observation: &SupplyProviderGenerationObservation,
        public_key_digest: &str,
    ) -> Result<Value, CellError> {
        self.operation(
            operation,
            signed_payload(observation, public_key_digest)?,
            query,
        )
    }

    fn operation<T: DeserializeOwned>(
        &self,
        operation: &str,
        payload: Value,
        query: &str,
    ) -> Result<T, CellError> {
        let now = unix_time_ms()?;
        let request_key = random_operation_key("request.supply")?;
        let request = json!({
            "contract": "cadenza.reconciliation-operation-request",
            "version": "0.1.0",
            "request_key": request_key,
            "idempotency_key": random_operation_key("idempotency.supply")?,
            "operation": operation,
            "environment_key": self.environment_key,
            "deadline_unix_ms": now.saturating_add(30_000),
            "payload": payload
        });
        let value = self.call(query, &request)?;
        serde_json::from_value(value)
            .map_err(|_| invalid("cell supply provider response has an invalid shape"))
    }

    fn call(&self, query: &str, request: &Value) -> Result<Value, CellError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| unavailable("cell supply provider database lock is poisoned"))?;
        let row = match client.query_one(query, &[request]) {
            Ok(row) => row,
            Err(error) if error.as_db_error().is_none() => {
                *client =
                    Client::connect(&self.parameters, NoTls).map_err(provider_error)?;
                client
                    .query_one(query, &[request])
                    .map_err(provider_error)?
            }
            Err(error) => return Err(provider_error(error)),
        };
        Ok(row.get(0))
    }
}

fn signed_payload<T: Serialize>(
    observation: &T,
    public_key_digest: &str,
) -> Result<Value, CellError> {
    let value = serde_json::to_value(observation)
        .map_err(|_| invalid("supply observation cannot be serialized"))?;
    let canonical = canonical_bytes(&value)
        .map_err(|_| invalid("supply observation is not canonical"))?;
    let public_key_ref = value
        .get("attestation")
        .and_then(|attestation| attestation.get("public_key_ref"))
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("supply observation attestation is absent"))?;
    Ok(json!({
        "observation": value,
        "canonical_base64": base64::engine::general_purpose::STANDARD.encode(canonical),
        "verified_public_key_ref": public_key_ref,
        "verified_public_key_digest": public_key_digest,
        "verified_at_unix_ms": unix_time_ms()?
    }))
}

pub fn unix_time_ms() -> Result<u64, CellError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .ok_or_else(|| unavailable("system clock is outside supported range"))
}

fn random_operation_key(prefix: &str) -> Result<String, CellError> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random)
        .map_err(|_| unavailable("cell supply operation entropy is unavailable"))?;
    Ok(format!("{prefix}.{}", hex::encode(random)))
}

fn validate_database_credential(parameters: &str) -> Result<(), CellError> {
    if parameters.is_empty()
        || parameters.contains('\0')
        || parameters.ends_with(['\n', '\r'])
    {
        return Err(invalid(
            "cell supply provider database credential is invalid",
        ));
    }
    let config = postgres::Config::from_str(parameters)
        .map_err(|_| invalid("cell supply provider database credential is invalid"))?;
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
        return Err(invalid(
            "NoTls supply database custody requires an explicit Unix socket or loopback host",
        ));
    }
    Ok(())
}

fn provider_error(error: postgres::Error) -> CellError {
    let code = provider_failure_code(
        error
            .as_db_error()
            .map(|database_error| database_error.code().code()),
    );
    CellError::new(
        code,
        format!("cell supply provider database operation failed: {error}"),
    )
}

fn provider_failure_code(sql_state: Option<&str>) -> CellFailureCode {
    match sql_state {
        None => CellFailureCode::ProviderUnavailable,
        Some(code)
            if code.starts_with("08")
                || code.starts_with("28")
                || matches!(code, "57P01" | "57P02" | "57P03") =>
        {
            CellFailureCode::ProviderUnavailable
        }
        Some(_) => CellFailureCode::HostAuthorityInvalid,
    }
}

fn unavailable(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::ProviderUnavailable, message)
}

fn invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::HostAuthorityInvalid, message)
}

#[cfg(test)]
mod tests {
    use super::provider_failure_code;
    use crate::CellFailureCode;

    #[test]
    fn database_availability_and_authorization_outages_remain_retryable() {
        for code in [None, Some("08006"), Some("28000"), Some("57P03")] {
            assert_eq!(
                provider_failure_code(code),
                CellFailureCode::ProviderUnavailable
            );
        }
        assert_eq!(
            provider_failure_code(Some("P0001")),
            CellFailureCode::HostAuthorityInvalid
        );
        assert_eq!(
            provider_failure_code(Some("23514")),
            CellFailureCode::HostAuthorityInvalid
        );
    }
}
