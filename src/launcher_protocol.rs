#[cfg(target_os = "linux")]
use base64::Engine;
#[cfg(target_os = "linux")]
use cadenza_chamber::canonical_bytes;
use cadenza_chamber::BootstrapKeyResolution;
#[cfg(target_os = "linux")]
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::ContainmentPlan;
#[cfg(target_os = "linux")]
use crate::{CellError, CellFailureCode};

pub const LAUNCHER_PROTOCOL_VERSION: &str = "0.1.0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LauncherAuthorization {
    pub contract: String,
    pub version: String,
    pub cell_public_key_ref: String,
    pub custody_deadline_unix_ms: u64,
    pub plan: ContainmentPlan,
    pub signature_algorithm: String,
    pub signature_base64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "command",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum LauncherCommand {
    Launch {
        request_id: String,
        authorization: Box<LauncherAuthorization>,
    },
    Status {
        request_id: String,
        launch_handle: String,
    },
    Stop {
        request_id: String,
        launch_handle: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "response",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum LauncherResponse {
    Launched {
        request_id: String,
        receipt: LauncherReceipt,
    },
    Status {
        request_id: String,
        status: LauncherProcessStatus,
    },
    Stopped {
        request_id: String,
        status: LauncherProcessStatus,
    },
    Failure {
        request_id: String,
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LauncherReceipt {
    pub contract: String,
    pub version: String,
    pub launch_handle: String,
    pub bundle_id: String,
    pub activation_nonce: String,
    pub observed_runsc_digest: String,
    pub observed_rootfs_digest: String,
    pub launched_at_unix_ms: u64,
    pub custody_deadline_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LauncherProcessStatus {
    pub launch_handle: String,
    pub state: LauncherProcessState,
    pub exit_code: Option<i32>,
    pub stderr_base64: String,
    pub stderr_truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LauncherProcessState {
    Running,
    Exited,
    Cancelled,
    DeadlineExceeded,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LauncherServiceConfig {
    pub contract: String,
    pub version: String,
    pub cell_uid: u32,
    pub cell_gid: u32,
    pub cell_public_key: BootstrapKeyResolution,
    pub maximum_request_bytes: usize,
    pub maximum_active_chambers: usize,
    pub maximum_custody_ms: u64,
}

#[cfg(target_os = "linux")]
pub(crate) fn verify_authorization(
    config: &LauncherServiceConfig,
    authorization: &LauncherAuthorization,
    now_unix_ms: u64,
) -> Result<(), CellError> {
    validate_service_config(config)?;
    if authorization.contract != "cadenza.launcher-authorization"
        || authorization.version != LAUNCHER_PROTOCOL_VERSION
        || authorization.signature_algorithm != "ed25519"
        || authorization.cell_public_key_ref != config.cell_public_key.public_key_ref
        || authorization.custody_deadline_unix_ms <= now_unix_ms
        || authorization.custody_deadline_unix_ms - now_unix_ms
            > config.maximum_custody_ms
        || authorization.custody_deadline_unix_ms
            > authorization.plan.measurement.expires_at_unix_ms
        || authorization.plan.measurement.expires_at_unix_ms <= now_unix_ms
        || authorization.plan.measurement.expires_at_unix_ms - now_unix_ms
            > config.maximum_custody_ms
        || authorization.plan.measurement.issued_at_unix_ms > now_unix_ms
    {
        return Err(denied(
            "launcher authorization is outside configured bounds",
        ));
    }
    let value = serde_json::json!({
        "contract": authorization.contract,
        "version": authorization.version,
        "cell_public_key_ref": authorization.cell_public_key_ref,
        "custody_deadline_unix_ms": authorization.custody_deadline_unix_ms,
        "plan": authorization.plan,
    });
    let bytes = canonical_bytes(&value).map_err(|error| {
        CellError::new(
            CellFailureCode::LauncherProtocolInvalid,
            format!("launcher authorization is not canonical: {error}"),
        )
    })?;
    let public_spki = base64::engine::general_purpose::STANDARD
        .decode(&config.cell_public_key.public_key_spki_base64)
        .map_err(|_| denied("launcher cell public key is invalid"))?;
    const ED25519_SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let raw_public: [u8; 32] = public_spki
        .strip_prefix(&ED25519_SPKI_PREFIX)
        .and_then(|value| value.try_into().ok())
        .ok_or_else(|| denied("launcher cell public key is invalid"))?;
    let verifying_key = VerifyingKey::from_bytes(&raw_public)
        .map_err(|_| denied("launcher cell public key is invalid"))?;
    let encoded_signature = authorization
        .signature_base64
        .strip_prefix("base64:")
        .ok_or_else(|| denied("launcher authorization signature is invalid"))?;
    let signature_bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded_signature)
        .map_err(|_| denied("launcher authorization signature is invalid"))?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| denied("launcher authorization signature is invalid"))?;
    verifying_key
        .verify(&bytes, &signature)
        .map_err(|_| denied("launcher authorization signature is invalid"))
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_service_config(
    config: &LauncherServiceConfig,
) -> Result<(), CellError> {
    if config.contract != "cadenza.launcher-service-config"
        || config.version != LAUNCHER_PROTOCOL_VERSION
        || config.cell_uid == 0
        || config.cell_gid == 0
        || config.cell_public_key.algorithm != "ed25519"
        || config.cell_public_key.public_key_ref.trim().is_empty()
        || config
            .cell_public_key
            .public_key_spki_base64
            .trim()
            .is_empty()
        || config.maximum_request_bytes == 0
        || config.maximum_request_bytes > 16 * 1024 * 1024
        || config.maximum_active_chambers == 0
        || config.maximum_active_chambers > 256
        || config.maximum_custody_ms == 0
        || config.maximum_custody_ms > crate::MAXIMUM_CHAMBER_CONTAINMENT_LIFETIME_MS
    {
        return Err(denied("launcher service configuration is invalid"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn denied(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::LauncherDenied, message)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn launcher_config_enforces_the_chamber_custody_ceiling() {
        let mut config = LauncherServiceConfig {
            contract: "cadenza.launcher-service-config".to_owned(),
            version: LAUNCHER_PROTOCOL_VERSION.to_owned(),
            cell_uid: 501,
            cell_gid: 988,
            cell_public_key: BootstrapKeyResolution {
                public_key_ref: "keyref://cell/test/control".to_owned(),
                algorithm: "ed25519".to_owned(),
                public_key_spki_base64: "base64:test".to_owned(),
            },
            maximum_request_bytes: 1_048_576,
            maximum_active_chambers: 8,
            maximum_custody_ms: crate::MAXIMUM_CHAMBER_CONTAINMENT_LIFETIME_MS,
        };
        validate_service_config(&config).unwrap();

        config.maximum_custody_ms = crate::MAXIMUM_CHAMBER_CONTAINMENT_LIFETIME_MS + 1;
        assert!(validate_service_config(&config).is_err());
    }
}
