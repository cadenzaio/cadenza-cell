use cadenza_chamber::{BootstrapKeyResolution, OperationalActivationGrant};
use serde::{Deserialize, Serialize};

pub const ACTIVATION_ISSUER_PROTOCOL_VERSION: &str = "0.2.0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivationIssueRequest {
    pub request_key: String,
    pub environment_key: String,
    pub cell_key: String,
    pub cell_generation_key: String,
    pub replica_key: String,
    pub assignment_epoch: u64,
    pub slice_key: String,
    pub deadline_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityMountPromotionRequest {
    pub request_key: String,
    pub environment_key: String,
    pub cell_key: String,
    pub cell_generation_key: String,
    pub replica_key: String,
    pub assignment_epoch: u64,
    pub slice_key: String,
    pub member_chamber_key: String,
    pub image_digest: String,
    pub image_epoch: u64,
    pub capability_mount_key: String,
    pub residency_digest: String,
    pub deadline_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityMountPromotionReceipt {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub capability_mount_key: String,
    pub cell_key: String,
    pub cell_generation_key: String,
    pub replica_key: String,
    pub assignment_epoch: u64,
    pub slice_key: String,
    pub member_chamber_key: String,
    pub image_digest: String,
    pub image_epoch: u64,
    pub authority_revision: u64,
    pub promotion_evidence_key: Option<String>,
    pub promotion_evidence_digest: Option<String>,
    pub transitioned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", content = "payload", rename_all = "snake_case")]
pub enum ActivationIssuerCommand {
    Issue(ActivationIssueRequest),
    PromoteAuthorityMount(AuthorityMountPromotionRequest),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "response", content = "payload", rename_all = "snake_case")]
pub enum ActivationIssuerResponse {
    Issued {
        request_key: String,
        grant: Box<OperationalActivationGrant>,
        issuer_public_key: BootstrapKeyResolution,
    },
    AuthorityMountPromoted {
        request_key: String,
        receipt: Box<AuthorityMountPromotionReceipt>,
    },
    Failure {
        request_key: String,
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivationIssuerServiceConfig {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub issuer_key_id: String,
    pub issuer_public_key_digest: String,
    pub issuer_public_key: BootstrapKeyResolution,
    pub service_uid: u32,
    pub allowed_cell_uid: u32,
    pub maximum_request_bytes: usize,
    pub maximum_active_sessions: usize,
}
