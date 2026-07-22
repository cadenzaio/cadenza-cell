use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellFailureCode {
    PlanInvalid,
    DigestInvalid,
    IdentityInvalid,
    LifecycleInvalid,
    LauncherDenied,
    LauncherProtocolInvalid,
    LauncherUnavailable,
    HostAuthorityInvalid,
    ProjectionInvalid,
    PeerProtocolInvalid,
    RouteRejected,
    ActivationIssuerDenied,
    ActivationIssuerProtocolInvalid,
    ActivationIssuerUnavailable,
    ProviderUnavailable,
    SignatureFailed,
    EvidenceIntegrityFailed,
    CustodyCapacityExceeded,
    ActorAuthorityInvalid,
    ActorAuthorityStale,
    ActorAuthorityUnavailable,
    ActorConflict,
    ActorStateInvalid,
    ActorPressureExceeded,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{code:?}: {message}")]
pub struct CellError {
    pub code: CellFailureCode,
    pub message: String,
}

impl CellError {
    pub fn new(code: CellFailureCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
