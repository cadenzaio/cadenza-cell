#[cfg(target_os = "linux")]
mod activation_issuer_client;
mod activation_issuer_protocol;
#[cfg(target_os = "linux")]
mod activation_issuer_service;
mod actor_assignment;
mod actor_evidence;
mod actor_persistence;
mod authority;
#[cfg(target_os = "linux")]
mod cell_host;
#[cfg(target_os = "linux")]
mod cell_host_activation;
#[cfg(target_os = "linux")]
mod cell_host_convergence;
#[cfg(target_os = "linux")]
mod cell_supply;
mod cell_supply_contracts;
mod cell_supply_provider;
mod chamber_client;
mod containment;
mod contracts;
mod convergence;
mod coordinator;
mod distribution;
mod error;
#[cfg(any(target_os = "linux", test))]
mod evidence_processor;
mod execution_evidence_provider;
mod execution_identity;
mod host_authority;
mod journal;
mod launcher;
#[cfg(target_os = "linux")]
mod launcher_client;
mod launcher_protocol;
#[cfg(target_os = "linux")]
mod launcher_service;
mod lifecycle;
mod orchestrator;
mod peer_transport;
mod postgres_authority;
mod reconciliation_provider;
mod runtime_proofs;
mod signer;

#[cfg(target_os = "linux")]
pub use activation_issuer_client::ActivationIssuerClient;
pub use activation_issuer_protocol::{
    ActivationIssueRequest, ActivationIssuerCommand, ActivationIssuerResponse,
    ActivationIssuerServiceConfig, AuthorityMountPromotionReceipt,
    AuthorityMountPromotionRequest, ACTIVATION_ISSUER_PROTOCOL_VERSION,
};
#[cfg(target_os = "linux")]
pub use activation_issuer_service::serve_activation_issuer;
pub use actor_assignment::{
    state_key_digest, ActorAssignment, ActorAssignmentOutcome,
    ActorAssignmentRelinquishRequest, ActorAssignmentRelinquishResult,
    ActorInvocationAccess, ActorInvocationRequest, ActorInvocationRoute,
    ActorInvocationRouteKind, ActorOwnerCoordinator, ActorOwnerResolutionRequest,
    ActorOwnerResolver,
};
pub use actor_evidence::{
    ActorLifecycleEvidence, ActorLifecycleEvidenceSink, DiscardActorLifecycleEvidence,
    ACTOR_LIFECYCLE_EVIDENCE_CONTRACT, ACTOR_LIFECYCLE_EVIDENCE_VERSION,
};
pub use actor_persistence::ActorStatePersistenceProvider;
pub use authority::{AuthorityGatewayProvider, CellAuthoritySession};
pub use cadenza_chamber::{
    CellGenerationIdentity, ChamberAuthorityProjection, DirectRouteGroup,
    ProjectionAcknowledgement, RouteSelection,
};
#[cfg(target_os = "linux")]
pub use cell_host::SupplyLifecycleControlAuthority;
#[cfg(target_os = "linux")]
pub use cell_host::{
    serve_cell_host, CellHostConfig, CellHostConvergenceConfig, CellHostDescriptors,
    CellHostPeerConfig,
};
#[cfg(target_os = "linux")]
pub use cell_host::{CellHostControl, CellHostStatus};
#[cfg(target_os = "linux")]
pub use cell_host_activation::{CellHostObservation, CellHostRuntimeContainment};
#[cfg(target_os = "linux")]
pub use cell_supply::{serve_cell_supply, CellSupplyDescriptors};
pub use cell_supply_contracts::{
    local_profile_digest, validate_local_profile, validate_provider_authority,
    validate_supervisor_config, CellSupplyObservation, CellSupplySigner,
    CellSupplySupervisorConfig, LocalCellSupplyProfile, LocalProfileMember,
    SupplyAttestation, SupplyCellGenerationProjection, SupplyDirectiveProjection,
    SupplyProfileAuthority, SupplyProviderAuthority, SupplyProviderGenerationObservation,
    SupplyProviderProjection, CELL_SUPPLY_OBSERVATION_TTL_MS, CELL_SUPPLY_PROTOCOL_KEY,
    CELL_SUPPLY_SAFETY_CADENCE_MS, CELL_SUPPLY_VERSION, PROFILE_FILE_NAMES,
};
pub use cell_supply_provider::{unix_time_ms, PostgresCellSupplyProvider};
pub use chamber_client::ChamberClient;
pub use containment::{
    build_source_isolated_plan, build_trusted_control_plan, profile_digest,
    source_isolated_profile_digest,
};
pub use contracts::{
    ArtifactIdentity, CellIdentity, CellLifecycleState, ContainmentLimits,
    ContainmentPlan, ContainmentPlanRequest, LinuxCapabilities, LinuxIdMapping,
    LinuxNamespace, LinuxResources, OciConfig, OciLinux, OciMount, OciProcess, OciRoot,
    OciUser, MAXIMUM_CHAMBER_CONTAINMENT_LIFETIME_MS,
};
pub use convergence::{
    convergence_projection_digest, retry_delay_ms, source_basis_digest,
    AuthoritativeResidency, CellConvergenceEngine, CellConvergenceProjection,
    CellGenerationLifecycle, CellGenerationObservation,
    CellGenerationObservationAttestation, ConvergenceAssignment, ConvergenceAuthority,
    ConvergenceCell, ConvergenceEffect, ConvergenceMember, ConvergenceRouteGroup,
    ConvergenceRouteMember, DesiredMember, InstalledRouteCatalog,
    LocalGenerationObservation, LocalMemberInventory, LocalMemberState,
    LocalResidencyObservation, LocalRuntimeInventory, MaterializationAuthority,
    ResidencyStatus, RetryDeadline, RouteInstallKind, AUTHORITY_TTL_MS,
    MAXIMUM_LOCAL_MEMBERS, MAXIMUM_PROJECTION_BYTES, MAXIMUM_ROUTE_GROUPS,
    MAXIMUM_ROUTE_MEMBERS_PER_GROUP, RENEWAL_LEAD_MS,
};
pub use coordinator::CellActivationCoordinator;
pub use distribution::{
    verify_cell_enrollment, verify_replica_member_residency, CandidatePossessionProof,
    CapabilityGrant, CellEnrollmentGrant, DistributionAuthorityReader, DistributionCell,
    EnrollmentAttestation, EnrollmentAuthority, ReplicaDistributionProjection,
    ReplicaMemberProjection, ReplicaMemberResidency, ReplicaResidencyProjection,
    ResidencyAttestation, RouteMember, RuntimeResponsibility, RuntimeSliceProjection,
    VerifiedCellEnrollmentProof, VerifiedReplicaMemberResidency,
};
pub use error::{CellError, CellFailureCode};
pub use execution_evidence_provider::{
    ExecutionEvidenceCapabilityProvider, ExecutionEvidenceLedger,
    PostgresExecutionEvidenceLedger,
};
pub use host_authority::projection_digest as host_authority_projection_digest;
pub use host_authority::{
    ChamberRecord, ChamberServiceState, HostAuthorityEvidence, HostMetaAuthority,
    RouteDecision, RouteMemberBinding, RouteRejection,
};
pub use journal::{
    CompactionCheckpoint, CompactionReplayState, CompactionSourceState,
    CustodyBatchClaim, CustodyBatchContents, CustodyBatchManifest, CustodyClaimEntry,
    CustodyCommitReceipt, CustodyEntryAuthority, EvidenceAdmission, EvidenceJournal,
    EvidenceJournalIdentity, EvidenceJournalPolicy, EvidenceRecordCandidate,
    HistoricalReplayLookup, HistoricalReplayRequest, HistoricalReplayResult,
    ProcessingAttempt,
};
pub use launcher::{LauncherPolicy, RunscInvocation};
#[cfg(target_os = "linux")]
pub use launcher_client::LauncherClient;
pub use launcher_protocol::{
    LauncherAuthorization, LauncherCommand, LauncherProcessState, LauncherProcessStatus,
    LauncherReceipt, LauncherResponse, LauncherServiceConfig, LAUNCHER_PROTOCOL_VERSION,
};
#[cfg(target_os = "linux")]
pub use launcher_service::serve_systemd_launcher;
pub use lifecycle::CellLifecycle;
pub use orchestrator::{
    CellOrchestrator, ChamberControl, DisconnectedPeerTransport,
    DistributionExecutionEvidence, DistributionExecutionEvidenceSink,
    ManagedChamberClient, PeerRouteTransport,
};
pub use peer_transport::{
    CellTransportIdentity, PeerCertificate, PeerExecutionHandler, PeerReplayLedger,
    PeerTransportEvidence, PeerTransportEvidenceSink, TlsPeerRouteTransport,
    TlsPeerServer, PEER_PROTOCOL_VERSION, PEER_TRANSPORT_PROTOCOL,
};
#[cfg(target_os = "linux")]
pub use postgres_authority::spawn_postgres_convergence_notifier;
#[cfg(target_os = "linux")]
pub use postgres_authority::spawn_postgres_reconciliation_notifier;
pub use postgres_authority::{
    CellSupplyLifecycleDirective, PostgresActivationReader, PostgresActorOwnerResolver,
    PostgresActorStateProvider, PostgresAuthorityBroker,
    PostgresCellSupplyLifecycleReader, PostgresConvergenceObservationAppender,
    PostgresConvergenceReader, PostgresDistributionReader,
    PostgresOperationalActivationIssuer, PostgresRuntimeEvidencePublisher,
    RuntimeAuthorityEvidence, RuntimeAuthorityEvidenceReceipt,
    RuntimeAuthorityEvidenceType,
};
pub use postgres_authority::{
    PostgresReconciliationControl, PostgresStemRecoveryResolver, StemRecoveryLease,
    StemRecoveryResolution,
};
pub use reconciliation_provider::{
    ReconciliationControlAuthority, ReconciliationControlProvider,
};
pub use runtime_proofs::{
    BootstrapOwnerRetirementMethod, BootstrapOwnerRetirementProof, ChamberEvidenceSource,
    RuntimeActivationProofReferences, RuntimeActivationProofs, RuntimeEvidencePublisher,
    RuntimeEvidenceReference,
};
pub use signer::Ed25519CellSigner;
