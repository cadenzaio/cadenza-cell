use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use cadenza_chamber::{BootstrapKeyResolution, CapabilityMount, RuntimeComponentDigests};

use crate::cell_host_activation::{
    prepare_convergence_member, JournalHostObservationSink, PreparedMemberActivation,
};
use crate::{
    ActivationIssueRequest, ActivationIssuerClient, AuthorityMountPromotionRequest,
    CellConvergenceEngine, CellError, CellGenerationIdentity, CellGenerationObservation,
    CellGenerationObservationAttestation, CellHostRuntimeContainment, CellOrchestrator,
    CellTransportIdentity, ConvergenceAuthority, ConvergenceEffect, DistributionCell,
    Ed25519CellSigner, InstalledRouteCatalog, LauncherClient, LocalGenerationObservation,
    LocalMemberInventory, LocalMemberState, LocalResidencyObservation,
    LocalRuntimeInventory, PostgresConvergenceObservationAppender,
    ReplicaMemberResidency, ResidencyAttestation, ResidencyStatus,
};

struct IssuedActivation {
    grant: cadenza_chamber::OperationalActivationGrant,
    issuer_public_key: BootstrapKeyResolution,
}

pub(crate) struct CellHostConvergenceRuntime {
    inventory: LocalRuntimeInventory,
    pending_activation_requests: BTreeMap<String, ActivationIssueRequest>,
    grants: BTreeMap<String, IssuedActivation>,
    prepared: BTreeMap<String, PreparedMemberActivation>,
}

pub(crate) struct ConvergenceExecutionContext<'a> {
    pub generation: &'a CellGenerationIdentity,
    pub cell: &'a DistributionCell,
    pub root_public_key: &'a BootstrapKeyResolution,
    pub runtime_components: &'a RuntimeComponentDigests,
    pub containment: &'a CellHostRuntimeContainment,
    pub capability_mounts: &'a [CapabilityMount],
    pub activation_database_parameters: &'a str,
    pub authority_gateway_database_parameters: &'a str,
    pub reconciliation_database_parameters: &'a str,
    pub ledger_database_parameters: &'a str,
    pub transport_identity: &'a CellTransportIdentity,
    pub control_signer: &'a Ed25519CellSigner,
    pub issuer: &'a mut ActivationIssuerClient,
    pub launcher: &'a mut LauncherClient,
    pub observations: Arc<JournalHostObservationSink>,
    pub observation_appender: &'a PostgresConvergenceObservationAppender,
    pub orchestrator: &'a mut CellOrchestrator,
}

impl CellHostConvergenceRuntime {
    pub(crate) fn new(generation: &CellGenerationIdentity) -> Self {
        Self {
            inventory: LocalRuntimeInventory {
                environment_key: generation.environment_key.clone(),
                cell_key: generation.cell_key.clone(),
                cell_generation_key: generation.cell_generation_key.clone(),
                last_authority_revision: None,
                generation_observation: None,
                members: Vec::new(),
                installed_routes: None,
            },
            pending_activation_requests: BTreeMap::new(),
            grants: BTreeMap::new(),
            prepared: BTreeMap::new(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.inventory.members.is_empty()
            && self.pending_activation_requests.is_empty()
            && self.grants.is_empty()
            && self.prepared.is_empty()
            && self
                .inventory
                .installed_routes
                .as_ref()
                .is_none_or(|routes| routes.routed_members.is_empty())
    }

    pub(crate) fn generation_effect(
        &self,
        lifecycle: crate::CellGenerationLifecycle,
        slot_capacity: u64,
        projection_revision: u64,
    ) -> Result<ConvergenceEffect, CellError> {
        if !self.is_empty() {
            return Err(invalid(
                "cell generation lifecycle transition requires empty local custody",
            ));
        }
        let route_catalog_digest = self
            .inventory
            .installed_routes
            .as_ref()
            .map(|routes| routes.exact_digest.clone())
            .unwrap_or_else(|| {
                cadenza_chamber::canonical_sha256(&serde_json::json!([]))
                    .expect("empty route catalog is canonical")
            });
        Ok(ConvergenceEffect::PublishGeneration {
            lifecycle,
            occupied_slot_count: 0,
            available_slot_count: slot_capacity,
            projection_revision,
            route_catalog_digest,
        })
    }

    pub(crate) fn decide(
        &mut self,
        authority: &ConvergenceAuthority,
        now_unix_ms: u64,
    ) -> Result<Option<ConvergenceEffect>, CellError> {
        let effect =
            CellConvergenceEngine.decide(authority, &self.inventory, now_unix_ms)?;
        if let ConvergenceAuthority::Current(projection) = authority {
            self.inventory.last_authority_revision = Some(projection.authority_revision);
        }
        Ok(effect)
    }

    pub(crate) fn execute(
        &mut self,
        effect: ConvergenceEffect,
        now_unix_ms: u64,
        context: ConvergenceExecutionContext<'_>,
    ) -> Result<(), CellError> {
        match effect {
            ConvergenceEffect::PublishGeneration {
                lifecycle,
                occupied_slot_count,
                available_slot_count,
                projection_revision,
                route_catalog_digest,
            } => {
                let observation = context
                    .transport_identity
                    .sign_cell_generation_observation(CellGenerationObservation {
                        contract: "cadenza.cell-generation-observation".to_owned(),
                        version: "0.1.0".to_owned(),
                        environment_key: context.generation.environment_key.clone(),
                        cell_key: context.generation.cell_key.clone(),
                        cell_generation_key: context
                            .generation
                            .cell_generation_key
                            .clone(),
                        lifecycle: lifecycle.clone(),
                        observed_at_unix_ms: now_unix_ms,
                        expires_at_unix_ms: now_unix_ms
                            .checked_add(60_000)
                            .ok_or_else(|| invalid("generation expiry exceeds u64"))?,
                        occupied_slot_count,
                        available_slot_count,
                        projection_revision,
                        projection_digest: route_catalog_digest.clone(),
                        transport_key_digest: context
                            .transport_identity
                            .transport_key_digest
                            .clone(),
                        observation_digest: String::new(),
                        attestation: CellGenerationObservationAttestation {
                            transport_public_key_ref: context
                                .transport_identity
                                .transport_public_key_ref
                                .clone(),
                            algorithm: "ed25519".to_owned(),
                            signature: String::new(),
                        },
                    })?;
                context
                    .observation_appender
                    .append_generation(&observation)?;
                self.inventory.generation_observation =
                    Some(LocalGenerationObservation {
                        lifecycle,
                        occupied_slot_count,
                        available_slot_count,
                        projection_revision,
                        route_catalog_digest,
                        expires_at_unix_ms: observation.expires_at_unix_ms,
                    });
            }
            ConvergenceEffect::RequestActivationGrant { member } => {
                let basis_key = activation_request_basis_key(&member)?;
                let local = self.ensure_member(&member);
                if local.state != LocalMemberState::GrantPending
                    || local.chamber_key.is_some()
                    || local.activation_grant_key.is_some()
                {
                    return Err(invalid(
                        "activation request requires pending local custody",
                    ));
                }
                if self
                    .pending_activation_requests
                    .get(&basis_key)
                    .is_some_and(|request| request.deadline_unix_ms <= now_unix_ms)
                {
                    self.pending_activation_requests.remove(&basis_key);
                }
                let request = self
                    .pending_activation_requests
                    .entry(basis_key.clone())
                    .or_insert_with(|| ActivationIssueRequest {
                        request_key: format!("{basis_key}.{now_unix_ms}"),
                        environment_key: context.generation.environment_key.clone(),
                        cell_key: context.generation.cell_key.clone(),
                        cell_generation_key: context
                            .generation
                            .cell_generation_key
                            .clone(),
                        replica_key: member.replica_key.clone(),
                        assignment_epoch: member.assignment_epoch,
                        slice_key: member.slice_key.clone(),
                        deadline_unix_ms: now_unix_ms.saturating_add(240_000),
                    })
                    .clone();
                if request.deadline_unix_ms == u64::MAX {
                    return Err(invalid("activation deadline exceeds u64"));
                }
                let (grant, issuer_public_key) = context.issuer.issue(request)?;
                self.pending_activation_requests.remove(&basis_key);
                let grant_key = grant.grant_key.clone();
                self.grants.insert(
                    grant_key.clone(),
                    IssuedActivation {
                        grant,
                        issuer_public_key,
                    },
                );
                let local = self.ensure_member(&member);
                local.activation_grant_key = Some(grant_key);
            }
            ConvergenceEffect::PrepareMember {
                member,
                activation_grant_key,
            } => {
                if self
                    .grants
                    .get(&activation_grant_key)
                    .is_some_and(|issued| issued.grant.expires_at_unix_ms <= now_unix_ms)
                {
                    self.grants.remove(&activation_grant_key);
                    reset_member_for_activation(self.ensure_member(&member));
                    return Ok(());
                }
                let issued = self
                    .grants
                    .get(&activation_grant_key)
                    .ok_or_else(|| invalid("prepared member omitted its issued grant"))?;
                let prepared = prepare_convergence_member(
                    &member,
                    issued.grant.clone(),
                    issued.issuer_public_key.clone(),
                    context.generation,
                    context.cell,
                    context.root_public_key,
                    context.runtime_components,
                    context.containment,
                    context.capability_mounts,
                    context.activation_database_parameters,
                    context.transport_identity,
                    context.control_signer,
                    context.launcher,
                    Arc::clone(&context.observations),
                )?;
                let residency = prepared.materializing_residency();
                let chamber_key = residency.member_chamber_key.clone();
                let image_digest = residency.image_digest.clone();
                let image_epoch = residency.image_epoch;
                if self
                    .prepared
                    .insert(chamber_key.clone(), prepared)
                    .is_some()
                {
                    return Err(invalid("prepared chamber identity is already retained"));
                }
                let local = self.ensure_member(&member);
                local.state = LocalMemberState::Materializing;
                local.chamber_key = Some(chamber_key);
                local.image_digest = Some(image_digest);
                local.image_epoch = Some(image_epoch);
            }
            ConvergenceEffect::ActivateMember {
                member,
                chamber_key,
                activation_grant_key,
            } => {
                let prepared = self.prepared.remove(&chamber_key).ok_or_else(|| {
                    invalid("activation omitted prepared chamber custody")
                })?;
                let (record, control, residency) = match prepared.activate(
                    context.activation_database_parameters,
                    context.authority_gateway_database_parameters,
                    context.reconciliation_database_parameters,
                    context.ledger_database_parameters,
                    context.transport_identity,
                ) {
                    Ok(activated) => activated,
                    Err(error) => {
                        self.grants.remove(&activation_grant_key);
                        reset_member_for_activation(self.ensure_member(&member));
                        return Err(error);
                    }
                };
                context
                    .orchestrator
                    .register_ready_unprojected(record, control)?;
                self.grants.remove(&activation_grant_key);
                let local = self.ensure_member(&member);
                local.state = LocalMemberState::Ready;
                local.image_digest = Some(residency.image_digest);
                local.image_epoch = Some(residency.image_epoch);
            }
            ConvergenceEffect::ApplyMemberProjection {
                member,
                chamber_key: _,
            } => {
                context.orchestrator.apply_required_projections()?;
                self.ensure_member(&member).projection_acknowledged = true;
            }
            ConvergenceEffect::PublishResidency {
                replica_key,
                unit_key,
                unit_definition_revision,
                assignment_epoch,
                slice_key,
                status,
                chamber_key,
                image_digest,
                image_epoch,
            } => {
                let observation = context
                    .transport_identity
                    .sign_replica_member_residency(ReplicaMemberResidency {
                        contract: "cadenza.replica-member-residency".to_owned(),
                        version: "0.1.0".to_owned(),
                        environment_key: context.generation.environment_key.clone(),
                        unit_key,
                        replica_key: replica_key.clone(),
                        unit_definition_revision,
                        assignment_epoch,
                        cell_key: context.generation.cell_key.clone(),
                        cell_generation_key: context
                            .generation
                            .cell_generation_key
                            .clone(),
                        slice_key: slice_key.clone(),
                        member_chamber_key: chamber_key,
                        image_digest,
                        image_epoch,
                        status: residency_status(status).to_owned(),
                        observed_at_unix_ms: now_unix_ms,
                        expires_at_unix_ms: now_unix_ms
                            .checked_add(60_000)
                            .ok_or_else(|| invalid("residency expiry exceeds u64"))?,
                        residency_digest: String::new(),
                        attestation: ResidencyAttestation {
                            transport_public_key_ref: context
                                .transport_identity
                                .transport_public_key_ref
                                .clone(),
                            algorithm: "ed25519".to_owned(),
                            signature: String::new(),
                        },
                    })?;
                context
                    .observation_appender
                    .append_residency(&observation)?;
                if status == ResidencyStatus::Ready
                    && observation.unit_key == "unit.meta.reconciliation-stem.v0"
                    && observation.replica_key == "replica.meta.reconciliation-stem.0001"
                    && observation.slice_key == "slice.authority-access.v0"
                {
                    promote_authority_mount(
                        context.issuer,
                        context.capability_mounts,
                        &observation,
                        now_unix_ms,
                    )?;
                }
                let local = self
                    .inventory
                    .members
                    .iter_mut()
                    .find(|local| {
                        local.replica_key == replica_key
                            && local.assignment_epoch == assignment_epoch
                            && local.slice_key == slice_key
                    })
                    .ok_or_else(|| {
                        invalid("published residency omitted local custody")
                    })?;
                local.residency = Some(LocalResidencyObservation {
                    status,
                    expires_at_unix_ms: observation.expires_at_unix_ms,
                });
                if status == ResidencyStatus::Stopped {
                    local.chamber_key = None;
                    local.image_digest = None;
                    local.image_epoch = None;
                    local.activation_grant_key = None;
                    local.projection_acknowledged = false;
                }
            }
            ConvergenceEffect::InstallRouteCatalog {
                kind,
                route_epoch,
                membership_digest,
                exact_digest,
                groups,
            } => {
                let routed_members = groups
                    .iter()
                    .flat_map(|group| group.members.iter())
                    .map(|member| {
                        (
                            member.replica_key.clone(),
                            member.assignment_epoch,
                            member.slice_key.clone(),
                        )
                    })
                    .collect::<BTreeSet<_>>();
                context.orchestrator.install_convergence_routes(
                    kind,
                    route_epoch,
                    groups,
                )?;
                self.inventory.installed_routes = Some(InstalledRouteCatalog {
                    route_epoch,
                    membership_digest,
                    exact_digest,
                    routed_members,
                });
            }
            ConvergenceEffect::DrainMember { chamber_key } => {
                context.orchestrator.drain_chamber(&chamber_key)?;
                self.member_by_chamber_mut(&chamber_key)?.state =
                    LocalMemberState::Draining;
            }
            ConvergenceEffect::StopMember { chamber_key } => {
                context.orchestrator.stop_chamber(&chamber_key)?;
                self.member_by_chamber_mut(&chamber_key)?.state =
                    LocalMemberState::Stopped;
            }
            ConvergenceEffect::CancelPendingActivation {
                replica_key,
                assignment_epoch,
                slice_key,
            } => {
                let index =
                    self.member_index(&replica_key, assignment_epoch, &slice_key)?;
                let member = &self.inventory.members[index];
                if member.state != LocalMemberState::GrantPending
                    || member.chamber_key.is_some()
                {
                    return Err(invalid(
                        "pending activation cancellation custody differs",
                    ));
                }
                let basis_key = local_activation_request_basis_key(member)?;
                let grant_key = member.activation_grant_key.clone();
                if grant_key
                    .as_ref()
                    .is_some_and(|grant_key| !self.grants.contains_key(grant_key))
                {
                    return Err(invalid(
                        "pending activation cancellation omitted its issued grant",
                    ));
                }
                self.pending_activation_requests.remove(&basis_key);
                if let Some(grant_key) = grant_key {
                    self.grants.remove(&grant_key);
                }
                self.inventory.members.remove(index);
            }
            ConvergenceEffect::CancelPreparedActivation {
                replica_key,
                assignment_epoch,
                slice_key,
                chamber_key,
            } => {
                let index =
                    self.member_index(&replica_key, assignment_epoch, &slice_key)?;
                let member = &self.inventory.members[index];
                if member.state != LocalMemberState::Materializing
                    || member.chamber_key.as_deref() != Some(chamber_key.as_str())
                {
                    return Err(invalid(
                        "prepared activation cancellation custody differs",
                    ));
                }
                let basis_key = local_activation_request_basis_key(member)?;
                let grant_key = member
                    .activation_grant_key
                    .clone()
                    .ok_or_else(|| invalid("prepared activation omitted its grant"))?;
                if !self.grants.contains_key(&grant_key) {
                    return Err(invalid(
                        "prepared activation cancellation omitted its issued grant",
                    ));
                }
                self.prepared
                    .get_mut(&chamber_key)
                    .ok_or_else(|| {
                        invalid("prepared activation cancellation omitted custody")
                    })?
                    .cancel()?;
                self.prepared.remove(&chamber_key);
                self.pending_activation_requests.remove(&basis_key);
                self.grants.remove(&grant_key);
                self.inventory.members.remove(index);
            }
            ConvergenceEffect::ForgetStoppedMember {
                replica_key,
                assignment_epoch,
                slice_key,
            } => {
                let index =
                    self.member_index(&replica_key, assignment_epoch, &slice_key)?;
                let member = &self.inventory.members[index];
                let routed =
                    self.inventory
                        .installed_routes
                        .as_ref()
                        .is_some_and(|routes| {
                            routes.routed_members.contains(&(
                                replica_key.clone(),
                                assignment_epoch,
                                slice_key.clone(),
                            ))
                        });
                if member.state != LocalMemberState::Stopped
                    || member.chamber_key.is_some()
                    || member.activation_grant_key.is_some()
                    || member.residency.as_ref().map(|value| value.status)
                        != Some(ResidencyStatus::Stopped)
                    || routed
                {
                    return Err(invalid("stopped member still retains local custody"));
                }
                let basis_key = local_activation_request_basis_key(member)?;
                if self.pending_activation_requests.contains_key(&basis_key) {
                    return Err(invalid("stopped member retains an activation request"));
                }
                self.inventory.members.remove(index);
            }
        }
        Ok(())
    }

    fn ensure_member(
        &mut self,
        member: &crate::DesiredMember,
    ) -> &mut LocalMemberInventory {
        let index = self.inventory.members.iter().position(|local| {
            local.replica_key == member.replica_key
                && local.assignment_epoch == member.assignment_epoch
                && local.slice_key == member.slice_key
        });
        if let Some(index) = index {
            return &mut self.inventory.members[index];
        }
        self.inventory.members.push(LocalMemberInventory {
            replica_key: member.replica_key.clone(),
            unit_key: member.unit_key.clone(),
            unit_definition_revision: member.unit_definition_revision,
            assignment_epoch: member.assignment_epoch,
            slice_key: member.slice_key.clone(),
            slot_cost: member.slot_cost,
            source_basis_digest: member.source_basis_digest.clone(),
            state: LocalMemberState::GrantPending,
            chamber_key: None,
            image_digest: None,
            image_epoch: None,
            activation_grant_key: None,
            projection_acknowledged: false,
            residency: None,
        });
        self.inventory
            .members
            .last_mut()
            .expect("member was inserted")
    }

    fn member_by_chamber_mut(
        &mut self,
        chamber_key: &str,
    ) -> Result<&mut LocalMemberInventory, CellError> {
        self.inventory
            .members
            .iter_mut()
            .find(|member| member.chamber_key.as_deref() == Some(chamber_key))
            .ok_or_else(|| invalid("chamber effect omitted local member custody"))
    }

    fn member_index(
        &self,
        replica_key: &str,
        assignment_epoch: u64,
        slice_key: &str,
    ) -> Result<usize, CellError> {
        self.inventory
            .members
            .iter()
            .position(|member| {
                member.replica_key == replica_key
                    && member.assignment_epoch == assignment_epoch
                    && member.slice_key == slice_key
            })
            .ok_or_else(|| invalid("convergence effect omitted local member custody"))
    }
}

fn promote_authority_mount(
    issuer: &mut ActivationIssuerClient,
    capability_mounts: &[CapabilityMount],
    observation: &ReplicaMemberResidency,
    now_unix_ms: u64,
) -> Result<(), CellError> {
    let mount = capability_mounts
        .iter()
        .find(|mount| mount.capability_key == "authority_access" && mount.mode == "admin")
        .ok_or_else(|| invalid("authority support omitted its authority mount"))?;
    let suffix = observation
        .residency_digest
        .strip_prefix("sha256:")
        .filter(|value| value.len() == 64)
        .ok_or_else(|| invalid("authority residency digest is invalid"))?;
    let deadline_unix_ms = now_unix_ms
        .checked_add(240_000)
        .ok_or_else(|| invalid("authority promotion deadline exceeds u64"))?;
    let receipt = issuer.promote_authority_mount(AuthorityMountPromotionRequest {
        request_key: format!("authority-mount-promotion.{suffix}"),
        environment_key: observation.environment_key.clone(),
        cell_key: observation.cell_key.clone(),
        cell_generation_key: observation.cell_generation_key.clone(),
        replica_key: observation.replica_key.clone(),
        assignment_epoch: observation.assignment_epoch,
        slice_key: observation.slice_key.clone(),
        member_chamber_key: observation.member_chamber_key.clone(),
        image_digest: observation.image_digest.clone(),
        image_epoch: observation.image_epoch,
        capability_mount_key: mount.mount_ref.clone(),
        residency_digest: observation.residency_digest.clone(),
        deadline_unix_ms,
    })?;
    if receipt.contract != "cadenza.authority-mount-promotion-receipt"
        || receipt.version != "0.1.0"
        || receipt.environment_key != observation.environment_key
        || receipt.capability_mount_key != mount.mount_ref
        || receipt.cell_key != observation.cell_key
        || receipt.cell_generation_key != observation.cell_generation_key
        || receipt.replica_key != observation.replica_key
        || receipt.assignment_epoch != observation.assignment_epoch
        || receipt.slice_key != observation.slice_key
        || receipt.member_chamber_key != observation.member_chamber_key
        || receipt.image_digest != observation.image_digest
        || receipt.image_epoch != observation.image_epoch
        || receipt.authority_revision == 0
        || receipt.transitioned != receipt.promotion_evidence_key.is_some()
        || receipt.transitioned != receipt.promotion_evidence_digest.is_some()
    {
        return Err(invalid(
            "authority-mount promotion receipt differs from ready residency",
        ));
    }
    Ok(())
}

fn activation_request_basis_key(
    member: &crate::DesiredMember,
) -> Result<String, CellError> {
    activation_request_basis(
        &member.replica_key,
        member.assignment_epoch,
        &member.slice_key,
        &member.source_basis_digest,
    )
}

fn local_activation_request_basis_key(
    member: &LocalMemberInventory,
) -> Result<String, CellError> {
    activation_request_basis(
        &member.replica_key,
        member.assignment_epoch,
        &member.slice_key,
        &member.source_basis_digest,
    )
}

fn activation_request_basis(
    replica_key: &str,
    assignment_epoch: u64,
    slice_key: &str,
    source_basis_digest: &str,
) -> Result<String, CellError> {
    let suffix = source_basis_digest
        .strip_prefix("sha256:")
        .filter(|value| value.len() == 64)
        .ok_or_else(|| invalid("member source-basis digest is invalid"))?;
    Ok(format!(
        "activation.{}.{}.{}.{}",
        replica_key, slice_key, assignment_epoch, suffix
    ))
}

fn residency_status(status: ResidencyStatus) -> &'static str {
    match status {
        ResidencyStatus::Materializing => "materializing",
        ResidencyStatus::Ready => "ready",
        ResidencyStatus::Draining => "draining",
        ResidencyStatus::Stopped => "stopped",
    }
}

fn reset_member_for_activation(member: &mut LocalMemberInventory) {
    member.state = LocalMemberState::GrantPending;
    member.chamber_key = None;
    member.image_digest = None;
    member.image_epoch = None;
    member.activation_grant_key = None;
    member.projection_acknowledged = false;
    member.residency = None;
}

fn invalid(message: impl Into<String>) -> CellError {
    CellError::new(crate::CellFailureCode::HostAuthorityInvalid, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generation() -> CellGenerationIdentity {
        CellGenerationIdentity {
            environment_key: "environment.test".to_owned(),
            cell_key: "cell.test".to_owned(),
            cell_generation_key: "cell-generation.test.0001".to_owned(),
        }
    }

    #[test]
    fn lifecycle_transition_rejects_hidden_activation_request_custody() {
        let mut runtime = CellHostConvergenceRuntime::new(&generation());
        assert!(runtime.is_empty());
        runtime.pending_activation_requests.insert(
            "activation.test".to_owned(),
            ActivationIssueRequest {
                request_key: "request.activation.test".to_owned(),
                environment_key: "environment.test".to_owned(),
                cell_key: "cell.test".to_owned(),
                cell_generation_key: "cell-generation.test.0001".to_owned(),
                replica_key: "replica.test".to_owned(),
                assignment_epoch: 1,
                slice_key: "slice.test".to_owned(),
                deadline_unix_ms: 10_000,
            },
        );

        assert!(!runtime.is_empty());
        assert!(runtime
            .generation_effect(crate::CellGenerationLifecycle::Draining, 4, 2,)
            .is_err());
    }
}
