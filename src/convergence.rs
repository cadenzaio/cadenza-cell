use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use cadenza_chamber::{canonical_sha256, ChamberLane};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{CellError, CellFailureCode};

pub const MAXIMUM_LOCAL_MEMBERS: usize = 256;
pub const MAXIMUM_ROUTE_GROUPS: usize = 4_096;
pub const MAXIMUM_ROUTE_MEMBERS_PER_GROUP: usize = 64;
pub const MAXIMUM_PROJECTION_BYTES: usize = 16_777_216;
pub const AUTHORITY_TTL_MS: u64 = 60_000;
pub const RENEWAL_LEAD_MS: u64 = 40_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CellGenerationLifecycle {
    Starting,
    Ready,
    Draining,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConvergenceCell {
    pub cell_key: String,
    pub cell_generation_key: String,
    pub trust_profile: String,
    pub slot_capacity: u64,
    pub lifecycle: CellGenerationLifecycle,
    pub projection_revision: u64,
    pub occupied_slot_count: u64,
    pub available_slot_count: u64,
    pub generation_expires_at_unix_ms: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaterializationAuthority {
    pub artifact_canonical_base64: String,
    pub runtime_support: Value,
}

impl fmt::Debug for MaterializationAuthority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MaterializationAuthority")
            .field("artifact_canonical_base64", &"<redacted>")
            .field("runtime_support", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConvergenceMember {
    pub slice_key: String,
    pub member_role: String,
    pub source: Value,
    pub materialization: MaterializationAuthority,
    pub residency: Option<AuthoritativeResidency>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConvergenceAssignment {
    pub replica_key: String,
    pub unit_key: String,
    pub unit_definition_revision: u64,
    pub assignment_epoch: u64,
    pub slot_cost: u64,
    pub members: Vec<ConvergenceMember>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritativeResidency {
    pub cell_generation_key: String,
    pub member_chamber_key: String,
    pub image_digest: String,
    pub image_epoch: u64,
    pub status: ResidencyStatus,
    pub observed_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub residency_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConvergenceRouteMember {
    pub route_member_key: String,
    pub unit_key: String,
    pub unit_definition_revision: u64,
    pub replica_key: String,
    pub assignment_epoch: u64,
    pub cell_key: String,
    pub cell_generation_key: String,
    pub slice_key: String,
    pub lane: ChamberLane,
    pub member_chamber_key: String,
    pub image_digest: String,
    pub image_epoch: u64,
    pub valid_until_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConvergenceRouteGroup {
    pub responsibility_kind: String,
    pub responsibility_key: String,
    pub members: Vec<ConvergenceRouteMember>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellConvergenceProjection {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub evaluated_at_unix_ms: u64,
    pub authority_revision: u64,
    pub reconciliation_input_revision: u64,
    pub cell: ConvergenceCell,
    pub assignments: Vec<ConvergenceAssignment>,
    pub route_catalog: Vec<ConvergenceRouteGroup>,
    pub projection_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellGenerationObservationAttestation {
    pub transport_public_key_ref: String,
    pub algorithm: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellGenerationObservation {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub cell_key: String,
    pub cell_generation_key: String,
    pub lifecycle: CellGenerationLifecycle,
    pub observed_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub occupied_slot_count: u64,
    pub available_slot_count: u64,
    pub projection_revision: u64,
    pub projection_digest: String,
    pub transport_key_digest: String,
    pub observation_digest: String,
    pub attestation: CellGenerationObservationAttestation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConvergenceAuthority {
    GenerationRequired {
        environment_key: String,
        cell_key: String,
        cell_generation_key: String,
        slot_capacity: u64,
        projection_revision: u64,
    },
    Current(Box<CellConvergenceProjection>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalMemberState {
    Absent,
    GrantPending,
    Preparing,
    Materializing,
    Ready,
    Draining,
    Stopped,
    FailedWaitingRetry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResidencyStatus {
    Materializing,
    Ready,
    Draining,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalGenerationObservation {
    pub lifecycle: CellGenerationLifecycle,
    pub occupied_slot_count: u64,
    pub available_slot_count: u64,
    pub projection_revision: u64,
    pub route_catalog_digest: String,
    pub expires_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryDeadline {
    pub attempt: u32,
    pub retry_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalMemberInventory {
    pub replica_key: String,
    pub unit_key: String,
    pub unit_definition_revision: u64,
    pub assignment_epoch: u64,
    pub slice_key: String,
    pub slot_cost: u64,
    pub source_basis_digest: String,
    pub state: LocalMemberState,
    pub chamber_key: Option<String>,
    pub image_digest: Option<String>,
    pub image_epoch: Option<u64>,
    pub activation_grant_key: Option<String>,
    pub projection_acknowledged: bool,
    pub residency: Option<LocalResidencyObservation>,
    pub retry: Option<RetryDeadline>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalResidencyObservation {
    pub status: ResidencyStatus,
    pub expires_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledRouteCatalog {
    pub route_epoch: u64,
    pub membership_digest: String,
    pub exact_digest: String,
    pub routed_members: BTreeSet<(String, u64, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRuntimeInventory {
    pub environment_key: String,
    pub cell_key: String,
    pub cell_generation_key: String,
    pub last_authority_revision: Option<u64>,
    pub generation_observation: Option<LocalGenerationObservation>,
    pub members: Vec<LocalMemberInventory>,
    pub installed_routes: Option<InstalledRouteCatalog>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredMember {
    pub replica_key: String,
    pub unit_key: String,
    pub unit_definition_revision: u64,
    pub assignment_epoch: u64,
    pub slot_cost: u64,
    pub slice_key: String,
    pub member_role: String,
    pub source_basis_digest: String,
    pub source: Value,
    pub materialization: MaterializationAuthority,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteInstallKind {
    FullReplacement,
    ValidityOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConvergenceEffect {
    PublishGeneration {
        lifecycle: CellGenerationLifecycle,
        occupied_slot_count: u64,
        available_slot_count: u64,
        projection_revision: u64,
        route_catalog_digest: String,
    },
    RequestActivationGrant {
        member: DesiredMember,
    },
    PrepareMember {
        member: DesiredMember,
        activation_grant_key: String,
    },
    ActivateMember {
        member: DesiredMember,
        chamber_key: String,
        activation_grant_key: String,
    },
    ApplyMemberProjection {
        member: DesiredMember,
        chamber_key: String,
    },
    PublishResidency {
        replica_key: String,
        unit_key: String,
        unit_definition_revision: u64,
        assignment_epoch: u64,
        slice_key: String,
        status: ResidencyStatus,
        chamber_key: String,
        image_digest: String,
        image_epoch: u64,
    },
    InstallRouteCatalog {
        kind: RouteInstallKind,
        route_epoch: u64,
        membership_digest: String,
        exact_digest: String,
        groups: Vec<ConvergenceRouteGroup>,
    },
    DrainMember {
        chamber_key: String,
    },
    StopMember {
        chamber_key: String,
    },
    Wait {
        until_unix_ms: u64,
    },
}

#[derive(Debug, Default, Clone, Copy)]
pub struct CellConvergenceEngine;

impl CellConvergenceEngine {
    pub fn decide(
        &self,
        authority: &ConvergenceAuthority,
        inventory: &LocalRuntimeInventory,
        now_unix_ms: u64,
    ) -> Result<Option<ConvergenceEffect>, CellError> {
        validate_inventory(inventory)?;
        match authority {
            ConvergenceAuthority::GenerationRequired {
                environment_key,
                cell_key,
                cell_generation_key,
                slot_capacity,
                projection_revision,
            } => {
                validate_identity(
                    inventory,
                    environment_key,
                    cell_key,
                    cell_generation_key,
                )?;
                if *slot_capacity == 0 {
                    return Err(invalid("cell slot capacity must be positive"));
                }
                if *projection_revision == 0 {
                    return Err(invalid(
                        "generation projection revision must be positive",
                    ));
                }
                Ok(Some(ConvergenceEffect::PublishGeneration {
                    lifecycle: CellGenerationLifecycle::Ready,
                    occupied_slot_count: 0,
                    available_slot_count: *slot_capacity,
                    projection_revision: *projection_revision,
                    route_catalog_digest: empty_route_digest()?,
                }))
            }
            ConvergenceAuthority::Current(projection) => {
                self.decide_current(projection, inventory, now_unix_ms)
            }
        }
    }

    fn decide_current(
        &self,
        projection: &CellConvergenceProjection,
        inventory: &LocalRuntimeInventory,
        now_unix_ms: u64,
    ) -> Result<Option<ConvergenceEffect>, CellError> {
        validate_projection(projection, inventory, now_unix_ms)?;

        let desired = desired_members(projection)?;
        let route_view = effective_route_catalog(&projection.route_catalog, now_unix_ms)?;
        let occupied_slot_count = occupied_slots(&inventory.members)?;
        let available_slot_count = projection
            .cell
            .slot_capacity
            .checked_sub(occupied_slot_count)
            .ok_or_else(|| invalid("local occupancy exceeds cell capacity"))?;
        let installed_exact_digest = inventory
            .installed_routes
            .as_ref()
            .map(|routes| routes.exact_digest.as_str())
            .unwrap_or_else(|| empty_route_digest_static());

        if generation_observation_due(
            inventory.generation_observation.as_ref(),
            projection,
            occupied_slot_count,
            available_slot_count,
            installed_exact_digest,
            now_unix_ms,
        ) {
            return Ok(Some(ConvergenceEffect::PublishGeneration {
                lifecycle: projection.cell.lifecycle.clone(),
                occupied_slot_count,
                available_slot_count,
                projection_revision: projection
                    .cell
                    .projection_revision
                    .checked_add(1)
                    .ok_or_else(|| {
                    invalid("generation projection revision overflow")
                })?,
                route_catalog_digest: installed_exact_digest.to_owned(),
            }));
        }

        if let Some(effect) = withdrawal_effect(inventory, &desired, now_unix_ms)? {
            return Ok(Some(effect));
        }

        if let Some(effect) = materialization_effect(inventory, &desired, now_unix_ms)? {
            return Ok(Some(effect));
        }

        if let Some(effect) =
            current_residency_effect(inventory, &desired, now_unix_ms, false)?
        {
            return Ok(Some(effect));
        }

        if let Some(effect) = route_effect(inventory, route_view)? {
            return Ok(Some(effect));
        }

        if let Some(effect) =
            current_residency_effect(inventory, &desired, now_unix_ms, true)?
        {
            return Ok(Some(effect));
        }

        if let Some(effect) =
            replacement_retirement_effect(inventory, &desired, now_unix_ms)?
        {
            return Ok(Some(effect));
        }

        if let Some(retry_at) = next_retry_deadline(inventory, now_unix_ms) {
            return Ok(Some(ConvergenceEffect::Wait {
                until_unix_ms: retry_at,
            }));
        }

        Ok(None)
    }
}

pub fn retry_delay_ms(attempt: u32) -> u64 {
    match attempt {
        0 => 250,
        1 => 1_000,
        _ => 5_000,
    }
}

pub fn source_basis_digest(member: &ConvergenceMember) -> Result<String, CellError> {
    canonical_sha256(&json!({
        "source": member.source,
        "materialization": member.materialization,
    }))
    .map_err(|error| invalid(format!("member source basis is not canonical: {error}")))
}

pub fn convergence_projection_digest(
    projection: &CellConvergenceProjection,
) -> Result<String, CellError> {
    let mut value = serde_json::to_value(projection)
        .map_err(|error| invalid(format!("projection cannot be encoded: {error}")))?;
    value
        .as_object_mut()
        .ok_or_else(|| invalid("projection must encode as an object"))?
        .remove("projection_digest");
    digest_value(&value, "convergence projection")
}

fn desired_members(
    projection: &CellConvergenceProjection,
) -> Result<Vec<DesiredMember>, CellError> {
    let mut desired = Vec::new();
    for assignment in &projection.assignments {
        for member in &assignment.members {
            desired.push(DesiredMember {
                replica_key: assignment.replica_key.clone(),
                unit_key: assignment.unit_key.clone(),
                unit_definition_revision: assignment.unit_definition_revision,
                assignment_epoch: assignment.assignment_epoch,
                slot_cost: assignment.slot_cost,
                slice_key: member.slice_key.clone(),
                member_role: member.member_role.clone(),
                source_basis_digest: source_basis_digest(member)?,
                source: member.source.clone(),
                materialization: member.materialization.clone(),
            });
        }
    }
    desired.sort_by(|left, right| member_order(left).cmp(&member_order(right)));
    Ok(desired)
}

fn member_order(member: &DesiredMember) -> (&str, &str, u64) {
    (
        &member.replica_key,
        &member.slice_key,
        member.assignment_epoch,
    )
}

fn exact_local_match(local: &LocalMemberInventory, desired: &DesiredMember) -> bool {
    local.replica_key == desired.replica_key
        && local.assignment_epoch == desired.assignment_epoch
        && local.slice_key == desired.slice_key
        && local.source_basis_digest == desired.source_basis_digest
}

fn logical_local_match(local: &LocalMemberInventory, desired: &DesiredMember) -> bool {
    local.replica_key == desired.replica_key && local.slice_key == desired.slice_key
}

fn materialization_effect(
    inventory: &LocalRuntimeInventory,
    desired: &[DesiredMember],
    now_unix_ms: u64,
) -> Result<Option<ConvergenceEffect>, CellError> {
    for member in desired {
        let local = inventory
            .members
            .iter()
            .find(|local| exact_local_match(local, member));
        let Some(local) = local else {
            return Ok(Some(ConvergenceEffect::RequestActivationGrant {
                member: member.clone(),
            }));
        };
        if local.state == LocalMemberState::FailedWaitingRetry {
            if local.retry.is_none() {
                return Err(invalid("failed member is missing retry state"));
            }
            if retry_pending(local, now_unix_ms) {
                continue;
            }
        }
        match local.state {
            LocalMemberState::Absent | LocalMemberState::GrantPending => {
                if let Some(grant) = &local.activation_grant_key {
                    return Ok(Some(ConvergenceEffect::PrepareMember {
                        member: member.clone(),
                        activation_grant_key: grant.clone(),
                    }));
                }
                return Ok(Some(ConvergenceEffect::RequestActivationGrant {
                    member: member.clone(),
                }));
            }
            LocalMemberState::Preparing => {
                let grant = required(&local.activation_grant_key, "activation grant")?;
                return Ok(Some(ConvergenceEffect::PrepareMember {
                    member: member.clone(),
                    activation_grant_key: grant.clone(),
                }));
            }
            LocalMemberState::Materializing | LocalMemberState::FailedWaitingRetry => {
                if local.residency.as_ref().map(|residency| residency.status)
                    != Some(ResidencyStatus::Materializing)
                {
                    return Ok(Some(residency_effect(
                        local,
                        ResidencyStatus::Materializing,
                    )?));
                }
                let chamber_key = required(&local.chamber_key, "chamber identity")?;
                let grant = required(&local.activation_grant_key, "activation grant")?;
                return Ok(Some(ConvergenceEffect::ActivateMember {
                    member: member.clone(),
                    chamber_key: chamber_key.clone(),
                    activation_grant_key: grant.clone(),
                }));
            }
            LocalMemberState::Ready if !local.projection_acknowledged => {
                let chamber_key = required(&local.chamber_key, "chamber identity")?;
                return Ok(Some(ConvergenceEffect::ApplyMemberProjection {
                    member: member.clone(),
                    chamber_key: chamber_key.clone(),
                }));
            }
            LocalMemberState::Ready => {}
            LocalMemberState::Draining | LocalMemberState::Stopped => {
                return Err(invalid("current member cannot be draining or stopped"));
            }
        }
    }
    Ok(None)
}

fn current_residency_effect(
    inventory: &LocalRuntimeInventory,
    desired: &[DesiredMember],
    now_unix_ms: u64,
    include_renewal: bool,
) -> Result<Option<ConvergenceEffect>, CellError> {
    for member in desired {
        let local = inventory
            .members
            .iter()
            .find(|local| exact_local_match(local, member))
            .ok_or_else(|| invalid("materialized member disappeared from inventory"))?;
        if local.state != LocalMemberState::Ready || !local.projection_acknowledged {
            continue;
        }
        let due = local.residency.as_ref().is_none_or(|residency| {
            residency.status != ResidencyStatus::Ready
                || (include_renewal
                    && residency.expires_at_unix_ms
                        <= now_unix_ms.saturating_add(RENEWAL_LEAD_MS))
        });
        if due {
            return Ok(Some(residency_effect(local, ResidencyStatus::Ready)?));
        }
    }
    Ok(None)
}

fn withdrawal_effect(
    inventory: &LocalRuntimeInventory,
    desired: &[DesiredMember],
    now_unix_ms: u64,
) -> Result<Option<ConvergenceEffect>, CellError> {
    for local in inventory.members.iter().filter(|local| {
        !desired
            .iter()
            .any(|member| logical_local_match(local, member))
    }) {
        if retry_pending(local, now_unix_ms) {
            continue;
        }
        match local.state {
            LocalMemberState::Ready => {
                if local.residency.as_ref().map(|residency| residency.status)
                    != Some(ResidencyStatus::Draining)
                {
                    return Ok(Some(residency_effect(local, ResidencyStatus::Draining)?));
                }
                if route_contains(inventory, local) {
                    continue;
                }
                return Ok(Some(ConvergenceEffect::DrainMember {
                    chamber_key: required(&local.chamber_key, "chamber identity")?
                        .clone(),
                }));
            }
            LocalMemberState::Draining => {
                return Ok(Some(ConvergenceEffect::StopMember {
                    chamber_key: required(&local.chamber_key, "chamber identity")?
                        .clone(),
                }));
            }
            LocalMemberState::Stopped => {
                if local.residency.as_ref().map(|residency| residency.status)
                    != Some(ResidencyStatus::Stopped)
                {
                    return Ok(Some(residency_effect(local, ResidencyStatus::Stopped)?));
                }
            }
            LocalMemberState::Absent | LocalMemberState::GrantPending => {}
            LocalMemberState::Preparing
            | LocalMemberState::Materializing
            | LocalMemberState::FailedWaitingRetry => {
                if let Some(chamber_key) = &local.chamber_key {
                    return Ok(Some(ConvergenceEffect::StopMember {
                        chamber_key: chamber_key.clone(),
                    }));
                }
            }
        }
    }
    Ok(None)
}

fn replacement_retirement_effect(
    inventory: &LocalRuntimeInventory,
    desired: &[DesiredMember],
    now_unix_ms: u64,
) -> Result<Option<ConvergenceEffect>, CellError> {
    for local in inventory.members.iter().filter(|local| {
        desired
            .iter()
            .any(|member| logical_local_match(local, member))
            && !desired
                .iter()
                .any(|member| exact_local_match(local, member))
    }) {
        if retry_pending(local, now_unix_ms) {
            continue;
        }
        let successor_ready = desired
            .iter()
            .filter(|member| logical_local_match(local, member))
            .any(|member| {
                inventory.members.iter().any(|candidate| {
                    exact_local_match(candidate, member)
                        && candidate.state == LocalMemberState::Ready
                        && candidate.projection_acknowledged
                        && candidate.residency.as_ref().is_some_and(|residency| {
                            residency.status == ResidencyStatus::Ready
                        })
                })
            });
        if !successor_ready || route_contains(inventory, local) {
            continue;
        }
        match local.state {
            LocalMemberState::Ready => {
                if local.residency.as_ref().map(|residency| residency.status)
                    != Some(ResidencyStatus::Draining)
                {
                    return Ok(Some(residency_effect(local, ResidencyStatus::Draining)?));
                }
                return Ok(Some(ConvergenceEffect::DrainMember {
                    chamber_key: required(&local.chamber_key, "chamber identity")?
                        .clone(),
                }));
            }
            LocalMemberState::Draining => {
                return Ok(Some(ConvergenceEffect::StopMember {
                    chamber_key: required(&local.chamber_key, "chamber identity")?
                        .clone(),
                }));
            }
            LocalMemberState::Preparing
            | LocalMemberState::Materializing
            | LocalMemberState::FailedWaitingRetry => {
                if let Some(chamber_key) = &local.chamber_key {
                    return Ok(Some(ConvergenceEffect::StopMember {
                        chamber_key: chamber_key.clone(),
                    }));
                }
            }
            LocalMemberState::Absent | LocalMemberState::GrantPending => {}
            LocalMemberState::Stopped => {
                if local.residency.as_ref().map(|residency| residency.status)
                    != Some(ResidencyStatus::Stopped)
                {
                    return Ok(Some(residency_effect(local, ResidencyStatus::Stopped)?));
                }
            }
        }
    }
    Ok(None)
}

fn residency_effect(
    local: &LocalMemberInventory,
    status: ResidencyStatus,
) -> Result<ConvergenceEffect, CellError> {
    Ok(ConvergenceEffect::PublishResidency {
        replica_key: local.replica_key.clone(),
        unit_key: local.unit_key.clone(),
        unit_definition_revision: local.unit_definition_revision,
        assignment_epoch: local.assignment_epoch,
        slice_key: local.slice_key.clone(),
        status,
        chamber_key: required(&local.chamber_key, "chamber identity")?.clone(),
        image_digest: required(&local.image_digest, "image digest")?.clone(),
        image_epoch: local
            .image_epoch
            .ok_or_else(|| invalid("member is missing image epoch"))?,
    })
}

fn route_effect(
    inventory: &LocalRuntimeInventory,
    route_view: EffectiveRouteCatalog,
) -> Result<Option<ConvergenceEffect>, CellError> {
    let Some(installed) = &inventory.installed_routes else {
        return Ok(Some(ConvergenceEffect::InstallRouteCatalog {
            kind: RouteInstallKind::FullReplacement,
            route_epoch: 1,
            membership_digest: route_view.membership_digest,
            exact_digest: route_view.exact_digest,
            groups: route_view.groups,
        }));
    };
    if installed.exact_digest == route_view.exact_digest {
        return Ok(None);
    }
    let (kind, route_epoch) =
        if installed.membership_digest == route_view.membership_digest {
            (RouteInstallKind::ValidityOnly, installed.route_epoch)
        } else {
            (
                RouteInstallKind::FullReplacement,
                installed
                    .route_epoch
                    .checked_add(1)
                    .ok_or_else(|| invalid("local route epoch overflow"))?,
            )
        };
    Ok(Some(ConvergenceEffect::InstallRouteCatalog {
        kind,
        route_epoch,
        membership_digest: route_view.membership_digest,
        exact_digest: route_view.exact_digest,
        groups: route_view.groups,
    }))
}

struct EffectiveRouteCatalog {
    groups: Vec<ConvergenceRouteGroup>,
    membership_digest: String,
    exact_digest: String,
}

fn effective_route_catalog(
    groups: &[ConvergenceRouteGroup],
    now_unix_ms: u64,
) -> Result<EffectiveRouteCatalog, CellError> {
    let mut groups = groups.to_vec();
    for group in &mut groups {
        group
            .members
            .retain(|member| member.valid_until_unix_ms > now_unix_ms);
        group
            .members
            .sort_by(|left, right| left.route_member_key.cmp(&right.route_member_key));
    }
    groups.retain(|group| !group.members.is_empty());
    groups.sort_by(|left, right| {
        (&left.responsibility_kind, &left.responsibility_key)
            .cmp(&(&right.responsibility_kind, &right.responsibility_key))
    });
    let membership = groups
        .iter()
        .map(|group| {
            json!({
                "responsibility_kind": group.responsibility_kind,
                "responsibility_key": group.responsibility_key,
                "route_member_keys": group.members.iter().map(|member| &member.route_member_key).collect::<Vec<_>>(),
            })
        })
        .collect::<Vec<_>>();
    let membership_digest = digest_value(&json!(membership), "route membership")?;
    let exact_digest = digest_value(&json!(groups), "route catalog")?;
    Ok(EffectiveRouteCatalog {
        groups,
        membership_digest,
        exact_digest,
    })
}

fn generation_observation_due(
    observation: Option<&LocalGenerationObservation>,
    projection: &CellConvergenceProjection,
    occupied_slot_count: u64,
    available_slot_count: u64,
    route_catalog_digest: &str,
    now_unix_ms: u64,
) -> bool {
    observation.is_none_or(|observation| {
        projection.cell.generation_expires_at_unix_ms
            <= now_unix_ms.saturating_add(RENEWAL_LEAD_MS)
            || observation.lifecycle != projection.cell.lifecycle
            || observation.occupied_slot_count != occupied_slot_count
            || observation.available_slot_count != available_slot_count
            || observation.projection_revision != projection.cell.projection_revision
            || observation.route_catalog_digest != route_catalog_digest
            || observation.expires_at_unix_ms
                <= now_unix_ms.saturating_add(RENEWAL_LEAD_MS)
    })
}

fn occupied_slots(members: &[LocalMemberInventory]) -> Result<u64, CellError> {
    let mut replicas = BTreeMap::<&str, u64>::new();
    for member in members.iter().filter(|member| {
        member.chamber_key.is_some()
            && !matches!(
                member.state,
                LocalMemberState::Absent
                    | LocalMemberState::GrantPending
                    | LocalMemberState::Stopped
            )
    }) {
        if let Some(slot_cost) = replicas.insert(&member.replica_key, member.slot_cost) {
            if slot_cost != member.slot_cost {
                return Err(invalid("one replica has conflicting local slot costs"));
            }
        }
    }
    replicas.values().try_fold(0_u64, |total, slots| {
        total
            .checked_add(*slots)
            .ok_or_else(|| invalid("local slot occupancy overflow"))
    })
}

fn route_contains(
    inventory: &LocalRuntimeInventory,
    local: &LocalMemberInventory,
) -> bool {
    inventory.installed_routes.as_ref().is_some_and(|routes| {
        routes.routed_members.contains(&(
            local.replica_key.clone(),
            local.assignment_epoch,
            local.slice_key.clone(),
        ))
    })
}

fn validate_projection(
    projection: &CellConvergenceProjection,
    inventory: &LocalRuntimeInventory,
    now_unix_ms: u64,
) -> Result<(), CellError> {
    if projection.contract != "cadenza.cell-convergence-projection"
        || projection.version != "0.1.0"
    {
        return Err(invalid("unsupported convergence projection contract"));
    }
    if convergence_projection_digest(projection)? != projection.projection_digest {
        return Err(invalid(
            "convergence projection digest does not match its body",
        ));
    }
    validate_identity(
        inventory,
        &projection.environment_key,
        &projection.cell.cell_key,
        &projection.cell.cell_generation_key,
    )?;
    if projection.evaluated_at_unix_ms == 0
        || projection.authority_revision == 0
        || projection.reconciliation_input_revision == 0
        || projection.cell.slot_capacity == 0
        || projection.cell.projection_revision == 0
    {
        return Err(invalid(
            "convergence projection revisions and capacity must be positive",
        ));
    }
    if projection.cell.generation_expires_at_unix_ms <= now_unix_ms {
        return Err(invalid("cell generation authority has expired"));
    }
    if projection.cell.generation_expires_at_unix_ms
        > projection
            .evaluated_at_unix_ms
            .saturating_add(AUTHORITY_TTL_MS)
    {
        return Err(invalid("cell generation authority exceeds the V0 TTL"));
    }
    if inventory
        .last_authority_revision
        .is_some_and(|revision| projection.authority_revision < revision)
    {
        return Err(invalid(
            "convergence projection authority revision rolled back",
        ));
    }
    if projection.assignments.len() > MAXIMUM_LOCAL_MEMBERS
        || projection
            .assignments
            .iter()
            .map(|assignment| assignment.members.len())
            .sum::<usize>()
            > MAXIMUM_LOCAL_MEMBERS
        || projection.route_catalog.len() > MAXIMUM_ROUTE_GROUPS
        || projection
            .route_catalog
            .iter()
            .any(|group| group.members.len() > MAXIMUM_ROUTE_MEMBERS_PER_GROUP)
    {
        return Err(invalid("convergence projection exceeds V0 bounds"));
    }
    if serde_json::to_vec(projection)
        .map_err(|error| invalid(format!("projection cannot be encoded: {error}")))?
        .len()
        > MAXIMUM_PROJECTION_BYTES
    {
        return Err(invalid("convergence projection byte bound exceeded"));
    }
    let expected_available = projection
        .cell
        .slot_capacity
        .checked_sub(projection.cell.occupied_slot_count)
        .ok_or_else(|| invalid("authoritative occupancy exceeds cell capacity"))?;
    if projection.cell.available_slot_count != expected_available {
        return Err(invalid("authoritative cell capacity is inconsistent"));
    }
    let desired = desired_members(projection)?;
    if projection.assignments.iter().any(|assignment| {
        assignment.replica_key.is_empty()
            || assignment.unit_key.is_empty()
            || assignment.unit_definition_revision == 0
            || assignment.assignment_epoch == 0
            || assignment.slot_cost == 0
            || assignment.members.is_empty()
            || assignment.members.iter().any(|member| {
                member.slice_key.is_empty()
                    || member.member_role.is_empty()
                    || member.materialization.artifact_canonical_base64.is_empty()
            })
    }) {
        return Err(invalid("convergence assignment authority is incomplete"));
    }
    if desired
        .windows(2)
        .any(|pair| member_order(&pair[0]) == member_order(&pair[1]))
    {
        return Err(invalid("convergence projection contains duplicate members"));
    }
    let mut route_keys = BTreeSet::new();
    for group in &projection.route_catalog {
        if !matches!(group.responsibility_kind.as_str(), "task" | "signal")
            || group.responsibility_key.is_empty()
        {
            return Err(invalid("route responsibility is invalid"));
        }
        let mut group_keys = BTreeSet::new();
        for member in &group.members {
            if member.route_member_key.is_empty()
                || member.unit_key.is_empty()
                || member.unit_definition_revision == 0
                || member.replica_key.is_empty()
                || member.assignment_epoch == 0
                || member.cell_key.is_empty()
                || member.cell_generation_key.is_empty()
                || member.slice_key.is_empty()
                || member.member_chamber_key.is_empty()
                || member.image_epoch == 0
                || member.valid_until_unix_ms == 0
            {
                return Err(invalid("route-member authority is incomplete"));
            }
            if !group_keys.insert(&member.route_member_key) {
                return Err(invalid("route-member identity is duplicated in one group"));
            }
            if !route_keys.insert(&member.route_member_key) {
                return Err(invalid("route-member identity is reused across groups"));
            }
        }
    }
    Ok(())
}

fn validate_inventory(inventory: &LocalRuntimeInventory) -> Result<(), CellError> {
    if inventory.environment_key.is_empty()
        || inventory.cell_key.is_empty()
        || inventory.cell_generation_key.is_empty()
        || inventory.members.len() > MAXIMUM_LOCAL_MEMBERS.saturating_mul(2)
    {
        return Err(invalid(
            "local runtime inventory identity or bounds are invalid",
        ));
    }
    let mut identities = BTreeSet::new();
    for member in &inventory.members {
        let identity = (
            &member.replica_key,
            member.assignment_epoch,
            &member.slice_key,
            &member.source_basis_digest,
        );
        if member.replica_key.is_empty()
            || member.slice_key.is_empty()
            || member.assignment_epoch == 0
            || member.slot_cost == 0
            || !identities.insert(identity)
        {
            return Err(invalid("local member inventory is invalid or duplicate"));
        }
    }
    Ok(())
}

fn validate_identity(
    inventory: &LocalRuntimeInventory,
    environment_key: &str,
    cell_key: &str,
    cell_generation_key: &str,
) -> Result<(), CellError> {
    if inventory.environment_key != environment_key
        || inventory.cell_key != cell_key
        || inventory.cell_generation_key != cell_generation_key
    {
        return Err(invalid(
            "convergence authority does not match local cell generation",
        ));
    }
    Ok(())
}

fn retry_pending(member: &LocalMemberInventory, now_unix_ms: u64) -> bool {
    member.state == LocalMemberState::FailedWaitingRetry
        && member
            .retry
            .as_ref()
            .is_some_and(|retry| retry.retry_at_unix_ms > now_unix_ms)
}

fn next_retry_deadline(
    inventory: &LocalRuntimeInventory,
    now_unix_ms: u64,
) -> Option<u64> {
    inventory
        .members
        .iter()
        .filter(|member| retry_pending(member, now_unix_ms))
        .filter_map(|member| member.retry.as_ref())
        .map(|retry| retry.retry_at_unix_ms)
        .min()
}

fn digest_value(value: &Value, subject: &str) -> Result<String, CellError> {
    canonical_sha256(value)
        .map_err(|error| invalid(format!("{subject} is not canonical: {error}")))
}

fn empty_route_digest() -> Result<String, CellError> {
    digest_value(&json!([]), "empty route catalog")
}

fn empty_route_digest_static() -> &'static str {
    "sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
}

fn required<'a, T>(value: &'a Option<T>, name: &str) -> Result<&'a T, CellError> {
    value
        .as_ref()
        .ok_or_else(|| invalid(format!("member is missing {name}")))
}

fn invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::ProjectionInvalid, message)
}
