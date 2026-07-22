use std::collections::{BTreeMap, BTreeSet};

use cadenza_chamber::{
    canonical_sha256, projection_digest as chamber_projection_digest,
    CellGenerationIdentity, ChamberAuthorityProjection, ChamberLane, DirectRouteGroup,
    ProjectionAcknowledgement, RouteDelegationRequest, RouteSelection,
    RouteSignalRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{CellError, CellFailureCode, RouteMember};

const MAXIMUM_CHAMBERS: usize = 256;
const MAXIMUM_ROUTE_GROUPS: usize = 4_096;
const MAXIMUM_CANDIDATES: usize = 64;
const MAXIMUM_DECLARATIONS: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChamberServiceState {
    Starting,
    Ready,
    Draining,
    Failed,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChamberRecord {
    pub chamber_key: String,
    pub replica_key: String,
    pub source_slice_key: String,
    pub lane: ChamberLane,
    pub image_revision: u64,
    pub image_epoch: u64,
    pub image_digest: String,
    pub state: ChamberServiceState,
    pub support_slice_keys: Vec<String>,
    pub declared_signal_keys: Vec<String>,
    pub observed_signal_keys: Vec<String>,
    pub declared_target_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteMemberBinding {
    pub route_member_key: String,
    pub unit_key: String,
    pub unit_definition_revision: u64,
    pub replica_key: String,
    pub target_cell_key: String,
    pub target_cell_generation_key: String,
    pub target_slice_key: String,
    pub target_chamber_key: String,
    pub target_image_digest: String,
    pub target_image_epoch: u64,
    pub assignment_epoch: u64,
    pub responsibility_kind: String,
    pub responsibility_key: String,
    pub lane: ChamberLane,
    pub valid_until_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDecision {
    pub route_member_key: String,
    pub unit_key: String,
    pub unit_definition_revision: u64,
    pub replica_key: String,
    pub target_cell_key: String,
    pub target_cell_generation_key: String,
    pub target_slice_key: String,
    pub target_chamber_key: String,
    pub target_image_digest: String,
    pub target_image_epoch: u64,
    pub assignment_epoch: u64,
    pub responsibility_kind: String,
    pub responsibility_key: String,
    pub lane: ChamberLane,
    pub valid_until_unix_ms: u64,
}

impl From<RouteMember> for RouteMemberBinding {
    fn from(member: RouteMember) -> Self {
        Self {
            route_member_key: member.route_member_key,
            unit_key: member.unit_key,
            unit_definition_revision: member.unit_definition_revision,
            replica_key: member.replica_key,
            target_cell_key: member.cell_key,
            target_cell_generation_key: member.cell_generation_key,
            target_slice_key: member.slice_key,
            target_chamber_key: member.member_chamber_key,
            target_image_digest: member.image_digest,
            target_image_epoch: member.image_epoch,
            assignment_epoch: member.assignment_epoch,
            responsibility_kind: member.responsibility_kind,
            responsibility_key: member.responsibility_key,
            lane: member.lane,
            valid_until_unix_ms: member.valid_until_unix_ms,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteRejection {
    CausalIdentityInvalid,
    CrossGeneration,
    SourceNotEligible,
    StaleProjection,
    UnknownTarget,
    LayerViolation,
    StaleRoute,
    TargetDraining,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAuthorityEvidence {
    pub sequence: u64,
    pub kind: String,
    pub outcome: String,
    pub cell_generation_key: String,
    pub host_meta_authority_revision: u64,
    pub details: Value,
    pub previous_evidence_digest: Option<String>,
    pub evidence_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProjectionState {
    next_revision: u64,
    required: Option<ChamberAuthorityProjection>,
    applied: Option<ProjectionAcknowledgement>,
    dirty: bool,
}

impl Default for ProjectionState {
    fn default() -> Self {
        Self {
            next_revision: 1,
            required: None,
            applied: None,
            dirty: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HostMetaAuthority {
    generation: CellGenerationIdentity,
    revision: u64,
    chambers: BTreeMap<String, ChamberRecord>,
    route_members: BTreeMap<String, RouteMemberBinding>,
    signal_routes: BTreeMap<String, Vec<DirectRouteGroup>>,
    target_routes: BTreeMap<String, DirectRouteGroup>,
    projections: BTreeMap<String, ProjectionState>,
    evidence: Vec<HostAuthorityEvidence>,
}

impl HostMetaAuthority {
    pub fn new(generation: CellGenerationIdentity) -> Result<Self, CellError> {
        validate_generation(&generation)?;
        let mut authority = Self {
            generation,
            revision: 1,
            chambers: BTreeMap::new(),
            route_members: BTreeMap::new(),
            signal_routes: BTreeMap::new(),
            target_routes: BTreeMap::new(),
            projections: BTreeMap::new(),
            evidence: Vec::new(),
        };
        authority.record("generation_started", json!({}))?;
        Ok(authority)
    }

    pub fn generation(&self) -> &CellGenerationIdentity {
        &self.generation
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn chambers(&self) -> &BTreeMap<String, ChamberRecord> {
        &self.chambers
    }

    pub fn route_members(&self) -> &BTreeMap<String, RouteMemberBinding> {
        &self.route_members
    }

    pub fn replace_route_catalog(
        &mut self,
        route_members: BTreeMap<String, RouteMemberBinding>,
        signal_routes: BTreeMap<String, Vec<DirectRouteGroup>>,
        target_routes: BTreeMap<String, DirectRouteGroup>,
    ) -> Result<(), CellError> {
        if route_members.len() > MAXIMUM_ROUTE_GROUPS
            || total_route_groups(&signal_routes, &target_routes) > MAXIMUM_ROUTE_GROUPS
        {
            return Err(invalid("replacement route catalog exceeds V0 bounds"));
        }
        for (key, binding) in &route_members {
            if key != &binding.route_member_key {
                return Err(invalid("replacement route-member key drifted"));
            }
            validate_route_member_binding(binding, &self.generation, &self.chambers)?;
        }
        for (signal_key, groups) in &signal_routes {
            validate_signal_name(signal_key, "signal route")?;
            validate_route_groups(groups, &route_members)?;
            for source in self.chambers.values().filter(|chamber| {
                chamber
                    .declared_signal_keys
                    .iter()
                    .any(|key| key == signal_key)
            }) {
                for group in groups {
                    validate_signal_layer_relationship(
                        source.lane.clone(),
                        group,
                        &route_members,
                    )?;
                }
            }
        }
        for (target_key, group) in &target_routes {
            validate_identity(target_key, "target key")?;
            validate_route_group(group, &route_members)?;
            for source in self.chambers.values().filter(|chamber| {
                chamber
                    .declared_target_keys
                    .iter()
                    .any(|key| key == target_key)
            }) {
                validate_layer_relationship(source.lane.clone(), group, &route_members)?;
            }
        }
        self.route_members = route_members;
        self.signal_routes = signal_routes;
        self.target_routes = target_routes;
        self.advance("route_catalog_replaced", json!({}))
    }

    pub fn refresh_route_catalog_validity(
        &mut self,
        route_members: BTreeMap<String, RouteMemberBinding>,
    ) -> Result<(), CellError> {
        if self.route_members.keys().ne(route_members.keys())
            || self.route_members.iter().any(|(key, current)| {
                route_members.get(key).is_none_or(|next| {
                    !same_route_authority_except_validity(current, next)
                })
            })
        {
            return Err(invalid(
                "validity-only refresh changed route membership or identity",
            ));
        }
        self.route_members = route_members;
        self.advance_private("route_catalog_validity_refreshed", json!({}))
    }

    pub fn evidence(&self) -> &[HostAuthorityEvidence] {
        &self.evidence
    }

    pub fn chambers_requiring_projection(&self) -> Vec<String> {
        self.projections
            .iter()
            .filter(|(chamber_key, state)| {
                state.dirty
                    && self.chambers.get(*chamber_key).is_some_and(|chamber| {
                        chamber.state == ChamberServiceState::Ready
                    })
            })
            .map(|(chamber_key, _)| chamber_key.clone())
            .collect()
    }

    pub fn is_execution_eligible(&self, chamber_key: &str) -> bool {
        self.is_eligible(chamber_key)
    }

    pub fn register_chamber(&mut self, record: ChamberRecord) -> Result<(), CellError> {
        validate_chamber(&record)?;
        if self.chambers.len() >= MAXIMUM_CHAMBERS {
            return Err(invalid("chamber registry exceeds V0 bounds"));
        }
        if self.chambers.contains_key(&record.chamber_key) {
            return Err(invalid("chamber identity is already registered"));
        }
        let chamber_key = record.chamber_key.clone();
        self.chambers.insert(chamber_key.clone(), record);
        self.projections
            .insert(chamber_key.clone(), ProjectionState::default());
        self.advance("chamber_registered", json!({ "chamber_key": chamber_key }))
    }

    pub fn bind_route_member(
        &mut self,
        binding: RouteMemberBinding,
    ) -> Result<(), CellError> {
        validate_route_member_binding(&binding, &self.generation, &self.chambers)?;
        if self.route_members.len() >= MAXIMUM_ROUTE_GROUPS
            && !self.route_members.contains_key(&binding.route_member_key)
        {
            return Err(invalid("route-member registry exceeds V0 bounds"));
        }
        if let Some(current) = self.route_members.get(&binding.route_member_key) {
            if current == &binding {
                return Ok(());
            }
            if same_route_authority_except_validity(current, &binding) {
                let route_member_key = binding.route_member_key.clone();
                self.route_members.insert(route_member_key.clone(), binding);
                return self.advance_private(
                    "route_member_validity_refreshed",
                    json!({ "route_member_key": route_member_key }),
                );
            }
        }
        let route_member_key = binding.route_member_key.clone();
        self.route_members.insert(route_member_key.clone(), binding);
        self.advance(
            "route_member_bound",
            json!({ "route_member_key": route_member_key }),
        )
    }

    pub fn remove_route_member(
        &mut self,
        route_member_key: &str,
    ) -> Result<(), CellError> {
        if self.route_members.remove(route_member_key).is_none() {
            return Err(invalid("unknown route-member identity"));
        }
        for groups in self.signal_routes.values_mut() {
            for group in groups.iter_mut() {
                remove_route_candidate(group, route_member_key)?;
            }
            groups.retain(|group| !group.candidate_route_member_keys.is_empty());
        }
        for group in self.target_routes.values_mut() {
            remove_route_candidate(group, route_member_key)?;
        }
        self.target_routes
            .retain(|_, group| !group.candidate_route_member_keys.is_empty());
        self.advance(
            "route_member_removed",
            json!({ "route_member_key": route_member_key }),
        )
    }

    pub fn prune_unreferenced_route_members(&mut self) -> Result<(), CellError> {
        let referenced = self
            .signal_routes
            .values()
            .flatten()
            .chain(self.target_routes.values())
            .flat_map(|group| group.candidate_route_member_keys.iter().cloned())
            .collect::<BTreeSet<_>>();
        let previous = self.route_members.len();
        self.route_members
            .retain(|route_member_key, _| referenced.contains(route_member_key));
        if self.route_members.len() == previous {
            return Ok(());
        }
        self.advance(
            "route_members_pruned",
            json!({ "remaining": self.route_members.len() }),
        )
    }

    pub fn transition_chamber(
        &mut self,
        chamber_key: &str,
        next: ChamberServiceState,
    ) -> Result<(), CellError> {
        let record = self
            .chambers
            .get_mut(chamber_key)
            .ok_or_else(|| invalid("unknown chamber identity"))?;
        if !valid_transition(record.state, next) {
            return Err(invalid(format!(
                "invalid chamber transition from {:?} to {next:?}",
                record.state
            )));
        }
        record.state = next;
        self.advance(
            "chamber_transitioned",
            json!({ "chamber_key": chamber_key, "state": next }),
        )
    }

    pub fn replace_signal_routes(
        &mut self,
        signal_key: &str,
        groups: Vec<DirectRouteGroup>,
    ) -> Result<(), CellError> {
        validate_signal_name(signal_key, "signal route")?;
        validate_route_groups(&groups, &self.route_members)?;
        for source in self.chambers.values().filter(|chamber| {
            chamber
                .declared_signal_keys
                .iter()
                .any(|key| key == signal_key)
        }) {
            for group in &groups {
                validate_signal_layer_relationship(
                    source.lane.clone(),
                    group,
                    &self.route_members,
                )?;
            }
        }
        validate_replacement_epochs(self.signal_routes.get(signal_key), &groups)?;
        let existing = self.signal_routes.get(signal_key).map_or(0, Vec::len);
        if total_route_groups(&self.signal_routes, &self.target_routes) - existing
            + groups.len()
            > MAXIMUM_ROUTE_GROUPS
        {
            return Err(invalid("route registry exceeds V0 bounds"));
        }
        self.signal_routes.insert(signal_key.to_owned(), groups);
        self.advance(
            "signal_routes_replaced",
            json!({ "signal_key": signal_key }),
        )
    }

    pub fn set_target_route(
        &mut self,
        target_key: &str,
        group: DirectRouteGroup,
    ) -> Result<(), CellError> {
        validate_identity(target_key, "target key")?;
        validate_route_group(&group, &self.route_members)?;
        if self
            .target_routes
            .get(target_key)
            .is_some_and(|existing| group.route_epoch <= existing.route_epoch)
        {
            return Err(invalid("replacement route epoch must increase"));
        }
        let added = usize::from(!self.target_routes.contains_key(target_key));
        if total_route_groups(&self.signal_routes, &self.target_routes) + added
            > MAXIMUM_ROUTE_GROUPS
        {
            return Err(invalid("route registry exceeds V0 bounds"));
        }
        self.target_routes.insert(target_key.to_owned(), group);
        self.advance("target_route_replaced", json!({ "target_key": target_key }))
    }

    pub fn replace_chamber_routes(
        &mut self,
        predecessor_chamber_key: &str,
        successor_chamber_key: &str,
    ) -> Result<(), CellError> {
        if predecessor_chamber_key == successor_chamber_key
            || !self.chambers.contains_key(predecessor_chamber_key)
            || self
                .chambers
                .get(successor_chamber_key)
                .is_none_or(|chamber| chamber.state != ChamberServiceState::Ready)
        {
            return Err(invalid(
                "route replacement requires distinct known chambers and a ready successor",
            ));
        }
        let successor = self
            .chambers
            .get(successor_chamber_key)
            .expect("successor chamber was checked")
            .clone();
        let affected = self
            .route_members
            .values_mut()
            .filter_map(|binding| {
                if binding.target_cell_key == self.generation.cell_key
                    && binding.target_chamber_key == predecessor_chamber_key
                {
                    binding.target_chamber_key = successor_chamber_key.to_owned();
                    binding.target_image_digest = successor.image_digest.clone();
                    binding.target_image_epoch = successor.image_epoch;
                    binding.lane = successor.lane.clone();
                    Some(binding.route_member_key.clone())
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        let mut changed = !affected.is_empty();
        for groups in self.signal_routes.values_mut() {
            for group in groups {
                for route_member_key in &affected {
                    changed |= advance_route_for_member(group, route_member_key)?;
                }
            }
        }
        for group in self.target_routes.values_mut() {
            for route_member_key in &affected {
                changed |= advance_route_for_member(group, route_member_key)?;
            }
        }
        if !changed {
            return Err(invalid("predecessor has no replaceable route membership"));
        }
        self.advance(
            "chamber_routes_replaced",
            json!({
                "predecessor_chamber_key": predecessor_chamber_key,
                "successor_chamber_key": successor_chamber_key,
            }),
        )
    }

    pub fn publish_projection(
        &mut self,
        chamber_key: &str,
    ) -> Result<ChamberAuthorityProjection, CellError> {
        let record = self
            .chambers
            .get(chamber_key)
            .ok_or_else(|| invalid("cannot project unknown chamber"))?
            .clone();
        let projection_revision = self
            .projections
            .get(chamber_key)
            .ok_or_else(|| invalid("chamber omitted projection state"))?
            .next_revision;
        let mut routes_by_signal = BTreeMap::new();
        for signal_key in &record.declared_signal_keys {
            if let Some(groups) = self.signal_routes.get(signal_key) {
                let ready = self.ready_groups(groups);
                if !ready.is_empty() {
                    for group in &ready {
                        validate_signal_layer_relationship(
                            record.lane.clone(),
                            group,
                            &self.route_members,
                        )?;
                    }
                    routes_by_signal.insert(signal_key.clone(), ready);
                }
            }
        }
        let mut routes_by_target = BTreeMap::new();
        for target_key in &record.declared_target_keys {
            if let Some(group) = self.target_routes.get(target_key) {
                if let Some(ready) = self.ready_group(group) {
                    validate_layer_relationship(
                        record.lane.clone(),
                        &ready,
                        &self.route_members,
                    )?;
                    routes_by_target.insert(target_key.clone(), ready);
                }
            }
        }
        let mut projection = ChamberAuthorityProjection {
            cell_generation: self.generation.clone(),
            self_chamber_key: chamber_key.to_owned(),
            self_image_epoch: record.image_epoch,
            projection_revision,
            source_host_meta_authority_revision: self.revision,
            support_slice_keys: record.support_slice_keys,
            routes_by_signal,
            routes_by_target,
            projection_digest: String::new(),
        };
        projection.projection_digest = projection_digest(&projection)?;
        let state = self
            .projections
            .get_mut(chamber_key)
            .expect("projection state was checked");
        state.next_revision = state
            .next_revision
            .checked_add(1)
            .ok_or_else(|| invalid("projection revision overflow"))?;
        state.required = Some(projection.clone());
        state.applied = None;
        state.dirty = false;
        self.record(
            "projection_published",
            json!({
                "chamber_key": chamber_key,
                "projection_revision": projection.projection_revision,
                "projection_digest": projection.projection_digest,
            }),
        )?;
        Ok(projection)
    }

    pub fn acknowledge_projection(
        &mut self,
        acknowledgement: ProjectionAcknowledgement,
    ) -> Result<(), CellError> {
        if acknowledgement.cell_generation_key != self.generation.cell_generation_key {
            return Err(projection_invalid(
                "projection acknowledgement crossed generation",
            ));
        }
        let state = self
            .projections
            .get_mut(&acknowledgement.chamber_key)
            .ok_or_else(|| projection_invalid("acknowledgement names unknown chamber"))?;
        let required = state
            .required
            .as_ref()
            .ok_or_else(|| projection_invalid("chamber has no required projection"))?;
        let expected = ProjectionAcknowledgement::from(required);
        if acknowledgement != expected {
            return Err(projection_invalid(
                "projection acknowledgement differs from exact required projection",
            ));
        }
        state.applied = Some(acknowledgement.clone());
        self.record(
            "projection_acknowledged",
            json!({
                "chamber_key": acknowledgement.chamber_key,
                "projection_revision": acknowledgement.projection_revision,
                "projection_digest": acknowledgement.projection_digest,
            }),
        )
    }

    pub fn is_eligible(&self, chamber_key: &str) -> bool {
        let Some(chamber) = self.chambers.get(chamber_key) else {
            return false;
        };
        let Some(state) = self.projections.get(chamber_key) else {
            return false;
        };
        chamber.state == ChamberServiceState::Ready
            && !state.dirty
            && matches!(
                (&state.required, &state.applied),
                (Some(required), Some(applied))
                    if *applied == ProjectionAcknowledgement::from(required)
            )
    }

    pub fn validate_target_selection(
        &self,
        cell_generation_key: &str,
        source_chamber_key: &str,
        projection_revision: u64,
        target_key: &str,
        route_epoch: u64,
        selected_route_member_key: &str,
    ) -> Result<RouteDecision, RouteRejection> {
        self.validate_target_selection_at(
            cell_generation_key,
            source_chamber_key,
            projection_revision,
            target_key,
            route_epoch,
            selected_route_member_key,
            unix_time_ms(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn validate_target_selection_at(
        &self,
        cell_generation_key: &str,
        source_chamber_key: &str,
        projection_revision: u64,
        target_key: &str,
        route_epoch: u64,
        selected_route_member_key: &str,
        now_unix_ms: u64,
    ) -> Result<RouteDecision, RouteRejection> {
        if cell_generation_key != self.generation.cell_generation_key {
            return Err(RouteRejection::CrossGeneration);
        }
        let source = self
            .chambers
            .get(source_chamber_key)
            .ok_or(RouteRejection::SourceNotEligible)?;
        if source.state != ChamberServiceState::Ready {
            return Err(RouteRejection::SourceNotEligible);
        }
        let projection_state = self
            .projections
            .get(source_chamber_key)
            .ok_or(RouteRejection::StaleProjection)?;
        let projection = projection_state
            .required
            .as_ref()
            .ok_or(RouteRejection::StaleProjection)?;
        if projection.projection_revision != projection_revision
            || projection_state.applied.as_ref()
                != Some(&ProjectionAcknowledgement::from(projection))
        {
            return Err(RouteRejection::StaleProjection);
        }
        let group = projection
            .routes_by_target
            .get(target_key)
            .ok_or(RouteRejection::UnknownTarget)?;
        if group.route_epoch != route_epoch
            || !group
                .candidate_route_member_keys
                .iter()
                .any(|candidate| candidate == selected_route_member_key)
        {
            return Err(RouteRejection::StaleRoute);
        }
        let target = self
            .route_members
            .get(selected_route_member_key)
            .ok_or(RouteRejection::StaleRoute)?;
        if target.responsibility_kind != "task" || target.responsibility_key != target_key
        {
            return Err(RouteRejection::StaleRoute);
        }
        if source.lane != target.lane {
            return Err(RouteRejection::LayerViolation);
        }
        if !self.route_member_is_eligible_at(target, now_unix_ms)? {
            return Err(RouteRejection::StaleRoute);
        }
        let current = self
            .target_routes
            .get(target_key)
            .ok_or(RouteRejection::StaleRoute)?;
        if current.route_epoch != route_epoch
            || current.route_group_key != group.route_group_key
            || !current
                .candidate_route_member_keys
                .iter()
                .any(|candidate| candidate == selected_route_member_key)
        {
            return Err(RouteRejection::StaleRoute);
        }
        Ok(route_decision(target))
    }

    pub fn validate_route_delegation(
        &self,
        request: &RouteDelegationRequest,
    ) -> Result<RouteDecision, RouteRejection> {
        self.validate_route_delegation_at(request, unix_time_ms())
    }

    pub fn validate_route_delegation_at(
        &self,
        request: &RouteDelegationRequest,
        now_unix_ms: u64,
    ) -> Result<RouteDecision, RouteRejection> {
        if !cadenza_chamber::valid_execution_key(&request.trace_key, "trace")
            || !cadenza_chamber::valid_execution_key(
                &request.source_graph_execution_key,
                "graph-execution",
            )
            || !cadenza_chamber::valid_execution_key(
                &request.source_effect_key,
                "task-execution",
            )
            || request
                .source_inquiry_key
                .as_deref()
                .is_some_and(|key| !cadenza_chamber::valid_execution_key(key, "inquiry"))
            || request.idempotency_key.is_empty()
        {
            return Err(RouteRejection::CausalIdentityInvalid);
        }
        let source = self
            .chambers
            .get(&request.source_chamber_key)
            .ok_or(RouteRejection::SourceNotEligible)?;
        if source.image_epoch != request.source_image_epoch {
            return Err(RouteRejection::SourceNotEligible);
        }
        let projection = self
            .projections
            .get(&request.source_chamber_key)
            .and_then(|state| state.required.as_ref())
            .ok_or(RouteRejection::StaleProjection)?;
        let route = projection
            .routes_by_target
            .get(&request.target_key)
            .ok_or(RouteRejection::UnknownTarget)?;
        if route.route_group_key != request.route_group_key {
            return Err(RouteRejection::StaleRoute);
        }
        self.validate_target_selection_at(
            &request.cell_generation_key,
            &request.source_chamber_key,
            request.projection_revision,
            &request.target_key,
            request.route_epoch,
            &request.selected_route_member_key,
            now_unix_ms,
        )
    }

    pub fn validate_route_signal(
        &self,
        request: &RouteSignalRequest,
    ) -> Result<RouteDecision, RouteRejection> {
        self.validate_route_signal_at(request, unix_time_ms())
    }

    pub fn validate_route_signal_at(
        &self,
        request: &RouteSignalRequest,
        now_unix_ms: u64,
    ) -> Result<RouteDecision, RouteRejection> {
        if !cadenza_chamber::valid_execution_key(&request.trace_key, "trace")
            || !cadenza_chamber::valid_execution_key(
                &request.source_graph_execution_key,
                "graph-execution",
            )
            || request.source_effect_key != request.source_signal_emission_key
            || !cadenza_chamber::valid_execution_key(
                &request.source_signal_emission_key,
                "signal-emission",
            )
            || request.idempotency_key.is_empty()
        {
            return Err(RouteRejection::CausalIdentityInvalid);
        }
        if request.cell_generation_key != self.generation.cell_generation_key {
            return Err(RouteRejection::CrossGeneration);
        }
        let source = self
            .chambers
            .get(&request.source_chamber_key)
            .ok_or(RouteRejection::SourceNotEligible)?;
        if source.state != ChamberServiceState::Ready
            || source.image_epoch != request.source_image_epoch
        {
            return Err(RouteRejection::SourceNotEligible);
        }
        let state = self
            .projections
            .get(&request.source_chamber_key)
            .ok_or(RouteRejection::StaleProjection)?;
        let projection = state
            .required
            .as_ref()
            .ok_or(RouteRejection::StaleProjection)?;
        if projection.projection_revision != request.projection_revision
            || state.applied.as_ref()
                != Some(&ProjectionAcknowledgement::from(projection))
        {
            return Err(RouteRejection::StaleProjection);
        }
        let route = projection
            .routes_by_signal
            .get(&request.signal_key)
            .and_then(|groups| {
                groups
                    .iter()
                    .find(|group| group.route_group_key == request.route_group_key)
            })
            .ok_or(RouteRejection::StaleRoute)?;
        if route.route_epoch != request.route_epoch
            || !route
                .candidate_route_member_keys
                .contains(&request.selected_route_member_key)
        {
            return Err(RouteRejection::StaleRoute);
        }
        let current = self
            .signal_routes
            .get(&request.signal_key)
            .and_then(|groups| {
                groups
                    .iter()
                    .find(|group| group.route_group_key == request.route_group_key)
            })
            .ok_or(RouteRejection::StaleRoute)?;
        if current.route_epoch != request.route_epoch
            || !current
                .candidate_route_member_keys
                .contains(&request.selected_route_member_key)
        {
            return Err(RouteRejection::StaleRoute);
        }
        let target = self
            .route_members
            .get(&request.selected_route_member_key)
            .ok_or(RouteRejection::StaleRoute)?;
        if target.responsibility_kind != "signal"
            || target.responsibility_key != request.signal_key
        {
            return Err(RouteRejection::StaleRoute);
        }
        if !valid_signal_layer(source.lane.clone(), target.lane.clone()) {
            return Err(RouteRejection::LayerViolation);
        }
        if !self.route_member_is_eligible_at(target, now_unix_ms)? {
            return Err(RouteRejection::StaleRoute);
        }
        Ok(route_decision(target))
    }

    pub fn validate_peer_target(
        &self,
        decision: &RouteDecision,
    ) -> Result<(), RouteRejection> {
        self.validate_peer_target_at(decision, unix_time_ms())
    }

    pub fn validate_peer_target_at(
        &self,
        decision: &RouteDecision,
        now_unix_ms: u64,
    ) -> Result<(), RouteRejection> {
        if decision.target_cell_key != self.generation.cell_key
            || decision.target_cell_generation_key != self.generation.cell_generation_key
        {
            return Err(RouteRejection::CrossGeneration);
        }
        let binding = self
            .route_members
            .get(&decision.route_member_key)
            .ok_or(RouteRejection::StaleRoute)?;
        if route_decision(binding) != *decision {
            return Err(RouteRejection::StaleRoute);
        }
        if !self.route_member_is_eligible_at(binding, now_unix_ms)? {
            return Err(RouteRejection::StaleRoute);
        }
        Ok(())
    }

    fn ready_groups(&self, groups: &[DirectRouteGroup]) -> Vec<DirectRouteGroup> {
        groups
            .iter()
            .filter_map(|group| self.ready_group(group))
            .collect()
    }

    fn ready_group(&self, group: &DirectRouteGroup) -> Option<DirectRouteGroup> {
        let candidates = group
            .candidate_route_member_keys
            .iter()
            .filter(|key| {
                self.route_members
                    .get(*key)
                    .is_some_and(|binding| self.route_member_is_available(binding))
            })
            .cloned()
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return None;
        }
        Some(DirectRouteGroup {
            route_group_key: group.route_group_key.clone(),
            candidate_route_member_keys: candidates,
            selection: group.selection,
            route_epoch: group.route_epoch,
        })
    }

    fn route_member_is_eligible_at(
        &self,
        binding: &RouteMemberBinding,
        now_unix_ms: u64,
    ) -> Result<bool, RouteRejection> {
        if binding.valid_until_unix_ms <= now_unix_ms {
            return Err(RouteRejection::StaleRoute);
        }
        if binding.target_cell_key != self.generation.cell_key {
            return Ok(true);
        }
        if binding.target_cell_generation_key != self.generation.cell_generation_key {
            return Err(RouteRejection::CrossGeneration);
        }
        let chamber = self
            .chambers
            .get(&binding.target_chamber_key)
            .ok_or(RouteRejection::StaleRoute)?;
        if chamber.state == ChamberServiceState::Draining {
            return Err(RouteRejection::TargetDraining);
        }
        Ok(chamber.image_epoch == binding.target_image_epoch
            && self.is_execution_eligible(&binding.target_chamber_key))
    }

    fn route_member_is_available(&self, binding: &RouteMemberBinding) -> bool {
        if binding.target_cell_key != self.generation.cell_key {
            return true;
        }
        binding.target_cell_generation_key == self.generation.cell_generation_key
            && self
                .chambers
                .get(&binding.target_chamber_key)
                .is_some_and(|chamber| {
                    chamber.state == ChamberServiceState::Ready
                        && chamber.image_epoch == binding.target_image_epoch
                })
    }

    fn advance(&mut self, kind: &str, details: Value) -> Result<(), CellError> {
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("host meta-authority revision overflow"))?;
        for projection in self.projections.values_mut() {
            projection.dirty = true;
        }
        self.record(kind, details)
    }

    fn advance_private(&mut self, kind: &str, details: Value) -> Result<(), CellError> {
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("host meta-authority revision overflow"))?;
        self.record(kind, details)
    }

    fn record(&mut self, kind: &str, details: Value) -> Result<(), CellError> {
        let sequence = u64::try_from(self.evidence.len())
            .map_err(|_| invalid("host evidence sequence overflow"))?
            .checked_add(1)
            .ok_or_else(|| invalid("host evidence sequence overflow"))?;
        let previous_evidence_digest = self
            .evidence
            .last()
            .map(|evidence| evidence.evidence_digest.clone());
        let digest_source = json!({
            "sequence": sequence,
            "kind": kind,
            "outcome": "accepted",
            "cell_generation_key": self.generation.cell_generation_key,
            "host_meta_authority_revision": self.revision,
            "details": details.clone(),
            "previous_evidence_digest": previous_evidence_digest.clone(),
        });
        let evidence_digest = canonical_sha256(&digest_source).map_err(|error| {
            invalid(format!("host authority evidence is not canonical: {error}"))
        })?;
        self.evidence.push(HostAuthorityEvidence {
            sequence,
            kind: kind.to_owned(),
            outcome: "accepted".to_owned(),
            cell_generation_key: self.generation.cell_generation_key.clone(),
            host_meta_authority_revision: self.revision,
            details,
            previous_evidence_digest,
            evidence_digest,
        });
        Ok(())
    }
}

fn route_decision(binding: &RouteMemberBinding) -> RouteDecision {
    RouteDecision {
        route_member_key: binding.route_member_key.clone(),
        unit_key: binding.unit_key.clone(),
        unit_definition_revision: binding.unit_definition_revision,
        replica_key: binding.replica_key.clone(),
        target_cell_key: binding.target_cell_key.clone(),
        target_cell_generation_key: binding.target_cell_generation_key.clone(),
        target_slice_key: binding.target_slice_key.clone(),
        target_chamber_key: binding.target_chamber_key.clone(),
        target_image_digest: binding.target_image_digest.clone(),
        target_image_epoch: binding.target_image_epoch,
        assignment_epoch: binding.assignment_epoch,
        responsibility_kind: binding.responsibility_kind.clone(),
        responsibility_key: binding.responsibility_key.clone(),
        lane: binding.lane.clone(),
        valid_until_unix_ms: binding.valid_until_unix_ms,
    }
}

fn same_route_authority_except_validity(
    left: &RouteMemberBinding,
    right: &RouteMemberBinding,
) -> bool {
    let mut left = left.clone();
    let mut right = right.clone();
    left.valid_until_unix_ms = 0;
    right.valid_until_unix_ms = 0;
    left == right
}

fn unix_time_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn remove_route_candidate(
    group: &mut DirectRouteGroup,
    route_member_key: &str,
) -> Result<(), CellError> {
    let length = group.candidate_route_member_keys.len();
    group
        .candidate_route_member_keys
        .retain(|candidate| candidate != route_member_key);
    if group.candidate_route_member_keys.len() != length {
        group.route_epoch = group
            .route_epoch
            .checked_add(1)
            .ok_or_else(|| invalid("route epoch overflow"))?;
    }
    Ok(())
}

fn advance_route_for_member(
    group: &mut DirectRouteGroup,
    route_member_key: &str,
) -> Result<bool, CellError> {
    if !group
        .candidate_route_member_keys
        .iter()
        .any(|candidate| candidate == route_member_key)
    {
        return Ok(false);
    }
    group.route_epoch = group
        .route_epoch
        .checked_add(1)
        .ok_or_else(|| invalid("route epoch overflow"))?;
    Ok(true)
}

pub fn projection_digest(
    projection: &ChamberAuthorityProjection,
) -> Result<String, CellError> {
    chamber_projection_digest(projection).map_err(|error| {
        projection_invalid(format!("projection is not canonical: {error}"))
    })
}

fn validate_generation(generation: &CellGenerationIdentity) -> Result<(), CellError> {
    validate_identity(&generation.environment_key, "environment key")?;
    validate_identity(&generation.cell_key, "cell key")?;
    validate_identity(&generation.cell_generation_key, "cell generation key")
}

fn validate_chamber(record: &ChamberRecord) -> Result<(), CellError> {
    validate_identity(&record.chamber_key, "chamber key")?;
    validate_identity(&record.replica_key, "replica key")?;
    validate_identity(&record.source_slice_key, "source slice key")?;
    validate_digest(&record.image_digest)?;
    if record.image_revision == 0 || record.image_epoch == 0 {
        return Err(invalid("chamber image revision and epoch must be positive"));
    }
    validate_sorted_identities(
        &record.support_slice_keys,
        MAXIMUM_DECLARATIONS,
        "support slices",
    )?;
    validate_sorted_signal_names(
        &record.declared_signal_keys,
        MAXIMUM_DECLARATIONS,
        "signal declarations",
    )?;
    validate_sorted_signal_names(
        &record.observed_signal_keys,
        MAXIMUM_DECLARATIONS,
        "observed signals",
    )?;
    validate_sorted_identities(
        &record.declared_target_keys,
        MAXIMUM_DECLARATIONS,
        "target declarations",
    )
}

fn validate_route_groups(
    groups: &[DirectRouteGroup],
    route_members: &BTreeMap<String, RouteMemberBinding>,
) -> Result<(), CellError> {
    if groups.len() > MAXIMUM_ROUTE_GROUPS {
        return Err(invalid("signal route groups exceed V0 bounds"));
    }
    let mut keys = BTreeSet::new();
    for group in groups {
        validate_route_group(group, route_members)?;
        if !keys.insert(&group.route_group_key) {
            return Err(invalid("signal route group keys must be unique"));
        }
    }
    Ok(())
}

fn validate_replacement_epochs(
    existing: Option<&Vec<DirectRouteGroup>>,
    replacement: &[DirectRouteGroup],
) -> Result<(), CellError> {
    let Some(existing) = existing else {
        return Ok(());
    };
    let prior = existing
        .iter()
        .map(|group| (&group.route_group_key, group.route_epoch))
        .collect::<BTreeMap<_, _>>();
    if replacement.iter().any(|group| {
        prior
            .get(&group.route_group_key)
            .is_some_and(|epoch| group.route_epoch <= *epoch)
    }) {
        return Err(invalid("replacement route epoch must increase"));
    }
    Ok(())
}

fn validate_route_group(
    group: &DirectRouteGroup,
    route_members: &BTreeMap<String, RouteMemberBinding>,
) -> Result<(), CellError> {
    validate_identity(&group.route_group_key, "route group key")?;
    if group.route_epoch == 0 {
        return Err(invalid("route epoch must be positive"));
    }
    validate_sorted_identities(
        &group.candidate_route_member_keys,
        MAXIMUM_CANDIDATES,
        "route candidates",
    )?;
    if group.candidate_route_member_keys.is_empty()
        || group
            .candidate_route_member_keys
            .iter()
            .any(|candidate| !route_members.contains_key(candidate))
    {
        return Err(invalid("route candidates must name bound route members"));
    }
    if group.selection == RouteSelection::SingleFixed
        && group.candidate_route_member_keys.len() != 1
    {
        return Err(invalid("single_fixed routes require exactly one candidate"));
    }
    Ok(())
}

fn validate_layer_relationship(
    source_lane: ChamberLane,
    group: &DirectRouteGroup,
    route_members: &BTreeMap<String, RouteMemberBinding>,
) -> Result<(), CellError> {
    if group
        .candidate_route_member_keys
        .iter()
        .any(|candidate| route_members[candidate].lane != source_lane)
    {
        return Err(CellError::new(
            CellFailureCode::RouteRejected,
            "delegation cannot cross execution layers",
        ));
    }
    Ok(())
}

fn valid_signal_layer(source: ChamberLane, target: ChamberLane) -> bool {
    source == target
        || matches!(
            (source, target),
            (ChamberLane::Business, ChamberLane::MetaSupport)
        )
}

fn validate_signal_layer_relationship(
    source_lane: ChamberLane,
    group: &DirectRouteGroup,
    route_members: &BTreeMap<String, RouteMemberBinding>,
) -> Result<(), CellError> {
    if group.candidate_route_member_keys.iter().any(|candidate| {
        !valid_signal_layer(source_lane.clone(), route_members[candidate].lane.clone())
    }) {
        return Err(CellError::new(
            CellFailureCode::RouteRejected,
            "signal cannot cross this execution layer direction",
        ));
    }
    Ok(())
}

fn validate_route_member_binding(
    binding: &RouteMemberBinding,
    local_generation: &CellGenerationIdentity,
    chambers: &BTreeMap<String, ChamberRecord>,
) -> Result<(), CellError> {
    validate_identity(&binding.route_member_key, "route-member key")?;
    validate_identity(&binding.unit_key, "unit key")?;
    validate_identity(&binding.replica_key, "replica key")?;
    validate_identity(&binding.target_cell_key, "target cell key")?;
    validate_identity(
        &binding.target_cell_generation_key,
        "target cell-generation key",
    )?;
    validate_identity(&binding.target_slice_key, "target slice key")?;
    validate_identity(&binding.target_chamber_key, "target chamber key")?;
    validate_digest(&binding.target_image_digest)?;
    match binding.responsibility_kind.as_str() {
        "task" => validate_identity(&binding.responsibility_key, "responsibility key")?,
        "signal" => validate_signal_name(
            &binding.responsibility_key,
            "route-member responsibility",
        )?,
        _ => return Err(invalid("route-member responsibility kind is invalid")),
    }
    if binding.target_image_epoch == 0
        || binding.assignment_epoch == 0
        || binding.unit_definition_revision == 0
        || binding.valid_until_unix_ms == 0
    {
        return Err(invalid(
            "route-member revisions, epochs, and validity must be positive",
        ));
    }
    if binding.target_cell_key == local_generation.cell_key {
        if binding.target_cell_generation_key != local_generation.cell_generation_key {
            return Err(invalid(
                "local route member differs from the current cell generation",
            ));
        }
        let chamber = chambers
            .get(&binding.target_chamber_key)
            .ok_or_else(|| invalid("local route member names an unknown chamber"))?;
        if chamber.image_epoch != binding.target_image_epoch
            || chamber.image_digest != binding.target_image_digest
            || chamber.lane != binding.lane
        {
            return Err(invalid(
                "local route member differs from current chamber authority",
            ));
        }
    }
    Ok(())
}

fn validate_sorted_identities(
    values: &[String],
    maximum: usize,
    label: &str,
) -> Result<(), CellError> {
    if values.len() > maximum {
        return Err(invalid(format!("{label} exceed V0 bounds")));
    }
    let mut previous: Option<&str> = None;
    for value in values {
        validate_identity(value, label)?;
        if previous.is_some_and(|item| item >= value.as_str()) {
            return Err(invalid(format!(
                "{label} must be sorted and duplicate-free"
            )));
        }
        previous = Some(value);
    }
    Ok(())
}

fn validate_sorted_signal_names(
    values: &[String],
    maximum: usize,
    label: &str,
) -> Result<(), CellError> {
    if values.len() > maximum {
        return Err(invalid(format!("{label} exceed V0 bounds")));
    }
    let mut previous: Option<&str> = None;
    for value in values {
        validate_signal_name(value, label)?;
        if previous.is_some_and(|item| item >= value.as_str()) {
            return Err(invalid(format!(
                "{label} must be sorted and duplicate-free"
            )));
        }
        previous = Some(value);
    }
    Ok(())
}

fn validate_signal_name(value: &str, label: &str) -> Result<(), CellError> {
    let valid = value.len() <= 100
        && value.split('.').count() >= 2
        && value.split('.').all(|segment| {
            !segment.is_empty()
                && segment.as_bytes()[0].is_ascii_lowercase()
                && segment.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
                })
        });
    if !valid {
        return Err(invalid(format!("{label} contains an invalid signal name")));
    }
    Ok(())
}

fn validate_identity(value: &str, label: &str) -> Result<(), CellError> {
    let valid = !value.is_empty()
        && value.len() <= 200
        && value.as_bytes()[0].is_ascii_lowercase()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'-')
        });
    if !valid {
        return Err(invalid(format!("{label} is not a valid identity")));
    }
    Ok(())
}

fn validate_digest(value: &str) -> Result<(), CellError> {
    let valid = value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !valid {
        return Err(projection_invalid("image digest is invalid"));
    }
    Ok(())
}

fn valid_transition(from: ChamberServiceState, to: ChamberServiceState) -> bool {
    use ChamberServiceState::*;
    matches!(
        (from, to),
        (Starting, Ready)
            | (Starting, Failed)
            | (Ready, Draining)
            | (Ready, Failed)
            | (Draining, Stopped)
            | (Draining, Failed)
            | (Failed, Stopped)
    )
}

fn total_route_groups(
    signal_routes: &BTreeMap<String, Vec<DirectRouteGroup>>,
    target_routes: &BTreeMap<String, DirectRouteGroup>,
) -> usize {
    signal_routes.values().map(Vec::len).sum::<usize>() + target_routes.len()
}

fn invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::HostAuthorityInvalid, message)
}

fn projection_invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::ProjectionInvalid, message)
}
