use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use cadenza_chamber::{
    generated_actor_owner_endpoint_for_provenance, ActorEndpointAccess,
    ActorResidencyGrant, CellGenerationIdentity, GeneratedActorOwnerEndpoint,
};

use crate::{CellError, CellFailureCode};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorOwnerResolutionRequest {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub actor_object_key: String,
    pub actor_state_key_digest: String,
    pub requesting_cell_key: String,
    pub requesting_cell_generation_key: String,
    pub resolved_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorAssignmentOutcome {
    Created,
    Continued,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorAssignment {
    pub contract: String,
    pub version: String,
    pub assignment_key: String,
    pub environment_key: String,
    pub actor_object_key: String,
    pub actor_state_key_digest: String,
    pub actor_assignment_epoch: u64,
    pub placement_unit_key: String,
    pub unit_definition_revision: u64,
    pub owner_replica_key: String,
    pub owner_replica_assignment_epoch: u64,
    pub owner_cell_key: String,
    pub owner_cell_generation_key: String,
    pub owner_slice_key: String,
    pub owner_chamber_key: String,
    pub owner_image_digest: String,
    pub owner_image_epoch: u64,
    pub owner_route_member_key: String,
    pub outcome: ActorAssignmentOutcome,
    pub assigned_at_unix_ms: u64,
    pub valid_until_unix_ms: u64,
}

pub trait ActorOwnerResolver {
    fn resolve_owner(
        &self,
        request: &ActorOwnerResolutionRequest,
    ) -> Result<ActorAssignment, CellError>;

    fn relinquish_owner_assignments(
        &self,
        _request: &ActorAssignmentRelinquishRequest,
    ) -> Result<ActorAssignmentRelinquishResult, CellError> {
        Err(CellError::new(
            CellFailureCode::ActorAuthorityUnavailable,
            "actor assignment relinquishment is unavailable",
        ))
    }
}

impl<T: ActorOwnerResolver + ?Sized> ActorOwnerResolver for Box<T> {
    fn resolve_owner(
        &self,
        request: &ActorOwnerResolutionRequest,
    ) -> Result<ActorAssignment, CellError> {
        (**self).resolve_owner(request)
    }

    fn relinquish_owner_assignments(
        &self,
        request: &ActorAssignmentRelinquishRequest,
    ) -> Result<ActorAssignmentRelinquishResult, CellError> {
        (**self).relinquish_owner_assignments(request)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorAssignmentRelinquishRequest {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub owner_cell_key: String,
    pub owner_cell_generation_key: String,
    pub owner_chamber_key: String,
    pub owner_image_digest: String,
    pub owner_image_epoch: u64,
    pub requested_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorAssignmentRelinquishResult {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub owner_cell_key: String,
    pub owner_cell_generation_key: String,
    pub owner_chamber_key: String,
    pub owner_image_digest: String,
    pub owner_image_epoch: u64,
    pub relinquished_assignment_count: u64,
    pub relinquished_at_unix_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorInvocationAccess {
    Read,
    Write,
}

pub struct ActorInvocationRequest<'a> {
    pub actor_object_key: &'a str,
    pub actor_state_key: &'a str,
    pub source_task_key: &'a str,
    pub source_task_version_key: &'a str,
    pub access: ActorInvocationAccess,
    pub resolved_at_unix_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorInvocationRouteKind {
    Local,
    Remote,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorInvocationRoute {
    pub kind: ActorInvocationRouteKind,
    pub assignment: ActorAssignment,
    pub residency_grant: ActorResidencyGrant,
    pub endpoint: GeneratedActorOwnerEndpoint,
}

pub struct ActorOwnerCoordinator<R> {
    generation: CellGenerationIdentity,
    resolver: R,
}

impl<R: ActorOwnerResolver> ActorOwnerCoordinator<R> {
    pub fn new(
        generation: CellGenerationIdentity,
        resolver: R,
    ) -> Result<Self, CellError> {
        if !valid_key(&generation.environment_key)
            || !valid_key(&generation.cell_key)
            || !valid_key(&generation.cell_generation_key)
        {
            return Err(invalid("actor coordinator Cell generation is invalid"));
        }
        Ok(Self {
            generation,
            resolver,
        })
    }

    pub fn resolve(
        &self,
        invocation: ActorInvocationRequest<'_>,
    ) -> Result<ActorInvocationRoute, CellError> {
        if !valid_key(invocation.actor_object_key)
            || !valid_key(invocation.source_task_key)
            || !valid_key(invocation.source_task_version_key)
            || invocation.actor_state_key.is_empty()
            || invocation.actor_state_key.len() > 4_096
            || invocation.resolved_at_unix_ms == 0
        {
            return Err(invalid("actor invocation identity is invalid"));
        }
        self.resolve_digest(
            invocation.actor_object_key,
            &state_key_digest(invocation.actor_state_key),
            invocation.source_task_key,
            invocation.source_task_version_key,
            invocation.access,
            invocation.resolved_at_unix_ms,
        )
    }

    pub fn resolve_digest(
        &self,
        actor_object_key: &str,
        actor_state_key_digest: &str,
        source_task_key: &str,
        source_task_version_key: &str,
        access: ActorInvocationAccess,
        resolved_at_unix_ms: u64,
    ) -> Result<ActorInvocationRoute, CellError> {
        if !valid_key(actor_object_key)
            || !valid_digest(actor_state_key_digest)
            || !valid_key(source_task_key)
            || !valid_key(source_task_version_key)
            || resolved_at_unix_ms == 0
        {
            return Err(invalid("actor invocation authority is invalid"));
        }
        let request = ActorOwnerResolutionRequest {
            contract: "cadenza.actor-owner-resolution-request".to_owned(),
            version: "1.0.0".to_owned(),
            environment_key: self.generation.environment_key.clone(),
            actor_object_key: actor_object_key.to_owned(),
            actor_state_key_digest: actor_state_key_digest.to_owned(),
            requesting_cell_key: self.generation.cell_key.clone(),
            requesting_cell_generation_key: self.generation.cell_generation_key.clone(),
            resolved_at_unix_ms,
        };
        let assignment = self.resolver.resolve_owner(&request)?;
        validate_assignment(&assignment, &request)?;
        if assignment.valid_until_unix_ms <= resolved_at_unix_ms {
            return Err(stale("actor assignment expired before use"));
        }
        if assignment.owner_cell_key == self.generation.cell_key
            && assignment.owner_cell_generation_key != self.generation.cell_generation_key
        {
            return Err(stale(
                "actor assignment names a stale generation of this Cell",
            ));
        }
        let endpoint = generated_actor_owner_endpoint_for_provenance(
            &assignment.owner_chamber_key,
            assignment.owner_image_epoch,
            &assignment.owner_slice_key,
            source_task_key,
            source_task_version_key,
            actor_object_key,
            match access {
                ActorInvocationAccess::Read => ActorEndpointAccess::Read,
                ActorInvocationAccess::Write => ActorEndpointAccess::Write,
            },
        )
        .map_err(|_| invalid("actor endpoint provenance is invalid"))?;
        let residency_grant = ActorResidencyGrant {
            contract: "cadenza.actor-residency-grant".to_owned(),
            version: "1.0.0".to_owned(),
            environment_key: assignment.environment_key.clone(),
            actor_object_key: assignment.actor_object_key.clone(),
            actor_state_key_digest: assignment.actor_state_key_digest.clone(),
            assignment_key: assignment.assignment_key.clone(),
            actor_assignment_epoch: assignment.actor_assignment_epoch,
            placement_unit_key: assignment.placement_unit_key.clone(),
            unit_definition_revision: assignment.unit_definition_revision,
            owner_replica_key: assignment.owner_replica_key.clone(),
            owner_replica_assignment_epoch: assignment.owner_replica_assignment_epoch,
            owner_cell_key: assignment.owner_cell_key.clone(),
            owner_cell_generation_key: assignment.owner_cell_generation_key.clone(),
            owner_slice_key: assignment.owner_slice_key.clone(),
            owner_chamber_key: assignment.owner_chamber_key.clone(),
            owner_image_digest: assignment.owner_image_digest.clone(),
            owner_image_epoch: assignment.owner_image_epoch,
            valid_until_unix_ms: assignment.valid_until_unix_ms,
        };
        let kind = if assignment.owner_cell_key == self.generation.cell_key {
            ActorInvocationRouteKind::Local
        } else {
            ActorInvocationRouteKind::Remote
        };
        Ok(ActorInvocationRoute {
            kind,
            assignment,
            residency_grant,
            endpoint,
        })
    }

    pub fn relinquish(
        &self,
        owner_chamber_key: &str,
        owner_image_digest: &str,
        owner_image_epoch: u64,
        requested_at_unix_ms: u64,
    ) -> Result<ActorAssignmentRelinquishResult, CellError> {
        if !valid_key(owner_chamber_key)
            || !valid_digest(owner_image_digest)
            || owner_image_epoch == 0
            || requested_at_unix_ms == 0
        {
            return Err(invalid(
                "actor assignment relinquishment identity is invalid",
            ));
        }
        let request = ActorAssignmentRelinquishRequest {
            contract: "cadenza.actor-assignment-relinquish-request".to_owned(),
            version: "1.0.0".to_owned(),
            environment_key: self.generation.environment_key.clone(),
            owner_cell_key: self.generation.cell_key.clone(),
            owner_cell_generation_key: self.generation.cell_generation_key.clone(),
            owner_chamber_key: owner_chamber_key.to_owned(),
            owner_image_digest: owner_image_digest.to_owned(),
            owner_image_epoch,
            requested_at_unix_ms,
        };
        let result = self.resolver.relinquish_owner_assignments(&request)?;
        if result.contract != "cadenza.actor-assignment-relinquish-result"
            || result.version != "1.0.0"
            || result.environment_key != request.environment_key
            || result.owner_cell_key != request.owner_cell_key
            || result.owner_cell_generation_key != request.owner_cell_generation_key
            || result.owner_chamber_key != request.owner_chamber_key
            || result.owner_image_digest != request.owner_image_digest
            || result.owner_image_epoch != request.owner_image_epoch
            || result.relinquished_at_unix_ms == 0
        {
            return Err(invalid(
                "actor assignment relinquishment result differs from its request",
            ));
        }
        Ok(result)
    }
}

pub fn state_key_digest(state_key: &str) -> String {
    format!("sha256:{:x}", Sha256::digest(state_key.as_bytes()))
}

fn validate_assignment(
    assignment: &ActorAssignment,
    request: &ActorOwnerResolutionRequest,
) -> Result<(), CellError> {
    if assignment.contract != "cadenza.actor-assignment"
        || assignment.version != "1.0.0"
        || assignment.actor_assignment_epoch == 0
        || assignment.unit_definition_revision == 0
        || assignment.owner_replica_assignment_epoch == 0
        || assignment.owner_image_epoch == 0
        || assignment.assigned_at_unix_ms == 0
        || assignment.valid_until_unix_ms <= assignment.assigned_at_unix_ms
        || !valid_digest(&assignment.actor_state_key_digest)
        || !valid_digest(&assignment.owner_image_digest)
    {
        return Err(invalid("actor assignment shape is invalid"));
    }
    for value in [
        &assignment.assignment_key,
        &assignment.environment_key,
        &assignment.actor_object_key,
        &assignment.placement_unit_key,
        &assignment.owner_replica_key,
        &assignment.owner_cell_key,
        &assignment.owner_cell_generation_key,
        &assignment.owner_slice_key,
        &assignment.owner_chamber_key,
        &assignment.owner_route_member_key,
    ] {
        if !valid_key(value) {
            return Err(invalid("actor assignment identity is invalid"));
        }
    }
    if assignment.environment_key != request.environment_key
        || assignment.actor_object_key != request.actor_object_key
        || assignment.actor_state_key_digest != request.actor_state_key_digest
    {
        return Err(invalid(
            "actor assignment does not answer the requested authority identity",
        ));
    }
    Ok(())
}

fn valid_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'-')
        })
        && value.split(['.', '-']).all(|segment| !segment.is_empty())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::ActorAuthorityInvalid, message)
}

fn stale(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::ActorAuthorityStale, message)
}
