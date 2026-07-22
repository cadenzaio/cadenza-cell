use serde::{Deserialize, Serialize};

use crate::{CellError, CellFailureCode};

pub const ACTOR_LIFECYCLE_EVIDENCE_CONTRACT: &str = "cadenza.actor-lifecycle-evidence";
pub const ACTOR_LIFECYCLE_EVIDENCE_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorLifecycleEvidence {
    pub contract: String,
    pub version: String,
    pub observed_at_unix_ms: u64,
    pub event_type: String,
    pub environment_key: String,
    pub cell_key: String,
    pub cell_generation_key: String,
    pub actor_object_key: Option<String>,
    pub actor_state_key_digest: Option<String>,
    pub actor_assignment_epoch: Option<u64>,
    pub trace_key: Option<String>,
    pub graph_execution_key: Option<String>,
    pub task_execution_key: Option<String>,
    pub actor_mutation_key: Option<String>,
    pub expected_state_version: Option<u64>,
    pub committed_state_version: Option<u64>,
    pub state_digest: Option<String>,
    pub result_digest: Option<String>,
    pub owner_chamber_key: Option<String>,
    pub owner_image_digest: Option<String>,
    pub owner_image_epoch: Option<u64>,
    pub endpoint_provenance_digest: Option<String>,
    pub execution_path: String,
    pub affected_assignment_count: Option<u64>,
    pub outcome: String,
    pub failure_class: Option<String>,
    pub evidence_digest: String,
}

pub trait ActorLifecycleEvidenceSink: Send + Sync {
    fn append_actor_lifecycle_evidence(
        &self,
        evidence: &ActorLifecycleEvidence,
    ) -> Result<(), CellError>;
}

pub struct DiscardActorLifecycleEvidence;

impl ActorLifecycleEvidenceSink for DiscardActorLifecycleEvidence {
    fn append_actor_lifecycle_evidence(
        &self,
        _evidence: &ActorLifecycleEvidence,
    ) -> Result<(), CellError> {
        Ok(())
    }
}

impl ActorLifecycleEvidence {
    pub fn seal(mut self) -> Result<Self, CellError> {
        self.evidence_digest.clear();
        self.validate_shape(false)?;
        self.evidence_digest = cadenza_chamber::canonical_sha256(
            &serde_json::to_value(&self)
                .map_err(|_| invalid("actor evidence is not serializable"))?,
        )
        .map_err(|_| invalid("actor evidence is not canonical"))?;
        self.validate_shape(true)?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), CellError> {
        self.validate_shape(true)?;
        let mut unsigned = self.clone();
        unsigned.evidence_digest.clear();
        let actual = cadenza_chamber::canonical_sha256(
            &serde_json::to_value(unsigned)
                .map_err(|_| invalid("actor evidence is not serializable"))?,
        )
        .map_err(|_| invalid("actor evidence is not canonical"))?;
        if actual != self.evidence_digest {
            return Err(invalid("actor evidence digest differs from its content"));
        }
        Ok(())
    }

    fn validate_shape(&self, require_digest: bool) -> Result<(), CellError> {
        if self.contract != ACTOR_LIFECYCLE_EVIDENCE_CONTRACT
            || self.version != ACTOR_LIFECYCLE_EVIDENCE_VERSION
            || self.observed_at_unix_ms == 0
            || !valid_key(&self.environment_key)
            || !valid_key(&self.cell_key)
            || !valid_key(&self.cell_generation_key)
            || !matches!(
                self.event_type.as_str(),
                "assignment_created"
                    | "assignment_continued"
                    | "assignment_failed"
                    | "assignment_relinquished"
                    | "invocation_routed"
                    | "hydration_succeeded"
                    | "hydration_failed"
                    | "commit_accepted"
                    | "commit_replayed"
                    | "commit_failed"
                    | "commit_outcome_committed"
                    | "commit_outcome_not_found"
                    | "commit_outcome_failed"
            )
            || !matches!(
                self.execution_path.as_str(),
                "local" | "remote" | "persistence" | "drain"
            )
            || !matches!(
                self.outcome.as_str(),
                "accepted"
                    | "continued"
                    | "created"
                    | "relinquished"
                    | "committed"
                    | "replayed"
                    | "not_found"
                    | "failed"
            )
            || self.failure_class.as_deref().is_some_and(|value| {
                !matches!(
                    value,
                    "unavailable"
                        | "stale"
                        | "conflict"
                        | "invalid_state"
                        | "pressure"
                        | "uncertain_commit"
                        | "evidence_custody"
                )
            })
            || (require_digest && !valid_digest(&self.evidence_digest))
        {
            return Err(invalid("actor evidence shape is invalid"));
        }
        if self.event_type == "assignment_relinquished" {
            if self.execution_path != "drain"
                || self.affected_assignment_count.is_none()
                || self.actor_object_key.is_some()
                || self.actor_state_key_digest.is_some()
                || self.actor_assignment_epoch.is_some()
                || self.trace_key.is_some()
                || self.graph_execution_key.is_some()
                || self.task_execution_key.is_some()
                || self
                    .owner_chamber_key
                    .as_deref()
                    .is_none_or(|value| !valid_key(value))
                || self
                    .owner_image_digest
                    .as_deref()
                    .is_none_or(|value| !valid_digest(value))
                || self.owner_image_epoch.is_none_or(|value| value == 0)
            {
                return Err(invalid("actor drain evidence discloses per-key identity"));
            }
            return Ok(());
        }
        if self
            .actor_object_key
            .as_deref()
            .is_none_or(|value| !valid_key(value))
            || self
                .actor_state_key_digest
                .as_deref()
                .is_none_or(|value| !valid_digest(value))
            || self
                .trace_key
                .as_deref()
                .is_none_or(|value| !cadenza_chamber::valid_execution_key(value, "trace"))
            || self.graph_execution_key.as_deref().is_none_or(|value| {
                !cadenza_chamber::valid_execution_key(value, "graph-execution")
            })
            || self.task_execution_key.as_deref().is_none_or(|value| {
                !cadenza_chamber::valid_execution_key(value, "task-execution")
            })
            || self.actor_assignment_epoch.is_some_and(|value| value == 0)
            || self
                .owner_chamber_key
                .as_deref()
                .is_some_and(|value| !valid_key(value))
            || self
                .owner_image_digest
                .as_deref()
                .is_some_and(|value| !valid_digest(value))
            || self.owner_image_epoch == Some(0)
            || self
                .endpoint_provenance_digest
                .as_deref()
                .is_some_and(|value| !valid_digest(value))
            || self
                .actor_mutation_key
                .as_deref()
                .is_some_and(|value| !valid_key(value))
            || self
                .state_digest
                .as_deref()
                .is_some_and(|value| !valid_digest(value))
            || self
                .result_digest
                .as_deref()
                .is_some_and(|value| !valid_digest(value))
        {
            return Err(invalid("actor evidence authority identity is invalid"));
        }
        Ok(())
    }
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
    CellError::new(CellFailureCode::EvidenceIntegrityFailed, message)
}
