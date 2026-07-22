use std::sync::Mutex;

use cadenza_cell::{
    state_key_digest, ActorAssignment, ActorAssignmentOutcome,
    ActorAssignmentRelinquishRequest, ActorAssignmentRelinquishResult,
    ActorInvocationAccess, ActorInvocationRequest, ActorInvocationRouteKind,
    ActorOwnerCoordinator, ActorOwnerResolutionRequest, ActorOwnerResolver, CellError,
    CellFailureCode, CellGenerationIdentity,
};

struct FixtureResolver {
    assignment: ActorAssignment,
    requests: Mutex<Vec<ActorOwnerResolutionRequest>>,
}

struct RelinquishResolver {
    requests: Mutex<Vec<ActorAssignmentRelinquishRequest>>,
}

impl ActorOwnerResolver for RelinquishResolver {
    fn resolve_owner(
        &self,
        _request: &ActorOwnerResolutionRequest,
    ) -> Result<ActorAssignment, CellError> {
        unreachable!("relinquishment proof does not resolve an owner")
    }

    fn relinquish_owner_assignments(
        &self,
        request: &ActorAssignmentRelinquishRequest,
    ) -> Result<ActorAssignmentRelinquishResult, CellError> {
        self.requests.lock().unwrap().push(request.clone());
        Ok(ActorAssignmentRelinquishResult {
            contract: "cadenza.actor-assignment-relinquish-result".to_owned(),
            version: "1.0.0".to_owned(),
            environment_key: request.environment_key.clone(),
            owner_cell_key: request.owner_cell_key.clone(),
            owner_cell_generation_key: request.owner_cell_generation_key.clone(),
            owner_chamber_key: request.owner_chamber_key.clone(),
            owner_image_digest: request.owner_image_digest.clone(),
            owner_image_epoch: request.owner_image_epoch,
            relinquished_assignment_count: 7,
            relinquished_at_unix_ms: request.requested_at_unix_ms,
        })
    }
}

impl ActorOwnerResolver for FixtureResolver {
    fn resolve_owner(
        &self,
        request: &ActorOwnerResolutionRequest,
    ) -> Result<ActorAssignment, CellError> {
        self.requests.lock().unwrap().push(request.clone());
        Ok(self.assignment.clone())
    }
}

#[test]
fn resolves_local_owner_and_reduces_raw_key_to_a_digest() {
    let raw_key = "customer-secret-42";
    let resolver = FixtureResolver {
        assignment: assignment("cell.owner", "cell-generation.owner.0001", raw_key),
        requests: Mutex::new(Vec::new()),
    };
    let coordinator = ActorOwnerCoordinator::new(
        generation("cell.owner", "cell-generation.owner.0001"),
        resolver,
    )
    .unwrap();

    let route = coordinator.resolve(invocation(raw_key)).unwrap();

    assert_eq!(route.kind, ActorInvocationRouteKind::Local);
    assert_eq!(
        route.assignment.actor_state_key_digest,
        state_key_digest(raw_key)
    );
    assert_eq!(route.residency_grant.actor_assignment_epoch, 3);
    assert_eq!(route.endpoint.source_task_key, "task.order.increment");
    let serialized = serde_json::to_string(&route.assignment).unwrap();
    assert!(!serialized.contains(raw_key));
}

#[test]
fn resolves_remote_owner_without_accepting_a_caller_selected_endpoint() {
    let resolver = FixtureResolver {
        assignment: assignment("cell.remote", "cell-generation.remote.0007", "account-9"),
        requests: Mutex::new(Vec::new()),
    };
    let coordinator = ActorOwnerCoordinator::new(
        generation("cell.caller", "cell-generation.caller.0001"),
        resolver,
    )
    .unwrap();

    let route = coordinator.resolve(invocation("account-9")).unwrap();

    assert_eq!(route.kind, ActorInvocationRouteKind::Remote);
    assert_eq!(route.endpoint.chamber_key, "chamber.actor.0001");
    assert!(route
        .endpoint
        .endpoint_task_key
        .starts_with("task.internal.actor-owner."));
}

#[test]
fn rejects_foreign_answers_and_stale_local_generations() {
    let mut foreign =
        assignment("cell.remote", "cell-generation.remote.0001", "account-9");
    foreign.actor_state_key_digest = state_key_digest("another-account");
    let coordinator = ActorOwnerCoordinator::new(
        generation("cell.caller", "cell-generation.caller.0001"),
        FixtureResolver {
            assignment: foreign,
            requests: Mutex::new(Vec::new()),
        },
    )
    .unwrap();
    assert_eq!(
        coordinator
            .resolve(invocation("account-9"))
            .unwrap_err()
            .code,
        CellFailureCode::ActorAuthorityInvalid
    );

    let coordinator = ActorOwnerCoordinator::new(
        generation("cell.owner", "cell-generation.owner.0001"),
        FixtureResolver {
            assignment: assignment(
                "cell.owner",
                "cell-generation.owner.stale",
                "account-9",
            ),
            requests: Mutex::new(Vec::new()),
        },
    )
    .unwrap();
    assert_eq!(
        coordinator
            .resolve(invocation("account-9"))
            .unwrap_err()
            .code,
        CellFailureCode::ActorAuthorityStale
    );
}

#[test]
fn relinquishes_only_the_coordinators_cell_generation_and_exact_image() {
    let coordinator = ActorOwnerCoordinator::new(
        generation("cell.owner", "cell-generation.owner.0001"),
        RelinquishResolver {
            requests: Mutex::new(Vec::new()),
        },
    )
    .unwrap();

    let result = coordinator
        .relinquish("chamber.actor.0001", &digest('a'), 6, 10_000)
        .unwrap();

    assert_eq!(result.relinquished_assignment_count, 7);
    assert_eq!(result.owner_cell_key, "cell.owner");
    assert_eq!(
        result.owner_cell_generation_key,
        "cell-generation.owner.0001"
    );
    assert_eq!(result.owner_chamber_key, "chamber.actor.0001");
}

fn invocation(actor_state_key: &str) -> ActorInvocationRequest<'_> {
    ActorInvocationRequest {
        actor_object_key: "actor.order-counter",
        actor_state_key,
        source_task_key: "task.order.increment",
        source_task_version_key: "version.task.order.increment.0001",
        access: ActorInvocationAccess::Write,
        resolved_at_unix_ms: 10_000,
    }
}

fn generation(cell_key: &str, cell_generation_key: &str) -> CellGenerationIdentity {
    CellGenerationIdentity {
        environment_key: "environment.test".to_owned(),
        cell_key: cell_key.to_owned(),
        cell_generation_key: cell_generation_key.to_owned(),
    }
}

fn assignment(cell_key: &str, generation_key: &str, raw_key: &str) -> ActorAssignment {
    ActorAssignment {
        contract: "cadenza.actor-assignment".to_owned(),
        version: "1.0.0".to_owned(),
        assignment_key: "actor-assignment.order-counter.0003".to_owned(),
        environment_key: "environment.test".to_owned(),
        actor_object_key: "actor.order-counter".to_owned(),
        actor_state_key_digest: state_key_digest(raw_key),
        actor_assignment_epoch: 3,
        placement_unit_key: "placement-unit.orders".to_owned(),
        unit_definition_revision: 2,
        owner_replica_key: "replica.orders.0001".to_owned(),
        owner_replica_assignment_epoch: 4,
        owner_cell_key: cell_key.to_owned(),
        owner_cell_generation_key: generation_key.to_owned(),
        owner_slice_key: "slice.orders".to_owned(),
        owner_chamber_key: "chamber.actor.0001".to_owned(),
        owner_image_digest: digest('a'),
        owner_image_epoch: 6,
        owner_route_member_key: "route-member.orders.0001".to_owned(),
        outcome: ActorAssignmentOutcome::Continued,
        assigned_at_unix_ms: 9_000,
        valid_until_unix_ms: 20_000,
    }
}

fn digest(character: char) -> String {
    format!("sha256:{}", character.to_string().repeat(64))
}
