# Sprint 6D.4 Custody And Distribution Identity Closure

Date: 2026-07-15

Review status: accepted by the user on 2026-07-16.

## Verdict

Sprint 6D.4 satisfies its approved scope. The cell now owns durable local
execution-evidence custody and the identities created at distribution and
transport boundaries. Local and remote routing preserve one explicit causal
chain without exposing substrate identities to authored business context.

This is not final production security certification. Sprint 6D.5 owns ledger
publication and compaction; Sprint 6D.6 owns the final two-cell gVisor,
pressure, hostile-boundary, and recursive system review.

## Implemented Authority

- enrollment binds a purpose-separated evidence key with proof of possession.
- the cell receives the evidence seed and journal directory through exact
  pre-opened descriptors and verifies current enrollment before activation.
- one signed segmented journal per cell generation synchronizes each accepted
  record before returning `cell_durable` custody.
- recovery validates headers, frames, source and custody chains, batch roots,
  signatures, ownership, modes, names, locks, claims, and acknowledgements.
- normal admission and terminal reserve are bounded; no capacity recovery
  overwrites evidence.
- acknowledged signed segments remain local authority until Sprint 6D.5 can
  prove ledger-backed historical continuity.

## Causal Routing Result

- the core privately supplies exact task execution and inherited signal or
  inquiry causes to generated adapter support without changing authored task
  arguments.
- the source cell creates one `distribution-execution` identity only after
  route validation and durable admission.
- remote transport creates one `transport-attempt` identity immediately before
  each connection; local transport has none.
- the target continues the trusted trace and creates a new local graph
  execution rather than replacing trace identity.
- equal completed retries within the route deadline replay the stored substrate
  outcome; conflicting or indeterminate reuse fails closed.
- the short transport-envelope lifetime cannot expire the longer distribution
  guard.

Target idempotency is scoped to the active cell generation. A cell runtime
restart creates a new generation under the current lifecycle contract.
Same-generation journal reopening recovers custody history only; durable runtime
continuation and reconciliation remain deferred.

## Security Review

- authored context cannot create or override trace, graph, distribution,
  transport-attempt, evidence, chamber, or cell-generation authority.
- generic correlation is absent from official implementation contracts; its
  remaining source occurrences are negative assertions or historical review
  text.
- signal forwarding requires the source effect and signal-emission identities
  to be equal and correctly namespaced.
- root ingress rejects forged upstream source, distribution, or attempt fields.
- custody failure before local or peer affect prevents execution; loss after a
  possible affect is reported as indeterminate rather than safely retryable.
- evidence contains bounded identities, outcomes, and commitments, not raw
  contexts, callable source, credentials, transport keys, subjects, or
  principals.

## Coherent Creation Review

- **Intent and whole:** substrate complexity remains below business logic while
  execution stays causally interpretable.
- **Identity and affect:** core, chamber, source cell, networking cell, and
  target cell create only the identities for boundaries they control.
- **Relationships:** source effect, distribution, optional attempt, target
  ingress, and target graph are explicit paths of consequence.
- **Security:** private runtime context, authenticated envelopes, purpose-bound
  keys, bounded frames, and durable pre-affect evidence preserve legitimate
  affect.
- **Horizontal interpretation:** core, adapter, chamber, and cell use one
  explicit language-neutral causal vocabulary.
- **Temporal stewardship:** signed chains, recovery, equal evidence replay,
  decision records, and honest indeterminate outcomes preserve future
  interpretation.
- **Fragmentation test:** no generic correlation, duplicate custody path,
  business-result journal, or false exactly-once claim remains in scope.

## Validation Evidence

- TypeScript core: 18 files and 159 tests passed with the machine-dependent
  performance test deferred by user direction; typecheck and build passed.
- TypeScript chamber adapter: typecheck and artifact build passed; artifact
  digest is
  `sha256:e4a71aa11186f029aace0f6d33563a13daa8da3d033ec9fa0091a4dae345b24f`.
- chamber: all-target Rust suite passed 60 tests; formatting and clippy passed.
- cell native: all-target Rust suite passed 68 tests, including the real
  multi-process orchestration path; one PostgreSQL-dependent test remained
  explicitly ignored.
- cell Linux container: all-target compile passed; 35 library, 5 orchestrator,
  8 peer-transport, and 2 fixed-descriptor host-process tests passed.
- workspace agent harness passed.

## Deferred By Design

- physical deletion and compaction after ledger acknowledgement: Sprint 6D.5.
- restricted evidence processor, PostgreSQL ledger, and rebuildable projection:
  Sprint 6D.5.
- full updated two-cell gVisor run and final system-level pressure/security
  closure: Sprint 6D.6.
- runtime concurrency and detached evidence pump optimization: the separately
  approved chamber concurrency optimization pass.
- durable orchestration and same-generation runtime continuation: later
  lifecycle design.
