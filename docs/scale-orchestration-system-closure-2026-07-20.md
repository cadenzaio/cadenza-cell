# Sprint 7G Scale And Orchestration Runtime Closure

Date: 2026-07-20

Review status: accepted by the user on 2026-07-20.

## Verdict

The Cell runtime now participates in one complete scale and orchestration
lifecycle without exposing deployment, placement, evidence processing, stem
recovery, or supply mechanics to business definitions. The definitive Linux
proof starts ordinary work from desired state, survives an authority-role
outage and active-stem loss, drains supplied capacity, resupplies a fresh Cell
generation, executes business work again, transfers durable evidence from both
control generations, and returns supplied capacity to dormant.

Sprint 7 is closed. Serialized Chamber execution remains the accepted baseline
until the later concurrency optimization pass.

## Runtime Contract

- Every active Cell has one stable, system-owned execution-evidence processor
  replica identity derived by the reconciliation stem.
- The processor is an ordinary contained Chamber member. It is not hidden host
  logic and receives only its narrow evidence facades.
- Processor placement creates no business demand and cannot keep demand-supplied
  capacity alive by itself.
- A Cell may exist and converge its processor, but ordinary members are not
  eligible there until that processor reports exact ready convergence.
- During release, ordinary members withdraw first. The processor then seals its
  open journal, processes a ready batch, requires durable acknowledgement of
  all remaining custody, drains, and stops. Only then may the supplied Cell
  lifecycle reach stopped and dormant.
- Ledger outage during graceful drain fails closed and intentionally retains
  the Cell while custody is not durable.

## Definitive Scenario

The Linux proof uses two retained trusted-control Cells and one demand-supplied
Cell. It proves this sequence:

1. The reconciliation stem derives one processor for each active Cell and
   blocks ordinary placement until local processor readiness.
2. Business demand starts the pre-enrolled supplied Cell and converges its
   processor before its ordinary member.
3. Remote business execution succeeds and its evidence reaches the immutable
   ledger.
4. A PostgreSQL role outage causes bounded fail-closed deferral. Connection
   recovery does not retry semantic authorization failures.
5. Loss of the active stem generation produces one fenced takeover at lease
   epoch 2 with immutable `owner_generation_unavailable` evidence.
6. Demand reduction withdraws ordinary work, flushes and withdraws the local
   processor, and advances the supplied Cell through draining, stopped, and
   dormant.
7. Fresh demand starts a new supplied generation. The same stable system
   processor identity receives a new assignment epoch and becomes ready before
   ordinary work.
8. Remote business execution succeeds again. Final release repeats the ordered
   custody and lifecycle drain.
9. Both control generations retain durable `distribution.completed` evidence,
   and final teardown leaves no Cell, Chamber, launcher, or test process.

## Findings Repaired

1. The original combined proof exposed that evidence processors were only
   explicitly placed. Automatic `per_cell` system placement now owns this
   deferred Sprint 6D.5 responsibility.
2. Supply reservation and processor placement could otherwise form a demand
   cycle. System processors are excluded from demand while supplied Cells are
   reserved deterministically for ordinary demand.
3. Directive and observation lag could schedule contradictory supply actions.
   Release now interprets current directive, observation, generation, ordinary
   assignment, residency, and processor assignment together.
4. Lost reconciliation responses reused one request identity across repeated
   graph invocations. Control operations now derive replay-safe identities from
   invocation idempotency.
5. PostgreSQL administrator termination surfaced as a permanent provider
   failure during lifecycle verification. The client now reconnects only for
   transport, SQLSTATE class `08`, and explicit administrator/crash startup
   failures; semantic conflicts and denials remain terminal.
6. Graceful processor drain previously did not require ledger acknowledgement.
   It now flushes custody and refuses drain while any unacknowledged batch
   remains.
7. The long hostile proof outlived its proof-only issuer delegation. The
   fixture now provisions enough bounded validity for the scenario. Real
   environments must renew issuer delegation before expiry.
8. The proof asserted retained local journal bytes after acknowledged
   compaction. Closure now asserts the authoritative durable ledger events
   instead of treating deleted local cache bytes as evidence.

## Security And Pressure

- Standard Cell, application, stem-control, convergence-reader, and authority
  gateway roles cannot directly create system units or system replicas.
- Only exact authority operations may register canonical processor support or
  commit derived replicas.
- No callable source, SQL, credential, endpoint, provider handle, or business
  context enters planner snapshots, placement contracts, Chamber input, or
  execution evidence.
- Stable identities and deterministic action ordering prevent no-op churn.
- Journal, batch, retry, action, snapshot, and replay surfaces remain bounded.
- Processor failure or ledger unavailability can preserve supplied capacity;
  this is deliberate custody protection, not hidden demand.

## Validation Evidence

- `cadenza/environment-bootstrap`: typecheck and build passed; all 19 files and
  107 tests passed, including migration 012, hostile roles, replay, pressure,
  reconciliation, supply, recovery, and convergence.
- `cadenza-cell`: formatting, strict all-target/all-feature Clippy, and the full
  all-target test suite passed.
- `cadenza-chamber`: formatting, strict all-target/all-feature Clippy, and the
  full all-target test suite passed; generated stem fixtures are byte-identical
  across Cell and Chamber.
- definitive Linux proof:
  `scale_orchestration_survives_stem_loss_and_resupplies_fresh_capacity` passed
  with `1 passed`, `0 failed` in `711.59s`.
- final database state recorded lease epoch 2, one takeover record, one system
  processor identity per enrolled Cell, two complete supplied-Cell
  `running -> draining -> stopped` cycles, final dormant supply, and durable
  `distribution.completed` records for both control generations.
- final process inspection found no Cell, Chamber, launcher, issuer, or supply
  process left running.

## Remaining Boundaries

- Permanent abrupt Cell loss can lose local evidence that was never transferred
  from that machine. Cross-host replication of local custody is not part of
  this sprint.
- Production issuer delegation needs explicit renewal before expiry.
- PostgreSQL recovery and availability remain substrate responsibilities.
- Chamber concurrency and machine-relative performance remain explicitly
  deferred optimization and measurement passes.
- A later mature-system security review remains required as the environment
  gains more authority slices.
