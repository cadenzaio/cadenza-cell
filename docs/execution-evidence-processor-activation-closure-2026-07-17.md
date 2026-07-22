# Sprint 6D.5C Evidence Processor Activation Closure

Date: 2026-07-17

Review status: accepted by the user on 2026-07-17.

## Verdict

Sprint 6D.5C satisfies its approved processor-slice and activation scope. Each
conformance cell can activate the canonical TypeScript evidence processor,
drain its own signed custody batches through image-bound capability facades,
and obtain an immutable PostgreSQL commit without making the ledger part of
ordinary business execution success.

This is not final Sprint 6D.5 closure. Signed acknowledged-prefix compaction,
historical replay after deletion, full projection rebuild comparison, pressure,
disclosure, and repository dead-code review remain Sprint 6D.5D. The later
system security review requested by the user also remains explicit.

## Implemented Path

- the authority foundation pack registers one canonical processor slice and
  explicitly places one replica on each conformance cell after bootstrap
  handoff.
- the processor is an ordinary Cadenza graph whose authored task can reach only
  the exact generated custody and ledger facades approved by its runtime image.
- generated facades inject the chamber-owned processing trace into the
  operations that require it; authored source cannot replace that trace.
- each cell owns claim leasing, retry classification, attempt custody, the
  separate ledger credential, receipt verification, and exact acknowledgement.
- processor task observations are nonclaimable. The claim-scoped attempt chain
  and the ledger completion boundary preserve consequential processing evidence
  without recursively producing another ready batch.
- source and target cell hosts start concurrently, and startup residency is
  re-attested after the complete bundle is available so serial startup time
  cannot consume live placement authority.
- launcher process and bundle cleanup is idempotent and has a `Drop` backstop;
  partial termination cannot leave a stale gVisor bundle.

V0 placement remains explicit and static. Automatic one-processor-per-cell
reconciliation belongs to Sprint 7 orchestration.

## Authority And Security Review

- authored code receives no journal path, SQL, database endpoint, credential,
  generic capability callback, raw execution context, or mutable provider.
- source, image, slice, capability, operation, invocation, cell generation,
  claim, batch, root digest, receipt, and processing trace are checked at the
  boundary that owns them.
- the adapter injects trusted trace authority only for claim, renewal, release,
  and append operations. It does not add fields to strict operations that do not
  accept them.
- source materialization completion waits for cross-realm promises, async
  iterators, and nested signal inquiries. A callable cannot outlive and then
  use a graph node already destroyed by the host realm.
- adapter transport failure reports bounded child status and stderr while
  retaining the stricter frame-limit classification.
- PostgreSQL remains outside ordinary execution success: unavailable ledger
  work stays in bounded signed local custody for later processing.

No unresolved authority or coherence defect blocks 6D.5C. This conclusion is
limited to the implemented path and does not pre-approve the 6D.5D deletion
boundary.

## Coherent Creation Review

- **Intent and whole:** business authors still express only intended function
  and flow. Evidence transfer, storage, retry, deployment, and tracing remain
  below that surface.
- **Identity:** authored source, generated facade, runtime image, cell custody,
  batch, processing attempt, ledger receipt, and completion boundary each have
  a distinct owner and purpose.
- **Relationship and affect:** the only affect path is authored inquiry to an
  image-bound facade, chamber verification, cell-owned provider effect, and
  restricted immutable append.
- **Interpretation:** semantic runtime reports become chamber-bound evidence,
  signed cell custody, attempt facts, immutable ledger truth, and rebuildable
  views without changing vocabulary between layers.
- **Horizontal coherence:** canonical JSON and neutral contracts preserve the
  same meaning across TypeScript, Rust, PostgreSQL, macOS validation, and Linux
  containment.
- **Temporal stewardship:** source chains, custody sequences, claim attempts,
  commit receipts, completion boundaries, restart recovery, and equal replay
  make the transfer interpretable over time.
- **Fragmentation test:** no generic host API, second evidence protocol, hidden
  bootstrap execution, recursive evidence queue, ambient trace, or cleanup-only
  happy path was introduced.

Defects found by this review were repaired before closure: processor execution
before authority projection, source-sequence collision, recursively claimable
processor observations, forged processing trace, cross-realm promise
misclassification, premature inquiry quiescence, missing append trace,
residency expiry during startup, and leaked launcher bundles.

## Linux GVisor Evidence

The production-shaped Linux test ran two real cells, static placement, real
contained chambers, the canonical processor, signed local custody, restricted
PostgreSQL append, and final cleanup. It passed in `113.44s`.

The resulting immutable state contained:

- two committed batches and two cell generations.
- two `evidence_batch.accepted` processing attempts with outcome `accepted`.
- two `evidence_batch.append_started` processing attempts with outcome
  `started`.
- two terminal completion boundaries.
- no surviving `runsc` container and an empty launcher bundle directory.

Measured content authority:

- rootfs:
  `sha256-d5faa37387a53aa25975173bf93baf392303f3d469df194d8965b4ba29f90dc9`.
- TypeScript core artifact:
  `d786d74edeb9987b18da5a1da5f56cf00c7d560184639af825aa4cb8c963d0a2`.
- TypeScript adapter artifact:
  `960b6c9437b89126ab7c724e6b0b80221d3e5c16035857de77a785e6dbb15ab1`.
- chamber binary:
  `3fbd8aec5ba0b1826bc456dd13452e347f8917a27e07355e2ba4f3c8e418ce5f`.

## Validation Evidence

- environment bootstrap build passed; 39 of 39 tests passed, including real
  PostgreSQL authority, role-boundary, migration, and ledger tests.
- TypeScript core build passed. The functional suite passed 161 tests in 18
  files, including direct cross-realm source execution. Four machine-relative
  performance tests failed or timed out under current machine load and remain
  deferred until the agreed clean restart; no threshold was changed.
- chamber formatting, all-target tests, and strict all-feature clippy passed;
  65 tests passed.
- cell formatting, all-target tests, and strict all-feature clippy passed; 76
  tests passed and one explicitly PostgreSQL/Node-dependent native test remained
  ignored.
- strict all-target, all-feature clippy passed for chamber and cell in the
  Linux gVisor VM after synchronizing the final hostile adapter tests.
- the full two-cell Linux gVisor acceptance test passed and proved final
  runtime and bundle cleanup.
- the workspace agent harness passed before this closure update.

## Deferred By Design

- signed compaction checkpoint and contiguous acknowledged-prefix deletion:
  Sprint 6D.5D.
- historical replay after local deletion and fail-closed ledger lookup: Sprint
  6D.5D.
- complete projection rebuild comparison, pressure, disclosure, repository
  dead-code, and final 6D.5 coherence review: Sprint 6D.5D.
- automatic processor placement and reconciliation: Sprint 7.
- concurrent business task execution and detached evidence-pump optimization:
  the separately approved optimization pass after the first environment.
- machine-relative performance acceptance: deferred until a clean restart by
  explicit user direction.
- broader mature-system security review: retained as an explicit future gate.
