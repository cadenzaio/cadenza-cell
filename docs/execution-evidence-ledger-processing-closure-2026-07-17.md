# Sprint 6D.5 Ledger Processing Closure

Date: 2026-07-17

Review status: accepted by the user on 2026-07-17.

## Verdict

Sprint 6D.5 satisfies its approved immutable-ledger, trusted-facade,
processor-activation, compaction, rebuild, and coherence scope. The ordinary
business path remains dependent only on bounded local custody. PostgreSQL is a
secondary immutable authority used asynchronously for durable publication and,
only after local replay history has aged out, for exact stale-replay equality.

This verdict does not close Sprint 6D.6. Full multi-cell gVisor pressure and
security closure, the later mature-system security review requested by the
user, and the explicitly deferred machine-relative performance rerun remain
separate gates.

## Compaction Authority

- physical deletion is limited to the oldest contiguous prefix whose exact
  ledger receipts are durably acknowledged.
- every record in that prefix is re-read and its record, source, custody,
  custody-entry, manifest, batch-root, and signature authority is re-verified.
- the cell publishes and fsyncs an evidence-key-signed checkpoint before any
  segment or acknowledgement is removed, then fsyncs the directory after the
  exact deletion set.
- the checkpoint is the authenticated predecessor for the first resident
  segment. It carries bounded source-chain state, custody and batch
  predecessors, the last immutable ledger commit, and a bounded contiguous
  replay suffix.
- startup validates canonical bytes, identity, digest, signature, monotonic
  boundaries, replay uniqueness and continuity, source bounds, and resident
  segment continuity. It completes deletion interrupted after checkpoint
  publication rather than inferring state from missing files.
- checkpoint or source pressure prevents publication and leaves the signed
  segments intact.

## Historical Replay

Resident and checkpoint-suffix equal replays remain entirely local. Only a
candidate with an explicit source sequence older than the recovered source
predecessor can invoke the historical provider. The request is exact and
bounded by environment, cell, cell generation, source, evidence key, and
capture digest.

The PostgreSQL role can execute only the literal historical lookup function; it
has no table or general reader authority. Equal authority returns the original
custody receipt. Absence, conflict, malformed results, or ledger outage fails
the stale replay closed. New in-sequence evidence does not query PostgreSQL and
continues under local custody authority.

## Projection And Pressure Review

- migration `006_execution_evidence_compaction.sql` is additive and introduces
  only the restricted historical replay function.
- all six evidence projections are dropped, recreated from immutable rows, and
  compared with their pre-rebuild results.
- journal high-water, terminal reserve, unacknowledged backlog, checkpoint
  bytes, replay count, and checkpoint source count remain explicitly bounded.
- source-bound exhaustion, ledger outage, and stale replay outage are covered
  by deterministic fail-closed tests. Machine-relative throughput thresholds
  were not changed and remain deferred until the agreed clean restart.

## Disclosure And Dead-Code Review

The checkpoint serializes no execution context, authority payload,
commitments, reporting source, callable source, SQL, endpoint, or credential.
The historical request carries only exact identity and digest fields. Database
credentials remain cell-owned fd inputs and are never exposed to a chamber or
serialized into facade payloads. Both PostgreSQL operations use fixed literal
SQL surfaces.

Strict all-target, all-feature Clippy reports no unused implementation. The
new public surface is limited to checkpoint inspection and the typed replay
provider contract. Repository scans found no deferred implementation markers
or generic database/capability fallback in this path. The target-gated
`derive_evidence_key` helper remains purposeful production Linux code and is
only dead-code-exempt on non-Linux validation hosts.

## Coherent Creation Review

- **Intended whole:** authors still express business logic and logical flow;
  evidence storage, retries, compaction, deployment, and distribution remain
  beneath that surface.
- **Identity:** semantic report, cell custody record, source chain, batch,
  attempt, ledger commit, checkpoint, and projection retain distinct owners and
  purposes.
- **Relationship and affect:** immutable ledger equality authorizes deletion;
  deletion never becomes authority for ledger truth, and historical lookup
  cannot enter the new-evidence path.
- **Interpretation:** canonical JSON is the neutral exchange form while Rust,
  TypeScript, and PostgreSQL each use native representations behind the shared
  contract.
- **Temporal stewardship:** source, custody, batch, checkpoint-generation, and
  commit predecessors preserve meaning before and after physical deletion.
- **Horizontal coherence:** projection rebuilds prove query views are derived,
  while canonical bytes and signed roots remain authority.
- **Fragmentation test:** no second evidence protocol, generic SQL client,
  unbounded local history, hidden recursive processor, or business-facing
  compaction concern was introduced.

## Validation Evidence

- environment-bootstrap build and all 40 tests passed, including exact
  historical equal/absent/conflict lookup, reader-role denial, and rebuild
  equality for all six projections.
- cell formatting and strict all-target, all-feature Clippy passed.
- all 41 cell library tests passed, including checkpoint tampering, source
  pressure, interruption after every post-checkpoint boundary, restart
  continuity, bounded local replay, exact historical equality, conflict,
  absence, and outage.
- the complete non-Linux cell suite passed 81 tests; one explicitly
  PostgreSQL/Node-dependent test remained ignored. The Linux-only gVisor suites
  remain the approved Sprint 6D.6 system gate.
- the prior Sprint 6D.5C two-cell Linux gVisor processor proof remains valid for
  activation and immutable publication; this pass does not claim a new 6D.6
  pressure or security result.

## Remaining Gates

- Sprint 6D.6 full multi-cell gVisor pressure, disclosure, and security closure.
- later mature-system security review.
- machine-relative performance rerun after a clean restart.
