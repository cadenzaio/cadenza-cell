# Supply-Restart Lifecycle Evidence

Date: 2026-07-24

## Result

The supply-managed Cell lifecycle now preserves exact local custody through
provider outage, provider replacement, generation replacement, and final
release. The definitive Linux/gVisor proof passed:

```text
cargo test --locked --test autonomous_cell_convergence \
  desired_replica_state_supplies_and_releases_pre_enrolled_cells \
  -- --ignored --exact --nocapture

test result: ok. 1 passed; 0 failed
duration: 374.23 seconds
```

The proof ran as root in the dedicated Lima Linux environment, inside a
delegated transient systemd service with a neutral service name. PostgreSQL
authority came from a new isolated `initdb` cluster and was removed after the
run.

## Proven Lifecycle

- desired replica count two produced one supplied generation in each of two
  pre-enrolled Cells.
- four business delegations completed through the two-member route and durable
  evidence confirmed balanced sender-side selection.
- a bounded outage of both supply authority roles did not change either live
  Cell generation.
- terminating the supply provider preserved launcher custody; a new provider
  generation replaced, rather than adopted, both supplied Cell generations.
- both replacement Cells became ready, restored the two-member route, and
  completed a post-restart business delegation.
- desired replica count zero retired both business members, removed the route,
  produced stopped Cell-generation authority, and returned both supply
  profiles to dormant.
- teardown left no Cell, Chamber, activation issuer, supply provider, runsc
  container, launcher bundle, listener, proof directory, or Cadenza cgroup.

## Runtime Corrections

- local absence is represented by no member record. Dead `Absent`,
  `Preparing`, `FailedWaitingRetry`, and synthetic retry states were removed.
- pending activation custody is recorded before the activation-issuer
  boundary.
- withdrawal and replacement have explicit effects for cancelling a pending
  request/grant, cancelling a prepared Chamber through its retained control,
  and forgetting a stopped member only after stopped residency.
- empty Cell custody now requires no members, pending activation requests,
  issued grants, prepared Chambers, or routed members.
- a valid drain request received while exact local custody remains returns
  `CustodyPending`; only the exact matching provider generation, directive,
  and epoch are deferred on the bounded supply cadence. Other lifecycle
  rejections remain fatal.

## Validation

The final source passed:

- macOS focused convergence tests: `11` passed.
- Linux formatting: `cargo fmt --check`.
- Linux strict lint:
  `cargo clippy --locked --all-targets --all-features -- -D warnings`.
- Linux complete suite: `cargo test --locked --all-targets`, including `75`
  library tests and every non-ignored integration target.
- focused host hidden-custody and exact provider-response classification tests.
- the ignored Linux/gVisor lifecycle proof above.

The contained rootfs used the existing reproducibility authority:

- canonical rootfs:
  `sha256:ccbdf7bb35a6fc2d1cccaed8d75c13e983bbdffbc5b51d46d00537bf53b2ecee`.
- Chamber:
  `9851d9d5a64c03a3c06460ddc4a344cb8c9c4d10a2abeb7b82ac3195f974d8b8`.
- Node `24.18.0`:
  `6bf69d0eda41a12030d5f28d958cd09ce323bc0c13f1ab4d8bb426933aa08812`.
- TypeScript core:
  `4d3fa4699480afa1cd89d5a4afc3287c5e4391fab4636d5d78ad136f3a57438f`.
- adapter manifest:
  `93ca68bd3e11557a3563fdf39dc695b8ed4b25c5b8d5528712df3458bd7dadd2`.
- adapter lock:
  `1b07ea4b66608848bb9da39adac853c3b6b51ff6ea8b75e6427c12772a25b94a`.

## Proof-Harness Findings

Three environment findings were corrected without changing runtime source:

1. The shared VM PostgreSQL cluster retained cluster-wide roles from earlier
   proofs. A fresh temporary cluster avoided cross-proof role ownership.
2. An initially selected installed rootfs held an obsolete Chamber protocol
   and correctly failed closed with `protocol_version_mismatch`. Reassembly
   from the published measured inputs reproduced the canonical rootfs digest
   above.
3. Naming the enclosing transient service `cadenza-*` made the final cleanup
   scanner classify the proof service's own cgroup as leaked custody. The
   definitive run used a neutral unit name and the unchanged cleanup assertion
   passed.

These findings reinforce that privileged evidence must bind the authority
database, contained runtime inputs, and substrate namespace as explicitly as
the application behavior.

## Coherence Review

- **Whole:** the repair removes lifecycle complexity from business flows;
  supplied execution remains a coordination concern of the runtime.
- **Identity:** every cancellation and deferral is bound to the exact replica,
  assignment, slice, generation, directive, and epoch that owns it.
- **State:** no stopped or draining claim can coexist with hidden activation,
  prepared-process, member, or route custody.
- **Affect:** cancellation crosses the boundary that actually owns the
  process. Prepared Chambers are not delegated to the ready orchestrator.
- **Security:** no empty-custody fence was weakened, no surviving child is
  adopted, and no broad lifecycle failure is made retryable.
- **Temporal stewardship:** valid release waits for local convergence and then
  completes; uncertainty retains custody and retries instead of claiming
  absence.
- **Purpose:** the removed retry and member states had no production producer.
  The remaining states and effects each correspond to a live runtime
  responsibility.

No schema, durable authority contract, external protocol, or other repository
changed.
