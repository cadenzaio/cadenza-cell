# Stem-Cell Convergence Evidence

Date: 2026-07-19

## Result

The approved Linux/gVisor Sprint 7D proof passed:

```text
cargo test --test autonomous_cell_convergence \
  two_real_cells_converge_database_authority_without_lifecycle_commands \
  -- --ignored --exact --nocapture

test result: ok. 1 passed; 0 failed
duration: 392.17 seconds
```

The proof ran in the provisioned `cadenza-linux-7d` environment with the
workspace bind-mounted read/write and a separate Cargo target volume.

## Proven Path

- two real unprivileged Cell hosts and separate generation journals.
- separate root launcher custody for each host's gVisor Chambers.
- contained reconciliation source and authority-access support Chambers.
- desired-state scale-up, assignment, materialization, route publication, and
  remote business execution without lifecycle controller commands.
- PostgreSQL role outage, fail-closed behavior, restoration, reconnect, and
  lease renewal.
- reassignment, no-churn quiescence, scale-down, draining, stopped residency,
  and route removal.
- Cell generation restart without withdrawn-target resurrection.
- source and target execution evidence attributed to the generation journals
  that actually produced it.
- final process, gVisor container, bundle, listener, and launcher cleanup.

## Corrections Required By The Proof

- registered exact host-generated reconciliation subjects.
- promoted the managed authority-support Chamber through the UID-bound issuer
  instead of weakening authority-mount admission.
- replaced coarse revision churn with semantic input and control revisions.
- extended the stem lease to five minutes with a two-minute renewal threshold.
- canonicalized route/member order and removed empty route groups.
- preserved correct residency and evidence generation provenance.
- separated five-minute activation authority from fifteen-minute containment
  custody so healthy Chambers do not die with the admission grant.

## Ordinary Suite

The final Linux ordinary suite passed 119 tests with 8 provisioned tests
explicitly ignored. Strict all-target Clippy and formatting checks passed. The
ignored autonomous proof above was then run separately and passed.
