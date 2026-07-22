# Cadenza Cell

`cadenza-cell` is the trusted local host for contained Cadenza Chambers. It
turns current environment authority into bounded local runtime custody without
exposing host credentials, provider objects, topology, or arbitrary host
capabilities to Chambers or business callables.

## Responsibilities

Cell owns:

- exact environment-authority reads and generation-scoped host projections;
- Chamber lifecycle, placement convergence, drain, replacement, and stop;
- signed containment plans and the narrow Linux gVisor launcher boundary;
- local and peer routing for task, signal, intent, and actor operations;
- actor-owner resolution, residency grants, hydration, fenced commit, and
  assignment relinquishment;
- runtime-evidence custody, durable local journal, replay, acknowledgement,
  compaction, and transfer;
- autonomous Cell supply and trusted-control stem recovery.

Cell does not own primitive semantics, callable source, Chamber adapter
implementation, durable environment policy, arbitrary SQL, or business logic.

## Trust Boundaries

The unprivileged Cell process and the root-owned launcher are separate roles.
The Cell controls runtime identity, authority input, routing, evidence, and
termination. The launcher accepts one closed, signed containment shape and
invokes pinned `runsc`; it does not accept arbitrary commands, mounts,
environment variables, networking, or runtime flags.

For an authority operation, Chamber sends a revision-free request. Cell
verifies the exact gateway/runtime binding, rereads current authority through a
narrow reader, and constructs the revision-bearing request for the separate
gateway role. Credentials and provider implementations never cross into the
Chamber protocol.

Direct peers use TLS 1.3 mutual authentication pinned to enrolled Ed25519 SPKI
digests. TLS identity is only one check: current enrollment, generation,
assignment, residency, route, lane, image, deadline, replay, and signature
authority are independently enforced. The reserve/accept/proceed protocol
preserves whether remote execution may have started when a connection fails.

## Containment

The measured Linux profile uses:

- a digest-pinned gVisor installation;
- content-addressed read-only root filesystems;
- signed `trusted_control_v0` or `source_isolated_v0` plans;
- an unprivileged descriptor-only Cell host;
- no Chamber network, shell, arbitrary path, Docker socket, or ambient
  credential surface.

A containment label is not evidence. Privileged launch requires the exact
signed and measured plan. Rust memory safety, process separation, and TLS do
not by themselves constitute complete sandboxing.

## Distribution And Custody

Runtime placement converges from current PostgreSQL authority. Notifications
reduce latency, while bounded safety polling remains authoritative. Replacement
is successor-first; stale generations, routes, grants, assignments, and images
fail closed before affect.

Every consequential local or distributed transition carries explicit trace,
graph, distribution, source-effect, and attempt identity. Trusted execution
receives `cell_durable` custody only after synchronized journal append.
Acknowledged-prefix checkpoints permit bounded replay and deletion only after
durable equal acknowledgement.

The [module ownership map](./docs/module-ownership.svg) shows stable boundaries
between identity, host convergence, containment, Chamber custody, routing,
literal providers, actor coordination, and evidence custody. Cell does not own
durable desired state or placement policy.

## Validation

```bash
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets
cargo metadata --locked --format-version 1 > /dev/null
```

RC1 distributes Cell from its exact GitHub source tag. It is not a crates.io
package because its exact Chamber dependency is also source-bound; pretending
that dependency were registry-resolvable would make the package contract
false. The distributed release manifest binds both commits.

Several production-shaped tests are compiled only on Linux or require local
PostgreSQL, Node 24.18.0, pinned `runsc`, and the documented role setup. Portable
unit and protocol tests run without those facilities. Full integration tests
use a release workspace containing `cadenza-chamber`, `cadenza`, and
`cadenza-environment`; the CI workflow assembles those sibling checkouts
explicitly. See:

- [Cell host](./docs/cell-host.md)
- [Launcher service](./docs/launcher-service.md)
- [Activation issuer](./docs/activation-issuer-service.md)
- [Supply supervisor](./docs/cell-supply-supervisor.md)
- [Two-Cell gVisor evidence](./docs/two-cell-gvisor-evidence-2026-07-14.md)
- [Evidence ledger processing](./docs/execution-evidence-ledger-processing-closure-2026-07-17.md)
- [Scale and orchestration proof](./docs/scale-orchestration-system-closure-2026-07-20.md)

## Release Status

`0.1.0-rc.1` is a distributed-foundation release candidate with no production
support SLA. Security and containment claims are limited to the documented
deployment assumptions and measured evidence.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](./LICENSE).
