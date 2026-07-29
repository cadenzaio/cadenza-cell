# Cadenza Cell Agent Contract

The workspace-level `../AGENTS.md` contract applies in full.

## Purpose

This repository owns the trusted cell substrate: containment planning and launch, chamber process custody, scoped capability brokers, trusted artifact/key/current-authority resolution, route-member interpretation, actor-owner resolution and residency routing, authenticated peer transport, runtime credential custody, evidence publication, and termination.

It does not own primitive semantics, database or durable placement/actor authority, chamber runtime semantics or loaded actor state, application scheduling, scaling intent, plugins, secrets, UI, CLI, agents, or memory.

## Required Reading

- `../docs/cadenza-intended-whole.md`
- `../docs/cadenza-environment.md`
- `../docs/cadenza-language-runtime-contract.md`
- `../docs/decisions/2026-07-13-trusted-cell-first-activation.md`
- `../docs/agent-harness/exec-plans/completed/2026-07-13-trusted-cell-first-activation-design.md`
- `../docs/agent-harness/exec-plans/completed/2026-07-14-multi-cell-static-placement-design.md`
- `../docs/contracts/cell-peer-transport/v0.md`
- `../docs/contracts/actor-distribution/v1.md`
- `../docs/agent-harness/exec-plans/completed/2026-07-20-distributed-actor-lifecycle-sprint-8-design.md`
- `../cadenza-chamber/contracts/v0.md`

## Commands

```bash
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets
```

## Boundary Rules

- A containment label is not evidence; privileged launch requires a measured signed plan.
- The launcher is not a generic OCI or shell interface.
- Credentials and provider objects never enter containment plans, chamber frames, callable input, logs, or evidence.
- No Docker socket, arbitrary command, arbitrary mount, ambient environment, or host network path may be introduced.
- Chambers receive opaque route-member keys only; endpoints, peer certificates, and transport credentials remain cell-private.
- TLS authentication does not replace current enrollment, generation, assignment, residency, route, lane, image, deadline, replay, and signature checks.
- Linux-only gVisor integration evidence is required before any privileged-containment claim.
