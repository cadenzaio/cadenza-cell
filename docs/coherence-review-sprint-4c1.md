# Sprint 4C.1 Containment Coherence Review

Date: 2026-07-13

Review status: accepted by the user on 2026-07-13.

## Verdict

The portable contract foundation, Linux sandbox shape, privileged launcher
boundary, and chamber process custody are coherent. Sprint 4C.1 is complete
within its approved scope. No database credential, authority broker, gateway
execution, or operational-state mutation has entered the cell.

This is a scoped sprint acceptance, not final security certification. A broader
system-level security review is required after the trusted activation
architecture has matured and before production-readiness or multi-cell security
claims.

## Whole

The cell absorbs local containment, chamber custody, host capability mediation,
evidence, and termination so executable Cadenza logic can remain concerned with
its intended function. The cell is substrate code and does not extend Cadenza's
primitive semantics.

## Coherent Results

- `trusted_control_v0` is one deterministic, default-denied containment shape.
- plan identity binds the gVisor runtime, rootfs, executable artifacts, resource
  limits, fixed chamber entrypoint, environment, namespaces, and activation nonce.
- launcher policy independently recomputes plan identity and rejects runtime,
  command, environment, mount, capability, rootfs, or network drift.
- the cell signs the exact containment measurement with its enrolled Ed25519 key.
- the chamber independently resolves that key and rejects stale, mismatched,
  unsigned, or tampered privileged activation before artifact resolution.
- the cell/chamber protocol is bounded canonical JSON with explicit operations;
  it has no shell, SQL, generic host call, credential, provider, or socket payload.
- a shared bootstrap fixture proves the real remote path reaches the artifact
  boundary only after signed containment, handoff, authority, and capability checks.
- the synthetic artifact is deliberately unavailable, so no executable or
  authority-mutation claim is implied.

## Linux Evidence

The ARM64 Ubuntu/gVisor proof is recorded in
`docs/linux-gvisor-evidence-2026-07-13.md`. Real chamber protocol, hostile
boundary, content measurement, and cgroup checks pass.

## Launcher Separation Result

The production-shaped split now uses a root-owned systemd `SOCK_SEQPACKET`
service and an unprivileged cell client:

- wrong peer UID/GID, invalid signatures, altered plans, stale deadlines, replayed
  nonces, unknown handles, and malformed descriptor use fail closed.
- only the signed static plan and one launcher-created chamber descriptor cross
  the privilege boundary.
- a receipt is returned only after independently measured inputs agree and
  `runsc state` reports a running container.
- stderr bounds, deadline, cancellation, disconnect, crash, forced kill, delete,
  bundle cleanup, and reap are owned by the launcher.
- nonce replay remains rejected after a real launcher restart.

The detailed proof is in `docs/linux-gvisor-evidence-2026-07-13.md`. The gate is
closed for 4C.1. Introducing database credentials or authority mutation still
requires the separate Sprint 4C.2 design and review path already approved in the
parent plan.

## Deferred By Design

- credential custody and provider adapters: Sprint 4C.2.
- authority broker and deterministic authority gateway: Sprint 4C.2.
- real privileged activation and operational transition: Sprint 4C.3.
- placement, distribution, scaling, orchestration, and Firecracker: later sprints.
