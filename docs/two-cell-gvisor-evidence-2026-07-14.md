# Two-Cell gVisor Evidence

Date: 2026-07-14

> Historical evidence: this controller-driven static-placement proof closed
> Sprint 6C. Sprint 7C.3 supersedes its startup-bundle and manual route-refresh
> lifecycle with database-authoritative autonomous cell convergence. The
> measurements below remain evidence for the containment and peer-transport
> boundaries only.

## Scope

This proof closes Sprint 6C at the process and network-conformance level. It ran
two distinct unprivileged `cadenza-cell` hosts on one isolated Linux VM. Each
host had its own generation, control key, transport key, certificate, TCP
listener, root launcher session, and signed startup bundle. Three source
chambers ran under separate `source_isolated_v0` gVisor containers.

The proof does not claim independent-host fault isolation, dynamic scheduling,
automatic reconciliation, exactly-once execution, or production attestation.

## Environment

- guest: ARM64 Ubuntu 24.04.4 under Lima and Apple Virtualization.
- kernel: Linux 6.8.0-134-generic.
- Rust: 1.97.0.
- Node: 22.23.1.
- PostgreSQL: 16.14.
- gVisor runsc: `sha256:71bd169bebaa7110188ba8fdb3cbd9e763127a3905bca9f675d2ee795e96bfbb`.

Measured runtime inputs:

- rootfs tree: `sha256:d5faa37387a53aa25975173bf93baf392303f3d469df194d8965b4ba29f90dc9`.
- chamber executable: `sha256:534a2d79c525ab637b567de332b0c34196acbe605beb04a2283e5193e9dbca1a`.
- Node executable: `sha256:d8fa08f79c8198c5a5ccc9faa5a69803052703fc9513f99e7200e0ab42e1d799`.
- TypeScript adapter manifest: `sha256:37755988b2fd0f0e6f4f15e8dda312e1edb77a264fd231872b8f492a274cac7c`.
- adapter dependency lock: `sha256:466a1e4faa250ca9413af2e62f60de0ab3970fb53e459132bd09573ef277cf10`.
- official TypeScript core: `sha256:cd7b416df954ee2166e20eb4dc6daf01db1fca9aa840741e77a272e7827a6fab`.

## Proved Behavior

The 75.8-second passing run established real authority through the current
PostgreSQL migrations and fixed gateway operations, then proved:

- a trusted-control source cell and a standard target cell activated only their
  exact assigned replica members.
- all revision-bound activation grants were consumed before residency
  publication advanced environment authority.
- transport-signed source, target, and audit member residencies verified and
  entered authority through `Placement.PublishResidency`.
- the target replica remained unroutable after only its business member was
  published and became routable only after its required meta-support member was
  also ready.
- both peers loaded the same exact route-member authority before accepting
  source selection or target ingress.
- a generated proxy performed remote inquiry/delegation and returned the
  composed business context with `total: 42`, without cell, placement, route,
  peer, credential, or exported graph topology fields.
- a generated signal forwarder delivered `business.order.created` from the
  business source to the remote meta-support chamber with no-forward ingress.
- route epoch refresh preserved behavior without changing authored tasks.
- `Cell.Suspend` removed target route authority; refresh failed closed and a
  later delegation returned transport failure without target execution start.
- chamber and peer evidence recorded signal ingress and fulfilled delegation
  without raw business context.
- both hosts drained and stopped every chamber. No runsc container, launcher
  bundle, Cadenza cgroup, cell listener, or Cadenza process remained.

## Contract Corrections

The proof found and repaired two boundary mismatches:

1. Residency publication advances environment authority, so every activation
   grant bound to the prior revision must be consumed before the first
   publication. The controller now activates the complete static set first.
2. The TypeScript adapter returns a debug execution envelope containing the
   composed context and exported graph. `cadenza-chamber` now normalizes that
   envelope to the composed context at the runtime boundary. Graph topology is
   not a distributed result and no longer nests across proxy hops.

## Validation

- `cadenza-chamber`: format, strict all-target/all-feature Clippy, and complete
  tests passed on macOS; Linux format and strict Clippy passed.
- `cadenza-cell`: format, strict all-target/all-feature Clippy, and complete
  tests passed on macOS; Linux format and strict Clippy passed.
- the ignored Linux-only `two_cell_environment` proof passed under root solely
  to exercise the approved launcher and gVisor boundary.

The previously agreed machine-sensitive core performance check remains
deferred until after a computer restart and is not evidence for this runtime
contract.
