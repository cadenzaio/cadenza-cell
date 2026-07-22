# Linux gVisor Evidence

Date: 2026-07-13

## Environment

- host: Apple M1 Pro using Lima 2.1.4 with the Apple Virtualization framework.
- guest: isolated ARM64 Ubuntu 24.04.4 LTS VM with no shared host mounts.
- kernel: Linux 6.8.0-124-generic.
- cgroups: unified cgroup v2 with systemd 255.
- Rust: 1.97.0, native `aarch64-unknown-linux-gnu` tests and static
  `aarch64-unknown-linux-musl` contained fixtures.
- gVisor: `runsc release-20260706.0`, OCI spec 1.2.1.
- runsc SHA-256:
  `71bd169bebaa7110188ba8fdb3cbd9e763127a3905bca9f675d2ee795e96bfbb`.
- the downloaded runsc binary passed gVisor's published SHA-512 check before
  installation as a root-owned `0755` file.

## Positive Evidence

The Linux-only tests generated the real `trusted_control_v0` OCI document,
measured the root-owned content-addressed rootfs tree, independently measured
the pinned runsc file, invoked runsc directly, passed only host descriptor 3,
and spoke the bounded chamber protocol through that descriptor.

The final static chamber artifact had SHA-256:
`e69fdc5a178cfaa9faa533d0f45d45f527a96ee5a0ff48c79eb0e6e5fc18648f`.
It completed hello, status, and stop through the contained chamber executable.

The hostile fixture completed the same protocol only after proving:

- a deliberately setuid-root executable still ran with real/effective/saved UID
  and GID 65532.
- permitted, effective, ambient, and bounding Linux capability sets were empty.
- only `HOME=/`, `LANG=C.UTF-8`, `NODE_ENV=production`, and `TZ=UTC` existed.
- root and sysfs were read-only.
- visible mountpoints were exactly `/`, `/dev`, `/dev/pts`, `/dev/shm`, `/proc`,
  `/sys`, and `/tmp`; there were no bind, host-home, workspace, or virtiofs mounts.
- host loopback, external IP, and abstract Unix socket connections failed.
- only the fixture process was visible and descriptors above 3 did not persist.

The host independently observed the live systemd cgroup:

- `memory.max = 268435456`.
- `pids.max = 32`.
- `cpu.max = 100000 100000`.

These values matched the signed containment plan.

## Privileged Launcher Evidence

The final proof installed the release `cadenza-cell-launcher` as a root-owned
systemd socket-activated service. The cell test ran as unprivileged UID 501 with
effective GID 988 (`cadenza-cell`) and connected to the root-owned mode `0660`
Unix `SOCK_SEQPACKET` socket. The launcher verified `SO_PEERCRED`, the enrolled
Ed25519 cell signature, complete static plan, runtime and rootfs measurements,
deadline, and durable activation nonce before launch.

The service proof passed:

- natural chamber hello/status/stop and exit code 0 through the transferred
  `SCM_RIGHTS` descriptor.
- tampered signed-plan rejection before bundle creation.
- explicit cancellation only after `runsc state` established running custody.
- wall-clock deadline kill, reap, runsc deletion, and bundle removal.
- a synthetic exit-42 crash with 16 KiB stderr truncated to the signed 1 KiB
  limit and returned through typed status.
- cell disconnect termination and cleanup.
- activation-nonce replay rejection in one session and after a real systemd
  service restart.
- rejection of a different unprivileged UID even when that process could access
  the socket through the same OS group.

The synthetic crash executable SHA-256 was
`93abff67dfe9c13bb2061578c4506152a67bda655c142f40ce61d07b5ab8541d`.
Its canonical rootfs tree digest was
`1c6fd84512904256d64ceba87da6f2082e051c0720484a1296c61e9e47daadfb`.

After all proofs, `runsc list --format=json` returned no containers and no
launcher test bundle remained. The nonce ledger remained root-owned mode `0600`.

## Sprint 4C.3 Full Activation Evidence

The final ARM64 proof ran the complete first trusted-control activation through
the real gVisor chamber rather than an in-process chamber thread. The cell used
the same bounded descriptor-3 protocol while PostgreSQL and every credential
remained outside containment. The guest used Node 22.23.1 and PostgreSQL 16.14.

Measured inputs were:

- rootfs tree:
  `sha256:c54d089765dfcb0e48f03ad1bf70c3e5232626fc2d02fd77c638d1aa0fc25e55`.
- chamber executable:
  `sha256:055a734e68602ba43ab6db8b41751a7e7eb485d1efe12d2cfa75229533e6fd61`.
- Node executable:
  `sha256:d8fa08f79c8198c5a5ccc9faa5a69803052703fc9513f99e7200e0ab42e1d799`.
- TypeScript adapter manifest:
  `sha256:43390ea7384cf2ad4880e80345edff6e51944983a8a723a2a5d70c8c3f827e7b`.
- adapter dependency lock:
  `sha256:466a1e4faa250ca9413af2e62f60de0ab3970fb53e459132bd09573ef277cf10`.
- official TypeScript core:
  `sha256:37bf3320b2c6f97c1dca250e2e0f97ecd671b86581ad493f883a19c25d08f2cf`.
- authority gateway:
  `sha256:c546c4805d3d3bcd320b1590d2328ce31b6b72b1ddf807ea916f59c3c35b5bb8`.

The adapter manifest contains 148 sorted files: emitted adapter modules, a
minimal ESM package descriptor, and the installed production TypeScript
dependency selected from the measured lockfile. Independent macOS and Linux
builds produced the same manifest bytes and digest. Before the full run, the
rootfs passed a direct framed adapter-identify probe under `chroot`.

The signed full-activation cgroup limits were:

- `memory.max = 268435456`.
- `pids.max = 128`.
- `cpu.max = 100000 100000`.

The live test independently read and matched all three cgroup values. An earlier
attempt with `pids.max = 32` failed closed; the kernel recorded `fork rejected
by pids controller` when gVisor and Node reached that combined task ceiling.
The accepted 128 limit remains inside the static profile's maximum and does not
change network, mount, capability, UID/GID, memory, or CPU restrictions.

The passing proof performed:

- signed containment and five-component runtime measurement verification.
- independent PostgreSQL activation-authority read through its dedicated role.
- real adapter-manifest verification, Node startup, gateway artifact
  materialization, and chamber readiness.
- publication of containment, materialization, and readiness evidence.
- retirement of the real bootstrap login, termination of its sessions, proof of
  zero sessions, and proof that a fresh authentication attempt was rejected.
- publication of bootstrap-owner-retirement evidence without credentials or raw
  authentication errors.
- gateway delegation through the cell-owned authority session and fixed
  PostgreSQL provider.
- atomic transaction-created gateway-self-test evidence, authority revision
  `1 -> 2`, and `pending_activation -> operational` while bootstrap remained
  `handoff_ready`.
- exact durable idempotency replay and legal drain/stop with successful `runsc`
  exit.

## Sprint 5D Multi-Chamber Source Evidence

On 2026-07-14 the same isolated VM ran the complete four-chamber operational
source path under gVisor. One business source, one business target, one
meta-support signal consumer, and one successor business target were each
launched from a separately signed `source_isolated_v0` plan. Every chamber
verified a short-lived environment-root-signed operational activation grant,
current source authority, canonical source artifact, exact runtime support,
and the cell-signed containment measurement before materialization.

The passing proof performed:

- real TypeScript source materialization through protocol `0.5.0`.
- generated proxy delegation to the first business target.
- generated detached signal forwarding from `business` to `meta_support`, with
  target `no_forward` ingress.
- successor activation and projection acknowledgement before predecessor
  serialized quiescent drain and stop.
- post-replacement delegation to the successor with a distinct result.
- independent live cgroup checks for every chamber: `memory.max = 268435456`,
  `cpu.max = 100000 100000`, and `pids.max = 128`.
- successful orderly stop with `runsc list --format=json` returning no
  containers and no remaining test bundle or cgroup.

Measured inputs were:

- rootfs tree:
  `sha256:30a45004c059d081eaf49b93e197f0a2fe4bc9c730a71f6da80e1a22ea691029`.
- chamber executable:
  `sha256:5153055fcebe89c33c38581716a7c73b602e2002194e88d5d50873666c8ec733`.
- Node executable:
  `sha256:d8fa08f79c8198c5a5ccc9faa5a69803052703fc9513f99e7200e0ab42e1d799`.
- TypeScript adapter manifest:
  `sha256:32b3940784202dfde2ee6f3b7dc7e8a22b5bec64ded50f2a8373b7619ada65af`.
- adapter dependency lock:
  `sha256:466a1e4faa250ca9413af2e62f60de0ab3970fb53e459132bd09573ef277cf10`.
- official TypeScript core:
  `sha256:cd7b416df954ee2166e20eb4dc6daf01db1fca9aa840741e77a272e7827a6fab`.
- runsc:
  `sha256:71bd169bebaa7110188ba8fdb3cbd9e763127a3905bca9f675d2ee795e96bfbb`.

## Corrections Discovered On Linux

- OCI Linux keys must use camelCase.
- the user namespace requires explicit UID/GID mappings.
- systemd cgroup v2 must be selected explicitly in this VM environment.
- descriptor 3 requires runsc's explicit `--pass-fd=3:3` mapping.
- gVisor adds `HOME=/`; it is now explicit and signed.
- sysfs must be an explicit read-only mount rather than an implicit runtime mount.
- rootfs and runsc digests must be measured by launcher code, not accepted as
  caller assertions.
- a process-spawn receipt is premature; launch succeeds only after `runsc state`
  reports `running` and cancellation is enforceable.
- systemd `NoNewPrivileges=true` cannot be applied to the privileged launcher
  because it prevents gVisor from creating its gofer. The contained OCI process
  retains `noNewPrivileges=true` and empty capabilities.
- root configuration does not need byte-canonical JSON. It is root-owned and
  schema-validated; imposing transport canonicality on it rejected ordinary
  newline-terminated configuration without protecting authority.
- nonce replay state must survive launcher restart and therefore cannot remain
  an in-memory set.
- a runtime adapter artifact must include imported modules and installed
  production dependencies, not only its entrypoint; the chamber now verifies a
  closed manifest before Node starts.
- `pids.max = 32` is insufficient for the combined gVisor and Node runtime;
  trusted-control activation uses the measured bound of 128.

EROFS was evaluated with two byte-identical images built by `mkfs.erofs` 1.7.1.
Both dynamic glibc and static musl chamber binaries failed to load from EROFS
with `EFAULT` under this ARM64 gVisor release. The V0 profile therefore uses a
root-owned canonical content-addressed directory tree with read-only root,
`directfs=false`, and no overlay. EROFS remains a future compatibility
optimization, not a security assumption.

## Scoped Conclusion

The Linux evidence proves the production-shaped privilege split and process
custody from Sprint 4C.1 plus the complete Sprint 4C.3 first activation:
database credential custody outside containment, independent current-authority
reading, fixed authority brokering, exact gateway execution, real owner
retirement, atomic self-test and operational transition, durable replay, and
orderly termination. It remains measured host conformance rather than hardware
remote attestation or a production deployment attestation.
