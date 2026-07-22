# Privileged Launcher Service

## Boundary

`cadenza-cell-launcher` is the root-owned Linux process that creates and retains
custody of `trusted_control_v0` gVisor containers. The long-running cell remains
unprivileged. The launcher is not a general container, process, command, mount,
or signal service.

The only commands are:

- `launch`: one cell-signed static containment plan plus exactly two role-fixed
  descriptors transferred together with `SCM_RIGHTS`: chamber control and
  execution custody.
- `status`: read the bounded state and stderr record for one launch handle.
- `stop`: cancel one launch handle with `runsc kill`, reap it, and remove its
  bundle.

Requests and responses are canonical JSON packets over Unix `SOCK_SEQPACKET`.
The service verifies `SO_PEERCRED` against the configured cell UID and effective
GID before reading a request. The dedicated cell service account should use the
`cadenza-cell` group as its primary group.

The launcher maps only chamber control to contained descriptor 3 and execution
custody to descriptor 4. Missing, duplicate, or additional descriptors are
rejected. Neither descriptor role can be selected by the request, and the
launcher does not interpret execution-custody frames.

## Authorization

The root-owned `/etc/cadenza/launcher-v0.json` file selects exactly one cell
UID/GID, enrolled Ed25519 public key, request bound, active chamber bound, and
maximum custody duration. The V0 hard ceiling is fifteen minutes. It must be
owned by root and must not be group- or
world-writable. `deploy/launcher-v0.example.json` documents the shape; its
placeholder identity and key are not usable configuration.

Every launch authorization binds the complete containment plan, cell public-key
reference, and custody deadline. The launcher independently verifies:

- the Ed25519 signature and exact SPKI shape.
- plan and custody validity within the configured maximum duration.
- deterministic plan identity and the complete static profile.
- the observed root-owned `runsc` file and content-addressed rootfs tree digests.
- one-use activation nonce in the root-owned durable nonce ledger.

Nonce reservation is persisted and fsynced before process creation. Expired
entries are pruned, the ledger is bounded, and replay remains rejected after a
launcher restart.

## Custody

`Launched` is returned only after `runsc state` reports `running`. A spawned
supervisor is not treated as established containment. From that point the
launcher owns the wall-clock deadline, explicit cancellation, cell disconnect,
forced kill, process reap, bounded stderr drain, runsc deletion, and bundle
removal.

The service itself cannot use systemd `NoNewPrivileges=true`: gVisor needs to
create its gofer and namespaces while establishing containment. The contained
OCI process still has `noNewPrivileges=true`, a non-root identity, and empty
capabilities. This distinction is required by the launcher's purpose.

## Systemd

Install the two units from `deploy/systemd/`, the launcher binary at
`/usr/local/libexec/cadenza/cadenza-cell-launcher`, and pinned `runsc` at
`/usr/local/libexec/cadenza/runsc`. Enable the socket, not a generic daemon API:

```bash
systemctl enable --now cadenza-cell-launcher.socket
```

The socket is `/run/cadenza/launcher.sock`, mode `0660`, owned by
`root:cadenza-cell`. The service owns `/run/cadenza`,
`/var/lib/cadenza/bundles`, and the root-owned nonce ledger at
`/var/lib/cadenza/launcher-nonces-v0.json`.

Linux acceptance evidence and exact fixture digests are recorded in
`docs/linux-gvisor-evidence-2026-07-13.md`.
