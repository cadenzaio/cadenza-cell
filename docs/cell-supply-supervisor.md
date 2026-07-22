# Cell Supply Supervisor

## Purpose

`cadenza-cell-supply` realizes PostgreSQL-authorized process disposition for a
closed catalog of pre-enrolled local Cells. It is Rust substrate code, not a
meta slice, scheduler, enrollment service, infrastructure provider, or generic
process launcher.

PostgreSQL owns desired disposition. The provider owns local process custody.
Each Cell remains the signing authority for its own generation and Chamber
custody. A committed directive never means that a Cell is ready.

## Startup Surface

The Linux binary accepts exactly:

```text
cadenza-cell-supply serve --config-fd 3 --profile-root-fd 4 --signing-key-fd 5 --database-credential-fd 6
```

It rejects root execution before reading secrets. It receives no runtime path,
Cell key, command, argument, environment, mount, endpoint, or credential from
the command line. The four inherited descriptors contain canonical provider
configuration, a pre-opened profile root, an Ed25519 provider key, and the
purpose-separated provider PostgreSQL credential.

The provider takes an exclusive lock on the profile root. Its configured owner,
signing-key digest, protocol, generation epoch, and complete profile-catalog
digest must equal current PostgreSQL authority before it can become ready.

## Local Profile Contract

Each profile is a `0700` directory containing a `0400` canonical
`profile.json`. The manifest binds environment, provider, profile, Cell, and
exact member metadata. Its canonical SHA-256 digest is the launch-profile
digest registered in PostgreSQL.

The catalog has exactly these 22 members:

```text
activation-issuer-address
actor-assignment-database-credential
actor-commit-database-credential
actor-hydration-database-credential
actor-outcome-database-credential
authority-gateway-database-credential
cadenza-cell
certificate
control-signing-key
convergence-database-credential
database-credential
evidence-signing-key
host-config-template
launcher-address
ledger-database-credential
listener-address
observation-database-credential
reconciliation-database-credential
stem-recovery-database-credential
supply-lifecycle-database-credential
transport-key
journal-root
```

`cadenza-cell` is a regular `0500` file no larger than 64 MiB. Other files are
regular `0400` files no larger than 16 MiB. `journal-root` is a `0700`
directory. Every file digest and size is exact.

The provider opens profiles with Linux `openat2` beneath the pre-opened root,
forbidding symlinks and magic links. It verifies root catalog equality and
re-verifies ownership, type, mode, size, and digest immediately before every
launch. Unexpected profiles, files, drift, and replacement fail closed.

## Child Boundary

Every launch creates a fresh Cell generation key and a fresh `0700` generation
journal directory. The provider starts the verified executable through pinned
descriptor 25 with an empty environment, fixed working directory, no shell,
and the Cell's fixed descriptors 3 through 24. Source descriptors are first
duplicated above 63 so descriptor remapping cannot overwrite later sources.
The Cell closes descriptor 25 immediately.

The provider binds the provisioned listener and connects the provisioned
launcher and activation issuer itself. No dynamic endpoint or launch material
crosses PostgreSQL or a Cadenza graph.

The child receives a separate read-only supply-lifecycle credential on
descriptor 19. It cannot read authority tables or mutate directives. The
provider credential cannot publish Cell lifecycle, change desired state,
assign replicas, execute reconciliation actions, enroll Cells, or invoke the
Cell lifecycle reader.

Trusted-control profiles receive a separate stem-recovery credential on
descriptor 20. Standard profiles must contain the exact `disabled` sentinel.
The recovery role can resolve fenced stem custody only; it cannot run the stem,
mutate desired state directly, or use the authority gateway.

Every profile receives four distinct actor credentials on descriptors 21
through 24 for owner resolution, hydration, mutation commit, and unknown-outcome
resolution. Each login inherits only its exact PostgreSQL operation role. These
credentials are mandatory for all Cells and may not share a database principal
with each other or any other host credential.

## Lifecycle

At startup the Cell publishes signed `starting`, then signed `ready` after its
host dependencies are usable. The provider separately publishes bounded,
signed process observations. Placement can use the Cell only after current
Cell-signed `ready` authority exists.

For a demand-managed empty Cell:

1. PostgreSQL commits an exact `draining` directive.
2. The provider sends the exact directive key and epoch over the inherited
   control channel.
3. The Cell rereads the directive with its read-only credential, requires its
   local convergence inventory to be empty, publishes signed `draining`, and
   rejects new materialization, peer serving, and delegation.
4. PostgreSQL commits an exact `stopped` directive only after drain authority.
5. The Cell verifies it, publishes signed `stopped`, closes custody, responds,
   and exits.
6. The provider verifies child exit and publishes `dormant`.

Exact repeated control is idempotent. Stale, conflicting, skipped, or
unauthorized transitions are rejected. Unmanaged Cells retain their explicit
stop path and use `disabled` instead of a supply-lifecycle credential.

## Recovery And Custody

The provider processes one profile transition at a time and rereads authority
on a fixed five-second cadence. PostgreSQL notifications are hints only.
Provider generations are leased and non-overlapping. A restart observes the
current unexpired Cell generation and waits for it to stop or expire before
creating a successor.

The child reports host readiness before its Chamber inventory necessarily
finishes convergence. Provider `running` means process custody plus the exact
current Cell generation; placement still requires independent Cell-signed
`ready` authority, and application readiness still requires signed member
residencies and route projection acknowledgement. The provider never turns a
host-ready response into fabricated member readiness.

Children use Linux parent-death `SIGKILL`; the provider never adopts an
unowned child. Loss of provider custody closes the Cell control channel, which
ends host and launcher custody. A child is recorded in local custody before the
provider attempts its `running` observation, so an observation outage cannot
cause duplicate spawn. Unknown observation commits retain and retry the exact
signed bytes.

Transient PostgreSQL loss retains current children only until the provider's
conservative local authority deadline. Semantic conflicts terminate custody
immediately. `SIGTERM` and `SIGINT` publish provider `draining`, end child
custody, and publish provider `stopped`; an abrupt crash relies on parent-death
and generation expiry.

There is no local desired-state database, command queue, cloud retry engine,
generic SQL surface, arbitrary process API, child adoption path, or proactive
repacking policy.

Provider and supply-lifecycle PostgreSQL descriptors are restricted to Unix
sockets or loopback because these purpose-separated clients intentionally use
`NoTls`. Connection and authentication loss are normalized as provider
unavailability; semantic SQL rejection remains an authority conflict. Child
stderr stays on the operator-owned process boundary and never enters supply
observations, reconciliation evidence, or graph context.

## Validation

The Linux suite proves canonical profile closure, drift rejection, exact child
arguments and descriptors, real ELF process startup, ready framing, bounded
drop cleanup, parent-death cleanup across two generations, fixed CLI and root
rejection, strict Clippy, and the existing real multi-Chamber protocol path.
PostgreSQL tests separately prove literal role boundaries and lifecycle
fencing. The Sprint 7E.4 Linux/gVisor system proof adds one retained Cell and
two dormant demand profiles, desired-state-only scale-up and scale-down,
cross-Cell execution before and after provider restart, provider-database
outage, fresh successor generations, exact stopped residencies, dormant
profiles, and complete runtime cleanup.
