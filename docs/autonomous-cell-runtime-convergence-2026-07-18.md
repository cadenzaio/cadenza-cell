# Autonomous Cell Runtime Convergence Evidence

Date: 2026-07-18

## Claim

Sprint 7C proves that ordinary Cells can converge current database authority
into contained Chamber processes, signed runtime observations, and complete
local and remote route authority without controller-authored startup bundles,
lifecycle commands, residency publication, or route refresh.

The proof uses two unprivileged Cell hosts, separate launchers, one separate
unprivileged activation issuer, purpose-separated PostgreSQL credentials and
roles, separate cell-generation journals, and three concurrently contained
gVisor Chambers. The environment root key is not held by a Cell or Chamber.

## Proved Sequence

The Linux system proof performs the following sequence against a fresh
PostgreSQL database:

1. Start the issuer, launchers, and two empty ordinary Cells from descriptor
   configuration only.
2. Observe each Cell publish its required generation and capacity, then
   materialize all current assignments and publish member residency.
3. Hold multi-member activation until every required member is ready, install
   the database-derived routes, and complete a remote inquiry with result `42`.
4. Remove login authority from the runtime database roles and terminate their
   current PostgreSQL backends. No invented generation or residency transition
   appears, the last valid route remains installed only under its existing
   expiry, and distributed affect fails closed.
5. Restore role login. The long-lived providers reconnect, authority is reread,
   and the source Cell renews its residency without process replacement.
6. Advance the target image epoch. The target Cell makes the successor ready
   before stopping the predecessor, route authority moves to the successor,
   and the remote inquiry succeeds again.
7. Terminate both Cell hosts abruptly. Launcher disconnect custody removes all
   old-generation Chambers. Start new Cell generations; each receives the
   exact next cell-wide projection revision, begins a fresh residency lineage
   at `materializing`, creates fresh Chambers, restores routes, and completes
   the remote inquiry.
8. Withdraw the final target assignment. The Cell publishes draining and
   stopped evidence, terminates the Chamber, and the route disappears.

The run ends without remaining Cadenza processes, gVisor containers, bundles,
test cgroups, or listeners. The complete scenario took 146.55 seconds on the
recorded machine.

## Corrections Found By The Proof

The production-shaped test exposed seven contract defects or omissions:

1. Route-change notifications were scoped only to the changed target Cell,
   although the derived route can affect every source Cell. V0 now emits an
   environment-scoped wildcard wake hint; each Cell still rereads its exact
   authoritative projection before affect.
2. A source Cell initially derived only locally authored route requirements.
   It now also projects required runtime-support target proxies and signal
   forwarders.
3. Distribution and convergence projections generated different opaque member
   identities for the same route. One authority-owned `route_member_key`
   function now defines that identity for SQL and the in-memory authority.
4. Long-lived PostgreSQL providers treated transport loss as permanent. They
   now reconnect once after transport or session failure, while semantic SQL
   rejection is never retried as an outage.
5. Failure in the Linux test could leave launched children behind. Process,
   role-outage, launcher, Chamber, and bundle cleanup now have bounded guards.
6. A fresh generation was told only that a generation was required, causing it
   to guess projection revision `1`. PostgreSQL now supplies the exact next
   cell-wide projection revision.
7. Residency transition validation compared a new generation with the prior
   generation's terminal state. Residency history remains immutable, but each
   new generation now begins its own lineage at `materializing`.

## Authority And Failure Meaning

PostgreSQL remains semantic authority. Notifications only reduce latency. The
Cell performs one effect, rereads authority, and decides again. A provider may
reconnect after transport failure because no semantic outcome was accepted;
it must not convert an authoritative rejection into a retry loop.

An abrupt host restart creates a new Cell generation. Same-generation runtime
continuation is deliberately unsupported: journal recovery restores evidence
custody, not authority to recreate processes that belonged to a disconnected
launcher session.

## Operational Limits

Environment-wide wildcard notification is the correct V0 meaning because a
single target route change can alter projections for every source Cell. Its
wake fanout is potentially O(N) per change and can compound with renewal load.
This must be measured and later optimized with selective subscriptions or a
bounded invalidation index while preserving the same authoritative projection.

Lifecycle effects remain serialized. Concurrency is deferred to a measured
optimization pass after the first complete environment. The machine-relative
TypeScript performance threshold remains deferred by prior agreement and is
not used as closure evidence.

## Environment

- Linux 6.8.0-134-generic aarch64 in Lima `cadenza-gvisor`.
- gVisor `runsc` release-20260706.0, spec 1.2.1.
- Node.js 22.23.1.
- PostgreSQL 16.14.
- Rust 1.97.0.
