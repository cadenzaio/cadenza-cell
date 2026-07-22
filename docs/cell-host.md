# Cell Host V0

The Linux `cadenza-cell` process is one unprivileged cell-generation host. It
does not accept paths, provider names, commands, arbitrary destinations, or
credentials through command-line values. Deployment opens and validates every
resource first, then passes the fixed descriptors below.

## Startup Shape

```text
cadenza-cell serve \
  --config-fd 3 \
  --certificate-fd 4 \
  --transport-key-fd 5 \
  --database-credential-fd 6 \
  --convergence-database-credential-fd 7 \
  --observation-database-credential-fd 8 \
  --listener-fd 9 \
  --control-fd 10 \
  --journal-directory-fd 11 \
  --evidence-signing-key-fd 12 \
  --control-signing-key-fd 13 \
  --launcher-fd 14 \
  --ledger-database-credential-fd 15 \
  --activation-issuer-fd 16 \
  --authority-gateway-database-credential-fd 17 \
  --reconciliation-database-credential-fd 18 \
  --supply-lifecycle-database-credential-fd 19 \
  --stem-recovery-database-credential-fd 20 \
  --actor-assignment-database-credential-fd 21 \
  --actor-hydration-database-credential-fd 22 \
  --actor-commit-database-credential-fd 23 \
  --actor-outcome-database-credential-fd 24
```

- fd 3: canonical `cadenza.cell-host-config` for one exact generation and its
  authority-projected peers.
- fd 4: the generation's enrolled transport certificate.
- fd 5: the matching transport private key.
- fd 6: deployment-owned PostgreSQL parameters for distribution and exact
  chamber activation reads.
- fd 7: a purpose-separated PostgreSQL login that inherits only the local
  convergence projection reader role. A second connection uses `LISTEN` only
  as a wake hint.
- fd 8: a purpose-separated PostgreSQL login that inherits only the cell
  generation and member residency observation appender role.
- fd 9: an already-bound TCP listener matching current enrollment authority.
- fd 10: a full-duplex canonical host-control stream.
- fd 11: an owner-only pre-opened journal directory for this cell generation.
- fd 12: the exact 32-byte evidence-signing seed whose public key and digest
  are current cell enrollment authority.
- fd 13: the exact 32-byte control-signing seed whose public key is current
  cell enrollment authority.
- fd 14: an already-connected Unix `SOCK_SEQPACKET` launcher session.
- fd 15: deployment-owned PostgreSQL parameters for a purpose-separated login
  that inherits only `cadenza_execution_ledger_appender`.
- fd 16: an already-connected Unix stream to the separate operational
  activation issuer. The cell receives no issuer private key or issuer
  database credential.
- fd 17: a purpose-separated authority-gateway login on trusted-control Cells,
  or the exact `disabled` sentinel on standard Cells.
- fd 18: a purpose-separated reconciliation-stem operation login on
  trusted-control Cells, or `disabled` on standard Cells.
- fd 19: a read-only supply-lifecycle login on supply-managed Cells, or
  `disabled` on unmanaged Cells.
- fd 20: a purpose-separated stem-recovery login on trusted-control Cells, or
  `disabled` on standard Cells. It can invoke only the atomic PostgreSQL
  recovery resolver and cannot execute reconciliation operations.
- fd 21: a purpose-separated actor-assignment login that can invoke only exact
  owner resolution. It cannot read state or commit mutations.
- fd 22: a purpose-separated actor-hydration login that can invoke only exact
  current-state hydration. It cannot resolve owners or write state.
- fd 23: a purpose-separated actor-commit login that can invoke only the
  fenced, idempotent mutation commit operation.
- fd 24: a purpose-separated actor-outcome login that can resolve only the
  durable outcome of one stable mutation key after an indeterminate commit.

All database descriptors must name distinct PostgreSQL principals, not merely
different connection strings for the same principal. Actor credentials are
required on standard and trusted-control Cells because actor ownership is an
ordinary runtime capability, not privileged environment control.

The process rejects root execution, unexpected argument shape, wrong descriptor
types, key/certificate drift, listener drift, control-key drift, noncanonical
input, unknown fields, and oversized frames before serving work.

## Autonomous Convergence

The cell reads one exact, bounded projection for its environment, cell, and
generation. A missing current generation observation is represented as
`generation_required` with the exact next cell-wide projection revision.
Malformed, stale, cross-generation, oversized, or digest-invalid authority
fails closed. A new generation begins a fresh residency transition lineage at
`materializing`; prior generations remain immutable evidence but cannot
constrain current transitions or authorize current routes.

The worker performs one explicit effect at a time: publish generation, request
an operational activation grant, prepare, publish `materializing`, activate,
apply the exact chamber projection, publish `ready`, replace routes, drain,
stop, and publish `stopped`. Preparation and activation are separate custody
phases. Serialized source authority is passed into the chamber; the cell never
materializes authored callables.

PostgreSQL notifications are wake hints only. Matching hints are coalesced and
the same projection is reread before affect. A five-second cadence remains as
the safety path if notifications are lost or disconnected. During an authority
outage, already installed route bindings remain usable only until their signed
residency/generation validity expires.

Long-lived authority providers reconnect after transport or PostgreSQL session
failure and repeat the exact bounded read or append once. A SQL response that
authoritatively rejects an operation is semantic failure and is never converted
into an outage retry. Reconnection preserves provider role separation and does
not cache or invent authority.

For actor execution, the Cell resolves one current owner without disclosing the
raw state key beyond the invocation path. PostgreSQL and transport authority use
only its SHA-256 digest. The owner Chamber proves that its core-resolved key
matches that digest before hydration. Reads hydrate current durable state;
writes submit one version-fenced candidate and expose buffered effects only
after durable acceptance. A lost commit response is resolved by the separate
outcome authority using the same stable mutation key.

Every trusted-control Cell resolves stem custody through the narrow recovery
credential before delivering a reconciliation trigger. PostgreSQL serializes
lease and singleton-assignment changes, selects one exact ready eligible
generation, retires unresolved predecessor work, and records immutable takeover
evidence. A standby never delivers. A committed takeover first returns to
ordinary convergence so the new stem and authority-support Chambers become
ready and the authority mount is promoted; only a later exact `owner` result
can deliver the private signal.

Notification hints and the same five-second safety cadence drive one coalesced
direct signal to the exact ready owner Chamber. The host permits one execution
in flight and one pending wake bit. It derives lease and generation identity
from current authority, never from the notification payload, and does not
forward this private signal. If no ready eligible trusted generation exists,
recovery fails closed and requires operator restoration of trusted supply.

Operational activation grants authorize admission for at most five minutes and
must be live when activation starts. Successful admission creates independent
signed Chamber containment custody capped at fifteen minutes. Grant expiry does
not kill an admitted Chamber; the launcher still terminates it at the exact
containment-plan expiry. Host configuration, launcher configuration, and both
runtime validators enforce the same fifteen-minute ceiling.

## Control Operations

The canonical control stream permits only:

- `delegate`: invoke one exact local source chamber. Generated support may then
  select a local or remote opaque route member.
- `stop`: drain and stop all registered chambers before the host reports
  stopped and exits.

An invalid control contract, version, request identity, or generation is fatal.
A delegation failure returns a typed `failed` status without inventing
authority or silently selecting another route. Chamber lifecycle, residency,
and route refresh are not controller commands.

## Evidence Custody

Fd 11 is never interpreted as a path. The cell opens owner-only files relative
to the directory, synchronizes each accepted record before returning
`cell_durable`, and seals immutable segments as evidence-key-signed custody
batches. The journal records bounded canonical observations for:

- launcher receipts, including signed plan and measured custody identity.
- chamber lifecycle and execution evidence.
- local distribution request and terminal outcome evidence.
- peer transport phase and outcome evidence.

Observations contain digest-bound identities and outcomes, not transport keys,
database credentials, raw business context, or initiating subject/principal
values.

After route validation, the host creates and journals one
`distribution-execution` identity before dispatch. Local dispatch carries no
transport attempt. Peer dispatch creates and journals one `transport-attempt`
per connection and signs both identities into the authenticated envelope. The
target continues the trace, uses the distribution identity for idempotency,
and journals acceptance and terminal outcome. Equal completed retries replay;
conflicting or indeterminate reuse fails closed.

Pinned peer TLS material is enrollment-scoped rather than generation-scoped.
The host verifies the certificate, Cell key, public-key reference, SPKI digest,
protocol, and active enrollment, then independently requires the generation
claimed by the signed peer control to be the exact current unexpired ready
generation in distribution authority. That verified generation remains bound
for the complete session. A supplied Cell can therefore restart with a fresh
generation without weakening generation fencing or mutating every retained
peer configuration.

The target guard remains live through the signed route deadline, independently
of the shorter peer-envelope lifetime. It is scoped to the active cell
generation. Under the current lifecycle contract a cell runtime restart creates
a new generation; reopening a journal for the same generation restores custody
authority only and does not authorize runtime continuation. Durable runtime
restart reconciliation remains outside V0.

Normal high-water, segment age, unacknowledged batch count, and total resident
bytes stop new delegation admission before affect. Terminal records for work
already admitted may use a separate bounded reserve; exhausting that reserve is
an evidence-integrity failure rather than a safe retry.

One processor may lease the oldest unacknowledged batch through generated,
image-bound capability tasks. The cell reconstructs canonical records, custody
entries, receipts, and a durable claim-scoped attempt chain from its journal;
authored source receives no host provider object. Ledger append uses only fd 15
and the fixed `append_execution_evidence_batch(jsonb)` function. A connection
failure is an unknown commit state: the claim and attempt chain survive so an
equal retry can verify the immutable batch, append its chained attempt suffix,
and recover the idempotent receipt. Authoritative SQL rejection or receipt
drift is an integrity failure rather than a transient outage. Only that exact
receipt may acknowledge the batch. The cell then re-verifies only the oldest
contiguous acknowledged prefix, publishes and fsyncs an evidence-key-signed
checkpoint, deletes that exact prefix, and fsyncs the journal directory.
Recovery uses the checkpoint as predecessor authority and completes interrupted
post-checkpoint deletion. A bounded replay suffix remains local; older explicit
stale replays require exact read-only ledger equality and fail closed when the
lookup is absent, conflicting, malformed, or unavailable. New in-sequence
evidence never depends on that lookup.

## Ownership Boundaries

- environment authority owns enrollment, placement, residency publication, and
  route derivation.
- the cell owns current local interpretation, transport custody, containment
  requests, chamber orchestration, and signed residency observation.
- the root launcher owns runsc invocation, process custody, kill, reap, delete,
  and bundle cleanup for the one configured cell control key.
- the chamber owns materialization, primitive ingress, composed-context
  outcomes, and chamber evidence.

The convergence worker is the only production path for chamber lifecycle,
residency publication, and route installation. Expiry or authority drift fails
closed.
