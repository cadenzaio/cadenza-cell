# Activation Issuer Service V0

`cadenza-activation-issuer` is a separate, unprivileged signing boundary. It
holds one environment's operational activation issuer key and a PostgreSQL
credential that inherits only `cadenza_operational_activation_issuer`.

```text
cadenza-activation-issuer serve \
  --listener-fd 3 \
  --config-fd 4 \
  --private-key-fd 5 \
  --database-credential-fd 6
```

The listener is a Unix stream socket. The service verifies `SO_PEERCRED`
against the configured cell UID, bounds active sessions and canonical frame
sizes, and exposes two exact commands:

- issue a grant, capped at five minutes, for one current Cell generation,
  replica assignment epoch, and slice before a fixed deadline.
- promote only the exact ready authority-access support member of the singleton
  reconciliation stem into the environment's existing operational authority
  mount.

There is no generic signing, mount mutation, or SQL operation.

The database first reserves canonical unsigned authority and returns its grant
digest plus delegated issuer identity. The service verifies that identity
against its configured SPKI and private key, signs only the grant digest, and
records the exact signature through the second fixed database function. It
returns the committed signed grant and public-key resolution. Database errors,
delegation drift, assignment drift, key mismatch, or response drift fail closed.

The issuer's long-lived PostgreSQL client reconnects once after transport or
session failure and repeats only the same idempotent reserve or record
operation. An authoritative SQL rejection is not a connectivity failure and is
never retried as one.

Promotion independently verifies the signed activation reservation, current
assignment, trusted Cell generation, exact authority slice and artifact, ready
Chamber residency, singleton stem placement, and existing mount anchor. It
preserves the mount key and records immutable transition evidence. The Cell
receives no mount-management database privilege.

The service must not run as root. Its private key and database credential are
opened by deployment before execution and are never passed to the cell. Socket
permissions and `SO_PEERCRED` are both required; either boundary alone is not
the authority check.
