import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";

import pg from "../../../cadenza-environment/packages/environment-bootstrap/node_modules/pg/lib/index.js";
import {
  canonicalizeJson,
  createExecutionEvidenceProcessorAssets,
  generateBootstrapCase,
  PostgresBootstrapStore,
  sha256Digest,
} from "../../../cadenza-environment/packages/environment-bootstrap/dist/index.js";

const { Pool } = pg;
const operationRunKey = Date.now().toString(36);
const operationFunctions = {
  "RuntimeSlice.Register": "runtime_slice_register",
  "Cell.Enroll": "cell_enroll",
  "Placement.DefineUnit": "placement_define_unit",
  "Placement.DefineReplica": "placement_define_replica",
  "Placement.AssignReplica": "placement_assign_replica",
};

const [inputPath, outputPath] = process.argv.slice(2);
if (!inputPath || !outputPath) {
  throw new Error("usage: prepare_autonomous_cell_authority.mjs INPUT OUTPUT");
}

const setup = JSON.parse(await readFile(inputPath, "utf8"));
const pool = new Pool({ connectionString: setup.admin_database_url, max: 5 });
const fixture = JSON.parse(
  await readFile(
    resolve(
      import.meta.dirname,
      "../../../cadenza-environment/contracts/environment-bootstrap/fixtures/v0-bootstrap-foundation.json",
    ),
    "utf8",
  ),
);
const root = generateKeyPairSync("ed25519");
const issuer = generateKeyPairSync("ed25519");
const input = structuredClone(fixture.case.input);
input.first_cell = {
  ...input.first_cell,
  cell_key: setup.source_cell.cell_key,
  cell_public_key_ref: setup.source_cell.cell_public_key_ref,
  transport_public_key_ref: setup.source_cell.transport_public_key_ref,
  transport_key_digest: setup.source_cell.transport_key_digest,
  evidence_public_key_ref: setup.source_cell.evidence_public_key_ref,
  evidence_key_digest: setup.source_cell.evidence_key_digest,
  internal_endpoint: setup.source_cell.internal_endpoint,
};
const generated = await generateBootstrapCase({
  input,
  seedPacks: structuredClone(fixture.case.seed_packs),
  runtimeRequirement: structuredClone(fixture.case.handoff.runtime_requirement),
  activationPolicyRef: fixture.case.handoff.activation_policy_ref,
  signer: {
    keyId: input.root_key_id,
    algorithm: "ed25519",
    publicKeySpkiBase64: root.publicKey
      .export({ format: "der", type: "spki" })
      .toString("base64"),
    async sign(value) {
      return sign(null, value, root.privateKey);
    },
  },
  now: monotonicClock(),
});
const processorAssets = createExecutionEvidenceProcessorAssets(
  setup.runtime_components,
);
try {
  await new PostgresBootstrapStore(pool, generated.keyResolutions).bootstrap(
    generated.case,
  );
  await establishOperationalAuthority(
    pool,
    fixture,
    setup,
    [processorAssets.registration],
  );
  for (const source of setup.sources) {
    await call(
      pool,
      setup,
      "RuntimeSlice.Register",
      sourcePayload(source),
    );
  }
  await call(
    pool,
    setup,
    "RuntimeSlice.Register",
    processorAssets.registration,
  );
  await call(
    pool,
    setup,
    "Placement.DefineUnit",
    processorAssets.placement_unit,
  );
  const targetCells = setup.target_cells ?? [setup.target_cell];
  for (const [index, targetCell] of targetCells.entries()) {
    await enrollTargetCell(pool, setup, targetCell, index + 1);
  }
  for (const placement of setup.placements) {
    if (placement.unit) {
      await call(pool, setup, "Placement.DefineUnit", placement.unit);
    }
    await call(pool, setup, "Placement.DefineReplica", placement.replica);
    if (placement.assignment) {
      await call(pool, setup, "Placement.AssignReplica", placement.assignment);
    }
  }
  for (const actorPlacement of setup.actor_placements ?? []) {
    await asRole(
      pool,
      "cadenza_actor_placement_operator",
      "SELECT cadenza_actor.register_placement($1::jsonb) AS result",
      [JSON.stringify(actorPlacement)],
    );
  }
  for (const desiredState of setup.desired_states) {
    await callReconciliationAuthority(
      pool,
      setup,
      "Reconciliation.ReplaceDesiredState",
      "replace_desired_state",
      desiredState,
    );
  }
  const issuerDelegation = await registerIssuerDelegation(
    pool,
    setup,
    root.privateKey,
    issuer.publicKey,
  );
  await ensureRuntimeRole(pool, setup.runtime_role, setup.runtime_password);
  await ensureLedgerRole(pool, setup.ledger_role, setup.ledger_password);
  await ensureScopedRole(
    pool,
    setup.authority_gateway_role,
    setup.authority_gateway_password,
    "cadenza_authority_gateway",
  );
  await ensureScopedRole(
    pool,
    setup.reconciliation_role,
    setup.reconciliation_password,
    "cadenza_reconciliation_stem_control",
  );
  await ensureScopedRole(
    pool,
    setup.stem_recovery_role,
    setup.stem_recovery_password,
    "cadenza_stem_recovery_control",
  );
  await ensureScopedRole(
    pool,
    setup.actor_assignment_role,
    setup.actor_assignment_password,
    "cadenza_actor_assignment_resolver",
  );
  await ensureScopedRole(
    pool,
    setup.actor_hydration_role,
    setup.actor_hydration_password,
    "cadenza_actor_state_hydrator",
  );
  await ensureScopedRole(
    pool,
    setup.actor_commit_role,
    setup.actor_commit_password,
    "cadenza_actor_state_committer",
  );
  await ensureScopedRole(
    pool,
    setup.actor_outcome_role,
    setup.actor_outcome_password,
    "cadenza_actor_mutation_outcome_resolver",
  );
  if (setup.supply_provider_role) {
    await ensureSupplyProviderRole(
      pool,
      setup.supply_provider_role,
      setup.supply_provider_password,
    );
  }
  if (setup.supply_lifecycle_role) {
    await ensureScopedRole(
      pool,
      setup.supply_lifecycle_role,
      setup.supply_lifecycle_password,
      "cadenza_cell_supply_lifecycle_reader",
    );
  }
  await ensureScopedRole(
    pool,
    setup.convergence_role,
    setup.convergence_password,
    "cadenza_runtime_convergence_reader",
  );
  await ensureScopedRole(
    pool,
    setup.observation_role,
    setup.observation_password,
    "cadenza_runtime_observation_appender",
  );
  await ensureScopedRole(
    pool,
    setup.issuer_role,
    setup.issuer_password,
    "cadenza_operational_activation_issuer",
  );
  await writeFile(
    outputPath,
    JSON.stringify({
      root_public_key: generated.keyResolutions.find(
        (item) => item.public_key_ref === input.root_public_key_ref,
      ),
      issuer_public_key: {
        public_key_ref: issuerDelegation.issuer_public_key_ref,
        algorithm: "ed25519",
        public_key_spki_base64: issuer.publicKey
          .export({ format: "der", type: "spki" })
          .toString("base64"),
      },
      issuer_key_id: issuerDelegation.issuer_key_id,
      issuer_public_key_digest: issuerDelegation.issuer_public_key_digest,
      issuer_private_key_pkcs8_base64: issuer.privateKey
        .export({ format: "der", type: "pkcs8" })
        .toString("base64"),
    }),
  );
} finally {
  await pool.end();
}

async function establishOperationalAuthority(
  database,
  bootstrapFixture,
  setupValue,
  foundationRegistrations,
) {
  const authorityArtifactDigest =
    bootstrapFixture.case.authority_slice.handler_artifact.artifact_digest;
  if (setupValue.authority_support.artifact_digest !== authorityArtifactDigest) {
    throw new Error("authority support artifact differs from bootstrap authority");
  }
  const client = await database.connect();
  try {
    await client.query("BEGIN");
    for (const source of [
      ...setupValue.sources,
      ...foundationRegistrations,
    ]) {
      await client.query(
        `INSERT INTO cadenza.logical_object
         (object_key, object_type, display_name, lifecycle_state, taggable,
          policy_subject, policy_resource)
         VALUES ($1, 'slice', $2, 'active', true, false, true)`,
        [source.object_key, source.slice_key],
      );
      await client.query(
        `INSERT INTO cadenza.object_version
         (version_key, object_key, content_hash, semantic_payload, created_at)
         VALUES ($1, $2, $3, '{}'::jsonb, clock_timestamp())`,
        [source.version_key, source.object_key, digest(`${source.slice_key}.version`)],
      );
      await client.query(
        `INSERT INTO cadenza.version_pointer
         (object_key, pointer_kind, version_key)
         VALUES ($1, 'current', $2)`,
        [source.object_key, source.version_key],
      );
    }
    for (const actor of setupValue.actor_objects ?? []) {
      await client.query(
        `INSERT INTO cadenza.logical_object
         (object_key, object_type, display_name, lifecycle_state, taggable,
          policy_subject, policy_resource)
         VALUES ($1, 'actor', $2, 'active', true, false, true)`,
        [actor.object_key, actor.display_name],
      );
    }
    for (const [key, label] of [
      [setupValue.subject_key, "Distribution proof operator"],
      [setupValue.principal_key, "Distribution proof runtime"],
    ]) {
      await client.query(
        `INSERT INTO cadenza.logical_object
         (object_key, object_type, display_name, lifecycle_state, taggable,
          policy_subject, policy_resource)
         VALUES ($1, 'actor', $2, 'active', true, true, false)`,
        [key, label],
      );
    }
    await client.query(
      `UPDATE cadenza.runtime_slice_authority
       SET runtime_support_digest = $1
       WHERE environment_key = $2 AND slice_key = 'slice.authority-access.v0'
         AND artifact_digest = $3`,
      [
        setupValue.authority_support.runtime_support_digest,
        setupValue.environment_key,
        authorityArtifactDigest,
      ],
    );
    await client.query(
      `INSERT INTO cadenza.runtime_slice_materialization
       (environment_key, slice_key, artifact_key, artifact_digest,
        artifact_handler_key, artifact_canonical_bytes, runtime_support_digest,
        runtime_support, runtime_support_canonical_bytes, registered_at)
       VALUES ($1, 'slice.authority-access.v0',
        'artifact.cadenza.authority-gateway', $2, 'authority-gateway-v0',
        decode($3, 'base64'), $4, $5::jsonb, decode($6, 'base64'),
        clock_timestamp())`,
      [
        setupValue.environment_key,
        authorityArtifactDigest,
        setupValue.authority_support.artifact_canonical_base64,
        setupValue.authority_support.runtime_support_digest,
        JSON.stringify(setupValue.authority_support.runtime_support),
        setupValue.authority_support.runtime_support_canonical_base64,
      ],
    );
    await client.query(
      `UPDATE cadenza.environment_operational_state SET
         operational_state = 'operational', activated_cell_key = $1,
         activated_chamber_key = $2, activated_image_digest = $3,
         activated_image_epoch = 1, updated_at = clock_timestamp()
       WHERE environment_key = $4`,
      [
        setupValue.source_cell.cell_key,
        setupValue.authority_chamber_key,
        setupValue.authority_image_digest,
        setupValue.environment_key,
      ],
    );
    await client.query(
      `INSERT INTO cadenza.activated_authority_mount
       (environment_key, capability_mount_key, cell_key, chamber_key,
        image_digest, image_epoch, slice_key, artifact_key, artifact_digest,
        authority_revision, mounted_at)
       VALUES ($1, $2, $3, $4, $5, 1, 'slice.authority-access.v0',
        'artifact.cadenza.authority-gateway', $6, 1, clock_timestamp())`,
      [
        setupValue.environment_key,
        setupValue.authority_mount_key,
        setupValue.source_cell.cell_key,
        setupValue.authority_chamber_key,
        setupValue.authority_image_digest,
        authorityArtifactDigest,
      ],
    );
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

async function enrollTargetCell(database, setupValue, targetCell, index) {
  const revision = await authorityRevision(database, setupValue.environment_key);
  const now = Date.now();
  const authority = {
    cell_key: targetCell.cell_key,
    trust_profile: targetCell.trust_profile ?? "standard",
    cell_public_key_ref: targetCell.cell_public_key_ref,
    transport_public_key_ref: targetCell.transport_public_key_ref,
    transport_key_digest: targetCell.transport_key_digest,
    evidence_public_key_ref: targetCell.evidence_public_key_ref,
    evidence_key_digest: targetCell.evidence_key_digest,
    internal_endpoint: targetCell.internal_endpoint,
    transport_protocol: "cadenza-cell-tls-v0",
    capability_grants: targetCell.capability_grants ?? [
      { capability_key: "execution_evidence", mode: "use" },
      { capability_key: "execution_evidence_ledger", mode: "use" },
      { capability_key: "network_client", mode: "use" },
      { capability_key: "network_server", mode: "use" },
    ],
    slot_capacity: targetCell.slot_capacity ?? 2,
    grant_key: `grant.cell.local.target.${index}`,
    grant_digest: digest(`target.cell.enrollment.grant.${index}`),
  };
  const proof = {
    proof_key: `proof.cell.local.target.${index}`,
    environment_key: setupValue.environment_key,
    grant_key: authority.grant_key,
    enrollment_nonce: `nonce.cell.local.target.${index}`,
    grant_digest: authority.grant_digest,
    root_key_id: "key.environment.local.primary.root.1",
    trust_root_version: 1,
    transport_public_key_ref: authority.transport_public_key_ref,
    evidence_public_key_ref: authority.evidence_public_key_ref,
    root_signature_verified: true,
    possession_verified: true,
    evidence_possession_verified: true,
    verified_at_unix_ms: now - 1_000,
    expires_at_unix_ms: now + 240_000,
    authority_revision: revision,
    proof_digest: digest(`target.cell.enrollment.proof.${index}`),
    enrollment_authority: authority,
  };
  await asRole(
    database,
    "cadenza_authority_gateway",
    "SELECT cadenza_gateway.record_cell_enrollment_proof($1::jsonb) AS result",
    [JSON.stringify(proof)],
  );
  await call(database, setupValue, "Cell.Enroll", {
    proof_key: proof.proof_key,
    proof_digest: proof.proof_digest,
    enrollment_authority: authority,
  });
}

async function ensureSupplyProviderRole(database, role, password) {
  if (!/^[a-z][a-z0-9_]{0,62}$/u.test(role)) {
    throw new Error("supply provider role is invalid");
  }
  if (!/^[a-zA-Z0-9]{32,128}$/u.test(password)) {
    throw new Error("supply provider role password is invalid");
  }
  await database.query(`CREATE ROLE ${role} LOGIN PASSWORD '${password}'`);
  await database.query(
    `GRANT cadenza_cell_supply_provider_controller,
       cadenza_cell_supply_observation_appender TO ${role}`,
  );
}

async function ensureRuntimeRole(database, role, password) {
  if (!/^[a-z][a-z0-9_]{0,62}$/u.test(role)) {
    throw new Error("runtime role is invalid");
  }
  if (!/^[a-zA-Z0-9]{32,128}$/u.test(password)) {
    throw new Error("runtime role password is invalid");
  }
  await database.query(`CREATE ROLE ${role} LOGIN PASSWORD '${password}'`);
  await database.query(
    `GRANT cadenza_activation_reader, cadenza_distribution_reader TO ${role}`,
  );
}

async function ensureLedgerRole(database, role, password) {
  if (!/^[a-z][a-z0-9_]{0,62}$/u.test(role) || role === "cadenza_execution_ledger_appender") {
    throw new Error("ledger role is invalid");
  }
  if (!/^[a-zA-Z0-9]{32,128}$/u.test(password)) {
    throw new Error("ledger role password is invalid");
  }
  await database.query(`CREATE ROLE ${role} LOGIN PASSWORD '${password}'`);
  await database.query(
    `GRANT cadenza_execution_ledger_appender TO ${role}`,
  );
}

async function ensureScopedRole(database, role, password, inheritedRole) {
  if (!/^[a-z][a-z0-9_]{0,62}$/u.test(role)) {
    throw new Error("scoped role is invalid");
  }
  if (!/^[a-zA-Z0-9]{32,128}$/u.test(password)) {
    throw new Error("scoped role password is invalid");
  }
  if (!/^[a-z][a-z0-9_]{0,62}$/u.test(inheritedRole)) {
    throw new Error("inherited role is invalid");
  }
  await database.query(`CREATE ROLE ${role} LOGIN PASSWORD '${password}'`);
  await database.query(`GRANT ${inheritedRole} TO ${role}`);
}

function sourcePayload(source) {
  const executionEvidencePolicy = source.execution_evidence_policy ?? {
    profile: "structural",
    processing_eligible: true,
  };
  return {
    slice_key: source.slice_key,
    object_key: source.object_key,
    version_key: source.version_key,
    lane: source.lane,
    trust_profile: source.trust_profile ?? "pure",
    artifact_key: source.artifact_key,
    artifact_digest: source.artifact_digest,
    artifact_handler_key: source.artifact_handler_key,
    artifact_provenance_ref: source.artifact_provenance_ref,
    artifact_canonical_base64: source.artifact_canonical_base64,
    runtime_id: "cadenza.runtime.typescript",
    adapter_version: "0.1.0",
    activation_policy_ref: "policy.activation.source.v1",
    execution_evidence_policy: executionEvidencePolicy,
    required_capabilities: source.required_capabilities ?? [],
    capability_facades: source.capability_facades ?? [],
    runtime_support_digest: source.runtime_support_digest,
    runtime_support: source.runtime_support,
    responsibilities: source.responsibilities,
    status: "active",
  };
}

async function registerIssuerDelegation(
  database,
  setupValue,
  rootPrivateKey,
  issuerPublicKey,
) {
  const now = Date.now();
  const issuerSpki = issuerPublicKey.export({ format: "der", type: "spki" });
  const delegation = {
    contract: "cadenza.activation-issuer-delegation",
    version: "0.1.0",
    delegation_key: "delegation.activation-issuer.two-cell.1",
    environment_key: setupValue.environment_key,
    delegation_revision: 1,
    issuer_key_id: "key.activation-issuer.two-cell.1",
    issuer_public_key_ref: "keyref://activation-issuer/two-cell/1",
    issuer_public_key_digest: `sha256:${createHash("sha256").update(issuerSpki).digest("hex")}`,
    key_purpose: "operational_activation",
    permission: "issue_operational_activation",
    supported_runtime_ids: [...new Set(setupValue.sources.map(() => "cadenza.runtime.typescript"))].sort(),
    supported_artifact_handler_keys: [...new Set([
      ...setupValue.sources.map((source) => source.artifact_handler_key),
      "authority-gateway-v0",
    ])].sort(),
    maximum_grant_lifetime_ms: 300_000,
    revocation_key: "revocation.activation-issuer.two-cell.1",
    issued_at_unix_ms: now - 1_000,
    expires_at_unix_ms: now + 1_800_000,
    trust_root_key_id: "key.environment.local.primary.root.1",
    trust_root_version: 1,
    trust_root_public_key_ref: setupValue.root_public_key_ref,
    delegation_digest: "",
    attestation: {
      signing_key_id: "key.environment.local.primary.root.1",
      algorithm: "ed25519",
      signature: "",
    },
  };
  const body = structuredClone(delegation);
  delete body.delegation_digest;
  delete body.attestation;
  delegation.delegation_digest = sha256Digest(body);
  delegation.attestation.signature = `base64:${sign(
    null,
    Buffer.from(delegation.delegation_digest, "utf8"),
    rootPrivateKey,
  ).toString("base64")}`;
  const request = convergenceRequest("register_delegation", 1, {
    delegation,
    canonical_base64: Buffer.from(canonicalizeJson(delegation), "utf8").toString("base64"),
    verified_root_public_key_ref: setupValue.root_public_key_ref,
  });
  await database.query(
    "SELECT cadenza_runtime_convergence.register_activation_issuer_delegation($1::jsonb)",
    [request],
  );
  return delegation;
}

function convergenceRequest(operation, sequence, payload) {
  return {
    contract: "cadenza.runtime-convergence-operation",
    version: "0.1.0",
    environment_key: "environment.local.primary",
    request_key: `request.${operation.replaceAll("_", "-")}.${operationRunKey}.${sequence}`,
    idempotency_key: `idempotency.${operation.replaceAll("_", "-")}.${operationRunKey}.${sequence}`,
    operation,
    payload,
  };
}

async function call(database, setupValue, operation, payload) {
  const revision = await authorityRevision(database, setupValue.environment_key);
  const suffix = `${operation.toLowerCase().replaceAll(/[^a-z0-9]+/gu, ".")}.${revision}`;
  const invocation = {
    contract: "cadenza.authority-gateway-invocation",
    version: "0.1.0",
    request_key: `request.${suffix}`,
    idempotency_key: `idempotency.${suffix}`,
    operation,
    environment_key: setupValue.environment_key,
    capability_mount_key: setupValue.authority_mount_key,
    capability_key: "authority_access",
    capability_mode: "admin",
    cell_key: setupValue.source_cell.cell_key,
    chamber_key: setupValue.authority_chamber_key,
    image_digest: setupValue.authority_image_digest,
    image_epoch: 1,
    primitive_definition_key: `task.authority.${suffix}`,
    primitive_version_key: `version.task.authority.${suffix}.0001`,
    subject_object_key: setupValue.subject_key,
    runtime_principal_object_key: setupValue.principal_key,
    authority_revision: revision,
    deadline_unix_ms: Date.now() + 300_000,
    maximum_result_bytes: 65_536,
    payload,
  };
  return asRole(
    database,
    "cadenza_authority_gateway",
    `SELECT cadenza_gateway.${operationFunctions[operation]}($1::jsonb) AS result`,
    [JSON.stringify(invocation)],
  );
}

async function callReconciliationAuthority(
  database,
  setupValue,
  operation,
  functionName,
  payload,
) {
  const revision = await authorityRevision(database, setupValue.environment_key);
  const suffix = `${operation.toLowerCase().replaceAll(/[^a-z0-9]+/gu, ".")}.${revision}`;
  const invocation = {
    contract: "cadenza.authority-gateway-invocation",
    version: "0.1.0",
    request_key: `request.${suffix}`,
    idempotency_key: `idempotency.${suffix}`,
    operation,
    environment_key: setupValue.environment_key,
    capability_mount_key: setupValue.authority_mount_key,
    capability_key: "authority_access",
    capability_mode: "admin",
    cell_key: setupValue.source_cell.cell_key,
    chamber_key: setupValue.authority_chamber_key,
    image_digest: setupValue.authority_image_digest,
    image_epoch: 1,
    primitive_definition_key: `task.authority.${suffix}`,
    primitive_version_key: `version.task.authority.${suffix}.0001`,
    subject_object_key: setupValue.subject_key,
    runtime_principal_object_key: setupValue.principal_key,
    authority_revision: revision,
    deadline_unix_ms: Date.now() + 300_000,
    maximum_result_bytes: 1_048_576,
    payload,
  };
  return asRole(
    database,
    "cadenza_reconciliation_operator",
    `SELECT cadenza_reconciliation.${functionName}($1::jsonb) AS result`,
    [JSON.stringify(invocation)],
  );
}

async function authorityRevision(database, environmentKey) {
  const result = await database.query(
    "SELECT authority_revision FROM cadenza.environment WHERE environment_key = $1",
    [environmentKey],
  );
  return Number(result.rows[0].authority_revision);
}

async function asRole(database, role, sql, values) {
  const client = await database.connect();
  try {
    await client.query("BEGIN");
    await client.query(`SET LOCAL ROLE ${role}`);
    const result = await client.query(sql, values);
    await client.query("COMMIT");
    return result.rows[0].result;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

function digest(value) {
  return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

function monotonicClock() {
  let milliseconds = Date.now();
  return () => {
    const value = new Date(milliseconds);
    milliseconds += 1_000;
    return value;
  };
}
