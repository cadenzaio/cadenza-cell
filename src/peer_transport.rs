use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use cadenza_chamber::{
    canonical_bytes, canonical_sha256, ActorOwnerDelegationRequest, AdapterFailure,
    ChamberError, ChamberFailureCode, DelegationOutcome, DelegationOutcomeKind,
    RouteDelegationRequest, RouteSignalRequest, SignalOutcome,
};
use ed25519_dalek::pkcs8::DecodePrivateKey;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use x509_parser::parse_x509_certificate;

use crate::{
    distribution::replica_member_residency_digest, CellError, CellFailureCode,
    CellGenerationIdentity, CellGenerationObservation, DistributionAuthorityReader,
    DistributionCell, PeerRouteTransport, ReplicaMemberResidency, RouteDecision,
    RouteMemberBinding,
};

pub const PEER_PROTOCOL_VERSION: &str = "0.2.0";
pub const PEER_TRANSPORT_PROTOCOL: &str = "cadenza-cell-tls-v0";
const CONTROL_CONTRACT: &str = "cadenza.cell-peer-control";
const EXECUTION_CONTRACT: &str = "cadenza.cell-peer-execution";
const RESULT_CONTRACT: &str = "cadenza.cell-peer-result";
const SIGNATURE_DOMAIN: &[u8] = b"cadenza.cell-peer.v0\0";
const MAXIMUM_FRAME_BYTES: usize = 2_097_152;
const MAXIMUM_CONTEXT_BYTES: usize = 1_048_576;
const MAXIMUM_REPLAY_ENTRIES: usize = 16_384;
const MAXIMUM_CONTROL_LIFETIME_MS: u64 = 30_000;
const MAXIMUM_SOCKET_WAIT: Duration = Duration::from_secs(30);
const EVIDENCE_CONTRACT: &str = "cadenza.cell-peer-transport-evidence";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTransportEvidence {
    pub contract: String,
    pub version: String,
    pub observed_at_unix_ms: u64,
    pub phase: String,
    pub local_environment_key: String,
    pub local_cell_key: String,
    pub local_cell_generation_key: String,
    pub peer_cell_key: String,
    pub peer_cell_generation_key: String,
    pub envelope_key: Option<String>,
    pub trace_key: String,
    pub source_graph_execution_key: String,
    pub source_effect_key: String,
    pub source_signal_emission_key: Option<String>,
    pub source_inquiry_key: Option<String>,
    pub distribution_execution_key: String,
    pub transport_attempt_key: String,
    pub idempotency_key: String,
    pub route_member_key: Option<String>,
    pub operation: String,
    pub outcome: String,
    pub execution_started: bool,
    pub failure_code: Option<String>,
    pub evidence_digest: String,
}

pub trait PeerTransportEvidenceSink: Send + Sync {
    fn append_peer_transport_evidence(
        &self,
        evidence: &PeerTransportEvidence,
    ) -> Result<(), CellError>;
}

#[derive(Clone)]
pub struct CellTransportIdentity {
    pub generation: CellGenerationIdentity,
    pub transport_public_key_ref: String,
    pub transport_key_digest: String,
    certificate_der: Vec<u8>,
    private_key_pkcs8_der: Vec<u8>,
    signing_key: SigningKey,
}

impl CellTransportIdentity {
    pub fn from_pkcs8(
        generation: CellGenerationIdentity,
        transport_public_key_ref: String,
        certificate_der: Vec<u8>,
        private_key_pkcs8_der: Vec<u8>,
    ) -> Result<Self, CellError> {
        validate_text(&generation.environment_key, "environment key")?;
        validate_text(&generation.cell_key, "cell key")?;
        validate_text(&generation.cell_generation_key, "cell-generation key")?;
        validate_text(&transport_public_key_ref, "transport public-key reference")?;
        let signing_key =
            SigningKey::from_pkcs8_der(&private_key_pkcs8_der).map_err(|_| {
                invalid("transport private key is not canonical Ed25519 PKCS#8")
            })?;
        let certificate_key = certificate_verifying_key(&certificate_der)?;
        if signing_key.verifying_key() != certificate_key {
            return Err(invalid(
                "transport certificate and private signing key do not match",
            ));
        }
        let transport_key_digest = certificate_spki_digest(&certificate_der)?;
        Ok(Self {
            generation,
            transport_public_key_ref,
            transport_key_digest,
            certificate_der,
            private_key_pkcs8_der,
            signing_key,
        })
    }

    fn certificate(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.certificate_der.clone())
    }

    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }

    pub fn sign_replica_member_residency(
        &self,
        mut residency: ReplicaMemberResidency,
    ) -> Result<ReplicaMemberResidency, CellError> {
        if residency.environment_key != self.generation.environment_key
            || residency.cell_key != self.generation.cell_key
            || residency.cell_generation_key != self.generation.cell_generation_key
            || residency.attestation.transport_public_key_ref
                != self.transport_public_key_ref
            || residency.attestation.algorithm != "ed25519"
            || !residency.residency_digest.is_empty()
            || !residency.attestation.signature.is_empty()
        {
            return Err(invalid(
                "replica residency differs from the transport signing identity",
            ));
        }
        residency.residency_digest = replica_member_residency_digest(&residency)?;
        residency.attestation.signature = format!(
            "base64:{}",
            base64::engine::general_purpose::STANDARD.encode(
                self.signing_key
                    .sign(residency.residency_digest.as_bytes())
                    .to_bytes()
            )
        );
        Ok(residency)
    }

    pub fn sign_cell_generation_observation(
        &self,
        mut observation: CellGenerationObservation,
    ) -> Result<CellGenerationObservation, CellError> {
        if observation.environment_key != self.generation.environment_key
            || observation.cell_key != self.generation.cell_key
            || observation.cell_generation_key != self.generation.cell_generation_key
            || observation.transport_key_digest != self.transport_key_digest
            || observation.attestation.transport_public_key_ref
                != self.transport_public_key_ref
            || observation.attestation.algorithm != "ed25519"
            || !observation.observation_digest.is_empty()
            || !observation.attestation.signature.is_empty()
        {
            return Err(invalid(
                "generation observation differs from the transport signing identity",
            ));
        }
        let mut body = serde_json::to_value(&observation)
            .map_err(|_| invalid("generation observation cannot be serialized"))?;
        let object = body
            .as_object_mut()
            .ok_or_else(|| invalid("generation observation is not an object"))?;
        object.remove("observation_digest");
        object.remove("attestation");
        observation.observation_digest = canonical_sha256(&body)
            .map_err(|_| invalid("generation observation is not canonical"))?;
        observation.attestation.signature = format!(
            "base64:{}",
            base64::engine::general_purpose::STANDARD.encode(
                self.signing_key
                    .sign(observation.observation_digest.as_bytes())
                    .to_bytes()
            )
        );
        Ok(observation)
    }

    fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(self.private_key_pkcs8_der.clone()).into()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCertificate {
    pub cell_key: String,
    pub transport_public_key_ref: String,
    pub certificate_der: Vec<u8>,
    pub transport_key_digest: String,
    verifying_key: VerifyingKey,
}

impl PeerCertificate {
    pub fn from_der(
        cell_key: String,
        transport_public_key_ref: String,
        certificate_der: Vec<u8>,
    ) -> Result<Self, CellError> {
        validate_text(&cell_key, "peer cell key")?;
        validate_text(
            &transport_public_key_ref,
            "peer transport public-key reference",
        )?;
        Ok(Self {
            cell_key,
            transport_public_key_ref,
            transport_key_digest: certificate_spki_digest(&certificate_der)?,
            verifying_key: certificate_verifying_key(&certificate_der)?,
            certificate_der,
        })
    }

    fn certificate(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.certificate_der.clone())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ControlPhase {
    Open,
    Opened,
    Accepted,
    Proceed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SignedPeerControl {
    contract: String,
    version: String,
    phase: ControlPhase,
    session_key: String,
    envelope_key: Option<String>,
    source_environment_key: String,
    source_cell_key: String,
    source_cell_generation_key: String,
    target_cell_key: String,
    target_cell_generation_key: String,
    nonce: String,
    response_to_nonce: Option<String>,
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    transport_public_key_ref: String,
    signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum PeerExecutionPayload {
    Delegate {
        decision: RouteDecision,
        request: RouteDelegationRequest,
    },
    Signal {
        decision: RouteDecision,
        request: RouteSignalRequest,
    },
    Actor {
        decision: RouteDecision,
        request: Box<ActorOwnerDelegationRequest>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SignedPeerExecution {
    contract: String,
    version: String,
    session_key: String,
    envelope_key: String,
    source_environment_key: String,
    source_cell_key: String,
    source_cell_generation_key: String,
    target_cell_key: String,
    target_cell_generation_key: String,
    distribution_execution_key: String,
    transport_attempt_key: String,
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    transport_public_key_ref: String,
    payload: PeerExecutionPayload,
    signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum PeerExecutionResult {
    Delegation { outcome: DelegationOutcome },
    Signal { outcome: SignalOutcome },
}

type PeerExchangeResult = Result<
    (PeerExecutionResult, bool, String, String),
    (CellError, bool, Option<String>, Option<String>),
>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SignedPeerResult {
    contract: String,
    version: String,
    session_key: String,
    envelope_key: String,
    source_cell_key: String,
    source_cell_generation_key: String,
    target_cell_key: String,
    target_cell_generation_key: String,
    transport_public_key_ref: String,
    result: PeerExecutionResult,
    signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "message", content = "payload", rename_all = "snake_case")]
enum PeerWireMessage {
    Control(Box<SignedPeerControl>),
    Execution(Box<SignedPeerExecution>),
    Result(Box<SignedPeerResult>),
    Failure(Box<PeerFailure>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PeerFailure {
    code: String,
    message: String,
    execution_started: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplayState {
    Reserved,
    Started,
    Completed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReplayEntry {
    state: ReplayState,
    expires_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DistributionReplayEntry {
    state: ReplayState,
    expires_at_unix_ms: u64,
    payload_digest: String,
    result: Option<PeerExecutionResult>,
}

enum DistributionReservation {
    New,
    Replay(PeerExecutionResult),
}

#[derive(Default)]
pub struct PeerReplayLedger {
    entries: BTreeMap<(String, String), ReplayEntry>,
    distribution_entries: BTreeMap<(String, String), DistributionReplayEntry>,
}

impl PeerReplayLedger {
    fn reserve(
        &mut self,
        source_cell_key: &str,
        envelope_key: &str,
        expires_at_unix_ms: u64,
        now_unix_ms: u64,
    ) -> Result<(), CellError> {
        let key = (source_cell_key.to_owned(), envelope_key.to_owned());
        if let Some(entry) = self.entries.get(&key) {
            if entry.expires_at_unix_ms > now_unix_ms {
                return Err(route_denied("peer execution envelope was replayed"));
            }
            self.entries.remove(&key);
        }
        if expires_at_unix_ms <= now_unix_ms {
            return Err(route_denied("peer execution envelope is already expired"));
        }
        if self.entries.len() >= MAXIMUM_REPLAY_ENTRIES {
            self.prune_expired(now_unix_ms);
            if self.entries.len() >= MAXIMUM_REPLAY_ENTRIES {
                return Err(route_denied(
                    "peer replay ledger is full of unexpired envelope identities",
                ));
            }
        }
        self.entries.insert(
            key.clone(),
            ReplayEntry {
                state: ReplayState::Reserved,
                expires_at_unix_ms,
            },
        );
        Ok(())
    }

    fn transition(
        &mut self,
        source_cell_key: &str,
        envelope_key: &str,
        expected: ReplayState,
        next: ReplayState,
    ) -> Result<(), CellError> {
        let state = self
            .entries
            .get_mut(&(source_cell_key.to_owned(), envelope_key.to_owned()))
            .ok_or_else(|| route_denied("peer execution envelope is not reserved"))?;
        if state.state != expected {
            return Err(route_denied("peer execution envelope state is invalid"));
        }
        state.state = next;
        Ok(())
    }

    fn prune_expired(&mut self, now_unix_ms: u64) {
        self.entries
            .retain(|_, entry| entry.expires_at_unix_ms > now_unix_ms);
        self.distribution_entries
            .retain(|_, entry| entry.expires_at_unix_ms > now_unix_ms);
    }

    fn reserve_distribution(
        &mut self,
        source_cell_key: &str,
        distribution_execution_key: &str,
        payload_digest: &str,
        expires_at_unix_ms: u64,
        now_unix_ms: u64,
    ) -> Result<DistributionReservation, CellError> {
        let key = (
            source_cell_key.to_owned(),
            distribution_execution_key.to_owned(),
        );
        if let Some(entry) = self.distribution_entries.get(&key) {
            if entry.expires_at_unix_ms > now_unix_ms {
                if entry.payload_digest != payload_digest {
                    return Err(route_denied(
                        "distribution execution identity was reused with conflicting authority",
                    ));
                }
                return match (&entry.state, &entry.result) {
                    (ReplayState::Completed, Some(result)) => {
                        Ok(DistributionReservation::Replay(result.clone()))
                    }
                    _ => Err(route_denied(
                        "distribution execution outcome is still indeterminate",
                    )),
                };
            }
            self.distribution_entries.remove(&key);
        }
        if expires_at_unix_ms <= now_unix_ms {
            return Err(route_denied("distribution execution is already expired"));
        }
        if self.distribution_entries.len() >= MAXIMUM_REPLAY_ENTRIES {
            self.prune_expired(now_unix_ms);
            if self.distribution_entries.len() >= MAXIMUM_REPLAY_ENTRIES {
                return Err(route_denied(
                    "distribution idempotency ledger is full of live identities",
                ));
            }
        }
        self.distribution_entries.insert(
            key,
            DistributionReplayEntry {
                state: ReplayState::Reserved,
                expires_at_unix_ms,
                payload_digest: payload_digest.to_owned(),
                result: None,
            },
        );
        Ok(DistributionReservation::New)
    }

    fn transition_distribution(
        &mut self,
        source_cell_key: &str,
        distribution_execution_key: &str,
        expected: ReplayState,
        next: ReplayState,
    ) -> Result<(), CellError> {
        let entry = self
            .distribution_entries
            .get_mut(&(
                source_cell_key.to_owned(),
                distribution_execution_key.to_owned(),
            ))
            .ok_or_else(|| route_denied("distribution execution is not reserved"))?;
        if entry.state != expected {
            return Err(route_denied("distribution execution state is invalid"));
        }
        entry.state = next;
        Ok(())
    }

    fn complete_distribution(
        &mut self,
        source_cell_key: &str,
        distribution_execution_key: &str,
        result: &PeerExecutionResult,
    ) -> Result<(), CellError> {
        let entry = self
            .distribution_entries
            .get_mut(&(
                source_cell_key.to_owned(),
                distribution_execution_key.to_owned(),
            ))
            .ok_or_else(|| route_denied("distribution execution is not started"))?;
        if entry.state != ReplayState::Started || entry.result.is_some() {
            return Err(route_denied("distribution execution completion is invalid"));
        }
        entry.state = ReplayState::Completed;
        entry.result = Some(result.clone());
        Ok(())
    }
}

fn sign_value<T: Serialize>(value: &T, key: &SigningKey) -> Result<String, CellError> {
    let mut value = serde_json::to_value(value)
        .map_err(|_| invalid("peer protocol value is not serializable"))?;
    value
        .as_object_mut()
        .ok_or_else(|| invalid("peer protocol signature body must be an object"))?
        .remove("signature");
    let canonical = canonical_bytes(&value).map_err(|error| {
        invalid(format!("peer protocol value is not canonical: {error}"))
    })?;
    let mut message = Vec::with_capacity(SIGNATURE_DOMAIN.len() + canonical.len());
    message.extend_from_slice(SIGNATURE_DOMAIN);
    message.extend_from_slice(&canonical);
    Ok(format!(
        "base64:{}",
        base64::engine::general_purpose::STANDARD.encode(key.sign(&message).to_bytes())
    ))
}

fn verify_value<T: Serialize>(
    value: &T,
    signature: &str,
    key: &VerifyingKey,
) -> Result<(), CellError> {
    let encoded = signature
        .strip_prefix("base64:")
        .ok_or_else(|| route_denied("peer signature encoding is invalid"))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| route_denied("peer signature encoding is invalid"))?;
    let signature = Signature::from_slice(&bytes)
        .map_err(|_| route_denied("peer signature length is invalid"))?;
    let mut value = serde_json::to_value(value)
        .map_err(|_| invalid("peer protocol value is not serializable"))?;
    value
        .as_object_mut()
        .ok_or_else(|| invalid("peer protocol signature body must be an object"))?
        .remove("signature");
    let canonical = canonical_bytes(&value).map_err(|error| {
        invalid(format!("peer protocol value is not canonical: {error}"))
    })?;
    let mut message = Vec::with_capacity(SIGNATURE_DOMAIN.len() + canonical.len());
    message.extend_from_slice(SIGNATURE_DOMAIN);
    message.extend_from_slice(&canonical);
    key.verify(&message, &signature)
        .map_err(|_| route_denied("peer signature is invalid"))
}

fn write_frame<T: Serialize>(
    writer: &mut impl Write,
    value: &T,
) -> Result<(), CellError> {
    let value = serde_json::to_value(value)
        .map_err(|_| invalid("peer frame is not serializable"))?;
    let bytes =
        canonical_bytes(&value).map_err(|_| invalid("peer frame is not canonical"))?;
    if bytes.is_empty() || bytes.len() > MAXIMUM_FRAME_BYTES {
        return Err(route_denied(
            "peer frame exceeds the bounded transport contract",
        ));
    }
    let length = u32::try_from(bytes.len())
        .map_err(|_| route_denied("peer frame length exceeds the protocol range"))?;
    writer
        .write_all(&length.to_be_bytes())
        .and_then(|()| writer.write_all(&bytes))
        .and_then(|()| writer.flush())
        .map_err(|_| unavailable("peer frame write failed"))
}

fn read_frame<T: DeserializeOwned + Serialize>(
    reader: &mut impl Read,
) -> Result<T, CellError> {
    let mut length = [0_u8; 4];
    reader
        .read_exact(&mut length)
        .map_err(|_| unavailable("peer frame header read failed"))?;
    let length = usize::try_from(u32::from_be_bytes(length))
        .map_err(|_| route_denied("peer frame length exceeds the platform range"))?;
    if length == 0 || length > MAXIMUM_FRAME_BYTES {
        return Err(route_denied(
            "peer frame exceeds the bounded transport contract",
        ));
    }
    let mut bytes = vec![0_u8; length];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| unavailable("peer frame body read failed"))?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| route_denied("peer frame is invalid JSON"))?;
    let canonical = canonical_bytes(&value)
        .map_err(|_| route_denied("peer frame is not canonical JSON"))?;
    if canonical != bytes {
        return Err(route_denied(
            "peer frame is not canonical JSON or contains duplicate keys",
        ));
    }
    let decoded: T = serde_json::from_value(value)
        .map_err(|_| route_denied("peer frame shape is invalid"))?;
    let decoded_value = serde_json::to_value(&decoded)
        .map_err(|_| route_denied("peer frame shape cannot be normalized"))?;
    let decoded_canonical = canonical_bytes(&decoded_value)
        .map_err(|_| route_denied("peer frame shape cannot be canonicalized"))?;
    if decoded_canonical != bytes {
        return Err(route_denied(
            "peer frame contains unknown or non-contract fields",
        ));
    }
    Ok(decoded)
}

fn certificate_spki_digest(certificate_der: &[u8]) -> Result<String, CellError> {
    let (_, certificate) = parse_x509_certificate(certificate_der)
        .map_err(|_| invalid("transport certificate is invalid X.509 DER"))?;
    Ok(format!(
        "sha256:{}",
        hex::encode(Sha256::digest(certificate.tbs_certificate.subject_pki.raw))
    ))
}

fn certificate_verifying_key(certificate_der: &[u8]) -> Result<VerifyingKey, CellError> {
    let (_, certificate) = parse_x509_certificate(certificate_der)
        .map_err(|_| invalid("transport certificate is invalid X.509 DER"))?;
    let bytes: [u8; 32] = certificate
        .tbs_certificate
        .subject_pki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| invalid("transport certificate does not contain an Ed25519 key"))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| invalid("transport certificate Ed25519 key is invalid"))
}

fn random_key(prefix: &str) -> Result<String, CellError> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|_| unavailable("operating-system randomness failed"))?;
    Ok(format!("{prefix}.{}", hex::encode(bytes)))
}

fn now_unix_ms() -> Result<u64, CellError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| unavailable("system clock is before Unix epoch"))?;
    u64::try_from(now.as_millis())
        .map_err(|_| unavailable("system time exceeds protocol range"))
}

struct PeerCausalIdentity<'a> {
    trace_key: &'a str,
    source_graph_execution_key: &'a str,
    source_effect_key: &'a str,
    source_signal_emission_key: Option<&'a str>,
    source_inquiry_key: Option<&'a str>,
    distribution_execution_key: &'a str,
    transport_attempt_key: &'a str,
    idempotency_key: &'a str,
}

fn peer_causal_identity<'a>(
    payload: &'a PeerExecutionPayload,
    distribution_execution_key: &'a str,
    transport_attempt_key: &'a str,
) -> PeerCausalIdentity<'a> {
    match payload {
        PeerExecutionPayload::Delegate { request, .. } => PeerCausalIdentity {
            trace_key: &request.trace_key,
            source_graph_execution_key: &request.source_graph_execution_key,
            source_effect_key: &request.source_effect_key,
            source_signal_emission_key: None,
            source_inquiry_key: request.source_inquiry_key.as_deref(),
            distribution_execution_key,
            transport_attempt_key,
            idempotency_key: &request.idempotency_key,
        },
        PeerExecutionPayload::Signal { request, .. } => PeerCausalIdentity {
            trace_key: &request.trace_key,
            source_graph_execution_key: &request.source_graph_execution_key,
            source_effect_key: &request.source_effect_key,
            source_signal_emission_key: Some(&request.source_signal_emission_key),
            source_inquiry_key: None,
            distribution_execution_key,
            transport_attempt_key,
            idempotency_key: &request.idempotency_key,
        },
        PeerExecutionPayload::Actor { request, .. } => PeerCausalIdentity {
            trace_key: &request.delegation.trace_key,
            source_graph_execution_key: request
                .delegation
                .source_graph_execution_key
                .as_deref()
                .unwrap_or(""),
            source_effect_key: request
                .delegation
                .source_effect_key
                .as_deref()
                .unwrap_or(""),
            source_signal_emission_key: None,
            source_inquiry_key: None,
            distribution_execution_key,
            transport_attempt_key,
            idempotency_key: &request.delegation.idempotency_key,
        },
    }
}

fn payload_deadline_unix_ms(payload: &PeerExecutionPayload) -> u64 {
    match payload {
        PeerExecutionPayload::Delegate { request, .. } => request.deadline_unix_ms,
        PeerExecutionPayload::Signal { request, .. } => request.deadline_unix_ms,
        PeerExecutionPayload::Actor { request, .. } => {
            request.delegation.deadline_unix_ms
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn peer_evidence(
    local: &CellGenerationIdentity,
    peer_cell_key: &str,
    peer_cell_generation_key: &str,
    envelope_key: Option<&str>,
    causal: &PeerCausalIdentity<'_>,
    route_member_key: Option<&str>,
    phase: &str,
    operation: &str,
    outcome: &str,
    execution_started: bool,
    failure_code: Option<&str>,
) -> Result<PeerTransportEvidence, CellError> {
    let mut evidence = PeerTransportEvidence {
        contract: EVIDENCE_CONTRACT.to_owned(),
        version: PEER_PROTOCOL_VERSION.to_owned(),
        observed_at_unix_ms: now_unix_ms()?,
        phase: phase.to_owned(),
        local_environment_key: local.environment_key.clone(),
        local_cell_key: local.cell_key.clone(),
        local_cell_generation_key: local.cell_generation_key.clone(),
        peer_cell_key: peer_cell_key.to_owned(),
        peer_cell_generation_key: peer_cell_generation_key.to_owned(),
        envelope_key: envelope_key.map(str::to_owned),
        trace_key: causal.trace_key.to_owned(),
        source_graph_execution_key: causal.source_graph_execution_key.to_owned(),
        source_effect_key: causal.source_effect_key.to_owned(),
        source_signal_emission_key: causal.source_signal_emission_key.map(str::to_owned),
        source_inquiry_key: causal.source_inquiry_key.map(str::to_owned),
        distribution_execution_key: causal.distribution_execution_key.to_owned(),
        transport_attempt_key: causal.transport_attempt_key.to_owned(),
        idempotency_key: causal.idempotency_key.to_owned(),
        route_member_key: route_member_key.map(str::to_owned),
        operation: operation.to_owned(),
        outcome: outcome.to_owned(),
        execution_started,
        failure_code: failure_code.map(str::to_owned),
        evidence_digest: String::new(),
    };
    let mut value = serde_json::to_value(&evidence)
        .map_err(|_| invalid("peer transport evidence cannot be encoded"))?;
    value
        .as_object_mut()
        .ok_or_else(|| invalid("peer transport evidence is not an object"))?
        .remove("evidence_digest");
    evidence.evidence_digest = canonical_sha256(&value)
        .map_err(|_| invalid("peer transport evidence cannot be canonicalized"))?;
    Ok(evidence)
}

fn evidence_error(error: CellError) -> ChamberError {
    ChamberError::new(
        ChamberFailureCode::HostUnavailable,
        format!("peer transport evidence failed: {}", error.message),
    )
}

fn delegation_outcome_name(outcome: DelegationOutcomeKind) -> &'static str {
    match outcome {
        DelegationOutcomeKind::Fulfilled => "fulfilled",
        DelegationOutcomeKind::ExecutionFailed => "execution_failed",
        DelegationOutcomeKind::RetryableReject => "retryable_reject",
        DelegationOutcomeKind::Denied => "denied",
        DelegationOutcomeKind::TransportFailed => "transport_failed",
    }
}

fn validate_text(value: &str, label: &str) -> Result<(), CellError> {
    if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
        return Err(invalid(format!("{label} is invalid")));
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::PeerProtocolInvalid, message)
}

fn route_denied(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::RouteRejected, message)
}

fn unavailable(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::ProviderUnavailable, message)
}

pub trait PeerExecutionHandler {
    fn execute_peer_delegation(
        &mut self,
        decision: &RouteDecision,
        request: &RouteDelegationRequest,
        distribution_execution_key: &str,
        transport_attempt_key: &str,
    ) -> DelegationOutcome;

    fn execute_peer_signal(
        &mut self,
        decision: &RouteDecision,
        request: &RouteSignalRequest,
        distribution_execution_key: &str,
        transport_attempt_key: &str,
    ) -> SignalOutcome;

    fn execute_peer_actor(
        &mut self,
        _decision: &RouteDecision,
        _request: &ActorOwnerDelegationRequest,
        _distribution_execution_key: &str,
        _transport_attempt_key: &str,
    ) -> DelegationOutcome {
        delegation_transport_failure(
            "actor_execution_unavailable",
            "peer actor execution is unavailable",
            false,
        )
    }
}

pub struct TlsPeerRouteTransport<R> {
    identity: Arc<CellTransportIdentity>,
    authority: Arc<R>,
    peers: BTreeMap<String, PeerCertificate>,
    evidence: Arc<dyn PeerTransportEvidenceSink>,
}

impl<R> TlsPeerRouteTransport<R>
where
    R: DistributionAuthorityReader + Send + Sync + 'static,
{
    pub fn new(
        identity: Arc<CellTransportIdentity>,
        authority: Arc<R>,
        peers: Vec<PeerCertificate>,
        evidence: Arc<dyn PeerTransportEvidenceSink>,
    ) -> Result<Self, CellError> {
        validate_local_authority(authority.as_ref(), &identity)?;
        let peers = peer_map(peers)?;
        Ok(Self {
            identity,
            authority,
            peers,
            evidence,
        })
    }

    fn exchange(
        &self,
        decision: &RouteDecision,
        payload: PeerExecutionPayload,
        deadline_unix_ms: u64,
        distribution_execution_key: &str,
    ) -> PeerExchangeResult {
        let mut proceeded = false;
        let envelope_key =
            random_key("peer-envelope").map_err(|error| (error, false, None, None))?;
        let mut transport_attempt_key = None;
        let result = (|| {
            let peer = self.peers.get(&decision.target_cell_key).ok_or_else(|| {
                route_denied("target cell has no configured peer certificate")
            })?;
            let authority = self.authority.read_cell(
                &self.identity.generation.environment_key,
                &decision.target_cell_key,
            )?;
            validate_peer_authority(&authority, peer)?;
            let address =
                authority
                    .internal_endpoint
                    .parse::<SocketAddr>()
                    .map_err(|_| {
                        route_denied("peer endpoint is not a fixed socket address")
                    })?;
            let timeout = socket_timeout(deadline_unix_ms)?;
            let attempt_key =
                crate::execution_identity::random_execution_key("transport-attempt")?;
            let causal =
                peer_causal_identity(&payload, distribution_execution_key, &attempt_key);
            let operation = match &payload {
                PeerExecutionPayload::Delegate { .. } => "delegate",
                PeerExecutionPayload::Signal { .. } => "signal",
                PeerExecutionPayload::Actor { .. } => "actor",
            };
            let attempted = peer_evidence(
                &self.identity.generation,
                &decision.target_cell_key,
                &decision.target_cell_generation_key,
                Some(&envelope_key),
                &causal,
                Some(&decision.route_member_key),
                "source_attempted",
                operation,
                "attempted",
                false,
                None,
            )?;
            self.evidence.append_peer_transport_evidence(&attempted)?;
            transport_attempt_key = Some(attempt_key.clone());
            let mut tcp = TcpStream::connect_timeout(&address, timeout)
                .map_err(|_| unavailable("peer TCP connection failed"))?;
            tcp.set_read_timeout(Some(timeout))
                .and_then(|()| tcp.set_write_timeout(Some(timeout)))
                .map_err(|_| unavailable("peer socket timeout configuration failed"))?;
            let config = client_tls_config(&self.identity, peer)?;
            let server_name = ServerName::IpAddress(address.ip().into());
            let mut connection = ClientConnection::new(config, server_name)
                .map_err(|_| invalid("peer TLS client configuration is invalid"))?;
            connection
                .complete_io(&mut tcp)
                .map_err(|_| unavailable("peer TLS handshake failed"))?;
            validate_tls_peer(
                connection.peer_certificates(),
                &peer.transport_key_digest,
            )?;
            let mut stream = rustls::StreamOwned::new(connection, tcp);

            let session_key = random_key("peer-session")?;
            let open = signed_control(
                &self.identity,
                ControlPhase::Open,
                session_key.clone(),
                None,
                decision.target_cell_key.clone(),
                decision.target_cell_generation_key.clone(),
                None,
            )?;
            write_frame(
                &mut stream,
                &PeerWireMessage::Control(Box::new(open.clone())),
            )?;
            let opened = expect_control(read_frame(&mut stream)?)?;
            validate_control(
                &opened,
                ControlPhase::Opened,
                &session_key,
                None,
                &decision.target_cell_key,
                &decision.target_cell_generation_key,
                &self.identity.generation.cell_key,
                &self.identity.generation.cell_generation_key,
                Some(&open.nonce),
                peer,
            )?;
            if opened.source_environment_key != self.identity.generation.environment_key {
                return Err(route_denied("peer environment identity differs"));
            }

            let execution = signed_execution(
                &self.identity,
                session_key.clone(),
                envelope_key.clone(),
                decision,
                payload,
                deadline_unix_ms,
                distribution_execution_key,
                &attempt_key,
            )?;
            write_frame(
                &mut stream,
                &PeerWireMessage::Execution(Box::new(execution.clone())),
            )?;
            let accepted = expect_control(read_frame(&mut stream)?)?;
            validate_control(
                &accepted,
                ControlPhase::Accepted,
                &session_key,
                Some(&envelope_key),
                &decision.target_cell_key,
                &decision.target_cell_generation_key,
                &self.identity.generation.cell_key,
                &self.identity.generation.cell_generation_key,
                Some(&execution.envelope_key),
                peer,
            )?;

            let proceed = signed_control(
                &self.identity,
                ControlPhase::Proceed,
                session_key.clone(),
                Some(envelope_key.clone()),
                decision.target_cell_key.clone(),
                decision.target_cell_generation_key.clone(),
                Some(accepted.nonce.clone()),
            )?;
            write_frame(&mut stream, &PeerWireMessage::Control(Box::new(proceed)))?;
            proceeded = true;
            let result = expect_result(read_frame(&mut stream)?)?;
            validate_result(
                &result,
                &session_key,
                &envelope_key,
                &decision.target_cell_key,
                &decision.target_cell_generation_key,
                &self.identity.generation.cell_key,
                &self.identity.generation.cell_generation_key,
                peer,
            )?;
            validate_result_bounds(&result.result, &execution.payload)?;
            Ok(result.result)
        })();
        result
            .map(|result| {
                (
                    result,
                    proceeded,
                    envelope_key.clone(),
                    transport_attempt_key
                        .clone()
                        .expect("successful peer exchange has a transport attempt"),
                )
            })
            .map_err(|error| {
                (error, proceeded, Some(envelope_key), transport_attempt_key)
            })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_source_evidence(
        &self,
        decision: &RouteDecision,
        causal: &PeerCausalIdentity<'_>,
        operation: &str,
        outcome: &str,
        envelope_key: Option<&str>,
        execution_started: bool,
        failure_code: Option<&str>,
    ) -> Result<(), ChamberError> {
        let evidence = peer_evidence(
            &self.identity.generation,
            &decision.target_cell_key,
            &decision.target_cell_generation_key,
            envelope_key,
            causal,
            Some(&decision.route_member_key),
            "source_outcome",
            operation,
            outcome,
            execution_started,
            failure_code,
        )
        .map_err(evidence_error)?;
        self.evidence
            .append_peer_transport_evidence(&evidence)
            .map_err(evidence_error)
    }
}

impl<R> PeerRouteTransport for TlsPeerRouteTransport<R>
where
    R: DistributionAuthorityReader + Send + Sync + 'static,
{
    fn delegate_peer(
        &mut self,
        decision: &RouteDecision,
        request: &RouteDelegationRequest,
        distribution_execution_key: &str,
    ) -> Result<DelegationOutcome, ChamberError> {
        let payload = PeerExecutionPayload::Delegate {
            decision: decision.clone(),
            request: request.clone(),
        };
        let (outcome, envelope_key, transport_attempt_key) = match self.exchange(
            decision,
            payload,
            request.deadline_unix_ms,
            distribution_execution_key,
        ) {
            Ok((
                PeerExecutionResult::Delegation { outcome },
                _,
                envelope_key,
                attempt,
            )) => (outcome, Some(envelope_key), Some(attempt)),
            Ok((_, _, envelope_key, attempt)) => (
                delegation_transport_failure(
                    "peer_result_mismatch",
                    "peer returned a signal result for delegation",
                    true,
                ),
                Some(envelope_key),
                Some(attempt),
            ),
            Err((error, proceeded, envelope_key, attempt)) => (
                delegation_transport_failure(
                    "peer_transport_failed",
                    &error.message,
                    proceeded,
                ),
                envelope_key,
                attempt,
            ),
        };
        let failure_code = outcome
            .failure
            .as_ref()
            .map(|failure| failure.code.as_str());
        if let Some(attempt) = transport_attempt_key.as_deref() {
            let payload = PeerExecutionPayload::Delegate {
                decision: decision.clone(),
                request: request.clone(),
            };
            let causal =
                peer_causal_identity(&payload, distribution_execution_key, attempt);
            self.record_source_evidence(
                decision,
                &causal,
                "delegate",
                delegation_outcome_name(outcome.outcome),
                envelope_key.as_deref(),
                outcome.execution_started,
                failure_code,
            )?;
        }
        Ok(outcome)
    }

    fn actor_peer(
        &mut self,
        decision: &RouteDecision,
        request: &ActorOwnerDelegationRequest,
        distribution_execution_key: &str,
    ) -> Result<DelegationOutcome, ChamberError> {
        let payload = PeerExecutionPayload::Actor {
            decision: decision.clone(),
            request: Box::new(request.clone()),
        };
        let (outcome, envelope_key, transport_attempt_key) = match self.exchange(
            decision,
            payload,
            request.delegation.deadline_unix_ms,
            distribution_execution_key,
        ) {
            Ok((PeerExecutionResult::Delegation { outcome }, _, envelope, attempt)) => {
                (outcome, Some(envelope), Some(attempt))
            }
            Ok((_, _, envelope, attempt)) => (
                delegation_transport_failure(
                    "peer_result_mismatch",
                    "peer returned a signal result for actor invocation",
                    true,
                ),
                Some(envelope),
                Some(attempt),
            ),
            Err((error, proceeded, envelope, attempt)) => (
                delegation_transport_failure(
                    "peer_transport_failed",
                    &error.message,
                    proceeded,
                ),
                envelope,
                attempt,
            ),
        };
        if let Some(attempt) = transport_attempt_key.as_deref() {
            let payload = PeerExecutionPayload::Actor {
                decision: decision.clone(),
                request: Box::new(request.clone()),
            };
            let causal =
                peer_causal_identity(&payload, distribution_execution_key, attempt);
            self.record_source_evidence(
                decision,
                &causal,
                "actor",
                delegation_outcome_name(outcome.outcome),
                envelope_key.as_deref(),
                outcome.execution_started,
                outcome
                    .failure
                    .as_ref()
                    .map(|failure| failure.code.as_str()),
            )?;
        }
        Ok(outcome)
    }

    fn signal_peer(
        &mut self,
        decision: &RouteDecision,
        request: &RouteSignalRequest,
        distribution_execution_key: &str,
    ) -> Result<SignalOutcome, ChamberError> {
        let payload = PeerExecutionPayload::Signal {
            decision: decision.clone(),
            request: request.clone(),
        };
        let (outcome, envelope_key, transport_attempt_key) = match self.exchange(
            decision,
            payload,
            request.deadline_unix_ms,
            distribution_execution_key,
        ) {
            Ok((PeerExecutionResult::Signal { outcome }, _, envelope_key, attempt)) => {
                (outcome, Some(envelope_key), Some(attempt))
            }
            Ok((_, _, envelope_key, attempt)) => (
                signal_transport_failure(
                    "peer_result_mismatch",
                    "peer returned a delegation result for signal",
                    true,
                ),
                Some(envelope_key),
                Some(attempt),
            ),
            Err((error, proceeded, envelope_key, attempt)) => (
                signal_transport_failure(
                    "peer_transport_failed",
                    &error.message,
                    proceeded,
                ),
                envelope_key,
                attempt,
            ),
        };
        let failure_code = outcome
            .failure
            .as_ref()
            .map(|failure| failure.code.as_str());
        if let Some(attempt) = transport_attempt_key.as_deref() {
            let payload = PeerExecutionPayload::Signal {
                decision: decision.clone(),
                request: request.clone(),
            };
            let causal =
                peer_causal_identity(&payload, distribution_execution_key, attempt);
            self.record_source_evidence(
                decision,
                &causal,
                "signal",
                if outcome.accepted {
                    "accepted"
                } else {
                    "rejected"
                },
                envelope_key.as_deref(),
                outcome.execution_started,
                failure_code,
            )?;
        }
        Ok(outcome)
    }
}

pub struct TlsPeerServer<R> {
    identity: Arc<CellTransportIdentity>,
    authority: Arc<R>,
    peers_by_digest: BTreeMap<String, PeerCertificate>,
    tls_config: Arc<ServerConfig>,
    replay: PeerReplayLedger,
    evidence: Arc<dyn PeerTransportEvidenceSink>,
}

impl<R> TlsPeerServer<R>
where
    R: DistributionAuthorityReader + Send + Sync + 'static,
{
    pub fn new(
        identity: Arc<CellTransportIdentity>,
        authority: Arc<R>,
        peers: Vec<PeerCertificate>,
        evidence: Arc<dyn PeerTransportEvidenceSink>,
    ) -> Result<Self, CellError> {
        validate_local_authority(authority.as_ref(), &identity)?;
        let peers = peer_map(peers)?;
        let tls_config = server_tls_config(&identity, peers.values())?;
        let peers_by_digest = peers
            .into_values()
            .map(|peer| (peer.transport_key_digest.clone(), peer))
            .collect();
        Ok(Self {
            identity,
            authority,
            peers_by_digest,
            tls_config,
            replay: PeerReplayLedger::default(),
            evidence,
        })
    }

    pub fn serve_connection<H: PeerExecutionHandler>(
        &mut self,
        mut tcp: TcpStream,
        handler: &mut H,
    ) -> Result<(), CellError> {
        tcp.set_read_timeout(Some(MAXIMUM_SOCKET_WAIT))
            .and_then(|()| tcp.set_write_timeout(Some(MAXIMUM_SOCKET_WAIT)))
            .map_err(|_| unavailable("peer socket timeout configuration failed"))?;
        let mut connection = ServerConnection::new(Arc::clone(&self.tls_config))
            .map_err(|_| invalid("peer TLS server configuration is invalid"))?;
        connection
            .complete_io(&mut tcp)
            .map_err(|_| unavailable("peer TLS handshake failed"))?;
        let peer_digest = tls_peer_digest(connection.peer_certificates())?;
        let peer = self
            .peers_by_digest
            .get(&peer_digest)
            .ok_or_else(|| route_denied("TLS peer key is not configured"))?
            .clone();
        let authority = self
            .authority
            .read_cell(&self.identity.generation.environment_key, &peer.cell_key)?;
        validate_peer_authority(&authority, &peer)?;
        let mut stream = rustls::StreamOwned::new(connection, tcp);
        self.serve_verified_stream(&mut stream, &peer, handler)
            .inspect_err(|error| {
                let _ = write_frame(
                    &mut stream,
                    &PeerWireMessage::Failure(Box::new(PeerFailure {
                        code: format!("{:?}", error.code),
                        message: error.message.clone(),
                        execution_started: false,
                    })),
                );
            })
    }

    fn record_target_evidence(
        &self,
        execution: &SignedPeerExecution,
        phase: &str,
        outcome: &str,
        execution_started: bool,
        failure_code: Option<&str>,
    ) -> Result<(), CellError> {
        let (decision, operation) = match &execution.payload {
            PeerExecutionPayload::Delegate { decision, .. } => (decision, "delegate"),
            PeerExecutionPayload::Signal { decision, .. } => (decision, "signal"),
            PeerExecutionPayload::Actor { decision, .. } => (decision, "actor"),
        };
        let causal = peer_causal_identity(
            &execution.payload,
            &execution.distribution_execution_key,
            &execution.transport_attempt_key,
        );
        let evidence = peer_evidence(
            &self.identity.generation,
            &execution.source_cell_key,
            &execution.source_cell_generation_key,
            Some(&execution.envelope_key),
            &causal,
            Some(&decision.route_member_key),
            phase,
            operation,
            outcome,
            execution_started,
            failure_code,
        )?;
        self.evidence.append_peer_transport_evidence(&evidence)
    }

    fn serve_verified_stream<H: PeerExecutionHandler>(
        &mut self,
        stream: &mut (impl Read + Write),
        peer: &PeerCertificate,
        handler: &mut H,
    ) -> Result<(), CellError> {
        let open = expect_control(read_frame(stream)?)?;
        validate_control(
            &open,
            ControlPhase::Open,
            &open.session_key,
            None,
            &peer.cell_key,
            &open.source_cell_generation_key,
            &self.identity.generation.cell_key,
            &self.identity.generation.cell_generation_key,
            None,
            peer,
        )?;
        if open.source_environment_key != self.identity.generation.environment_key {
            return Err(route_denied("peer environment identity differs"));
        }
        require_current_ready_generation(
            self.authority.as_ref(),
            &open.source_environment_key,
            &peer.cell_key,
            &open.source_cell_generation_key,
        )?;
        let opened = signed_control(
            &self.identity,
            ControlPhase::Opened,
            open.session_key.clone(),
            None,
            peer.cell_key.clone(),
            open.source_cell_generation_key.clone(),
            Some(open.nonce.clone()),
        )?;
        write_frame(stream, &PeerWireMessage::Control(Box::new(opened)))?;

        let execution = expect_execution(read_frame(stream)?)?;
        validate_execution(
            &execution,
            &open.session_key,
            peer,
            &open.source_cell_generation_key,
            &self.identity.generation,
        )?;
        let peer_authority = self
            .authority
            .read_cell(&self.identity.generation.environment_key, &peer.cell_key)?;
        validate_peer_authority(&peer_authority, peer)?;
        validate_local_authority(self.authority.as_ref(), &self.identity)?;
        validate_route_authority(self.authority.as_ref(), &execution)?;
        let payload_value = serde_json::to_value(&execution.payload)
            .map_err(|_| invalid("peer execution payload cannot be encoded"))?;
        let payload_digest = canonical_sha256(&payload_value)
            .map_err(|_| invalid("peer execution payload is not canonical"))?;
        let now = now_unix_ms()?;
        self.replay.reserve(
            &peer.cell_key,
            &execution.envelope_key,
            execution.expires_at_unix_ms,
            now,
        )?;
        let distribution_reservation = self.replay.reserve_distribution(
            &peer.cell_key,
            &execution.distribution_execution_key,
            &payload_digest,
            payload_deadline_unix_ms(&execution.payload),
            now,
        )?;
        self.record_target_evidence(
            &execution,
            "target_accepted",
            "accepted",
            false,
            None,
        )?;
        let accepted = signed_control(
            &self.identity,
            ControlPhase::Accepted,
            open.session_key.clone(),
            Some(execution.envelope_key.clone()),
            peer.cell_key.clone(),
            open.source_cell_generation_key.clone(),
            Some(execution.envelope_key.clone()),
        )?;
        write_frame(
            stream,
            &PeerWireMessage::Control(Box::new(accepted.clone())),
        )?;

        let proceed = expect_control(read_frame(stream)?)?;
        validate_control(
            &proceed,
            ControlPhase::Proceed,
            &open.session_key,
            Some(&execution.envelope_key),
            &peer.cell_key,
            &open.source_cell_generation_key,
            &self.identity.generation.cell_key,
            &self.identity.generation.cell_generation_key,
            Some(&accepted.nonce),
            peer,
        )?;
        require_current_ready_generation(
            self.authority.as_ref(),
            &open.source_environment_key,
            &peer.cell_key,
            &open.source_cell_generation_key,
        )?;
        self.replay.transition(
            &peer.cell_key,
            &execution.envelope_key,
            ReplayState::Reserved,
            ReplayState::Started,
        )?;
        let replayed = matches!(
            &distribution_reservation,
            DistributionReservation::Replay(_)
        );
        if !replayed {
            self.replay.transition_distribution(
                &peer.cell_key,
                &execution.distribution_execution_key,
                ReplayState::Reserved,
                ReplayState::Started,
            )?;
            self.record_target_evidence(
                &execution,
                "target_started",
                "started",
                true,
                None,
            )?;
        }
        let result = match distribution_reservation {
            DistributionReservation::Replay(result) => result,
            DistributionReservation::New => match &execution.payload {
                PeerExecutionPayload::Delegate { decision, request } => {
                    PeerExecutionResult::Delegation {
                        outcome: handler.execute_peer_delegation(
                            decision,
                            request,
                            &execution.distribution_execution_key,
                            &execution.transport_attempt_key,
                        ),
                    }
                }
                PeerExecutionPayload::Signal { decision, request } => {
                    PeerExecutionResult::Signal {
                        outcome: handler.execute_peer_signal(
                            decision,
                            request,
                            &execution.distribution_execution_key,
                            &execution.transport_attempt_key,
                        ),
                    }
                }
                PeerExecutionPayload::Actor { decision, request } => {
                    PeerExecutionResult::Delegation {
                        outcome: handler.execute_peer_actor(
                            decision,
                            request,
                            &execution.distribution_execution_key,
                            &execution.transport_attempt_key,
                        ),
                    }
                }
            },
        };
        validate_result_bounds(&result, &execution.payload)?;
        let (outcome, execution_started, failure_code) = match &result {
            PeerExecutionResult::Delegation { outcome } => (
                delegation_outcome_name(outcome.outcome),
                outcome.execution_started,
                outcome
                    .failure
                    .as_ref()
                    .map(|failure| failure.code.as_str()),
            ),
            PeerExecutionResult::Signal { outcome } => (
                if outcome.accepted {
                    "accepted"
                } else {
                    "rejected"
                },
                outcome.execution_started,
                outcome
                    .failure
                    .as_ref()
                    .map(|failure| failure.code.as_str()),
            ),
        };
        self.record_target_evidence(
            &execution,
            if replayed {
                "target_replayed"
            } else {
                "target_completed"
            },
            outcome,
            execution_started,
            failure_code,
        )?;
        self.replay.transition(
            &peer.cell_key,
            &execution.envelope_key,
            ReplayState::Started,
            ReplayState::Completed,
        )?;
        if !replayed {
            self.replay.complete_distribution(
                &peer.cell_key,
                &execution.distribution_execution_key,
                &result,
            )?;
        }
        let result =
            signed_result(&self.identity, &open, &execution.envelope_key, result)?;
        write_frame(stream, &PeerWireMessage::Result(Box::new(result)))
    }
}

fn peer_map(
    peers: Vec<PeerCertificate>,
) -> Result<BTreeMap<String, PeerCertificate>, CellError> {
    let mut map = BTreeMap::new();
    let mut digests = BTreeMap::new();
    for peer in peers {
        if map.contains_key(&peer.cell_key)
            || digests
                .insert(peer.transport_key_digest.clone(), peer.cell_key.clone())
                .is_some()
        {
            return Err(invalid(
                "peer cell and transport-key identities must be unique",
            ));
        }
        map.insert(peer.cell_key.clone(), peer);
    }
    Ok(map)
}

fn client_tls_config(
    identity: &CellTransportIdentity,
    peer: &PeerCertificate,
) -> Result<Arc<ClientConfig>, CellError> {
    let mut roots = RootCertStore::empty();
    roots
        .add(peer.certificate())
        .map_err(|_| invalid("peer certificate cannot be used as a trust anchor"))?;
    let config = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![identity.certificate()], identity.private_key())
        .map_err(|_| invalid("local TLS certificate or private key is invalid"))?;
    Ok(Arc::new(config))
}

fn server_tls_config<'a>(
    identity: &CellTransportIdentity,
    peers: impl Iterator<Item = &'a PeerCertificate>,
) -> Result<Arc<ServerConfig>, CellError> {
    let mut roots = RootCertStore::empty();
    for peer in peers {
        roots
            .add(peer.certificate())
            .map_err(|_| invalid("peer certificate cannot be used as a trust anchor"))?;
    }
    if roots.is_empty() {
        return Err(invalid("peer TLS server requires at least one pinned peer"));
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|_| invalid("peer client-certificate verifier is invalid"))?;
    let config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![identity.certificate()], identity.private_key())
        .map_err(|_| invalid("local TLS certificate or private key is invalid"))?;
    Ok(Arc::new(config))
}

fn validate_tls_peer(
    certificates: Option<&[CertificateDer<'static>]>,
    expected_digest: &str,
) -> Result<(), CellError> {
    if tls_peer_digest(certificates)? != expected_digest {
        return Err(route_denied("TLS peer SPKI differs from authority"));
    }
    Ok(())
}

fn tls_peer_digest(
    certificates: Option<&[CertificateDer<'static>]>,
) -> Result<String, CellError> {
    let certificate = certificates
        .and_then(|certificates| certificates.first())
        .ok_or_else(|| route_denied("TLS peer omitted its certificate"))?;
    certificate_spki_digest(certificate.as_ref())
}

fn validate_peer_authority(
    authority: &DistributionCell,
    peer: &PeerCertificate,
) -> Result<(), CellError> {
    if authority.cell_key != peer.cell_key
        || authority.status != "active"
        || authority.transport_protocol != PEER_TRANSPORT_PROTOCOL
        || authority.transport_public_key_ref != peer.transport_public_key_ref
        || authority.transport_key_digest != peer.transport_key_digest
    {
        return Err(route_denied(
            "peer enrollment is inactive or differs from pinned transport authority",
        ));
    }
    Ok(())
}

fn require_current_ready_generation<R: DistributionAuthorityReader + ?Sized>(
    authority: &R,
    environment_key: &str,
    cell_key: &str,
    cell_generation_key: &str,
) -> Result<(), CellError> {
    if !authority.cell_generation_is_current_ready(
        environment_key,
        cell_key,
        cell_generation_key,
        now_unix_ms()?,
    )? {
        return Err(route_denied(
            "peer generation is not current ready authority",
        ));
    }
    Ok(())
}

fn validate_local_authority<R: DistributionAuthorityReader + ?Sized>(
    authority: &R,
    identity: &CellTransportIdentity,
) -> Result<(), CellError> {
    let cell = authority.read_cell(
        &identity.generation.environment_key,
        &identity.generation.cell_key,
    )?;
    if cell.status != "active"
        || cell.transport_protocol != PEER_TRANSPORT_PROTOCOL
        || cell.transport_public_key_ref != identity.transport_public_key_ref
        || cell.transport_key_digest != identity.transport_key_digest
    {
        return Err(route_denied(
            "local cell enrollment is inactive or differs from transport custody",
        ));
    }
    Ok(())
}

fn signed_control(
    identity: &CellTransportIdentity,
    phase: ControlPhase,
    session_key: String,
    envelope_key: Option<String>,
    target_cell_key: String,
    target_cell_generation_key: String,
    response_to_nonce: Option<String>,
) -> Result<SignedPeerControl, CellError> {
    let issued_at_unix_ms = now_unix_ms()?;
    let expires_at_unix_ms = issued_at_unix_ms
        .checked_add(MAXIMUM_CONTROL_LIFETIME_MS)
        .ok_or_else(|| invalid("peer control expiry overflow"))?;
    let mut control = SignedPeerControl {
        contract: CONTROL_CONTRACT.to_owned(),
        version: PEER_PROTOCOL_VERSION.to_owned(),
        phase,
        session_key,
        envelope_key,
        source_environment_key: identity.generation.environment_key.clone(),
        source_cell_key: identity.generation.cell_key.clone(),
        source_cell_generation_key: identity.generation.cell_generation_key.clone(),
        target_cell_key,
        target_cell_generation_key,
        nonce: random_key("peer-nonce")?,
        response_to_nonce,
        issued_at_unix_ms,
        expires_at_unix_ms,
        transport_public_key_ref: identity.transport_public_key_ref.clone(),
        signature: String::new(),
    };
    control.signature = sign_value(&control, &identity.signing_key)?;
    Ok(control)
}

#[allow(clippy::too_many_arguments)]
fn validate_control(
    control: &SignedPeerControl,
    phase: ControlPhase,
    session_key: &str,
    envelope_key: Option<&str>,
    source_cell_key: &str,
    source_cell_generation_key: &str,
    target_cell_key: &str,
    target_cell_generation_key: &str,
    response_to_nonce: Option<&str>,
    peer: &PeerCertificate,
) -> Result<(), CellError> {
    validate_lifetime(control.issued_at_unix_ms, control.expires_at_unix_ms)?;
    if control.contract != CONTROL_CONTRACT
        || control.version != PEER_PROTOCOL_VERSION
        || control.phase != phase
        || control.session_key != session_key
        || control.envelope_key.as_deref() != envelope_key
        || control.source_cell_key != source_cell_key
        || control.source_cell_generation_key != source_cell_generation_key
        || control.target_cell_key != target_cell_key
        || control.target_cell_generation_key != target_cell_generation_key
        || control.response_to_nonce.as_deref() != response_to_nonce
        || control.transport_public_key_ref != peer.transport_public_key_ref
    {
        return Err(route_denied("peer control identity differs"));
    }
    verify_value(control, &control.signature, &peer.verifying_key)
}

#[allow(clippy::too_many_arguments)]
fn signed_execution(
    identity: &CellTransportIdentity,
    session_key: String,
    envelope_key: String,
    decision: &RouteDecision,
    payload: PeerExecutionPayload,
    deadline_unix_ms: u64,
    distribution_execution_key: &str,
    transport_attempt_key: &str,
) -> Result<SignedPeerExecution, CellError> {
    let issued_at_unix_ms = now_unix_ms()?;
    if deadline_unix_ms <= issued_at_unix_ms {
        return Err(route_denied("peer execution deadline expired before send"));
    }
    let expires_at_unix_ms = deadline_unix_ms.min(
        issued_at_unix_ms
            .checked_add(MAXIMUM_CONTROL_LIFETIME_MS)
            .ok_or_else(|| invalid("peer execution expiry overflow"))?,
    );
    let mut execution = SignedPeerExecution {
        contract: EXECUTION_CONTRACT.to_owned(),
        version: PEER_PROTOCOL_VERSION.to_owned(),
        session_key,
        envelope_key,
        source_environment_key: identity.generation.environment_key.clone(),
        source_cell_key: identity.generation.cell_key.clone(),
        source_cell_generation_key: identity.generation.cell_generation_key.clone(),
        target_cell_key: decision.target_cell_key.clone(),
        target_cell_generation_key: decision.target_cell_generation_key.clone(),
        distribution_execution_key: distribution_execution_key.to_owned(),
        transport_attempt_key: transport_attempt_key.to_owned(),
        issued_at_unix_ms,
        expires_at_unix_ms,
        transport_public_key_ref: identity.transport_public_key_ref.clone(),
        payload,
        signature: String::new(),
    };
    validate_payload_bounds(&execution.payload)?;
    execution.signature = sign_value(&execution, &identity.signing_key)?;
    Ok(execution)
}

fn validate_execution(
    execution: &SignedPeerExecution,
    session_key: &str,
    peer: &PeerCertificate,
    source_cell_generation_key: &str,
    local: &CellGenerationIdentity,
) -> Result<(), CellError> {
    validate_lifetime(execution.issued_at_unix_ms, execution.expires_at_unix_ms)?;
    if execution.contract != EXECUTION_CONTRACT
        || execution.version != PEER_PROTOCOL_VERSION
        || execution.session_key != session_key
        || execution.source_environment_key != local.environment_key
        || execution.source_cell_key != peer.cell_key
        || execution.source_cell_generation_key != source_cell_generation_key
        || execution.target_cell_key != local.cell_key
        || execution.target_cell_generation_key != local.cell_generation_key
        || execution.transport_public_key_ref != peer.transport_public_key_ref
        || !cadenza_chamber::valid_execution_key(
            &execution.distribution_execution_key,
            "distribution-execution",
        )
        || !cadenza_chamber::valid_execution_key(
            &execution.transport_attempt_key,
            "transport-attempt",
        )
    {
        return Err(route_denied("peer execution identity differs"));
    }
    validate_payload_bounds(&execution.payload)?;
    match &execution.payload {
        PeerExecutionPayload::Delegate { request, .. } => {
            if request.cell_generation_key != execution.source_cell_generation_key
                || request.source_image_epoch == 0
                || request.projection_revision == 0
                || request.route_epoch == 0
                || request.deadline_unix_ms < execution.expires_at_unix_ms
            {
                return Err(route_denied("peer delegation source identity is invalid"));
            }
        }
        PeerExecutionPayload::Signal { request, .. } => {
            if request.cell_generation_key != execution.source_cell_generation_key
                || request.source_image_epoch == 0
                || request.projection_revision == 0
                || request.route_epoch == 0
                || request.deadline_unix_ms < execution.expires_at_unix_ms
            {
                return Err(route_denied("peer signal source identity is invalid"));
            }
        }
        PeerExecutionPayload::Actor { request, .. } => {
            if request.delegation.deadline_unix_ms < execution.expires_at_unix_ms
                || request.delegation.source_graph_execution_key.is_none()
                || request.delegation.source_effect_key.is_none()
            {
                return Err(route_denied("peer actor source identity is invalid"));
            }
        }
    }
    verify_value(execution, &execution.signature, &peer.verifying_key)
}

fn validate_payload_bounds(payload: &PeerExecutionPayload) -> Result<(), CellError> {
    let context = match payload {
        PeerExecutionPayload::Delegate { request, .. } => {
            if request.maximum_result_bytes == 0
                || request.maximum_result_bytes > MAXIMUM_CONTEXT_BYTES as u64
            {
                return Err(route_denied("peer result bound is invalid"));
            }
            &request.context
        }
        PeerExecutionPayload::Signal { request, .. } => &request.context,
        PeerExecutionPayload::Actor { request, .. } => {
            if request.delegation.maximum_result_bytes == 0
                || request.delegation.maximum_result_bytes > MAXIMUM_CONTEXT_BYTES as u64
            {
                return Err(route_denied("peer actor result bound is invalid"));
            }
            &request.delegation.context
        }
    };
    if serde_json::to_vec(context)
        .map_err(|_| route_denied("peer context is not serializable"))?
        .len()
        > MAXIMUM_CONTEXT_BYTES
    {
        return Err(route_denied(
            "peer context exceeds the bounded transport contract",
        ));
    }
    Ok(())
}

fn validate_result_bounds(
    result: &PeerExecutionResult,
    payload: &PeerExecutionPayload,
) -> Result<(), CellError> {
    match (result, payload) {
        (
            PeerExecutionResult::Delegation { outcome },
            PeerExecutionPayload::Delegate { request, .. },
        ) => {
            if outcome.result.as_ref().is_some_and(|result| {
                serde_json::to_vec(result).map_or(true, |bytes| {
                    bytes.len() as u64 > request.maximum_result_bytes
                })
            }) {
                return Err(route_denied("peer delegation result exceeds its bound"));
            }
        }
        (PeerExecutionResult::Signal { .. }, PeerExecutionPayload::Signal { .. }) => {}
        (
            PeerExecutionResult::Delegation { outcome },
            PeerExecutionPayload::Actor { request, .. },
        ) => {
            if outcome.result.as_ref().is_some_and(|result| {
                serde_json::to_vec(result).map_or(true, |bytes| {
                    bytes.len() as u64 > request.delegation.maximum_result_bytes
                })
            }) {
                return Err(route_denied("peer actor result exceeds its bound"));
            }
        }
        _ => return Err(route_denied("peer result operation differs from execution")),
    }
    Ok(())
}

fn validate_route_authority<R: DistributionAuthorityReader + ?Sized>(
    authority: &R,
    execution: &SignedPeerExecution,
) -> Result<(), CellError> {
    if let PeerExecutionPayload::Actor { decision, request } = &execution.payload {
        if decision.target_cell_key != execution.target_cell_key
            || decision.target_cell_generation_key != execution.target_cell_generation_key
            || decision.target_cell_key != request.residency_grant.owner_cell_key
            || decision.target_cell_generation_key
                != request.residency_grant.owner_cell_generation_key
            || decision.target_chamber_key != request.residency_grant.owner_chamber_key
            || decision.target_image_digest != request.residency_grant.owner_image_digest
            || decision.target_image_epoch != request.residency_grant.owner_image_epoch
        {
            return Err(route_denied("peer actor target identity differs"));
        }
        return Ok(());
    }
    let (decision, route_epoch, responsibility_kind, responsibility_key, selected_key) =
        match &execution.payload {
            PeerExecutionPayload::Delegate { decision, request } => (
                decision,
                request.route_epoch,
                "task",
                request.target_key.as_str(),
                request.selected_route_member_key.as_str(),
            ),
            PeerExecutionPayload::Signal { decision, request } => (
                decision,
                request.route_epoch,
                "signal",
                request.signal_key.as_str(),
                request.selected_route_member_key.as_str(),
            ),
            PeerExecutionPayload::Actor { .. } => unreachable!(),
        };
    if decision.route_member_key != selected_key
        || decision.responsibility_kind != responsibility_kind
        || decision.responsibility_key != responsibility_key
        || decision.target_cell_key != execution.target_cell_key
        || decision.target_cell_generation_key != execution.target_cell_generation_key
    {
        return Err(route_denied("peer execution route identity differs"));
    }
    let members = authority.read_route_members(
        &execution.source_environment_key,
        responsibility_kind,
        responsibility_key,
        route_epoch,
    )?;
    let member = members
        .into_iter()
        .find(|member| member.route_member_key == decision.route_member_key)
        .ok_or_else(|| route_denied("peer route member is no longer authoritative"))?;
    let binding = RouteMemberBinding::from(member);
    if !decision_matches_binding(decision, &binding) {
        return Err(route_denied(
            "peer route member differs from current authority",
        ));
    }
    Ok(())
}

fn decision_matches_binding(
    decision: &RouteDecision,
    binding: &RouteMemberBinding,
) -> bool {
    decision.route_member_key == binding.route_member_key
        && decision.unit_key == binding.unit_key
        && decision.unit_definition_revision == binding.unit_definition_revision
        && decision.replica_key == binding.replica_key
        && decision.target_cell_key == binding.target_cell_key
        && decision.target_cell_generation_key == binding.target_cell_generation_key
        && decision.target_slice_key == binding.target_slice_key
        && decision.target_chamber_key == binding.target_chamber_key
        && decision.target_image_digest == binding.target_image_digest
        && decision.target_image_epoch == binding.target_image_epoch
        && decision.assignment_epoch == binding.assignment_epoch
        && decision.responsibility_kind == binding.responsibility_kind
        && decision.responsibility_key == binding.responsibility_key
        && decision.lane == binding.lane
}

fn signed_result(
    identity: &CellTransportIdentity,
    open: &SignedPeerControl,
    envelope_key: &str,
    result: PeerExecutionResult,
) -> Result<SignedPeerResult, CellError> {
    let mut result = SignedPeerResult {
        contract: RESULT_CONTRACT.to_owned(),
        version: PEER_PROTOCOL_VERSION.to_owned(),
        session_key: open.session_key.clone(),
        envelope_key: envelope_key.to_owned(),
        source_cell_key: identity.generation.cell_key.clone(),
        source_cell_generation_key: identity.generation.cell_generation_key.clone(),
        target_cell_key: open.source_cell_key.clone(),
        target_cell_generation_key: open.source_cell_generation_key.clone(),
        transport_public_key_ref: identity.transport_public_key_ref.clone(),
        result,
        signature: String::new(),
    };
    result.signature = sign_value(&result, &identity.signing_key)?;
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn validate_result(
    result: &SignedPeerResult,
    session_key: &str,
    envelope_key: &str,
    source_cell_key: &str,
    source_cell_generation_key: &str,
    target_cell_key: &str,
    target_cell_generation_key: &str,
    peer: &PeerCertificate,
) -> Result<(), CellError> {
    if result.contract != RESULT_CONTRACT
        || result.version != PEER_PROTOCOL_VERSION
        || result.session_key != session_key
        || result.envelope_key != envelope_key
        || result.source_cell_key != source_cell_key
        || result.source_cell_generation_key != source_cell_generation_key
        || result.target_cell_key != target_cell_key
        || result.target_cell_generation_key != target_cell_generation_key
        || result.transport_public_key_ref != peer.transport_public_key_ref
    {
        return Err(route_denied("peer result identity differs"));
    }
    verify_value(result, &result.signature, &peer.verifying_key)
}

fn validate_lifetime(
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
) -> Result<(), CellError> {
    let now = now_unix_ms()?;
    if expires_at_unix_ms <= issued_at_unix_ms
        || expires_at_unix_ms - issued_at_unix_ms > MAXIMUM_CONTROL_LIFETIME_MS
        || issued_at_unix_ms > now.saturating_add(5_000)
        || expires_at_unix_ms <= now
    {
        return Err(route_denied("peer message lifetime is invalid or expired"));
    }
    Ok(())
}

fn socket_timeout(deadline_unix_ms: u64) -> Result<Duration, CellError> {
    let now = now_unix_ms()?;
    if deadline_unix_ms <= now {
        return Err(route_denied("peer deadline expired"));
    }
    Ok(Duration::from_millis(deadline_unix_ms - now).min(MAXIMUM_SOCKET_WAIT))
}

fn expect_control(message: PeerWireMessage) -> Result<SignedPeerControl, CellError> {
    match message {
        PeerWireMessage::Control(control) => Ok(*control),
        PeerWireMessage::Failure(failure) => Err(route_denied(format!(
            "peer rejected request with {}: {}",
            failure.code, failure.message
        ))),
        _ => Err(route_denied("peer protocol expected a control message")),
    }
}

fn expect_execution(message: PeerWireMessage) -> Result<SignedPeerExecution, CellError> {
    match message {
        PeerWireMessage::Execution(execution) => Ok(*execution),
        _ => Err(route_denied("peer protocol expected an execution envelope")),
    }
}

fn expect_result(message: PeerWireMessage) -> Result<SignedPeerResult, CellError> {
    match message {
        PeerWireMessage::Result(result) => Ok(*result),
        PeerWireMessage::Failure(failure) => Err(CellError::new(
            if failure.execution_started {
                CellFailureCode::ProviderUnavailable
            } else {
                CellFailureCode::RouteRejected
            },
            failure.message,
        )),
        _ => Err(route_denied("peer protocol expected an execution result")),
    }
}

fn delegation_transport_failure(
    code: &str,
    message: &str,
    execution_started: bool,
) -> DelegationOutcome {
    DelegationOutcome {
        outcome: DelegationOutcomeKind::TransportFailed,
        execution_started,
        result: None,
        failure: Some(adapter_failure(code, message, execution_started)),
    }
}

fn signal_transport_failure(
    code: &str,
    message: &str,
    execution_started: bool,
) -> SignalOutcome {
    SignalOutcome {
        accepted: false,
        execution_started,
        failure: Some(adapter_failure(code, message, execution_started)),
    }
}

fn adapter_failure(code: &str, message: &str, execution_started: bool) -> AdapterFailure {
    AdapterFailure {
        code: code.to_owned(),
        message: message.to_owned(),
        execution_started,
        details: None,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn signed_control_rejects_field_tampering() {
        let key = SigningKey::from_bytes(&[7_u8; 32]);
        let now = now_unix_ms().unwrap();
        let mut control = SignedPeerControl {
            contract: CONTROL_CONTRACT.to_owned(),
            version: PEER_PROTOCOL_VERSION.to_owned(),
            phase: ControlPhase::Open,
            session_key: "session.test.1".to_owned(),
            envelope_key: None,
            source_environment_key: "environment.local.primary".to_owned(),
            source_cell_key: "cell.local.source.1".to_owned(),
            source_cell_generation_key: "cell-generation.local.source.0001".to_owned(),
            target_cell_key: "cell.local.target.1".to_owned(),
            target_cell_generation_key: "cell-generation.local.target.0001".to_owned(),
            nonce: "nonce.test.1".to_owned(),
            response_to_nonce: None,
            issued_at_unix_ms: now,
            expires_at_unix_ms: now + 10_000,
            transport_public_key_ref: "keyref://cell/source/transport".to_owned(),
            signature: String::new(),
        };
        control.signature = sign_value(&control, &key).unwrap();
        verify_value(&control, &control.signature, &key.verifying_key()).unwrap();

        control.target_cell_generation_key =
            "cell-generation.local.target.0002".to_owned();

        assert_eq!(
            verify_value(&control, &control.signature, &key.verifying_key())
                .unwrap_err()
                .code,
            CellFailureCode::RouteRejected
        );
    }

    #[test]
    fn replay_ledger_rejects_duplicate_and_invalid_transitions() {
        let mut ledger = PeerReplayLedger::default();
        ledger
            .reserve("cell.source.1", "envelope.1", 20_000, 10_000)
            .unwrap();
        assert!(ledger
            .reserve("cell.source.1", "envelope.1", 20_000, 10_000)
            .is_err());
        assert!(ledger
            .transition(
                "cell.source.1",
                "envelope.1",
                ReplayState::Started,
                ReplayState::Completed,
            )
            .is_err());
        ledger
            .transition(
                "cell.source.1",
                "envelope.1",
                ReplayState::Reserved,
                ReplayState::Started,
            )
            .unwrap();
    }

    #[test]
    fn replay_ledger_prunes_only_expired_entries() {
        let mut ledger = PeerReplayLedger::default();
        ledger
            .reserve("cell.source.1", "envelope.expired", 20_000, 10_000)
            .unwrap();
        ledger
            .reserve("cell.source.1", "envelope.current", 40_000, 30_000)
            .unwrap();
        ledger.prune_expired(30_000);

        assert!(!ledger
            .entries
            .contains_key(&("cell.source.1".to_owned(), "envelope.expired".to_owned())));
        assert!(ledger
            .entries
            .contains_key(&("cell.source.1".to_owned(), "envelope.current".to_owned())));
    }

    #[test]
    fn distribution_guard_survives_the_short_transport_window() {
        let mut ledger = PeerReplayLedger::default();
        ledger
            .reserve_distribution(
                "cell.source.1",
                "distribution-execution.00000000-0000-4000-8000-000000000001",
                "sha256:payload",
                70_000,
                10_000,
            )
            .unwrap();

        ledger.prune_expired(45_000);

        assert!(ledger.distribution_entries.contains_key(&(
            "cell.source.1".to_owned(),
            "distribution-execution.00000000-0000-4000-8000-000000000001".to_owned(),
        )));
    }

    #[test]
    fn replay_ledger_never_evicts_an_unexpired_guard() {
        let mut ledger = PeerReplayLedger::default();
        for index in 0..MAXIMUM_REPLAY_ENTRIES {
            ledger
                .reserve(
                    "cell.source.1",
                    &format!("envelope.{index}"),
                    20_000,
                    10_000,
                )
                .unwrap();
        }

        let error = ledger
            .reserve("cell.source.1", "envelope.overflow", 20_000, 10_000)
            .unwrap_err();

        assert_eq!(error.code, CellFailureCode::RouteRejected);
        assert!(ledger
            .entries
            .contains_key(&("cell.source.1".to_owned(), "envelope.0".to_owned())));
    }

    #[test]
    fn oversized_frame_is_rejected_before_body_allocation() {
        let length = u32::try_from(MAXIMUM_FRAME_BYTES + 1).unwrap();
        let mut frame = Cursor::new(length.to_be_bytes().to_vec());

        let error = read_frame::<PeerWireMessage>(&mut frame).unwrap_err();

        assert_eq!(error.code, CellFailureCode::RouteRejected);
    }

    #[test]
    fn noncanonical_and_duplicate_key_frames_fail_closed() {
        for payload in [br#"{ "a":1}"#.as_slice(), br#"{"a":1,"a":1}"#.as_slice()] {
            let mut frame = Vec::new();
            frame.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
            frame.extend_from_slice(payload);

            let error = read_frame::<Value>(&mut Cursor::new(frame)).unwrap_err();

            assert_eq!(error.code, CellFailureCode::RouteRejected);
        }
    }

    #[test]
    fn canonical_frame_with_unknown_contract_field_fails_closed() {
        let value = serde_json::json!({
            "message": "failure",
            "payload": {
                "code": "route_rejected",
                "execution_started": false,
                "message": "rejected",
                "unknown": true
            }
        });
        let payload = canonical_bytes(&value).unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(&payload);

        let error = read_frame::<PeerWireMessage>(&mut Cursor::new(frame)).unwrap_err();

        assert_eq!(error.code, CellFailureCode::RouteRejected);
    }

    #[test]
    fn expired_and_excessive_message_lifetimes_fail_closed() {
        let now = now_unix_ms().unwrap();
        assert!(validate_lifetime(now - 2_000, now - 1_000).is_err());
        assert!(validate_lifetime(now, now + MAXIMUM_CONTROL_LIFETIME_MS + 1).is_err());
    }
}
