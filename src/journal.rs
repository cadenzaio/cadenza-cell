use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use cadenza_chamber::{canonical_bytes, canonical_sha256, RuntimeCustodyReceipt};
use ed25519_dalek::{Signer, SigningKey, Verifier};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{CellError, CellFailureCode};

const JOURNAL_CONTRACT: &str = "cadenza.execution-evidence-journal";
const JOURNAL_VERSION: &str = "0";
const RECORD_CONTRACT: &str = "cadenza.execution-evidence";
const CUSTODY_ENTRY_CONTRACT: &str = "cadenza.execution-evidence-custody-entry";
const BATCH_CONTRACT: &str = "cadenza.execution-evidence-custody-batch";
const RECEIPT_CONTRACT: &str = "cadenza.runtime-execution-custody-receipt";
const BATCH_SIGNATURE_DOMAIN: &[u8] = b"cadenza.execution-evidence-custody-batch.v0\0";
const LOCK_FILE: &str = "journal.lock";
const CLAIM_FILE: &str = "batch.claim";
const CLAIM_NEXT_FILE: &str = "batch.claim.next";
const ATTEMPT_FILE: &str = "batch.attempts";
const ATTEMPT_NEXT_FILE: &str = "batch.attempts.next";
const CHECKPOINT_FILE: &str = "compaction.checkpoint";
const CHECKPOINT_NEXT_FILE: &str = "compaction.checkpoint.next";
const MAXIMUM_FRAME_BYTES: usize = 2 * 1024 * 1024;
const MAXIMUM_SIDECAR_BYTES: u64 = 64 * 1024;
const MAXIMUM_CHECKPOINT_BYTES: u64 = 2 * 1024 * 1024;
const MINIMUM_TERMINAL_RESERVE_BYTES: u64 =
    MAXIMUM_FRAME_BYTES as u64 + MAXIMUM_CHECKPOINT_BYTES + 3 * MAXIMUM_SIDECAR_BYTES;
const CLAIM_CONTRACT: &str = "cadenza.execution-evidence-custody-claim";
const COMMIT_RECEIPT_CONTRACT: &str = "cadenza.execution-evidence-ledger-commit-receipt";
const PROCESSING_ATTEMPT_CONTRACT: &str = "cadenza.execution-evidence-processing-attempt";
const PROCESSING_ATTEMPT_STATE_CONTRACT: &str =
    "cadenza.execution-evidence-processing-attempt-state";
const COMPACTION_CHECKPOINT_CONTRACT: &str =
    "cadenza.execution-evidence-compaction-checkpoint";
const HISTORICAL_REPLAY_REQUEST_CONTRACT: &str =
    "cadenza.execution-evidence-historical-replay-request";
const HISTORICAL_REPLAY_RESULT_CONTRACT: &str =
    "cadenza.execution-evidence-historical-replay-result";
const CHECKPOINT_SIGNATURE_DOMAIN: &[u8] =
    b"cadenza.execution-evidence-compaction-checkpoint.v0\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceJournalIdentity {
    pub environment_key: String,
    pub cell_key: String,
    pub cell_generation_key: String,
    pub evidence_public_key_ref: String,
    pub evidence_key_digest: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceJournalPolicy {
    pub maximum_records_per_segment: usize,
    pub maximum_segment_bytes: u64,
    pub maximum_segment_age_ms: u64,
    pub maximum_unacknowledged_batches: usize,
    pub maximum_journal_bytes: u64,
    pub terminal_reserve_bytes: u64,
    pub maximum_claim_lease_ms: u64,
    pub maximum_recent_replays: usize,
    pub maximum_checkpoint_sources: usize,
}

impl Default for EvidenceJournalPolicy {
    fn default() -> Self {
        Self {
            maximum_records_per_segment: 512,
            maximum_segment_bytes: 8 * 1024 * 1024,
            maximum_segment_age_ms: 60_000,
            maximum_unacknowledged_batches: 64,
            maximum_journal_bytes: 512 * 1024 * 1024,
            terminal_reserve_bytes: 32 * 1024 * 1024,
            maximum_claim_lease_ms: 5 * 60 * 1000,
            maximum_recent_replays: 256,
            maximum_checkpoint_sources: 4096,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceAdmission {
    Normal,
    Terminal,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRecordCandidate {
    pub evidence_key: String,
    pub event_type: String,
    pub observation_basis: String,
    pub observed_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reporting_source: Option<Value>,
    pub source_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chamber_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chamber_image_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sequence: Option<u64>,
    pub execution: Value,
    pub causes: Vec<Value>,
    pub authority: Value,
    pub outcome: String,
    pub commitments: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalHeader {
    contract: String,
    version: String,
    segment_index: u64,
    created_at_unix_ms: u64,
    identity: EvidenceJournalIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureSource {
    environment_key: String,
    cell_key: String,
    cell_generation_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chamber_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chamber_image_epoch: Option<u64>,
    source_sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEvidenceRecord {
    contract: String,
    version: String,
    pub evidence_key: String,
    pub event_type: String,
    pub observation_basis: String,
    pub observed_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reporting_source: Option<Value>,
    capture_source: CaptureSource,
    pub execution: Value,
    pub causes: Vec<Value>,
    pub authority: Value,
    pub outcome: String,
    pub commitments: Value,
    pub custody_sequence: u64,
    pub previous_source_evidence_digest: Option<String>,
    pub previous_custody_evidence_digest: Option<String>,
    pub evidence_digest: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRecord {
    capture_digest: String,
    accepted_at_unix_ms: u64,
    source_key: String,
    processing_eligible: bool,
    record: ExecutionEvidenceRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyEntryAuthority {
    pub contract: String,
    pub version: String,
    pub capture_digest: String,
    pub accepted_at_unix_ms: u64,
    pub source_key: String,
    pub record_digest: String,
    pub custody_receipt_digest: String,
    pub entry_digest: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyClaimEntry {
    pub record: ExecutionEvidenceRecord,
    pub custody_entry: CustodyEntryAuthority,
    pub custody_receipt: RuntimeCustodyReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnsignedBatchManifest {
    contract: String,
    version: String,
    batch_key: String,
    environment_key: String,
    cell_key: String,
    cell_generation_key: String,
    first_custody_sequence: u64,
    last_custody_sequence: u64,
    record_digests: Vec<String>,
    custody_entry_digests: Vec<String>,
    previous_batch_root: Option<String>,
    record_count: u64,
    byte_count: u64,
    sealed_at_unix_ms: u64,
    evidence_key_reference: String,
    signature_algorithm: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyBatchManifest {
    pub contract: String,
    pub version: String,
    pub batch_key: String,
    pub environment_key: String,
    pub cell_key: String,
    pub cell_generation_key: String,
    pub first_custody_sequence: u64,
    pub last_custody_sequence: u64,
    pub record_digests: Vec<String>,
    pub custody_entry_digests: Vec<String>,
    pub previous_batch_root: Option<String>,
    pub batch_root_digest: String,
    pub record_count: u64,
    pub byte_count: u64,
    pub sealed_at_unix_ms: u64,
    pub evidence_key_reference: String,
    pub signature_algorithm: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyBatchClaim {
    pub contract: String,
    pub version: String,
    pub claim_key: String,
    pub batch_key: String,
    pub batch_root_digest: String,
    pub claimant_key: String,
    pub claimed_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub claim_digest: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyBatchContents {
    pub claim: CustodyBatchClaim,
    pub manifest: CustodyBatchManifest,
    pub entries: Vec<CustodyClaimEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyCommitReceipt {
    pub contract: String,
    pub version: String,
    pub batch_key: String,
    pub batch_root_digest: String,
    pub ledger_commit_key: String,
    pub committed_at_unix_ms: u64,
    pub receipt_digest: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessingAttempt {
    pub contract: String,
    pub version: String,
    pub attempt_key: String,
    pub batch_key: String,
    pub batch_root_digest: String,
    pub cell_generation_key: String,
    pub attempt_sequence: u64,
    pub event_type: String,
    pub observed_at_unix_ms: u64,
    pub processing_trace_key: String,
    pub runtime_image_digest: String,
    pub outcome: String,
    pub details: serde_json::Map<String, Value>,
    pub previous_attempt_digest: Option<String>,
    pub attempt_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalReplayRequest {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub cell_key: String,
    pub cell_generation_key: String,
    pub source_key: String,
    pub evidence_key: String,
    pub capture_digest: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum HistoricalReplayResult {
    Equal {
        contract: String,
        version: String,
        custody_receipt: RuntimeCustodyReceipt,
    },
    Absent {
        contract: String,
        version: String,
    },
    Conflict {
        contract: String,
        version: String,
    },
}

pub trait HistoricalReplayLookup: Send {
    fn lookup(
        &mut self,
        request: &HistoricalReplayRequest,
    ) -> Result<HistoricalReplayResult, CellError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionSourceState {
    pub source_key: String,
    pub next_sequence: u64,
    pub previous_digest: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionReplayState {
    pub evidence_key: String,
    pub capture_digest: String,
    pub processing_eligible: bool,
    pub custody_sequence: u64,
    pub receipt: RuntimeCustodyReceipt,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnsignedCompactionCheckpoint {
    contract: String,
    version: String,
    identity: EvidenceJournalIdentity,
    checkpoint_generation: u64,
    previous_checkpoint_digest: Option<String>,
    last_removed_segment_index: u64,
    last_removed_batch_key: String,
    last_removed_batch_root_digest: String,
    last_removed_custody_sequence: u64,
    last_removed_custody_digest: String,
    last_removed_commit_receipt: CustodyCommitReceipt,
    next_segment_index: u64,
    next_custody_sequence: u64,
    previous_batch_root: String,
    sources: Vec<CompactionSourceState>,
    recent_replays: Vec<CompactionReplayState>,
    signature_algorithm: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionCheckpoint {
    pub contract: String,
    pub version: String,
    pub identity: EvidenceJournalIdentity,
    pub checkpoint_generation: u64,
    pub previous_checkpoint_digest: Option<String>,
    pub last_removed_segment_index: u64,
    pub last_removed_batch_key: String,
    pub last_removed_batch_root_digest: String,
    pub last_removed_custody_sequence: u64,
    pub last_removed_custody_digest: String,
    pub last_removed_commit_receipt: CustodyCommitReceipt,
    pub next_segment_index: u64,
    pub next_custody_sequence: u64,
    pub previous_batch_root: String,
    pub sources: Vec<CompactionSourceState>,
    pub recent_replays: Vec<CompactionReplayState>,
    pub checkpoint_digest: String,
    pub signature_algorithm: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcessingAttemptState {
    contract: String,
    version: String,
    batch_key: String,
    batch_root_digest: String,
    attempts: Vec<ProcessingAttempt>,
}

impl CustodyCommitReceipt {
    pub fn new(
        batch_key: String,
        batch_root_digest: String,
        ledger_commit_key: String,
        committed_at_unix_ms: u64,
    ) -> Result<Self, CellError> {
        let mut receipt = Self {
            contract: COMMIT_RECEIPT_CONTRACT.to_owned(),
            version: JOURNAL_VERSION.to_owned(),
            batch_key,
            batch_root_digest,
            ledger_commit_key,
            committed_at_unix_ms,
            receipt_digest: String::new(),
        };
        receipt.receipt_digest = commit_receipt_digest(&receipt)?;
        validate_commit_receipt(&receipt)?;
        Ok(receipt)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "frame", content = "value", rename_all = "snake_case")]
enum JournalFrame {
    Header(JournalHeader),
    Record(Box<StoredRecord>),
    Manifest(CustodyBatchManifest),
}

#[derive(Debug, Clone)]
struct SourceState {
    next_sequence: u64,
    previous_digest: Option<String>,
}

#[derive(Debug, Clone)]
struct ReplayState {
    capture_digest: String,
    processing_eligible: bool,
    custody_sequence: u64,
    receipt: RuntimeCustodyReceipt,
}

pub struct EvidenceJournal {
    directory: OwnedFd,
    _lock: File,
    identity: EvidenceJournalIdentity,
    signing_key: SigningKey,
    policy: EvidenceJournalPolicy,
    open_index: u64,
    open_file: File,
    open_record_digests: Vec<String>,
    open_custody_entry_digests: Vec<String>,
    open_bytes: u64,
    open_record_bytes: u64,
    open_processing_eligible_count: usize,
    open_created_at_unix_ms: u64,
    next_custody_sequence: u64,
    previous_custody_digest: Option<String>,
    previous_batch_root: Option<String>,
    sources: BTreeMap<String, SourceState>,
    replays: BTreeMap<String, ReplayState>,
    sealed_batches: Vec<CustodyBatchManifest>,
    batch_indices: BTreeMap<String, u64>,
    active_claim: Option<CustodyBatchClaim>,
    acknowledged: BTreeMap<String, CustodyCommitReceipt>,
    checkpoint: Option<CompactionCheckpoint>,
    historical_replay: Option<Box<dyn HistoricalReplayLookup>>,
}

impl EvidenceJournal {
    pub fn open(
        directory: OwnedFd,
        identity: EvidenceJournalIdentity,
        signing_seed: [u8; 32],
        policy: EvidenceJournalPolicy,
    ) -> Result<Self, CellError> {
        Self::open_internal(directory, identity, signing_seed, policy, None)
    }

    pub fn open_with_historical_replay(
        directory: OwnedFd,
        identity: EvidenceJournalIdentity,
        signing_seed: [u8; 32],
        policy: EvidenceJournalPolicy,
        historical_replay: Box<dyn HistoricalReplayLookup>,
    ) -> Result<Self, CellError> {
        Self::open_internal(
            directory,
            identity,
            signing_seed,
            policy,
            Some(historical_replay),
        )
    }

    fn open_internal(
        directory: OwnedFd,
        identity: EvidenceJournalIdentity,
        signing_seed: [u8; 32],
        policy: EvidenceJournalPolicy,
        historical_replay: Option<Box<dyn HistoricalReplayLookup>>,
    ) -> Result<Self, CellError> {
        validate_identity(&identity)?;
        validate_policy(policy)?;
        validate_directory(directory.as_raw_fd())?;
        let signing_key = SigningKey::from_bytes(&signing_seed);
        validate_signing_identity(&identity, &signing_key)?;
        let lock = open_at(
            directory.as_raw_fd(),
            LOCK_FILE,
            libc::O_RDWR | libc::O_CREAT | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600,
        )?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(integrity("evidence journal is already owned"));
        }
        validate_regular_file(&lock, LOCK_FILE)?;

        let mut journal = Self {
            directory,
            _lock: lock,
            identity,
            signing_key,
            policy,
            open_index: 0,
            open_file: null_file()?,
            open_record_digests: Vec::new(),
            open_custody_entry_digests: Vec::new(),
            open_bytes: 0,
            open_record_bytes: 0,
            open_processing_eligible_count: 0,
            open_created_at_unix_ms: 0,
            next_custody_sequence: 1,
            previous_custody_digest: None,
            previous_batch_root: None,
            sources: BTreeMap::new(),
            replays: BTreeMap::new(),
            sealed_batches: Vec::new(),
            batch_indices: BTreeMap::new(),
            active_claim: None,
            acknowledged: BTreeMap::new(),
            checkpoint: None,
            historical_replay,
        };
        journal.recover()?;
        Ok(journal)
    }

    pub fn append(
        &mut self,
        candidate: EvidenceRecordCandidate,
    ) -> Result<RuntimeCustodyReceipt, CellError> {
        self.append_with_admission(candidate, EvidenceAdmission::Normal, true)
    }

    pub fn append_terminal(
        &mut self,
        candidate: EvidenceRecordCandidate,
    ) -> Result<RuntimeCustodyReceipt, CellError> {
        self.append_with_admission(candidate, EvidenceAdmission::Terminal, true)
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn append_processing_internal(
        &mut self,
        candidate: EvidenceRecordCandidate,
        terminal: bool,
    ) -> Result<RuntimeCustodyReceipt, CellError> {
        let admission = if terminal {
            EvidenceAdmission::Terminal
        } else {
            EvidenceAdmission::Normal
        };
        self.append_with_admission(candidate, admission, false)
    }

    pub fn ensure_normal_capacity(&self) -> Result<(), CellError> {
        self.ensure_capacity(1, EvidenceAdmission::Normal)
    }

    fn append_with_admission(
        &mut self,
        candidate: EvidenceRecordCandidate,
        admission: EvidenceAdmission,
        processing_eligible: bool,
    ) -> Result<RuntimeCustodyReceipt, CellError> {
        validate_candidate(&candidate)?;
        let capture_digest = canonical_sha256(
            &serde_json::to_value(&candidate)
                .map_err(|_| integrity("evidence candidate cannot be serialized"))?,
        )
        .map_err(|_| integrity("evidence candidate is not canonical"))?;
        if let Some(replay) = self.replays.get(&candidate.evidence_key) {
            if replay.capture_digest == capture_digest
                && replay.processing_eligible == processing_eligible
            {
                return Ok(replay.receipt.clone());
            }
            return Err(integrity(
                "evidence key was reused with different capture authority",
            ));
        }

        let accepted_at_unix_ms = now_unix_ms()?;
        if self.open_processing_eligible_count > 0
            && accepted_at_unix_ms.saturating_sub(self.open_created_at_unix_ms)
                >= self.policy.maximum_segment_age_ms
        {
            self.seal()?;
        }

        let source =
            self.sources
                .get(&candidate.source_key)
                .cloned()
                .unwrap_or(SourceState {
                    next_sequence: 1,
                    previous_digest: None,
                });
        let source_sequence = candidate.source_sequence.unwrap_or(source.next_sequence);
        if source_sequence < source.next_sequence {
            let request = HistoricalReplayRequest {
                contract: HISTORICAL_REPLAY_REQUEST_CONTRACT.to_owned(),
                version: JOURNAL_VERSION.to_owned(),
                environment_key: self.identity.environment_key.clone(),
                cell_key: self.identity.cell_key.clone(),
                cell_generation_key: self.identity.cell_generation_key.clone(),
                source_key: candidate.source_key.clone(),
                evidence_key: candidate.evidence_key.clone(),
                capture_digest,
            };
            let result = self
                .historical_replay
                .as_mut()
                .ok_or_else(|| {
                    CellError::new(
                        CellFailureCode::ProviderUnavailable,
                        "historical evidence replay authority is unavailable",
                    )
                })?
                .lookup(&request)?;
            return match result {
                HistoricalReplayResult::Equal {
                    contract,
                    version,
                    custody_receipt,
                } if contract == HISTORICAL_REPLAY_RESULT_CONTRACT
                    && version == JOURNAL_VERSION
                    && custody_receipt.through_report_sequence == source_sequence =>
                {
                    custody_receipt.validate().map_err(|_| {
                        integrity("historical custody receipt is invalid")
                    })?;
                    Ok(custody_receipt)
                }
                HistoricalReplayResult::Absent { contract, version }
                    if contract == HISTORICAL_REPLAY_RESULT_CONTRACT
                        && version == JOURNAL_VERSION =>
                {
                    Err(integrity(
                        "stale evidence replay is absent from ledger authority",
                    ))
                }
                HistoricalReplayResult::Conflict { contract, version }
                    if contract == HISTORICAL_REPLAY_RESULT_CONTRACT
                        && version == JOURNAL_VERSION =>
                {
                    Err(integrity(
                        "stale evidence replay conflicts with ledger authority",
                    ))
                }
                _ => Err(integrity(
                    "historical evidence replay result contract is invalid",
                )),
            };
        }
        if source_sequence != source.next_sequence {
            return Err(integrity("evidence source sequence drifted"));
        }
        let custody_sequence = self.next_custody_sequence;
        let mut record = ExecutionEvidenceRecord {
            contract: RECORD_CONTRACT.to_owned(),
            version: JOURNAL_VERSION.to_owned(),
            evidence_key: candidate.evidence_key.clone(),
            event_type: candidate.event_type,
            observation_basis: candidate.observation_basis,
            observed_at_unix_ms: candidate.observed_at_unix_ms,
            reporting_source: candidate.reporting_source,
            capture_source: CaptureSource {
                environment_key: self.identity.environment_key.clone(),
                cell_key: self.identity.cell_key.clone(),
                cell_generation_key: self.identity.cell_generation_key.clone(),
                chamber_key: candidate.chamber_key,
                chamber_image_epoch: candidate.chamber_image_epoch,
                source_sequence,
            },
            execution: candidate.execution,
            causes: candidate.causes,
            authority: candidate.authority,
            outcome: candidate.outcome,
            commitments: candidate.commitments,
            custody_sequence,
            previous_source_evidence_digest: source.previous_digest,
            previous_custody_evidence_digest: self.previous_custody_digest.clone(),
            evidence_digest: String::new(),
        };
        record.evidence_digest = record_digest(&record)?;
        let stored = StoredRecord {
            capture_digest: capture_digest.clone(),
            accepted_at_unix_ms,
            source_key: candidate.source_key.clone(),
            processing_eligible,
            record: record.clone(),
        };
        let receipt = custody_receipt(&record, accepted_at_unix_ms)?;
        let custody_entry = custody_entry(&stored, &receipt)?;
        let record_bytes = canonical_bytes(
            &serde_json::to_value(&record)
                .map_err(|_| integrity("evidence record cannot be serialized"))?,
        )
        .map_err(|_| integrity("evidence record is not canonical"))?;
        let pending = JournalFrame::Record(Box::new(stored));
        let pending_bytes = encoded_frame_length(&pending)?;
        self.ensure_capacity(pending_bytes, admission)?;
        let frame_bytes = write_frame(&mut self.open_file, &pending)?;
        sync_data(&self.open_file)?;

        self.sources.insert(
            candidate.source_key,
            SourceState {
                next_sequence: source_sequence
                    .checked_add(1)
                    .ok_or_else(|| integrity("evidence source sequence exhausted"))?,
                previous_digest: Some(record.evidence_digest.clone()),
            },
        );
        self.next_custody_sequence = custody_sequence
            .checked_add(1)
            .ok_or_else(|| integrity("evidence custody sequence exhausted"))?;
        self.previous_custody_digest = Some(record.evidence_digest.clone());
        self.open_record_digests
            .push(record.evidence_digest.clone());
        self.open_custody_entry_digests
            .push(custody_entry.entry_digest);
        self.open_bytes = self
            .open_bytes
            .checked_add(frame_bytes)
            .ok_or_else(|| integrity("journal byte count exhausted"))?;
        self.open_record_bytes = self
            .open_record_bytes
            .checked_add(record_bytes.len() as u64)
            .ok_or_else(|| integrity("journal record byte count exhausted"))?;
        if processing_eligible {
            self.open_processing_eligible_count = self
                .open_processing_eligible_count
                .checked_add(1)
                .ok_or_else(|| integrity("eligible evidence count exhausted"))?;
        }
        self.replays.insert(
            record.evidence_key,
            ReplayState {
                capture_digest,
                processing_eligible,
                custody_sequence,
                receipt: receipt.clone(),
            },
        );

        if self.open_processing_eligible_count > 0
            && (self.open_record_digests.len() >= self.policy.maximum_records_per_segment
                || self.open_bytes >= self.policy.maximum_segment_bytes)
        {
            self.seal()?;
        }
        Ok(receipt)
    }

    pub fn seal(&mut self) -> Result<Option<CustodyBatchManifest>, CellError> {
        if self.open_record_digests.is_empty() || self.open_processing_eligible_count == 0
        {
            return Ok(None);
        }
        let count = u64::try_from(self.open_record_digests.len())
            .map_err(|_| integrity("batch record count exceeds u64"))?;
        let last = self
            .next_custody_sequence
            .checked_sub(1)
            .ok_or_else(|| integrity("batch custody range is invalid"))?;
        let first = last
            .checked_sub(count - 1)
            .ok_or_else(|| integrity("batch custody range underflowed"))?;
        let sealed_at_unix_ms = now_unix_ms()?;
        let provisional = UnsignedBatchManifest {
            contract: BATCH_CONTRACT.to_owned(),
            version: JOURNAL_VERSION.to_owned(),
            batch_key: "evidence-batch.00000000-0000-5000-8000-000000000000".to_owned(),
            environment_key: self.identity.environment_key.clone(),
            cell_key: self.identity.cell_key.clone(),
            cell_generation_key: self.identity.cell_generation_key.clone(),
            first_custody_sequence: first,
            last_custody_sequence: last,
            record_digests: self.open_record_digests.clone(),
            custody_entry_digests: self.open_custody_entry_digests.clone(),
            previous_batch_root: self.previous_batch_root.clone(),
            record_count: count,
            byte_count: self.open_record_bytes,
            sealed_at_unix_ms,
            evidence_key_reference: self.identity.evidence_public_key_ref.clone(),
            signature_algorithm: "ed25519".to_owned(),
        };
        let provisional_root = canonical_sha256(
            &serde_json::to_value(&provisional)
                .map_err(|_| integrity("batch manifest cannot be serialized"))?,
        )
        .map_err(|_| integrity("batch manifest is not canonical"))?;
        let batch_key = format!("evidence-batch.{}", digest_uuid(&provisional_root)?);
        let unsigned = UnsignedBatchManifest {
            batch_key,
            ..provisional
        };
        let batch_root_digest = canonical_sha256(
            &serde_json::to_value(&unsigned)
                .map_err(|_| integrity("batch manifest cannot be serialized"))?,
        )
        .map_err(|_| integrity("batch manifest is not canonical"))?;
        let signature = sign_batch_root(&self.signing_key, &batch_root_digest);
        let manifest = CustodyBatchManifest {
            contract: unsigned.contract,
            version: unsigned.version,
            batch_key: unsigned.batch_key,
            environment_key: unsigned.environment_key,
            cell_key: unsigned.cell_key,
            cell_generation_key: unsigned.cell_generation_key,
            first_custody_sequence: unsigned.first_custody_sequence,
            last_custody_sequence: unsigned.last_custody_sequence,
            record_digests: unsigned.record_digests,
            custody_entry_digests: unsigned.custody_entry_digests,
            previous_batch_root: unsigned.previous_batch_root,
            batch_root_digest: batch_root_digest.clone(),
            record_count: unsigned.record_count,
            byte_count: unsigned.byte_count,
            sealed_at_unix_ms: unsigned.sealed_at_unix_ms,
            evidence_key_reference: unsigned.evidence_key_reference,
            signature_algorithm: unsigned.signature_algorithm,
            signature,
        };
        let next_index = self
            .open_index
            .checked_add(1)
            .ok_or_else(|| integrity("journal segment index exhausted"))?;
        let manifest_frame = JournalFrame::Manifest(manifest.clone());
        let next_header = JournalFrame::Header(JournalHeader {
            contract: JOURNAL_CONTRACT.to_owned(),
            version: JOURNAL_VERSION.to_owned(),
            segment_index: next_index,
            created_at_unix_ms: sealed_at_unix_ms,
            identity: self.identity.clone(),
        });
        let sealing_bytes = encoded_frame_length(&manifest_frame)?
            .checked_add(encoded_frame_length(&next_header)?)
            .ok_or_else(|| integrity("journal sealing byte count exhausted"))?;
        self.ensure_capacity(sealing_bytes, EvidenceAdmission::Terminal)?;
        write_frame(&mut self.open_file, &manifest_frame)?;
        sync_data(&self.open_file)?;
        let open_name = segment_name(self.open_index, "open");
        let sealed_name = segment_name(self.open_index, "sealed");
        rename_at(self.directory.as_raw_fd(), &open_name, &sealed_name)?;
        sync_directory(self.directory.as_raw_fd())?;
        self.previous_batch_root = Some(batch_root_digest);
        if self
            .batch_indices
            .insert(manifest.batch_key.clone(), self.open_index)
            .is_some()
        {
            return Err(integrity("custody batch key is duplicated"));
        }
        self.sealed_batches.push(manifest.clone());
        self.create_open_segment_at(next_index, sealed_at_unix_ms)?;
        Ok(Some(manifest))
    }

    pub fn sealed_batches(&self) -> &[CustodyBatchManifest] {
        &self.sealed_batches
    }

    pub fn oldest_unacknowledged_batch(&self) -> Option<&CustodyBatchManifest> {
        self.sealed_batches
            .iter()
            .find(|manifest| !self.acknowledged.contains_key(&manifest.batch_key))
    }

    pub fn seal_if_due(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<Option<CustodyBatchManifest>, CellError> {
        if self.open_record_digests.is_empty()
            || self.open_processing_eligible_count == 0
            || now_unix_ms.saturating_sub(self.open_created_at_unix_ms)
                < self.policy.maximum_segment_age_ms
        {
            return Ok(None);
        }
        self.seal()
    }

    pub fn next_custody_sequence(&self) -> u64 {
        self.next_custody_sequence
    }

    pub fn claim_oldest(
        &mut self,
        claimant_key: &str,
        now_unix_ms: u64,
        lease_ms: u64,
    ) -> Result<Option<CustodyBatchClaim>, CellError> {
        validate_claim_request(claimant_key, now_unix_ms, lease_ms, self.policy)?;
        if let Some(existing) = &self.active_claim {
            if existing.expires_at_unix_ms > now_unix_ms {
                return if existing.claimant_key == claimant_key {
                    Ok(Some(existing.clone()))
                } else {
                    Ok(None)
                };
            }
            unlink_at(self.directory.as_raw_fd(), CLAIM_FILE, false)?;
            sync_directory(self.directory.as_raw_fd())?;
            self.active_claim = None;
        }
        let Some(manifest) = self.oldest_unacknowledged_batch() else {
            return Ok(None);
        };
        let expires_at_unix_ms = now_unix_ms
            .checked_add(lease_ms)
            .ok_or_else(|| integrity("custody claim lease exhausted"))?;
        let claim_identity = serde_json::json!({
            "batch_key": manifest.batch_key,
            "batch_root_digest": manifest.batch_root_digest,
            "claimant_key": claimant_key,
            "claimed_at_unix_ms": now_unix_ms,
            "expires_at_unix_ms": expires_at_unix_ms
        });
        let identity_digest = canonical_sha256(&claim_identity)
            .map_err(|_| integrity("custody claim identity is not canonical"))?;
        let mut claim = CustodyBatchClaim {
            contract: CLAIM_CONTRACT.to_owned(),
            version: JOURNAL_VERSION.to_owned(),
            claim_key: format!("evidence-claim.{}", digest_uuid(&identity_digest)?),
            batch_key: manifest.batch_key.clone(),
            batch_root_digest: manifest.batch_root_digest.clone(),
            claimant_key: claimant_key.to_owned(),
            claimed_at_unix_ms: now_unix_ms,
            expires_at_unix_ms,
            claim_digest: String::new(),
        };
        claim.claim_digest = claim_digest(&claim)?;
        let bytes = sidecar_bytes(&claim)?;
        self.ensure_capacity(bytes.len() as u64, EvidenceAdmission::Terminal)?;
        write_sidecar_exclusive(self.directory.as_raw_fd(), CLAIM_FILE, &bytes)?;
        self.active_claim = Some(claim.clone());
        Ok(Some(claim))
    }

    pub fn read_claim(
        &self,
        claim: &CustodyBatchClaim,
        now_unix_ms: u64,
    ) -> Result<CustodyBatchContents, CellError> {
        self.require_current_claim(claim, now_unix_ms)?;
        let index = self
            .batch_indices
            .get(&claim.batch_key)
            .copied()
            .ok_or_else(|| integrity("claimed custody batch is unavailable"))?;
        let name = segment_name(index, "sealed");
        let mut file = open_at(
            self.directory.as_raw_fd(),
            &name,
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0,
        )?;
        validate_regular_file(&file, &name)?;
        let scan = scan_frames(&mut file)?;
        if scan.incomplete_at.is_some() {
            return Err(integrity("claimed sealed batch is truncated"));
        }
        let Some(JournalFrame::Header(header)) = scan.frames.first() else {
            return Err(integrity("claimed sealed batch omitted its header"));
        };
        if header.contract != JOURNAL_CONTRACT
            || header.version != JOURNAL_VERSION
            || header.segment_index != index
            || header.created_at_unix_ms == 0
            || header.identity != self.identity
        {
            return Err(integrity("claimed sealed batch header authority drifted"));
        }
        let mut stored_records = Vec::new();
        let mut manifest = None;
        for frame in &scan.frames[1..] {
            match frame {
                JournalFrame::Record(stored) if manifest.is_none() => {
                    stored_records.push((**stored).clone());
                }
                JournalFrame::Manifest(value) if manifest.is_none() => {
                    manifest = Some(value.clone());
                }
                _ => {
                    return Err(integrity("claimed sealed batch frame order is invalid"))
                }
            }
        }
        let manifest = manifest
            .ok_or_else(|| integrity("claimed sealed batch omitted its manifest"))?;
        let expected = self
            .sealed_batches
            .iter()
            .find(|value| value.batch_key == claim.batch_key)
            .ok_or_else(|| {
                integrity("claimed sealed batch is not recovered authority")
            })?;
        if &manifest != expected
            || manifest.batch_root_digest != claim.batch_root_digest
            || manifest.record_digests
                != stored_records
                    .iter()
                    .map(|stored| stored.record.evidence_digest.clone())
                    .collect::<Vec<_>>()
        {
            return Err(integrity(
                "claimed sealed batch differs from recovered authority",
            ));
        }
        let entries = stored_records
            .iter()
            .map(|stored| {
                let custody_receipt =
                    custody_receipt(&stored.record, stored.accepted_at_unix_ms)?;
                let custody_entry = custody_entry(stored, &custody_receipt)?;
                Ok(CustodyClaimEntry {
                    record: stored.record.clone(),
                    custody_entry,
                    custody_receipt,
                })
            })
            .collect::<Result<Vec<_>, CellError>>()?;
        let custody_entry_digests = entries
            .iter()
            .map(|entry| entry.custody_entry.entry_digest.clone())
            .collect::<Vec<_>>();
        let record_byte_count = entries.iter().try_fold(0_u64, |total, entry| {
            let bytes = canonical_bytes(
                &serde_json::to_value(&entry.record)
                    .map_err(|_| integrity("claimed record cannot be serialized"))?,
            )
            .map_err(|_| integrity("claimed record is not canonical"))?;
            total
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| integrity("claimed record byte count exhausted"))
        })?;
        verify_manifest(
            &manifest,
            &self.identity,
            &self.signing_key,
            &manifest.record_digests,
            &custody_entry_digests,
            record_byte_count,
            manifest.previous_batch_root.as_deref(),
        )?;
        Ok(CustodyBatchContents {
            claim: claim.clone(),
            manifest,
            entries,
        })
    }

    pub fn renew_claim(
        &mut self,
        claim: &CustodyBatchClaim,
        now_unix_ms: u64,
        lease_ms: u64,
    ) -> Result<CustodyBatchClaim, CellError> {
        validate_claim_request(&claim.claimant_key, now_unix_ms, lease_ms, self.policy)?;
        self.require_current_claim(claim, now_unix_ms)?;
        let mut renewed = claim.clone();
        renewed.claimed_at_unix_ms = now_unix_ms;
        renewed.expires_at_unix_ms = now_unix_ms
            .checked_add(lease_ms)
            .ok_or_else(|| integrity("custody claim lease exhausted"))?;
        renewed.claim_digest = claim_digest(&renewed)?;
        let bytes = sidecar_bytes(&renewed)?;
        self.ensure_capacity(bytes.len() as u64, EvidenceAdmission::Terminal)?;
        replace_sidecar(
            self.directory.as_raw_fd(),
            CLAIM_NEXT_FILE,
            CLAIM_FILE,
            &bytes,
        )?;
        self.active_claim = Some(renewed.clone());
        Ok(renewed)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_processing_attempt(
        &mut self,
        claim: &CustodyBatchClaim,
        now_unix_ms: u64,
        processing_trace_key: &str,
        runtime_image_digest: &str,
        event_type: &str,
        outcome: &str,
        mut details: serde_json::Map<String, Value>,
    ) -> Result<ProcessingAttempt, CellError> {
        self.require_current_claim(claim, now_unix_ms)?;
        if !matches!(
            event_type,
            "evidence_batch.accepted"
                | "evidence_batch.append_started"
                | "evidence_batch.append_failed"
                | "evidence_batch.claim_renewed"
                | "evidence_batch.claim_released"
        ) || processing_trace_key.is_empty()
            || processing_trace_key.len() > 300
            || processing_trace_key.chars().any(char::is_control)
            || !valid_digest(runtime_image_digest)
            || outcome.is_empty()
            || outcome.len() > 80
            || outcome.chars().any(char::is_control)
            || details.len() > 15
        {
            return Err(integrity("processing attempt contract is invalid"));
        }
        details.insert(
            "claim_key".to_owned(),
            Value::String(claim.claim_key.clone()),
        );
        let mut state = if sidecar_exists(self.directory.as_raw_fd(), ATTEMPT_FILE)? {
            read_sidecar::<ProcessingAttemptState>(
                self.directory.as_raw_fd(),
                ATTEMPT_FILE,
            )?
        } else {
            ProcessingAttemptState {
                contract: PROCESSING_ATTEMPT_STATE_CONTRACT.to_owned(),
                version: JOURNAL_VERSION.to_owned(),
                batch_key: claim.batch_key.clone(),
                batch_root_digest: claim.batch_root_digest.clone(),
                attempts: Vec::new(),
            }
        };
        validate_attempt_state(&state)?;
        if state.batch_key != claim.batch_key
            || state.batch_root_digest != claim.batch_root_digest
            || state.attempts.len() >= 64
        {
            return Err(integrity(
                "processing attempt state differs from custody claim",
            ));
        }
        let sequence = u64::try_from(state.attempts.len())
            .ok()
            .and_then(|value| value.checked_add(1))
            .ok_or_else(|| integrity("processing attempt sequence exhausted"))?;
        let identity = serde_json::json!({
            "batch_key": claim.batch_key,
            "claim_key": claim.claim_key,
            "attempt_sequence": sequence,
            "event_type": event_type,
            "observed_at_unix_ms": now_unix_ms,
            "processing_trace_key": processing_trace_key,
        });
        let identity_digest = canonical_sha256(&identity)
            .map_err(|_| integrity("processing attempt identity is not canonical"))?;
        let mut attempt = ProcessingAttempt {
            contract: PROCESSING_ATTEMPT_CONTRACT.to_owned(),
            version: JOURNAL_VERSION.to_owned(),
            attempt_key: format!(
                "evidence-processing-attempt.{}",
                digest_uuid(&identity_digest)?
            ),
            batch_key: claim.batch_key.clone(),
            batch_root_digest: claim.batch_root_digest.clone(),
            cell_generation_key: self.identity.cell_generation_key.clone(),
            attempt_sequence: sequence,
            event_type: event_type.to_owned(),
            observed_at_unix_ms: now_unix_ms,
            processing_trace_key: processing_trace_key.to_owned(),
            runtime_image_digest: runtime_image_digest.to_owned(),
            outcome: outcome.to_owned(),
            details,
            previous_attempt_digest: state
                .attempts
                .last()
                .map(|value| value.attempt_digest.clone()),
            attempt_digest: String::new(),
        };
        attempt.attempt_digest = processing_attempt_digest(&attempt)?;
        state.attempts.push(attempt.clone());
        let bytes = sidecar_bytes(&state)?;
        self.ensure_capacity(bytes.len() as u64, EvidenceAdmission::Terminal)?;
        if sidecar_exists(self.directory.as_raw_fd(), ATTEMPT_FILE)? {
            replace_sidecar(
                self.directory.as_raw_fd(),
                ATTEMPT_NEXT_FILE,
                ATTEMPT_FILE,
                &bytes,
            )?;
        } else {
            write_sidecar_exclusive(self.directory.as_raw_fd(), ATTEMPT_FILE, &bytes)?;
        }
        Ok(attempt)
    }

    pub fn processing_attempts(
        &self,
        claim: &CustodyBatchClaim,
        now_unix_ms: u64,
    ) -> Result<Vec<ProcessingAttempt>, CellError> {
        self.require_current_claim(claim, now_unix_ms)?;
        if !sidecar_exists(self.directory.as_raw_fd(), ATTEMPT_FILE)? {
            return Ok(Vec::new());
        }
        let state: ProcessingAttemptState =
            read_sidecar(self.directory.as_raw_fd(), ATTEMPT_FILE)?;
        validate_attempt_state(&state)?;
        if state.batch_key != claim.batch_key
            || state.batch_root_digest != claim.batch_root_digest
        {
            return Err(integrity(
                "processing attempt state differs from custody claim",
            ));
        }
        Ok(state.attempts)
    }

    pub fn release_claim(
        &mut self,
        claim: &CustodyBatchClaim,
        now_unix_ms: u64,
    ) -> Result<(), CellError> {
        self.require_current_claim(claim, now_unix_ms)?;
        unlink_at(self.directory.as_raw_fd(), CLAIM_FILE, false)?;
        sync_directory(self.directory.as_raw_fd())?;
        self.active_claim = None;
        Ok(())
    }

    pub fn acknowledge_claim(
        &mut self,
        claim: &CustodyBatchClaim,
        receipt: CustodyCommitReceipt,
        now_unix_ms: u64,
    ) -> Result<(), CellError> {
        validate_commit_receipt(&receipt)?;
        if receipt.batch_key != claim.batch_key
            || receipt.batch_root_digest != claim.batch_root_digest
        {
            return Err(integrity(
                "ledger commit receipt differs from custody claim",
            ));
        }
        if let Some(existing) = self.acknowledged.get(&receipt.batch_key) {
            return if existing == &receipt {
                Ok(())
            } else {
                Err(integrity("custody batch has a conflicting acknowledgement"))
            };
        }
        self.require_current_claim(claim, now_unix_ms)?;
        let index = self
            .batch_indices
            .get(&claim.batch_key)
            .copied()
            .ok_or_else(|| integrity("acknowledged custody batch is unavailable"))?;
        let bytes = sidecar_bytes(&receipt)?;
        self.ensure_capacity(bytes.len() as u64, EvidenceAdmission::Terminal)?;
        write_sidecar_exclusive(
            self.directory.as_raw_fd(),
            &acknowledgement_name(index),
            &bytes,
        )?;
        unlink_at(self.directory.as_raw_fd(), CLAIM_FILE, false)?;
        if sidecar_exists(self.directory.as_raw_fd(), ATTEMPT_FILE)? {
            unlink_at(self.directory.as_raw_fd(), ATTEMPT_FILE, false)?;
        }
        sync_directory(self.directory.as_raw_fd())?;
        self.acknowledged.insert(receipt.batch_key.clone(), receipt);
        self.active_claim = None;
        Ok(())
    }

    pub fn acknowledged_receipt(&self, batch_key: &str) -> Option<&CustodyCommitReceipt> {
        self.acknowledged.get(batch_key)
    }

    pub fn compaction_checkpoint(&self) -> Option<&CompactionCheckpoint> {
        self.checkpoint.as_ref()
    }

    pub fn compact_acknowledged_prefix(
        &mut self,
    ) -> Result<Option<CompactionCheckpoint>, CellError> {
        self.compact_acknowledged_prefix_with(|_| Ok(()))
    }

    fn compact_acknowledged_prefix_with(
        &mut self,
        mut after_step: impl FnMut(CompactionStep) -> Result<(), CellError>,
    ) -> Result<Option<CompactionCheckpoint>, CellError> {
        let prefix_length = self
            .sealed_batches
            .iter()
            .take_while(|manifest| self.acknowledged.contains_key(&manifest.batch_key))
            .count();
        if prefix_length == 0 {
            return Ok(None);
        }
        if self.active_claim.as_ref().is_some_and(|claim| {
            self.sealed_batches[..prefix_length]
                .iter()
                .any(|manifest| manifest.batch_key == claim.batch_key)
        }) {
            return Err(integrity(
                "acknowledged compaction prefix still has an active claim",
            ));
        }

        let checkpoint = self.build_compaction_checkpoint(prefix_length)?;
        let bytes = checkpoint_bytes(&checkpoint)?;
        self.ensure_capacity(bytes.len() as u64, EvidenceAdmission::Terminal)?;
        replace_checkpoint(self.directory.as_raw_fd(), &bytes)?;
        after_step(CompactionStep::CheckpointCommitted)?;

        let removed = self.sealed_batches[..prefix_length].to_vec();
        for manifest in &removed {
            let index = self.batch_indices[&manifest.batch_key];
            unlink_at(
                self.directory.as_raw_fd(),
                &segment_name(index, "sealed"),
                false,
            )?;
            after_step(CompactionStep::SegmentRemoved(index))?;
            unlink_at(
                self.directory.as_raw_fd(),
                &acknowledgement_name(index),
                false,
            )?;
            after_step(CompactionStep::AcknowledgementRemoved(index))?;
        }
        sync_directory(self.directory.as_raw_fd())?;
        after_step(CompactionStep::DirectorySynced)?;

        let removed_batch_keys = removed
            .iter()
            .map(|manifest| manifest.batch_key.clone())
            .collect::<Vec<_>>();
        for batch_key in &removed_batch_keys {
            self.batch_indices.remove(batch_key);
            self.acknowledged.remove(batch_key);
        }
        self.sealed_batches.drain(..prefix_length);
        let recent = checkpoint
            .recent_replays
            .iter()
            .map(|replay| replay.evidence_key.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        self.replays.retain(|evidence_key, replay| {
            replay.custody_sequence > checkpoint.last_removed_custody_sequence
                || recent.contains(evidence_key.as_str())
        });
        for replay in &checkpoint.recent_replays {
            self.replays.insert(
                replay.evidence_key.clone(),
                ReplayState {
                    capture_digest: replay.capture_digest.clone(),
                    processing_eligible: replay.processing_eligible,
                    custody_sequence: replay.custody_sequence,
                    receipt: replay.receipt.clone(),
                },
            );
        }
        self.checkpoint = Some(checkpoint.clone());
        Ok(Some(checkpoint))
    }

    fn build_compaction_checkpoint(
        &self,
        prefix_length: usize,
    ) -> Result<CompactionCheckpoint, CellError> {
        let mut accumulator =
            CheckpointAccumulator::from_checkpoint(self.checkpoint.as_ref())?;
        for manifest in &self.sealed_batches[..prefix_length] {
            let index = self.batch_indices[&manifest.batch_key];
            accumulate_segment(
                self.directory.as_raw_fd(),
                index,
                manifest,
                &self.identity,
                &self.signing_key,
                &mut accumulator,
                self.policy.maximum_recent_replays,
                self.policy.maximum_checkpoint_sources,
            )?;
        }
        let last_manifest = &self.sealed_batches[prefix_length - 1];
        let last_index = self.batch_indices[&last_manifest.batch_key];
        let last_receipt = self
            .acknowledged
            .get(&last_manifest.batch_key)
            .cloned()
            .ok_or_else(|| {
                integrity("compaction boundary omitted ledger acknowledgement")
            })?;
        if accumulator.next_custody_sequence != last_manifest.last_custody_sequence + 1
            || accumulator.previous_batch_root.as_deref()
                != Some(last_manifest.batch_root_digest.as_str())
            || last_receipt.batch_root_digest != last_manifest.batch_root_digest
        {
            return Err(integrity("compaction boundary authority is inconsistent"));
        }
        let checkpoint_generation =
            self.checkpoint.as_ref().map_or(Ok(1), |checkpoint| {
                checkpoint
                    .checkpoint_generation
                    .checked_add(1)
                    .ok_or_else(|| {
                        integrity("compaction checkpoint generation exhausted")
                    })
            })?;
        let previous_checkpoint_digest = self
            .checkpoint
            .as_ref()
            .map(|checkpoint| checkpoint.checkpoint_digest.clone());
        let last_removed_custody_digest =
            accumulator.previous_custody_digest.clone().ok_or_else(|| {
                integrity("compaction boundary omitted custody predecessor")
            })?;
        let previous_batch_root = accumulator
            .previous_batch_root
            .clone()
            .ok_or_else(|| integrity("compaction boundary omitted batch predecessor"))?;
        let unsigned = UnsignedCompactionCheckpoint {
            contract: COMPACTION_CHECKPOINT_CONTRACT.to_owned(),
            version: JOURNAL_VERSION.to_owned(),
            identity: self.identity.clone(),
            checkpoint_generation,
            previous_checkpoint_digest,
            last_removed_segment_index: last_index,
            last_removed_batch_key: last_manifest.batch_key.clone(),
            last_removed_batch_root_digest: last_manifest.batch_root_digest.clone(),
            last_removed_custody_sequence: last_manifest.last_custody_sequence,
            last_removed_custody_digest,
            last_removed_commit_receipt: last_receipt,
            next_segment_index: last_index
                .checked_add(1)
                .ok_or_else(|| integrity("compaction segment index exhausted"))?,
            next_custody_sequence: accumulator.next_custody_sequence,
            previous_batch_root,
            sources: accumulator.sources(),
            recent_replays: accumulator.recent_replays(),
            signature_algorithm: "ed25519".to_owned(),
        };
        let checkpoint_digest = canonical_sha256(
            &serde_json::to_value(&unsigned)
                .map_err(|_| integrity("compaction checkpoint cannot be serialized"))?,
        )
        .map_err(|_| integrity("compaction checkpoint is not canonical"))?;
        let signature = sign_checkpoint_digest(&self.signing_key, &checkpoint_digest);
        let checkpoint = checkpoint_from_unsigned(unsigned, checkpoint_digest, signature);
        validate_checkpoint(&checkpoint, &self.identity, &self.signing_key, self.policy)?;
        Ok(checkpoint)
    }

    fn require_current_claim(
        &self,
        claim: &CustodyBatchClaim,
        now_unix_ms: u64,
    ) -> Result<(), CellError> {
        validate_claim(claim)?;
        if now_unix_ms == 0
            || claim.expires_at_unix_ms <= now_unix_ms
            || self.active_claim.as_ref() != Some(claim)
        {
            return Err(integrity("custody claim is absent, expired, or superseded"));
        }
        Ok(())
    }

    fn ensure_capacity(
        &self,
        additional_bytes: u64,
        admission: EvidenceAdmission,
    ) -> Result<(), CellError> {
        if admission == EvidenceAdmission::Normal
            && self
                .sealed_batches
                .iter()
                .filter(|manifest| !self.acknowledged.contains_key(&manifest.batch_key))
                .count()
                >= self.policy.maximum_unacknowledged_batches
        {
            return Err(CellError::new(
                CellFailureCode::CustodyCapacityExceeded,
                "evidence journal reached its unacknowledged batch bound",
            ));
        }
        let resident = journal_resident_bytes(self.directory.as_raw_fd())?;
        let limit = match admission {
            EvidenceAdmission::Normal => self
                .policy
                .maximum_journal_bytes
                .checked_sub(self.policy.terminal_reserve_bytes)
                .ok_or_else(|| integrity("journal capacity policy underflowed"))?,
            EvidenceAdmission::Terminal => self.policy.maximum_journal_bytes,
        };
        if resident
            .checked_add(additional_bytes)
            .is_none_or(|projected| projected > limit)
        {
            return Err(CellError::new(
                CellFailureCode::CustodyCapacityExceeded,
                match admission {
                    EvidenceAdmission::Normal => {
                        "evidence journal reached normal high-water"
                    }
                    EvidenceAdmission::Terminal => {
                        "evidence journal exhausted terminal reserve"
                    }
                },
            ));
        }
        Ok(())
    }

    fn recover(&mut self) -> Result<(), CellError> {
        self.recover_compaction_checkpoint()?;
        let mut segments = list_segments(self.directory.as_raw_fd())?;
        segments.sort_by_key(|segment| segment.index);
        let expected_first_index = self
            .checkpoint
            .as_ref()
            .map_or(1, |checkpoint| checkpoint.next_segment_index);
        if segments
            .first()
            .is_some_and(|segment| segment.index != expected_first_index)
            || segments
                .windows(2)
                .any(|pair| pair[0].index.checked_add(1) != Some(pair[1].index))
        {
            return Err(integrity("journal segment sequence is discontinuous"));
        }
        let open_count = segments.iter().filter(|item| !item.sealed).count();
        if open_count > 1
            || segments
                .iter()
                .position(|item| !item.sealed)
                .is_some_and(|index| index + 1 != segments.len())
        {
            return Err(integrity("journal open segment position is invalid"));
        }

        let mut recovered_open = None;
        for segment in &segments {
            let name = segment_name(
                segment.index,
                if segment.sealed { "sealed" } else { "open" },
            );
            let mut file = open_at(
                self.directory.as_raw_fd(),
                &name,
                libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                0,
            )?;
            validate_regular_file(&file, &name)?;
            let scan = scan_frames(&mut file)?;
            if let Some(offset) = scan.incomplete_at {
                if segment.sealed {
                    return Err(integrity("sealed journal segment is truncated"));
                }
                file.set_len(offset)
                    .map_err(|_| integrity("open segment cannot be truncated"))?;
                sync_data(&file)?;
            }
            self.recover_segment(segment, &scan.frames)?;
            if !segment.sealed {
                file.seek(SeekFrom::End(0))
                    .map_err(|_| integrity("open journal segment cannot seek"))?;
                recovered_open = Some((segment.index, file));
            }
        }
        if let Some((index, file)) = recovered_open {
            self.open_index = index;
            self.open_bytes = file
                .metadata()
                .map_err(|_| integrity("open segment metadata is unavailable"))?
                .len();
            self.open_file = file;
        } else {
            let next = segments
                .last()
                .map_or(Ok(expected_first_index), |segment| {
                    segment
                        .index
                        .checked_add(1)
                        .ok_or_else(|| integrity("journal segment index exhausted"))
                })?;
            self.create_open_segment(next)?;
        }
        self.recover_sidecars()?;
        Ok(())
    }

    fn recover_compaction_checkpoint(&mut self) -> Result<(), CellError> {
        if sidecar_exists(self.directory.as_raw_fd(), CHECKPOINT_NEXT_FILE)? {
            let pending =
                read_checkpoint(self.directory.as_raw_fd(), CHECKPOINT_NEXT_FILE)?;
            validate_checkpoint(
                &pending,
                &self.identity,
                &self.signing_key,
                self.policy,
            )?;
            unlink_at(self.directory.as_raw_fd(), CHECKPOINT_NEXT_FILE, false)?;
            sync_directory(self.directory.as_raw_fd())?;
        }
        if !sidecar_exists(self.directory.as_raw_fd(), CHECKPOINT_FILE)? {
            return Ok(());
        }
        let checkpoint = read_checkpoint(self.directory.as_raw_fd(), CHECKPOINT_FILE)?;
        validate_checkpoint(&checkpoint, &self.identity, &self.signing_key, self.policy)?;

        let segments = list_segments(self.directory.as_raw_fd())?;
        let mut changed = false;
        for segment in segments
            .iter()
            .filter(|segment| segment.index <= checkpoint.last_removed_segment_index)
        {
            if !segment.sealed {
                return Err(integrity(
                    "compaction checkpoint overlaps an open journal segment",
                ));
            }
            unlink_at(
                self.directory.as_raw_fd(),
                &segment_name(segment.index, "sealed"),
                false,
            )?;
            changed = true;
        }
        for index in list_acknowledgement_indices(self.directory.as_raw_fd())?
            .into_iter()
            .filter(|index| *index <= checkpoint.last_removed_segment_index)
        {
            unlink_at(
                self.directory.as_raw_fd(),
                &acknowledgement_name(index),
                false,
            )?;
            changed = true;
        }
        if changed {
            sync_directory(self.directory.as_raw_fd())?;
        }

        self.next_custody_sequence = checkpoint.next_custody_sequence;
        self.previous_custody_digest =
            Some(checkpoint.last_removed_custody_digest.clone());
        self.previous_batch_root = Some(checkpoint.previous_batch_root.clone());
        self.sources = checkpoint
            .sources
            .iter()
            .map(|source| {
                (
                    source.source_key.clone(),
                    SourceState {
                        next_sequence: source.next_sequence,
                        previous_digest: Some(source.previous_digest.clone()),
                    },
                )
            })
            .collect();
        self.replays = checkpoint
            .recent_replays
            .iter()
            .map(|replay| {
                (
                    replay.evidence_key.clone(),
                    ReplayState {
                        capture_digest: replay.capture_digest.clone(),
                        processing_eligible: replay.processing_eligible,
                        custody_sequence: replay.custody_sequence,
                        receipt: replay.receipt.clone(),
                    },
                )
            })
            .collect();
        self.checkpoint = Some(checkpoint);
        Ok(())
    }

    fn recover_segment(
        &mut self,
        segment: &Segment,
        frames: &[JournalFrame],
    ) -> Result<(), CellError> {
        let Some(JournalFrame::Header(header)) = frames.first() else {
            return Err(integrity("journal segment omitted its header"));
        };
        if header.contract != JOURNAL_CONTRACT
            || header.version != JOURNAL_VERSION
            || header.segment_index != segment.index
            || header.created_at_unix_ms == 0
            || header.identity != self.identity
        {
            return Err(integrity("journal segment header authority drifted"));
        }
        let mut record_digests = Vec::new();
        let mut custody_entry_digests = Vec::new();
        let mut record_bytes = 0_u64;
        let mut processing_eligible_count = 0_usize;
        let mut manifest = None;
        for frame in &frames[1..] {
            match frame {
                JournalFrame::Record(stored) if manifest.is_none() => {
                    let (entry_digest, bytes) = self.recover_record(stored)?;
                    record_digests.push(stored.record.evidence_digest.clone());
                    custody_entry_digests.push(entry_digest);
                    if stored.processing_eligible {
                        processing_eligible_count = processing_eligible_count
                            .checked_add(1)
                            .ok_or_else(|| {
                                integrity("recovered eligible evidence count exhausted")
                            })?;
                    }
                    record_bytes = record_bytes.checked_add(bytes).ok_or_else(|| {
                        integrity("recovered record byte count exhausted")
                    })?;
                }
                JournalFrame::Manifest(value) if manifest.is_none() => {
                    manifest = Some(value.clone());
                }
                _ => return Err(integrity("journal segment frame order is invalid")),
            }
        }
        if segment.sealed {
            let manifest = manifest.ok_or_else(|| {
                integrity("sealed journal segment omitted its manifest")
            })?;
            verify_manifest(
                &manifest,
                &self.identity,
                &self.signing_key,
                &record_digests,
                &custody_entry_digests,
                record_bytes,
                self.previous_batch_root.as_deref(),
            )?;
            self.previous_batch_root = Some(manifest.batch_root_digest.clone());
            if self
                .batch_indices
                .insert(manifest.batch_key.clone(), segment.index)
                .is_some()
            {
                return Err(integrity("custody batch key is duplicated"));
            }
            self.sealed_batches.push(manifest);
        } else {
            if manifest.is_some() {
                return Err(integrity("open journal segment contains a manifest"));
            }
            self.open_record_digests = record_digests;
            self.open_custody_entry_digests = custody_entry_digests;
            self.open_record_bytes = record_bytes;
            self.open_processing_eligible_count = processing_eligible_count;
            self.open_created_at_unix_ms = header.created_at_unix_ms;
        }
        Ok(())
    }

    fn recover_record(
        &mut self,
        stored: &StoredRecord,
    ) -> Result<(String, u64), CellError> {
        let record = &stored.record;
        if record.contract != RECORD_CONTRACT
            || record.version != JOURNAL_VERSION
            || record.capture_source.environment_key != self.identity.environment_key
            || record.capture_source.cell_key != self.identity.cell_key
            || record.capture_source.cell_generation_key
                != self.identity.cell_generation_key
            || record.custody_sequence != self.next_custody_sequence
            || record.previous_custody_evidence_digest != self.previous_custody_digest
            || record_digest(record)? != record.evidence_digest
            || stored.accepted_at_unix_ms == 0
        {
            return Err(integrity("journal evidence record authority is invalid"));
        }
        if stored.source_key.is_empty() || stored.source_key.len() > 300 {
            return Err(integrity("journal evidence source identity is invalid"));
        }
        let source =
            self.sources
                .entry(stored.source_key.clone())
                .or_insert(SourceState {
                    next_sequence: 1,
                    previous_digest: None,
                });
        if record.capture_source.source_sequence != source.next_sequence
            || record.previous_source_evidence_digest != source.previous_digest
        {
            return Err(integrity("journal evidence source chain is invalid"));
        }
        if self.replays.contains_key(&record.evidence_key) {
            return Err(integrity("journal evidence key is duplicated"));
        }
        let receipt = custody_receipt(record, stored.accepted_at_unix_ms)?;
        self.replays.insert(
            record.evidence_key.clone(),
            ReplayState {
                capture_digest: stored.capture_digest.clone(),
                processing_eligible: stored.processing_eligible,
                custody_sequence: record.custody_sequence,
                receipt,
            },
        );
        source.next_sequence = source
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| integrity("evidence source sequence exhausted"))?;
        source.previous_digest = Some(record.evidence_digest.clone());
        self.next_custody_sequence = self
            .next_custody_sequence
            .checked_add(1)
            .ok_or_else(|| integrity("evidence custody sequence exhausted"))?;
        self.previous_custody_digest = Some(record.evidence_digest.clone());
        let receipt = custody_receipt(record, stored.accepted_at_unix_ms)?;
        let entry = custody_entry(stored, &receipt)?;
        let bytes = canonical_bytes(
            &serde_json::to_value(record)
                .map_err(|_| integrity("recovered record cannot be serialized"))?,
        )
        .map_err(|_| integrity("recovered record is not canonical"))?;
        Ok((entry.entry_digest, bytes.len() as u64))
    }

    fn create_open_segment(&mut self, index: u64) -> Result<(), CellError> {
        self.create_open_segment_at(index, now_unix_ms()?)
    }

    fn create_open_segment_at(
        &mut self,
        index: u64,
        created_at_unix_ms: u64,
    ) -> Result<(), CellError> {
        let name = segment_name(index, "open");
        let mut file = open_at(
            self.directory.as_raw_fd(),
            &name,
            libc::O_RDWR
                | libc::O_CREAT
                | libc::O_EXCL
                | libc::O_CLOEXEC
                | libc::O_NOFOLLOW,
            0o600,
        )?;
        validate_regular_file(&file, &name)?;
        let header = JournalHeader {
            contract: JOURNAL_CONTRACT.to_owned(),
            version: JOURNAL_VERSION.to_owned(),
            segment_index: index,
            created_at_unix_ms,
            identity: self.identity.clone(),
        };
        let bytes = write_frame(&mut file, &JournalFrame::Header(header))?;
        sync_data(&file)?;
        sync_directory(self.directory.as_raw_fd())?;
        self.open_index = index;
        self.open_file = file;
        self.open_record_digests.clear();
        self.open_custody_entry_digests.clear();
        self.open_bytes = bytes;
        self.open_record_bytes = 0;
        self.open_processing_eligible_count = 0;
        self.open_created_at_unix_ms = created_at_unix_ms;
        Ok(())
    }

    fn recover_sidecars(&mut self) -> Result<(), CellError> {
        if sidecar_exists(self.directory.as_raw_fd(), CLAIM_NEXT_FILE)? {
            if !sidecar_exists(self.directory.as_raw_fd(), CLAIM_FILE)? {
                return Err(integrity(
                    "custody claim replacement exists without prior authority",
                ));
            }
            validate_sidecar_file(self.directory.as_raw_fd(), CLAIM_NEXT_FILE)?;
            unlink_at(self.directory.as_raw_fd(), CLAIM_NEXT_FILE, false)?;
            sync_directory(self.directory.as_raw_fd())?;
        }
        if sidecar_exists(self.directory.as_raw_fd(), ATTEMPT_NEXT_FILE)? {
            if !sidecar_exists(self.directory.as_raw_fd(), ATTEMPT_FILE)? {
                return Err(integrity(
                    "processing attempt replacement exists without prior authority",
                ));
            }
            validate_sidecar_file(self.directory.as_raw_fd(), ATTEMPT_NEXT_FILE)?;
            unlink_at(self.directory.as_raw_fd(), ATTEMPT_NEXT_FILE, false)?;
            sync_directory(self.directory.as_raw_fd())?;
        }

        let acknowledgement_indices =
            list_acknowledgement_indices(self.directory.as_raw_fd())?;
        if acknowledgement_indices.iter().any(|index| {
            !self
                .batch_indices
                .values()
                .any(|batch_index| batch_index == index)
        }) {
            return Err(integrity(
                "custody acknowledgement has no signed sealed batch",
            ));
        }
        let mut acknowledgement_gap = false;
        for manifest in &self.sealed_batches {
            let index = self.batch_indices[&manifest.batch_key];
            let name = acknowledgement_name(index);
            if sidecar_exists(self.directory.as_raw_fd(), &name)? {
                if acknowledgement_gap {
                    return Err(integrity(
                        "custody acknowledgements are not an oldest-first prefix",
                    ));
                }
                let receipt: CustodyCommitReceipt =
                    read_sidecar(self.directory.as_raw_fd(), &name)?;
                validate_commit_receipt(&receipt)?;
                if receipt.batch_key != manifest.batch_key
                    || receipt.batch_root_digest != manifest.batch_root_digest
                    || self
                        .acknowledged
                        .insert(receipt.batch_key.clone(), receipt)
                        .is_some()
                {
                    return Err(integrity(
                        "custody acknowledgement differs from signed batch",
                    ));
                }
            } else {
                acknowledgement_gap = true;
            }
        }

        if sidecar_exists(self.directory.as_raw_fd(), CLAIM_FILE)? {
            let claim: CustodyBatchClaim =
                read_sidecar(self.directory.as_raw_fd(), CLAIM_FILE)?;
            validate_claim(&claim)?;
            let oldest = self
                .sealed_batches
                .iter()
                .find(|manifest| !self.acknowledged.contains_key(&manifest.batch_key));
            if self.acknowledged.contains_key(&claim.batch_key) {
                let acknowledged = &self.acknowledged[&claim.batch_key];
                if acknowledged.batch_root_digest != claim.batch_root_digest {
                    return Err(integrity(
                        "stale custody claim differs from its acknowledgement",
                    ));
                }
                unlink_at(self.directory.as_raw_fd(), CLAIM_FILE, false)?;
                sync_directory(self.directory.as_raw_fd())?;
            } else if oldest.is_none_or(|manifest| {
                manifest.batch_key != claim.batch_key
                    || manifest.batch_root_digest != claim.batch_root_digest
            }) {
                return Err(integrity(
                    "custody claim does not bind the oldest unacknowledged batch",
                ));
            } else {
                self.active_claim = Some(claim);
            }
        }
        if sidecar_exists(self.directory.as_raw_fd(), ATTEMPT_FILE)? {
            let state: ProcessingAttemptState =
                read_sidecar(self.directory.as_raw_fd(), ATTEMPT_FILE)?;
            validate_attempt_state(&state)?;
            if self.acknowledged.contains_key(&state.batch_key) {
                unlink_at(self.directory.as_raw_fd(), ATTEMPT_FILE, false)?;
                sync_directory(self.directory.as_raw_fd())?;
            } else {
                let oldest = self.sealed_batches.iter().find(|manifest| {
                    !self.acknowledged.contains_key(&manifest.batch_key)
                });
                if oldest.is_none_or(|manifest| {
                    manifest.batch_key != state.batch_key
                        || manifest.batch_root_digest != state.batch_root_digest
                }) {
                    return Err(integrity(
                        "processing attempt state does not bind the oldest batch",
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompactionStep {
    CheckpointCommitted,
    SegmentRemoved(u64),
    AcknowledgementRemoved(u64),
    DirectorySynced,
}

struct CheckpointAccumulator {
    next_custody_sequence: u64,
    previous_custody_digest: Option<String>,
    previous_batch_root: Option<String>,
    sources: BTreeMap<String, SourceState>,
    recent_replays: BTreeMap<u64, CompactionReplayState>,
}

impl CheckpointAccumulator {
    fn from_checkpoint(
        checkpoint: Option<&CompactionCheckpoint>,
    ) -> Result<Self, CellError> {
        let Some(checkpoint) = checkpoint else {
            return Ok(Self {
                next_custody_sequence: 1,
                previous_custody_digest: None,
                previous_batch_root: None,
                sources: BTreeMap::new(),
                recent_replays: BTreeMap::new(),
            });
        };
        let sources = checkpoint
            .sources
            .iter()
            .map(|source| {
                (
                    source.source_key.clone(),
                    SourceState {
                        next_sequence: source.next_sequence,
                        previous_digest: Some(source.previous_digest.clone()),
                    },
                )
            })
            .collect();
        let recent_replays = checkpoint
            .recent_replays
            .iter()
            .map(|replay| (replay.custody_sequence, replay.clone()))
            .collect();
        Ok(Self {
            next_custody_sequence: checkpoint.next_custody_sequence,
            previous_custody_digest: Some(checkpoint.last_removed_custody_digest.clone()),
            previous_batch_root: Some(checkpoint.previous_batch_root.clone()),
            sources,
            recent_replays,
        })
    }

    fn sources(&self) -> Vec<CompactionSourceState> {
        self.sources
            .iter()
            .filter_map(|(source_key, state)| {
                state.previous_digest.as_ref().map(|previous_digest| {
                    CompactionSourceState {
                        source_key: source_key.clone(),
                        next_sequence: state.next_sequence,
                        previous_digest: previous_digest.clone(),
                    }
                })
            })
            .collect()
    }

    fn recent_replays(&self) -> Vec<CompactionReplayState> {
        self.recent_replays.values().cloned().collect()
    }
}

#[allow(clippy::too_many_arguments)]
fn accumulate_segment(
    directory: RawFd,
    index: u64,
    expected_manifest: &CustodyBatchManifest,
    identity: &EvidenceJournalIdentity,
    signing_key: &SigningKey,
    accumulator: &mut CheckpointAccumulator,
    maximum_recent_replays: usize,
    maximum_checkpoint_sources: usize,
) -> Result<(), CellError> {
    let name = segment_name(index, "sealed");
    let mut file = open_at(
        directory,
        &name,
        libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        0,
    )?;
    validate_regular_file(&file, &name)?;
    let scan = scan_frames(&mut file)?;
    if scan.incomplete_at.is_some() {
        return Err(integrity("compaction segment is truncated"));
    }
    let Some(JournalFrame::Header(header)) = scan.frames.first() else {
        return Err(integrity("compaction segment omitted its header"));
    };
    if header.contract != JOURNAL_CONTRACT
        || header.version != JOURNAL_VERSION
        || header.segment_index != index
        || header.created_at_unix_ms == 0
        || &header.identity != identity
    {
        return Err(integrity("compaction segment header authority drifted"));
    }

    let mut record_digests = Vec::new();
    let mut custody_entry_digests = Vec::new();
    let mut record_bytes = 0_u64;
    let mut manifest = None;
    for frame in &scan.frames[1..] {
        match frame {
            JournalFrame::Record(stored) if manifest.is_none() => {
                let record = &stored.record;
                if record.contract != RECORD_CONTRACT
                    || record.version != JOURNAL_VERSION
                    || record.capture_source.environment_key != identity.environment_key
                    || record.capture_source.cell_key != identity.cell_key
                    || record.capture_source.cell_generation_key
                        != identity.cell_generation_key
                    || record.custody_sequence != accumulator.next_custody_sequence
                    || record.previous_custody_evidence_digest
                        != accumulator.previous_custody_digest
                    || record_digest(record)? != record.evidence_digest
                    || !valid_digest(&stored.capture_digest)
                    || stored.accepted_at_unix_ms == 0
                    || stored.source_key.is_empty()
                    || stored.source_key.len() > 300
                {
                    return Err(integrity(
                        "compaction evidence record authority is invalid",
                    ));
                }
                if !accumulator.sources.contains_key(&stored.source_key)
                    && accumulator.sources.len() >= maximum_checkpoint_sources
                {
                    return Err(CellError::new(
                        CellFailureCode::CustodyCapacityExceeded,
                        "compaction checkpoint reached its source bound",
                    ));
                }
                let source = accumulator
                    .sources
                    .entry(stored.source_key.clone())
                    .or_insert(SourceState {
                        next_sequence: 1,
                        previous_digest: None,
                    });
                if record.capture_source.source_sequence != source.next_sequence
                    || record.previous_source_evidence_digest != source.previous_digest
                {
                    return Err(integrity("compaction source chain is invalid"));
                }
                let receipt = custody_receipt(record, stored.accepted_at_unix_ms)?;
                let entry = custody_entry(stored, &receipt)?;
                let bytes =
                    canonical_bytes(&serde_json::to_value(record).map_err(|_| {
                        integrity("compaction record cannot be serialized")
                    })?)
                    .map_err(|_| integrity("compaction record is not canonical"))?;
                record_bytes = record_bytes
                    .checked_add(bytes.len() as u64)
                    .ok_or_else(|| integrity("compaction record byte count exhausted"))?;
                record_digests.push(record.evidence_digest.clone());
                custody_entry_digests.push(entry.entry_digest);
                source.next_sequence = source
                    .next_sequence
                    .checked_add(1)
                    .ok_or_else(|| integrity("compaction source sequence exhausted"))?;
                source.previous_digest = Some(record.evidence_digest.clone());
                accumulator.next_custody_sequence = accumulator
                    .next_custody_sequence
                    .checked_add(1)
                    .ok_or_else(|| integrity("compaction custody sequence exhausted"))?;
                accumulator.previous_custody_digest =
                    Some(record.evidence_digest.clone());
                if accumulator
                    .recent_replays
                    .insert(
                        record.custody_sequence,
                        CompactionReplayState {
                            evidence_key: record.evidence_key.clone(),
                            capture_digest: stored.capture_digest.clone(),
                            processing_eligible: stored.processing_eligible,
                            custody_sequence: record.custody_sequence,
                            receipt,
                        },
                    )
                    .is_some()
                {
                    return Err(integrity(
                        "compaction replay custody sequence is duplicated",
                    ));
                }
                while accumulator.recent_replays.len() > maximum_recent_replays {
                    let oldest = accumulator
                        .recent_replays
                        .first_key_value()
                        .map(|(sequence, _)| *sequence)
                        .ok_or_else(|| {
                            integrity("compaction replay index is inconsistent")
                        })?;
                    accumulator.recent_replays.remove(&oldest);
                }
            }
            JournalFrame::Manifest(value) if manifest.is_none() => {
                manifest = Some(value.clone());
            }
            _ => return Err(integrity("compaction segment frame order is invalid")),
        }
    }
    let manifest =
        manifest.ok_or_else(|| integrity("compaction segment omitted its manifest"))?;
    if &manifest != expected_manifest {
        return Err(integrity(
            "compaction manifest differs from recovered authority",
        ));
    }
    verify_manifest(
        &manifest,
        identity,
        signing_key,
        &record_digests,
        &custody_entry_digests,
        record_bytes,
        accumulator.previous_batch_root.as_deref(),
    )?;
    accumulator.previous_batch_root = Some(manifest.batch_root_digest);
    Ok(())
}

#[derive(Debug)]
struct Segment {
    index: u64,
    sealed: bool,
}

struct FrameScan {
    frames: Vec<JournalFrame>,
    incomplete_at: Option<u64>,
}

fn validate_identity(identity: &EvidenceJournalIdentity) -> Result<(), CellError> {
    for value in [
        &identity.environment_key,
        &identity.cell_key,
        &identity.cell_generation_key,
        &identity.evidence_public_key_ref,
    ] {
        if value.is_empty() || value.len() > 300 || value.chars().any(char::is_control) {
            return Err(integrity("journal identity is invalid"));
        }
    }
    if !valid_digest(&identity.evidence_key_digest) {
        return Err(integrity("journal evidence-key digest is invalid"));
    }
    Ok(())
}

fn validate_policy(policy: EvidenceJournalPolicy) -> Result<(), CellError> {
    if policy.maximum_records_per_segment == 0
        || policy.maximum_records_per_segment > 16_384
        || policy.maximum_segment_bytes < MAXIMUM_FRAME_BYTES as u64
        || policy.maximum_segment_bytes > 1024 * 1024 * 1024
        || policy.maximum_segment_age_ms == 0
        || policy.maximum_segment_age_ms > 24 * 60 * 60 * 1000
        || policy.maximum_unacknowledged_batches == 0
        || policy.maximum_unacknowledged_batches > 65_536
        || policy.terminal_reserve_bytes < MINIMUM_TERMINAL_RESERVE_BYTES
        || policy.terminal_reserve_bytes >= policy.maximum_journal_bytes
        || policy.maximum_journal_bytes > 64 * 1024 * 1024 * 1024
        || policy.maximum_claim_lease_ms == 0
        || policy.maximum_claim_lease_ms > 24 * 60 * 60 * 1000
        || policy.maximum_recent_replays == 0
        || policy.maximum_recent_replays > 512
        || policy.maximum_checkpoint_sources == 0
        || policy.maximum_checkpoint_sources > 4096
    {
        return Err(integrity("journal policy is outside fixed bounds"));
    }
    Ok(())
}

fn validate_signing_identity(
    identity: &EvidenceJournalIdentity,
    signing_key: &SigningKey,
) -> Result<(), CellError> {
    let mut spki = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    spki.extend_from_slice(signing_key.verifying_key().as_bytes());
    let actual = format!("sha256:{}", hex::encode(Sha256::digest(spki)));
    if actual != identity.evidence_key_digest {
        return Err(CellError::new(
            CellFailureCode::SignatureFailed,
            "journal signing key differs from enrollment authority",
        ));
    }
    Ok(())
}

fn validate_candidate(candidate: &EvidenceRecordCandidate) -> Result<(), CellError> {
    if !valid_execution_key(&candidate.evidence_key, "evidence.execution")
        || candidate.event_type.is_empty()
        || candidate.event_type.len() > 100
        || !matches!(
            candidate.observation_basis.as_str(),
            "runtime_reported"
                | "chamber_observed"
                | "cell_observed"
                | "authority_committed"
        )
        || candidate.observed_at_unix_ms == 0
        || candidate.source_key.is_empty()
        || candidate.source_key.len() > 300
        || candidate.source_sequence == Some(0)
        || candidate.chamber_image_epoch == Some(0)
        || candidate.outcome.is_empty()
        || !candidate.execution.is_object()
        || !candidate.authority.is_object()
        || !candidate.commitments.is_object()
        || candidate.causes.len() > 64
        || candidate.causes.iter().any(|value| !value.is_object())
        || (candidate.observation_basis == "runtime_reported"
            && candidate.reporting_source.is_none())
        || (candidate.observation_basis != "runtime_reported"
            && candidate.reporting_source.is_some())
    {
        return Err(integrity("evidence candidate contract is invalid"));
    }
    Ok(())
}

fn validate_claim_request(
    claimant_key: &str,
    now_unix_ms: u64,
    lease_ms: u64,
    policy: EvidenceJournalPolicy,
) -> Result<(), CellError> {
    if claimant_key.is_empty()
        || claimant_key.len() > 300
        || claimant_key.chars().any(char::is_control)
        || now_unix_ms == 0
        || lease_ms == 0
        || lease_ms > policy.maximum_claim_lease_ms
    {
        return Err(integrity("custody claim request is outside fixed bounds"));
    }
    Ok(())
}

fn validate_claim(claim: &CustodyBatchClaim) -> Result<(), CellError> {
    if claim.contract != CLAIM_CONTRACT
        || claim.version != JOURNAL_VERSION
        || !valid_execution_key(&claim.claim_key, "evidence-claim")
        || !valid_execution_key(&claim.batch_key, "evidence-batch")
        || !valid_digest(&claim.batch_root_digest)
        || claim.claimant_key.is_empty()
        || claim.claimant_key.len() > 300
        || claim.claimant_key.chars().any(char::is_control)
        || claim.claimed_at_unix_ms == 0
        || claim.expires_at_unix_ms <= claim.claimed_at_unix_ms
        || !valid_digest(&claim.claim_digest)
        || claim_digest(claim)? != claim.claim_digest
    {
        return Err(integrity("custody claim contract is invalid"));
    }
    Ok(())
}

fn claim_digest(claim: &CustodyBatchClaim) -> Result<String, CellError> {
    let mut value = serde_json::to_value(claim)
        .map_err(|_| integrity("custody claim cannot be serialized"))?;
    value
        .as_object_mut()
        .ok_or_else(|| integrity("custody claim is not an object"))?
        .remove("claim_digest");
    canonical_sha256(&value).map_err(|_| integrity("custody claim is not canonical"))
}

fn validate_attempt_state(state: &ProcessingAttemptState) -> Result<(), CellError> {
    if state.contract != PROCESSING_ATTEMPT_STATE_CONTRACT
        || state.version != JOURNAL_VERSION
        || state.attempts.len() > 64
        || state.batch_key.is_empty()
        || !valid_digest(&state.batch_root_digest)
    {
        return Err(integrity("processing attempt state contract is invalid"));
    }
    let mut previous = None;
    for (index, attempt) in state.attempts.iter().enumerate() {
        let expected_sequence = u64::try_from(index + 1)
            .map_err(|_| integrity("processing attempt sequence exceeds u64"))?;
        if attempt.contract != PROCESSING_ATTEMPT_CONTRACT
            || attempt.version != JOURNAL_VERSION
            || !valid_execution_key(&attempt.attempt_key, "evidence-processing-attempt")
            || attempt.batch_key != state.batch_key
            || attempt.batch_root_digest != state.batch_root_digest
            || attempt.cell_generation_key.is_empty()
            || attempt.cell_generation_key.len() > 300
            || attempt.cell_generation_key.chars().any(char::is_control)
            || attempt.attempt_sequence != expected_sequence
            || !matches!(
                attempt.event_type.as_str(),
                "evidence_batch.accepted"
                    | "evidence_batch.append_started"
                    | "evidence_batch.append_failed"
                    | "evidence_batch.claim_renewed"
                    | "evidence_batch.claim_released"
            )
            || attempt.observed_at_unix_ms == 0
            || attempt.processing_trace_key.is_empty()
            || attempt.processing_trace_key.len() > 300
            || attempt.processing_trace_key.chars().any(char::is_control)
            || !valid_digest(&attempt.runtime_image_digest)
            || attempt.outcome.is_empty()
            || attempt.outcome.len() > 80
            || attempt.outcome.chars().any(char::is_control)
            || attempt.details.len() > 16
            || attempt
                .details
                .get("claim_key")
                .and_then(Value::as_str)
                .is_none_or(|value| !valid_execution_key(value, "evidence-claim"))
            || attempt.previous_attempt_digest != previous
            || !valid_digest(&attempt.attempt_digest)
            || processing_attempt_digest(attempt)? != attempt.attempt_digest
        {
            return Err(integrity("processing attempt chain is invalid"));
        }
        previous = Some(attempt.attempt_digest.clone());
    }
    Ok(())
}

fn processing_attempt_digest(attempt: &ProcessingAttempt) -> Result<String, CellError> {
    let mut value = serde_json::to_value(attempt)
        .map_err(|_| integrity("processing attempt cannot be serialized"))?;
    value
        .as_object_mut()
        .ok_or_else(|| integrity("processing attempt is not an object"))?
        .remove("attempt_digest");
    canonical_sha256(&value).map_err(|_| integrity("processing attempt is not canonical"))
}

fn validate_commit_receipt(receipt: &CustodyCommitReceipt) -> Result<(), CellError> {
    if receipt.contract != COMMIT_RECEIPT_CONTRACT
        || receipt.version != JOURNAL_VERSION
        || !valid_execution_key(&receipt.batch_key, "evidence-batch")
        || !valid_digest(&receipt.batch_root_digest)
        || receipt.ledger_commit_key.is_empty()
        || receipt.ledger_commit_key.len() > 300
        || receipt.ledger_commit_key.chars().any(char::is_control)
        || receipt.committed_at_unix_ms == 0
        || !valid_digest(&receipt.receipt_digest)
        || commit_receipt_digest(receipt)? != receipt.receipt_digest
    {
        return Err(integrity("ledger commit receipt contract is invalid"));
    }
    Ok(())
}

fn commit_receipt_digest(receipt: &CustodyCommitReceipt) -> Result<String, CellError> {
    let mut value = serde_json::to_value(receipt)
        .map_err(|_| integrity("ledger commit receipt cannot be serialized"))?;
    value
        .as_object_mut()
        .ok_or_else(|| integrity("ledger commit receipt is not an object"))?
        .remove("receipt_digest");
    canonical_sha256(&value)
        .map_err(|_| integrity("ledger commit receipt is not canonical"))
}

fn checkpoint_from_unsigned(
    unsigned: UnsignedCompactionCheckpoint,
    checkpoint_digest: String,
    signature: String,
) -> CompactionCheckpoint {
    CompactionCheckpoint {
        contract: unsigned.contract,
        version: unsigned.version,
        identity: unsigned.identity,
        checkpoint_generation: unsigned.checkpoint_generation,
        previous_checkpoint_digest: unsigned.previous_checkpoint_digest,
        last_removed_segment_index: unsigned.last_removed_segment_index,
        last_removed_batch_key: unsigned.last_removed_batch_key,
        last_removed_batch_root_digest: unsigned.last_removed_batch_root_digest,
        last_removed_custody_sequence: unsigned.last_removed_custody_sequence,
        last_removed_custody_digest: unsigned.last_removed_custody_digest,
        last_removed_commit_receipt: unsigned.last_removed_commit_receipt,
        next_segment_index: unsigned.next_segment_index,
        next_custody_sequence: unsigned.next_custody_sequence,
        previous_batch_root: unsigned.previous_batch_root,
        sources: unsigned.sources,
        recent_replays: unsigned.recent_replays,
        checkpoint_digest,
        signature_algorithm: unsigned.signature_algorithm,
        signature,
    }
}

fn checkpoint_unsigned(
    checkpoint: &CompactionCheckpoint,
) -> UnsignedCompactionCheckpoint {
    UnsignedCompactionCheckpoint {
        contract: checkpoint.contract.clone(),
        version: checkpoint.version.clone(),
        identity: checkpoint.identity.clone(),
        checkpoint_generation: checkpoint.checkpoint_generation,
        previous_checkpoint_digest: checkpoint.previous_checkpoint_digest.clone(),
        last_removed_segment_index: checkpoint.last_removed_segment_index,
        last_removed_batch_key: checkpoint.last_removed_batch_key.clone(),
        last_removed_batch_root_digest: checkpoint.last_removed_batch_root_digest.clone(),
        last_removed_custody_sequence: checkpoint.last_removed_custody_sequence,
        last_removed_custody_digest: checkpoint.last_removed_custody_digest.clone(),
        last_removed_commit_receipt: checkpoint.last_removed_commit_receipt.clone(),
        next_segment_index: checkpoint.next_segment_index,
        next_custody_sequence: checkpoint.next_custody_sequence,
        previous_batch_root: checkpoint.previous_batch_root.clone(),
        sources: checkpoint.sources.clone(),
        recent_replays: checkpoint.recent_replays.clone(),
        signature_algorithm: checkpoint.signature_algorithm.clone(),
    }
}

fn validate_checkpoint(
    checkpoint: &CompactionCheckpoint,
    identity: &EvidenceJournalIdentity,
    signing_key: &SigningKey,
    policy: EvidenceJournalPolicy,
) -> Result<(), CellError> {
    validate_commit_receipt(&checkpoint.last_removed_commit_receipt)?;
    if checkpoint.contract != COMPACTION_CHECKPOINT_CONTRACT
        || checkpoint.version != JOURNAL_VERSION
        || &checkpoint.identity != identity
        || checkpoint.checkpoint_generation == 0
        || (checkpoint.checkpoint_generation == 1
            && checkpoint.previous_checkpoint_digest.is_some())
        || (checkpoint.checkpoint_generation > 1
            && checkpoint
                .previous_checkpoint_digest
                .as_deref()
                .is_none_or(|digest| !valid_digest(digest)))
        || checkpoint.last_removed_segment_index == 0
        || !valid_execution_key(&checkpoint.last_removed_batch_key, "evidence-batch")
        || !valid_digest(&checkpoint.last_removed_batch_root_digest)
        || checkpoint.last_removed_custody_sequence == 0
        || !valid_digest(&checkpoint.last_removed_custody_digest)
        || checkpoint.last_removed_commit_receipt.batch_key
            != checkpoint.last_removed_batch_key
        || checkpoint.last_removed_commit_receipt.batch_root_digest
            != checkpoint.last_removed_batch_root_digest
        || checkpoint.next_segment_index
            != checkpoint
                .last_removed_segment_index
                .checked_add(1)
                .ok_or_else(|| integrity("checkpoint segment index exhausted"))?
        || checkpoint.next_custody_sequence
            != checkpoint
                .last_removed_custody_sequence
                .checked_add(1)
                .ok_or_else(|| integrity("checkpoint custody sequence exhausted"))?
        || checkpoint.previous_batch_root != checkpoint.last_removed_batch_root_digest
        || checkpoint.sources.len() > policy.maximum_checkpoint_sources
        || checkpoint.recent_replays.len() > policy.maximum_recent_replays
        || !valid_digest(&checkpoint.checkpoint_digest)
        || checkpoint.signature_algorithm != "ed25519"
    {
        return Err(integrity("compaction checkpoint contract is invalid"));
    }
    if checkpoint
        .sources
        .windows(2)
        .any(|pair| pair[0].source_key >= pair[1].source_key)
        || checkpoint.sources.iter().any(|source| {
            source.source_key.is_empty()
                || source.source_key.len() > 300
                || source.next_sequence < 2
                || !valid_digest(&source.previous_digest)
        })
    {
        return Err(integrity("compaction checkpoint source state is invalid"));
    }
    let replay_keys = checkpoint
        .recent_replays
        .iter()
        .map(|replay| replay.evidence_key.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    if replay_keys.len() != checkpoint.recent_replays.len()
        || checkpoint.recent_replays.windows(2).any(|pair| {
            pair[0].custody_sequence.checked_add(1) != Some(pair[1].custody_sequence)
        })
        || checkpoint.recent_replays.last().is_some_and(|replay| {
            replay.custody_sequence != checkpoint.last_removed_custody_sequence
        })
        || checkpoint.recent_replays.iter().any(|replay| {
            replay.evidence_key.is_empty()
                || replay.evidence_key.len() > 300
                || !valid_digest(&replay.capture_digest)
                || replay.custody_sequence == 0
                || replay.custody_sequence > checkpoint.last_removed_custody_sequence
                || replay.receipt.validate().is_err()
        })
    {
        return Err(integrity("compaction checkpoint replay index is invalid"));
    }
    let actual_digest = canonical_sha256(
        &serde_json::to_value(checkpoint_unsigned(checkpoint))
            .map_err(|_| integrity("compaction checkpoint cannot be serialized"))?,
    )
    .map_err(|_| integrity("compaction checkpoint is not canonical"))?;
    if actual_digest != checkpoint.checkpoint_digest {
        return Err(integrity("compaction checkpoint digest drifted"));
    }
    let signature = checkpoint
        .signature
        .strip_prefix("base64:")
        .and_then(|value| base64::engine::general_purpose::STANDARD.decode(value).ok())
        .and_then(|value| ed25519_dalek::Signature::from_slice(&value).ok())
        .ok_or_else(|| {
            integrity("compaction checkpoint signature encoding is invalid")
        })?;
    let mut message = CHECKPOINT_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(checkpoint.checkpoint_digest.as_bytes());
    signing_key
        .verifying_key()
        .verify(&message, &signature)
        .map_err(|_| integrity("compaction checkpoint signature verification failed"))
}

fn sign_checkpoint_digest(signing_key: &SigningKey, digest: &str) -> String {
    let mut message = CHECKPOINT_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(digest.as_bytes());
    format!(
        "base64:{}",
        base64::engine::general_purpose::STANDARD
            .encode(signing_key.sign(&message).to_bytes())
    )
}

fn checkpoint_bytes(checkpoint: &CompactionCheckpoint) -> Result<Vec<u8>, CellError> {
    let bytes = canonical_bytes(
        &serde_json::to_value(checkpoint)
            .map_err(|_| integrity("compaction checkpoint cannot be serialized"))?,
    )
    .map_err(|_| integrity("compaction checkpoint is not canonical"))?;
    if bytes.is_empty() || bytes.len() as u64 > MAXIMUM_CHECKPOINT_BYTES {
        return Err(CellError::new(
            CellFailureCode::CustodyCapacityExceeded,
            "compaction checkpoint exceeds its fixed byte bound",
        ));
    }
    Ok(bytes)
}

fn replace_checkpoint(directory: RawFd, bytes: &[u8]) -> Result<(), CellError> {
    if sidecar_exists(directory, CHECKPOINT_NEXT_FILE)? {
        return Err(integrity(
            "compaction checkpoint replacement is already pending",
        ));
    }
    write_bounded_file_exclusive(
        directory,
        CHECKPOINT_NEXT_FILE,
        bytes,
        MAXIMUM_CHECKPOINT_BYTES,
    )?;
    rename_at(directory, CHECKPOINT_NEXT_FILE, CHECKPOINT_FILE)?;
    sync_directory(directory)
}

fn read_checkpoint(
    directory: RawFd,
    name: &str,
) -> Result<CompactionCheckpoint, CellError> {
    let file = open_at(
        directory,
        name,
        libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        0,
    )?;
    validate_regular_file(&file, name)?;
    let mut bytes = Vec::new();
    file.take(MAXIMUM_CHECKPOINT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| integrity("compaction checkpoint cannot be read"))?;
    if bytes.is_empty() || bytes.len() as u64 > MAXIMUM_CHECKPOINT_BYTES {
        return Err(integrity(
            "compaction checkpoint exceeds its fixed byte bound",
        ));
    }
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| integrity("compaction checkpoint is invalid JSON"))?;
    if canonical_bytes(&value)
        .map_err(|_| integrity("compaction checkpoint cannot be canonicalized"))?
        != bytes
    {
        return Err(integrity("compaction checkpoint is not canonical JSON"));
    }
    serde_json::from_value(value)
        .map_err(|_| integrity("compaction checkpoint contract is invalid"))
}

fn record_digest(record: &ExecutionEvidenceRecord) -> Result<String, CellError> {
    let mut value = serde_json::to_value(record)
        .map_err(|_| integrity("evidence record cannot be serialized"))?;
    value
        .as_object_mut()
        .ok_or_else(|| integrity("evidence record is not an object"))?
        .remove("evidence_digest");
    canonical_sha256(&value).map_err(|_| integrity("evidence record is not canonical"))
}

fn custody_receipt(
    record: &ExecutionEvidenceRecord,
    accepted_at_unix_ms: u64,
) -> Result<RuntimeCustodyReceipt, CellError> {
    let mut receipt = RuntimeCustodyReceipt {
        contract: RECEIPT_CONTRACT.to_owned(),
        version: JOURNAL_VERSION.to_owned(),
        through_report_sequence: record.capture_source.source_sequence,
        receipt_key: format!(
            "runtime-custody-receipt.{}",
            digest_uuid(&record.evidence_digest)?
        ),
        accepted_at_unix_ms,
        custody: "cell_durable".to_owned(),
        receipt_digest: None,
    };
    receipt.receipt_digest = Some(
        canonical_sha256(
            &serde_json::to_value(&receipt)
                .map_err(|_| integrity("custody receipt cannot be serialized"))?,
        )
        .map_err(|_| integrity("custody receipt is not canonical"))?,
    );
    receipt
        .validate()
        .map_err(|_| integrity("custody receipt failed validation"))?;
    Ok(receipt)
}

fn custody_entry(
    stored: &StoredRecord,
    receipt: &RuntimeCustodyReceipt,
) -> Result<CustodyEntryAuthority, CellError> {
    let custody_receipt_digest = receipt
        .receipt_digest
        .clone()
        .ok_or_else(|| integrity("custody receipt omitted its digest"))?;
    let mut entry = CustodyEntryAuthority {
        contract: CUSTODY_ENTRY_CONTRACT.to_owned(),
        version: JOURNAL_VERSION.to_owned(),
        capture_digest: stored.capture_digest.clone(),
        accepted_at_unix_ms: stored.accepted_at_unix_ms,
        source_key: stored.source_key.clone(),
        record_digest: stored.record.evidence_digest.clone(),
        custody_receipt_digest,
        entry_digest: String::new(),
    };
    let mut unsigned = serde_json::to_value(&entry)
        .map_err(|_| integrity("custody entry cannot be serialized"))?;
    unsigned
        .as_object_mut()
        .ok_or_else(|| integrity("custody entry is not an object"))?
        .remove("entry_digest");
    entry.entry_digest = canonical_sha256(&unsigned)
        .map_err(|_| integrity("custody entry is not canonical"))?;
    Ok(entry)
}

fn verify_manifest(
    manifest: &CustodyBatchManifest,
    identity: &EvidenceJournalIdentity,
    signing_key: &SigningKey,
    record_digests: &[String],
    custody_entry_digests: &[String],
    record_byte_count: u64,
    expected_previous_root: Option<&str>,
) -> Result<(), CellError> {
    if manifest.contract != BATCH_CONTRACT
        || manifest.version != JOURNAL_VERSION
        || manifest.environment_key != identity.environment_key
        || manifest.cell_key != identity.cell_key
        || manifest.cell_generation_key != identity.cell_generation_key
        || manifest.evidence_key_reference != identity.evidence_public_key_ref
        || manifest.signature_algorithm != "ed25519"
        || manifest.record_digests != record_digests
        || manifest.custody_entry_digests != custody_entry_digests
        || manifest.record_count != record_digests.len() as u64
        || manifest.byte_count != record_byte_count
        || manifest.previous_batch_root.as_deref() != expected_previous_root
        || manifest.first_custody_sequence == 0
        || manifest.last_custody_sequence < manifest.first_custody_sequence
        || manifest.last_custody_sequence - manifest.first_custody_sequence + 1
            != manifest.record_count
    {
        return Err(integrity("custody batch manifest authority is invalid"));
    }
    let unsigned = UnsignedBatchManifest {
        contract: manifest.contract.clone(),
        version: manifest.version.clone(),
        batch_key: manifest.batch_key.clone(),
        environment_key: manifest.environment_key.clone(),
        cell_key: manifest.cell_key.clone(),
        cell_generation_key: manifest.cell_generation_key.clone(),
        first_custody_sequence: manifest.first_custody_sequence,
        last_custody_sequence: manifest.last_custody_sequence,
        record_digests: manifest.record_digests.clone(),
        custody_entry_digests: manifest.custody_entry_digests.clone(),
        previous_batch_root: manifest.previous_batch_root.clone(),
        record_count: manifest.record_count,
        byte_count: manifest.byte_count,
        sealed_at_unix_ms: manifest.sealed_at_unix_ms,
        evidence_key_reference: manifest.evidence_key_reference.clone(),
        signature_algorithm: manifest.signature_algorithm.clone(),
    };
    let actual_root = canonical_sha256(
        &serde_json::to_value(unsigned)
            .map_err(|_| integrity("custody batch cannot be serialized"))?,
    )
    .map_err(|_| integrity("custody batch is not canonical"))?;
    if actual_root != manifest.batch_root_digest {
        return Err(integrity("custody batch root digest drifted"));
    }
    let expected_batch_key = format!(
        "evidence-batch.{}",
        digest_uuid(
            &canonical_sha256(
                &serde_json::to_value(UnsignedBatchManifest {
                    batch_key: "evidence-batch.00000000-0000-5000-8000-000000000000"
                        .to_owned(),
                    ..manifest_unsigned(manifest)
                })
                .map_err(|_| integrity("custody batch key cannot be serialized"))?,
            )
            .map_err(|_| integrity("custody batch key is not canonical"))?
        )?
    );
    if manifest.batch_key != expected_batch_key {
        return Err(integrity("custody batch key drifted"));
    }
    let signature_bytes = manifest
        .signature
        .strip_prefix("base64:")
        .and_then(|value| base64::engine::general_purpose::STANDARD.decode(value).ok())
        .and_then(|value| ed25519_dalek::Signature::from_slice(&value).ok())
        .ok_or_else(|| integrity("custody batch signature encoding is invalid"))?;
    let mut message = BATCH_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(manifest.batch_root_digest.as_bytes());
    signing_key
        .verifying_key()
        .verify(&message, &signature_bytes)
        .map_err(|_| integrity("custody batch signature verification failed"))
}

fn manifest_unsigned(manifest: &CustodyBatchManifest) -> UnsignedBatchManifest {
    UnsignedBatchManifest {
        contract: manifest.contract.clone(),
        version: manifest.version.clone(),
        batch_key: manifest.batch_key.clone(),
        environment_key: manifest.environment_key.clone(),
        cell_key: manifest.cell_key.clone(),
        cell_generation_key: manifest.cell_generation_key.clone(),
        first_custody_sequence: manifest.first_custody_sequence,
        last_custody_sequence: manifest.last_custody_sequence,
        record_digests: manifest.record_digests.clone(),
        custody_entry_digests: manifest.custody_entry_digests.clone(),
        previous_batch_root: manifest.previous_batch_root.clone(),
        record_count: manifest.record_count,
        byte_count: manifest.byte_count,
        sealed_at_unix_ms: manifest.sealed_at_unix_ms,
        evidence_key_reference: manifest.evidence_key_reference.clone(),
        signature_algorithm: manifest.signature_algorithm.clone(),
    }
}

fn sign_batch_root(signing_key: &SigningKey, root: &str) -> String {
    let mut message = BATCH_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(root.as_bytes());
    format!(
        "base64:{}",
        base64::engine::general_purpose::STANDARD
            .encode(signing_key.sign(&message).to_bytes())
    )
}

fn write_frame(file: &mut File, frame: &JournalFrame) -> Result<u64, CellError> {
    let bytes = encoded_frame(frame)?;
    let length = u32::try_from(bytes.len())
        .map_err(|_| integrity("journal frame length exceeds u32"))?;
    file.write_all(&length.to_be_bytes())
        .and_then(|()| file.write_all(&bytes))
        .map_err(|_| integrity("journal frame append failed"))?;
    Ok(u64::from(length) + 4)
}

fn encoded_frame(frame: &JournalFrame) -> Result<Vec<u8>, CellError> {
    let bytes = canonical_bytes(
        &serde_json::to_value(frame)
            .map_err(|_| integrity("journal frame cannot be serialized"))?,
    )
    .map_err(|_| integrity("journal frame is not canonical"))?;
    if bytes.is_empty() || bytes.len() > MAXIMUM_FRAME_BYTES {
        return Err(integrity("journal frame exceeds bounds"));
    }
    Ok(bytes)
}

fn encoded_frame_length(frame: &JournalFrame) -> Result<u64, CellError> {
    u64::try_from(encoded_frame(frame)?.len())
        .ok()
        .and_then(|length| length.checked_add(4))
        .ok_or_else(|| integrity("journal frame length exceeds u64"))
}

fn scan_frames(file: &mut File) -> Result<FrameScan, CellError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|_| integrity("journal segment cannot seek"))?;
    let mut frames = Vec::new();
    loop {
        let start = file
            .stream_position()
            .map_err(|_| integrity("journal position is unavailable"))?;
        let mut length = [0_u8; 4];
        let read = file
            .read(&mut length)
            .map_err(|_| integrity("journal frame length cannot be read"))?;
        if read == 0 {
            return Ok(FrameScan {
                frames,
                incomplete_at: None,
            });
        }
        if read != length.len() {
            return Ok(FrameScan {
                frames,
                incomplete_at: Some(start),
            });
        }
        let length = usize::try_from(u32::from_be_bytes(length))
            .map_err(|_| integrity("journal frame length is invalid"))?;
        if length == 0 || length > MAXIMUM_FRAME_BYTES {
            return Err(integrity("journal frame length exceeds bounds"));
        }
        let mut bytes = vec![0_u8; length];
        let mut offset = 0;
        while offset < length {
            let read = file
                .read(&mut bytes[offset..])
                .map_err(|_| integrity("journal frame cannot be read"))?;
            if read == 0 {
                return Ok(FrameScan {
                    frames,
                    incomplete_at: Some(start),
                });
            }
            offset += read;
        }
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|_| integrity("complete journal frame is invalid JSON"))?;
        if canonical_bytes(&value)
            .map_err(|_| integrity("journal frame cannot be canonicalized"))?
            != bytes
        {
            return Err(integrity("journal frame is not canonical JSON"));
        }
        let frame: JournalFrame = serde_json::from_value(value)
            .map_err(|_| integrity("journal frame contract is invalid"))?;
        frames.push(frame);
    }
}

fn validate_directory(fd: RawFd) -> Result<(), CellError> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return Err(integrity("journal directory descriptor is invalid"));
    }
    let stat = unsafe { stat.assume_init() };
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR
        || stat.st_uid != unsafe { libc::geteuid() }
        || stat.st_mode & 0o077 != 0
    {
        return Err(integrity(
            "journal directory must be owner-only and owned by the cell user",
        ));
    }
    Ok(())
}

fn validate_regular_file(file: &File, label: &str) -> Result<(), CellError> {
    let metadata = file
        .metadata()
        .map_err(|_| integrity(format!("{label} metadata is unavailable")))?;
    use std::os::unix::fs::MetadataExt;
    #[cfg(target_os = "linux")]
    let is_regular = metadata.mode() & libc::S_IFMT == libc::S_IFREG;
    #[cfg(not(target_os = "linux"))]
    let is_regular =
        metadata.mode() & u32::from(libc::S_IFMT) == u32::from(libc::S_IFREG);
    if !is_regular
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(integrity(format!(
            "{label} must be an owner-only regular file"
        )));
    }
    Ok(())
}

fn list_segments(directory: RawFd) -> Result<Vec<Segment>, CellError> {
    let scan_descriptor = open_directory_for_scan(directory)?;
    let stream = unsafe { libc::fdopendir(scan_descriptor) };
    if stream.is_null() {
        unsafe { libc::close(scan_descriptor) };
        return Err(integrity("journal directory cannot be scanned"));
    }
    let mut segments = Vec::new();
    loop {
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            break;
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }
            .to_str()
            .map_err(|_| integrity("journal directory contains a non-UTF-8 name"))?;
        if matches!(
            name,
            "." | ".."
                | LOCK_FILE
                | CLAIM_FILE
                | CLAIM_NEXT_FILE
                | ATTEMPT_FILE
                | ATTEMPT_NEXT_FILE
                | CHECKPOINT_FILE
                | CHECKPOINT_NEXT_FILE
        ) || parse_acknowledgement_name(name).is_some()
        {
            continue;
        }
        let Some((index, sealed)) = parse_segment_name(name) else {
            unsafe { libc::closedir(stream) };
            return Err(integrity("journal directory contains an unexpected entry"));
        };
        segments.push(Segment { index, sealed });
    }
    if unsafe { libc::closedir(stream) } != 0 {
        return Err(integrity("journal directory close failed"));
    }
    Ok(segments)
}

fn journal_resident_bytes(directory: RawFd) -> Result<u64, CellError> {
    let scan_descriptor = open_directory_for_scan(directory)?;
    let stream = unsafe { libc::fdopendir(scan_descriptor) };
    if stream.is_null() {
        unsafe { libc::close(scan_descriptor) };
        return Err(integrity("journal directory cannot be scanned"));
    }
    let mut total = 0_u64;
    loop {
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            break;
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe {
            libc::fstatat(
                directory,
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            unsafe { libc::closedir(stream) };
            return Err(integrity("journal entry metadata is unavailable"));
        }
        let stat = unsafe { stat.assume_init() };
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG
            || stat.st_uid != unsafe { libc::geteuid() }
            || stat.st_mode & 0o077 != 0
            || stat.st_size < 0
        {
            unsafe { libc::closedir(stream) };
            return Err(integrity("journal contains an unsafe resident entry"));
        }
        total = total
            .checked_add(stat.st_size as u64)
            .ok_or_else(|| integrity("journal resident byte count exhausted"))?;
    }
    if unsafe { libc::closedir(stream) } != 0 {
        return Err(integrity("journal directory close failed"));
    }
    Ok(total)
}

fn list_acknowledgement_indices(directory: RawFd) -> Result<Vec<u64>, CellError> {
    let scan_descriptor = open_directory_for_scan(directory)?;
    let stream = unsafe { libc::fdopendir(scan_descriptor) };
    if stream.is_null() {
        unsafe { libc::close(scan_descriptor) };
        return Err(integrity("journal directory cannot be scanned"));
    }
    let mut indices = Vec::new();
    loop {
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            break;
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }
            .to_str()
            .map_err(|_| integrity("journal directory contains a non-UTF-8 name"))?;
        if let Some(index) = parse_acknowledgement_name(name) {
            indices.push(index);
        }
    }
    if unsafe { libc::closedir(stream) } != 0 {
        return Err(integrity("journal directory close failed"));
    }
    indices.sort_unstable();
    Ok(indices)
}

fn open_directory_for_scan(directory: RawFd) -> Result<RawFd, CellError> {
    let current = c".";
    let descriptor = unsafe {
        libc::openat(
            directory,
            current.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if descriptor < 0 {
        return Err(integrity("journal directory cannot be opened for scanning"));
    }
    Ok(descriptor)
}

fn open_at(
    directory: RawFd,
    name: &str,
    flags: i32,
    mode: u32,
) -> Result<File, CellError> {
    let name =
        CString::new(name).map_err(|_| integrity("journal file name is invalid"))?;
    let descriptor = unsafe { libc::openat(directory, name.as_ptr(), flags, mode) };
    if descriptor < 0 {
        return Err(integrity("journal file cannot be opened"));
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

fn sidecar_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, CellError> {
    let bytes = canonical_bytes(
        &serde_json::to_value(value)
            .map_err(|_| integrity("journal sidecar cannot be serialized"))?,
    )
    .map_err(|_| integrity("journal sidecar is not canonical"))?;
    if bytes.is_empty() || bytes.len() as u64 > MAXIMUM_SIDECAR_BYTES {
        return Err(integrity("journal sidecar exceeds bounds"));
    }
    Ok(bytes)
}

fn write_sidecar_exclusive(
    directory: RawFd,
    name: &str,
    bytes: &[u8],
) -> Result<(), CellError> {
    write_bounded_file_exclusive(directory, name, bytes, MAXIMUM_SIDECAR_BYTES)
}

fn write_bounded_file_exclusive(
    directory: RawFd,
    name: &str,
    bytes: &[u8],
    maximum_bytes: u64,
) -> Result<(), CellError> {
    if bytes.is_empty() || bytes.len() as u64 > maximum_bytes {
        return Err(integrity("journal sidecar exceeds bounds"));
    }
    let mut file = open_at(
        directory,
        name,
        libc::O_WRONLY
            | libc::O_CREAT
            | libc::O_EXCL
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW,
        0o600,
    )?;
    validate_regular_file(&file, name)?;
    file.write_all(bytes)
        .map_err(|_| integrity("journal sidecar write failed"))?;
    sync_data(&file)?;
    sync_directory(directory)
}

fn replace_sidecar(
    directory: RawFd,
    next_name: &str,
    current_name: &str,
    bytes: &[u8],
) -> Result<(), CellError> {
    write_sidecar_exclusive(directory, next_name, bytes)?;
    rename_at(directory, next_name, current_name)?;
    sync_directory(directory)
}

fn read_sidecar<T: for<'de> Deserialize<'de>>(
    directory: RawFd,
    name: &str,
) -> Result<T, CellError> {
    let file = open_at(
        directory,
        name,
        libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        0,
    )?;
    validate_regular_file(&file, name)?;
    let mut bytes = Vec::new();
    file.take(MAXIMUM_SIDECAR_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| integrity("journal sidecar cannot be read"))?;
    if bytes.is_empty() || bytes.len() as u64 > MAXIMUM_SIDECAR_BYTES {
        return Err(integrity("journal sidecar exceeds bounds"));
    }
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| integrity("journal sidecar is invalid JSON"))?;
    if canonical_bytes(&value)
        .map_err(|_| integrity("journal sidecar cannot be canonicalized"))?
        != bytes
    {
        return Err(integrity("journal sidecar is not canonical JSON"));
    }
    serde_json::from_value(value)
        .map_err(|_| integrity("journal sidecar contract is invalid"))
}

fn validate_sidecar_file(directory: RawFd, name: &str) -> Result<(), CellError> {
    let file = open_at(
        directory,
        name,
        libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        0,
    )?;
    validate_regular_file(&file, name)
}

fn sidecar_exists(directory: RawFd, name: &str) -> Result<bool, CellError> {
    let name = CString::new(name).map_err(|_| integrity("journal name is invalid"))?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            directory,
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        return Ok(true);
    }
    if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
        Ok(false)
    } else {
        Err(integrity("journal sidecar metadata is unavailable"))
    }
}

fn unlink_at(
    directory: RawFd,
    name: &str,
    directory_entry: bool,
) -> Result<(), CellError> {
    let name = CString::new(name).map_err(|_| integrity("journal name is invalid"))?;
    let flags = if directory_entry {
        libc::AT_REMOVEDIR
    } else {
        0
    };
    if unsafe { libc::unlinkat(directory, name.as_ptr(), flags) } != 0 {
        return Err(integrity("journal sidecar cannot be removed"));
    }
    Ok(())
}

fn rename_at(directory: RawFd, from: &str, to: &str) -> Result<(), CellError> {
    let from = CString::new(from).map_err(|_| integrity("journal name is invalid"))?;
    let to = CString::new(to).map_err(|_| integrity("journal name is invalid"))?;
    if unsafe { libc::renameat(directory, from.as_ptr(), directory, to.as_ptr()) } != 0 {
        return Err(integrity("journal segment rename failed"));
    }
    Ok(())
}

fn sync_data(file: &File) -> Result<(), CellError> {
    #[cfg(target_os = "linux")]
    let result = unsafe { libc::fdatasync(file.as_raw_fd()) };
    #[cfg(not(target_os = "linux"))]
    let result = unsafe { libc::fsync(file.as_raw_fd()) };
    if result != 0 {
        return Err(integrity("journal data sync failed"));
    }
    Ok(())
}

fn sync_directory(directory: RawFd) -> Result<(), CellError> {
    if unsafe { libc::fsync(directory) } != 0 {
        return Err(integrity("journal directory sync failed"));
    }
    Ok(())
}

fn null_file() -> Result<File, CellError> {
    let name = CString::new("/dev/null").expect("fixed path contains no NUL");
    let descriptor = unsafe { libc::open(name.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if descriptor < 0 {
        return Err(integrity("journal placeholder descriptor is unavailable"));
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

fn segment_name(index: u64, state: &str) -> String {
    format!("segment-{index:020}.{state}")
}

fn acknowledgement_name(index: u64) -> String {
    format!("segment-{index:020}.ack")
}

fn parse_acknowledgement_name(name: &str) -> Option<u64> {
    let value = name.strip_prefix("segment-")?.strip_suffix(".ack")?;
    if value.len() != 20 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn parse_segment_name(name: &str) -> Option<(u64, bool)> {
    let value = name.strip_prefix("segment-")?;
    let (number, state) = value.rsplit_once('.')?;
    if number.len() != 20 || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((
        number.parse().ok()?,
        match state {
            "open" => false,
            "sealed" => true,
            _ => return None,
        },
    ))
}

fn digest_uuid(digest: &str) -> Result<String, CellError> {
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| integrity("digest cannot form an execution key"))?;
    let mut bytes = hex::decode(&hex[..32])
        .map_err(|_| integrity("digest cannot form an execution key"))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let encoded = hex::encode(bytes);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &encoded[0..8],
        &encoded[8..12],
        &encoded[12..16],
        &encoded[16..20],
        &encoded[20..32]
    ))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn derive_evidence_key(source: &Value) -> Result<String, CellError> {
    let digest = canonical_sha256(source)
        .map_err(|_| integrity("evidence identity source is not canonical"))?;
    Ok(format!("evidence.execution.{}", digest_uuid(&digest)?))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_execution_key(value: &str, namespace: &str) -> bool {
    let Some(uuid) = value.strip_prefix(&format!("{namespace}.")) else {
        return false;
    };
    let bytes = uuid.as_bytes();
    bytes.len() == 36
        && [8, 13, 18, 23].iter().all(|index| bytes[*index] == b'-')
        && bytes.iter().enumerate().all(|(index, byte)| {
            [8, 13, 18, 23].contains(&index)
                || byte.is_ascii_digit()
                || (b'a'..=b'f').contains(byte)
        })
        && (b'1'..=b'5').contains(&bytes[14])
        && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
}

fn now_unix_ms() -> Result<u64, CellError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| integrity("system time is outside journal bounds"))
}

fn integrity(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::EvidenceIntegrityFailed, message)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::os::fd::IntoRawFd;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use super::*;

    #[test]
    fn append_replay_seal_and_recover_are_deterministic() {
        let directory = TestDirectory::new("recover");
        let seed = [21_u8; 32];
        let identity = identity(seed);
        let candidate = candidate(1);
        let first_receipt;
        let root;
        {
            let mut journal = open(directory.path(), identity.clone(), seed).unwrap();
            first_receipt = journal.append(candidate.clone()).unwrap();
            assert_eq!(journal.append(candidate.clone()).unwrap(), first_receipt);
            let manifest = journal.seal().unwrap().unwrap();
            root = manifest.batch_root_digest;
            assert_eq!(manifest.first_custody_sequence, 1);
            assert_eq!(manifest.last_custody_sequence, 1);
        }
        let mut recovered = open(directory.path(), identity, seed).unwrap();
        assert_eq!(recovered.next_custody_sequence(), 2);
        assert_eq!(recovered.sealed_batches().len(), 1);
        assert_eq!(recovered.sealed_batches()[0].batch_root_digest, root);
        assert_eq!(recovered.append(candidate).unwrap(), first_receipt);
    }

    #[test]
    fn processing_internal_records_wait_for_eligible_evidence_across_restart() {
        let directory = TestDirectory::new("processing-internal");
        let seed = [20_u8; 32];
        let identity = identity(seed);
        {
            let mut journal = open(directory.path(), identity.clone(), seed).unwrap();
            journal
                .append_processing_internal(candidate(1), true)
                .unwrap();
            assert!(journal.seal().unwrap().is_none());
            assert!(journal.seal_if_due(u64::MAX).unwrap().is_none());
            assert!(journal.oldest_unacknowledged_batch().is_none());
        }

        let mut recovered = open(directory.path(), identity, seed).unwrap();
        assert!(recovered.seal_if_due(u64::MAX).unwrap().is_none());
        recovered.append(candidate(2)).unwrap();
        let manifest = recovered.seal().unwrap().unwrap();
        assert_eq!(manifest.record_count, 2);
        assert_eq!(manifest.first_custody_sequence, 1);
        assert_eq!(manifest.last_custody_sequence, 2);
    }

    #[test]
    fn recovery_truncates_only_an_incomplete_final_frame() {
        let directory = TestDirectory::new("partial");
        let seed = [22_u8; 32];
        let identity = identity(seed);
        {
            let mut journal = open(directory.path(), identity.clone(), seed).unwrap();
            journal.append(candidate(1)).unwrap();
        }
        let open_path = directory.path().join(segment_name(1, "open"));
        let valid_length = fs::metadata(&open_path).unwrap().len();
        OpenOptions::new()
            .append(true)
            .open(&open_path)
            .unwrap()
            .write_all(&100_u32.to_be_bytes())
            .unwrap();
        let recovered = open(directory.path(), identity, seed).unwrap();
        assert_eq!(recovered.next_custody_sequence(), 2);
        assert_eq!(fs::metadata(open_path).unwrap().len(), valid_length);
    }

    #[test]
    fn recovery_rejects_complete_corruption_and_key_drift() {
        let directory = TestDirectory::new("corruption");
        let seed = [23_u8; 32];
        let identity = identity(seed);
        {
            let mut journal = open(directory.path(), identity.clone(), seed).unwrap();
            journal.append(candidate(1)).unwrap();
        }
        let open_path = directory.path().join(segment_name(1, "open"));
        let mut bytes = fs::read(&open_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&open_path, bytes).unwrap();
        assert_eq!(
            open(directory.path(), identity.clone(), seed)
                .err()
                .unwrap()
                .code,
            CellFailureCode::EvidenceIntegrityFailed
        );
        assert_eq!(
            open(directory.path(), identity, [24_u8; 32])
                .err()
                .unwrap()
                .code,
            CellFailureCode::SignatureFailed
        );
    }

    #[test]
    fn claim_acknowledgement_and_restart_preserve_signed_replay_authority() {
        let directory = TestDirectory::new("claim-ack");
        let seed = [25_u8; 32];
        let identity = identity(seed);
        let candidate = candidate(1);
        let first_receipt;
        let claim;
        let commit;
        {
            let mut journal = open(directory.path(), identity.clone(), seed).unwrap();
            first_receipt = journal.append(candidate.clone()).unwrap();
            let manifest = journal.seal().unwrap().unwrap();
            claim = journal
                .claim_oldest("evidence-processor.local.1", 2_000_000, 60_000)
                .unwrap()
                .unwrap();
            let contents = journal.read_claim(&claim, 2_000_001).unwrap();
            assert_eq!(contents.manifest, manifest);
            assert_eq!(contents.entries.len(), 1);
            let renewed = journal.renew_claim(&claim, 2_000_100, 60_000).unwrap();
            commit = CustodyCommitReceipt::new(
                renewed.batch_key.clone(),
                renewed.batch_root_digest.clone(),
                "ledger-commit.local.0001".to_owned(),
                2_000_200,
            )
            .unwrap();
            journal
                .acknowledge_claim(&renewed, commit.clone(), 2_000_101)
                .unwrap();
            assert!(journal
                .claim_oldest("evidence-processor.local.1", 2_000_300, 60_000)
                .unwrap()
                .is_none());
            assert!(directory.path().join(segment_name(1, "sealed")).exists());
        }

        let mut recovered = open(directory.path(), identity, seed).unwrap();
        assert_eq!(
            recovered.acknowledged_receipt(&claim.batch_key),
            Some(&commit)
        );
        assert_eq!(recovered.append(candidate).unwrap(), first_receipt);
        assert!(recovered
            .claim_oldest("evidence-processor.local.1", 2_000_400, 60_000)
            .unwrap()
            .is_none());
        recovered
            .acknowledge_claim(&claim, commit.clone(), 2_000_401)
            .unwrap();
        let conflicting = CustodyCommitReceipt::new(
            commit.batch_key.clone(),
            commit.batch_root_digest.clone(),
            "ledger-commit.local.conflict".to_owned(),
            2_000_500,
        )
        .unwrap();
        assert_eq!(
            recovered
                .acknowledge_claim(&claim, conflicting, 2_000_401)
                .unwrap_err()
                .code,
            CellFailureCode::EvidenceIntegrityFailed
        );
    }

    #[test]
    fn compaction_publishes_predecessor_authority_before_deleting_the_prefix() {
        let directory = TestDirectory::new("compaction-recovery");
        let seed = [45_u8; 32];
        let journal_identity = identity(seed);
        let policy = single_record_policy();
        let first_candidate = candidate(1);
        let first_receipt;
        {
            let mut journal = open_with_policy(
                directory.path(),
                journal_identity.clone(),
                seed,
                policy,
            )
            .unwrap();
            first_receipt = journal.append(first_candidate.clone()).unwrap();
            acknowledge_oldest(&mut journal, 6_000_000);
            let checkpoint = journal.compact_acknowledged_prefix().unwrap().unwrap();
            assert_eq!(checkpoint.last_removed_segment_index, 1);
            assert_eq!(checkpoint.last_removed_custody_sequence, 1);
            assert_eq!(checkpoint.next_segment_index, 2);
            assert_eq!(checkpoint.next_custody_sequence, 2);
            assert_eq!(checkpoint.recent_replays.len(), 1);
            assert!(!directory.path().join(segment_name(1, "sealed")).exists());
            assert!(!directory.path().join(acknowledgement_name(1)).exists());
            assert!(directory.path().join(CHECKPOINT_FILE).exists());
            let checkpoint_bytes =
                fs::read(directory.path().join(CHECKPOINT_FILE)).unwrap();
            for forbidden in [
                b"\"execution\"".as_slice(),
                b"\"authority\"".as_slice(),
                b"\"commitments\"".as_slice(),
                b"\"reporting_source\"".as_slice(),
                b"callable_source".as_slice(),
                b"database_credential".as_slice(),
                b"SELECT ".as_slice(),
            ] {
                assert!(!checkpoint_bytes
                    .windows(forbidden.len())
                    .any(|window| window == forbidden));
            }
        }

        let mut recovered =
            open_with_policy(directory.path(), journal_identity, seed, policy).unwrap();
        assert_eq!(recovered.next_custody_sequence(), 2);
        assert_eq!(recovered.append(first_candidate).unwrap(), first_receipt);
        let second_receipt = recovered.append(candidate(2)).unwrap();
        assert_eq!(second_receipt.through_report_sequence, 2);
        assert!(directory.path().join(segment_name(2, "sealed")).exists());
    }

    #[test]
    fn recovery_completes_every_interrupted_post_checkpoint_deletion_boundary() {
        for interruption in [
            CompactionStep::CheckpointCommitted,
            CompactionStep::SegmentRemoved(1),
            CompactionStep::AcknowledgementRemoved(1),
            CompactionStep::DirectorySynced,
        ] {
            let directory = TestDirectory::new("compaction-interruption");
            let seed = [46_u8; 32];
            let journal_identity = identity(seed);
            let policy = single_record_policy();
            {
                let mut journal = open_with_policy(
                    directory.path(),
                    journal_identity.clone(),
                    seed,
                    policy,
                )
                .unwrap();
                journal.append(candidate(1)).unwrap();
                acknowledge_oldest(&mut journal, 6_100_000);
                let error = journal
                    .compact_acknowledged_prefix_with(|step| {
                        if step == interruption {
                            Err(CellError::new(
                                CellFailureCode::ProviderUnavailable,
                                "injected compaction interruption",
                            ))
                        } else {
                            Ok(())
                        }
                    })
                    .unwrap_err();
                assert_eq!(error.code, CellFailureCode::ProviderUnavailable);
            }

            let mut recovered =
                open_with_policy(directory.path(), journal_identity, seed, policy)
                    .unwrap();
            assert!(recovered.compaction_checkpoint().is_some());
            assert_eq!(recovered.next_custody_sequence(), 2);
            assert!(!directory.path().join(segment_name(1, "sealed")).exists());
            assert!(!directory.path().join(acknowledgement_name(1)).exists());
            assert_eq!(
                recovered
                    .append(candidate(2))
                    .unwrap()
                    .through_report_sequence,
                2
            );
        }
    }

    #[test]
    fn checkpoint_tampering_and_source_pressure_fail_closed_without_deletion() {
        let tampered_directory = TestDirectory::new("checkpoint-tamper");
        let seed = [47_u8; 32];
        let journal_identity = identity(seed);
        let policy = single_record_policy();
        {
            let mut journal = open_with_policy(
                tampered_directory.path(),
                journal_identity.clone(),
                seed,
                policy,
            )
            .unwrap();
            journal.append(candidate(1)).unwrap();
            acknowledge_oldest(&mut journal, 6_200_000);
            journal.compact_acknowledged_prefix().unwrap();
        }
        let checkpoint_path = tampered_directory.path().join(CHECKPOINT_FILE);
        let mut value: Value =
            serde_json::from_slice(&fs::read(&checkpoint_path).unwrap()).unwrap();
        value["next_custody_sequence"] = serde_json::json!(7);
        fs::write(&checkpoint_path, canonical_bytes(&value).unwrap()).unwrap();
        assert_eq!(
            open_with_policy(tampered_directory.path(), journal_identity, seed, policy,)
                .err()
                .unwrap()
                .code,
            CellFailureCode::EvidenceIntegrityFailed
        );

        let pressure_directory = TestDirectory::new("checkpoint-source-pressure");
        let seed = [48_u8; 32];
        let mut policy = single_record_policy();
        policy.maximum_checkpoint_sources = 1;
        let mut journal =
            open_with_policy(pressure_directory.path(), identity(seed), seed, policy)
                .unwrap();
        journal.append(candidate(1)).unwrap();
        acknowledge_oldest(&mut journal, 6_300_000);
        let mut second_source = candidate(2);
        second_source.source_key = "chamber.local.source.2".to_owned();
        second_source.source_sequence = Some(1);
        journal.append(second_source).unwrap();
        acknowledge_oldest(&mut journal, 6_300_100);
        assert_eq!(
            journal.compact_acknowledged_prefix().unwrap_err().code,
            CellFailureCode::CustodyCapacityExceeded
        );
        assert!(journal.compaction_checkpoint().is_none());
        assert!(pressure_directory
            .path()
            .join(segment_name(1, "sealed"))
            .exists());
        assert!(pressure_directory
            .path()
            .join(segment_name(2, "sealed"))
            .exists());
    }

    #[test]
    fn bounded_replay_uses_local_suffix_then_exact_historical_authority() {
        let directory = TestDirectory::new("bounded-historical-replay");
        let seed = [49_u8; 32];
        let journal_identity = identity(seed);
        let mut policy = single_record_policy();
        policy.maximum_recent_replays = 1;
        let first_receipt;
        {
            let mut journal = open_with_policy(
                directory.path(),
                journal_identity.clone(),
                seed,
                policy,
            )
            .unwrap();
            first_receipt = journal.append(candidate(1)).unwrap();
            acknowledge_oldest(&mut journal, 6_400_000);
            journal.compact_acknowledged_prefix().unwrap();
            journal.append(candidate(2)).unwrap();
            acknowledge_oldest(&mut journal, 6_400_100);
            let checkpoint = journal.compact_acknowledged_prefix().unwrap().unwrap();
            assert_eq!(checkpoint.checkpoint_generation, 2);
            assert_eq!(checkpoint.recent_replays.len(), 1);
            assert_eq!(checkpoint.recent_replays[0].custody_sequence, 2);
        }

        let calls = Arc::new(Mutex::new(Vec::new()));
        let lookup = RecordingHistoricalLookup {
            result: ReplayLookupMode::Equal(first_receipt.clone()),
            calls: Arc::clone(&calls),
        };
        let mut recovered = open_with_lookup(
            directory.path(),
            journal_identity,
            seed,
            policy,
            Box::new(lookup),
        )
        .unwrap();
        assert_eq!(
            recovered
                .append(candidate(2))
                .unwrap()
                .through_report_sequence,
            2
        );
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(recovered.append(candidate(1)).unwrap(), first_receipt);
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert_eq!(
            calls.lock().unwrap()[0].source_key,
            "chamber.local.source.1"
        );
        assert_eq!(
            recovered
                .append(candidate(3))
                .unwrap()
                .through_report_sequence,
            3
        );
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn historical_replay_absence_conflict_and_outage_are_closed_failures() {
        for (mode, code) in [
            (
                ReplayLookupMode::Absent,
                CellFailureCode::EvidenceIntegrityFailed,
            ),
            (
                ReplayLookupMode::Conflict,
                CellFailureCode::EvidenceIntegrityFailed,
            ),
            (
                ReplayLookupMode::Unavailable,
                CellFailureCode::ProviderUnavailable,
            ),
        ] {
            let directory = TestDirectory::new("historical-replay-failure");
            let seed = [50_u8; 32];
            let journal_identity = identity(seed);
            let mut policy = single_record_policy();
            policy.maximum_recent_replays = 1;
            {
                let mut journal = open_with_policy(
                    directory.path(),
                    journal_identity.clone(),
                    seed,
                    policy,
                )
                .unwrap();
                journal.append(candidate(1)).unwrap();
                acknowledge_oldest(&mut journal, 6_500_000);
                journal.compact_acknowledged_prefix().unwrap();
                journal.append(candidate(2)).unwrap();
                acknowledge_oldest(&mut journal, 6_500_100);
                journal.compact_acknowledged_prefix().unwrap();
            }
            let mut recovered = open_with_lookup(
                directory.path(),
                journal_identity,
                seed,
                policy,
                Box::new(RecordingHistoricalLookup {
                    result: mode,
                    calls: Arc::new(Mutex::new(Vec::new())),
                }),
            )
            .unwrap();
            assert_eq!(recovered.append(candidate(1)).unwrap_err().code, code);
        }
    }

    #[test]
    fn processing_attempt_chain_survives_unknown_commit_and_clears_on_receipt() {
        let directory = TestDirectory::new("processing-attempt-recovery");
        let seed = [38_u8; 32];
        let journal_identity = identity(seed);
        let claim;
        {
            let mut journal =
                open(directory.path(), journal_identity.clone(), seed).unwrap();
            journal.append(candidate(1)).unwrap();
            journal.seal().unwrap();
            claim = journal
                .claim_oldest("evidence-processor.local.1", 5_000_000, 60_000)
                .unwrap()
                .unwrap();
            let first = journal
                .record_processing_attempt(
                    &claim,
                    5_000_001,
                    "trace.processing.1",
                    &format!("sha256:{}", "4".repeat(64)),
                    "evidence_batch.append_started",
                    "started",
                    serde_json::Map::new(),
                )
                .unwrap();
            assert_eq!(first.attempt_sequence, 1);
        }
        {
            let mut journal =
                open(directory.path(), journal_identity.clone(), seed).unwrap();
            let attempts = journal.processing_attempts(&claim, 5_000_002).unwrap();
            assert_eq!(attempts.len(), 1);
            let second = journal
                .record_processing_attempt(
                    &claim,
                    5_000_003,
                    "trace.processing.1",
                    &format!("sha256:{}", "4".repeat(64)),
                    "evidence_batch.append_failed",
                    "unknown_commit_state",
                    serde_json::Map::from_iter([(
                        "commit_state".to_owned(),
                        serde_json::json!("unknown"),
                    )]),
                )
                .unwrap();
            assert_eq!(
                second.previous_attempt_digest,
                Some(attempts[0].attempt_digest.clone())
            );
        }
        let mut journal = open(directory.path(), journal_identity, seed).unwrap();
        assert_eq!(
            journal
                .processing_attempts(&claim, 5_000_004)
                .unwrap()
                .len(),
            2
        );
        let receipt = CustodyCommitReceipt::new(
            claim.batch_key.clone(),
            claim.batch_root_digest.clone(),
            "ledger-commit.processing.1".to_owned(),
            5_000_005,
        )
        .unwrap();
        journal
            .acknowledge_claim(&claim, receipt, 5_000_004)
            .unwrap();
        drop(journal);
        open(directory.path(), identity(seed), seed).unwrap();
        assert!(!directory.path().join(ATTEMPT_FILE).exists());
    }

    #[test]
    fn normal_high_water_preserves_terminal_reserve() {
        let directory = TestDirectory::new("capacity");
        let seed = [26_u8; 32];
        let policy = EvidenceJournalPolicy {
            maximum_records_per_segment: 512,
            maximum_segment_bytes: MAXIMUM_FRAME_BYTES as u64,
            maximum_segment_age_ms: 60_000,
            maximum_unacknowledged_batches: 64,
            maximum_journal_bytes: MINIMUM_TERMINAL_RESERVE_BYTES + 4_096,
            terminal_reserve_bytes: MINIMUM_TERMINAL_RESERVE_BYTES,
            maximum_claim_lease_ms: 60_000,
            maximum_recent_replays: 16,
            maximum_checkpoint_sources: 64,
        };
        let mut journal =
            open_with_policy(directory.path(), identity(seed), seed, policy).unwrap();
        let mut next = 1;
        loop {
            match journal.append(candidate(next)) {
                Ok(_) => next += 1,
                Err(error) => {
                    assert_eq!(error.code, CellFailureCode::CustodyCapacityExceeded);
                    break;
                }
            }
        }
        assert!(next > 1);
        journal.append_terminal(candidate(next)).unwrap();
        assert_eq!(journal.next_custody_sequence(), next + 1);
    }

    #[test]
    fn segment_age_and_unacknowledged_backlog_bound_normal_admission() {
        let directory = TestDirectory::new("rotation-bounds");
        let seed = [27_u8; 32];
        let policy = EvidenceJournalPolicy {
            maximum_unacknowledged_batches: 1,
            maximum_segment_age_ms: 1,
            ..EvidenceJournalPolicy::default()
        };
        let mut journal =
            open_with_policy(directory.path(), identity(seed), seed, policy).unwrap();
        journal.append(candidate(1)).unwrap();
        journal.open_created_at_unix_ms = 1;
        journal.append_terminal(candidate(2)).unwrap();
        assert_eq!(journal.sealed_batches().len(), 1);
        journal.policy.maximum_segment_age_ms = 60_000;
        assert_eq!(
            journal.append(candidate(3)).unwrap_err().code,
            CellFailureCode::CustodyCapacityExceeded
        );
        let claim = journal
            .claim_oldest("evidence-processor.local.1", 3_000_000, 1)
            .unwrap()
            .unwrap();
        let receipt = CustodyCommitReceipt::new(
            claim.batch_key.clone(),
            claim.batch_root_digest.clone(),
            "ledger-commit.local.0002".to_owned(),
            3_000_000,
        )
        .unwrap();
        journal
            .acknowledge_claim(&claim, receipt, 3_000_000)
            .unwrap();
        journal.append(candidate(3)).unwrap();
    }

    #[test]
    fn lock_symlink_and_unexpected_acknowledgement_fail_closed() {
        use std::os::unix::fs::symlink;

        let lock_directory = TestDirectory::new("lock");
        let seed = [28_u8; 32];
        let journal = open(lock_directory.path(), identity(seed), seed).unwrap();
        assert_eq!(
            open(lock_directory.path(), identity(seed), seed)
                .err()
                .unwrap()
                .code,
            CellFailureCode::EvidenceIntegrityFailed
        );
        drop(journal);

        let unsafe_directory = TestDirectory::new("unsafe-entry");
        symlink(
            "outside",
            unsafe_directory
                .path()
                .join("segment-00000000000000000001.open"),
        )
        .unwrap();
        assert_eq!(
            open(unsafe_directory.path(), identity(seed), seed)
                .err()
                .unwrap()
                .code,
            CellFailureCode::EvidenceIntegrityFailed
        );

        let ack_directory = TestDirectory::new("orphan-ack");
        let orphan = ack_directory.path().join(acknowledgement_name(99));
        fs::write(&orphan, b"{}").unwrap();
        fs::set_permissions(&orphan, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            open(ack_directory.path(), identity(seed), seed)
                .err()
                .unwrap()
                .code,
            CellFailureCode::EvidenceIntegrityFailed
        );
    }

    #[test]
    fn sealed_signature_and_acknowledgement_tampering_fail_recovery() {
        let signature_directory = TestDirectory::new("signature-tamper");
        let seed = [29_u8; 32];
        {
            let mut journal =
                open(signature_directory.path(), identity(seed), seed).unwrap();
            journal.append(candidate(1)).unwrap();
            journal.seal().unwrap();
        }
        let sealed = signature_directory.path().join(segment_name(1, "sealed"));
        let mut file = OpenOptions::new().read(true).open(&sealed).unwrap();
        let mut frames = scan_frames(&mut file).unwrap().frames;
        let JournalFrame::Manifest(manifest) = frames.last_mut().unwrap() else {
            panic!("sealed segment manifest exists");
        };
        manifest.signature = format!("base64:{}", "A".repeat(88));
        let mut file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&sealed)
            .unwrap();
        for frame in &frames {
            write_frame(&mut file, frame).unwrap();
        }
        file.sync_all().unwrap();
        assert_eq!(
            open(signature_directory.path(), identity(seed), seed)
                .err()
                .unwrap()
                .code,
            CellFailureCode::EvidenceIntegrityFailed
        );

        let ack_directory = TestDirectory::new("ack-tamper");
        {
            let mut journal = open(ack_directory.path(), identity(seed), seed).unwrap();
            journal.append(candidate(1)).unwrap();
            let manifest = journal.seal().unwrap().unwrap();
            let claim = journal
                .claim_oldest("evidence-processor.local.1", 4_000_000, 60_000)
                .unwrap()
                .unwrap();
            let receipt = CustodyCommitReceipt::new(
                manifest.batch_key,
                manifest.batch_root_digest,
                "ledger-commit.local.0003".to_owned(),
                4_000_001,
            )
            .unwrap();
            journal
                .acknowledge_claim(&claim, receipt, 4_000_001)
                .unwrap();
        }
        fs::write(ack_directory.path().join(acknowledgement_name(1)), b"{}").unwrap();
        assert_eq!(
            open(ack_directory.path(), identity(seed), seed)
                .err()
                .unwrap()
                .code,
            CellFailureCode::EvidenceIntegrityFailed
        );
    }

    fn open(
        path: &Path,
        identity: EvidenceJournalIdentity,
        seed: [u8; 32],
    ) -> Result<EvidenceJournal, CellError> {
        open_with_policy(path, identity, seed, EvidenceJournalPolicy::default())
    }

    fn open_with_policy(
        path: &Path,
        identity: EvidenceJournalIdentity,
        seed: [u8; 32],
        policy: EvidenceJournalPolicy,
    ) -> Result<EvidenceJournal, CellError> {
        let directory = File::open(path).unwrap();
        let owned = unsafe { OwnedFd::from_raw_fd(directory.into_raw_fd()) };
        EvidenceJournal::open(owned, identity, seed, policy)
    }

    fn open_with_lookup(
        path: &Path,
        identity: EvidenceJournalIdentity,
        seed: [u8; 32],
        policy: EvidenceJournalPolicy,
        lookup: Box<dyn HistoricalReplayLookup>,
    ) -> Result<EvidenceJournal, CellError> {
        let directory = File::open(path).unwrap();
        let owned = unsafe { OwnedFd::from_raw_fd(directory.into_raw_fd()) };
        EvidenceJournal::open_with_historical_replay(
            owned, identity, seed, policy, lookup,
        )
    }

    fn single_record_policy() -> EvidenceJournalPolicy {
        EvidenceJournalPolicy {
            maximum_records_per_segment: 1,
            ..EvidenceJournalPolicy::default()
        }
    }

    fn acknowledge_oldest(journal: &mut EvidenceJournal, now_unix_ms: u64) {
        let claim = journal
            .claim_oldest("evidence-processor.local.1", now_unix_ms, 60_000)
            .unwrap()
            .unwrap();
        let receipt = CustodyCommitReceipt::new(
            claim.batch_key.clone(),
            claim.batch_root_digest.clone(),
            format!("ledger-commit.local.{now_unix_ms}"),
            now_unix_ms + 1,
        )
        .unwrap();
        journal
            .acknowledge_claim(&claim, receipt, now_unix_ms + 1)
            .unwrap();
    }

    enum ReplayLookupMode {
        Equal(RuntimeCustodyReceipt),
        Absent,
        Conflict,
        Unavailable,
    }

    struct RecordingHistoricalLookup {
        result: ReplayLookupMode,
        calls: Arc<Mutex<Vec<HistoricalReplayRequest>>>,
    }

    impl HistoricalReplayLookup for RecordingHistoricalLookup {
        fn lookup(
            &mut self,
            request: &HistoricalReplayRequest,
        ) -> Result<HistoricalReplayResult, CellError> {
            self.calls.lock().unwrap().push(request.clone());
            match &self.result {
                ReplayLookupMode::Equal(receipt) => Ok(HistoricalReplayResult::Equal {
                    contract: HISTORICAL_REPLAY_RESULT_CONTRACT.to_owned(),
                    version: JOURNAL_VERSION.to_owned(),
                    custody_receipt: receipt.clone(),
                }),
                ReplayLookupMode::Absent => Ok(HistoricalReplayResult::Absent {
                    contract: HISTORICAL_REPLAY_RESULT_CONTRACT.to_owned(),
                    version: JOURNAL_VERSION.to_owned(),
                }),
                ReplayLookupMode::Conflict => Ok(HistoricalReplayResult::Conflict {
                    contract: HISTORICAL_REPLAY_RESULT_CONTRACT.to_owned(),
                    version: JOURNAL_VERSION.to_owned(),
                }),
                ReplayLookupMode::Unavailable => Err(CellError::new(
                    CellFailureCode::ProviderUnavailable,
                    "historical replay lookup is unavailable",
                )),
            }
        }
    }

    fn identity(seed: [u8; 32]) -> EvidenceJournalIdentity {
        let key = SigningKey::from_bytes(&seed);
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(key.verifying_key().as_bytes());
        EvidenceJournalIdentity {
            environment_key: "environment.local.primary".to_owned(),
            cell_key: "cell.local.source.1".to_owned(),
            cell_generation_key: "cell-generation.local.source.0001".to_owned(),
            evidence_public_key_ref: "keyref://cell/local/source/1/evidence".to_owned(),
            evidence_key_digest: format!("sha256:{}", hex::encode(Sha256::digest(spki))),
        }
    }

    fn candidate(sequence: u64) -> EvidenceRecordCandidate {
        EvidenceRecordCandidate {
            evidence_key: format!(
                "evidence.execution.00000000-0000-5000-8000-{sequence:012}"
            ),
            event_type: "task.started".to_owned(),
            observation_basis: "runtime_reported".to_owned(),
            observed_at_unix_ms: 1_000_000 + sequence,
            reporting_source: Some(serde_json::json!({
                "adapter_key": "cadenza.runtime.typescript@0.1.0",
                "runtime_image_digest": format!("sha256:{}", "a".repeat(64)),
                "runtime_language": "typescript"
            })),
            source_key: "chamber.local.source.1".to_owned(),
            chamber_key: Some("chamber.local.source.1".to_owned()),
            chamber_image_epoch: Some(1),
            source_sequence: Some(sequence),
            execution: serde_json::json!({
                "trace_key": "trace.00000000-0000-5000-8000-000000000001"
            }),
            causes: Vec::new(),
            authority: serde_json::json!({}),
            outcome: "started".to_owned(),
            commitments: serde_json::json!({}),
        }
    }

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "cadenza-evidence-journal-{label}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
