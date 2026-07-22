use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use cadenza_chamber::{
    canonical_bytes, CapabilityFacadeBroker, CapabilityFacadeInvocation, ChamberError,
    ChamberFailureCode, RuntimeImageManifest,
};
use postgres::{Client, NoTls};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    CellError, CellFailureCode, CustodyBatchClaim, CustodyBatchContents,
    CustodyCommitReceipt, EvidenceJournal, HistoricalReplayLookup,
    HistoricalReplayRequest, HistoricalReplayResult, ProcessingAttempt,
};

const LEDGER_APPEND_CONTRACT: &str = "cadenza.execution-evidence-ledger-append";
const CONTRACT_VERSION: &str = "0";
const LEDGER_APPEND_SQL: &str =
    "SELECT cadenza_execution.append_execution_evidence_batch($1::jsonb)";
const HISTORICAL_REPLAY_SQL: &str =
    "SELECT cadenza_execution.lookup_execution_evidence_replay($1::jsonb)";

#[derive(Debug, Clone, Serialize)]
struct LedgerAppendRequest {
    contract: String,
    version: String,
    manifest: crate::CustodyBatchManifest,
    manifest_canonical_base64: String,
    manifest_unsigned_canonical_base64: String,
    custody_entries: Vec<LedgerCustodyEntry>,
    processing_attempts: Vec<LedgerProcessingAttempt>,
}

#[derive(Debug, Clone, Serialize)]
struct LedgerCustodyEntry {
    record: crate::journal::ExecutionEvidenceRecord,
    record_canonical_base64: String,
    record_unsigned_canonical_base64: String,
    custody_entry: crate::CustodyEntryAuthority,
    custody_entry_canonical_base64: String,
    custody_entry_unsigned_canonical_base64: String,
    custody_receipt: cadenza_chamber::RuntimeCustodyReceipt,
    custody_receipt_unsigned_canonical_base64: String,
}

#[derive(Debug, Clone, Serialize)]
struct LedgerProcessingAttempt {
    attempt: ProcessingAttempt,
    attempt_canonical_base64: String,
    attempt_unsigned_canonical_base64: String,
}

pub trait ExecutionEvidenceLedger {
    fn append(&mut self, request: &Value) -> Result<CustodyCommitReceipt, CellError>;
}

pub struct PostgresExecutionEvidenceLedger {
    parameters: String,
    client: Option<Client>,
}

impl PostgresExecutionEvidenceLedger {
    pub fn new(parameters: &str) -> Self {
        Self {
            parameters: parameters.to_owned(),
            client: None,
        }
    }

    fn client(&mut self) -> Result<&mut Client, CellError> {
        if self.client.is_none() {
            self.client =
                Some(Client::connect(&self.parameters, NoTls).map_err(|_| {
                    CellError::new(
                        CellFailureCode::ProviderUnavailable,
                        "execution evidence ledger connection is unavailable",
                    )
                })?);
        }
        self.client.as_mut().ok_or_else(|| {
            CellError::new(
                CellFailureCode::ProviderUnavailable,
                "execution evidence ledger connection is unavailable",
            )
        })
    }
}

impl ExecutionEvidenceLedger for PostgresExecutionEvidenceLedger {
    fn append(&mut self, request: &Value) -> Result<CustodyCommitReceipt, CellError> {
        let query = self.client()?.query_one(LEDGER_APPEND_SQL, &[request]);
        let row = match query {
            Ok(row) => row,
            Err(error) => {
                let error = ledger_append_error(error);
                if error.code == CellFailureCode::ProviderUnavailable {
                    self.client = None;
                }
                return Err(error);
            }
        };
        let receipt_value: Value = row
            .try_get(0)
            .map_err(|_| integrity("execution evidence ledger receipt is invalid"))?;
        let receipt: CustodyCommitReceipt = serde_json::from_value(receipt_value)
            .map_err(|_| integrity("execution evidence ledger receipt is invalid"))?;
        let verified = CustodyCommitReceipt::new(
            receipt.batch_key.clone(),
            receipt.batch_root_digest.clone(),
            receipt.ledger_commit_key.clone(),
            receipt.committed_at_unix_ms,
        )?;
        if verified != receipt {
            return Err(integrity(
                "execution evidence ledger receipt digest drifted",
            ));
        }
        Ok(receipt)
    }
}

impl HistoricalReplayLookup for PostgresExecutionEvidenceLedger {
    fn lookup(
        &mut self,
        request: &HistoricalReplayRequest,
    ) -> Result<HistoricalReplayResult, CellError> {
        let request = serde_json::to_value(request)
            .map_err(|_| invalid("historical replay request cannot be serialized"))?;
        let query = self.client()?.query_one(HISTORICAL_REPLAY_SQL, &[&request]);
        let row = match query {
            Ok(row) => row,
            Err(error) => {
                let error = ledger_append_error(error);
                if error.code == CellFailureCode::ProviderUnavailable {
                    self.client = None;
                }
                return Err(error);
            }
        };
        let result: Value = row
            .try_get(0)
            .map_err(|_| integrity("historical replay result is invalid"))?;
        serde_json::from_value(result)
            .map_err(|_| integrity("historical replay result is invalid"))
    }
}

pub struct ExecutionEvidenceCapabilityProvider<L> {
    journal: Arc<Mutex<EvidenceJournal>>,
    ledger: L,
    image: RuntimeImageManifest,
}

impl<L> ExecutionEvidenceCapabilityProvider<L> {
    pub fn new(
        journal: Arc<Mutex<EvidenceJournal>>,
        ledger: L,
        image: RuntimeImageManifest,
    ) -> Self {
        Self {
            journal,
            ledger,
            image,
        }
    }

    fn validate_invocation(
        &self,
        invocation: &CapabilityFacadeInvocation,
    ) -> Result<(), ChamberError> {
        let descriptor =
            self.image
                .runtime_support
                .capability_facades
                .iter()
                .find(|descriptor| {
                    descriptor.generated_task_key == invocation.generated_task_key
                });
        let mount = self.image.capabilities.iter().find(|mount| {
            mount.capability_key == invocation.capability_key
                && mount.mode == invocation.capability_mode
                && mount.mount_ref == invocation.capability_mount_ref
        });
        if invocation.environment_key != self.image.chamber.environment_key
            || invocation.cell_key != self.image.chamber.cell_key
            || invocation.cell_generation_key != self.image.chamber.cell_generation_key
            || invocation.chamber_key != self.image.chamber.chamber_key
            || invocation.image_digest != self.image.image_digest
            || invocation.image_epoch != self.image.chamber.image_epoch
            || invocation.source_slice_key != self.image.source_slice_key
            || invocation.deadline_unix_ms <= now_unix_ms().unwrap_or(u64::MAX)
            || !invocation.payload.is_object()
            || descriptor.is_none_or(|descriptor| {
                descriptor.intent_name != invocation.intent_name
                    || descriptor.capability_key != invocation.capability_key
                    || descriptor.mode != invocation.capability_mode
                    || descriptor.operation != invocation.operation
                    || descriptor.maximum_result_bytes != invocation.maximum_result_bytes
            })
            || mount.is_none()
        {
            return Err(denied(
                "capability invocation differs from active image authority",
            ));
        }
        Ok(())
    }
}

impl<L: ExecutionEvidenceLedger> CapabilityFacadeBroker
    for ExecutionEvidenceCapabilityProvider<L>
{
    fn invoke(
        &mut self,
        invocation: &CapabilityFacadeInvocation,
    ) -> Result<Value, ChamberError> {
        self.validate_invocation(invocation)?;
        let result = match invocation.operation.as_str() {
            "claim_batch" => self.claim_batch(invocation),
            "renew_claim" => self.renew_claim(invocation),
            "release_claim" => self.release_claim(invocation),
            "append_batch" => self.append_batch(invocation),
            "acknowledge_batch" => self.acknowledge_batch(invocation),
            _ => Err(invalid("capability facade operation is not implemented")),
        };
        result.map_err(provider_error)
    }
}

impl<L: ExecutionEvidenceLedger> ExecutionEvidenceCapabilityProvider<L> {
    fn claim_batch(
        &mut self,
        invocation: &CapabilityFacadeInvocation,
    ) -> Result<Value, CellError> {
        let request: ClaimBatchRequest = parse_payload(&invocation.payload)?;
        let now = now_unix_ms()?;
        let mut journal = self.journal()?;
        let announced = journal.oldest_unacknowledged_batch();
        let Some(announced) = announced else {
            return Ok(serde_json::json!({ "claim": null }));
        };
        if announced.batch_key != request.batch_key
            || announced.batch_root_digest != request.batch_root_digest
            || announced.cell_generation_key != request.cell_generation_key
            || announced.record_count != request.record_count
            || announced.byte_count != request.byte_count
        {
            return Err(integrity(
                "execution evidence claim differs from the announced oldest batch",
            ));
        }
        let Some(claim) =
            journal.claim_oldest(&request.claimant_key, now, request.lease_ms)?
        else {
            return Ok(serde_json::json!({ "claim": null }));
        };
        journal.record_processing_attempt(
            &claim,
            now,
            &request.processing_trace_key,
            &invocation.image_digest,
            "evidence_batch.accepted",
            "accepted",
            Map::new(),
        )?;
        Ok(serde_json::json!({ "claim": claim }))
    }

    fn renew_claim(
        &mut self,
        invocation: &CapabilityFacadeInvocation,
    ) -> Result<Value, CellError> {
        let request: RenewClaimRequest = parse_payload(&invocation.payload)?;
        let now = now_unix_ms()?;
        let mut journal = self.journal()?;
        let claim = journal.renew_claim(&request.claim, now, request.lease_ms)?;
        journal.record_processing_attempt(
            &claim,
            now,
            &request.processing_trace_key,
            &invocation.image_digest,
            "evidence_batch.claim_renewed",
            "renewed",
            Map::new(),
        )?;
        Ok(serde_json::json!({ "claim": claim }))
    }

    fn release_claim(
        &mut self,
        invocation: &CapabilityFacadeInvocation,
    ) -> Result<Value, CellError> {
        let request: ClaimActionRequest = parse_payload(&invocation.payload)?;
        let now = now_unix_ms()?;
        let mut journal = self.journal()?;
        journal.record_processing_attempt(
            &request.claim,
            now,
            &request.processing_trace_key,
            &invocation.image_digest,
            "evidence_batch.claim_released",
            "released",
            Map::new(),
        )?;
        journal.release_claim(&request.claim, now)?;
        Ok(serde_json::json!({ "released": true }))
    }

    fn append_batch(
        &mut self,
        invocation: &CapabilityFacadeInvocation,
    ) -> Result<Value, CellError> {
        let request: ClaimActionRequest = parse_payload(&invocation.payload)?;
        let now = now_unix_ms()?;
        let append = {
            let mut journal = self.journal()?;
            journal.record_processing_attempt(
                &request.claim,
                now,
                &request.processing_trace_key,
                &invocation.image_digest,
                "evidence_batch.append_started",
                "started",
                Map::new(),
            )?;
            let contents = journal.read_claim(&request.claim, now)?;
            let attempts = journal.processing_attempts(&request.claim, now)?;
            build_append_request(contents, attempts)?
        };
        let append_value = serde_json::to_value(append)
            .map_err(|_| invalid("ledger append request cannot be serialized"))?;
        let ledger_result = self.ledger.append(&append_value).and_then(|receipt| {
            verify_exact_receipt(&request.claim, &receipt)?;
            Ok(receipt)
        });
        match ledger_result {
            Ok(receipt) => Ok(serde_json::json!({ "receipt": receipt })),
            Err(error) => {
                let mut details = Map::new();
                details.insert(
                    "commit_state".to_owned(),
                    Value::String("unknown".to_owned()),
                );
                details.insert(
                    "failure_code".to_owned(),
                    Value::String(format!("{:?}", error.code)),
                );
                self.journal()?.record_processing_attempt(
                    &request.claim,
                    now_unix_ms()?,
                    &request.processing_trace_key,
                    &invocation.image_digest,
                    "evidence_batch.append_failed",
                    "unknown_commit_state",
                    details,
                )?;
                Err(error)
            }
        }
    }

    fn acknowledge_batch(
        &mut self,
        invocation: &CapabilityFacadeInvocation,
    ) -> Result<Value, CellError> {
        let request: AcknowledgeBatchRequest = parse_payload(&invocation.payload)?;
        let mut journal = self.journal()?;
        journal.acknowledge_claim(&request.claim, request.receipt, now_unix_ms()?)?;
        journal.compact_acknowledged_prefix()?;
        Ok(serde_json::json!({ "acknowledged": true }))
    }

    fn journal(&self) -> Result<std::sync::MutexGuard<'_, EvidenceJournal>, CellError> {
        self.journal.lock().map_err(|_| {
            CellError::new(
                CellFailureCode::ProviderUnavailable,
                "execution evidence journal provider is unavailable",
            )
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimBatchRequest {
    claimant_key: String,
    lease_ms: u64,
    processing_trace_key: String,
    batch_key: String,
    batch_root_digest: String,
    cell_generation_key: String,
    record_count: u64,
    byte_count: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenewClaimRequest {
    claim: CustodyBatchClaim,
    lease_ms: u64,
    processing_trace_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimActionRequest {
    claim: CustodyBatchClaim,
    processing_trace_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcknowledgeBatchRequest {
    claim: CustodyBatchClaim,
    receipt: CustodyCommitReceipt,
}

fn build_append_request(
    contents: CustodyBatchContents,
    attempts: Vec<ProcessingAttempt>,
) -> Result<LedgerAppendRequest, CellError> {
    let manifest_value = serde_json::to_value(&contents.manifest)
        .map_err(|_| invalid("custody manifest cannot be serialized"))?;
    let manifest_unsigned =
        without(&manifest_value, &["batch_root_digest", "signature"])?;
    let custody_entries = contents
        .entries
        .into_iter()
        .map(|entry| {
            let record = serde_json::to_value(&entry.record)
                .map_err(|_| invalid("evidence record cannot be serialized"))?;
            let custody_entry = serde_json::to_value(&entry.custody_entry)
                .map_err(|_| invalid("custody entry cannot be serialized"))?;
            let receipt = serde_json::to_value(&entry.custody_receipt)
                .map_err(|_| invalid("custody receipt cannot be serialized"))?;
            Ok(LedgerCustodyEntry {
                record: entry.record,
                record_canonical_base64: canonical_base64(&record)?,
                record_unsigned_canonical_base64: canonical_base64(&without(
                    &record,
                    &["evidence_digest"],
                )?)?,
                custody_entry: entry.custody_entry,
                custody_entry_canonical_base64: canonical_base64(&custody_entry)?,
                custody_entry_unsigned_canonical_base64: canonical_base64(&without(
                    &custody_entry,
                    &["entry_digest"],
                )?)?,
                custody_receipt: entry.custody_receipt,
                custody_receipt_unsigned_canonical_base64: canonical_base64(&without(
                    &receipt,
                    &["receipt_digest"],
                )?)?,
            })
        })
        .collect::<Result<Vec<_>, CellError>>()?;
    let processing_attempts = attempts
        .into_iter()
        .map(|attempt| {
            let value = serde_json::to_value(&attempt)
                .map_err(|_| invalid("processing attempt cannot be serialized"))?;
            Ok(LedgerProcessingAttempt {
                attempt,
                attempt_canonical_base64: canonical_base64(&value)?,
                attempt_unsigned_canonical_base64: canonical_base64(&without(
                    &value,
                    &["attempt_digest"],
                )?)?,
            })
        })
        .collect::<Result<Vec<_>, CellError>>()?;
    Ok(LedgerAppendRequest {
        contract: LEDGER_APPEND_CONTRACT.to_owned(),
        version: CONTRACT_VERSION.to_owned(),
        manifest: contents.manifest,
        manifest_canonical_base64: canonical_base64(&manifest_value)?,
        manifest_unsigned_canonical_base64: canonical_base64(&manifest_unsigned)?,
        custody_entries,
        processing_attempts,
    })
}

fn canonical_base64(value: &Value) -> Result<String, CellError> {
    let bytes = canonical_bytes(value)
        .map_err(|_| invalid("ledger append commitment is not canonical"))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

fn without(value: &Value, fields: &[&str]) -> Result<Value, CellError> {
    let mut value = value.clone();
    let object = value
        .as_object_mut()
        .ok_or_else(|| invalid("ledger append commitment is not an object"))?;
    for field in fields {
        if object.remove(*field).is_none() {
            return Err(invalid("ledger append commitment omitted a digest field"));
        }
    }
    Ok(value)
}

fn parse_payload<T: for<'de> Deserialize<'de>>(value: &Value) -> Result<T, CellError> {
    serde_json::from_value(value.clone())
        .map_err(|_| invalid("capability facade payload is invalid"))
}

fn now_unix_ms() -> Result<u64, CellError> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("system clock is before Unix epoch"))?
        .as_millis();
    u64::try_from(millis).map_err(|_| invalid("system clock exceeds u64 milliseconds"))
}

fn invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::PlanInvalid, message)
}

fn integrity(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::EvidenceIntegrityFailed, message)
}

fn ledger_append_error(error: postgres::Error) -> CellError {
    let retryable = error.as_db_error().is_none()
        || error.code().is_some_and(|code| {
            code.code().starts_with("08")
                || matches!(
                    code.code(),
                    "40001" | "40P01" | "57014" | "57P01" | "57P02" | "57P03"
                )
        });
    if retryable {
        CellError::new(
            CellFailureCode::ProviderUnavailable,
            "execution evidence ledger append has unknown commit state",
        )
    } else {
        integrity("execution evidence ledger rejected append authority")
    }
}

fn denied(message: impl Into<String>) -> ChamberError {
    ChamberError::new(ChamberFailureCode::CapabilityDenied, message)
}

fn provider_error(error: CellError) -> ChamberError {
    ChamberError::new(
        match error.code {
            CellFailureCode::ProviderUnavailable => ChamberFailureCode::HostUnavailable,
            CellFailureCode::EvidenceIntegrityFailed => {
                ChamberFailureCode::EvidenceIntegrityFailed
            }
            _ => ChamberFailureCode::AdapterProtocolInvalid,
        },
        error.message,
    )
}

fn verify_exact_receipt(
    claim: &CustodyBatchClaim,
    receipt: &CustodyCommitReceipt,
) -> Result<(), CellError> {
    let verified = CustodyCommitReceipt::new(
        receipt.batch_key.clone(),
        receipt.batch_root_digest.clone(),
        receipt.ledger_commit_key.clone(),
        receipt.committed_at_unix_ms,
    )?;
    if verified != *receipt
        || receipt.batch_key != claim.batch_key
        || receipt.batch_root_digest != claim.batch_root_digest
    {
        return Err(integrity(
            "execution evidence ledger receipt differs from custody claim",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
    use std::path::{Path, PathBuf};

    use cadenza_chamber::{
        ActivationAuthorityProofKind, ArtifactReference, CapabilityFacadeDescriptor,
        CapabilityMount, ChamberIdentity, ChamberLane, ExecutionEvidencePolicy,
        MaterializationPlan, RuntimeComponentDigests, RuntimeRequirement, RuntimeSlice,
        RuntimeSupportManifest,
    };
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{
        EvidenceJournalIdentity, EvidenceJournalPolicy, EvidenceRecordCandidate,
    };

    #[test]
    fn provider_rejects_method_capability_image_slice_and_descriptor_drift() {
        let directory = TestDirectory::new("facade-drift");
        let image = image();
        let journal = Arc::new(Mutex::new(open_journal(directory.path(), [41; 32])));
        let mut provider = ExecutionEvidenceCapabilityProvider::new(
            journal,
            FakeLedger::new(FakeMode::Valid),
            image.clone(),
        );
        let base = invocation(&image, "append_batch", serde_json::json!({}));
        let mut variants = Vec::new();
        let mut drift = base.clone();
        drift.operation = "arbitrary_sql".to_owned();
        variants.push(drift);
        let mut drift = base.clone();
        drift.capability_key = "authority_access".to_owned();
        variants.push(drift);
        let mut drift = base.clone();
        drift.image_digest = format!("sha256:{}", "b".repeat(64));
        variants.push(drift);
        let mut drift = base.clone();
        drift.source_slice_key = "slice.hostile".to_owned();
        variants.push(drift);
        let mut drift = base.clone();
        drift.generated_task_key = "task.internal.hostile".to_owned();
        variants.push(drift);
        let mut drift = base;
        drift.intent_name = "hostile-intent".to_owned();
        variants.push(drift);

        for drift in variants {
            let error = provider.invoke(&drift).unwrap_err();
            assert_eq!(error.code, ChamberFailureCode::CapabilityDenied);
        }
        assert!(provider.ledger.requests.is_empty());
    }

    #[test]
    fn unknown_commit_is_retryable_and_requires_an_exact_receipt() {
        let directory = TestDirectory::new("unknown-commit");
        let image = image();
        let journal = Arc::new(Mutex::new(open_journal(directory.path(), [42; 32])));
        {
            let mut journal = journal.lock().unwrap();
            journal.append(candidate(1)).unwrap();
            journal.seal().unwrap();
        }
        let announced = journal.lock().unwrap().sealed_batches()[0].clone();
        let mut provider = ExecutionEvidenceCapabilityProvider::new(
            Arc::clone(&journal),
            FakeLedger::new(FakeMode::Unavailable),
            image.clone(),
        );
        let hostile_claim = provider
            .invoke(&invocation(
                &image,
                "claim_batch",
                serde_json::json!({
                    "claimant_key": "evidence-processor.local.1",
                    "lease_ms": 60_000,
                    "processing_trace_key": "trace.processing.local.1",
                    "batch_key": "evidence-batch.00000000-0000-5000-8000-000000000001",
                    "batch_root_digest": announced.batch_root_digest.clone(),
                    "cell_generation_key": announced.cell_generation_key.clone(),
                    "record_count": announced.record_count,
                    "byte_count": announced.byte_count
                }),
            ))
            .unwrap_err();
        assert_eq!(
            hostile_claim.code,
            ChamberFailureCode::EvidenceIntegrityFailed
        );
        let claim_result = provider
            .invoke(&invocation(
                &image,
                "claim_batch",
                serde_json::json!({
                    "claimant_key": "evidence-processor.local.1",
                    "lease_ms": 60_000,
                    "processing_trace_key": "trace.processing.local.1",
                    "batch_key": announced.batch_key,
                    "batch_root_digest": announced.batch_root_digest,
                    "cell_generation_key": announced.cell_generation_key,
                    "record_count": announced.record_count,
                    "byte_count": announced.byte_count
                }),
            ))
            .unwrap();
        let claim: CustodyBatchClaim =
            serde_json::from_value(claim_result["claim"].clone()).unwrap();
        let append = invocation(
            &image,
            "append_batch",
            serde_json::json!({
                "claim": claim,
                "processing_trace_key": "trace.processing.local.1"
            }),
        );
        let error = provider.invoke(&append).unwrap_err();
        assert_eq!(error.code, ChamberFailureCode::HostUnavailable);
        assert_eq!(
            journal
                .lock()
                .unwrap()
                .processing_attempts(&claim, now_unix_ms().unwrap())
                .unwrap()
                .len(),
            3
        );

        provider.ledger.mode = FakeMode::DriftedReceipt;
        let error = provider.invoke(&append).unwrap_err();
        assert_eq!(error.code, ChamberFailureCode::EvidenceIntegrityFailed);
        assert_eq!(provider.ledger.requests.len(), 2);

        provider.ledger.mode = FakeMode::Valid;
        let result = provider.invoke(&append).unwrap();
        assert_eq!(
            provider
                .ledger
                .requests
                .iter()
                .map(|request| request["processing_attempts"].as_array().unwrap().len())
                .collect::<Vec<_>>(),
            vec![2, 4, 6]
        );
        let receipt: CustodyCommitReceipt =
            serde_json::from_value(result["receipt"].clone()).unwrap();
        provider
            .invoke(&invocation(
                &image,
                "acknowledge_batch",
                serde_json::json!({ "claim": claim, "receipt": receipt }),
            ))
            .unwrap();
        assert!(!directory.path().join("batch.attempts").exists());
    }

    #[test]
    fn postgres_provider_has_only_literal_sql_surfaces() {
        assert_eq!(
            LEDGER_APPEND_SQL,
            "SELECT cadenza_execution.append_execution_evidence_batch($1::jsonb)"
        );
        assert_eq!(
            HISTORICAL_REPLAY_SQL,
            "SELECT cadenza_execution.lookup_execution_evidence_replay($1::jsonb)"
        );
        assert!(!LEDGER_APPEND_SQL.contains(';'));
        assert!(!HISTORICAL_REPLAY_SQL.contains(';'));
    }

    #[test]
    fn postgres_provider_is_lazy_and_classifies_connection_outage() {
        let mut ledger = PostgresExecutionEvidenceLedger::new(
            "host=127.0.0.1 port=1 user=cadenza connect_timeout=1",
        );
        assert_eq!(
            ledger.append(&serde_json::json!({})).unwrap_err().code,
            CellFailureCode::ProviderUnavailable
        );
        let replay = HistoricalReplayRequest {
            contract: "cadenza.execution-evidence-historical-replay-request".to_owned(),
            version: "0".to_owned(),
            environment_key: "environment.local.primary".to_owned(),
            cell_key: "cell.local.source.1".to_owned(),
            cell_generation_key: "cell-generation.local.source.0001".to_owned(),
            source_key: "chamber.local.source.1".to_owned(),
            evidence_key: "evidence.execution.00000000-0000-5000-8000-000000000001"
                .to_owned(),
            capture_digest: format!("sha256:{}", "a".repeat(64)),
        };
        assert_eq!(
            ledger.lookup(&replay).unwrap_err().code,
            CellFailureCode::ProviderUnavailable
        );
    }

    #[derive(Clone, Copy)]
    enum FakeMode {
        Valid,
        Unavailable,
        DriftedReceipt,
    }

    struct FakeLedger {
        mode: FakeMode,
        requests: Vec<Value>,
    }

    impl FakeLedger {
        fn new(mode: FakeMode) -> Self {
            Self {
                mode,
                requests: Vec::new(),
            }
        }
    }

    impl ExecutionEvidenceLedger for FakeLedger {
        fn append(&mut self, request: &Value) -> Result<CustodyCommitReceipt, CellError> {
            self.requests.push(request.clone());
            if matches!(self.mode, FakeMode::Unavailable) {
                return Err(CellError::new(
                    CellFailureCode::ProviderUnavailable,
                    "unknown commit state",
                ));
            }
            let manifest = &request["manifest"];
            let batch_key = manifest["batch_key"].as_str().unwrap().to_owned();
            let batch_root_digest = if matches!(self.mode, FakeMode::DriftedReceipt) {
                format!("sha256:{}", "f".repeat(64))
            } else {
                manifest["batch_root_digest"].as_str().unwrap().to_owned()
            };
            CustodyCommitReceipt::new(
                batch_key,
                batch_root_digest,
                "ledger-commit.test.0001".to_owned(),
                now_unix_ms()?,
            )
        }
    }

    fn image() -> RuntimeImageManifest {
        let digest = format!("sha256:{}", "a".repeat(64));
        let facades = [
            ("claim_batch", "execution_evidence"),
            ("renew_claim", "execution_evidence"),
            ("release_claim", "execution_evidence"),
            ("append_batch", "execution_evidence_ledger"),
            ("acknowledge_batch", "execution_evidence"),
        ]
        .into_iter()
        .map(|(operation, capability_key)| CapabilityFacadeDescriptor {
            generated_task_key: format!(
                "task.internal.execution-evidence-{}",
                operation.replace('_', "-")
            ),
            intent_name: operation.replace('_', "-"),
            capability_key: capability_key.to_owned(),
            mode: "use".to_owned(),
            operation: operation.to_owned(),
            maximum_result_bytes: 1_048_576,
        })
        .collect();
        RuntimeImageManifest {
            contract: "cadenza.runtime-image".to_owned(),
            version: "0".to_owned(),
            chamber: ChamberIdentity {
                chamber_key: "chamber.evidence.processor.1".to_owned(),
                cell_key: "cell.local.source.1".to_owned(),
                cell_generation_key: "cell-generation.local.source.0001".to_owned(),
                environment_key: "environment.local.primary".to_owned(),
                lane: ChamberLane::MetaSupport,
                image_revision: 1,
                image_epoch: 1,
                authority_revision: 1,
                projection_revision: 1,
            },
            authority_proof_kind:
                ActivationAuthorityProofKind::OperationalActivationGrant,
            authority_proof_key: "grant.evidence.processor.1".to_owned(),
            authority_proof_digest: digest.clone(),
            authority_evidence_chain_digest: None,
            source_authority_revision: 1,
            source_slice_key: "slice.execution-evidence-processor.v0".to_owned(),
            source_slice_object_key: "slice.execution-evidence-processor".to_owned(),
            source_slice_version_key: "version.slice.execution-evidence-processor.1"
                .to_owned(),
            trust_profile: "meta".to_owned(),
            runtime: RuntimeRequirement {
                runtime_id: "cadenza.runtime.typescript".to_owned(),
                language_id: "typescript".to_owned(),
                adapter_version: "0.1.0".to_owned(),
                isolation: "chamber_process".to_owned(),
                execution_evidence_policy: ExecutionEvidencePolicy {
                    profile: "boundary".to_owned(),
                    processing_eligible: false,
                },
            },
            runtime_components: RuntimeComponentDigests {
                chamber_artifact_digest: digest.clone(),
                node_artifact_digest: digest.clone(),
                core_artifact_digest: digest.clone(),
                adapter_artifact_digest: digest.clone(),
                dependency_lock_digest: digest.clone(),
            },
            artifact: ArtifactReference {
                artifact_key: "artifact.processor".to_owned(),
                artifact_digest: digest.clone(),
                handler_key: "cadenza-source-slice-v0".to_owned(),
            },
            artifact_provenance_ref: "authority://processor".to_owned(),
            capabilities: vec![
                CapabilityMount {
                    capability_key: "execution_evidence".to_owned(),
                    mode: "use".to_owned(),
                    mount_ref: "cell-provider://execution-evidence".to_owned(),
                },
                CapabilityMount {
                    capability_key: "execution_evidence_ledger".to_owned(),
                    mode: "use".to_owned(),
                    mount_ref: "cell-provider://execution-evidence-ledger".to_owned(),
                },
            ],
            runtime_support: RuntimeSupportManifest {
                implementation_digest: digest.clone(),
                support_slice_keys: Vec::new(),
                signal_forwarders: Vec::new(),
                target_proxies: Vec::new(),
                capability_facades: facades,
            },
            generated_actor_owner_endpoints: Vec::new(),
            materialization: MaterializationPlan::SourceSlice {
                slice: RuntimeSlice {
                    slice_key: "slice.execution-evidence-processor.v0".to_owned(),
                    slice_version_key: "version.slice.execution-evidence-processor.1"
                        .to_owned(),
                    dependency_lock_digest: digest.clone(),
                    core_artifact_digest: digest.clone(),
                    tasks: Vec::new(),
                    helpers: Vec::new(),
                    globals: Vec::new(),
                    intents: Vec::new(),
                    actors: Vec::new(),
                },
            },
            image_digest: digest,
        }
    }

    fn invocation(
        image: &RuntimeImageManifest,
        operation: &str,
        payload: Value,
    ) -> CapabilityFacadeInvocation {
        let descriptor = image
            .runtime_support
            .capability_facades
            .iter()
            .find(|descriptor| descriptor.operation == operation)
            .unwrap();
        let mount = image
            .capabilities
            .iter()
            .find(|mount| mount.capability_key == descriptor.capability_key)
            .unwrap();
        CapabilityFacadeInvocation {
            request_key: "capability.test.1".to_owned(),
            idempotency_key: "idempotency.test.1".to_owned(),
            environment_key: image.chamber.environment_key.clone(),
            cell_key: image.chamber.cell_key.clone(),
            cell_generation_key: image.chamber.cell_generation_key.clone(),
            chamber_key: image.chamber.chamber_key.clone(),
            image_digest: image.image_digest.clone(),
            image_epoch: image.chamber.image_epoch,
            source_slice_key: image.source_slice_key.clone(),
            generated_task_key: descriptor.generated_task_key.clone(),
            intent_name: descriptor.intent_name.clone(),
            capability_mount_ref: mount.mount_ref.clone(),
            capability_key: descriptor.capability_key.clone(),
            capability_mode: descriptor.mode.clone(),
            operation: descriptor.operation.clone(),
            initiating_subject: "subject.processor".to_owned(),
            runtime_principal: "principal.processor".to_owned(),
            trace_key: "trace.processor.1".to_owned(),
            graph_execution_key: "graph-execution.processor.1".to_owned(),
            deadline_unix_ms: now_unix_ms().unwrap() + 60_000,
            maximum_result_bytes: 1_048_576,
            payload,
        }
    }

    fn open_journal(path: &Path, seed: [u8; 32]) -> EvidenceJournal {
        let directory = File::open(path).unwrap();
        let owned = unsafe { OwnedFd::from_raw_fd(directory.into_raw_fd()) };
        EvidenceJournal::open(
            owned,
            journal_identity(seed),
            seed,
            EvidenceJournalPolicy::default(),
        )
        .unwrap()
    }

    fn journal_identity(seed: [u8; 32]) -> EvidenceJournalIdentity {
        let key = SigningKey::from_bytes(&seed);
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(key.verifying_key().as_bytes());
        EvidenceJournalIdentity {
            environment_key: "environment.local.primary".to_owned(),
            cell_key: "cell.local.source.1".to_owned(),
            cell_generation_key: "cell-generation.local.source.0001".to_owned(),
            evidence_public_key_ref: "keyref://cell/source/evidence".to_owned(),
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
            observed_at_unix_ms: now_unix_ms().unwrap(),
            reporting_source: Some(serde_json::json!({
                "adapter_key": "cadenza.runtime.typescript@0.1.0",
                "runtime_image_digest": format!("sha256:{}", "a".repeat(64)),
                "runtime_language": "typescript"
            })),
            source_key: "chamber.evidence.processor.1".to_owned(),
            chamber_key: Some("chamber.evidence.processor.1".to_owned()),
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
                "cadenza-provider-{label}-{}-{}",
                std::process::id(),
                now_unix_ms().unwrap()
            ));
            fs::create_dir(&path).unwrap();
            let mut permissions = fs::metadata(&path).unwrap().permissions();
            use std::os::unix::fs::PermissionsExt;
            permissions.set_mode(0o700);
            fs::set_permissions(&path, permissions).unwrap();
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
