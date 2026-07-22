use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cadenza_chamber::{
    ChamberAuthorityProjection, ChamberError, ChamberFailureCode, DelegationOutcome,
    DelegationRequest, ProjectionAcknowledgement, RouteDelegationRequest,
    RouteSignalRequest, RouteTransportBroker, SignalOutcome, SignalRequest,
};

use crate::{
    CellError, CellFailureCode, ChamberControl, CustodyBatchManifest, EvidenceJournal,
};

pub(crate) const EXECUTION_EVIDENCE_PROCESSOR_SLICE_KEY: &str =
    "slice.meta.execution-evidence-processor.v0";
const BATCH_READY_SIGNAL: &str = "cadenza.execution_evidence.batch_ready";
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const INITIAL_RETRY_DELAY: Duration = Duration::from_millis(250);
const MAXIMUM_RETRY_DELAY: Duration = Duration::from_secs(30);

struct RejectProcessorRouteTransport;

impl RouteTransportBroker for RejectProcessorRouteTransport {
    fn delegate_route(
        &mut self,
        _request: &RouteDelegationRequest,
    ) -> Result<DelegationOutcome, ChamberError> {
        Err(ChamberError::new(
            ChamberFailureCode::CapabilityDenied,
            "execution evidence processing has no target route authority",
        ))
    }

    fn forward_signal(
        &mut self,
        _request: &RouteSignalRequest,
    ) -> Result<SignalOutcome, ChamberError> {
        Err(ChamberError::new(
            ChamberFailureCode::CapabilityDenied,
            "execution evidence processing has no signal route authority",
        ))
    }
}

enum ProcessorCommand {
    ApplyProjection(
        ChamberAuthorityProjection,
        mpsc::Sender<Result<ProjectionAcknowledgement, CellError>>,
    ),
    DeliverSignal(
        SignalRequest,
        bool,
        mpsc::Sender<Result<SignalOutcome, CellError>>,
    ),
    Drain(mpsc::Sender<Result<(), CellError>>),
    Stop(mpsc::Sender<Result<(), CellError>>),
    Shutdown,
}

struct ProcessorState {
    next_attempt: Instant,
    retry_delay: Duration,
    quarantined_batch: Option<String>,
    last_signal_failure: Option<String>,
    projection_ready: bool,
    draining: bool,
}

impl ProcessorState {
    fn new() -> Self {
        Self {
            next_attempt: Instant::now(),
            retry_delay: INITIAL_RETRY_DELAY,
            quarantined_batch: None,
            last_signal_failure: None,
            projection_ready: false,
            draining: false,
        }
    }

    fn succeeded(&mut self) {
        self.next_attempt = Instant::now();
        self.retry_delay = INITIAL_RETRY_DELAY;
        self.quarantined_batch = None;
        self.last_signal_failure = None;
    }

    fn retry_later(&mut self) {
        self.next_attempt = Instant::now() + self.retry_delay;
        self.retry_delay = self
            .retry_delay
            .checked_mul(2)
            .unwrap_or(MAXIMUM_RETRY_DELAY)
            .min(MAXIMUM_RETRY_DELAY);
    }
}

pub(crate) struct EvidenceProcessorControl {
    commands: mpsc::Sender<ProcessorCommand>,
    worker: Option<JoinHandle<Result<(), CellError>>>,
}

impl EvidenceProcessorControl {
    pub(crate) fn start<C>(
        control: C,
        journal: Arc<Mutex<EvidenceJournal>>,
        chamber_key: String,
    ) -> Result<Self, CellError>
    where
        C: ChamberControl + Send + 'static,
    {
        let (commands, receiver) = mpsc::channel();
        let worker = thread::Builder::new()
            .name(format!("cadenza-evidence-processor-{chamber_key}"))
            .spawn(move || processor_loop(control, journal, chamber_key, receiver))
            .map_err(|_| {
                unavailable("execution evidence processor worker cannot start")
            })?;
        Ok(Self {
            commands,
            worker: Some(worker),
        })
    }

    fn request<T>(
        &self,
        command: impl FnOnce(mpsc::Sender<Result<T, CellError>>) -> ProcessorCommand,
    ) -> Result<T, CellError> {
        let (response, receiver) = mpsc::channel();
        self.commands.send(command(response)).map_err(|_| {
            unavailable("execution evidence processor worker is unavailable")
        })?;
        receiver.recv().map_err(|_| {
            unavailable("execution evidence processor response is unavailable")
        })?
    }

    fn join(&mut self) -> Result<(), CellError> {
        let Some(worker) = self.worker.take() else {
            return Ok(());
        };
        worker
            .join()
            .map_err(|_| unavailable("execution evidence processor worker panicked"))?
    }
}

impl ChamberControl for EvidenceProcessorControl {
    fn apply_projection(
        &mut self,
        projection: ChamberAuthorityProjection,
    ) -> Result<ProjectionAcknowledgement, CellError> {
        self.request(|response| ProcessorCommand::ApplyProjection(projection, response))
    }

    fn drain(&mut self) -> Result<(), CellError> {
        self.request(ProcessorCommand::Drain)
    }

    fn stop(&mut self) -> Result<(), CellError> {
        let result = self.request(ProcessorCommand::Stop);
        let joined = self.join();
        result.and(joined)
    }

    fn delegate(
        &mut self,
        _request: DelegationRequest,
        _route_transport: &mut dyn RouteTransportBroker,
    ) -> Result<DelegationOutcome, CellError> {
        Err(CellError::new(
            CellFailureCode::PlanInvalid,
            "execution evidence processor does not accept task delegation",
        ))
    }

    fn deliver_signal(
        &mut self,
        request: SignalRequest,
        no_forward: bool,
        _route_transport: &mut dyn RouteTransportBroker,
    ) -> Result<SignalOutcome, CellError> {
        self.request(|response| {
            ProcessorCommand::DeliverSignal(request, no_forward, response)
        })
    }
}

impl Drop for EvidenceProcessorControl {
    fn drop(&mut self) {
        if self.worker.is_some() {
            let _ = self.commands.send(ProcessorCommand::Shutdown);
            let _ = self.join();
        }
    }
}

fn processor_loop<C: ChamberControl>(
    mut control: C,
    journal: Arc<Mutex<EvidenceJournal>>,
    chamber_key: String,
    commands: mpsc::Receiver<ProcessorCommand>,
) -> Result<(), CellError> {
    let mut state = ProcessorState::new();
    loop {
        match commands.recv_timeout(POLL_INTERVAL) {
            Ok(ProcessorCommand::ApplyProjection(projection, response)) => {
                let result = control.apply_projection(projection).map_err(|error| {
                    let Some(failure) = state.last_signal_failure.as_deref() else {
                        return error;
                    };
                    CellError::new(
                        error.code,
                        format!(
                            "{}; last execution evidence processor failure: {failure}",
                            error.message
                        ),
                    )
                });
                if result.is_ok() {
                    state.projection_ready = true;
                }
                let _ = response.send(result);
            }
            Ok(ProcessorCommand::DeliverSignal(request, no_forward, response)) => {
                let mut route_transport = RejectProcessorRouteTransport;
                let _ = response.send(control.deliver_signal(
                    request,
                    no_forward,
                    &mut route_transport,
                ));
            }
            Ok(ProcessorCommand::Drain(response)) => {
                let result =
                    flush_before_drain(&mut control, &journal, &chamber_key, &mut state)
                        .and_then(|()| control.drain());
                if result.is_ok() {
                    state.draining = true;
                }
                let _ = response.send(result);
            }
            Ok(ProcessorCommand::Stop(response)) => {
                let result = control.stop();
                let failed = result.is_err();
                let _ = response.send(result);
                return if failed {
                    Err(unavailable("execution evidence processor failed to stop"))
                } else {
                    Ok(())
                };
            }
            Ok(ProcessorCommand::Shutdown)
            | Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = control.drain();
                return control.stop();
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if state.projection_ready && !state.draining {
                    process_ready_batch(
                        &mut control,
                        &journal,
                        &chamber_key,
                        &mut state,
                    )?;
                }
            }
        }
    }
}

fn flush_before_drain<C: ChamberControl>(
    control: &mut C,
    journal: &Arc<Mutex<EvidenceJournal>>,
    chamber_key: &str,
    state: &mut ProcessorState,
) -> Result<(), CellError> {
    if !state.projection_ready {
        return Err(unavailable(
            "execution evidence processor cannot drain before projection readiness",
        ));
    }
    journal
        .lock()
        .map_err(|_| unavailable("execution evidence journal is unavailable"))?
        .seal()?;
    process_ready_batch(control, journal, chamber_key, state)?;
    if journal
        .lock()
        .map_err(|_| unavailable("execution evidence journal is unavailable"))?
        .oldest_unacknowledged_batch()
        .is_some()
    {
        return Err(unavailable(
            "execution evidence processor cannot drain with unacknowledged custody",
        ));
    }
    Ok(())
}

fn process_ready_batch<C: ChamberControl>(
    control: &mut C,
    journal: &Arc<Mutex<EvidenceJournal>>,
    chamber_key: &str,
    state: &mut ProcessorState,
) -> Result<(), CellError> {
    if Instant::now() < state.next_attempt {
        return Ok(());
    }
    let now = unix_millis()?;
    let manifest = {
        let mut journal = journal
            .lock()
            .map_err(|_| unavailable("execution evidence journal is unavailable"))?;
        journal.seal_if_due(now)?;
        journal.oldest_unacknowledged_batch().cloned()
    };
    let Some(manifest) = manifest else {
        state.succeeded();
        return Ok(());
    };
    if state.quarantined_batch.as_deref() == Some(manifest.batch_key.as_str()) {
        return Ok(());
    }

    let request = batch_ready_request(chamber_key, &manifest, now)?;
    let mut route_transport = RejectProcessorRouteTransport;
    let outcome = control.deliver_signal(request, true, &mut route_transport);
    let signal_failure = match &outcome {
        Ok(value) => value
            .failure
            .as_ref()
            .map(|failure| format!("{}: {}", failure.code, failure.message)),
        Err(error) => Some(format!("{:?}: {}", error.code, error.message)),
    };
    if state.last_signal_failure.is_none() {
        state.last_signal_failure = signal_failure;
    }
    let acknowledged = journal
        .lock()
        .map_err(|_| unavailable("execution evidence journal is unavailable"))?
        .acknowledged_receipt(&manifest.batch_key)
        .is_some_and(|receipt| receipt.batch_root_digest == manifest.batch_root_digest);
    if acknowledged {
        state.succeeded();
        return Ok(());
    }
    if outcome
        .as_ref()
        .ok()
        .and_then(|value| value.failure.as_ref())
        .is_some_and(|failure| {
            matches!(
                failure.code.as_str(),
                "execution_failed" | "capability_denied"
            )
        })
    {
        state.quarantined_batch = Some(manifest.batch_key);
    } else {
        state.retry_later();
    }
    Ok(())
}

fn batch_ready_request(
    chamber_key: &str,
    manifest: &CustodyBatchManifest,
    now_unix_ms: u64,
) -> Result<SignalRequest, CellError> {
    let trace_key = crate::execution_identity::random_execution_key("trace")?;
    let attempt_suffix = trace_key
        .strip_prefix("trace.")
        .ok_or_else(|| unavailable("processor trace identity is invalid"))?
        .to_owned();
    Ok(SignalRequest {
        ingress_key: format!("ingress.evidence-processor.{attempt_suffix}"),
        signal: BATCH_READY_SIGNAL.to_owned(),
        context: serde_json::json!({
            "batch_key": manifest.batch_key,
            "cell_generation_key": manifest.cell_generation_key,
            "batch_root_digest": manifest.batch_root_digest,
            "record_count": manifest.record_count,
            "byte_count": manifest.byte_count
        }),
        initiating_subject: "subject.cadenza.execution-evidence-processor".to_owned(),
        runtime_principal: format!("principal.{chamber_key}"),
        trace_key,
        creates_trace: true,
        source_graph_execution_key: None,
        source_effect_key: None,
        source_signal_emission_key: None,
        distribution_execution_key: None,
        transport_attempt_key: None,
        idempotency_key: format!("idempotency.evidence-processor.{attempt_suffix}"),
        deadline_unix_ms: now_unix_ms
            .checked_add(30_000)
            .ok_or_else(|| unavailable("processor deadline exceeds u64"))?,
    })
}

fn unix_millis() -> Result<u64, CellError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .ok_or_else(|| unavailable("system clock is outside processor bounds"))
}

fn unavailable(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::ProviderUnavailable, message)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use cadenza_chamber::AdapterFailure;
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{
        EvidenceJournalIdentity, EvidenceJournalPolicy, EvidenceRecordCandidate,
    };

    #[test]
    fn worker_coalesces_retries_and_acknowledges_the_exact_batch() {
        assert_eq!(
            EXECUTION_EVIDENCE_PROCESSOR_SLICE_KEY,
            "slice.meta.execution-evidence-processor.v0"
        );
        let directory = TestDirectory::new("retry");
        let journal = Arc::new(Mutex::new(open_journal(directory.path(), [61; 32])));
        let batch = append_and_seal(&journal, 1);
        let state = Arc::new(Mutex::new(FakeState {
            failures_remaining: 1,
            ..FakeState::default()
        }));
        let control = FakeControl::new(Arc::clone(&journal), Arc::clone(&state));
        let mut worker = EvidenceProcessorControl::start(
            control,
            Arc::clone(&journal),
            "chamber.meta.evidence-processor.1".to_owned(),
        )
        .unwrap();
        thread::sleep(Duration::from_millis(150));
        assert!(state.lock().unwrap().signals.is_empty());
        worker.apply_projection(projection()).unwrap();

        wait_for_acknowledgement(&journal, &batch.batch_key);
        worker.drain().unwrap();
        worker.stop().unwrap();

        let state = state.lock().unwrap();
        assert_eq!(state.signals.len(), 2);
        for request in &state.signals {
            assert_eq!(request.signal, BATCH_READY_SIGNAL);
            assert_eq!(request.context["batch_key"], batch.batch_key);
            assert_eq!(
                request.context["batch_root_digest"],
                batch.batch_root_digest
            );
            assert_eq!(request.context.as_object().unwrap().len(), 5);
        }
        assert_ne!(state.signals[0].trace_key, state.signals[1].trace_key);
        assert_ne!(state.signals[0].ingress_key, state.signals[1].ingress_key);
        assert_ne!(
            state.signals[0].idempotency_key,
            state.signals[1].idempotency_key
        );
    }

    #[test]
    fn worker_restart_reuses_custody_and_finishes_after_recovery() {
        let directory = TestDirectory::new("restart");
        let journal = Arc::new(Mutex::new(open_journal(directory.path(), [62; 32])));
        let batch = append_and_seal(&journal, 1);
        let failing = Arc::new(Mutex::new(FakeState {
            failures_remaining: usize::MAX,
            ..FakeState::default()
        }));
        let mut first = EvidenceProcessorControl::start(
            FakeControl::new(Arc::clone(&journal), Arc::clone(&failing)),
            Arc::clone(&journal),
            "chamber.meta.evidence-processor.1".to_owned(),
        )
        .unwrap();
        first.apply_projection(projection()).unwrap();
        wait_for_signals(&failing, 1);
        drop(first);
        assert!(journal
            .lock()
            .unwrap()
            .acknowledged_receipt(&batch.batch_key)
            .is_none());

        let recovered = Arc::new(Mutex::new(FakeState::default()));
        let mut second = EvidenceProcessorControl::start(
            FakeControl::new(Arc::clone(&journal), Arc::clone(&recovered)),
            Arc::clone(&journal),
            "chamber.meta.evidence-processor.2".to_owned(),
        )
        .unwrap();
        second.apply_projection(projection()).unwrap();
        wait_for_acknowledgement(&journal, &batch.batch_key);
        second.drain().unwrap();
        second.stop().unwrap();
        assert_eq!(recovered.lock().unwrap().signals.len(), 1);
    }

    #[test]
    fn graceful_drain_waits_for_durable_custody_acknowledgement() {
        let directory = TestDirectory::new("drain-flush");
        let journal = Arc::new(Mutex::new(open_journal(directory.path(), [63; 32])));
        let batch = {
            let mut journal = journal.lock().unwrap();
            journal.append(candidate(1)).unwrap();
            journal.seal().unwrap().unwrap()
        };
        let state = Arc::new(Mutex::new(FakeState {
            failures_remaining: 1,
            ..FakeState::default()
        }));
        let mut worker = EvidenceProcessorControl::start(
            FakeControl::new(Arc::clone(&journal), Arc::clone(&state)),
            Arc::clone(&journal),
            "chamber.meta.evidence-processor.1".to_owned(),
        )
        .unwrap();
        worker.apply_projection(projection()).unwrap();

        let error = worker.drain().unwrap_err();
        assert_eq!(error.code, CellFailureCode::ProviderUnavailable);
        assert_eq!(state.lock().unwrap().drains, 0);
        assert!(journal
            .lock()
            .unwrap()
            .acknowledged_receipt(&batch.batch_key)
            .is_none());

        thread::sleep(INITIAL_RETRY_DELAY + Duration::from_millis(25));
        worker.drain().unwrap();
        worker.stop().unwrap();
        assert_eq!(state.lock().unwrap().drains, 1);
        assert!(journal
            .lock()
            .unwrap()
            .acknowledged_receipt(&batch.batch_key)
            .is_some());
    }

    #[derive(Default)]
    struct FakeState {
        failures_remaining: usize,
        signals: Vec<SignalRequest>,
        drains: usize,
    }

    struct FakeControl {
        journal: Arc<Mutex<EvidenceJournal>>,
        state: Arc<Mutex<FakeState>>,
    }

    impl FakeControl {
        fn new(
            journal: Arc<Mutex<EvidenceJournal>>,
            state: Arc<Mutex<FakeState>>,
        ) -> Self {
            Self { journal, state }
        }
    }

    impl ChamberControl for FakeControl {
        fn apply_projection(
            &mut self,
            projection: ChamberAuthorityProjection,
        ) -> Result<ProjectionAcknowledgement, CellError> {
            Ok(ProjectionAcknowledgement {
                cell_generation_key: projection.cell_generation.cell_generation_key,
                chamber_key: projection.self_chamber_key,
                image_epoch: projection.self_image_epoch,
                projection_revision: projection.projection_revision,
                source_host_meta_authority_revision: projection
                    .source_host_meta_authority_revision,
                projection_digest: projection.projection_digest,
            })
        }

        fn drain(&mut self) -> Result<(), CellError> {
            self.state.lock().unwrap().drains += 1;
            Ok(())
        }

        fn stop(&mut self) -> Result<(), CellError> {
            Ok(())
        }

        fn delegate(
            &mut self,
            _request: DelegationRequest,
            _route_transport: &mut dyn RouteTransportBroker,
        ) -> Result<DelegationOutcome, CellError> {
            unreachable!("processor test does not delegate")
        }

        fn deliver_signal(
            &mut self,
            request: SignalRequest,
            no_forward: bool,
            _route_transport: &mut dyn RouteTransportBroker,
        ) -> Result<SignalOutcome, CellError> {
            assert!(no_forward);
            let now = unix_millis()?;
            let mut journal = self.journal.lock().unwrap();
            let claim = journal
                .claim_oldest("processor.execution-evidence.v0", now, 60_000)?
                .expect("processor test has one claimable batch");
            let mut state = self.state.lock().unwrap();
            state.signals.push(request);
            if state.failures_remaining > 0 {
                state.failures_remaining -= 1;
                return Ok(SignalOutcome {
                    accepted: false,
                    execution_started: true,
                    failure: Some(AdapterFailure {
                        code: "transport_failed".to_owned(),
                        message: "ledger unavailable".to_owned(),
                        execution_started: true,
                        details: None,
                    }),
                });
            }
            let receipt = crate::CustodyCommitReceipt::new(
                claim.batch_key.clone(),
                claim.batch_root_digest.clone(),
                format!("ledger-commit.{}", claim.batch_key),
                now,
            )?;
            journal.acknowledge_claim(&claim, receipt, now)?;
            Ok(SignalOutcome {
                accepted: true,
                execution_started: true,
                failure: None,
            })
        }
    }

    fn append_and_seal(
        journal: &Arc<Mutex<EvidenceJournal>>,
        sequence: u64,
    ) -> CustodyBatchManifest {
        let mut journal = journal.lock().unwrap();
        journal.append(candidate(sequence)).unwrap();
        journal.seal().unwrap().unwrap()
    }

    fn projection() -> ChamberAuthorityProjection {
        ChamberAuthorityProjection {
            cell_generation: cadenza_chamber::CellGenerationIdentity {
                environment_key: "environment.local.primary".to_owned(),
                cell_key: "cell.local.source.1".to_owned(),
                cell_generation_key: "cell-generation.local.source.0001".to_owned(),
            },
            self_chamber_key: "chamber.meta.evidence-processor.1".to_owned(),
            self_image_epoch: 1,
            projection_revision: 1,
            source_host_meta_authority_revision: 1,
            support_slice_keys: vec![],
            routes_by_signal: std::collections::BTreeMap::new(),
            routes_by_target: std::collections::BTreeMap::new(),
            projection_digest: format!("sha256:{}", "a".repeat(64)),
        }
    }

    fn wait_for_acknowledgement(journal: &Arc<Mutex<EvidenceJournal>>, batch_key: &str) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if journal
                .lock()
                .unwrap()
                .acknowledged_receipt(batch_key)
                .is_some()
            {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("processor did not acknowledge the batch");
    }

    fn wait_for_signals(state: &Arc<Mutex<FakeState>>, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if state.lock().unwrap().signals.len() >= count {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("processor did not receive the expected signal");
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
            observed_at_unix_ms: unix_millis().unwrap(),
            reporting_source: Some(serde_json::json!({
                "adapter_key": "cadenza.runtime.typescript@0.1.0",
                "runtime_image_digest": format!("sha256:{}", "a".repeat(64)),
                "runtime_language": "typescript"
            })),
            source_key: "chamber.business.source.1".to_owned(),
            chamber_key: Some("chamber.business.source.1".to_owned()),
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
                "cadenza-evidence-processor-{label}-{}-{}",
                std::process::id(),
                unix_millis().unwrap()
            ));
            fs::create_dir(&path).unwrap();
            let mut permissions = fs::metadata(&path).unwrap().permissions();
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
