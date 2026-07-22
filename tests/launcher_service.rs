#![cfg(target_os = "linux")]

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use cadenza_cell::{
    build_trusted_control_plan, ArtifactIdentity, CellFailureCode, CellIdentity,
    ChamberClient, ContainmentLimits, ContainmentPlan, ContainmentPlanRequest,
    Ed25519CellSigner, LauncherClient, LauncherProcessState,
};

const MAXIMUM_FRAME_BYTES: usize = 1_048_576;
const MAXIMUM_LAUNCHER_RESPONSE_BYTES: usize = 1_048_576;

#[test]
#[ignore = "requires the provisioned root-owned systemd launcher and gVisor fixtures"]
fn privileged_launcher_enforces_process_custody() {
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "run this proof as the cell user"
    );
    let socket_path = required_env("CADENZA_LAUNCHER_SOCKET");
    let runsc_digest = required_env("CADENZA_RUNSC_DIGEST");
    let chamber_rootfs_digest = required_env("CADENZA_CHAMBER_ROOTFS_DIGEST");
    let crash_rootfs_digest = required_env("CADENZA_CRASH_ROOTFS_DIGEST");
    let chamber_digest = required_env("CADENZA_CHAMBER_DIGEST");
    let crash_digest = required_env("CADENZA_CRASH_DIGEST");
    let signer = Ed25519CellSigner::from_seed(
        "keyref://linux/cell/control/launcher-proof",
        [27_u8; 32],
    );
    let mut client =
        LauncherClient::connect(Path::new(&socket_path), MAXIMUM_LAUNCHER_RESPONSE_BYTES)
            .unwrap();

    natural_exit(
        &mut client,
        &signer,
        &runsc_digest,
        &chamber_rootfs_digest,
        &chamber_digest,
    );
    tampered_authorization_is_rejected(
        &mut client,
        &signer,
        &runsc_digest,
        &chamber_rootfs_digest,
        &chamber_digest,
    );
    explicit_cancellation_and_replay_rejection(
        &mut client,
        &signer,
        &runsc_digest,
        &chamber_rootfs_digest,
        &chamber_digest,
    );
    deadline_termination(
        &mut client,
        &signer,
        &runsc_digest,
        &chamber_rootfs_digest,
        &chamber_digest,
    );
    bounded_crash_diagnostics(
        &mut client,
        &signer,
        &runsc_digest,
        &crash_rootfs_digest,
        &crash_digest,
    );
    drop(client);
    disconnect_termination(
        &socket_path,
        &signer,
        &runsc_digest,
        &chamber_rootfs_digest,
        &chamber_digest,
    );
}

#[test]
#[ignore = "requires the socket to admit this deliberately unauthorized OS identity"]
fn launcher_rejects_unauthorized_peer_credentials() {
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "run this proof as an unauthorized unprivileged user"
    );
    let socket_path = required_env("CADENZA_LAUNCHER_SOCKET");
    let mut client =
        LauncherClient::connect(Path::new(&socket_path), MAXIMUM_LAUNCHER_RESPONSE_BYTES)
            .unwrap();
    let error = client.status("launch.unauthorized").unwrap_err();
    assert!(matches!(
        error.code,
        CellFailureCode::LauncherUnavailable | CellFailureCode::LauncherProtocolInvalid
    ));
}

#[test]
#[ignore = "requires an external systemd restart between reserve and replay phases"]
fn launcher_nonce_replay_survives_service_restart() {
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "run this proof as the cell user"
    );
    let socket_path = required_env("CADENZA_LAUNCHER_SOCKET");
    let runsc_digest = required_env("CADENZA_RUNSC_DIGEST");
    let rootfs_digest = required_env("CADENZA_CHAMBER_ROOTFS_DIGEST");
    let chamber_digest = required_env("CADENZA_CHAMBER_DIGEST");
    let proof_time = required_env("CADENZA_REPLAY_PROOF_UNIX_MS")
        .parse::<u64>()
        .expect("CADENZA_REPLAY_PROOF_UNIX_MS must be an integer");
    let phase = required_env("CADENZA_REPLAY_PROOF_PHASE");
    let signer = Ed25519CellSigner::from_seed(
        "keyref://linux/cell/control/launcher-proof",
        [27_u8; 32],
    );
    let plan = plan_at(
        "restart-replay",
        6,
        &runsc_digest,
        &rootfs_digest,
        &chamber_digest,
        65_536,
        proof_time,
    );
    let authorization = signer
        .authorize_launcher(plan, proof_time + 60_000)
        .unwrap();
    let mut client =
        LauncherClient::connect(Path::new(&socket_path), MAXIMUM_LAUNCHER_RESPONSE_BYTES)
            .unwrap();
    let (_cell_io, chamber_io) = UnixStream::pair().unwrap();
    let (_custody_cell, custody_chamber) = UnixStream::pair().unwrap();
    match phase.as_str() {
        "reserve" => {
            let receipt = client
                .launch(authorization, &chamber_io, &custody_chamber)
                .unwrap();
            let status = client.stop(receipt.launch_handle).unwrap();
            assert_eq!(status.state, LauncherProcessState::Cancelled);
        }
        "replay" => {
            let error = client
                .launch(authorization, &chamber_io, &custody_chamber)
                .unwrap_err();
            assert_eq!(error.code, CellFailureCode::LauncherDenied);
            assert!(error.message.contains("nonce"));
        }
        _ => panic!("CADENZA_REPLAY_PROOF_PHASE must be reserve or replay"),
    }
}

fn natural_exit(
    client: &mut LauncherClient,
    signer: &Ed25519CellSigner,
    runsc_digest: &str,
    rootfs_digest: &str,
    chamber_digest: &str,
) {
    let plan = plan(
        "natural",
        1,
        runsc_digest,
        rootfs_digest,
        chamber_digest,
        65_536,
    );
    let authorization = signer
        .authorize_launcher(plan.clone(), unix_time_ms() + 30_000)
        .unwrap();
    let (cell_io, chamber_io) = UnixStream::pair().unwrap();
    let (_custody_cell, custody_chamber) = UnixStream::pair().unwrap();
    let receipt = client
        .launch(authorization, &chamber_io, &custody_chamber)
        .unwrap();
    drop(chamber_io);
    assert_receipt(&receipt, &plan);
    let mut chamber = ChamberClient::new(cell_io, MAXIMUM_FRAME_BYTES).unwrap();
    if let Err(error) = chamber.hello() {
        let status = await_state(client, &receipt.launch_handle, Duration::from_secs(10));
        let diagnostics = base64::engine::general_purpose::STANDARD
            .decode(&status.stderr_base64)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_else(|decode_error| format!("invalid base64: {decode_error}"));
        panic!(
            "contained chamber handshake failed: {error}; launcher status: {status:?}; diagnostics: {diagnostics}"
        );
    }
    assert_eq!(chamber.status().unwrap(), ("created".to_owned(), None));
    chamber.stop().unwrap();
    let status = await_state(client, &receipt.launch_handle, Duration::from_secs(10));
    assert_eq!(status.state, LauncherProcessState::Exited);
    assert_eq!(status.exit_code, Some(0));
    assert_bundle_removed(&plan);
}

fn explicit_cancellation_and_replay_rejection(
    client: &mut LauncherClient,
    signer: &Ed25519CellSigner,
    runsc_digest: &str,
    rootfs_digest: &str,
    chamber_digest: &str,
) {
    let plan = plan(
        "cancel",
        2,
        runsc_digest,
        rootfs_digest,
        chamber_digest,
        65_536,
    );
    let authorization = signer
        .authorize_launcher(plan.clone(), unix_time_ms() + 30_000)
        .unwrap();
    let (_cell_io, chamber_io) = UnixStream::pair().unwrap();
    let (_custody_cell, custody_chamber) = UnixStream::pair().unwrap();
    let receipt = client
        .launch(authorization.clone(), &chamber_io, &custody_chamber)
        .unwrap();
    let status = client.stop(receipt.launch_handle).unwrap();
    assert_eq!(status.state, LauncherProcessState::Cancelled);
    assert_bundle_removed(&plan);

    let (_replay_cell, replay_chamber) = UnixStream::pair().unwrap();
    let (_replay_custody_cell, replay_custody_chamber) = UnixStream::pair().unwrap();
    let error = client
        .launch(authorization, &replay_chamber, &replay_custody_chamber)
        .unwrap_err();
    assert_eq!(error.code, CellFailureCode::LauncherDenied);
}

fn tampered_authorization_is_rejected(
    client: &mut LauncherClient,
    signer: &Ed25519CellSigner,
    runsc_digest: &str,
    rootfs_digest: &str,
    chamber_digest: &str,
) {
    let plan = plan(
        "tamper",
        7,
        runsc_digest,
        rootfs_digest,
        chamber_digest,
        65_536,
    );
    let mut authorization = signer
        .authorize_launcher(plan.clone(), unix_time_ms() + 30_000)
        .unwrap();
    authorization
        .plan
        .oci
        .process
        .env
        .push("UNSIGNED=value".to_owned());
    let (_cell_io, chamber_io) = UnixStream::pair().unwrap();
    let (_custody_cell, custody_chamber) = UnixStream::pair().unwrap();
    let error = client
        .launch(authorization, &chamber_io, &custody_chamber)
        .unwrap_err();
    assert_eq!(error.code, CellFailureCode::LauncherDenied);
    assert_bundle_removed(&plan);
}

fn deadline_termination(
    client: &mut LauncherClient,
    signer: &Ed25519CellSigner,
    runsc_digest: &str,
    rootfs_digest: &str,
    chamber_digest: &str,
) {
    let plan = plan(
        "deadline",
        3,
        runsc_digest,
        rootfs_digest,
        chamber_digest,
        65_536,
    );
    let authorization = signer
        .authorize_launcher(plan.clone(), unix_time_ms() + 3_000)
        .unwrap();
    let (_cell_io, chamber_io) = UnixStream::pair().unwrap();
    let (_custody_cell, custody_chamber) = UnixStream::pair().unwrap();
    let receipt = client
        .launch(authorization, &chamber_io, &custody_chamber)
        .unwrap();
    let status = await_state(client, &receipt.launch_handle, Duration::from_secs(10));
    assert_eq!(status.state, LauncherProcessState::DeadlineExceeded);
    assert_bundle_removed(&plan);
}

fn bounded_crash_diagnostics(
    client: &mut LauncherClient,
    signer: &Ed25519CellSigner,
    runsc_digest: &str,
    rootfs_digest: &str,
    crash_digest: &str,
) {
    let plan = plan("crash", 4, runsc_digest, rootfs_digest, crash_digest, 1_024);
    let authorization = signer
        .authorize_launcher(plan.clone(), unix_time_ms() + 30_000)
        .unwrap();
    let (_cell_io, chamber_io) = UnixStream::pair().unwrap();
    let (_custody_cell, custody_chamber) = UnixStream::pair().unwrap();
    let receipt = client
        .launch(authorization, &chamber_io, &custody_chamber)
        .unwrap();
    let status = await_state(client, &receipt.launch_handle, Duration::from_secs(10));
    assert_eq!(status.state, LauncherProcessState::Failed);
    assert_eq!(status.exit_code, Some(42));
    assert!(status.stderr_truncated);
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(status.stderr_base64)
            .unwrap()
            .len(),
        1_024
    );
    assert_bundle_removed(&plan);
}

fn disconnect_termination(
    socket_path: &str,
    signer: &Ed25519CellSigner,
    runsc_digest: &str,
    rootfs_digest: &str,
    chamber_digest: &str,
) {
    let plan = plan(
        "disconnect",
        5,
        runsc_digest,
        rootfs_digest,
        chamber_digest,
        65_536,
    );
    let authorization = signer
        .authorize_launcher(plan.clone(), unix_time_ms() + 30_000)
        .unwrap();
    let mut client =
        LauncherClient::connect(Path::new(socket_path), MAXIMUM_LAUNCHER_RESPONSE_BYTES)
            .unwrap();
    let (_cell_io, chamber_io) = UnixStream::pair().unwrap();
    let (_custody_cell, custody_chamber) = UnixStream::pair().unwrap();
    client
        .launch(authorization, &chamber_io, &custody_chamber)
        .unwrap();
    drop(client);
    let deadline = Instant::now() + Duration::from_secs(10);
    while bundle_path(&plan).exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    assert_bundle_removed(&plan);
}

fn plan(
    case: &str,
    image_epoch: u64,
    runsc_digest: &str,
    rootfs_digest: &str,
    executable_digest: &str,
    maximum_stderr_bytes: u64,
) -> ContainmentPlan {
    let now = unix_time_ms();
    plan_at(
        case,
        image_epoch,
        runsc_digest,
        rootfs_digest,
        executable_digest,
        maximum_stderr_bytes,
        now,
    )
}

fn plan_at(
    case: &str,
    image_epoch: u64,
    runsc_digest: &str,
    rootfs_digest: &str,
    executable_digest: &str,
    maximum_stderr_bytes: u64,
    now: u64,
) -> ContainmentPlan {
    build_trusted_control_plan(ContainmentPlanRequest {
        cell: CellIdentity {
            environment_key: "environment.linux.launcher-proof".to_owned(),
            cell_key: "cell.linux.control.launcher-proof".to_owned(),
            trust_profile: "trusted_control".to_owned(),
            cell_public_key_ref: "keyref://linux/cell/control/launcher-proof".to_owned(),
        },
        chamber_key: format!("chamber.linux.launcher-{case}"),
        image_epoch,
        authority_revision: 1,
        activation_nonce: format!("activation.linux.launcher-{case}.{now}"),
        runsc_digest: runsc_digest.to_owned(),
        runsc_platform: "systrap".to_owned(),
        rootfs_digest: rootfs_digest.to_owned(),
        artifacts: vec![ArtifactIdentity {
            artifact_key: "artifact.cadenza.chamber".to_owned(),
            digest: executable_digest.to_owned(),
        }],
        limits: ContainmentLimits {
            memory_limit_bytes: 268_435_456,
            cpu_quota_micros: 100_000,
            pids_limit: 32,
            maximum_stderr_bytes,
            maximum_frame_bytes: MAXIMUM_FRAME_BYTES as u64,
        },
        issued_at_unix_ms: now.saturating_sub(1_000),
        expires_at_unix_ms: now + 60_000,
    })
    .unwrap()
}

fn assert_receipt(receipt: &cadenza_cell::LauncherReceipt, plan: &ContainmentPlan) {
    assert_eq!(receipt.contract, "cadenza.launcher-receipt");
    assert_eq!(receipt.bundle_id, plan.bundle_id);
    assert_eq!(receipt.activation_nonce, plan.measurement.activation_nonce);
    assert_eq!(receipt.observed_runsc_digest, plan.measurement.runsc_digest);
    assert_eq!(
        receipt.observed_rootfs_digest,
        plan.measurement.rootfs_digest
    );
}

fn await_state(
    client: &mut LauncherClient,
    launch_handle: &str,
    timeout: Duration,
) -> cadenza_cell::LauncherProcessStatus {
    let deadline = Instant::now() + timeout;
    loop {
        let status = client.status(launch_handle).unwrap();
        if status.state != LauncherProcessState::Running {
            return status;
        }
        assert!(Instant::now() < deadline, "launcher process did not finish");
        thread::sleep(Duration::from_millis(50));
    }
}

fn assert_bundle_removed(plan: &ContainmentPlan) {
    assert!(
        !bundle_path(plan).exists(),
        "launcher bundle was not removed: {}",
        plan.bundle_id
    );
}

fn bundle_path(plan: &ContainmentPlan) -> std::path::PathBuf {
    Path::new("/var/lib/cadenza/bundles").join(&plan.bundle_id)
}

fn required_env(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("{key} is required"))
}

fn unix_time_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}
