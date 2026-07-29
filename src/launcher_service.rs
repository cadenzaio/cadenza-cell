use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use cadenza_chamber::canonical_bytes;

use crate::launcher_protocol::{validate_service_config, verify_authorization};
use crate::{
    CellError, CellFailureCode, LauncherCommand, LauncherPolicy, LauncherProcessState,
    LauncherProcessStatus, LauncherReceipt, LauncherResponse, LauncherServiceConfig,
};

const RUNSC_PATH: &str = "/usr/local/libexec/cadenza/runsc";
const RUNSC_ROOT: &str = "/run/cadenza/runsc";
const CONFIG_PATH: &str = "/etc/cadenza/launcher-v0.json";
const NONCE_LEDGER_PATH: &str = "/var/lib/cadenza/launcher-nonces-v0.json";
const POLL_INTERVAL_MS: i32 = 50;
const STARTUP_TIMEOUT_MS: u64 = 10_000;
const MAXIMUM_NONCE_ENTRIES: usize = 4_096;

pub fn serve_systemd_launcher(socket_fd: RawFd) -> Result<(), CellError> {
    let config = read_root_config(Path::new(CONFIG_PATH))?;
    validate_listener(socket_fd)?;
    let mut replay_nonces = NonceLedger::load(Path::new(NONCE_LEDGER_PATH))?;
    loop {
        let client_fd = unsafe {
            libc::accept4(
                socket_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if client_fd < 0 {
            return Err(io_failure("accept launcher client"));
        }
        let client = unsafe { OwnedFd::from_raw_fd(client_fd) };
        if let Err(error) = verify_peer(client.as_raw_fd(), &config)
            .and_then(|()| serve_session(&client, &config, &mut replay_nonces))
        {
            eprintln!("cadenza-cell-launcher rejected session: {error}");
        }
    }
}

fn serve_session(
    client: &OwnedFd,
    config: &LauncherServiceConfig,
    replay_nonces: &mut NonceLedger,
) -> Result<(), CellError> {
    let mut processes = BTreeMap::<String, ManagedProcess>::new();
    let result =
        serve_session_until_disconnect(client, config, replay_nonces, &mut processes);
    terminate_all(&mut processes, LauncherProcessState::Cancelled);
    result
}

fn serve_session_until_disconnect(
    client: &OwnedFd,
    config: &LauncherServiceConfig,
    replay_nonces: &mut NonceLedger,
    processes: &mut BTreeMap<String, ManagedProcess>,
) -> Result<(), CellError> {
    loop {
        refresh_processes(processes)?;
        let ready = poll_client(client.as_raw_fd())?;
        if !ready {
            continue;
        }
        let packet = receive_packet(client.as_raw_fd(), config.maximum_request_bytes)?;
        let response = handle_command(
            packet.command,
            packet.descriptors,
            config,
            replay_nonces,
            processes,
        );
        send_response(client.as_raw_fd(), &response)?;
    }
}

fn handle_command(
    command: LauncherCommand,
    descriptors: Vec<OwnedFd>,
    config: &LauncherServiceConfig,
    replay_nonces: &mut NonceLedger,
    processes: &mut BTreeMap<String, ManagedProcess>,
) -> LauncherResponse {
    match command {
        LauncherCommand::Launch {
            request_id,
            authorization,
        } => match launch(
            *authorization,
            descriptors,
            config,
            replay_nonces,
            processes,
        ) {
            Ok(receipt) => LauncherResponse::Launched {
                request_id,
                receipt,
            },
            Err(error) => failure(request_id, error),
        },
        LauncherCommand::Status {
            request_id,
            launch_handle,
        } => {
            if !descriptors.is_empty() {
                return failure(
                    request_id,
                    protocol_invalid("status must not carry a descriptor"),
                );
            }
            match processes.get_mut(&launch_handle) {
                Some(process) => match process.refresh().map(|()| process.status()) {
                    Ok(status) => LauncherResponse::Status { request_id, status },
                    Err(error) => failure(request_id, error),
                },
                None => failure(request_id, denied("launch handle is unknown")),
            }
        }
        LauncherCommand::Stop {
            request_id,
            launch_handle,
        } => {
            if !descriptors.is_empty() {
                return failure(
                    request_id,
                    protocol_invalid("stop must not carry a descriptor"),
                );
            }
            match processes.get_mut(&launch_handle) {
                Some(process) => match process
                    .terminate(LauncherProcessState::Cancelled)
                    .map(|()| process.status())
                {
                    Ok(status) => LauncherResponse::Stopped { request_id, status },
                    Err(error) => failure(request_id, error),
                },
                None => failure(request_id, denied("launch handle is unknown")),
            }
        }
    }
}

fn launch(
    authorization: crate::LauncherAuthorization,
    descriptors: Vec<OwnedFd>,
    config: &LauncherServiceConfig,
    replay_nonces: &mut NonceLedger,
    processes: &mut BTreeMap<String, ManagedProcess>,
) -> Result<LauncherReceipt, CellError> {
    let [protocol_fd, custody_fd]: [OwnedFd; 2] =
        descriptors.try_into().map_err(|_| {
            protocol_invalid(
                "launch requires chamber protocol and execution custody descriptors",
            )
        })?;
    let retained_limit = config.maximum_active_chambers.saturating_mul(4);
    if processes.len() >= retained_limit {
        processes.retain(|_, process| process.state == LauncherProcessState::Running);
    }
    if processes
        .values()
        .filter(|process| process.state == LauncherProcessState::Running)
        .count()
        >= config.maximum_active_chambers
    {
        return Err(denied("launcher active chamber limit reached"));
    }
    let now = unix_time_ms()?;
    verify_authorization(config, &authorization, now)?;
    LauncherPolicy::prepare_verified(&authorization.plan)?;
    let nonce = authorization.plan.measurement.activation_nonce.clone();
    replay_nonces.reserve(
        nonce.clone(),
        authorization.plan.measurement.expires_at_unix_ms,
        now,
    )?;
    let invocation = LauncherPolicy::prepare(
        &authorization.plan,
        &authorization.plan.measurement.runsc_digest,
    )?;
    fs::create_dir(&invocation.bundle_directory).map_err(|error| {
        CellError::new(
            CellFailureCode::LauncherDenied,
            format!("launcher bundle cannot be created: {error}"),
        )
    })?;
    if let Err(error) = fs::write(
        invocation.bundle_directory.join("config.json"),
        serde_json::to_vec(&authorization.plan.oci).map_err(|error| {
            protocol_invalid(format!("launcher plan cannot be serialized: {error}"))
        })?,
    ) {
        let _ = fs::remove_dir_all(&invocation.bundle_directory);
        return Err(CellError::new(
            CellFailureCode::LauncherUnavailable,
            format!("launcher config cannot be written: {error}"),
        ));
    }

    let launch_handle = format!(
        "launch.{}",
        authorization.plan.plan_digest.trim_start_matches("sha256:")
    );
    let protocol_source = duplicate_child_descriptor(&protocol_fd)?;
    let custody_source = duplicate_child_descriptor(&custody_fd)?;
    let source_fd = protocol_source.as_raw_fd();
    let custody_source_fd = custody_source.as_raw_fd();
    let mut command = Command::new(&invocation.executable);
    command
        .args(&invocation.arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(source_fd, 3) < 0
                || libc::fcntl(3, libc::F_SETFD, 0) < 0
                || libc::dup2(custody_source_fd, 4) < 0
                || libc::fcntl(4, libc::F_SETFD, 0) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|error| {
        let _ = fs::remove_dir_all(&invocation.bundle_directory);
        CellError::new(
            CellFailureCode::LauncherUnavailable,
            format!("runsc cannot be started: {error}"),
        )
    })?;
    let stderr = child.stderr.take().ok_or_else(|| {
        CellError::new(
            CellFailureCode::LauncherUnavailable,
            "runsc stderr is absent",
        )
    })?;
    let capture = Arc::new(Mutex::new(StderrCapture::default()));
    let capture_writer = Arc::clone(&capture);
    let maximum_stderr =
        usize::try_from(authorization.plan.measurement.maximum_stderr_bytes)
            .unwrap_or(usize::MAX);
    let stderr_thread =
        thread::spawn(move || drain_stderr(stderr, maximum_stderr, capture_writer));
    let mut process = ManagedProcess {
        launch_handle: launch_handle.clone(),
        bundle_id: authorization.plan.bundle_id.clone(),
        custody_deadline_unix_ms: authorization.custody_deadline_unix_ms,
        state: LauncherProcessState::Running,
        exit_code: None,
        child: Some(child),
        stderr: capture,
        stderr_thread: Some(stderr_thread),
    };
    if let Err(error) = process.await_container_ready() {
        let _ = process.terminate(LauncherProcessState::Failed);
        return Err(error);
    }
    processes.insert(launch_handle.clone(), process);
    Ok(LauncherReceipt {
        contract: "cadenza.launcher-receipt".to_owned(),
        version: crate::LAUNCHER_PROTOCOL_VERSION.to_owned(),
        launch_handle,
        bundle_id: authorization.plan.bundle_id,
        activation_nonce: nonce,
        observed_runsc_digest: authorization.plan.measurement.runsc_digest,
        observed_rootfs_digest: authorization.plan.measurement.rootfs_digest,
        launched_at_unix_ms: now,
        custody_deadline_unix_ms: authorization.custody_deadline_unix_ms,
    })
}

fn duplicate_child_descriptor(descriptor: &OwnedFd) -> Result<OwnedFd, CellError> {
    let duplicated =
        unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 5) };
    if duplicated < 0 {
        return Err(io_failure("duplicate chamber child descriptor"));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(duplicated) })
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NonceLedger {
    contract: String,
    version: String,
    nonces: BTreeMap<String, u64>,
}

impl NonceLedger {
    fn load(path: &Path) -> Result<Self, CellError> {
        let mut ledger = match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if !metadata.is_file()
                    || metadata.uid() != 0
                    || metadata.permissions().mode() & 0o022 != 0
                {
                    return Err(denied(
                        "launcher nonce ledger must be a root-owned immutable file",
                    ));
                }
                let bytes = fs::read(path).map_err(|error| {
                    unavailable(format!("launcher nonce ledger cannot be read: {error}"))
                })?;
                serde_json::from_slice(&bytes).map_err(|error| {
                    protocol_invalid(format!("launcher nonce ledger is invalid: {error}"))
                })?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Self {
                contract: "cadenza.launcher-nonce-ledger".to_owned(),
                version: crate::LAUNCHER_PROTOCOL_VERSION.to_owned(),
                nonces: BTreeMap::new(),
            },
            Err(error) => {
                return Err(unavailable(format!(
                    "launcher nonce ledger cannot be inspected: {error}"
                )))
            }
        };
        if ledger.contract != "cadenza.launcher-nonce-ledger"
            || ledger.version != crate::LAUNCHER_PROTOCOL_VERSION
            || ledger.nonces.len() > MAXIMUM_NONCE_ENTRIES
        {
            return Err(protocol_invalid(
                "launcher nonce ledger contract is invalid",
            ));
        }
        let now = unix_time_ms()?;
        let previous_len = ledger.nonces.len();
        ledger.nonces.retain(|_, expires_at| *expires_at > now);
        if previous_len != ledger.nonces.len() || !path.exists() {
            ledger.persist(path)?;
        }
        Ok(ledger)
    }

    fn reserve(
        &mut self,
        nonce: String,
        expires_at_unix_ms: u64,
        now_unix_ms: u64,
    ) -> Result<(), CellError> {
        self.nonces
            .retain(|_, expires_at| *expires_at > now_unix_ms);
        if self.nonces.contains_key(&nonce) {
            return Err(denied("activation nonce has already been used"));
        }
        if self.nonces.len() >= MAXIMUM_NONCE_ENTRIES {
            return Err(denied("launcher nonce ledger is at capacity"));
        }
        self.nonces.insert(nonce.clone(), expires_at_unix_ms);
        if let Err(error) = self.persist(Path::new(NONCE_LEDGER_PATH)) {
            self.nonces.remove(&nonce);
            return Err(error);
        }
        Ok(())
    }

    fn persist(&self, path: &Path) -> Result<(), CellError> {
        let parent = path
            .parent()
            .ok_or_else(|| unavailable("launcher nonce ledger path has no parent"))?;
        let parent_metadata = fs::symlink_metadata(parent).map_err(|error| {
            unavailable(format!(
                "launcher state directory cannot be inspected: {error}"
            ))
        })?;
        if !parent_metadata.is_dir()
            || parent_metadata.uid() != 0
            || parent_metadata.permissions().mode() & 0o022 != 0
        {
            return Err(denied(
                "launcher state directory must be root-owned and immutable",
            ));
        }
        let value = serde_json::to_value(self).map_err(|error| {
            protocol_invalid(format!(
                "launcher nonce ledger cannot be serialized: {error}"
            ))
        })?;
        let bytes = canonical_bytes(&value).map_err(|error| {
            protocol_invalid(format!("launcher nonce ledger is not canonical: {error}"))
        })?;
        let temporary =
            parent.join(format!(".launcher-nonces-v0.{}.tmp", std::process::id()));
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)
            .map_err(|error| {
                unavailable(format!("launcher nonce ledger cannot be staged: {error}"))
            })?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| {
                unavailable(format!(
                    "launcher nonce ledger staging permissions cannot be set: {error}"
                ))
            })?;
        let result = file
            .write_all(&bytes)
            .and_then(|()| file.sync_all())
            .and_then(|()| fs::rename(&temporary, path));
        if let Err(error) = result {
            let _ = fs::remove_file(&temporary);
            return Err(unavailable(format!(
                "launcher nonce ledger cannot be committed: {error}"
            )));
        }
        sync_directory(parent)?;
        Ok(())
    }
}

fn sync_directory(path: &Path) -> Result<(), CellError> {
    fs::File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| {
            unavailable(format!(
                "launcher state directory cannot be synced: {error}"
            ))
        })
}

struct ReceivedPacket {
    command: LauncherCommand,
    descriptors: Vec<OwnedFd>,
}

fn receive_packet(fd: RawFd, maximum_bytes: usize) -> Result<ReceivedPacket, CellError> {
    let mut payload = vec![0_u8; maximum_bytes];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    let control_bytes =
        unsafe { libc::CMSG_SPACE((2 * mem::size_of::<RawFd>()) as u32) as usize };
    let mut control = vec![0_u8; control_bytes];
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = control.len();
    let received = unsafe { libc::recvmsg(fd, &mut message, libc::MSG_CMSG_CLOEXEC) };
    if received == 0 {
        return Err(protocol_invalid("launcher client disconnected"));
    }
    if received < 0 {
        return Err(io_failure("receive launcher request"));
    }
    // Adopt transferred descriptors before any fallible packet validation so
    // every rejection path closes the privileged launcher's received copies.
    let descriptors = receive_descriptors(&message)?;
    if message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(protocol_invalid("launcher request exceeded its bound"));
    }
    payload.truncate(usize::try_from(received).expect("positive recvmsg length"));
    let value: serde_json::Value = serde_json::from_slice(&payload).map_err(|error| {
        protocol_invalid(format!("launcher request is invalid JSON: {error}"))
    })?;
    let canonical = canonical_bytes(&value).map_err(|error| {
        protocol_invalid(format!("launcher request is not canonical: {error}"))
    })?;
    if canonical != payload {
        return Err(protocol_invalid("launcher request is not canonical"));
    }
    let command = serde_json::from_value(value).map_err(|error| {
        protocol_invalid(format!("launcher request contract is invalid: {error}"))
    })?;
    Ok(ReceivedPacket {
        command,
        descriptors,
    })
}

fn receive_descriptors(message: &libc::msghdr) -> Result<Vec<OwnedFd>, CellError> {
    let first = unsafe { libc::CMSG_FIRSTHDR(message) };
    if first.is_null() {
        return Ok(Vec::new());
    }
    let header = unsafe { &*first };
    if header.cmsg_level != libc::SOL_SOCKET || header.cmsg_type != libc::SCM_RIGHTS {
        return Err(protocol_invalid(
            "launcher descriptor control message is invalid",
        ));
    }
    let header_bytes = unsafe { libc::CMSG_LEN(0) as usize };
    let data_bytes = header.cmsg_len.checked_sub(header_bytes).ok_or_else(|| {
        protocol_invalid("launcher descriptor control message is invalid")
    })?;
    let control_end = (message.msg_control as usize)
        .checked_add(message.msg_controllen)
        .ok_or_else(|| {
            protocol_invalid("launcher descriptor control message is invalid")
        })?;
    let data_start = unsafe { libc::CMSG_DATA(first) } as usize;
    let available_bytes = control_end.checked_sub(data_start).ok_or_else(|| {
        protocol_invalid("launcher descriptor control message is invalid")
    })?;
    let readable_bytes = data_bytes.min(available_bytes);
    let readable_count = readable_bytes / mem::size_of::<RawFd>();
    let descriptors = unsafe {
        std::slice::from_raw_parts(libc::CMSG_DATA(first).cast::<RawFd>(), readable_count)
    };
    if descriptors.iter().any(|descriptor| *descriptor < 0) {
        return Err(protocol_invalid("launcher descriptor is invalid"));
    }
    let owned = descriptors
        .iter()
        .map(|descriptor| unsafe { OwnedFd::from_raw_fd(*descriptor) })
        .collect::<Vec<_>>();
    if data_bytes == 0
        || data_bytes != readable_bytes
        || data_bytes % mem::size_of::<RawFd>() != 0
        || owned.len() > 2
        || !unsafe { libc::CMSG_NXTHDR(message, first) }.is_null()
    {
        return Err(protocol_invalid(
            "launcher descriptor control message is invalid",
        ));
    }
    Ok(owned)
}

fn send_response(fd: RawFd, response: &LauncherResponse) -> Result<(), CellError> {
    let value = serde_json::to_value(response).map_err(|error| {
        protocol_invalid(format!("launcher response cannot be serialized: {error}"))
    })?;
    let payload = canonical_bytes(&value).map_err(|error| {
        protocol_invalid(format!("launcher response is not canonical: {error}"))
    })?;
    let sent = unsafe {
        libc::send(
            fd,
            payload.as_ptr().cast(),
            payload.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if sent != isize::try_from(payload.len()).expect("bounded response length") {
        return Err(io_failure("send launcher response"));
    }
    Ok(())
}

fn poll_client(fd: RawFd) -> Result<bool, CellError> {
    let mut descriptor = libc::pollfd {
        fd,
        events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
        revents: 0,
    };
    let result = unsafe { libc::poll(&mut descriptor, 1, POLL_INTERVAL_MS) };
    if result < 0 {
        return Err(io_failure("poll launcher client"));
    }
    if descriptor.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
        return Err(protocol_invalid("launcher client disconnected"));
    }
    Ok(descriptor.revents & libc::POLLIN != 0)
}

fn refresh_processes(
    processes: &mut BTreeMap<String, ManagedProcess>,
) -> Result<(), CellError> {
    let now = unix_time_ms()?;
    for process in processes.values_mut() {
        process.refresh()?;
        if process.state == LauncherProcessState::Running
            && now >= process.custody_deadline_unix_ms
        {
            process.terminate(LauncherProcessState::DeadlineExceeded)?;
        }
    }
    Ok(())
}

fn terminate_all(
    processes: &mut BTreeMap<String, ManagedProcess>,
    state: LauncherProcessState,
) {
    for process in processes.values_mut() {
        let _ = process.terminate(state);
    }
}

struct ManagedProcess {
    launch_handle: String,
    bundle_id: String,
    custody_deadline_unix_ms: u64,
    state: LauncherProcessState,
    exit_code: Option<i32>,
    child: Option<Child>,
    stderr: Arc<Mutex<StderrCapture>>,
    stderr_thread: Option<thread::JoinHandle<()>>,
}

impl ManagedProcess {
    fn await_container_ready(&mut self) -> Result<(), CellError> {
        let startup_deadline = unix_time_ms()?
            .saturating_add(STARTUP_TIMEOUT_MS)
            .min(self.custody_deadline_unix_ms);
        loop {
            self.refresh()?;
            if self.state != LauncherProcessState::Running {
                let status = self.status();
                let diagnostics = base64::engine::general_purpose::STANDARD
                    .decode(&status.stderr_base64)
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                    .unwrap_or_else(|_| "invalid stderr encoding".to_owned());
                return Err(unavailable(format!(
                    "runsc exited before container custody: {diagnostics}"
                )));
            }
            let state = Command::new(RUNSC_PATH)
                .args([
                    format!("--root={RUNSC_ROOT}"),
                    "state".to_owned(),
                    self.bundle_id.clone(),
                ])
                .stdin(Stdio::null())
                .output()
                .map_err(|error| {
                    unavailable(format!("cannot inspect runsc state: {error}"))
                })?;
            if state.status.success() {
                let value: serde_json::Value = serde_json::from_slice(&state.stdout)
                    .map_err(|error| {
                        unavailable(format!("runsc state is invalid JSON: {error}"))
                    })?;
                if value.get("status").and_then(serde_json::Value::as_str)
                    == Some("running")
                    && unix_time_ms()? < self.custody_deadline_unix_ms
                {
                    return Ok(());
                }
            }
            if unix_time_ms()? >= startup_deadline {
                return Err(unavailable(
                    "runsc did not establish container custody before startup deadline",
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn refresh(&mut self) -> Result<(), CellError> {
        if self.state != LauncherProcessState::Running {
            return Ok(());
        }
        if let Some(status) = self
            .child
            .as_mut()
            .expect("running process has child")
            .try_wait()
            .map_err(|error| unavailable(format!("cannot inspect runsc: {error}")))?
        {
            let state = if status.success() {
                LauncherProcessState::Exited
            } else {
                LauncherProcessState::Failed
            };
            self.finish(status, state);
        }
        Ok(())
    }

    fn terminate(&mut self, state: LauncherProcessState) -> Result<(), CellError> {
        self.refresh()?;
        if self.state != LauncherProcessState::Running {
            return Ok(());
        }
        let kill_output = Command::new(RUNSC_PATH)
            .args([
                format!("--root={RUNSC_ROOT}"),
                "kill".to_owned(),
                self.bundle_id.clone(),
                "KILL".to_owned(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .output()
            .map_err(|error| unavailable(format!("cannot invoke runsc kill: {error}")))?;
        if !kill_output.status.success() {
            self.refresh()?;
            if self.state != LauncherProcessState::Running {
                return Ok(());
            }
            let diagnostics = String::from_utf8_lossy(&kill_output.stderr);
            return Err(unavailable(format!(
                "runsc kill failed: {}",
                diagnostics.trim()
            )));
        }
        let status = self
            .child
            .as_mut()
            .expect("running process has child")
            .wait()
            .map_err(|error| unavailable(format!("cannot reap runsc: {error}")))?;
        self.finish(status, state);
        Ok(())
    }

    fn finish(&mut self, status: ExitStatus, state: LauncherProcessState) {
        self.exit_code = status.code();
        self.state = state;
        self.child.take();
        if let Some(stderr_thread) = self.stderr_thread.take() {
            let _ = stderr_thread.join();
        }
        self.cleanup_bundle();
    }

    fn cleanup_bundle(&self) {
        let _ = Command::new(RUNSC_PATH)
            .args([
                format!("--root={RUNSC_ROOT}"),
                "delete".to_owned(),
                "--force".to_owned(),
                self.bundle_id.clone(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = fs::remove_dir_all(
            Path::new("/var/lib/cadenza/bundles").join(&self.bundle_id),
        );
    }

    fn status(&self) -> LauncherProcessStatus {
        let capture = self.stderr.lock().expect("stderr capture lock is healthy");
        LauncherProcessStatus {
            launch_handle: self.launch_handle.clone(),
            state: self.state,
            exit_code: self.exit_code,
            stderr_base64: base64::engine::general_purpose::STANDARD
                .encode(&capture.bytes),
            stderr_truncated: capture.truncated,
        }
    }
}

impl Drop for ManagedProcess {
    fn drop(&mut self) {
        if self.child.is_some() {
            let _ = Command::new(RUNSC_PATH)
                .args([
                    format!("--root={RUNSC_ROOT}"),
                    "kill".to_owned(),
                    self.bundle_id.clone(),
                    "KILL".to_owned(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(stderr_thread) = self.stderr_thread.take() {
            let _ = stderr_thread.join();
        }
        self.cleanup_bundle();
    }
}

#[derive(Default)]
struct StderrCapture {
    bytes: Vec<u8>,
    truncated: bool,
}

fn drain_stderr<R: Read>(
    mut reader: R,
    maximum: usize,
    capture: Arc<Mutex<StderrCapture>>,
) {
    let mut buffer = [0_u8; 8 * 1024];
    while let Ok(count) = reader.read(&mut buffer) {
        if count == 0 {
            break;
        }
        let mut state = capture.lock().expect("stderr capture lock is healthy");
        let remaining = maximum.saturating_sub(state.bytes.len());
        let accepted = remaining.min(count);
        state.bytes.extend_from_slice(&buffer[..accepted]);
        state.truncated |= accepted < count;
    }
}

fn read_root_config(path: &Path) -> Result<LauncherServiceConfig, CellError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        unavailable(format!("launcher config cannot be inspected: {error}"))
    })?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(denied(
            "launcher config must be a root-owned immutable file",
        ));
    }
    let bytes = fs::read(path).map_err(|error| {
        unavailable(format!("launcher config cannot be read: {error}"))
    })?;
    let config = serde_json::from_slice(&bytes).map_err(|error| {
        protocol_invalid(format!("launcher config is invalid: {error}"))
    })?;
    validate_service_config(&config)?;
    Ok(config)
}

fn verify_peer(fd: RawFd, config: &LauncherServiceConfig) -> Result<(), CellError> {
    let mut credentials: libc::ucred = unsafe { mem::zeroed() };
    let mut length = mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(io_failure("read launcher peer credentials"));
    }
    if credentials.uid != config.cell_uid || credentials.gid != config.cell_gid {
        return Err(denied("launcher peer credentials are not authorized"));
    }
    Ok(())
}

fn validate_listener(fd: RawFd) -> Result<(), CellError> {
    let mut socket_type = 0_i32;
    let mut length = mem::size_of::<i32>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut socket_type as *mut i32).cast(),
            &mut length,
        )
    };
    let mut accepting = 0_i32;
    let mut accepting_length = mem::size_of::<i32>() as libc::socklen_t;
    let accepting_result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&mut accepting as *mut i32).cast(),
            &mut accepting_length,
        )
    };
    let mut address: libc::sockaddr_un = unsafe { mem::zeroed() };
    let mut address_length = mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
    let address_result = unsafe {
        libc::getsockname(
            fd,
            (&mut address as *mut libc::sockaddr_un).cast(),
            &mut address_length,
        )
    };
    if result != 0
        || socket_type != libc::SOCK_SEQPACKET
        || accepting_result != 0
        || accepting != 1
        || address_result != 0
        || address.sun_family != libc::AF_UNIX as libc::sa_family_t
    {
        return Err(denied("launcher descriptor is not a Unix seqpacket socket"));
    }
    Ok(())
}

fn failure(request_id: String, error: CellError) -> LauncherResponse {
    LauncherResponse::Failure {
        request_id,
        code: format!("{:?}", error.code),
        message: error.message,
    }
}

fn unix_time_ms() -> Result<u64, CellError> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| unavailable("system clock is before Unix epoch"))?
        .as_millis();
    u64::try_from(millis).map_err(|_| unavailable("system clock exceeds launcher range"))
}

fn io_failure(operation: &str) -> CellError {
    unavailable(format!("{operation}: {}", std::io::Error::last_os_error()))
}

fn protocol_invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::LauncherProtocolInvalid, message)
}

fn denied(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::LauncherDenied, message)
}

fn unavailable(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::LauncherUnavailable, message)
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::*;

    #[test]
    fn malformed_packet_closes_transferred_descriptors() {
        let mut sockets = [0_i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    sockets.as_mut_ptr(),
                )
            },
            0
        );
        let sender = unsafe { OwnedFd::from_raw_fd(sockets[0]) };
        let receiver = unsafe { OwnedFd::from_raw_fd(sockets[1]) };
        let mut pipe = [0_i32; 2];
        assert_eq!(
            unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) },
            0
        );
        let read_end = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
        let write_end = unsafe { OwnedFd::from_raw_fd(pipe[1]) };

        send_test_packet(sender.as_raw_fd(), b"{", write_end.as_raw_fd());
        drop(write_end);

        let error = match receive_packet(receiver.as_raw_fd(), 64) {
            Ok(_) => panic!("malformed launcher packet was accepted"),
            Err(error) => error,
        };
        assert_eq!(error.code, CellFailureCode::LauncherProtocolInvalid);

        let mut byte = 0_u8;
        assert_eq!(
            unsafe { libc::read(read_end.as_raw_fd(), (&mut byte as *mut u8).cast(), 1) },
            0,
            "the rejected packet retained its transferred descriptor"
        );
    }

    fn send_test_packet(socket: RawFd, payload: &[u8], descriptor: RawFd) {
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        };
        let descriptor_bytes = mem::size_of::<RawFd>();
        let mut control =
            vec![0_u8; unsafe { libc::CMSG_SPACE(descriptor_bytes as u32) as usize }];
        let mut message: libc::msghdr = unsafe { mem::zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = control.len();
        let header = unsafe { libc::CMSG_FIRSTHDR(&message) };
        assert!(!header.is_null());
        unsafe {
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(descriptor_bytes as u32) as usize;
            std::ptr::write(libc::CMSG_DATA(header).cast::<RawFd>(), descriptor);
        }
        assert_eq!(
            unsafe { libc::sendmsg(socket, &message, libc::MSG_NOSIGNAL) },
            isize::try_from(payload.len()).unwrap()
        );
    }
}
