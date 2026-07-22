#![cfg(target_os = "linux")]

use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use cadenza_cell::{
    build_trusted_control_plan, ArtifactIdentity, CellIdentity, ChamberClient,
    ContainmentLimits, ContainmentPlanRequest, LauncherPolicy,
};

#[test]
#[ignore = "measures a root-owned Linux rootfs fixture during provisioning"]
fn provisioned_rootfs_fixture_uses_authority_measurement() {
    let path = std::path::PathBuf::from(required_env("CADENZA_ROOTFS_TO_MEASURE"));
    println!("{}", LauncherPolicy::digest_rootfs(&path).unwrap());
}

#[test]
#[ignore = "requires the provisioned root-owned Linux gVisor fixture"]
fn contained_chamber_communicates_only_through_inherited_descriptor() {
    assert_eq!(unsafe { effective_uid() }, 0, "run this proof as root");
    let runsc_digest = required_env("CADENZA_RUNSC_DIGEST");
    let chamber_digest = required_env("CADENZA_CHAMBER_DIGEST");
    let rootfs_staging = std::path::PathBuf::from(required_env("CADENZA_ROOTFS_STAGING"));
    let rootfs_digest = LauncherPolicy::digest_rootfs(&rootfs_staging).unwrap();
    let rootfs_path = std::path::Path::new("/var/lib/cadenza/rootfs").join(format!(
        "sha256-{}",
        rootfs_digest.strip_prefix("sha256:").unwrap()
    ));
    if rootfs_path.exists() {
        fs::remove_dir_all(&rootfs_path).unwrap();
    }
    fs::rename(&rootfs_staging, &rootfs_path).unwrap();
    let now = unix_time_ms();
    let plan = build_trusted_control_plan(ContainmentPlanRequest {
        cell: CellIdentity {
            environment_key: "environment.linux.conformance".to_owned(),
            cell_key: "cell.linux.control.1".to_owned(),
            trust_profile: "trusted_control".to_owned(),
            cell_public_key_ref: "keyref://linux/cell/control/1".to_owned(),
        },
        chamber_key: "chamber.linux.control.0001".to_owned(),
        image_epoch: 1,
        authority_revision: 1,
        activation_nonce: "activation.linux.conformance.0001".to_owned(),
        runsc_digest: runsc_digest.clone(),
        runsc_platform: "systrap".to_owned(),
        rootfs_digest,
        artifacts: vec![ArtifactIdentity {
            artifact_key: "artifact.cadenza.chamber".to_owned(),
            digest: chamber_digest,
        }],
        limits: ContainmentLimits {
            memory_limit_bytes: 268_435_456,
            cpu_quota_micros: 100_000,
            pids_limit: 32,
            maximum_stderr_bytes: 65_536,
            maximum_frame_bytes: 1_048_576,
        },
        issued_at_unix_ms: now.saturating_sub(1_000),
        expires_at_unix_ms: now + 60_000,
    })
    .unwrap();
    let invocation = LauncherPolicy::prepare_verified(&plan).unwrap();
    fs::create_dir_all(&invocation.bundle_directory).unwrap();
    fs::write(
        invocation.bundle_directory.join("config.json"),
        serde_json::to_vec(&plan.oci).unwrap(),
    )
    .unwrap();

    let (cell_io, chamber_io) = UnixStream::pair().unwrap();
    let source_fd = chamber_io.as_raw_fd();
    let mut command = Command::new(&invocation.executable);
    command.args(&invocation.arguments);
    // The launcher contract reserves host descriptor 3 for the chamber channel.
    unsafe {
        command.pre_exec(move || {
            if duplicate_fd(source_fd, 3) < 0 || set_fd_flags(3, 2, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut runsc = command.spawn().unwrap();
    drop(chamber_io);
    let mut client = ChamberClient::new(cell_io, 1_048_576).unwrap();

    client.hello().unwrap();
    verify_cgroup_limits(&plan);
    assert_eq!(client.status().unwrap(), ("created".to_owned(), None));
    client.stop().unwrap();

    let status = runsc.wait().unwrap();
    assert!(status.success(), "runsc exited with {status}");
}

#[test]
#[ignore = "requires the provisioned root-owned Linux gVisor fixture"]
fn hostile_boundary_probe_passes_before_protocol_start() {
    assert_eq!(unsafe { effective_uid() }, 0, "run this proof as root");
    let runsc_digest = required_env("CADENZA_RUNSC_DIGEST");
    let probe_digest = required_env("CADENZA_PROBE_DIGEST");
    let rootfs_staging =
        std::path::PathBuf::from(required_env("CADENZA_PROBE_ROOTFS_STAGING"));
    let rootfs_digest = LauncherPolicy::digest_rootfs(&rootfs_staging).unwrap();
    let rootfs_path = std::path::Path::new("/var/lib/cadenza/rootfs").join(format!(
        "sha256-{}",
        rootfs_digest.strip_prefix("sha256:").unwrap()
    ));
    if rootfs_path.exists() {
        fs::remove_dir_all(&rootfs_path).unwrap();
    }
    fs::rename(&rootfs_staging, &rootfs_path).unwrap();
    let now = unix_time_ms();
    let plan = build_trusted_control_plan(ContainmentPlanRequest {
        cell: CellIdentity {
            environment_key: "environment.linux.conformance".to_owned(),
            cell_key: "cell.linux.control.1".to_owned(),
            trust_profile: "trusted_control".to_owned(),
            cell_public_key_ref: "keyref://linux/cell/control/1".to_owned(),
        },
        chamber_key: "chamber.linux.probe.0001".to_owned(),
        image_epoch: 1,
        authority_revision: 1,
        activation_nonce: "activation.linux.probe.0001".to_owned(),
        runsc_digest: runsc_digest.clone(),
        runsc_platform: "systrap".to_owned(),
        rootfs_digest,
        artifacts: vec![ArtifactIdentity {
            artifact_key: "artifact.cadenza.containment-probe".to_owned(),
            digest: probe_digest,
        }],
        limits: ContainmentLimits {
            memory_limit_bytes: 268_435_456,
            cpu_quota_micros: 100_000,
            pids_limit: 32,
            maximum_stderr_bytes: 65_536,
            maximum_frame_bytes: 1_048_576,
        },
        issued_at_unix_ms: now.saturating_sub(1_000),
        expires_at_unix_ms: now + 60_000,
    })
    .unwrap();
    let invocation = LauncherPolicy::prepare_verified(&plan).unwrap();
    fs::create_dir_all(&invocation.bundle_directory).unwrap();
    fs::write(
        invocation.bundle_directory.join("config.json"),
        serde_json::to_vec(&plan.oci).unwrap(),
    )
    .unwrap();
    let (cell_io, chamber_io) = UnixStream::pair().unwrap();
    let source_fd = chamber_io.as_raw_fd();
    let mut command = Command::new(&invocation.executable);
    command.args(&invocation.arguments);
    unsafe {
        command.pre_exec(move || {
            if duplicate_fd(source_fd, 3) < 0 || set_fd_flags(3, 2, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut runsc = command.spawn().unwrap();
    drop(chamber_io);
    let mut client = ChamberClient::new(cell_io, 1_048_576).unwrap();

    client.hello().unwrap();
    verify_cgroup_limits(&plan);
    assert_eq!(client.status().unwrap(), ("created".to_owned(), None));
    client.stop().unwrap();

    let status = runsc.wait().unwrap();
    assert!(status.success(), "runsc exited with {status}");
}

fn verify_cgroup_limits(plan: &cadenza_cell::ContainmentPlan) {
    let cgroup = find_cgroup(std::path::Path::new("/sys/fs/cgroup"), &plan.bundle_id, 0)
        .unwrap_or_else(|| panic!("cgroup for {} was not created", plan.bundle_id));
    assert_eq!(
        fs::read_to_string(cgroup.join("memory.max"))
            .unwrap()
            .trim(),
        plan.measurement.memory_limit_bytes.to_string()
    );
    assert_eq!(
        fs::read_to_string(cgroup.join("pids.max")).unwrap().trim(),
        plan.measurement.pids_limit.to_string()
    );
    assert_eq!(
        fs::read_to_string(cgroup.join("cpu.max")).unwrap().trim(),
        format!("{} 100000", plan.measurement.cpu_quota_micros)
    );
}

fn find_cgroup(
    root: &std::path::Path,
    bundle_id: &str,
    depth: usize,
) -> Option<std::path::PathBuf> {
    if depth > 4 {
        return None;
    }
    for entry in fs::read_dir(root).ok()?.filter_map(Result::ok) {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if entry.file_name().to_string_lossy().contains(bundle_id) {
            return Some(path);
        }
        if let Some(found) = find_cgroup(&path, bundle_id, depth + 1) {
            return Some(found);
        }
    }
    None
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

unsafe extern "C" {
    #[link_name = "geteuid"]
    fn effective_uid() -> u32;
    #[link_name = "dup2"]
    fn duplicate_fd(old_fd: i32, new_fd: i32) -> i32;
    #[link_name = "fcntl"]
    fn set_fd_flags(fd: i32, command: i32, value: i32) -> i32;
}
