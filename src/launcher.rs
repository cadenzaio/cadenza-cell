use std::fs::{self, DirEntry, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::containment::{profile_digest_for, recompute_plan_digest};
use crate::{CellError, CellFailureCode, ContainmentPlan, LinuxCapabilities};

const RUNSC_PATH: &str = "/usr/local/libexec/cadenza/runsc";
const BUNDLE_ROOT: &str = "/var/lib/cadenza/bundles";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunscInvocation {
    pub executable: PathBuf,
    pub arguments: Vec<String>,
    pub bundle_directory: PathBuf,
}

pub struct LauncherPolicy;

impl LauncherPolicy {
    pub fn prepare(
        plan: &ContainmentPlan,
        observed_runsc_digest: &str,
    ) -> Result<RunscInvocation, CellError> {
        validate_plan(plan, observed_runsc_digest)?;
        let bundle_directory = Path::new(BUNDLE_ROOT).join(&plan.bundle_id);
        Ok(RunscInvocation {
            executable: PathBuf::from(RUNSC_PATH),
            arguments: vec![
                "--root=/run/cadenza/runsc".to_owned(),
                format!("--platform={}", plan.measurement.runsc_platform),
                "--network=none".to_owned(),
                "--systemd-cgroup".to_owned(),
                "--directfs=false".to_owned(),
                "--overlay2=none".to_owned(),
                "run".to_owned(),
                "--pass-fd=3:3".to_owned(),
                "--pass-fd=4:4".to_owned(),
                "--bundle".to_owned(),
                bundle_directory.display().to_string(),
                plan.bundle_id.clone(),
            ],
            bundle_directory,
        })
    }

    pub fn prepare_verified(
        plan: &ContainmentPlan,
    ) -> Result<RunscInvocation, CellError> {
        let rootfs_path = expected_rootfs_path(&plan.measurement.rootfs_digest)?;
        verify_root_owned_file(
            Path::new(RUNSC_PATH),
            &plan.measurement.runsc_digest,
            "runsc",
        )?;
        let observed_rootfs = Self::digest_rootfs(&rootfs_path)?;
        if observed_rootfs != plan.measurement.rootfs_digest {
            return Err(CellError::new(
                CellFailureCode::LauncherDenied,
                "rootfs digest does not match the containment plan",
            ));
        }
        Self::prepare(plan, &plan.measurement.runsc_digest)
    }

    pub fn digest_rootfs(path: &Path) -> Result<String, CellError> {
        let metadata = fs::symlink_metadata(path).map_err(rootfs_error)?;
        if !metadata.is_dir() || file_is_mutable_by_untrusted_user(&metadata) {
            return Err(CellError::new(
                CellFailureCode::LauncherDenied,
                "rootfs is not a root-owned immutable directory",
            ));
        }
        let mut entries = Vec::new();
        collect_tree_entries(path, path, &mut entries)?;
        entries.sort_by(|left, right| left.0.cmp(&right.0));
        let mut hasher = Sha256::new();
        hasher.update(b"cadenza.rootfs-tree-v0\0");
        for (relative, entry) in entries {
            hash_tree_entry(&mut hasher, &relative, &entry)?;
        }
        Ok(format!("sha256:{:x}", hasher.finalize()))
    }
}

fn validate_plan(
    plan: &ContainmentPlan,
    observed_runsc_digest: &str,
) -> Result<(), CellError> {
    let expected_arguments = vec![
        "/opt/cadenza/bin/cadenza-chamber".to_owned(),
        "serve".to_owned(),
        "--cell-protocol-fd".to_owned(),
        "3".to_owned(),
        "--execution-custody-fd".to_owned(),
        "4".to_owned(),
        "--maximum-frame-bytes".to_owned(),
        plan.measurement.maximum_frame_bytes.to_string(),
    ];
    let expected_env = ["HOME=/", "LANG=C.UTF-8", "NODE_ENV=production", "TZ=UTC"];
    let empty = LinuxCapabilities {
        bounding: vec![],
        effective: vec![],
        inheritable: vec![],
        permitted: vec![],
        ambient: vec![],
    };
    let recomputed = recompute_plan_digest(plan)?;
    let expected_profile_digest = profile_digest_for(&plan.profile)?;
    let expected_bundle_id = format!(
        "{}-epoch-{}",
        plan.measurement.chamber_key, plan.measurement.image_epoch
    );
    let expected_namespaces = ["pid", "network", "mount", "ipc", "uts", "user", "cgroup"];
    let expected_measurement_namespaces =
        ["cgroup", "ipc", "mount", "network", "pid", "user", "uts"];
    let expected_mounts = ["/proc", "/sys", "/dev", "/dev/pts", "/dev/shm", "/tmp"];
    let expected_masked_paths = [
        "/proc/acpi",
        "/proc/asound",
        "/proc/kcore",
        "/proc/keys",
        "/proc/latency_stats",
        "/proc/timer_list",
        "/proc/timer_stats",
        "/proc/sched_debug",
        "/sys/firmware",
    ];
    let expected_readonly_paths = [
        "/proc/bus",
        "/proc/fs",
        "/proc/irq",
        "/proc/sys",
        "/proc/sysrq-trigger",
    ];
    let expected_rootfs_path = expected_rootfs_path(&plan.measurement.rootfs_digest)?;
    if plan.contract != "cadenza.containment-plan"
        || plan.version != "0.1.0"
        || !matches!(
            plan.profile.as_str(),
            "trusted_control_v0" | "source_isolated_v0"
        )
        || plan.profile_digest != expected_profile_digest
        || plan.measurement.profile_digest != plan.profile_digest
        || plan.plan_digest != recomputed
        || plan.measurement.plan_digest != plan.plan_digest
        || plan.measurement.runsc_digest != observed_runsc_digest
        || plan.measurement.contract != "cadenza.containment-measurement"
        || plan.measurement.version != "0.1.0"
        || plan.measurement.profile != plan.profile
        || plan.measurement.issued_at_unix_ms >= plan.measurement.expires_at_unix_ms
        || plan.measurement.environment_key.is_empty()
        || plan.measurement.cell_key.is_empty()
        || plan.measurement.chamber_key.is_empty()
        || plan.measurement.activation_nonce.is_empty()
        || plan.measurement.image_epoch == 0
        || plan.measurement.authority_revision == 0
        || plan.measurement.artifact_digests.is_empty()
        || !matches!(plan.measurement.runsc_platform.as_str(), "systrap" | "kvm")
        || plan.bundle_id != expected_bundle_id
        || plan.oci.oci_version != "1.2.1"
        || plan.oci.hostname != "cadenza-chamber"
        || plan.oci.root.path != expected_rootfs_path.display().to_string()
        || !plan.oci.root.readonly
        || plan.oci.process.terminal
        || plan.oci.process.user.uid == 0
        || plan.oci.process.user.gid == 0
        || !plan.oci.process.no_new_privileges
        || plan.oci.process.capabilities != empty
        || plan.oci.process.args != expected_arguments
        || plan.oci.process.env != expected_env
        || plan.oci.process.cwd != "/"
        || plan.measurement.network_mode != "none"
        || !plan.measurement.readonly_rootfs
        || !plan.measurement.no_new_privileges
        || plan.measurement.uid != plan.oci.process.user.uid
        || plan.measurement.gid != plan.oci.process.user.gid
        || plan.oci.linux.uid_mappings.len() != 1
        || plan.oci.linux.gid_mappings.len() != 1
        || plan.measurement.uid_mapping.container_id != 0
        || plan.measurement.uid_mapping.host_id != 100_000
        || plan.measurement.uid_mapping.size != 65_536
        || plan.measurement.gid_mapping.container_id != 0
        || plan.measurement.gid_mapping.host_id != 100_000
        || plan.measurement.gid_mapping.size != 65_536
        || plan.measurement.cgroup_driver != "systemd_v2"
        || plan.oci.linux.uid_mappings[0].container_id
            != plan.measurement.uid_mapping.container_id
        || plan.oci.linux.uid_mappings[0].host_id != plan.measurement.uid_mapping.host_id
        || plan.oci.linux.uid_mappings[0].size != plan.measurement.uid_mapping.size
        || plan.oci.linux.gid_mappings[0].container_id
            != plan.measurement.gid_mapping.container_id
        || plan.oci.linux.gid_mappings[0].host_id != plan.measurement.gid_mapping.host_id
        || plan.oci.linux.gid_mappings[0].size != plan.measurement.gid_mapping.size
        || plan.oci.linux.cgroups_path
            != format!("system.slice:cadenza:{}", plan.bundle_id)
        || plan.measurement.cgroups_path != plan.oci.linux.cgroups_path
        || !plan.measurement.linux_capabilities.is_empty()
        || plan.measurement.environment_keys != ["HOME", "LANG", "NODE_ENV", "TZ"]
        || plan.measurement.namespaces != expected_measurement_namespaces
        || plan
            .oci
            .linux
            .namespaces
            .iter()
            .map(|namespace| namespace.namespace_type.as_str())
            .ne(expected_namespaces)
        || plan
            .oci
            .mounts
            .iter()
            .map(|mount| mount.destination.as_str())
            .ne(expected_mounts)
        || !plan.oci.mounts.iter().all(|mount| {
            matches!(
                mount.mount_type.as_str(),
                "proc" | "sysfs" | "tmpfs" | "devpts"
            )
        })
        || plan.oci.linux.masked_paths != expected_masked_paths
        || plan.oci.linux.readonly_paths != expected_readonly_paths
        || plan.oci.linux.resources.memory.get("limit")
            != i64::try_from(plan.measurement.memory_limit_bytes)
                .ok()
                .as_ref()
        || plan.oci.linux.resources.memory.len() != 1
        || plan.oci.linux.resources.cpu.get("period") != Some(&100_000)
        || plan.oci.linux.resources.cpu.get("quota")
            != Some(&plan.measurement.cpu_quota_micros)
        || plan.oci.linux.resources.cpu.len() != 2
        || plan.oci.linux.resources.pids.get("limit")
            != Some(&i64::from(plan.measurement.pids_limit))
        || plan.oci.linux.resources.pids.len() != 1
        || plan.oci.annotations.get("io.cadenza.profile") != Some(&plan.profile)
        || plan.oci.annotations.get("io.cadenza.profile-digest")
            != Some(&plan.profile_digest)
        || plan.oci.annotations.get("io.cadenza.runsc-digest")
            != Some(&plan.measurement.runsc_digest)
        || plan.oci.annotations.get("io.cadenza.rootfs-digest")
            != Some(&plan.measurement.rootfs_digest)
        || plan.oci.annotations.get("io.cadenza.maximum-stderr-bytes")
            != Some(&plan.measurement.maximum_stderr_bytes.to_string())
        || plan.oci.annotations.get("io.cadenza.maximum-frame-bytes")
            != Some(&plan.measurement.maximum_frame_bytes.to_string())
        || plan.oci.annotations.get("io.cadenza.bundle-id") != Some(&plan.bundle_id)
        || plan.oci.annotations.len() != 7
    {
        return Err(CellError::new(
            CellFailureCode::LauncherDenied,
            "containment plan violates trusted launcher policy",
        ));
    }
    Ok(())
}

fn expected_rootfs_path(digest: &str) -> Result<PathBuf, CellError> {
    let hex = digest.strip_prefix("sha256:").ok_or_else(|| {
        CellError::new(CellFailureCode::DigestInvalid, "rootfs digest is invalid")
    })?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(CellError::new(
            CellFailureCode::DigestInvalid,
            "rootfs digest is invalid",
        ));
    }
    Ok(Path::new("/var/lib/cadenza/rootfs").join(format!("sha256-{hex}")))
}

fn collect_tree_entries(
    root: &Path,
    directory: &Path,
    entries: &mut Vec<(String, DirEntry)>,
) -> Result<(), CellError> {
    for entry in fs::read_dir(directory).map_err(rootfs_error)? {
        let entry = entry.map_err(rootfs_error)?;
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .expect("rootfs entry remains below root")
            .to_str()
            .ok_or_else(|| {
                CellError::new(
                    CellFailureCode::LauncherDenied,
                    "rootfs contains a non-UTF-8 path",
                )
            })?
            .to_owned();
        let metadata = fs::symlink_metadata(&path).map_err(rootfs_error)?;
        if metadata.file_type().is_symlink()
            || (!metadata.is_dir() && !metadata.is_file())
            || file_is_mutable_by_untrusted_user(&metadata)
        {
            return Err(CellError::new(
                CellFailureCode::LauncherDenied,
                "rootfs contains a mutable, linked, or special entry",
            ));
        }
        if metadata.is_dir() {
            collect_tree_entries(root, &path, entries)?;
        }
        entries.push((relative, entry));
    }
    Ok(())
}

fn hash_tree_entry(
    hasher: &mut Sha256,
    relative: &str,
    entry: &DirEntry,
) -> Result<(), CellError> {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    let metadata = entry.metadata().map_err(rootfs_error)?;
    hasher.update(if metadata.is_dir() { b"d" } else { b"f" });
    hasher.update((relative.len() as u64).to_be_bytes());
    hasher.update(relative.as_bytes());
    #[cfg(unix)]
    hasher.update((metadata.permissions().mode() & 0o7777).to_be_bytes());
    #[cfg(not(unix))]
    hasher.update(0_u32.to_be_bytes());
    if metadata.is_file() {
        hasher.update(metadata.len().to_be_bytes());
        let mut file = File::open(entry.path()).map_err(rootfs_error)?;
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let count = file.read(&mut buffer).map_err(rootfs_error)?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
        }
    }
    Ok(())
}

fn rootfs_error(error: std::io::Error) -> CellError {
    CellError::new(
        CellFailureCode::LauncherDenied,
        format!("cannot measure rootfs: {error}"),
    )
}

fn verify_root_owned_file(
    path: &Path,
    expected_digest: &str,
    role: &str,
) -> Result<(), CellError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        CellError::new(
            CellFailureCode::LauncherDenied,
            format!("cannot inspect {role} input: {error}"),
        )
    })?;
    if !metadata.file_type().is_file() || file_is_mutable_by_untrusted_user(&metadata) {
        return Err(CellError::new(
            CellFailureCode::LauncherDenied,
            format!("{role} input is not a root-owned immutable regular file"),
        ));
    }
    let mut file = File::open(path).map_err(|error| {
        CellError::new(
            CellFailureCode::LauncherDenied,
            format!("cannot open {role} input: {error}"),
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer).map_err(|error| {
            CellError::new(
                CellFailureCode::LauncherDenied,
                format!("cannot hash {role} input: {error}"),
            )
        })?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let observed = format!("sha256:{:x}", hasher.finalize());
    if observed != expected_digest {
        return Err(CellError::new(
            CellFailureCode::LauncherDenied,
            format!("{role} digest does not match the containment plan"),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn file_is_mutable_by_untrusted_user(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    metadata.uid() != 0 || metadata.permissions().mode() & 0o022 != 0
}

#[cfg(not(unix))]
fn file_is_mutable_by_untrusted_user(_: &fs::Metadata) -> bool {
    true
}
