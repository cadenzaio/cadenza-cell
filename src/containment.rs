use std::collections::{BTreeMap, BTreeSet};

use cadenza_chamber::{canonical_sha256, ContainmentMeasurement, LinuxIdentityMapping};
use serde_json::{json, to_value};

use crate::{
    CellError, CellFailureCode, ContainmentPlan, ContainmentPlanRequest,
    LinuxCapabilities, LinuxIdMapping, LinuxNamespace, LinuxResources, OciConfig,
    OciLinux, OciMount, OciProcess, OciRoot, OciUser,
};

const TRUSTED_CONTROL_PROFILE: &str = "trusted_control_v0";
const SOURCE_ISOLATED_PROFILE: &str = "source_isolated_v0";
const UID: u32 = 65_532;
const GID: u32 = 65_532;
const MINIMUM_MEMORY: u64 = 64 * 1024 * 1024;
const MAXIMUM_MEMORY: u64 = 16 * 1024 * 1024 * 1024;
const MAXIMUM_ARTIFACTS: usize = 32;
const MAXIMUM_STDERR_BYTES: u64 = 512 * 1024;
const MAXIMUM_FRAME_BYTES: u64 = 16 * 1024 * 1024;

pub fn profile_digest() -> String {
    let descriptor = json!({
        "profile": TRUSTED_CONTROL_PROFILE,
        "version": "0.1.0",
        "runtime": "runsc",
        "network": "none",
        "cgroup_driver": "systemd_v2",
        "rootfs": "readonly",
        "rootfs_format": "content_addressed_tree_v0",
        "directfs": false,
        "uid": UID,
        "gid": GID,
        "capabilities": [],
        "no_new_privileges": true,
        "environment_keys": ["HOME", "LANG", "NODE_ENV", "TZ"],
        "namespaces": ["cgroup", "ipc", "mount", "network", "pid", "user", "uts"],
        "entrypoint": [
            "/opt/cadenza/bin/cadenza-chamber",
            "serve",
            "--cell-protocol-fd",
            "3",
            "--execution-custody-fd",
            "4",
            "--maximum-frame-bytes",
            "SIGNED_LIMIT"
        ]
    });
    canonical_sha256(&descriptor).expect("static profile descriptor is canonical")
}

pub fn source_isolated_profile_digest() -> String {
    let descriptor = json!({
        "profile": SOURCE_ISOLATED_PROFILE,
        "version": "0.1.0",
        "runtime": "runsc",
        "network": "none",
        "cgroup_driver": "systemd_v2",
        "rootfs": "readonly",
        "rootfs_format": "content_addressed_tree_v0",
        "directfs": false,
        "uid": UID,
        "gid": GID,
        "capabilities": [],
        "no_new_privileges": true,
        "authority_access": false,
        "environment_keys": ["HOME", "LANG", "NODE_ENV", "TZ"],
        "namespaces": ["cgroup", "ipc", "mount", "network", "pid", "user", "uts"],
        "entrypoint": [
            "/opt/cadenza/bin/cadenza-chamber",
            "serve",
            "--cell-protocol-fd",
            "3",
            "--execution-custody-fd",
            "4",
            "--maximum-frame-bytes",
            "SIGNED_LIMIT"
        ]
    });
    canonical_sha256(&descriptor).expect("static source profile descriptor is canonical")
}

pub fn build_trusted_control_plan(
    request: ContainmentPlanRequest,
) -> Result<ContainmentPlan, CellError> {
    build_plan(request, TRUSTED_CONTROL_PROFILE)
}

pub fn build_source_isolated_plan(
    request: ContainmentPlanRequest,
) -> Result<ContainmentPlan, CellError> {
    build_plan(request, SOURCE_ISOLATED_PROFILE)
}

fn build_plan(
    mut request: ContainmentPlanRequest,
    profile: &str,
) -> Result<ContainmentPlan, CellError> {
    validate_request(&request, profile)?;
    request
        .artifacts
        .sort_by(|left, right| left.artifact_key.cmp(&right.artifact_key));
    let bundle_id = format!("{}-epoch-{}", request.chamber_key, request.image_epoch);
    let profile_digest = profile_digest_for(profile)?;
    let oci = build_oci(&request, &bundle_id, profile, &profile_digest)?;
    let mut measurement = ContainmentMeasurement {
        contract: "cadenza.containment-measurement".to_owned(),
        version: "0.1.0".to_owned(),
        environment_key: request.cell.environment_key,
        cell_key: request.cell.cell_key,
        chamber_key: request.chamber_key,
        image_epoch: request.image_epoch,
        authority_revision: request.authority_revision,
        activation_nonce: request.activation_nonce,
        profile: profile.to_owned(),
        profile_digest: profile_digest.clone(),
        plan_digest: String::new(),
        runsc_digest: request.runsc_digest,
        runsc_platform: request.runsc_platform,
        rootfs_digest: request.rootfs_digest,
        artifact_digests: request
            .artifacts
            .into_iter()
            .map(|artifact| artifact.digest)
            .collect(),
        namespaces: namespace_names(&oci),
        network_mode: "none".to_owned(),
        readonly_rootfs: oci.root.readonly,
        no_new_privileges: oci.process.no_new_privileges,
        uid: oci.process.user.uid,
        gid: oci.process.user.gid,
        uid_mapping: LinuxIdentityMapping {
            container_id: oci.linux.uid_mappings[0].container_id,
            host_id: oci.linux.uid_mappings[0].host_id,
            size: oci.linux.uid_mappings[0].size,
        },
        gid_mapping: LinuxIdentityMapping {
            container_id: oci.linux.gid_mappings[0].container_id,
            host_id: oci.linux.gid_mappings[0].host_id,
            size: oci.linux.gid_mappings[0].size,
        },
        cgroup_driver: "systemd_v2".to_owned(),
        cgroups_path: oci.linux.cgroups_path.clone(),
        linux_capabilities: vec![],
        environment_keys: ["HOME", "LANG", "NODE_ENV", "TZ"]
            .map(str::to_owned)
            .to_vec(),
        memory_limit_bytes: request.limits.memory_limit_bytes,
        cpu_quota_micros: request.limits.cpu_quota_micros,
        pids_limit: request.limits.pids_limit,
        maximum_stderr_bytes: request.limits.maximum_stderr_bytes,
        maximum_frame_bytes: request.limits.maximum_frame_bytes,
        issued_at_unix_ms: request.issued_at_unix_ms,
        expires_at_unix_ms: request.expires_at_unix_ms,
    };
    let digest = digest_plan(profile, &bundle_id, &oci, &measurement)?;
    measurement.plan_digest = digest.clone();
    Ok(ContainmentPlan {
        contract: "cadenza.containment-plan".to_owned(),
        version: "0.1.0".to_owned(),
        profile: profile.to_owned(),
        profile_digest,
        plan_digest: digest,
        bundle_id,
        oci,
        measurement,
    })
}

pub(crate) fn recompute_plan_digest(plan: &ContainmentPlan) -> Result<String, CellError> {
    digest_plan(&plan.profile, &plan.bundle_id, &plan.oci, &plan.measurement)
}

fn digest_plan(
    profile: &str,
    bundle_id: &str,
    oci: &OciConfig,
    measurement: &ContainmentMeasurement,
) -> Result<String, CellError> {
    let mut measurement_value = to_value(measurement).map_err(|error| {
        CellError::new(
            CellFailureCode::PlanInvalid,
            format!("measurement cannot be serialized: {error}"),
        )
    })?;
    measurement_value
        .as_object_mut()
        .expect("measurement serializes as an object")
        .remove("plan_digest");
    let profile_digest = profile_digest_for(profile)?;
    let value = json!({
        "contract": "cadenza.containment-plan",
        "version": "0.1.0",
        "profile": profile,
        "profile_digest": profile_digest,
        "bundle_id": bundle_id,
        "oci": oci,
        "measurement": measurement_value,
    });
    canonical_sha256(&value).map_err(|error| {
        CellError::new(
            CellFailureCode::PlanInvalid,
            format!("containment plan is not canonical: {error}"),
        )
    })
}

fn validate_request(
    request: &ContainmentPlanRequest,
    profile: &str,
) -> Result<(), CellError> {
    profile_digest_for(profile)?;
    let valid_cell_profile = match profile {
        TRUSTED_CONTROL_PROFILE => request.cell.trust_profile == "trusted_control",
        SOURCE_ISOLATED_PROFILE => {
            matches!(
                request.cell.trust_profile.as_str(),
                "trusted_control" | "standard"
            )
        }
        _ => false,
    };
    if !valid_identity_key(&request.cell.environment_key)
        || !valid_identity_key(&request.cell.cell_key)
        || !valid_cell_profile
        || request.cell.cell_public_key_ref.trim().is_empty()
        || !valid_identity_key(&request.chamber_key)
        || !valid_identity_key(&request.activation_nonce)
        || request.image_epoch == 0
        || request.authority_revision == 0
        || request.issued_at_unix_ms >= request.expires_at_unix_ms
    {
        return Err(invalid(
            "containment request identity or validity is invalid",
        ));
    }
    for digest in [&request.runsc_digest, &request.rootfs_digest] {
        validate_digest(digest)?;
    }
    if !matches!(request.runsc_platform.as_str(), "systrap" | "kvm") {
        return Err(invalid("runsc platform must be systrap or kvm"));
    }
    if request.artifacts.is_empty() || request.artifacts.len() > MAXIMUM_ARTIFACTS {
        return Err(invalid("artifact set is empty or exceeds profile bounds"));
    }
    let mut keys = BTreeSet::new();
    let mut digests = BTreeSet::new();
    for artifact in &request.artifacts {
        if !valid_identity_key(&artifact.artifact_key)
            || !keys.insert(&artifact.artifact_key)
            || !digests.insert(&artifact.digest)
        {
            return Err(invalid("artifact identities and digests must be unique"));
        }
        validate_digest(&artifact.digest)?;
        if profile == SOURCE_ISOLATED_PROFILE
            && artifact.artifact_key == "artifact.cadenza.authority-gateway"
        {
            return Err(invalid(
                "source isolation forbids the privileged authority gateway artifact",
            ));
        }
    }
    let limits = &request.limits;
    if !(MINIMUM_MEMORY..=MAXIMUM_MEMORY).contains(&limits.memory_limit_bytes)
        || limits.cpu_quota_micros == 0
        || !(8..=256).contains(&limits.pids_limit)
        || limits.maximum_stderr_bytes == 0
        || limits.maximum_stderr_bytes > MAXIMUM_STDERR_BYTES
        || limits.maximum_frame_bytes == 0
        || limits.maximum_frame_bytes > MAXIMUM_FRAME_BYTES
    {
        return Err(invalid(
            "containment resource limits are outside profile bounds",
        ));
    }
    Ok(())
}

fn valid_identity_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 160
        && value.as_bytes()[0].is_ascii_lowercase()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'-')
        })
}

fn build_oci(
    request: &ContainmentPlanRequest,
    bundle_id: &str,
    profile: &str,
    profile_digest: &str,
) -> Result<OciConfig, CellError> {
    let memory_limit = i64::try_from(request.limits.memory_limit_bytes)
        .map_err(|_| invalid("memory limit exceeds OCI range"))?;
    let pids_limit = i64::from(request.limits.pids_limit);
    let empty_capabilities = LinuxCapabilities {
        bounding: vec![],
        effective: vec![],
        inheritable: vec![],
        permitted: vec![],
        ambient: vec![],
    };
    let mut memory = BTreeMap::new();
    memory.insert("limit".to_owned(), memory_limit);
    let mut cpu = BTreeMap::new();
    cpu.insert("period".to_owned(), 100_000);
    cpu.insert("quota".to_owned(), request.limits.cpu_quota_micros);
    let mut pids = BTreeMap::new();
    pids.insert("limit".to_owned(), pids_limit);
    let namespaces = ["pid", "network", "mount", "ipc", "uts", "user", "cgroup"]
        .map(|namespace_type| LinuxNamespace {
            namespace_type: namespace_type.to_owned(),
        })
        .to_vec();
    let mounts = vec![
        mount("/proc", "proc", "proc", ["nosuid", "noexec", "nodev"]),
        mount(
            "/sys",
            "sysfs",
            "sysfs",
            ["ro", "nosuid", "noexec", "nodev"],
        ),
        mount(
            "/dev",
            "tmpfs",
            "tmpfs",
            ["nosuid", "strictatime", "mode=755", "size=65536k"],
        ),
        mount(
            "/dev/pts",
            "devpts",
            "devpts",
            [
                "nosuid",
                "noexec",
                "newinstance",
                "ptmxmode=0666",
                "mode=0620",
            ],
        ),
        mount(
            "/dev/shm",
            "tmpfs",
            "shm",
            ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"],
        ),
        mount(
            "/tmp",
            "tmpfs",
            "tmpfs",
            ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"],
        ),
    ];
    let mut annotations = BTreeMap::new();
    annotations.insert("io.cadenza.profile".to_owned(), profile.to_owned());
    annotations.insert(
        "io.cadenza.profile-digest".to_owned(),
        profile_digest.to_owned(),
    );
    annotations.insert(
        "io.cadenza.runsc-digest".to_owned(),
        request.runsc_digest.clone(),
    );
    annotations.insert(
        "io.cadenza.rootfs-digest".to_owned(),
        request.rootfs_digest.clone(),
    );
    annotations.insert(
        "io.cadenza.maximum-stderr-bytes".to_owned(),
        request.limits.maximum_stderr_bytes.to_string(),
    );
    annotations.insert(
        "io.cadenza.maximum-frame-bytes".to_owned(),
        request.limits.maximum_frame_bytes.to_string(),
    );
    annotations.insert("io.cadenza.bundle-id".to_owned(), bundle_id.to_owned());

    Ok(OciConfig {
        oci_version: "1.2.1".to_owned(),
        process: OciProcess {
            terminal: false,
            user: OciUser { uid: UID, gid: GID },
            args: vec![
                "/opt/cadenza/bin/cadenza-chamber".to_owned(),
                "serve".to_owned(),
                "--cell-protocol-fd".to_owned(),
                "3".to_owned(),
                "--execution-custody-fd".to_owned(),
                "4".to_owned(),
                "--maximum-frame-bytes".to_owned(),
                request.limits.maximum_frame_bytes.to_string(),
            ],
            env: ["HOME=/", "LANG=C.UTF-8", "NODE_ENV=production", "TZ=UTC"]
                .map(str::to_owned)
                .to_vec(),
            cwd: "/".to_owned(),
            capabilities: empty_capabilities,
            no_new_privileges: true,
        },
        root: OciRoot {
            path: rootfs_tree_path(&request.rootfs_digest),
            readonly: true,
        },
        hostname: "cadenza-chamber".to_owned(),
        mounts,
        linux: OciLinux {
            namespaces,
            uid_mappings: vec![LinuxIdMapping {
                container_id: 0,
                host_id: 100_000,
                size: 65_536,
            }],
            gid_mappings: vec![LinuxIdMapping {
                container_id: 0,
                host_id: 100_000,
                size: 65_536,
            }],
            cgroups_path: format!("system.slice:cadenza:{bundle_id}"),
            resources: LinuxResources { memory, cpu, pids },
            masked_paths: [
                "/proc/acpi",
                "/proc/asound",
                "/proc/kcore",
                "/proc/keys",
                "/proc/latency_stats",
                "/proc/timer_list",
                "/proc/timer_stats",
                "/proc/sched_debug",
                "/sys/firmware",
            ]
            .map(str::to_owned)
            .to_vec(),
            readonly_paths: [
                "/proc/bus",
                "/proc/fs",
                "/proc/irq",
                "/proc/sys",
                "/proc/sysrq-trigger",
            ]
            .map(str::to_owned)
            .to_vec(),
        },
        annotations,
    })
}

pub(crate) fn profile_digest_for(profile: &str) -> Result<String, CellError> {
    match profile {
        TRUSTED_CONTROL_PROFILE => Ok(profile_digest()),
        SOURCE_ISOLATED_PROFILE => Ok(source_isolated_profile_digest()),
        _ => Err(invalid("unknown containment profile")),
    }
}

fn rootfs_tree_path(digest: &str) -> String {
    format!(
        "/var/lib/cadenza/rootfs/sha256-{}",
        digest.strip_prefix("sha256:").unwrap_or(digest)
    )
}

fn mount<const N: usize>(
    destination: &str,
    mount_type: &str,
    source: &str,
    options: [&str; N],
) -> OciMount {
    OciMount {
        destination: destination.to_owned(),
        mount_type: mount_type.to_owned(),
        source: source.to_owned(),
        options: options.map(str::to_owned).to_vec(),
    }
}

fn namespace_names(oci: &OciConfig) -> Vec<String> {
    let mut names = oci
        .linux
        .namespaces
        .iter()
        .map(|namespace| namespace.namespace_type.clone())
        .collect::<Vec<_>>();
    names.sort();
    names
}

fn validate_digest(value: &str) -> Result<(), CellError> {
    let valid = value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !valid {
        return Err(CellError::new(
            CellFailureCode::DigestInvalid,
            format!("invalid digest {value:?}"),
        ));
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::PlanInvalid, message)
}
