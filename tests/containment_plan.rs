use cadenza_cell::{
    build_source_isolated_plan, build_trusted_control_plan, ArtifactIdentity,
    CellFailureCode, CellIdentity, ContainmentLimits, ContainmentPlanRequest,
    Ed25519CellSigner, LauncherPolicy,
};
use cadenza_chamber::ContainmentMode;

#[test]
fn trusted_control_plan_is_deterministic_and_default_denied() {
    let first = build_trusted_control_plan(request(false)).unwrap();
    let second = build_trusted_control_plan(request(true)).unwrap();

    assert_eq!(first, second);
    assert_eq!(first.measurement.network_mode, "none");
    assert!(first.oci.root.readonly);
    assert!(first.oci.process.no_new_privileges);
    assert_ne!(first.oci.process.user.uid, 0);
    assert_ne!(first.oci.process.user.gid, 0);
    assert!(first.measurement.linux_capabilities.is_empty());
    assert!(first.oci.process.capabilities.bounding.is_empty());
    assert_eq!(
        first.oci.process.env,
        ["HOME=/", "LANG=C.UTF-8", "NODE_ENV=production", "TZ=UTC"]
    );
    assert!(first
        .oci
        .mounts
        .iter()
        .all(|mount| !matches!(mount.mount_type.as_str(), "bind" | "rbind")));
    assert_eq!(first.oci.mounts[1].destination, "/sys");
    assert!(first.oci.mounts[1]
        .options
        .iter()
        .any(|option| option == "ro"));
    assert_eq!(
        first.measurement.namespaces,
        ["cgroup", "ipc", "mount", "network", "pid", "user", "uts"]
    );
}

#[test]
fn source_isolation_is_distinct_closed_and_launcher_enforced() {
    let mut source_request = request(false);
    source_request.chamber_key = "chamber.local.business.0001".to_owned();
    source_request.activation_nonce = "activation.local.business.0001".to_owned();
    source_request.artifacts = vec![
        ArtifactIdentity {
            artifact_key: "artifact.cadenza.chamber".to_owned(),
            digest: digest('2'),
        },
        ArtifactIdentity {
            artifact_key: "artifact.cadenza.typescript-adapter".to_owned(),
            digest: digest('5'),
        },
    ];

    let source = build_source_isolated_plan(source_request.clone()).unwrap();
    let trusted = build_trusted_control_plan(request(false)).unwrap();

    assert_eq!(source.profile, "source_isolated_v0");
    assert_ne!(source.profile_digest, trusted.profile_digest);
    assert_eq!(source.oci.process, trusted.oci.process);
    assert_eq!(source.measurement.network_mode, "none");
    assert!(source.measurement.linux_capabilities.is_empty());
    LauncherPolicy::prepare(&source, &digest('1')).unwrap();

    source_request.artifacts.push(ArtifactIdentity {
        artifact_key: "artifact.cadenza.authority-gateway".to_owned(),
        digest: digest('6'),
    });
    assert!(build_source_isolated_plan(source_request)
        .unwrap_err()
        .message
        .contains("forbids"));
}

#[test]
fn standard_cells_may_host_source_isolation_but_not_trusted_control() {
    let mut source_request = request(false);
    source_request.cell.trust_profile = "standard".to_owned();
    source_request.chamber_key = "chamber.local.business.0001".to_owned();
    source_request.activation_nonce = "activation.local.business.0001".to_owned();
    source_request.artifacts = vec![ArtifactIdentity {
        artifact_key: "artifact.cadenza.business".to_owned(),
        digest: digest('7'),
    }];

    build_source_isolated_plan(source_request.clone()).unwrap();
    assert!(build_trusted_control_plan(source_request).is_err());
}

#[test]
fn launcher_emits_one_fixed_runsc_invocation() {
    let plan = build_trusted_control_plan(request(false)).unwrap();

    let invocation = LauncherPolicy::prepare(&plan, &digest('1')).unwrap();

    assert_eq!(
        invocation.executable.to_str().unwrap(),
        "/usr/local/libexec/cadenza/runsc"
    );
    assert_eq!(invocation.arguments[0], "--root=/run/cadenza/runsc");
    assert_eq!(invocation.arguments[1], "--platform=systrap");
    assert_eq!(invocation.arguments[2], "--network=none");
    assert_eq!(invocation.arguments[3], "--systemd-cgroup");
    assert_eq!(invocation.arguments[4], "--directfs=false");
    assert_eq!(invocation.arguments[5], "--overlay2=none");
    assert_eq!(invocation.arguments[6], "run");
    assert_eq!(invocation.arguments[7], "--pass-fd=3:3");
    assert_eq!(invocation.arguments[8], "--pass-fd=4:4");
    assert!(!invocation
        .arguments
        .iter()
        .any(|argument| argument == "--debug"));
}

#[test]
fn launcher_rejects_plan_and_runtime_digest_tampering() {
    let mut plan = build_trusted_control_plan(request(false)).unwrap();
    plan.oci.process.args[0] = "/bin/sh".to_owned();

    let plan_error = LauncherPolicy::prepare(&plan, &digest('1')).unwrap_err();
    assert_eq!(plan_error.code, CellFailureCode::LauncherDenied);

    let plan = build_trusted_control_plan(request(false)).unwrap();
    let runtime_error = LauncherPolicy::prepare(&plan, &digest('2')).unwrap_err();
    assert_eq!(runtime_error.code, CellFailureCode::LauncherDenied);

    let mut plan = build_trusted_control_plan(request(false)).unwrap();
    plan.oci.linux.resources.pids.insert("limit".to_owned(), 33);
    let resource_error = LauncherPolicy::prepare(&plan, &digest('1')).unwrap_err();
    assert_eq!(resource_error.code, CellFailureCode::LauncherDenied);

    let mut plan = build_trusted_control_plan(request(false)).unwrap();
    plan.oci.mounts.swap(0, 1);
    let mount_error = LauncherPolicy::prepare(&plan, &digest('1')).unwrap_err();
    assert_eq!(mount_error.code, CellFailureCode::LauncherDenied);
}

#[test]
fn cell_signer_binds_the_exact_measurement() {
    let plan = build_trusted_control_plan(request(false)).unwrap();
    let signer = Ed25519CellSigner::from_seed("key://cell/control-1", [9_u8; 32]);

    let attestation = signer.attest(&plan).unwrap();
    let resolution = signer.public_key_resolution();

    assert_eq!(attestation.mode, ContainmentMode::HostContained);
    assert_eq!(attestation.host_key, "cell.local.control.1");
    assert_eq!(attestation.measurement.unwrap(), plan.measurement);
    assert_eq!(resolution.public_key_ref, "key://cell/control-1");
    assert_eq!(resolution.algorithm, "ed25519");
}

#[test]
fn request_rejects_untrusted_profile_and_invalid_resource_bounds() {
    let mut candidate = request(false);
    candidate.cell.trust_profile = "business".to_owned();
    assert!(build_trusted_control_plan(candidate).is_err());

    let mut candidate = request(false);
    candidate.limits.memory_limit_bytes = 1;
    assert!(build_trusted_control_plan(candidate).is_err());

    let mut candidate = request(false);
    candidate.limits.maximum_stderr_bytes = 512 * 1024 + 1;
    assert!(build_trusted_control_plan(candidate).is_err());

    let mut candidate = request(false);
    candidate.limits.maximum_frame_bytes = 16 * 1024 * 1024 + 1;
    assert!(build_trusted_control_plan(candidate).is_err());

    let mut candidate = request(false);
    candidate.artifacts.push(candidate.artifacts[0].clone());
    assert!(build_trusted_control_plan(candidate).is_err());

    let mut candidate = request(false);
    candidate.chamber_key = "../../host".to_owned();
    assert!(build_trusted_control_plan(candidate).is_err());
}

fn request(reverse_artifacts: bool) -> ContainmentPlanRequest {
    let mut artifacts = vec![
        ArtifactIdentity {
            artifact_key: "artifact.cadenza.chamber".to_owned(),
            digest: digest('2'),
        },
        ArtifactIdentity {
            artifact_key: "artifact.cadenza.authority-gateway".to_owned(),
            digest: digest('3'),
        },
    ];
    if reverse_artifacts {
        artifacts.reverse();
    }
    ContainmentPlanRequest {
        cell: CellIdentity {
            environment_key: "environment.local.primary".to_owned(),
            cell_key: "cell.local.control.1".to_owned(),
            trust_profile: "trusted_control".to_owned(),
            cell_public_key_ref: "key://cell/control-1".to_owned(),
        },
        chamber_key: "chamber.local.control.0001".to_owned(),
        image_epoch: 1,
        authority_revision: 7,
        activation_nonce: "activation.local.0001".to_owned(),
        runsc_digest: digest('1'),
        runsc_platform: "systrap".to_owned(),
        rootfs_digest: digest('4'),
        artifacts,
        limits: ContainmentLimits {
            memory_limit_bytes: 268_435_456,
            cpu_quota_micros: 100_000,
            pids_limit: 32,
            maximum_stderr_bytes: 65_536,
            maximum_frame_bytes: 1_048_576,
        },
        issued_at_unix_ms: 1_000,
        expires_at_unix_ms: 61_000,
    }
}

fn digest(value: char) -> String {
    format!("sha256:{}", value.to_string().repeat(64))
}
