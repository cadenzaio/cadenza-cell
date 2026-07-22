#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::Command;

#[test]
fn host_binary_rejects_every_argument_surface_except_fixed_descriptors() {
    let binary = cargo_binary(option_env!("CARGO_BIN_EXE_cadenza-cell"), "cadenza-cell");
    let output = Command::new(binary).arg("serve").output().unwrap();

    assert_eq!(output.status.code(), Some(64));
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("--config-fd 3"));
}

#[test]
fn host_binary_rejects_root_before_reading_sensitive_descriptors() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let binary = cargo_binary(option_env!("CARGO_BIN_EXE_cadenza-cell"), "cadenza-cell");
    let output = Command::new(binary)
        .args([
            "serve",
            "--config-fd",
            "3",
            "--certificate-fd",
            "4",
            "--transport-key-fd",
            "5",
            "--database-credential-fd",
            "6",
            "--convergence-database-credential-fd",
            "7",
            "--observation-database-credential-fd",
            "8",
            "--listener-fd",
            "9",
            "--control-fd",
            "10",
            "--journal-directory-fd",
            "11",
            "--evidence-signing-key-fd",
            "12",
            "--control-signing-key-fd",
            "13",
            "--launcher-fd",
            "14",
            "--ledger-database-credential-fd",
            "15",
            "--activation-issuer-fd",
            "16",
            "--authority-gateway-database-credential-fd",
            "17",
            "--reconciliation-database-credential-fd",
            "18",
            "--supply-lifecycle-database-credential-fd",
            "19",
            "--stem-recovery-database-credential-fd",
            "20",
            "--actor-assignment-database-credential-fd",
            "21",
            "--actor-hydration-database-credential-fd",
            "22",
            "--actor-commit-database-credential-fd",
            "23",
            "--actor-outcome-database-credential-fd",
            "24",
        ])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("must not run as root"));
}

#[test]
fn supply_binary_accepts_only_its_fixed_descriptor_surface() {
    let binary = cargo_binary(
        option_env!("CARGO_BIN_EXE_cadenza-cell-supply"),
        "cadenza-cell-supply",
    );
    let output = Command::new(binary).arg("serve").output().unwrap();

    assert_eq!(output.status.code(), Some(64));
    assert!(String::from_utf8(output.stderr).unwrap().contains(
        "--config-fd 3 --profile-root-fd 4 --signing-key-fd 5 --database-credential-fd 6"
    ));
}

#[test]
fn supply_binary_rejects_root_before_reading_sensitive_descriptors() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let binary = cargo_binary(
        option_env!("CARGO_BIN_EXE_cadenza-cell-supply"),
        "cadenza-cell-supply",
    );
    let output = Command::new(binary)
        .args([
            "serve",
            "--config-fd",
            "3",
            "--profile-root-fd",
            "4",
            "--signing-key-fd",
            "5",
            "--database-credential-fd",
            "6",
        ])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("must not run as root"));
}

#[test]
fn activation_issuer_binary_accepts_only_its_fixed_descriptor_surface() {
    let binary = cargo_binary(
        option_env!("CARGO_BIN_EXE_cadenza-activation-issuer"),
        "cadenza-activation-issuer",
    );
    let output = Command::new(binary).arg("serve").output().unwrap();

    assert_eq!(output.status.code(), Some(64));
    assert!(String::from_utf8(output.stderr).unwrap().contains(
        "--listener-fd 3 --config-fd 4 --private-key-fd 5 --database-credential-fd 6"
    ));
}

fn cargo_binary(compile_time_path: Option<&str>, binary_name: &str) -> PathBuf {
    compile_time_path.map(PathBuf::from).unwrap_or_else(|| {
        std::env::current_exe()
            .expect("test executable path must be available")
            .parent()
            .and_then(|directory| directory.parent())
            .expect("test executable must live below the Cargo target directory")
            .join(binary_name)
    })
}
