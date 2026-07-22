#[cfg(target_os = "linux")]
fn main() {
    let arguments = std::env::args().collect::<Vec<_>>();
    let expected = [
        arguments[0].clone(),
        "serve".to_owned(),
        "--config-fd".to_owned(),
        "3".to_owned(),
        "--certificate-fd".to_owned(),
        "4".to_owned(),
        "--transport-key-fd".to_owned(),
        "5".to_owned(),
        "--database-credential-fd".to_owned(),
        "6".to_owned(),
        "--convergence-database-credential-fd".to_owned(),
        "7".to_owned(),
        "--observation-database-credential-fd".to_owned(),
        "8".to_owned(),
        "--listener-fd".to_owned(),
        "9".to_owned(),
        "--control-fd".to_owned(),
        "10".to_owned(),
        "--journal-directory-fd".to_owned(),
        "11".to_owned(),
        "--evidence-signing-key-fd".to_owned(),
        "12".to_owned(),
        "--control-signing-key-fd".to_owned(),
        "13".to_owned(),
        "--launcher-fd".to_owned(),
        "14".to_owned(),
        "--ledger-database-credential-fd".to_owned(),
        "15".to_owned(),
        "--activation-issuer-fd".to_owned(),
        "16".to_owned(),
        "--authority-gateway-database-credential-fd".to_owned(),
        "17".to_owned(),
        "--reconciliation-database-credential-fd".to_owned(),
        "18".to_owned(),
        "--supply-lifecycle-database-credential-fd".to_owned(),
        "19".to_owned(),
        "--stem-recovery-database-credential-fd".to_owned(),
        "20".to_owned(),
        "--actor-assignment-database-credential-fd".to_owned(),
        "21".to_owned(),
        "--actor-hydration-database-credential-fd".to_owned(),
        "22".to_owned(),
        "--actor-commit-database-credential-fd".to_owned(),
        "23".to_owned(),
        "--actor-outcome-database-credential-fd".to_owned(),
        "24".to_owned(),
    ];
    if arguments != expected {
        eprintln!(
            "usage: cadenza-cell serve --config-fd 3 --certificate-fd 4 --transport-key-fd 5 --database-credential-fd 6 --convergence-database-credential-fd 7 --observation-database-credential-fd 8 --listener-fd 9 --control-fd 10 --journal-directory-fd 11 --evidence-signing-key-fd 12 --control-signing-key-fd 13 --launcher-fd 14 --ledger-database-credential-fd 15 --activation-issuer-fd 16 --authority-gateway-database-credential-fd 17 --reconciliation-database-credential-fd 18 --supply-lifecycle-database-credential-fd 19 --stem-recovery-database-credential-fd 20 --actor-assignment-database-credential-fd 21 --actor-hydration-database-credential-fd 22 --actor-commit-database-credential-fd 23 --actor-outcome-database-credential-fd 24"
        );
        std::process::exit(64);
    }
    if let Err(error) = cadenza_cell::serve_cell_host(cadenza_cell::CellHostDescriptors {
        config: 3,
        certificate: 4,
        transport_key: 5,
        database_credential: 6,
        convergence_database_credential: 7,
        observation_database_credential: 8,
        listener: 9,
        control: 10,
        journal_directory: 11,
        evidence_signing_key: 12,
        control_signing_key: 13,
        launcher: 14,
        ledger_database_credential: 15,
        activation_issuer: 16,
        authority_gateway_database_credential: 17,
        reconciliation_database_credential: 18,
        supply_lifecycle_database_credential: 19,
        stem_recovery_database_credential: 20,
        actor_assignment_database_credential: 21,
        actor_hydration_database_credential: 22,
        actor_commit_database_credential: 23,
        actor_outcome_database_credential: 24,
    }) {
        eprintln!("cadenza-cell failed: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("cadenza-cell host requires Linux");
    std::process::exit(78);
}
