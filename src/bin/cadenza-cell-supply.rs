#[cfg(target_os = "linux")]
fn main() {
    let arguments = std::env::args().collect::<Vec<_>>();
    let expected = [
        arguments[0].clone(),
        "serve".to_owned(),
        "--config-fd".to_owned(),
        "3".to_owned(),
        "--profile-root-fd".to_owned(),
        "4".to_owned(),
        "--signing-key-fd".to_owned(),
        "5".to_owned(),
        "--database-credential-fd".to_owned(),
        "6".to_owned(),
    ];
    if arguments != expected {
        eprintln!(
            "usage: cadenza-cell-supply serve --config-fd 3 --profile-root-fd 4 --signing-key-fd 5 --database-credential-fd 6"
        );
        std::process::exit(64);
    }
    if let Err(error) =
        cadenza_cell::serve_cell_supply(cadenza_cell::CellSupplyDescriptors {
            config: 3,
            profile_root: 4,
            signing_key: 5,
            database_credential: 6,
        })
    {
        eprintln!("cadenza-cell-supply failed: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("cadenza-cell-supply requires Linux");
    std::process::exit(78);
}
