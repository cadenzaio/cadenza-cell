#[cfg(target_os = "linux")]
fn main() {
    let arguments = std::env::args().collect::<Vec<_>>();
    let expected = [
        arguments[0].clone(),
        "serve".to_owned(),
        "--listener-fd".to_owned(),
        "3".to_owned(),
        "--config-fd".to_owned(),
        "4".to_owned(),
        "--private-key-fd".to_owned(),
        "5".to_owned(),
        "--database-credential-fd".to_owned(),
        "6".to_owned(),
    ];
    if arguments != expected {
        eprintln!(
            "usage: cadenza-activation-issuer serve --listener-fd 3 --config-fd 4 --private-key-fd 5 --database-credential-fd 6"
        );
        std::process::exit(64);
    }
    if let Err(error) = cadenza_cell::serve_activation_issuer(3, 4, 5, 6) {
        eprintln!("cadenza-activation-issuer failed: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("cadenza-activation-issuer requires Linux");
    std::process::exit(78);
}
