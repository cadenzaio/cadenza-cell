#[cfg(target_os = "linux")]
fn main() {
    let arguments = std::env::args().collect::<Vec<_>>();
    if arguments
        != [
            arguments[0].clone(),
            "serve".to_owned(),
            "--socket-fd".to_owned(),
            "3".to_owned(),
        ]
    {
        eprintln!("usage: cadenza-cell-launcher serve --socket-fd 3");
        std::process::exit(64);
    }
    if let Err(error) = cadenza_cell::serve_systemd_launcher(3) {
        eprintln!("cadenza-cell-launcher failed: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("cadenza-cell-launcher requires Linux");
    std::process::exit(78);
}
