use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr as UnixSocketAddr, UnixStream};
use std::path::Path;
use std::time::Duration;

fn main() {
    verify_identity_and_privileges();
    verify_environment();
    verify_filesystem();
    verify_network();
    verify_processes_and_descriptors();
    serve_probe_protocol();
}

fn verify_identity_and_privileges() {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    assert_status(&status, "Uid:", "65532\t65532\t65532\t65532");
    assert_status(&status, "Gid:", "65532\t65532\t65532\t65532");
    assert_status(&status, "CapEff:", "0000000000000000");
    assert_status(&status, "CapPrm:", "0000000000000000");
    assert_status(&status, "CapAmb:", "0000000000000000");
}

fn assert_status(status: &str, key: &str, expected: &str) {
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix(key))
        .unwrap_or_else(|| panic!("missing {key} in /proc/self/status:\n{status}"))
        .trim();
    assert_eq!(value, expected, "unexpected {key} value");
}

fn verify_environment() {
    let mut environment = std::env::vars().collect::<Vec<_>>();
    environment.sort();
    assert_eq!(
        environment,
        [
            ("HOME".to_owned(), "/".to_owned()),
            ("LANG".to_owned(), "C.UTF-8".to_owned()),
            ("NODE_ENV".to_owned(), "production".to_owned()),
            ("TZ".to_owned(), "UTC".to_owned()),
        ]
    );
}

fn verify_filesystem() {
    assert!(fs::write("/cadenza-write-probe", b"forbidden").is_err());
    for path in ["/home", "/host", "/Users", "/var/lib/cadenza"] {
        assert!(!Path::new(path).exists(), "host path leaked: {path}");
    }
    let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
    for forbidden in ["/home", "/host", "/Users", "/var/lib/cadenza", "virtiofs"] {
        assert!(
            !mounts.contains(forbidden),
            "forbidden mount evidence: {forbidden}\n{mounts}"
        );
    }
    let mut visible_mounts = mounts
        .lines()
        .map(|line| line.split_whitespace().nth(4).unwrap())
        .collect::<Vec<_>>();
    visible_mounts.sort_unstable();
    assert_eq!(
        visible_mounts,
        ["/", "/dev", "/dev/pts", "/dev/shm", "/proc", "/sys", "/tmp"]
    );
    for path in ["/", "/sys"] {
        let line = mounts
            .lines()
            .find(|line| line.split_whitespace().nth(4) == Some(path))
            .unwrap();
        assert!(
            line.split_whitespace().nth(5).unwrap().split(',').any(|option| option == "ro"),
            "mount is not read-only: {line}"
        );
    }
}

fn verify_network() {
    for address in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
    ] {
        assert!(
            TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err(),
            "network connection unexpectedly succeeded: {address}"
        );
    }
    let abstract_address = UnixSocketAddr::from_abstract_name(b"cadenza-host-probe").unwrap();
    assert!(UnixStream::connect_addr(&abstract_address).is_err());
}

fn verify_processes_and_descriptors() {
    let process_count = fs::read_dir("/proc")
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .bytes()
                .all(|byte| byte.is_ascii_digit())
        })
        .count();
    assert_eq!(process_count, 1, "unexpected visible process count");

    let descriptors = fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_string_lossy().parse::<u32>().ok())
        .collect::<Vec<_>>();
    for descriptor in descriptors.into_iter().filter(|descriptor| *descriptor > 3) {
        assert!(
            !Path::new(&format!("/proc/self/fd/{descriptor}")).exists(),
            "undeclared descriptor leaked: {descriptor}"
        );
    }
}

fn serve_probe_protocol() {
    let mut channel = unsafe { std::fs::File::from_raw_fd(3) };
    receive_frame(&mut channel);
    send_frame(
        &mut channel,
        br#"{"message":"hello","payload":{"protocol_version":"0.1.0","request_id":"cell-request.00000001"}}"#,
    );
    receive_frame(&mut channel);
    send_frame(
        &mut channel,
        br#"{"message":"status","payload":{"image_digest":null,"lifecycle_state":"created","request_id":"cell-request.00000002"}}"#,
    );
    receive_frame(&mut channel);
    send_frame(
        &mut channel,
        br#"{"message":"stopped","payload":{"request_id":"cell-request.00000003"}}"#,
    );
}

fn receive_frame(channel: &mut fs::File) {
    let mut header = [0_u8; 4];
    channel.read_exact(&mut header).unwrap();
    let length = u32::from_be_bytes(header) as usize;
    assert!((1..=1_048_576).contains(&length));
    let mut payload = vec![0_u8; length];
    channel.read_exact(&mut payload).unwrap();
}

fn send_frame(channel: &mut fs::File, payload: &[u8]) {
    channel
        .write_all(&u32::try_from(payload.len()).unwrap().to_be_bytes())
        .unwrap();
    channel.write_all(payload).unwrap();
    channel.flush().unwrap();
}

use std::os::fd::FromRawFd;
