use std::io::Write;

fn main() {
    let payload = vec![b'x'; 16 * 1024];
    std::io::stderr().write_all(&payload).unwrap();
    std::process::exit(42);
}
