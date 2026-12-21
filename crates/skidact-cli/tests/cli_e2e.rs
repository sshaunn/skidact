#![cfg(test)]

use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

struct ShortTemp(PathBuf);
impl ShortTemp {
    fn new() -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let p = PathBuf::from(format!("/tmp/sk-cli-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }
}
impl Drop for ShortTemp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn real_subprocess_cli_and_python_cross_lang_e2e() {
    let tmp = ShortTemp::new();
    let dir_s = tmp.0.to_string_lossy().to_string();
    let sock_s = tmp.0.join("b.sock").to_string_lossy().to_string();
    let bin = env!("CARGO_BIN_EXE_skidact");

    assert!(Command::new(bin)
        .args(["init", "--dir", &dir_s])
        .status()
        .unwrap()
        .success());
    let ticket_out = Command::new(bin)
        .args([
            "ticket", "--dir", &dir_s, "--pub", "bus.*", "--sub", "bus.*",
        ])
        .output()
        .unwrap();
    assert!(ticket_out.status.success());
    let ticket = String::from_utf8(ticket_out.stdout)
        .unwrap()
        .trim()
        .to_string();

    let mut daemon = Command::new(bin)
        .args(["up", "--dir", &dir_s, "--sock", &sock_s])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready_line = String::new();
    BufReader::new(daemon.stdout.take().unwrap())
        .read_line(&mut ready_line)
        .unwrap();
    assert!(ready_line.starts_with("READY "), "got {ready_line:?}");

    assert!(Command::new(bin)
        .args([
            "pub",
            "--sock",
            &sock_s,
            "--ticket",
            &ticket,
            "bus.demo",
            "hello-cli"
        ])
        .status()
        .unwrap()
        .success());
    let sub_out = Command::new(bin)
        .args([
            "sub",
            "--sock",
            &sock_s,
            "--ticket",
            &ticket,
            "--since-ms",
            "5000",
            "--count",
            "1",
            "bus.demo",
        ])
        .output()
        .unwrap();
    assert!(sub_out.status.success());
    assert_eq!(
        String::from_utf8(sub_out.stdout).unwrap().trim(),
        "hello-cli"
    );

    let py_script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("examples/python_plugin.py");
    let py_out = Command::new("python3")
        .args([py_script.to_str().unwrap(), &sock_s, &ticket, "bus.py"])
        .output()
        .unwrap();
    assert!(
        py_out.status.success(),
        "{}",
        String::from_utf8_lossy(&py_out.stderr)
    );
    assert_eq!(
        String::from_utf8(py_out.stdout).unwrap().trim(),
        "PYTHON_E2E_OK"
    );

    // v0.3.1: --ticket-stdin & --ticket-file (avoid argv exposure) + random ticket_id uniqueness
    let ticket2_out = Command::new(bin)
        .args([
            "ticket", "--dir", &dir_s, "--pub", "bus.*", "--sub", "bus.*",
        ])
        .output()
        .unwrap();
    assert!(ticket2_out.status.success());
    let ticket2 = String::from_utf8(ticket2_out.stdout)
        .unwrap()
        .trim()
        .to_string();
    assert_ne!(ticket, ticket2);

    let tf_path = tmp.0.join("t.hex");
    std::fs::write(&tf_path, &ticket).unwrap();
    let mut pub_child = Command::new(bin)
        .args([
            "pub",
            "--sock",
            &sock_s,
            "--ticket-stdin",
            "bus.stdin",
            "hi-stdin",
        ])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut pub_child.stdin.take().unwrap(), ticket.as_bytes()).unwrap();
    assert!(pub_child.wait().unwrap().success());

    let sub_tf = Command::new(bin)
        .args([
            "sub",
            "--sock",
            &sock_s,
            "--ticket-file",
            tf_path.to_str().unwrap(),
            "--since-ms",
            "5000",
            "--count",
            "1",
            "bus.stdin",
        ])
        .output()
        .unwrap();
    assert!(sub_tf.status.success());
    assert_eq!(String::from_utf8(sub_tf.stdout).unwrap().trim(), "hi-stdin");

    let _ = daemon.kill();
    let _ = daemon.wait();
}
