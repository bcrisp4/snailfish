//! The `snailfish-relay` binary: `serve` and `health` as a user runs them.

#![cfg(test)]

use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_snailfish-relay");

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn health(url: &str) -> bool {
    Command::new(BIN)
        .args(["health", "--url", url])
        .output()
        .unwrap()
        .status
        .success()
}

/// Without this, a relay that exits at once, or a health check that always
/// passes, would show a container as healthy while it serves nothing.
#[test]
fn serve_answers_health_and_the_health_command_reports_failure() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let mport = free_port();
    let url = format!("http://127.0.0.1:{port}/v1/health");
    assert!(!health(&url), "nothing listens yet");
    let mut server = Server(
        Command::new(BIN)
            .args(["serve", "--data"])
            .arg(dir.path())
            .args(["--listen", &format!("127.0.0.1:{port}")])
            .args(["--metrics-listen", &format!("127.0.0.1:{mport}")])
            .args(["--authority", "relay.test"])
            .env("SNAILFISH_LOG_FORMAT", "json")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    while !health(&url) {
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "the relay exited early"
        );
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "no health answer"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        server.0.try_wait().unwrap().is_none(),
        "serve keeps running"
    );
    // A 404 is not a healthy answer.
    assert!(!health(&format!("http://127.0.0.1:{port}/v1/nothing")));
    // DESIGN.md "Monitoring and alerting": the metrics are on their own
    // listener only. Without this, a proxy in front of the public port
    // would publish them.
    assert!(health(&format!("http://127.0.0.1:{mport}/metrics")));
    assert!(!health(&format!("http://127.0.0.1:{port}/metrics")));
    assert!(!health(&format!("http://127.0.0.1:{mport}/v1/health")));
    assert!(!health("https://127.0.0.1/v1/health"));
    // DESIGN.md "Logging": a container stop sends SIGTERM. Without this, a
    // relay could start and stop with no line in the journal, and the
    // operator could not tell a crash from a stop.
    let pid = server.0.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    let mut err = String::new();
    std::io::Read::read_to_string(&mut server.0.stderr.take().unwrap(), &mut err).unwrap();
    assert!(server.0.wait().unwrap().success(), "{err}");
    let events: Vec<serde_json::Value> = err
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect();
    let started = events
        .iter()
        .find(|e| e["message"] == "relay started")
        .unwrap_or_else(|| panic!("no start event in {err}"));
    assert_eq!(started["level"], "INFO");
    assert_eq!(started["listen"], format!("127.0.0.1:{port}"));
    assert_eq!(started["metrics_listen"], format!("127.0.0.1:{mport}"));
    assert!(
        events.iter().any(|e| e["message"] == "relay stopped"),
        "no stop event in {err}"
    );
}

/// Without this, an empty `SNAILFISH_AUTHORITY` would start a relay whose
/// signatures no client can match.
#[test]
fn serve_refuses_an_empty_authority() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(BIN)
        .args(["serve", "--data"])
        .arg(dir.path())
        .args(["--listen", &format!("127.0.0.1:{}", free_port())])
        .env("SNAILFISH_AUTHORITY", "")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--authority"));
}

/// `PROTOCOL.md` 12.6: a `--trusted-proxy` entry that is not an IP address
/// stops the start. Without this, a typing error would drop the proxy, and
/// every client behind it would share one rate limit bucket. The listen
/// address cannot bind, so a relay that accepts the entry exits too, with
/// another error.
#[test]
fn serve_refuses_a_trusted_proxy_that_is_not_an_address() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(BIN)
        .args(["serve", "--data"])
        .arg(dir.path())
        .args(["--listen", "256.0.0.1:1"])
        .args(["--authority", "sync.example.net"])
        .args(["--trusted-proxy", "127.0.0.1,proxy.example.net"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--trusted-proxy: proxy.example.net"), "{err}");
}

/// Without this, `user add` could exit 0 and print no invite link, and the
/// operator would have no way to give the user a passkey.
#[test]
fn user_add_prints_the_invite_link() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(BIN)
        .args(["user", "add", "sam", "--data"])
        .arg(dir.path().join("data"))
        .args(["--authority", "relay.test"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let link = String::from_utf8(out.stdout).unwrap();
    assert!(
        link.starts_with("https://relay.test/u/invite#it_"),
        "{link}"
    );
    // `user list` needs no authority and prints the user with its tenant
    // ID, the label of the storage metric.
    let run = |args: &[&str]| {
        Command::new(BIN)
            .args(args)
            .arg("--data")
            .arg(dir.path().join("data"))
            .output()
            .unwrap()
    };
    let out = run(&["user", "list"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let list = String::from_utf8(out.stdout).unwrap();
    let (name, id) = list.trim().split_once(' ').unwrap();
    assert_eq!(name, "sam");
    assert!(dir.path().join("data/tenants").join(id).is_dir(), "{list}");
    // `space delete` of a log ID that the user does not hold fails with a
    // message, so the operator sees that nothing was deleted.
    let out = run(&[
        "space",
        "delete",
        "sam",
        "l_00112233445566778899aabbccddeeff",
    ]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("sam holds no space l_00112233445566778899aabbccddeeff"),
        "{err}"
    );
}
