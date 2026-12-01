//! The structured logs (DESIGN.md "Logging") through the real router, core
//! and data directory.

#![cfg(test)]

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use common::Fx;
use snailfish_protocol::wire;
use snailfish_relay::http::router;
use snailfish_relay::logging::{Format, subscriber};
use tower::ServiceExt as _;

/// An in-memory log output.
#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Buf {
    fn events(&self) -> Vec<serde_json::Value> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

/// Without this, a storage fault answers `internal` and the cause is lost:
/// the operator sees only a rising `snailfish_storage_errors_total`. The
/// log must also never hold the tenant handle (a routing credential), the
/// log ID, the query string or the request signature.
#[tokio::test]
async fn storage_fault_logs_its_cause_and_no_identifier() {
    let fx = Arc::new(Fx::new());
    let f2 = Arc::clone(&fx);
    tokio::task::spawn_blocking(move || f2.setup_space(f2.tenant()))
        .await
        .unwrap();
    std::fs::write(fx.space_file(fx.tenant()), b"not a database").unwrap();

    let buf = Buf::default();
    let out = buf.clone();
    let sub = subscriber("debug", Format::Json, move || out.clone()).unwrap();
    let _guard = tracing::subscriber::set_default(sub);

    let path = format!("/v1/t/{}/s/{}/entries", fx.tenant(), fx.log());
    let signed = fx.signed("GET", &path, "after=0&limit=10", b"", "A");
    let mut b = Request::builder().uri(format!("{path}?after=0&limit=10"));
    for (n, v) in &signed.headers {
        b = b.header(n, v);
    }
    let resp = router(fx.relay.clone())
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(wire::parse_error(&body).as_deref(), Some("internal"));

    let events = buf.events();
    let route = "/v1/t/{id}/s/{id}/entries";
    let cause = events
        .iter()
        .find(|e| e["level"] == "ERROR")
        .unwrap_or_else(|| panic!("no error event in {events:#?}"));
    assert!(
        cause["error"]
            .as_str()
            .is_some_and(|c| c.contains("not a database")),
        "{cause}"
    );
    assert_eq!(cause["span"]["route"], route, "{cause}");
    assert_eq!(cause["span"]["method"], "GET", "{cause}");
    let done = events
        .iter()
        .find(|e| e["status"] == 500)
        .unwrap_or_else(|| panic!("no request event in {events:#?}"));
    assert_eq!(done["level"], "DEBUG", "{done}");
    assert_eq!(done["span"]["route"], route, "{done}");

    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    assert!(!text.contains(fx.tenant()), "the tenant handle leaks");
    assert!(!text.contains(fx.log()), "the log ID leaks");
    assert!(!text.contains("after=0"), "the query string leaks");
    for (_, v) in &signed.headers {
        assert!(!text.contains(v.as_str()), "a request header leaks: {v}");
    }
}

/// Without this, a typing error in `SNAILFISH_LOG` would start a relay
/// that logs nothing.
#[test]
fn invalid_filter_is_refused() {
    let Err(err) = subscriber("snailfish_relay=loud", Format::Text, std::io::sink) else {
        panic!("an invalid filter was accepted");
    };
    assert!(err.starts_with("--log: "), "{err}");
}
