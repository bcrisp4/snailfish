//! Engine tests through the public API, with the real relay core
//! (`snailfish_relay::core`) as the network and real SQLite files.
//!
//! Each conformance test cites its scenario in `specs/delivery/test.qnt` and
//! its rule IDs (specs/conformance.md). The expected results come from the
//! model scenario, not from this implementation.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::{Connection, Transaction, TransactionBehavior};
use snailfish_relay::core::{Config, Relay, Request as RelayRequest};

use super::*;
use crate::enroll::{EnrollState, NewEnrollment, TrustedEnrollment};
use crate::setup::{NewDevice, create_space, install_enrollment, install_setup, new_device_keys};

const AUTHORITY: &str = "sync.example.net";
const URL: &str = "https://sync.example.net";
const APP: &str = "com.example.tasks";

static RELAY_TIME: AtomicU64 = AtomicU64::new(1_767_225_600);

/// A relay on a temporary directory, with a clock that the test controls.
struct World {
    _dir: tempfile::TempDir,
    root: PathBuf,
    relay: Relay,
    tenant: String,
    log_id: String,
    keys: Vec<DeviceKeys>,
    // A relay fault for the next request: drop the response.
    lose_next: bool,
    recovery_key: String,
}

/// One device: its engine directory and its app state (a real app keeps
/// these in its own SQLite file; the tests keep them in memory and model a
/// restart by a new Engine on the same directory).
struct Dev {
    dir: PathBuf,
    applied: Applied,
    outbox: Vec<OutboxRow>,
    state: Vec<Vec<u8>>,
}

fn relay_config(root: &Path) -> Config {
    let mut cfg = Config::new(root.join("relay"), AUTHORITY);
    cfg.clock = Arc::new(|| RELAY_TIME.load(Ordering::SeqCst));
    cfg
}

impl World {
    /// A space with devices A and B. A creates the space, and B joins
    /// through an enrollment with A, so the relay log holds the genesis
    /// record and the grant of B. Neither app has pulled.
    fn new() -> (Self, Dev, Dev) {
        let mut w = Self::with_a();
        let mut ea = w.engine(&w.dev("a"));
        w.exchange(&mut ea);
        let kb = new_device_keys().unwrap();
        w.keys.push(kb);
        w.enroll_b(&mut ea, None, (true, true));
        drop(ea);
        // The app of B keeps the app key in its key store after the first
        // sync of B. These tests start from that point, so B can edit before
        // its first sync. `enrolled_device_opens_the_app_key_from_its_grant`
        // checks the path without the key.
        w.keys[1].app_key = w.keys[0].app_key;
        let a = w.dev("a");
        let b = w.dev("b");
        (w, a, b)
    }

    /// A space with device A only, before its first sync.
    fn with_a() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_owned();
        let relay = Relay::open(relay_config(&root)).unwrap();
        let tenant = relay.add_user("sam").unwrap();
        let mut ka = new_device_keys().unwrap();
        let s = create_space(
            APP,
            &NewDevice {
                keys: ka.clone(),
                name: "A".into(),
            },
        )
        .unwrap();
        ka.app_key = s.app_key;
        let w = Self {
            _dir: dir,
            root: root.clone(),
            relay,
            tenant,
            log_id: s.log_id.clone(),
            keys: vec![ka],
            lose_next: false,
            recovery_key: s.recovery_key.clone(),
        };
        let token = w.sign_in(&w.keys[0]).token;
        install_setup(&root.join("a"), w.space(), &w.keys[0], &s.envelopes, &token).unwrap();
        w
    }

    /// The native sign-in of 12.2 and 12.3 through the engine and the real
    /// relay core. Only the browser approval is skipped: the relay issues
    /// the code for the challenge of the sign-in.
    fn sign_in(&self, keys: &DeviceKeys) -> crate::signin::SetupToken {
        self.sign_in_with(|si, redirect, now| si.token_request(redirect, keys, now).unwrap())
    }

    /// The sign-in with a token request that `request` signs.
    fn sign_in_with(
        &self,
        request: impl Fn(&crate::signin::SignIn, &str, u64) -> Request,
    ) -> crate::signin::SetupToken {
        let si = crate::signin::SignIn::new(URL, "com.example.tasks:/cb").unwrap();
        let code = self
            .relay
            .issue_code("sam", si.challenge(), "com.example.tasks:/cb")
            .unwrap();
        // The relay redirects to the URI with the code and the state.
        let state = si
            .authorize_url()
            .rsplit_once("state=")
            .unwrap()
            .1
            .to_owned();
        let redirect = format!("com.example.tasks:/cb?code={code}&state={state}");
        let req = request(&si, &redirect, RELAY_TIME.load(Ordering::SeqCst));
        let (status, headers, body) = self.send(&req);
        si.read_token(status, &headers, &body).unwrap()
    }

    /// Enroll B (keys[1]) with the trusted engine `t`: A shows the session.
    /// `answers` are the code answers of A and B. Installs the engine state
    /// of B if the enrollment ends with Done on both devices. Returns the
    /// final states.
    fn enroll_b(
        &mut self,
        t: &mut Engine,
        recovery: Option<&str>,
        answers: (bool, bool),
    ) -> (EnrollState, EnrollState) {
        let mut te = TrustedEnrollment::new(t, None, recovery.map(str::to_owned)).unwrap();
        self.open(t, &mut te);
        let mut ne = NewEnrollment::new(URL, &self.keys[1], "B", te.payload()).unwrap();
        self.drive(t, &mut te, &mut ne, answers);
        if let Some(j) = ne.joined() {
            let space = crate::enroll::space_of(&j, URL, APP);
            install_enrollment(&self.root.join("b"), space, &self.keys[1], &j).unwrap();
        }
        (te.state(), ne.state())
    }

    /// Send the open request of a trusted enrollment that shows the session.
    /// An `expired` answer is sent again once with the corrected clock.
    fn open(&self, t: &mut Engine, te: &mut TrustedEnrollment) {
        assert_eq!(te.payload(), None, "no payload before the open");
        for _ in 0..2 {
            let req = te.next_request(t).unwrap().unwrap();
            let (status, headers, body) = self.send(&req);
            te.handle_response(t, status, &headers, &body).unwrap();
            if te.payload().is_some() {
                return;
            }
        }
        panic!("the session did not open: {:?}", te.state());
    }

    /// Run both sides of an enrollment through the relay until each ends.
    fn drive(
        &mut self,
        t: &mut Engine,
        te: &mut TrustedEnrollment,
        ne: &mut NewEnrollment,
        answers: (bool, bool),
    ) {
        let end = |s: &EnrollState| matches!(s, EnrollState::Done | EnrollState::Failed { .. });
        for _ in 0..400 {
            if end(&te.state()) && end(&ne.state()) {
                return;
            }
            if matches!(te.state(), EnrollState::Compare { .. }) {
                te.confirm(t, answers.0).unwrap();
            }
            if matches!(ne.state(), EnrollState::Compare { .. }) {
                ne.confirm(answers.1).unwrap();
            }
            if let Some(req) = te.next_request(t).unwrap() {
                let (status, headers, body) = self.send(&req);
                te.handle_response(t, status, &headers, &body).unwrap();
            }
            if let Some(req) = ne.next_request() {
                let (status, _, body) = self.send(&req);
                ne.handle_response(status, &body).unwrap();
            }
        }
        panic!(
            "the enrollment does not end: {:?} {:?}",
            te.state(),
            ne.state()
        );
    }

    /// Send one request to the relay core. Each enrollment request asks for
    /// JSON, and a request with a body says that the body is JSON
    /// (`PROTOCOL.md` section 10).
    fn send(&self, req: &Request) -> (u16, Vec<Header>, Vec<u8>) {
        let has = |name: &str| {
            req.headers
                .iter()
                .any(|h| h.name == name && h.value == "application/json")
        };
        assert!(has("accept"), "{}", req.url);
        assert_eq!(has("content-type"), !req.body.is_empty(), "{}", req.url);
        let url = req.url.strip_prefix(URL).unwrap();
        let (path, query) = url.split_once('?').unwrap_or((url, ""));
        let resp = self.relay.handle(&RelayRequest {
            method: req.method.clone(),
            path: path.into(),
            query: query.into(),
            headers: req
                .headers
                .iter()
                .map(|h| (h.name.clone(), h.value.clone()))
                .collect(),
            body: req.body.clone(),
        });
        let headers = vec![Header {
            name: "snailfish-time".into(),
            value: resp.time.to_string(),
        }];
        (resp.status, headers, resp.body)
    }

    fn space(&self) -> SpaceRef {
        SpaceRef {
            relay_url: URL.into(),
            tenant: self.tenant.clone(),
            log_id: self.log_id.clone(),
            app_id: APP.into(),
        }
    }

    fn dev(&self, name: &str) -> Dev {
        let log = decode_id::<16>(&self.log_id, "l_").unwrap();
        Dev {
            dir: self.root.join(name),
            applied: Applied {
                position: 0,
                digest: snailfish_protocol::hash::digest0(&log),
            },
            outbox: Vec::new(),
            state: Vec::new(),
        }
    }

    fn engine(&self, d: &Dev) -> Engine {
        let i = usize::from(d.dir.ends_with("b"));
        Engine::open(&d.dir, self.space(), &self.keys[i]).unwrap()
    }

    /// The host app loop of DESIGN.md "App integration", one exchange.
    fn exchange(&mut self, e: &mut Engine) {
        let mut s = e.start_sync();
        let mut n: u32 = 0;
        while let Some(req) = s.next_request(e).unwrap() {
            n = n.checked_add(1).unwrap();
            assert!(n < 100, "the exchange does not end");
            let url = req.url.strip_prefix(URL).unwrap();
            let (path, query) = url.split_once('?').unwrap_or((url, ""));
            let resp = self.relay.handle(&RelayRequest {
                method: req.method.clone(),
                path: path.into(),
                query: query.into(),
                headers: req
                    .headers
                    .iter()
                    .map(|h| (h.name.clone(), h.value.clone()))
                    .collect(),
                body: req.body.clone(),
            });
            if std::mem::take(&mut self.lose_next) {
                // The relay processed the request; the response is lost.
                // The exchange ends with a transport error, as in an app.
                return;
            }
            let headers = vec![Header {
                name: "snailfish-time".into(),
                value: resp.time.to_string(),
            }];
            s.handle_response(e, resp.status, &headers, &resp.body)
                .unwrap();
        }
    }

    /// The relay data directory.
    fn relay_data(&self) -> PathBuf {
        self.root.join("relay")
    }

    /// `snailfish-relay backup` while the relay runs.
    fn backup(&self, name: &str) -> PathBuf {
        let out = self.root.join(name);
        snailfish_relay::ops::backup(&self.relay_data(), &out).unwrap();
        out
    }

    /// `snailfish-relay restore`: the relay core opens files per request, so
    /// the same core serves the restored files.
    fn restore(&self, from: &Path) {
        snailfish_relay::ops::restore(&self.relay_data(), from, true, 1).unwrap();
    }

    /// The restore hold report of the space.
    fn hold(&self) -> snailfish_relay::ops::HoldReport {
        snailfish_relay::ops::hold_report(&self.relay_data(), "sam", &self.log_id).unwrap()
    }

    /// The last device status report of `e` in the relay tenant file
    /// (`PROTOCOL.md` 10.11): the state and the outbox size.
    fn device_state(&self, e: &Engine) -> Option<(String, u64)> {
        self.status_row(e, "state, outbox")
            .map(|(a, b)| (a, u64::try_from(b.unwrap_or(0)).unwrap()))
    }

    /// The applied position of the last report of `e`.
    fn device_applied(&self, e: &Engine) -> Option<u64> {
        self.status_row(e, "'', applied")
            .and_then(|(_, b)| b)
            .map(|n| u64::try_from(n).unwrap())
    }

    fn status_row(&self, e: &Engine, cols: &str) -> Option<(String, Option<i64>)> {
        let tenants = self.relay_data().join("tenants");
        let t = std::fs::read_dir(tenants).unwrap().next()?.unwrap().path();
        let c = Connection::open(t.join("tenant.db")).unwrap();
        c.query_row(
            &format!("SELECT {cols} FROM device_status WHERE log_id = ?1 AND device_id = ?2"),
            [&self.log_id, &e.device_id()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok()
    }

    /// A storage fault: the relay log loses the entries after `n`, with no
    /// restore command and no hold.
    fn cut_relay(&self, n: i64) {
        let tenants = self.relay_data().join("tenants");
        let t = std::fs::read_dir(tenants)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let f = std::fs::read_dir(t.join("spaces"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|x| x == "db"))
            .unwrap();
        let c = Connection::open(f).unwrap();
        c.execute("DELETE FROM entries WHERE position > ?1", [n])
            .unwrap();
        c.execute("DELETE FROM devices WHERE position > ?1", [n])
            .unwrap();
    }

    /// Fetch the relay log through the public route, as a device of the space.
    fn relay_change_ids(&mut self) -> Vec<Vec<u8>> {
        let tmp = tempfile::tempdir().unwrap();
        let mut e = Engine::open(tmp.path(), self.space(), &self.keys[1]).unwrap();
        self.exchange(&mut e);
        let mut out = Vec::new();
        let mut at = e.genesis_base();
        loop {
            let batch = e.changes_after(&at, 500).unwrap();
            let Some(last) = batch.last() else { break };
            at = Applied {
                position: last.position,
                digest: last.digest,
            };
            out.extend(batch.into_iter().map(|c| c.change_id));
        }
        out
    }
}

impl Dev {
    /// Edit: apply and write the outbox row in one app transaction ([DLV-2]).
    fn edit(&mut self, e: &Engine, bytes: &[u8]) -> Vec<u8> {
        let id = e.new_change_id().unwrap().to_vec();
        self.state.push(bytes.to_vec());
        self.outbox.push(OutboxRow {
            change_id: id.clone(),
            change_bytes: bytes.to_vec(),
        });
        id
    }

    fn enqueue(&mut self, e: &mut Engine) -> EnqueueResult {
        e.enqueue_many(&self.outbox).unwrap()
    }

    /// Pull ([DLV-10], [DLV-11]). Returns the number of changes applied.
    fn pull(&mut self, e: &Engine) -> Result<usize, EngineError> {
        let mut applied: usize = 0;
        loop {
            let batch = e.changes_after(&self.applied, 500)?;
            if batch.is_empty() {
                return Ok(applied);
            }
            for c in batch {
                if c.position <= self.applied.position {
                    continue;
                }
                if let Some(i) = self.outbox.iter().position(|r| r.change_id == c.change_id) {
                    self.outbox.remove(i);
                } else {
                    self.state.push(c.change_bytes);
                    applied = applied.checked_add(1).unwrap();
                }
                self.applied = Applied {
                    position: c.position,
                    digest: c.digest,
                };
            }
        }
    }
}

/// [DLV-1], [VER-14]: durable settings and the schema version.
#[test]
fn state_file_is_durable_and_versioned() {
    let (w, a, _) = World::new();
    let e = w.engine(&a);
    let mode: String =
        e.db.pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap();
    let sync: i64 =
        e.db.pragma_query_value(None, "synchronous", |r| r.get(0))
            .unwrap();
    let version: i64 =
        e.db.pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
    assert_eq!((mode.as_str(), sync, version), ("wal", 2, SCHEMA_VERSION));
}

#[test]
fn second_engine_on_one_directory_is_refused() {
    let (w, a, _) = World::new();
    let e = w.engine(&a);
    assert!(matches!(
        Engine::open(&a.dir, w.space(), &w.keys[0]),
        Err(EngineError::Locked)
    ));
    drop(e);
    assert!(Engine::open(&a.dir, w.space(), &w.keys[0]).is_ok());
}

/// The state file is bound to one device: other keys on the same
/// directory are refused, so one file never signs for two devices.
#[test]
fn state_file_refuses_other_keys() {
    let (w, a, _) = World::new();
    drop(w.engine(&a));
    assert!(matches!(
        Engine::open(&a.dir, w.space(), &w.keys[1]),
        Err(EngineError::Invalid(_))
    ));
}

/// [VER-15]: a downgrade fails with a clear error and does not change the file.
#[test]
fn newer_schema_is_refused_and_not_changed() {
    let (w, a, _) = World::new();
    drop(w.engine(&a));
    {
        let db = Connection::open(a.dir.join(STATE_FILE)).unwrap();
        db.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
    }
    let before = std::fs::read(a.dir.join(STATE_FILE)).unwrap();
    let err = Engine::open(&a.dir, w.space(), &w.keys[0]).err().unwrap();
    let newer = SCHEMA_VERSION + 1;
    assert_eq!(err, EngineError::SchemaTooNew { found: newer });
    assert_eq!(
        err.to_string(),
        format!(
            "the engine state file has schema version {newer}, and this engine knows {SCHEMA_VERSION}"
        )
    );
    assert_eq!(std::fs::read(a.dir.join(STATE_FILE)).unwrap(), before);
}

/// `specs/delivery/test.qnt::offlineEditsConvergeTest` (S3, [DLV-2],
/// [DLV-8], [DLV-10], [DLV-11], [MRG-1]): offline edits on two devices
/// converge, and no device applies its own edit again.
#[test]
fn offline_edits_converge() {
    let (mut w, mut a, mut b) = World::new();
    let mut ea = w.engine(&a);
    // A creates the space on the relay: genesis record and grant to B.
    w.exchange(&mut ea);
    assert_eq!(ea.status(), Status::Ok);
    assert_eq!(ea.verified_head().unwrap().position, 2);
    let mut eb = w.engine(&b);
    a.edit(&ea, b"a1");
    b.edit(&eb, b"b1");
    b.enqueue(&mut eb);
    w.exchange(&mut eb);
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    w.exchange(&mut eb);
    assert_eq!((ea.outbox_len().unwrap(), eb.outbox_len().unwrap()), (0, 0));
    assert_eq!(a.pull(&ea).unwrap(), 1, "A applies only B's change");
    assert_eq!(b.pull(&eb).unwrap(), 1, "B applies only A's change");
    assert!(a.outbox.is_empty() && b.outbox.is_empty());
    let mut sa = a.state.clone();
    let mut sb = b.state.clone();
    sa.sort();
    sb.sort();
    assert_eq!(sa, sb);
    assert_eq!(sa, vec![b"a1".to_vec(), b"b1".to_vec()]);
}

/// `specs/delivery/test.qnt::retryAfterLostResponseTest` ([DLV-7],
/// [DLV-8], [WIR-6]): the relay stores the change and the response is lost.
/// The envelope stays in the outbox. The retry sends the same envelope, the
/// relay answers known, and the relay log holds the change once.
#[test]
fn retry_after_lost_response() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let id = a.edit(&ea, b"x");
    a.enqueue(&mut ea);
    let sent = state::pending(&mut ea, 10).unwrap()[0].envelope.clone();
    // Lose the response of the append: the 4th request of this exchange
    // (info, fetch, append).
    let mut s = ea.start_sync();
    for _ in 0..2 {
        let req = s.next_request(&mut ea).unwrap().unwrap();
        let resp = w.relay.handle(&to_relay(&req));
        s.handle_response(&mut ea, resp.status, &time(&resp), &resp.body)
            .unwrap();
    }
    let req = s.next_request(&mut ea).unwrap().unwrap();
    assert_eq!(req.method, "POST");
    let resp = w.relay.handle(&to_relay(&req));
    assert_eq!(resp.status, 200);
    drop(s);
    assert_eq!(
        ea.outbox_len().unwrap(),
        1,
        "the envelope stays until a fetch"
    );
    // A restart, then the next sync.
    drop(ea);
    let mut ea = w.engine(&a);
    assert_eq!(
        state::pending(&mut ea, 10).unwrap()[0].envelope,
        sent,
        "[DLV-7]: the same envelope"
    );
    w.exchange(&mut ea);
    assert_eq!(ea.outbox_len().unwrap(), 0);
    assert_eq!(w.relay_change_ids(), vec![id]);
    assert_eq!(
        a.pull(&ea).unwrap(),
        0,
        "an own change is not applied again"
    );
    assert_eq!(a.outbox, vec![]);
}

/// The `snailfish-time` header of a relay response ([WIR-7]).
fn time(resp: &snailfish_relay::core::Response) -> Vec<Header> {
    vec![Header {
        name: "snailfish-time".into(),
        value: resp.time.to_string(),
    }]
}

fn to_relay(req: &Request) -> RelayRequest {
    let url = req.url.strip_prefix(URL).unwrap();
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    RelayRequest {
        method: req.method.clone(),
        path: path.into(),
        query: query.into(),
        headers: req
            .headers
            .iter()
            .map(|h| (h.name.clone(), h.value.clone()))
            .collect(),
        body: req.body.clone(),
    }
}

/// Run `n` request and response steps of one exchange through the relay.
fn steps(w: &World, e: &mut Engine, s: &mut Sync, n: usize) -> Vec<(Request, Vec<u8>)> {
    let mut out = Vec::new();
    for _ in 0..n {
        let req = s.next_request(e).unwrap().unwrap();
        let resp = w.relay.handle(&to_relay(&req));
        s.handle_response(e, resp.status, &time(&resp), &resp.body)
            .unwrap();
        out.push((req, resp.body));
    }
    out
}

fn finish(w: &World, e: &mut Engine, s: &mut Sync) {
    while let Some(req) = s.next_request(e).unwrap() {
        let resp = w.relay.handle(&to_relay(&req));
        s.handle_response(e, resp.status, &time(&resp), &resp.body)
            .unwrap();
    }
}

/// The old engine signs an append, then loses its state file before the
/// request reaches the relay. The new engine encrypts the change again with
/// `new_bytes`, and the old request reaches the relay after the first fetch
/// of the new engine. Returns the new engine and its exchange, just before
/// its append.
fn race_after_engine_loss(w: &mut World, a: &mut Dev, new_bytes: &[u8]) -> (Engine, Sync) {
    let mut ea = w.engine(a);
    w.exchange(&mut ea);
    let id = a.edit(&ea, b"x");
    a.enqueue(&mut ea);
    let mut s = ea.start_sync();
    steps(w, &mut ea, &mut s, 2);
    let old = s.next_request(&mut ea).unwrap().unwrap();
    assert_eq!(old.method, "POST");
    drop(s);
    drop(ea);
    // Engine state loss: the keys stay (T14).
    for f in std::fs::read_dir(&a.dir).unwrap() {
        std::fs::remove_file(f.unwrap().path()).unwrap();
    }
    let mut ea = w.engine(a);
    let r = ea
        .enqueue_many(&[OutboxRow {
            change_id: id,
            change_bytes: new_bytes.to_vec(),
        }])
        .unwrap();
    assert_eq!((r.stored.len(), r.refused.len()), (1, 0));
    let mut s = ea.start_sync();
    steps(w, &mut ea, &mut s, 2);
    let late = w.relay.handle(&to_relay(&old));
    assert_eq!(late.status, 200, "the old append reaches the relay late");
    (ea, s)
}

/// [DLV-8], `specs/delivery/model.qnt` mutant `engineDropsOnAccept`: the
/// relay answers stored, and the exchange stops before the last fetch. The
/// envelope stays in the outbox, also after a restart, because only a fetch
/// shows the change in the verified log.
#[test]
fn stored_answer_keeps_the_envelope_until_a_fetch() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    a.edit(&ea, b"x");
    a.enqueue(&mut ea);
    let mut s = ea.start_sync();
    let push = steps(&w, &mut ea, &mut s, 3);
    let (results, _) = snailfish_protocol::wire::parse_append_response(&push[2].1).unwrap();
    assert_eq!(
        results,
        vec![snailfish_protocol::wire::AppendResult::Stored(3)]
    );
    drop(s);
    drop(ea);
    let mut ea = w.engine(&a);
    assert_eq!(ea.outbox_len().unwrap(), 1);
    w.exchange(&mut ea);
    assert_eq!(ea.outbox_len().unwrap(), 0);
}

/// `specs/delivery/test.qnt::pushConflictTest` and
/// `conflictTreatedAsStoredTest` ([WIR-6], [DLV-6], [DLV-8], F4): the relay
/// holds the `change_id` with another record hash and answers conflict with
/// the original position, also after a lower size limit. The engine does
/// not refuse the change. The envelope stays until the last fetch shows the
/// same change bytes, and then the outbox is empty.
#[test]
fn conflict_with_same_bytes_is_stored() {
    let (mut w, mut a, _) = World::new();
    let (mut ea, mut s) = race_after_engine_loss(&mut w, &mut a, b"x");
    let mut cfg = relay_config(&w.root);
    cfg.limits.max_change_bytes = 10;
    w.relay = Relay::open(cfg).unwrap();
    let push = steps(&w, &mut ea, &mut s, 1);
    assert_eq!(push[0].0.method, "POST");
    let (results, _) = snailfish_protocol::wire::parse_append_response(&push[0].1).unwrap();
    assert_eq!(
        results,
        vec![snailfish_protocol::wire::AppendResult::Conflict(3)]
    );
    // Between the answer and the fetch: not refused, envelope kept.
    assert_eq!(ea.status(), Status::Ok);
    assert_eq!(ea.outbox_len().unwrap(), 1);
    assert_eq!(
        ea.enqueue_many(&a.outbox).unwrap().refused,
        Vec::<Vec<u8>>::new()
    );
    finish(&w, &mut ea, &mut s);
    assert_eq!(ea.status(), Status::Ok);
    assert_eq!(ea.outbox_len().unwrap(), 0);
    assert_eq!(
        a.pull(&ea).unwrap(),
        0,
        "the own change is not applied again"
    );
    assert_eq!(a.outbox, vec![]);
    assert_eq!(a.state, vec![b"x".to_vec()]);
}

/// [DLV-6], second clause: the record at the conflict position holds other
/// change bytes for the `change_id` (an app fault). The engine refuses the
/// change for ever and reports degraded, and `enqueue_many` gives it in
/// `refused`, so the app splits or reverts it.
#[test]
fn conflict_with_other_bytes_is_refused() {
    let (mut w, mut a, _) = World::new();
    let (mut ea, mut s) = race_after_engine_loss(&mut w, &mut a, b"y");
    finish(&w, &mut ea, &mut s);
    assert_eq!(
        ea.status(),
        Status::Degraded {
            cause: "refused: conflict".into()
        }
    );
    let id = a.outbox[0].change_id.clone();
    let refused = ea
        .enqueue_many(&[OutboxRow {
            change_id: id.clone(),
            change_bytes: b"y".to_vec(),
        }])
        .unwrap()
        .refused;
    assert_eq!(refused, vec![id]);
}

/// `specs/delivery/test.qnt::enqueueAfterLossTest` (F4, [DLV-5], [DLV-7]):
/// the relay stores a large change, the operator lowers the size limit, and
/// the engine state file is lost. `enqueue_many` stores the change again and
/// does not refuse it, and the relay log holds it once.
#[test]
fn enqueue_after_engine_loss_is_not_refused_for_size() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let id = a.edit(&ea, &[7; 300]);
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    let mut cfg = relay_config(&w.root);
    cfg.limits.max_change_bytes = 10;
    w.relay = Relay::open(cfg).unwrap();
    drop(ea);
    for f in std::fs::read_dir(&a.dir).unwrap() {
        std::fs::remove_file(f.unwrap().path()).unwrap();
    }
    let mut ea = w.engine(&a);
    assert_eq!(a.enqueue(&mut ea).refused, Vec::<Vec<u8>>::new());
    w.exchange(&mut ea);
    assert_eq!(ea.status(), Status::Ok);
    assert_eq!(a.enqueue(&mut ea).refused, Vec::<Vec<u8>>::new());
    assert_eq!(ea.outbox_len().unwrap(), 0);
    assert_eq!(w.relay_change_ids(), vec![id]);
}

/// `specs/delivery/test.qnt::refusedAtPushTest` ([DLV-9]): the relay
/// refuses a change for ever. The engine reports degraded, and
/// `enqueue_many` gives the change in `refused`, also after a restart.
#[test]
fn permanent_refusal_is_degraded_and_reported_again() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let mut cfg = relay_config(&w.root);
    cfg.limits.max_change_bytes = 10;
    w.relay = Relay::open(cfg).unwrap();
    let id = a.edit(&ea, &[7; 100]);
    assert_eq!(
        a.enqueue(&mut ea).refused.len(),
        0,
        "F4: enqueue checks no size"
    );
    w.exchange(&mut ea);
    assert!(matches!(ea.status(), Status::Degraded { ref cause } if cause == "refused: too_large"));
    drop(ea);
    let mut ea = w.engine(&a);
    assert_eq!(a.enqueue(&mut ea).refused, vec![id]);
    w.exchange(&mut ea);
    assert!(matches!(ea.status(), Status::Degraded { .. }));
    assert_eq!(w.relay_change_ids(), Vec::<Vec<u8>>::new());
}

/// [DLV-5]: a known `change_id` with other bytes goes into `refused`, and a
/// second call with the same bytes has no effect.
#[test]
fn enqueue_dedupes_and_refuses_other_bytes() {
    let (w, _, _) = World::new();
    let dir = tempfile::tempdir().unwrap();
    let mut e = Engine::open(dir.path(), w.space(), &w.keys[1]).unwrap();
    let row = |b: &[u8]| OutboxRow {
        change_id: vec![1; 16],
        change_bytes: b.to_vec(),
    };
    let r = e.enqueue_many(&[row(b"x")]).unwrap();
    assert_eq!((r.stored.len(), r.refused.len()), (1, 0));
    let r = e.enqueue_many(&[row(b"x")]).unwrap();
    assert_eq!((r.stored.len(), r.refused.len()), (0, 0));
    let r = e.enqueue_many(&[row(b"y")]).unwrap();
    assert_eq!(r.refused, vec![vec![1; 16]]);
    assert_eq!(e.outbox_len().unwrap(), 1);
    let too_many: Vec<OutboxRow> = (0..=MAX_ENQUEUE)
        .map(|i| OutboxRow {
            change_id: [u8::try_from(i % 256).unwrap(); 16].to_vec(),
            change_bytes: vec![],
        })
        .collect();
    assert!(matches!(
        e.enqueue_many(&too_many),
        Err(EngineError::Invalid(_))
    ));
    assert!(matches!(
        e.enqueue_many(&[OutboxRow {
            change_id: vec![1; 15],
            change_bytes: vec![]
        }]),
        Err(EngineError::Invalid(_))
    ));
}

/// `specs/delivery/test.qnt::restoredOwnEditReturnsTest` ([DLV-8],
/// [DLV-11]): an app database restore loses an own edit after enqueue. The
/// engine holds it, so the app gets it back through `changes_after`, once.
#[test]
fn restored_own_edit_returns() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    a.edit(&ea, b"0");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    a.pull(&ea).unwrap();
    let backup = (a.applied, a.outbox.clone(), a.state.clone());
    a.edit(&ea, b"1");
    a.enqueue(&mut ea);
    (a.applied, a.outbox, a.state) = backup;
    w.exchange(&mut ea);
    assert_eq!(a.pull(&ea).unwrap(), 1);
    assert_eq!(a.state, vec![b"0".to_vec(), b"1".to_vec()]);
}

/// `specs/delivery/test.qnt::restoredPositionReplaysTest` ([DLV-10],
/// [DLV-11]): an app restore moves the applied position back. The app
/// applies the later changes again, and none twice.
#[test]
fn restored_position_replays() {
    let (mut w, mut a, mut b) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let mut eb = w.engine(&b);
    a.edit(&ea, b"0");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    w.exchange(&mut eb);
    b.pull(&eb).unwrap();
    let backup = (b.applied, b.outbox.clone(), b.state.clone());
    a.edit(&ea, b"1");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    w.exchange(&mut eb);
    b.pull(&eb).unwrap();
    (b.applied, b.outbox, b.state) = backup;
    assert_eq!(b.state, vec![b"0".to_vec()]);
    assert_eq!(b.pull(&eb).unwrap(), 1);
    assert_eq!(b.state, vec![b"0".to_vec(), b"1".to_vec()]);
}

/// [DLV-12]: an applied position with another digest raises
/// `ResetRequired`. So does a position after the end of a log that the
/// engine fetched to the relay head (F2).
#[test]
fn reset_required_on_wrong_digest_or_ahead_of_log() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    a.edit(&ea, b"0");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    a.pull(&ea).unwrap();
    let head = a.applied;
    let mut wrong = head;
    wrong.digest[0] ^= 1;
    assert_eq!(
        ea.changes_after(&wrong, 10),
        Err(EngineError::ResetRequired)
    );
    let ahead = Applied {
        position: head.position + 1,
        digest: head.digest,
    };
    assert_eq!(
        ea.changes_after(&ahead, 10),
        Err(EngineError::ResetRequired)
    );
    // A new engine state file that has not fetched does not raise it.
    let tmp = tempfile::tempdir().unwrap();
    let fresh = Engine::open(tmp.path(), w.space(), &w.keys[0]).unwrap();
    assert_eq!(fresh.changes_after(&head, 10), Ok(vec![]));
}

/// [WIR-7]: the engine corrects its clock from `snailfish-time`. With a
/// device clock one hour slow, the first signed request has `created` at the
/// relay time, not the device time, and the relay accepts it.
#[test]
fn clock_offset_from_relay_time() {
    let (w, a, _) = World::new();
    let mut ea = w.engine(&a);
    ea.set_clock(|| 1_767_225_600 - 3600);
    let mut s = ea.start_sync();
    steps(&w, &mut ea, &mut s, 1);
    let req = s.next_request(&mut ea).unwrap().unwrap();
    let input = &req
        .headers
        .iter()
        .find(|h| h.name == "signature-input")
        .unwrap()
        .value;
    let (p, _) = snailfish_protocol::request::parse_signature_input(input).unwrap();
    assert_eq!(p.created, RELAY_TIME.load(Ordering::SeqCst));
    let resp = w.relay.handle(&to_relay(&req));
    assert!(resp.status < 300, "{}", String::from_utf8_lossy(&resp.body));
}

/// Without a relay time, the engine signs with its own clock.
#[test]
fn without_relay_time_the_device_clock_signs() {
    let (w, a, _) = World::new();
    let mut ea = w.engine(&a);
    ea.set_clock(|| 1_000_000);
    let mut s = ea.start_sync();
    s.next_request(&mut ea).unwrap();
    let info = snailfish_protocol::wire::info_body(
        &[MAX_LEVEL],
        &snailfish_protocol::wire::Limits::default(),
        1,
    );
    s.handle_response(&mut ea, 200, &[], &info).unwrap();
    let req = s.next_request(&mut ea).unwrap().unwrap();
    let input = &req
        .headers
        .iter()
        .find(|h| h.name == "signature-input")
        .unwrap()
        .value;
    let (p, _) = snailfish_protocol::request::parse_signature_input(input).unwrap();
    assert_eq!((p.created, p.expires), (1_000_000, 1_000_300));
}

#[test]
fn wrong_authority_pauses() {
    let (mut w, a, _) = World::new();
    let mut sp = w.space();
    sp.relay_url = "https://other.example.net".into();
    let mut e = Engine::open(&a.dir, sp, &w.keys[0]).unwrap();
    let mut s = e.start_sync();
    let req = s.next_request(&mut e).unwrap().unwrap();
    let resp = w.relay.handle(&to_relay_any(&req));
    s.handle_response(&mut e, resp.status, &time(&resp), &resp.body)
        .unwrap();
    let req = s.next_request(&mut e).unwrap().unwrap();
    let resp = w.relay.handle(&to_relay_any(&req));
    assert_eq!(resp.status, 421);
    s.handle_response(&mut e, resp.status, &time(&resp), &resp.body)
        .unwrap();
    assert_eq!(e.status(), Status::RelayAuthority);
    assert_eq!(s.next_request(&mut e).unwrap(), None);
    w.lose_next = false;
}

fn to_relay_any(req: &Request) -> RelayRequest {
    let rest = req.url.split_once("://").unwrap().1;
    let i = rest.find('/').unwrap();
    let url = &rest[i..];
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    RelayRequest {
        method: req.method.clone(),
        path: path.into(),
        query: query.into(),
        headers: req
            .headers
            .iter()
            .map(|h| (h.name.clone(), h.value.clone()))
            .collect(),
        body: req.body.clone(),
    }
}

/// A relay log that ends before the verified head with another digest than
/// the verified log stops sync with fork ([FRK-1]), and a proxy page is
/// `relay unavailable`.
#[test]
fn shorter_relay_log_with_another_digest_stops_and_proxy_page_pauses() {
    let (mut w, a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let mut s = ea.start_sync();
    s.next_request(&mut ea).unwrap();
    s.handle_response(&mut ea, 200, &[], b"<html>portal</html>")
        .unwrap();
    assert_eq!(ea.status(), Status::RelayUnavailable);
    let mut s = ea.start_sync();
    s.next_request(&mut ea).unwrap();
    s.handle_response(
        &mut ea,
        200,
        &[],
        &snailfish_protocol::wire::info_body(
            &[MAX_LEVEL],
            &snailfish_protocol::wire::Limits::default(),
            1,
        ),
    )
    .unwrap();
    let req = s.next_request(&mut ea).unwrap().unwrap();
    assert!(req.url.contains("/entries?after=2&"));
    let empty = snailfish_protocol::wire::fetch_response(
        &[],
        &snailfish_protocol::wire::Head {
            position: 1,
            digest: [0; 32],
        },
        false,
        false,
    )
    .unwrap();
    s.handle_response(&mut ea, 200, &[], &empty).unwrap();
    assert!(matches!(ea.status(), Status::Fork { .. }));
}

/// [VER-11], `PROTOCOL.md` 10.4: a relay whose info has a readable `levels`
/// list without this engine level stops sync, and the status names the side
/// that needs the update, also if the rest of the info has another form. A
/// relay of release 0.2 lists `[1]`: `relay too old`. A relay with only
/// higher levels: `update required`. An unreadable info is
/// `relay unavailable`.
#[test]
fn relay_without_engine_level_names_the_update() {
    let (w, a, _) = World::new();
    let mut ea = w.engine(&a);
    for (body, want) in [
        (&br#"{"levels":[1]}"#[..], Status::RelayTooOld),
        (br#"{"levels":[1],"limits":{}}"#, Status::RelayTooOld),
        (br#"{"levels":[]}"#, Status::RelayTooOld),
        (br#"{"levels":[1,3]}"#, Status::RelayTooOld),
        (br#"{"levels":[3]}"#, Status::UpdateRequired),
        (br#"{"levels":[3,4],"limits":{}}"#, Status::UpdateRequired),
        (br#"{"levels":"2"}"#, Status::RelayUnavailable),
        (br#"{"levels":[2]}"#, Status::RelayUnavailable),
    ] {
        let mut s = ea.start_sync();
        s.next_request(&mut ea).unwrap();
        s.handle_response(&mut ea, 200, &[], body).unwrap();
        assert_eq!(ea.status(), want, "{}", String::from_utf8_lossy(body));
        assert_eq!(s.next_request(&mut ea).unwrap(), None);
    }
}

/// A relay that answers each fetch with `has_more` and no entries does not
/// keep the app in a loop: the exchange ends with `relay unavailable`.
#[test]
fn empty_pages_with_has_more_end_the_exchange() {
    let (mut w, a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let head = ea.verified_head().unwrap();
    let mut s = ea.start_sync();
    s.next_request(&mut ea).unwrap();
    let info = snailfish_protocol::wire::info_body(
        &[MAX_LEVEL],
        &snailfish_protocol::wire::Limits::default(),
        1,
    );
    s.handle_response(&mut ea, 200, &[], &info).unwrap();
    let empty = snailfish_protocol::wire::fetch_response(
        &[],
        &snailfish_protocol::wire::Head {
            position: head.position,
            digest: head.digest,
        },
        true,
        false,
    )
    .unwrap();
    let mut fetches: u32 = 0;
    while let Some(req) = s.next_request(&mut ea).unwrap() {
        assert_eq!(req.method, "GET");
        fetches = fetches.checked_add(1).unwrap();
        assert!(fetches <= 10, "the exchange does not end");
        s.handle_response(&mut ea, 200, &[], &empty).unwrap();
    }
    assert_eq!(fetches, 3);
    assert_eq!(ea.status(), Status::RelayUnavailable);
}

/// An edit before the first sync of a new device: the engine has no
/// verified log, so it cannot sign the change with a base from position 1
/// ([LOG-6]). It signs the change after the first fetch, and the relay
/// stores it. The first sync of A also creates the space and appends the
/// grant to B in the setup phase, so B is active.
#[test]
fn edit_before_the_first_sync_is_signed_after_the_fetch() {
    let (mut w, mut a, mut b) = World::new();
    let mut ea = w.engine(&a);
    let mut eb = w.engine(&b);
    let id_b = b.edit(&eb, b"b-first");
    b.enqueue(&mut eb);
    let id_a = a.edit(&ea, b"a-first");
    a.enqueue(&mut ea);
    // B cannot sync before the space exists.
    w.exchange(&mut ea);
    assert_eq!(ea.status(), Status::Ok);
    assert_eq!(ea.outbox_len().unwrap(), 0);
    w.exchange(&mut eb);
    assert_eq!(eb.status(), Status::Ok);
    assert_eq!(eb.outbox_len().unwrap(), 0);
    let mut ids = w.relay_change_ids();
    ids.sort();
    let mut want = vec![id_a, id_b];
    want.sort();
    assert_eq!(ids, want);
    // Genesis, grant, and the two changes.
    assert_eq!(eb.verified_head().unwrap().position, 4);
}

/// A sync appends the grants of the grant outbox before the changes of
/// the app outbox, in their own append request, so a grant is never
/// behind a change of the same sync in one request ([LOG-7]).
#[test]
fn sync_appends_the_grants_before_the_changes() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    a.edit(&ea, b"x");
    a.enqueue(&mut ea);
    queue_grant(&ea, "C");
    let mut s = ea.start_sync();
    let mut appends = Vec::new();
    while let Some(req) = s.next_request(&mut ea).unwrap() {
        if req.url.ends_with("/append") {
            let items = snailfish_protocol::wire::parse_append(&req.body, 100).unwrap();
            let types: Vec<String> = items
                .into_iter()
                .map(|i| i.unwrap().envelope.payload_type)
                .collect();
            appends.push(types);
        }
        let resp = w.relay.handle(&to_relay(&req));
        s.handle_response(&mut ea, resp.status, &time(&resp), &resp.body)
            .unwrap();
    }
    assert_eq!(
        appends,
        vec![
            vec!["snailfish.grant.v2".to_owned()],
            vec!["snailfish.change.v2".to_owned()]
        ]
    );
    assert!(
        state::grants(&ea.db).unwrap().is_empty(),
        "the verified log holds the grant"
    );
}

/// A pending row with no envelope and no verified log is an API misuse,
/// not a silent skip: `pending` refuses it.
#[test]
fn pending_without_a_verified_log_is_refused() {
    let (w, _, _) = World::new();
    let dir = tempfile::tempdir().unwrap();
    let mut e = Engine::open(dir.path(), w.space(), &w.keys[1]).unwrap();
    e.enqueue_many(&[OutboxRow {
        change_id: vec![1; 16],
        change_bytes: b"x".to_vec(),
    }])
    .unwrap();
    assert!(matches!(
        state::pending(&mut e, 10),
        Err(EngineError::Invalid(_))
    ));
}

/// The space write level comes from the genesis record ([VER-9]). The
/// engine keeps it in its state file and checks fetched grants against it.
#[test]
fn verified_log_keeps_the_genesis_write_level() {
    let (mut w, a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let tx = Transaction::new_unchecked(&ea.db, TransactionBehavior::Deferred).unwrap();
    // The view replays the security records of the log (PROTOCOL.md 10.2),
    // so the write level is the level of the genesis record.
    let view = state::DbSpace::new(&tx, ea.log_id).unwrap();
    assert_eq!(
        snailfish_protocol::space::SpaceView::write_level(&view),
        MAX_LEVEL
    );
}

/// T7: the relay head has the same position as the verified log but
/// another digest. The relay shows another log: `stopped: fork`. The same
/// digest is ok.
#[test]
fn relay_head_with_another_digest_stops() {
    let (mut w, a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let head = ea.verified_head().unwrap();
    for (flip, fork) in [(false, false), (true, true)] {
        let mut digest = head.digest;
        if flip {
            digest[0] ^= 1;
        }
        let body = snailfish_protocol::wire::fetch_response(
            &[],
            &snailfish_protocol::wire::Head {
                position: head.position,
                digest,
            },
            false,
            false,
        )
        .unwrap();
        let mut s = ea.start_sync();
        steps(&w, &mut ea, &mut s, 1);
        s.next_request(&mut ea).unwrap().unwrap();
        s.handle_response(&mut ea, 200, &[], &body).unwrap();
        assert_eq!(matches!(ea.status(), Status::Fork { .. }), fork);
    }
}

/// Put a grant of new keys, signed by A on its verified head, into the
/// grant outbox of A, as an enrollment does after the confirmation.
fn queue_grant(ea: &Engine, name: &str) -> DeviceKeys {
    let k = new_device_keys().unwrap();
    let sign =
        Box::new(snailfish_protocol::composite::SecretKey::from_bytes(&k.sign_seed).public());
    let seal = Box::new(keys::seal_public(&k.seal_seed));
    let d = snailfish_protocol::records::Device {
        id: keys::device_id(&sign, &seal),
        keys: snailfish_protocol::records::Keys { sign, seal },
        name: name.into(),
        level: MAX_LEVEL,
    };
    let env = crate::enroll::sign_grant(ea, &d, &crate::enroll::Signer::Device).unwrap();
    state::put_grant(
        &ea.db,
        &state::GrantRow {
            device_id: d.id,
            device: snailfish_protocol::write::device(&d),
            confirmed: state::device_list(&ea.db).unwrap(),
            by_recovery: false,
            envelope: Some(env),
            state: state::GRANT_SEND.into(),
        },
    )
    .unwrap();
    k
}

/// `PROTOCOL.md` 10.6: a grant that the relay refuses for ever leaves the
/// grant outbox and the engine reports `degraded` with the code. A
/// `bad_base` answer is transient: the grant stays to be sent again.
#[test]
fn refused_grant_degrades_and_bad_base_keeps_it() {
    for (code, kept) in [("invalid_record", false), ("bad_base", true)] {
        let (mut w, a, _) = World::new();
        let mut ea = w.engine(&a);
        w.exchange(&mut ea);
        queue_grant(&ea, "C");
        let mut s = ea.start_sync();
        // info, fetch
        steps(&w, &mut ea, &mut s, 2);
        let req = s.next_request(&mut ea).unwrap().unwrap();
        assert!(req.url.ends_with("/append"), "the grant to C");
        let body = snailfish_protocol::wire::append_response(
            &[snailfish_protocol::wire::AppendResult::Refused(code.into())],
            &snailfish_protocol::wire::Head {
                position: 2,
                digest: [0; 32],
            },
        );
        s.handle_response(&mut ea, 200, &[], &body).unwrap();
        assert_eq!(
            state::grants(&ea.db).unwrap().len(),
            usize::from(kept),
            "{code}"
        );
        assert_eq!(
            matches!(ea.status(), Status::Degraded { ref cause } if cause == &format!("grant refused: {code}")),
            !kept,
            "{code}"
        );
    }
}

/// A `bad_base` answer for a change is transient ([LOG-6]): the change is
/// not refused and stays in the outbox. Any other refusal is permanent
/// ([DLV-9]).
#[test]
fn bad_base_for_a_change_is_not_a_refusal() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    a.edit(&ea, b"x");
    a.enqueue(&mut ea);
    let mut s = ea.start_sync();
    steps(&w, &mut ea, &mut s, 2);
    let req = s.next_request(&mut ea).unwrap().unwrap();
    assert_eq!(req.method, "POST");
    let body = snailfish_protocol::wire::append_response(
        &[snailfish_protocol::wire::AppendResult::Refused(
            "bad_base".into(),
        )],
        &snailfish_protocol::wire::Head {
            position: 2,
            digest: [0; 32],
        },
    );
    s.handle_response(&mut ea, 200, &[], &body).unwrap();
    assert_eq!(ea.status(), Status::Ok);
    assert_eq!(a.enqueue(&mut ea).refused, Vec::<Vec<u8>>::new());
    assert_eq!(ea.outbox_len().unwrap(), 1);
}

/// An append response with another number of results than envelopes is
/// a fault of the relay: `relay unavailable`, and nothing is refused.
#[test]
fn append_response_with_wrong_length_is_unreadable() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    a.edit(&ea, b"x");
    a.enqueue(&mut ea);
    let mut s = ea.start_sync();
    steps(&w, &mut ea, &mut s, 2);
    s.next_request(&mut ea).unwrap().unwrap();
    let body = snailfish_protocol::wire::append_response(
        &[
            snailfish_protocol::wire::AppendResult::Refused("too_large".into()),
            snailfish_protocol::wire::AppendResult::Refused("too_large".into()),
        ],
        &snailfish_protocol::wire::Head {
            position: 2,
            digest: [0; 32],
        },
    );
    s.handle_response(&mut ea, 200, &[], &body).unwrap();
    assert_eq!(ea.status(), Status::RelayUnavailable);
    assert_eq!(a.enqueue(&mut ea).refused, Vec::<Vec<u8>>::new());
}

/// [WIR-7]: an `expired` answer makes the engine send the request once
/// more with a new signature from the corrected clock. A second `expired`
/// answer is `stopped: clock skew`.
#[test]
fn expired_is_retried_once_then_clock_skew() {
    let (w, a, _) = World::new();
    let mut ea = w.engine(&a);
    let mut s = ea.start_sync();
    steps(&w, &mut ea, &mut s, 1);
    let first = s.next_request(&mut ea).unwrap().unwrap();
    let expired = snailfish_protocol::wire::error_body("expired", "");
    s.handle_response(&mut ea, 401, &[], &expired).unwrap();
    assert_eq!(ea.status(), Status::Ok);
    let second = s.next_request(&mut ea).unwrap().unwrap();
    assert_eq!(
        (second.method.as_str(), second.url.as_str()),
        (first.method.as_str(), first.url.as_str())
    );
    let sig = |r: &Request| {
        r.headers
            .iter()
            .find(|h| h.name == "signature")
            .unwrap()
            .value
            .clone()
    };
    assert_ne!(sig(&first), sig(&second), "a new nonce and signature");
    s.handle_response(&mut ea, 401, &[], &expired).unwrap();
    assert_eq!(ea.status(), Status::ClockSkew);
    assert_eq!(s.next_request(&mut ea).unwrap(), None);
}

/// A `space_exists` answer to the create request means that the relay
/// holds another genesis record for this log ID: `stopped: fork`.
#[test]
fn space_exists_is_a_fork() {
    let w = World::with_a();
    let a = w.dev("a");
    let mut ea = w.engine(&a);
    let mut s = ea.start_sync();
    steps(&w, &mut ea, &mut s, 1);
    let req = s.next_request(&mut ea).unwrap().unwrap();
    assert_eq!(req.method, "PUT");
    let body = snailfish_protocol::wire::error_body("space_exists", "");
    s.handle_response(&mut ea, 409, &[], &body).unwrap();
    assert!(matches!(ea.status(), Status::Fork { .. }));
}

/// A request with a body has `content-type: application/json`, and a
/// request without one has none. Each signed envelope names the device in
/// `keyid` ([LOG-2]: a writer sets it to the author ID).
#[test]
fn request_headers_and_envelope_keyid() {
    let (w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    a.edit(&ea, b"x");
    a.enqueue(&mut ea);
    let mut s = ea.start_sync();
    let mut seen = Vec::new();
    while let Some(req) = s.next_request(&mut ea).unwrap() {
        let ct = req
            .headers
            .iter()
            .any(|h| h.name == "content-type" && h.value == "application/json");
        seen.push((req.method.clone(), ct));
        if req.url.ends_with("/append") {
            let items = snailfish_protocol::wire::parse_append(&req.body, 100).unwrap();
            for raw in items.into_iter().flatten() {
                if raw.envelope.payload_type == "snailfish.change.v2" {
                    let v: serde_json::Value = serde_json::from_str(&raw.json).unwrap();
                    assert_eq!(v["signatures"][0]["keyid"], ea.device_id());
                }
            }
        }
        let resp = w.relay.handle(&to_relay(&req));
        s.handle_response(&mut ea, resp.status, &time(&resp), &resp.body)
            .unwrap();
    }
    assert!(seen.iter().all(|(m, ct)| *ct == (m != "GET")), "{seen:?}");
    assert!(seen.iter().any(|(m, _)| m == "POST"));
}

/// A fetched change whose `change_id` the verified log holds already is a
/// relay fault: `stopped: fork`, and nothing is stored.
#[test]
fn fetched_duplicate_change_id_stops() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    a.edit(&ea, b"x");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    let head = ea.verified_head().unwrap();
    // Sign a second change with the same change_id at position 4.
    let cid: [u8; 16] = a.outbox[0].change_id.clone().try_into().unwrap();
    let base = snailfish_protocol::records::Position {
        position: head.position,
        digest: head.digest,
    };
    let payload =
        snailfish_protocol::write::change(&ea.log_id, &ea.device_id, &base, 1, &cid, &[0; 40]);
    let sig = Box::new(
        ea.sign
            .sign_record("snailfish.change.v2", &payload)
            .unwrap(),
    );
    let env = snailfish_protocol::envelope::write_json("snailfish.change.v2", &payload, &sig, "k");
    let rh = snailfish_protocol::hash::record_hash("snailfish.change.v2", &payload, &sig);
    let digest = snailfish_protocol::hash::digest_next(
        &head.digest,
        head.position + 1,
        &snailfish_protocol::hash::entry_hash("snailfish.change.v2", Some(&cid), &rh),
    );
    let body = snailfish_protocol::wire::fetch_response(
        &[(head.position + 1, env.into())],
        &snailfish_protocol::wire::Head {
            position: head.position + 1,
            digest,
        },
        false,
        false,
    )
    .unwrap();
    let mut s = ea.start_sync();
    steps(&w, &mut ea, &mut s, 1);
    s.next_request(&mut ea).unwrap().unwrap();
    s.handle_response(&mut ea, 200, &[], &body).unwrap();
    assert!(matches!(ea.status(), Status::Fork { .. }));
    assert_eq!(ea.verified_head().unwrap(), head);
}

/// The engine checks a grant against the write level of the genesis
/// record ([VER-9]): a grant with a level below it is a relay fault.
#[test]
fn fetched_grant_below_the_write_level_stops() {
    let dir = tempfile::tempdir().unwrap();
    let ka = new_device_keys().unwrap();
    let kb = new_device_keys().unwrap();
    let setup = create_space(
        APP,
        &NewDevice {
            keys: ka.clone(),
            name: "A".into(),
        },
    )
    .unwrap();
    let log = decode_id::<16>(&setup.log_id, "l_").unwrap();
    let mut view = snailfish_protocol::space::MemorySpace::new(log);
    let genv =
        snailfish_protocol::envelope::Envelope::parse(setup.envelopes[0].as_bytes()).unwrap();
    view.apply(&snailfish_protocol::space::check_genesis(&genv, &log, None).unwrap());
    // The genesis write level is 2. A device of release 0.2 states level 1.
    let head = snailfish_protocol::records::Position {
        position: 1,
        digest: view.digests[1],
    };
    let grant = grant_envelope_at(&log, &ka, &head, &kb, "B", 1);
    let grant = snailfish_protocol::envelope::Envelope::parse(grant.as_bytes()).unwrap();
    let v = snailfish_protocol::space::check_append(
        &view,
        &grant,
        snailfish_protocol::space::Mode::Verify,
    );
    assert!(
        matches!(
            &v,
            snailfish_protocol::space::Verdict::Refused(
                snailfish_protocol::space::Refusal::InvalidRecord(why)
            ) if why.contains("write level")
        ),
        "{v:?}"
    );
    let _ = (dir, ka);
}

/// `specs/quota/test.qnt::fullQuotaKeepsOutboxTest` and
/// `raiseStoresQueuedTest` ([QTA-1], [QTA-4]): at a full quota the relay
/// refuses the change, the engine keeps it in its outbox and reports
/// `paused: quota`, and the device status report says so. After the
/// operator raises the quota, the next sync stores it and the pause ends.
#[test]
fn quota_refusal_keeps_the_outbox_and_pauses() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    w.relay.set_quotas("sam", None, Some(0)).unwrap();
    a.edit(&ea, b"a1");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    assert_eq!(ea.status(), Status::Quota);
    assert_eq!(
        ea.outbox_len().unwrap(),
        1,
        "the change waits in the outbox"
    );
    assert_eq!(w.device_state(&ea), Some(("paused: quota".to_owned(), 1)));
    // A second sync at a full quota keeps the change and the pause.
    w.exchange(&mut ea);
    assert_eq!(ea.status(), Status::Quota);
    assert_eq!(ea.outbox_len().unwrap(), 1);
    w.relay.set_quotas("sam", None, None).unwrap();
    w.exchange(&mut ea);
    assert_eq!(ea.status(), Status::Ok);
    assert_eq!(ea.outbox_len().unwrap(), 0);
    assert_eq!(w.device_state(&ea), Some(("ok".to_owned(), 0)));
}

/// `PROTOCOL.md` 10.11: the report holds the applied position of the last
/// `changes_after` call.
#[test]
fn device_status_report_holds_the_applied_position() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    assert_eq!(w.device_applied(&ea), Some(0), "no call yet");
    a.edit(&ea, b"a1");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    a.pull(&ea).unwrap();
    w.exchange(&mut ea);
    assert_eq!(a.applied.position, 3);
    assert_eq!(w.device_applied(&ea), Some(3));
}

/// The request URLs of one exchange, as the host app sends them.
fn exchange_urls(w: &World, e: &mut Engine) -> Vec<String> {
    let mut s = e.start_sync();
    let mut out = Vec::new();
    while let Some(req) = s.next_request(e).unwrap() {
        out.push(req.url.clone());
        assert!(out.len() < 100, "the exchange does not end");
        let (status, headers, body) = w.send(&req);
        s.handle_response(e, status, &headers, &body).unwrap();
    }
    out
}

fn reports(urls: &[String]) -> usize {
    urls.iter()
        .filter(|u| u.ends_with("/device-status"))
        .count()
}

/// `PROTOCOL.md` 10.11: a report that equals the last accepted one goes at
/// most once an hour, so an idle device does not write the tenant file on
/// each sync. A changed report goes at once.
#[test]
fn unchanged_device_status_goes_once_an_hour() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    assert_eq!(reports(&exchange_urls(&w, &mut ea)), 0, "unchanged");
    a.pull(&ea).unwrap();
    a.edit(&ea, b"a1");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    a.pull(&ea).unwrap();
    assert_eq!(
        reports(&exchange_urls(&w, &mut ea)),
        1,
        "a new applied position"
    );
    assert_eq!(reports(&exchange_urls(&w, &mut ea)), 0, "unchanged");
    ea.db
        .execute("UPDATE meta SET report_time = report_time - 3600", [])
        .unwrap();
    assert_eq!(reports(&exchange_urls(&w, &mut ea)), 1, "an hour later");
}

/// A change from before schema 5 has no queue time. The first report gives
/// it the corrected time, not the raw device clock of the migration, and
/// keeps that time for later reports.
#[test]
fn pre_schema_5_outbox_row_gets_the_corrected_time() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    a.edit(&ea, b"a1");
    a.enqueue(&mut ea);
    ea.db
        .execute("UPDATE outbox SET queued = NULL", [])
        .unwrap();
    assert_eq!(
        state::report_fields(&ea.db, 1_767_300_000).unwrap(),
        (0, 1, Some(1_767_300_000))
    );
    assert_eq!(
        state::report_fields(&ea.db, 1_767_400_000).unwrap().2,
        Some(1_767_300_000)
    );
}

/// DESIGN.md "Monitoring and alerting" item 6: a refusal that stops this
/// device, while it stays active in the space, still reaches the user page.
#[test]
fn refused_fetch_still_reports_the_stopped_status() {
    let (mut w, a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let mut s = ea.start_sync();
    let info = s.next_request(&mut ea).unwrap().unwrap();
    let (status, headers, body) = w.send(&info);
    s.handle_response(&mut ea, status, &headers, &body).unwrap();
    let fetch = s.next_request(&mut ea).unwrap().unwrap();
    assert!(fetch.url.contains("/entries"), "{}", fetch.url);
    s.handle_response(
        &mut ea,
        422,
        &[],
        br#"{"error":"invalid_record","message":"x"}"#,
    )
    .unwrap();
    assert!(matches!(ea.status(), Status::Fork { .. }));
    let report = s.next_request(&mut ea).unwrap().unwrap();
    assert!(report.url.ends_with("/device-status"), "{}", report.url);
    let (status, headers, body) = w.send(&report);
    s.handle_response(&mut ea, status, &headers, &body).unwrap();
    assert_eq!(
        w.status_row(&ea, "state, applied").map(|r| r.0).as_deref(),
        Some("stopped: fork")
    );
}

/// `PROTOCOL.md` 8.5 and 12.3: an app clock 10 minutes ahead gets
/// `expired`, which leaves the code unused. The second request signs with
/// the relay time of the answer and gets the token.
#[test]
fn sign_in_corrects_the_clock_after_expired() {
    let w = World::with_a();
    let si = crate::signin::SignIn::new(URL, "com.example.tasks:/cb").unwrap();
    let code = w
        .relay
        .issue_code("sam", si.challenge(), "com.example.tasks:/cb")
        .unwrap();
    let state = si
        .authorize_url()
        .rsplit_once("state=")
        .unwrap()
        .1
        .to_owned();
    let redirect = format!("com.example.tasks:/cb?code={code}&state={state}");
    let fast = RELAY_TIME.load(Ordering::SeqCst) + 600;
    let req = si.token_request(&redirect, &w.keys[0], fast).unwrap();
    let (status, headers, body) = w.send(&req);
    let err = si.read_token(status, &headers, &body).unwrap_err();
    assert!(err.to_string().contains("expired"), "{err}");
    let req = si.token_request(&redirect, &w.keys[0], fast).unwrap();
    let (status, headers, body) = w.send(&req);
    let t = si.read_token(status, &headers, &body).unwrap();
    assert_eq!(t.tenant, w.tenant);
}

/// [USR-6]: an engine with the setup records and no setup token sends no
/// create request, and reports `stopped: setup failed`. After a new
/// sign-in, the next sync creates the space.
#[test]
fn engine_without_a_setup_token_asks_for_a_sign_in() {
    let mut w = World::with_a();
    let mut ea = w.engine(&w.dev("a"));
    ea.db.execute("DELETE FROM setup_token", []).unwrap();
    let mut sync = ea.start_sync();
    let req = sync.next_request(&mut ea).unwrap().unwrap();
    assert!(req.url.ends_with("/v1/info"));
    let (status, headers, body) = w.send(&req);
    sync.handle_response(&mut ea, status, &headers, &body)
        .unwrap();
    assert_eq!(
        sync.next_request(&mut ea).unwrap(),
        None,
        "no create request"
    );
    assert_eq!(
        ea.status(),
        Status::SetupFailed {
            cause: "no setup token".into()
        }
    );
    let token = w.sign_in(&w.keys[0]).token;
    ea.set_setup_token(&token).unwrap();
    w.exchange(&mut ea);
    assert_eq!(ea.status(), Status::Ok);
    assert_eq!(ea.verified_head().unwrap().position, 1);
}

/// [USR-6]: a setup token of another device gets `bad_setup` on the create
/// request, and the engine reports `stopped: setup failed` with that code.
/// The same `bad_request` code on another request is not a setup failure.
#[test]
fn refused_create_is_a_setup_failure_and_other_refusals_are_not() {
    let mut w = World::with_a();
    let mut ea = w.engine(&w.dev("a"));
    let other = crate::setup::new_device_keys().unwrap();
    ea.set_setup_token(&w.sign_in(&other).token).unwrap();
    w.exchange(&mut ea);
    assert_eq!(
        ea.status(),
        Status::SetupFailed {
            cause: "bad_setup".into()
        }
    );
    // M6 open item: the app signs in again with the keys of the engine, so
    // the space keeps its genesis record and its recovery key.
    let token = w.sign_in_with(|si, redirect, now| ea.sign_in_request(si, redirect, now).unwrap());
    ea.set_setup_token(&token.token).unwrap();
    w.exchange(&mut ea);
    assert_eq!(ea.status(), Status::Ok);
    assert_eq!(ea.verified_head().unwrap().position, 1);
    let mut sync = ea.start_sync();
    let req = sync.next_request(&mut ea).unwrap().unwrap();
    assert!(req.url.ends_with("/v1/info"));
    sync.handle_response(
        &mut ea,
        400,
        &[],
        br#"{"error":"bad_request","message":"x"}"#,
    )
    .unwrap();
    assert_eq!(ea.status(), Status::RelayUnavailable);
}

/// A refused space creation sends no device status report: the space does
/// not hold this device, so the relay would refuse it.
#[test]
fn refused_create_sends_no_report() {
    let w = World::with_a();
    let mut ea = w.engine(&w.dev("a"));
    let mut s = ea.start_sync();
    let info = s.next_request(&mut ea).unwrap().unwrap();
    let (status, headers, body) = w.send(&info);
    s.handle_response(&mut ea, status, &headers, &body).unwrap();
    let create = s.next_request(&mut ea).unwrap().unwrap();
    assert_eq!(create.method, "PUT");
    s.handle_response(
        &mut ea,
        409,
        &[],
        br#"{"error":"space_exists","message":"x"}"#,
    )
    .unwrap();
    assert!(matches!(ea.status(), Status::Fork { .. }));
    assert!(s.next_request(&mut ea).unwrap().is_none());
}

/// The debug form of a sign-in leaves out the PKCE verifier, which is a
/// secret until the exchange ([USR-4]).
#[test]
fn sign_in_debug_hides_the_verifier() {
    let si = crate::signin::SignIn::new(URL, "com.example.tasks:/cb").unwrap();
    let text = format!("{si:?}");
    assert!(text.contains(URL), "{text}");
    assert!(!text.contains("verifier"), "{text}");
}

/// docs/designs/pq-signatures.md "Rollout", [FRK-6]: a state file at each
/// schema version of release 0.2 or older holds Ed25519 records, so the
/// engine refuses it with `RecreateRequired` and does not change it. A new
/// file goes through every schema step to the current version. Without
/// this, the app could not tell this refusal from a storage fault, and could
/// not reset the space.
#[test]
fn level_1_state_files_are_refused_and_not_changed() {
    let (w, _, _) = World::new();
    assert_eq!(
        usize::try_from(SCHEMA_VERSION).unwrap(),
        crate::state::MIGRATIONS.len()
    );
    for version in 1..=crate::LEVEL_1_SCHEMA_VERSION {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(STATE_FILE);
        {
            let db = Connection::open(&path).unwrap();
            for step in &crate::state::MIGRATIONS[..usize::try_from(version).unwrap()] {
                db.execute_batch(step).unwrap();
            }
            db.execute("INSERT INTO relay_info VALUES (1, x'7b7d')", [])
                .unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        let err = Engine::open(tmp.path(), w.space(), &w.keys[1]).err();
        assert_eq!(
            err,
            Some(EngineError::RecreateRequired {
                cause: "state file".into()
            }),
            "version {version}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before, "version {version}");
    }
    let tmp = tempfile::tempdir().unwrap();
    let e = Engine::open(tmp.path(), w.space(), &w.keys[1]).unwrap();
    let v: i64 =
        e.db.pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
    assert_eq!(v, SCHEMA_VERSION);
}

/// docs/designs/pq-signatures.md "Rollout": a key store item of release 0.2
/// (96 bytes, a 32-byte Ed25519 seed) gives `RecreateRequired`, and an item
/// of another wrong length gives a key store error. The engine writes a
/// 128-byte item. Without this, the app would treat an old item as a broken
/// key store and not reset the space.
#[test]
fn level_1_key_store_item_is_refused() {
    let (w, a, _) = World::new();
    let store = MemStore::new();
    for (len, want) in [
        (
            96,
            Some(EngineError::RecreateRequired {
                cause: "key store item".into(),
            }),
        ),
        (
            127,
            Some(EngineError::KeyStore(
                "the key item is 127 bytes, not 128".into(),
            )),
        ),
    ] {
        crate::keystore::KeyStore::store(store.as_ref(), &w.log_id, &vec![7u8; len]).unwrap();
        let err = crate::keystore::open(&a.dir, w.space(), store.clone()).err();
        assert_eq!(err, want, "{len} bytes");
    }
    assert_eq!(
        EngineError::RecreateRequired {
            cause: "state file".into()
        }
        .to_string(),
        "recreate required: the state file is from release 0.2 (protocol level 1). Delete it, then create or enroll the space again"
    );
}

/// [DLV-4]: `enqueue_many` takes exactly [`MAX_ENQUEUE`] rows.
#[test]
fn enqueue_takes_500_rows() {
    let (w, _, _) = World::new();
    let dir = tempfile::tempdir().unwrap();
    let mut e = Engine::open(dir.path(), w.space(), &w.keys[1]).unwrap();
    let rows: Vec<OutboxRow> = (0..MAX_ENQUEUE)
        .map(|i| {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            OutboxRow {
                change_id: id.to_vec(),
                change_bytes: vec![],
            }
        })
        .collect();
    assert_eq!(e.enqueue_many(&rows).unwrap().stored.len(), MAX_ENQUEUE);
}

/// The device keys never reach a log line: the `Debug` form shows none.
#[test]
fn device_keys_debug_hides_the_keys() {
    let k = DeviceKeys {
        sign_seed: [0xab; 64],
        seal_seed: [0xcd; 32],
        app_key: [0xef; 32],
    };
    assert_eq!(format!("{k:?}"), "DeviceKeys(..)");
}

/// The engine clock is the system time when no test sets it ([WIR-7]).
#[test]
fn system_time_is_the_wall_clock() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(system_time().abs_diff(now) <= 5);
}

#[test]
fn authority_is_the_signed_authority() {
    assert_eq!(
        sync::authority("https://Sync.Example.net"),
        "sync.example.net"
    );
    assert_eq!(sync::authority("https://h:443"), "h");
    assert_eq!(sync::authority("http://h:80"), "h");
    assert_eq!(sync::authority("http://h:8443"), "h:8443");
    assert_eq!(sync::authority("https://h:80"), "h:80");
}

/// The relay routes only `/v1/...` and the signature covers the path as
/// sent, so a relay URL with a path can never sync. Open refuses it.
#[test]
fn relay_url_with_a_path_is_refused() {
    let (w, a, _) = World::new();
    for bad in [
        "https://h/prefix",
        "https://h/prefix/",
        "https://h?x=1",
        "https://u@h",
        "ftp://h",
        "h",
        "https://",
    ] {
        let mut sp = w.space();
        sp.relay_url = bad.into();
        assert!(
            matches!(
                Engine::open(&a.dir, sp, &w.keys[0]),
                Err(EngineError::Invalid(_))
            ),
            "{bad}"
        );
    }
    let mut sp = w.space();
    sp.relay_url = format!("{URL}/");
    let mut e = Engine::open(&a.dir, sp, &w.keys[0]).unwrap();
    let req = e.start_sync().next_request(&mut e).unwrap().unwrap();
    assert_eq!(req.url, format!("{URL}/v1/info"));
}

/// `specs/delivery/test.qnt::refusedAtPushTest`, [DLV-9]: a change that no
/// append body can hold is refused for ever and reported as `degraded`. The
/// other changes go in batches that fit `max_request_bytes`, so no request
/// gets 413 (`PROTOCOL.md` 10.4).
#[test]
fn append_batches_fit_the_request_limit() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let mut cfg = relay_config(&w.root);
    cfg.limits.max_request_bytes = 8_000;
    w.relay = Relay::open(cfg).unwrap();
    let small: Vec<Vec<u8>> = (0..6u8).map(|i| a.edit(&ea, &[i; 1_000])).collect();
    let big = a.edit(&ea, &[9; 7_000]);
    a.enqueue(&mut ea);

    let mut s = ea.start_sync();
    let mut appends = 0;
    while let Some(req) = s.next_request(&mut ea).unwrap() {
        assert!(req.body.len() <= 8_000, "a body over the limit");
        appends += usize::from(req.method == "POST");
        let resp = w.relay.handle(&to_relay(&req));
        assert_ne!(resp.status, 413);
        s.handle_response(&mut ea, resp.status, &time(&resp), &resp.body)
            .unwrap();
    }
    assert!(appends >= 2, "the changes need more than one request");
    assert!(matches!(ea.status(), Status::Degraded { ref cause } if cause == "refused: too_large"));
    assert_eq!(a.enqueue(&mut ea).refused, vec![big]);
    let mut on_relay = w.relay_change_ids();
    on_relay.sort();
    let mut want = small;
    want.sort();
    assert_eq!(on_relay, want);
}

/// The batch limits are exact: a body of exactly `max_request_bytes` and a
/// batch of exactly `max_append_envelopes` are valid (`PROTOCOL.md` 10.4).
/// Without this, a body one byte over the limit gets 413 at every sync, or
/// the engine sends more requests than it must.
#[test]
fn batch_limits_are_exact() {
    use sync::{Item, batch};
    let limits = |bytes: u64, count: u64| snailfish_protocol::wire::Limits {
        max_request_bytes: bytes,
        max_append_envelopes: count,
        ..snailfish_protocol::wire::Limits::default()
    };
    let change = |i: u8, len: usize| (Item::Change([i; 16]), "x".repeat(len));
    let shape = |b: &sync::Batches| b.iter().map(Vec::len).collect::<Vec<_>>();
    // `{"envelopes":[]}` is 16 bytes. Two envelopes of 10 bytes and a comma
    // fill 37 bytes exactly.
    let (b, big) = batch((0..3).map(|i| change(i, 10)).collect(), &limits(37, 100));
    assert_eq!((shape(&b), big), (vec![2, 1], vec![]));
    let (b, _) = batch((0..3).map(|i| change(i, 10)).collect(), &limits(36, 100));
    assert_eq!(shape(&b), vec![1, 1, 1]);
    for x in &b {
        let envs: Vec<String> = x.iter().map(|(_, e)| e.clone()).collect();
        assert!(snailfish_protocol::wire::append_body(&envs).len() <= 36);
    }
    // One envelope that fills the body exactly is sent. One byte more is
    // refused, and the next change still goes.
    let (b, big) = batch(
        vec![change(1, 21), change(2, 22), change(3, 5)],
        &limits(37, 100),
    );
    assert_eq!((shape(&b), big), (vec![1, 1], vec![[2; 16]]));
    // The count limit.
    let (b, _) = batch((0..5).map(|i| change(i, 1)).collect(), &limits(1_000, 2));
    assert_eq!(shape(&b), vec![2, 2, 1]);
    // A grant that does not fit goes alone: the relay answer decides.
    let (b, big) = batch(
        vec![
            change(1, 5),
            (Item::Grant([2; 32]), "x".repeat(40)),
            change(3, 5),
        ],
        &limits(37, 100),
    );
    assert_eq!((shape(&b), big), (vec![1, 1, 1], vec![]));
}

/// A 413 `too_large` answer is `degraded` (`PROTOCOL.md` 10.3), and a 422
/// `invalid_record` answer to the create request is `stopped: fork`.
#[test]
fn too_large_degrades_and_refused_genesis_stops() {
    let w = World::with_a();
    let a = w.dev("a");
    let mut ea = w.engine(&a);
    let mut s = ea.start_sync();
    steps(&w, &mut ea, &mut s, 1);
    let req = s.next_request(&mut ea).unwrap().unwrap();
    assert_eq!(req.method, "PUT");
    let body = snailfish_protocol::wire::error_body("invalid_record", "");
    s.handle_response(&mut ea, 422, &[], &body).unwrap();
    assert!(matches!(ea.status(), Status::Fork { .. }));

    let w = World::with_a();
    let a = w.dev("a");
    let mut ea = w.engine(&a);
    let mut s = ea.start_sync();
    steps(&w, &mut ea, &mut s, 1);
    s.next_request(&mut ea).unwrap().unwrap();
    let body = snailfish_protocol::wire::error_body("too_large", "");
    s.handle_response(&mut ea, 413, &[], &body).unwrap();
    assert!(matches!(ea.status(), Status::Degraded { ref cause } if cause == "refused: too_large"));
}

/// `specs/spacelog/test.qnt::creatorHoldsGenesisTest`, [LOG-9]: the device
/// that made the space holds its genesis record from the setup. A relay
/// that answers the create request and then serves another genesis record
/// for the same log, with the same app and a valid signature, stops sync.
#[test]
fn relay_with_another_genesis_record_stops() {
    let w = World::with_a();
    let a = w.dev("a");
    let log = decode_id::<16>(&w.log_id, "l_").unwrap();
    let other = crate::setup::make_space(
        log,
        APP,
        &NewDevice {
            keys: new_device_keys().unwrap(),
            name: "X".into(),
        },
    )
    .unwrap();
    let genesis = &other.envelopes[0];
    let env = snailfish_protocol::envelope::Envelope::parse(genesis.as_bytes()).unwrap();
    let digest = snailfish_protocol::space::check_genesis(&env, &log, None)
        .unwrap()
        .digest;
    let head = snailfish_protocol::wire::Head {
        position: 1,
        digest,
    };

    let mut ea = w.engine(&a);
    let mut s = ea.start_sync();
    steps(&w, &mut ea, &mut s, 1);
    let req = s.next_request(&mut ea).unwrap().unwrap();
    assert_eq!(req.method, "PUT");
    s.handle_response(
        &mut ea,
        201,
        &[],
        &snailfish_protocol::wire::head_body(&head),
    )
    .unwrap();
    let req = s.next_request(&mut ea).unwrap().unwrap();
    assert!(req.url.contains("/entries?after=0&"));
    let page = snailfish_protocol::wire::fetch_response(
        &[(1, genesis.clone().into())],
        &head,
        false,
        false,
    )
    .unwrap();
    s.handle_response(&mut ea, 200, &[], &page).unwrap();
    assert!(
        matches!(ea.status(), Status::Fork { ref cause } if cause.contains("genesis")),
        "{:?}",
        ea.status()
    );
    assert_eq!(ea.verified_head().unwrap().position, 0);
}

#[test]
fn change_ids_differ() {
    let (w, a, _) = World::new();
    let e = w.engine(&a);
    assert_ne!(e.new_change_id().unwrap(), e.new_change_id().unwrap());
}

/// S6, `specs/delivery/test.qnt::relayRestoreRepairTest` ([LOG-10],
/// [LOG-11], [LOG-14], [LOG-15]): the operator restores a backup without
/// the last two changes. The hold keeps a new change of A in its outbox
/// (`paused: restore hold`). A repairs the log in a repair session and the
/// app learns of the repair. Both devices report, the operator releases the
/// hold, and the new change reaches the log. No change is lost or applied
/// twice.
#[test]
fn relay_restore_repair_and_release() {
    let (mut w, mut a, mut b) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let mut eb = w.engine(&b);
    w.exchange(&mut eb);
    let backup = w.backup("b1");
    a.edit(&ea, b"a1");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    b.edit(&eb, b"b1");
    b.enqueue(&mut eb);
    w.exchange(&mut eb);
    w.exchange(&mut ea);
    assert_eq!(ea.verified_head().unwrap().position, 4);
    assert_eq!(ea.take_repairs().unwrap(), [] as [Repair; 0]);
    w.restore(&backup);
    // One entry per request, so the repair needs a start and a chunk.
    let mut cfg = relay_config(&w.root);
    cfg.limits.max_append_envelopes = 1;
    w.relay = Relay::open(cfg).unwrap();

    a.edit(&ea, b"a2");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    assert_eq!(ea.status(), Status::RestoreHold);
    assert_eq!(
        ea.outbox_len().unwrap(),
        1,
        "the change waits in the outbox"
    );
    assert_eq!(ea.take_repairs().unwrap(), [Repair { first: 3, tip: 4 }]);
    assert!(ea.take_repairs().unwrap().is_empty(), "taken once");
    assert_eq!(w.hold().repairs.len(), 1, "one session with two requests");
    w.exchange(&mut eb);
    assert_eq!(eb.status(), Status::RestoreHold);
    assert!(eb.take_repairs().unwrap().is_empty(), "A repaired first");
    let rep = w.hold();
    assert_eq!(rep.head, 4);
    assert_eq!(rep.devices.len(), 2);
    assert!(
        rep.devices
            .iter()
            .all(|d| d.state == snailfish_relay::ops::TipState::Reported)
    );
    assert_eq!(rep.not_repaired(), [] as [&str; 0]);
    assert_eq!(rep.repairs.len(), 1);

    snailfish_relay::ops::release_hold(&w.relay_data(), "sam", &w.log_id, false).unwrap();
    w.exchange(&mut ea);
    assert_eq!(ea.status(), Status::Ok);
    assert_eq!(ea.outbox_len().unwrap(), 0);
    w.exchange(&mut eb);
    assert_eq!(a.pull(&ea).unwrap(), 1);
    assert_eq!(b.pull(&eb).unwrap(), 2);
    let mut sa = a.state.clone();
    let mut sb = b.state.clone();
    sa.sort();
    sb.sort();
    assert_eq!(sa, sb);
    assert_eq!(sa, [b"a1".to_vec(), b"a2".to_vec(), b"b1".to_vec()]);
}

/// `specs/delivery/test.qnt::notRepairedMarkTest` ([LOG-14], [LOG-15],
/// F3): B loses its engine state file during a hold. Its new engine fetches
/// during the hold and stays fresh, so the report marks B "not repaired".
/// `release-hold` refuses without `--force`. After the release, a fetch to
/// the relay head with no hold ends the fresh flag.
#[test]
fn new_engine_state_file_is_not_repaired_until_the_hold_ends() {
    let (mut w, a, b) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let mut eb = w.engine(&b);
    w.exchange(&mut eb);
    let backup = w.backup("b1");
    w.restore(&backup);
    drop(eb);
    std::fs::remove_dir_all(&b.dir).unwrap();
    let mut eb = w.engine(&b);
    w.exchange(&mut eb);
    w.exchange(&mut eb);
    w.exchange(&mut ea);
    let rep = w.hold();
    assert_eq!(rep.not_repaired(), [eb.device_id().as_str()]);
    assert!(snailfish_relay::ops::release_hold(&w.relay_data(), "sam", &w.log_id, false).is_err());
    snailfish_relay::ops::release_hold(&w.relay_data(), "sam", &w.log_id, true).unwrap();
    w.exchange(&mut eb);
    assert_eq!(eb.status(), Status::Ok);
    // A second restore: B now reports a state file that is not new.
    w.restore(&backup);
    w.exchange(&mut eb);
    assert_eq!(w.hold().not_repaired(), [] as [&str; 0]);
}

/// `specs/delivery/test.qnt::forkStopsTest` ([FRK-1], [LOG-6], T7): a
/// silent relay rollback, then B appends two changes. The second change has
/// a base that is not in the verified log of A, so A stops with
/// `stopped: fork` and stores nothing.
#[test]
fn record_with_a_base_outside_the_verified_log_stops_with_fork() {
    let (mut w, mut a, mut b) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let mut eb = w.engine(&b);
    w.exchange(&mut eb);
    a.edit(&ea, b"a1");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    assert_eq!(ea.verified_head().unwrap().position, 3);
    w.cut_relay(2);
    b.edit(&eb, b"b1");
    b.enqueue(&mut eb);
    w.exchange(&mut eb);
    b.edit(&eb, b"b2");
    b.enqueue(&mut eb);
    w.exchange(&mut eb);
    assert_eq!(eb.verified_head().unwrap().position, 4);
    let before = ea.verified_head().unwrap();
    w.exchange(&mut ea);
    match ea.status() {
        Status::Fork { cause } => assert!(cause.contains("bad_base"), "{cause}"),
        other => panic!("expected fork, got {other:?}"),
    }
    assert_eq!(ea.verified_head().unwrap(), before);
}

/// [WIR-2]: a fetched record with a bad signature changes no state: the
/// engine stops with fork and its verified log is the same.
#[test]
fn fetched_record_with_a_bad_signature_changes_no_state() {
    let (mut w, mut dev_a, dev_b) = World::new();
    let mut ea = w.engine(&dev_a);
    w.exchange(&mut ea);
    dev_a.edit(&ea, b"a1");
    dev_a.enqueue(&mut ea);
    w.exchange(&mut ea);
    let mut eb = w.engine(&dev_b);
    let mut s = eb.start_sync();
    let mut forged = false;
    while let Some(req) = s.next_request(&mut eb).unwrap() {
        let mut resp = w.relay.handle(&to_relay(&req));
        if req.url.contains("/entries?") && !forged {
            let body = String::from_utf8(resp.body).unwrap();
            // Flip one base64 character of the last signature.
            let i = body.rfind("\"sig\":\"").unwrap() + 7;
            let mut bytes = body.into_bytes();
            bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
            resp.body = bytes;
            forged = true;
        }
        s.handle_response(&mut eb, resp.status, &time(&resp), &resp.body)
            .unwrap();
    }
    assert!(matches!(eb.status(), Status::Fork { .. }));
    assert_eq!(eb.verified_head().unwrap().position, 0);
}

fn chunk_sizes(entries: &[(u64, String)], limits: &snailfish_protocol::wire::Limits) -> Vec<usize> {
    let base = snailfish_protocol::wire::Head {
        position: 9,
        digest: [7; 32],
    };
    crate::sync::repair_chunks(out_entries(entries), &base, limits)
        .iter()
        .map(Vec::len)
        .collect()
}

/// [LOG-10], PROTOCOL.md 10.9: repair chunks hold at most
/// `max_append_envelopes` entries, and each body is at most
/// `max_request_bytes`, at the exact limits. A larger entry goes alone.
#[test]
fn repair_chunks_fit_the_limits_exactly() {
    use snailfish_protocol::wire::{self, Head, Limits};
    let base = Head {
        position: 9,
        digest: [7; 32],
    };
    let env = "{\"payloadType\":\"x\"}".to_owned();
    let entries: Vec<(u64, String)> = (10..15).map(|p| (p, env.clone())).collect();
    let mut l = Limits {
        max_append_envelopes: 2,
        ..Limits::default()
    };
    assert_eq!(chunk_sizes(&entries, &l), [2, 2, 1]);
    l.max_append_envelopes = 5;
    assert_eq!(chunk_sizes(&entries, &l), [5]);
    // The start body of exactly two entries fits; one byte less does not.
    let two = wire::repair_start_body(&base, &out_entries(&entries[..2]))
        .unwrap()
        .len();
    l.max_request_bytes = two as u64;
    let got = chunk_sizes(&entries, &l);
    assert_eq!(got[0], 2);
    l.max_request_bytes = two as u64 - 1;
    assert_eq!(chunk_sizes(&entries, &l)[0], 1);
    // Later chunks are chunk bodies: exactly two entries fit.
    let chunk_two = wire::repair_chunk_body(&[0; 16], &out_entries(&entries[2..4]))
        .unwrap()
        .len();
    l.max_request_bytes = chunk_two.max(two) as u64;
    let sizes = chunk_sizes(&entries, &l);
    assert_eq!(sizes.iter().sum::<usize>(), 5);
    for (i, c) in crate::sync::repair_chunks(out_entries(&entries), &base, &l)
        .iter()
        .enumerate()
    {
        let len = if i == 0 {
            wire::repair_start_body(&base, c).unwrap().len()
        } else {
            wire::repair_chunk_body(&[0; 16], c).unwrap().len()
        };
        assert!(len as u64 <= l.max_request_bytes, "chunk {i}");
    }
    // An entry larger than the limit goes alone, for the relay allowance.
    l.max_request_bytes = 10;
    assert_eq!(chunk_sizes(&entries, &l), [1, 1, 1, 1, 1]);
}

/// [LOG-7] `specs/spacelog/test.qnt::concurrentGrantsTest`: the engine reads
/// the last security record of its verified log, which the base rule of
/// each fetched security record compares against. The log holds the
/// genesis record (1), the grant to B (2) and a change (3).
#[test]
fn verified_log_knows_its_last_security_record() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    a.edit(&ea, b"a1");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    assert_eq!(ea.verified_head().unwrap().position, 3);
    let tx = Transaction::new_unchecked(&ea.db, TransactionBehavior::Deferred).unwrap();
    let view = state::DbSpace::new(&tx, ea.log_id).unwrap();
    assert_eq!(
        snailfish_protocol::space::SpaceView::last_security(&view),
        2
    );
}

/// [LOG-10]: the relay refuses a verified entry in a repair request, so the
/// two logs disagree and the engine stops with fork, with a repair cause.
/// The same code for a create names the genesis record.
#[test]
fn refused_repair_entry_stops_with_fork() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    a.edit(&ea, b"a1");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    w.cut_relay(2);
    for code in ["uncovered_stub", "invalid_record"] {
        let mut s = ea.start_sync();
        while let Some(req) = s.next_request(&mut ea).unwrap() {
            let resp = w.relay.handle(&to_relay(&req));
            if req.url.ends_with("/repair") {
                let body = snailfish_protocol::wire::error_body(code, "");
                s.handle_response(&mut ea, 422, &time(&resp), &body)
                    .unwrap();
            } else {
                s.handle_response(&mut ea, resp.status, &time(&resp), &resp.body)
                    .unwrap();
            }
        }
        match ea.status() {
            Status::Fork { cause } => {
                assert!(cause.contains(&format!("repair entry: {code}")), "{cause}");
            }
            other => panic!("{code}: expected fork, got {other:?}"),
        }
    }
    let w2 = World::with_a();
    let mut eb = w2.engine(&w2.dev("a"));
    let mut s = eb.start_sync();
    while let Some(req) = s.next_request(&mut eb).unwrap() {
        if req.method == "PUT" {
            let body = snailfish_protocol::wire::error_body("invalid_record", "");
            s.handle_response(&mut eb, 422, &[], &body).unwrap();
        } else {
            let resp = w2.relay.handle(&to_relay(&req));
            s.handle_response(&mut eb, resp.status, &time(&resp), &resp.body)
                .unwrap();
        }
    }
    match eb.status() {
        Status::Fork { cause } => assert!(cause.contains("genesis"), "{cause}"),
        other => panic!("expected fork, got {other:?}"),
    }
}

/// A grant of `new` signed by the device `by` on `base`, with a key set of
/// a random app key: the space check reads only the epochs of the key set.
fn grant_envelope(
    log: &[u8; 16],
    by: &DeviceKeys,
    base: &snailfish_protocol::records::Position,
    new: &DeviceKeys,
    name: &str,
) -> String {
    grant_envelope_at(log, by, base, new, name, MAX_LEVEL)
}

/// [`grant_envelope`] with the device level `level`.
fn grant_envelope_at(
    log: &[u8; 16],
    by: &DeviceKeys,
    base: &snailfish_protocol::records::Position,
    new: &DeviceKeys,
    name: &str,
    level: u64,
) -> String {
    use snailfish_protocol::records::{Author, Device, KeySet, Keys};
    let sk = snailfish_protocol::composite::SecretKey::from_bytes(&by.sign_seed);
    let by_id = keys::device_id(&sk.public(), &keys::seal_public(&by.seal_seed));
    let nk =
        Box::new(snailfish_protocol::composite::SecretKey::from_bytes(&new.sign_seed).public());
    let seal = Box::new(keys::seal_public(&new.seal_seed));
    let id = keys::device_id(&nk, &seal);
    let sealed = keys::seal_key_set(&seal[..], log, &id, &[1], &[[7; 32]]).unwrap();
    let device = Device {
        id,
        keys: Keys { sign: nk, seal },
        name: name.into(),
        level,
    };
    let set = KeySet {
        to: Author::Device(id),
        epochs: vec![1],
        sealed,
    };
    let payload =
        snailfish_protocol::write::grant(log, &Author::Device(by_id), base, &device, &set);
    let sig = Box::new(sk.sign_record("snailfish.grant.v2", &payload).unwrap());
    snailfish_protocol::envelope::write_json("snailfish.grant.v2", &payload, &sig, "d_")
}

// ---------------------------------------------------------------- M4

/// A space with A synced once, and B keys with no app key: the real state
/// of a new device before its enrollment.
fn world_with_new_b() -> (World, Engine) {
    let mut w = World::with_a();
    let mut ea = w.engine(&w.dev("a"));
    w.exchange(&mut ea);
    w.keys.push(new_device_keys().unwrap());
    (w, ea)
}

/// The record types and authors of the relay log, from position 1.
fn relay_log(w: &World, e: &Engine) -> Vec<(String, String)> {
    let _ = e;
    let mut out = Vec::new();
    for (_, json) in fetch_all(w) {
        let env = snailfish_protocol::envelope::Envelope::parse(json.as_bytes()).unwrap();
        let r =
            snailfish_protocol::records::parse_payload(&env.payload_type, &env.payload).unwrap();
        let author = match r.author {
            snailfish_protocol::records::Author::Device(id) => encode_id("d_", &id),
            snailfish_protocol::records::Author::Recovery(id) => encode_id("r_", &id),
        };
        out.push((env.payload_type, author));
    }
    out
}

/// The relay log as (position, envelope), read with the key of A.
fn fetch_all(w: &World) -> Vec<(u64, String)> {
    let tmp = tempfile::tempdir().unwrap();
    let mut e = Engine::open(tmp.path(), w.space(), &w.keys[0]).unwrap();
    let mut s = e.start_sync();
    while let Some(req) = s.next_request(&mut e).unwrap() {
        let resp = w.relay.handle(&to_relay(&req));
        s.handle_response(&mut e, resp.status, &time(&resp), &resp.body)
            .unwrap();
    }
    let head = e.verified_head().unwrap().position;
    envelopes(state::log_range(&e.db, 1, head).unwrap())
}

/// The envelope entries of a log range. A test log of these helpers has no
/// stub.
fn envelopes(range: Vec<(u64, snailfish_protocol::wire::OutEntry)>) -> Vec<(u64, String)> {
    range
        .into_iter()
        .map(|(p, e)| match e {
            snailfish_protocol::wire::OutEntry::Envelope(json) => (p, json),
            snailfish_protocol::wire::OutEntry::Stub(_) => panic!("a stub at {p}"),
        })
        .collect()
}

fn out_entries(entries: &[(u64, String)]) -> Vec<(u64, snailfish_protocol::wire::OutEntry)> {
    entries
        .iter()
        .map(|(p, e)| (*p, e.clone().into()))
        .collect()
}

/// [ENR-1] to [ENR-9], `specs/spacelog/test.qnt::grantWithCheckpointTest`:
/// enrollment in both directions. The device that shows the session can be
/// the trusted device or the new device. The new device verifies the log to
/// the checkpoint, opens the app key from its grant (the same key as A),
/// reads the change of A, and can then write.
#[test]
fn enrollment_in_both_directions() {
    for new_shows in [false, true] {
        let (mut w, mut ea) = world_with_new_b();
        let mut a = w.dev("a");
        a.edit(&ea, b"a1");
        a.enqueue(&mut ea);
        w.exchange(&mut ea);
        let (mut te, mut ne) = if new_shows {
            let ne = NewEnrollment::new(URL, &w.keys[1], "B", None).unwrap();
            let p = ne.payload().unwrap();
            assert!(p.starts_with("snailfish-enroll-v1 n https://sync.example.net "));
            (TrustedEnrollment::new(&ea, Some(p), None).unwrap(), ne)
        } else {
            let mut te = TrustedEnrollment::new(&ea, None, None).unwrap();
            assert_eq!(te.code(), None, "no code before the open");
            w.open(&mut ea, &mut te);
            // The typed code works as well as the payload.
            let code = te.code().unwrap();
            let ne = NewEnrollment::new(URL, &w.keys[1], "B", Some(code)).unwrap();
            (te, ne)
        };
        w.drive(&mut ea, &mut te, &mut ne, (true, true));
        assert_eq!(
            (te.state(), ne.state()),
            (EnrollState::Done, EnrollState::Done)
        );
        let j = ne.joined().unwrap();
        assert_eq!((j.tenant.as_str(), j.position), (w.tenant.as_str(), 3));
        install_enrollment(
            &w.root.join("b"),
            crate::enroll::space_of(&j, URL, APP),
            &w.keys[1],
            &j,
        )
        .unwrap();
        let mut b = w.dev("b");
        let mut eb = w.engine(&b);
        assert_eq!(eb.app_key(), None, "no key before the checkpoint check");
        w.exchange(&mut eb);
        assert_eq!(eb.status(), Status::Ok);
        assert_eq!(eb.app_key(), Some(w.keys[0].app_key));
        b.pull(&eb).unwrap();
        assert_eq!(b.state, vec![b"a1".to_vec()]);
        b.edit(&eb, b"b1");
        b.enqueue(&mut eb);
        w.exchange(&mut eb);
        w.exchange(&mut ea);
        a.pull(&ea).unwrap();
        assert_eq!(a.state, vec![b"a1".to_vec(), b"b1".to_vec()]);
    }
}

/// [ENR-9], T6, `specs/enrollment/early_upload.pv`: a new device whose log
/// differs from the checkpoint stops with fork and sends no request that
/// uploads anything: no append, no status report and no repair.
#[test]
fn new_device_uploads_nothing_before_the_checkpoint_check() {
    let (mut w, mut ea) = world_with_new_b();
    let mut te = TrustedEnrollment::new(&ea, None, None).unwrap();
    w.open(&mut ea, &mut te);
    let mut ne = NewEnrollment::new(URL, &w.keys[1], "B", te.payload()).unwrap();
    w.drive(&mut ea, &mut te, &mut ne, (true, true));
    let mut j = ne.joined().unwrap();
    j.digest[0] ^= 1;
    install_enrollment(
        &w.root.join("b"),
        crate::enroll::space_of(&j, URL, APP),
        &w.keys[1],
        &j,
    )
    .unwrap();
    let mut eb = w.engine(&w.dev("b"));
    let mut s = eb.start_sync();
    let mut methods = Vec::new();
    while let Some(req) = s.next_request(&mut eb).unwrap() {
        methods.push((req.method.clone(), req.url.clone()));
        let resp = w.relay.handle(&to_relay(&req));
        s.handle_response(&mut eb, resp.status, &time(&resp), &resp.body)
            .unwrap();
    }
    assert!(
        matches!(eb.status(), Status::Fork { ref cause } if cause.contains("checkpoint")),
        "{:?}",
        eb.status()
    );
    assert!(methods.iter().all(|(m, _)| m == "GET"), "{methods:?}");
    assert_eq!(eb.app_key(), None);
}

/// [ENR-7], T6: if the user reports a code mismatch on either device, the
/// session ends and the trusted device appends no grant.
#[test]
fn code_mismatch_appends_no_grant() {
    for answers in [(false, true), (true, false)] {
        let (mut w, mut ea) = world_with_new_b();
        let (t, n) = w.enroll_b(&mut ea, None, answers);
        assert!(
            matches!(t, EnrollState::Failed { .. }),
            "{answers:?}: {t:?}"
        );
        assert!(
            matches!(n, EnrollState::Failed { .. }),
            "{answers:?}: {n:?}"
        );
        assert_eq!(
            relay_log(&w, &ea).len(),
            1,
            "{answers:?}: only the genesis record"
        );
        assert_eq!(state::grants(&ea.db).unwrap(), vec![]);
    }
}

/// [ENR-1] 10.10: a session that expired fails on both devices. A new
/// device that read the session from the trusted device fails at once on
/// `unknown_session`. A new device that shows its own session waits for
/// the trusted device until its own 10 minutes end, to the second. A
/// device that is already active cannot enroll again.
#[test]
fn expired_session_and_active_device_fail() {
    static NEW_TIME: AtomicU64 = AtomicU64::new(1_000);
    let (mut w, mut ea) = world_with_new_b();
    let mut te = TrustedEnrollment::new(&ea, None, None).unwrap();
    w.open(&mut ea, &mut te);
    let mut ne = NewEnrollment::new(URL, &w.keys[1], "B", te.payload()).unwrap();
    // The relay of this world runs 600 seconds later. The shared relay
    // time stays, because other tests read it at the same time.
    let mut later = relay_config(&w.root);
    later.clock = Arc::new(|| RELAY_TIME.load(Ordering::SeqCst) + 600);
    w.relay = Relay::open(later).unwrap();
    w.drive(&mut ea, &mut te, &mut ne, (true, true));
    w.relay = Relay::open(relay_config(&w.root)).unwrap();
    for s in [te.state(), ne.state()] {
        assert!(
            matches!(s, EnrollState::Failed { ref cause } if cause.contains("expired")),
            "{s:?}"
        );
    }

    let mut shows = NewEnrollment::new(URL, &w.keys[1], "B", None).unwrap();
    shows.set_clock(|| NEW_TIME.load(Ordering::SeqCst));
    let mut step = |later: u64| {
        NEW_TIME.store(1_000 + later, Ordering::SeqCst);
        let req = shows.next_request()?;
        let (st, _, body) = w.send(&req);
        shows.handle_response(st, &body).unwrap();
        Some(shows.state())
    };
    assert_eq!(step(0), Some(EnrollState::Waiting), "not opened yet");
    assert_eq!(
        step(599),
        Some(EnrollState::Waiting),
        "one second before the end"
    );
    assert_eq!(step(600), None);
    assert!(
        matches!(shows.state(), EnrollState::Failed { ref cause } if cause.contains("expired"))
    );

    let (t, n) = w.enroll_b(&mut ea, None, (true, true));
    assert_eq!((t, n), (EnrollState::Done, EnrollState::Done));
    let (t, _) = w.enroll_b(&mut ea, None, (true, true));
    assert!(
        matches!(t, EnrollState::Failed { ref cause } if cause.contains("already")),
        "{t:?}"
    );
}

/// `specs/spacelog/test.qnt::recoveryGrantTest`, M4 decision 1: the user
/// types the recovery key on A, and the recovery key signs the grant. The
/// new device verifies the log and joins. A wrong recovery key is refused
/// before the session starts.
#[test]
fn recovery_key_signs_the_grant() {
    let (mut w, mut ea) = world_with_new_b();
    let wrong = snailfish_protocol::recovery::display(&[9; 16]);
    assert!(TrustedEnrollment::new(&ea, None, Some(wrong)).is_err());
    let rk = w.recovery_key.clone();
    let (t, n) = w.enroll_b(&mut ea, Some(&rk), (true, true));
    assert_eq!((t, n), (EnrollState::Done, EnrollState::Done));
    let log = relay_log(&w, &ea);
    assert_eq!(log[1].0, "snailfish.grant.v2");
    assert!(
        log[1].1.starts_with("r_"),
        "the recovery key signs: {log:?}"
    );
    let mut eb = w.engine(&w.dev("b"));
    w.exchange(&mut eb);
    assert_eq!(eb.status(), Status::Ok);
    assert_eq!(eb.app_key(), Some(w.keys[0].app_key));
}

/// `specs/spacelog/test.qnt::resignReconfirmTest`, [LOG-7]: A and B each
/// sign a grant on the same base. The relay stores the grant of B and
/// refuses the grant of A with `stale_base`. A fetches: a grant arrived,
/// so A does not sign again until the user confirms again, and the new
/// grant names the new device list.
#[test]
fn stale_grant_after_another_grant_needs_a_new_confirmation() {
    let (mut w, dev_a, dev_b) = World::new();
    let mut ea = w.engine(&dev_a);
    let mut eb = w.engine(&dev_b);
    w.exchange(&mut ea);
    w.exchange(&mut eb);
    let keys_c = queue_grant(&ea, "C");
    queue_grant(&eb, "D");
    w.exchange(&mut eb);
    w.exchange(&mut ea);
    let c_id = keys::device_id(
        &snailfish_protocol::composite::SecretKey::from_bytes(&keys_c.sign_seed).public(),
        &keys::seal_public(&keys_c.seal_seed),
    );
    let g = state::grants(&ea.db).unwrap();
    assert_eq!(g.len(), 1);
    assert_eq!(g[0].state, state::GRANT_STALE, "refused with stale_base");
    w.exchange(&mut ea);
    assert_eq!(
        ea.grants_to_confirm().unwrap(),
        vec![encode_id("d_", &c_id)]
    );
    assert_eq!(
        relay_log(&w, &ea).len(),
        3,
        "no grant without a new confirmation"
    );
    ea.confirm_grant(&encode_id("d_", &c_id), None).unwrap();
    w.exchange(&mut ea);
    assert_eq!(state::grants(&ea.db).unwrap(), vec![]);
    assert_eq!(relay_log(&w, &ea).len(), 4);
    // The grant of C names the base at position 3, after the grant of D.
    let (_, json) = fetch_all(&w).pop().unwrap();
    let env = snailfish_protocol::envelope::Envelope::parse(json.as_bytes()).unwrap();
    let r = snailfish_protocol::records::parse_payload(&env.payload_type, &env.payload).unwrap();
    assert_eq!(r.base.position, 3);
}

/// `specs/spacelog/test.qnt::retryChecksStateTest`, [LOG-7]: the response
/// to a grant is lost. The next sync fetches first, finds the device
/// active, and drops the grant: it sends no second copy and asks the user
/// nothing.
#[test]
fn grant_of_a_device_that_became_active_is_dropped() {
    let (mut w, a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    queue_grant(&ea, "C");
    let mut s = ea.start_sync();
    steps(&w, &mut ea, &mut s, 2);
    let req = s.next_request(&mut ea).unwrap().unwrap();
    assert!(req.url.ends_with("/append"));
    let _lost = w.relay.handle(&to_relay(&req));
    drop(s);
    let mut s = ea.start_sync();
    let mut appends = 0;
    while let Some(req) = s.next_request(&mut ea).unwrap() {
        appends += usize::from(req.url.ends_with("/append"));
        let resp = w.relay.handle(&to_relay(&req));
        s.handle_response(&mut ea, resp.status, &time(&resp), &resp.body)
            .unwrap();
    }
    assert_eq!(appends, 0);
    assert_eq!(state::grants(&ea.db).unwrap(), vec![]);
    assert_eq!(ea.grants_to_confirm().unwrap(), Vec::<String>::new());
    assert_eq!(relay_log(&w, &ea).len(), 3);
}

/// `specs/delivery/test.qnt::lateDeviceRepairTest` and
/// `lateRepairBlockedTest`, [LOG-12]: B joins after a relay backup. The
/// operator restores the backup, so the grant of B is only in the lost
/// range and the relay answers its fetch with `unknown_device`. B repairs
/// from the position before its grant. If the relay also lost the entry
/// before the grant, B reports `paused: repair needs another device`.
#[test]
fn device_with_a_lost_grant_repairs_from_the_position_before_it() {
    for blocked in [false, true] {
        let (mut w, mut ea) = world_with_new_b();
        let backup = w.backup("b1");
        if blocked {
            let mut a = w.dev("a");
            a.edit(&ea, b"a1");
            a.enqueue(&mut ea);
            w.exchange(&mut ea);
        }
        let (t, _) = w.enroll_b(&mut ea, None, (true, true));
        assert_eq!(t, EnrollState::Done);
        let mut b = w.dev("b");
        let mut eb = w.engine(&b);
        w.exchange(&mut eb);
        b.edit(&eb, b"b1");
        b.enqueue(&mut eb);
        w.exchange(&mut eb);
        let head = eb.verified_head().unwrap().position;
        w.restore(&backup);
        w.exchange(&mut eb);
        if blocked {
            assert_eq!(eb.status(), Status::RepairNeedsAnotherDevice);
            assert_eq!(relay_log(&w, &ea).len(), 1);
            // A is active in the relay log and repairs it.
            w.exchange(&mut ea);
            assert_eq!(ea.take_repairs().unwrap(), [Repair { first: 2, tip: 3 }]);
        } else {
            assert_eq!(
                eb.take_repairs().unwrap(),
                [Repair {
                    first: 2,
                    tip: head
                }]
            );
            assert_eq!(relay_log(&w, &ea).len(), usize::try_from(head).unwrap());
        }
    }
}

/// [ENR-6] [ENR-7]: the trusted device shows its code only after the relay
/// holds its nonce, so the new device can compute its code while the user
/// looks at the trusted device. An app that waits for the user at once
/// must not block the new device.
#[test]
fn new_device_reaches_the_code_while_the_trusted_device_waits_for_the_user() {
    let (w, mut ea) = world_with_new_b();
    let mut te = TrustedEnrollment::new(&ea, None, None).unwrap();
    w.open(&mut ea, &mut te);
    let mut ne = NewEnrollment::new(URL, &w.keys[1], "B", te.payload()).unwrap();
    let compare = |s: &EnrollState| matches!(s, EnrollState::Compare { .. });
    for _ in 0..100 {
        if compare(&te.state()) {
            break;
        }
        if let Some(req) = te.next_request(&mut ea).unwrap() {
            let (st, h, b) = w.send(&req);
            te.handle_response(&mut ea, st, &h, &b).unwrap();
        }
        if let Some(req) = ne.next_request() {
            let (st, _, b) = w.send(&req);
            ne.handle_response(st, &b).unwrap();
        }
    }
    let EnrollState::Compare { code } = te.state() else {
        panic!("{:?}", te.state());
    };
    // The trusted device waits for its user and sends nothing more.
    assert_eq!(te.next_request(&mut ea).unwrap(), None);
    for _ in 0..10 {
        if let Some(req) = ne.next_request() {
            let (st, _, b) = w.send(&req);
            ne.handle_response(st, &b).unwrap();
        }
    }
    assert_eq!(ne.state(), EnrollState::Compare { code });
}

/// A trusted enrollment that fails in its grant step takes back the grant
/// that the relay does not hold, so no later sync makes active a device
/// whose enrollment ended. Here the relay refuses each append with a
/// transport fault until the enrollment gives up.
#[test]
fn failed_grant_step_takes_back_the_grant() {
    let (mut w, mut ea) = world_with_new_b();
    let mut te = TrustedEnrollment::new(&ea, None, None).unwrap();
    w.open(&mut ea, &mut te);
    let mut ne = NewEnrollment::new(URL, &w.keys[1], "B", te.payload()).unwrap();
    let end = |s: &EnrollState| matches!(s, EnrollState::Done | EnrollState::Failed { .. });
    for _ in 0..400 {
        if end(&te.state()) {
            break;
        }
        if matches!(te.state(), EnrollState::Compare { .. }) {
            te.confirm(&mut ea, true).unwrap();
        }
        if matches!(ne.state(), EnrollState::Compare { .. }) {
            ne.confirm(true).unwrap();
        }
        if let Some(req) = te.next_request(&mut ea).unwrap() {
            let (st, h, b) = if req.url.ends_with("/append") {
                (503, Vec::new(), Vec::new())
            } else {
                w.send(&req)
            };
            te.handle_response(&mut ea, st, &h, &b).unwrap();
        }
        if let Some(req) = ne.next_request() {
            let (st, _, b) = w.send(&req);
            ne.handle_response(st, &b).unwrap();
        }
    }
    assert!(
        matches!(te.state(), EnrollState::Failed { ref cause } if cause.contains("did not reach")),
        "{:?}",
        te.state()
    );
    assert_eq!(state::grants(&ea.db).unwrap(), vec![]);
    w.exchange(&mut ea);
    assert_eq!(relay_log(&w, &ea).len(), 1, "no grant later");
}

/// [ENR-9]: a new device that holds its own grant but has not reached its
/// checkpoint uploads no repair after `unknown_device` ([LOG-12] waits
/// for the checkpoint check).
#[test]
fn enrolling_device_sends_no_late_repair() {
    let (mut w, mut ea) = world_with_new_b();
    let backup = w.backup("b1");
    let mut te = TrustedEnrollment::new(&ea, None, None).unwrap();
    w.open(&mut ea, &mut te);
    let mut ne = NewEnrollment::new(URL, &w.keys[1], "B", te.payload()).unwrap();
    w.drive(&mut ea, &mut te, &mut ne, (true, true));
    let mut j = ne.joined().unwrap();
    // A checkpoint after the head: the check cannot pass yet.
    j.position += 1;
    install_enrollment(
        &w.root.join("b"),
        crate::enroll::space_of(&j, URL, APP),
        &w.keys[1],
        &j,
    )
    .unwrap();
    let mut eb = w.engine(&w.dev("b"));
    w.exchange(&mut eb);
    assert_eq!(
        eb.verified_head().unwrap().position,
        2,
        "the own grant is verified"
    );
    w.restore(&backup);
    let mut s = eb.start_sync();
    let mut posts = 0;
    while let Some(req) = s.next_request(&mut eb).unwrap() {
        posts += usize::from(req.method == "POST");
        let resp = w.relay.handle(&to_relay(&req));
        s.handle_response(&mut eb, resp.status, &time(&resp), &resp.body)
            .unwrap();
    }
    assert_eq!(posts, 0);
    assert_eq!(eb.status(), Status::RelayUnavailable);
    assert_eq!(eb.take_repairs().unwrap(), []);
}

/// `PROTOCOL.md` 11.1: a payload holds the relay URL in its normal form,
/// so a device configured with uppercase letters or a default port still
/// writes a payload that the other device reads and accepts. A device that
/// has not finished its own enrollment cannot start a trusted one.
#[test]
fn payload_relay_url_is_normal_and_new_device_cannot_grant() {
    let (w, ea) = world_with_new_b();
    let ne = NewEnrollment::new("HTTPS://Sync.Example.NET:443/", &w.keys[1], "B", None).unwrap();
    let p = ne.payload().unwrap();
    assert!(
        p.starts_with("snailfish-enroll-v1 n https://sync.example.net "),
        "{p}"
    );
    assert!(TrustedEnrollment::new(&ea, Some(p), None).is_ok());

    let (mut w, mut ea) = (w, ea);
    assert_eq!(w.enroll_b(&mut ea, None, (true, true)).0, EnrollState::Done);
    let eb = w.engine(&w.dev("b"));
    let err = TrustedEnrollment::new(&eb, None, None).unwrap_err();
    assert!(
        matches!(err, EngineError::Invalid(ref m) if m.contains("own enrollment")),
        "{err:?}"
    );
}

/// Run an enrollment until the trusted side sends its first append, and
/// return that request unsent.
fn drive_until_append(
    w: &World,
    t: &mut Engine,
    te: &mut TrustedEnrollment,
    ne: &mut NewEnrollment,
) -> Request {
    for _ in 0..400 {
        if matches!(te.state(), EnrollState::Compare { .. }) {
            te.confirm(t, true).unwrap();
        }
        if matches!(ne.state(), EnrollState::Compare { .. }) {
            ne.confirm(true).unwrap();
        }
        if let Some(req) = te.next_request(t).unwrap() {
            if req.url.ends_with("/append") {
                return req;
            }
            let (st, h, b) = w.send(&req);
            te.handle_response(t, st, &h, &b).unwrap();
        }
        if let Some(req) = ne.next_request() {
            let (st, _, b) = w.send(&req);
            ne.handle_response(st, &b).unwrap();
        }
    }
    panic!("no append: {:?}", te.state());
}

/// `specs/spacelog/test.qnt::resignReconfirmTest` through the enrollment
/// API, [LOG-7]: A enrolls C while B enrolls D on the same base. The grant
/// of D reaches the relay first, so the grant of C gets `stale_base`. The
/// enrollment on A asks the user again (`ConfirmAgain`), and after the
/// confirmation it appends the grant and sends the checkpoint. A grant that
/// does not wait cannot be confirmed again.
#[test]
fn concurrent_enrollments_ask_the_user_again() {
    let (mut w, dev_a, dev_b) = World::new();
    let mut ea = w.engine(&dev_a);
    let mut eb = w.engine(&dev_b);
    w.exchange(&mut ea);
    w.exchange(&mut eb);
    let kc = new_device_keys().unwrap();
    let kd = new_device_keys().unwrap();
    let mut te = TrustedEnrollment::new(&ea, None, None).unwrap();
    w.open(&mut ea, &mut te);
    let mut nc = NewEnrollment::new(URL, &kc, "C", te.payload()).unwrap();
    let held = drive_until_append(&w, &mut ea, &mut te, &mut nc);
    let c_id = encode_id("d_", &state::grants(&ea.db).unwrap()[0].device_id);
    assert!(
        matches!(ea.confirm_grant(&c_id, None), Err(EngineError::Invalid(_))),
        "the grant of C does not wait for a confirmation"
    );

    let mut tb = TrustedEnrollment::new(&eb, None, None).unwrap();
    w.open(&mut eb, &mut tb);
    let mut nd = NewEnrollment::new(URL, &kd, "D", tb.payload()).unwrap();
    w.drive(&mut eb, &mut tb, &mut nd, (true, true));
    assert_eq!(tb.state(), EnrollState::Done);

    let (st, h, b) = w.send(&held);
    te.handle_response(&mut ea, st, &h, &b).unwrap();
    for _ in 0..50 {
        if te.state() == EnrollState::ConfirmAgain {
            break;
        }
        if let Some(req) = te.next_request(&mut ea).unwrap() {
            let (st, h, b) = w.send(&req);
            te.handle_response(&mut ea, st, &h, &b).unwrap();
        }
    }
    assert_eq!(te.state(), EnrollState::ConfirmAgain);
    assert_eq!(ea.grants_to_confirm().unwrap(), vec![c_id]);
    te.confirm(&mut ea, true).unwrap();
    w.drive(&mut ea, &mut te, &mut nc, (true, true));
    assert_eq!(
        (te.state(), nc.state()),
        (EnrollState::Done, EnrollState::Done)
    );
    assert_eq!(relay_log(&w, &ea).len(), 4, "genesis, B, D and C");
}

/// The grant step syncs again after a sync that did not reach the relay,
/// and the enrollment ends with Done when a later sync appends the grant.
#[test]
fn grant_step_retries_after_a_failed_sync() {
    let (mut w, mut ea) = world_with_new_b();
    let mut te = TrustedEnrollment::new(&ea, None, None).unwrap();
    w.open(&mut ea, &mut te);
    let mut ne = NewEnrollment::new(URL, &w.keys[1], "B", te.payload()).unwrap();
    // The append request is lost in transport: the app gets a 503.
    drive_until_append(&w, &mut ea, &mut te, &mut ne);
    te.handle_response(&mut ea, 503, &[], &[]).unwrap();
    w.drive(&mut ea, &mut te, &mut ne, (true, true));
    assert_eq!(
        (te.state(), ne.state()),
        (EnrollState::Done, EnrollState::Done)
    );
}

/// [LOG-7]: a grant that the relay refused with `stale_base`, when no grant
/// or removal arrived, is signed again on the new tip with no question to
/// the user. In M4 only a later record type (a device or level record)
/// leaves the device list unchanged, so the test marks the grant stale.
#[test]
fn stale_grant_with_the_same_device_list_is_signed_again() {
    let (mut w, a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    queue_grant(&ea, "C");
    let id = state::grants(&ea.db).unwrap()[0].device_id;
    state::set_grant_state(&ea.db, &id, state::GRANT_STALE).unwrap();
    w.exchange(&mut ea);
    assert_eq!(ea.grants_to_confirm().unwrap(), Vec::<String>::new());
    assert_eq!(state::grants(&ea.db).unwrap(), vec![]);
    assert_eq!(relay_log(&w, &ea).len(), 3, "the grant of C is in the log");
}

/// Enroll B with a checkpoint that `edit` changes, sync B once, and return
/// B's status and the methods of its requests.
fn enroll_with_changed_checkpoint(
    edit: impl Fn(&mut crate::enroll::Joined, &World),
) -> (Status, Vec<String>) {
    let (mut w, mut ea) = world_with_new_b();
    let mut te = TrustedEnrollment::new(&ea, None, None).unwrap();
    w.open(&mut ea, &mut te);
    let mut ne = NewEnrollment::new(URL, &w.keys[1], "B", te.payload()).unwrap();
    w.drive(&mut ea, &mut te, &mut ne, (true, true));
    let mut j = ne.joined().unwrap();
    edit(&mut j, &w);
    install_enrollment(
        &w.root.join("b"),
        crate::enroll::space_of(&j, URL, APP),
        &w.keys[1],
        &j,
    )
    .unwrap();
    let mut eb = w.engine(&w.dev("b"));
    let mut s = eb.start_sync();
    let mut methods = Vec::new();
    while let Some(req) = s.next_request(&mut eb).unwrap() {
        methods.push(req.method.clone());
        let resp = w.relay.handle(&to_relay(&req));
        s.handle_response(&mut eb, resp.status, &time(&resp), &resp.body)
            .unwrap();
    }
    (eb.status(), methods)
}

/// A new device in its enrollment is not active in the space, so after a
/// refusal it sends no device status report: the relay would refuse it.
#[test]
fn enrolling_device_sends_no_report_after_a_refusal() {
    let (mut w, mut ea) = world_with_new_b();
    let mut te = TrustedEnrollment::new(&ea, None, None).unwrap();
    w.open(&mut ea, &mut te);
    let mut ne = NewEnrollment::new(URL, &w.keys[1], "B", te.payload()).unwrap();
    w.drive(&mut ea, &mut te, &mut ne, (true, true));
    let j = ne.joined().unwrap();
    install_enrollment(
        &w.root.join("b"),
        crate::enroll::space_of(&j, URL, APP),
        &w.keys[1],
        &j,
    )
    .unwrap();
    let mut eb = w.engine(&w.dev("b"));
    let mut s = eb.start_sync();
    let info = s.next_request(&mut eb).unwrap().unwrap();
    let resp = w.relay.handle(&to_relay(&info));
    s.handle_response(&mut eb, resp.status, &time(&resp), &resp.body)
        .unwrap();
    let fetch = s.next_request(&mut eb).unwrap().unwrap();
    assert!(fetch.url.contains("/entries"), "{}", fetch.url);
    s.handle_response(
        &mut eb,
        422,
        &[],
        br#"{"error":"invalid_record","message":"x"}"#,
    )
    .unwrap();
    assert!(matches!(eb.status(), Status::Fork { .. }));
    assert!(s.next_request(&mut eb).unwrap().is_none());
}

/// [ENR-9], `PROTOCOL.md` 11.2: the checkpoint check needs a grant for the
/// device object of `new.hello` up to the checkpoint, and the trusted device
/// active at the checkpoint. A trusted device that became active exactly at
/// the checkpoint position passes.
#[test]
fn checkpoint_check_needs_the_hello_device_and_an_active_trusted_device() {
    let (st, m) = enroll_with_changed_checkpoint(|j, _| {
        j.device = j.device.replace("\"name\":\"B\"", "\"name\":\"X\"");
    });
    assert!(
        matches!(st, Status::Fork { ref cause } if cause.contains("no grant")),
        "{st:?}"
    );
    assert!(m.iter().all(|x| x == "GET"));
    // A trusted device that the log does not name.
    let (st, _) = enroll_with_changed_checkpoint(|j, _| {
        j.trusted = encode_id("d_", &[7; 32]);
    });
    assert!(
        matches!(st, Status::Fork { ref cause } if cause.contains("trusted")),
        "{st:?}"
    );
    // B itself became active at the checkpoint position: active there.
    let (st, _) = enroll_with_changed_checkpoint(|j, w| {
        let b = keys::device_id(
            &snailfish_protocol::composite::SecretKey::from_bytes(&w.keys[1].sign_seed).public(),
            &keys::seal_public(&w.keys[1].seal_seed),
        );
        j.trusted = encode_id("d_", &b);
    });
    assert_eq!(st, Status::Ok);
}

/// [ENR-9], `PROTOCOL.md` 7.3: a grant whose key set does not open to the
/// key of the genesis commitment stops the new device, and the checkpoint
/// stays. So the engine opens again and the next sync stops again.
#[test]
fn bad_key_set_keeps_the_checkpoint_and_the_engine_opens() {
    let (mut w, mut ea) = world_with_new_b();
    let base = ea.base().unwrap();
    let env = grant_envelope(&ea.log_id, &w.keys[0], &base, &w.keys[1], "B");
    let d = crate::enroll::grant_device(&env).unwrap();
    state::put_grant(
        &ea.db,
        &state::GrantRow {
            device_id: d.id,
            device: snailfish_protocol::write::device(&d),
            confirmed: state::device_list(&ea.db).unwrap(),
            by_recovery: false,
            envelope: Some(env),
            state: state::GRANT_SEND.into(),
        },
    )
    .unwrap();
    w.exchange(&mut ea);
    let head = ea.base().unwrap();
    assert_eq!(head.position, 2);
    let j = crate::enroll::Joined {
        tenant: ea.space.tenant.clone(),
        log_id: ea.space.log_id.clone(),
        position: head.position,
        digest: head.digest,
        trusted: ea.device_id(),
        device: snailfish_protocol::write::device(&d),
    };
    install_enrollment(
        &w.root.join("b"),
        crate::enroll::space_of(&j, URL, APP),
        &w.keys[1],
        &j,
    )
    .unwrap();
    for _ in 0..2 {
        let mut eb = w.engine(&w.dev("b"));
        w.exchange(&mut eb);
        assert!(
            matches!(eb.status(), Status::Fork { ref cause } if cause.contains("commitment")),
            "{:?}",
            eb.status()
        );
        assert_eq!(eb.app_key(), None);
        assert!(state::checkpoint(&eb.db).unwrap().is_some());
    }
}

/// [ENR-9]: a new device whose verified log is longer than the relay log
/// before its checkpoint check sends no repair (`PROTOCOL.md` 11.2).
#[test]
fn enrolling_device_does_not_repair_a_shorter_relay_log() {
    let (mut w, mut ea) = world_with_new_b();
    let mut te = TrustedEnrollment::new(&ea, None, None).unwrap();
    w.open(&mut ea, &mut te);
    let mut ne = NewEnrollment::new(URL, &w.keys[1], "B", te.payload()).unwrap();
    w.drive(&mut ea, &mut te, &mut ne, (true, true));
    let backup = w.backup("b2");
    let mut a = w.dev("a");
    a.edit(&ea, b"a1");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    let mut j = ne.joined().unwrap();
    j.position += 2;
    install_enrollment(
        &w.root.join("b"),
        crate::enroll::space_of(&j, URL, APP),
        &w.keys[1],
        &j,
    )
    .unwrap();
    let mut eb = w.engine(&w.dev("b"));
    w.exchange(&mut eb);
    assert_eq!(eb.verified_head().unwrap().position, 3);
    w.restore(&backup);
    let mut s = eb.start_sync();
    let mut posts = 0;
    while let Some(req) = s.next_request(&mut eb).unwrap() {
        posts += usize::from(req.method == "POST");
        let resp = w.relay.handle(&to_relay(&req));
        s.handle_response(&mut eb, resp.status, &time(&resp), &resp.body)
            .unwrap();
    }
    assert_eq!(posts, 0);
    assert_eq!(eb.take_repairs().unwrap(), []);
}

/// `PROTOCOL.md` 10.3: only `expired` makes the trusted device send a
/// request again. Each other error ends the enrollment at once.
#[test]
fn trusted_enrollment_fails_at_once_on_another_error() {
    let (w, mut ea) = world_with_new_b();
    let mut te = TrustedEnrollment::new(&ea, None, None).unwrap();
    w.open(&mut ea, &mut te);
    let req = te.next_request(&mut ea).unwrap().unwrap();
    assert_eq!(req.method, "GET");
    let body = snailfish_protocol::wire::error_body("unknown_session", "");
    te.handle_response(&mut ea, 404, &[], &body).unwrap();
    assert!(matches!(te.state(), EnrollState::Failed { ref cause } if cause.contains("expired")));
    assert_eq!(te.next_request(&mut ea).unwrap(), None);
}

/// [ENR-3], `PROTOCOL.md` 11.2 step 4, docs/designs/pq-signatures.md
/// "Rollout": a new device of release 0.2 states level 1 in `new.hello`, and
/// the space write level is 2. The trusted device cancels with "update the
/// new device" and appends no grant. With level 2 the hello passes. Without
/// this check, the trusted device would sign a grant that the relay refuses.
#[test]
fn trusted_device_cancels_a_new_device_below_the_write_level() {
    for (level, cancelled) in [(1, true), (2, false)] {
        let (mut w, mut ea) = world_with_new_b();
        let head = ea.base().unwrap();
        let mut te = TrustedEnrollment::new(&ea, None, None).unwrap();
        w.open(&mut ea, &mut te);
        let mut ne = NewEnrollment::new(URL, &w.keys[1], "B", te.payload()).unwrap();
        for _ in 0..40 {
            if let Some(mut req) = ne.next_request() {
                let text = String::from_utf8(req.body.clone()).unwrap();
                if text.contains("\"hello\"") {
                    assert!(text.contains("\"level\":2"), "{text}");
                    req.body = text
                        .replace("\"level\":2", &format!("\"level\":{level}"))
                        .into_bytes();
                }
                let (status, _, body) = w.send(&req);
                ne.handle_response(status, &body).unwrap();
            }
            if let Some(req) = te.next_request(&mut ea).unwrap() {
                let (status, headers, body) = w.send(&req);
                te.handle_response(&mut ea, status, &headers, &body)
                    .unwrap();
            }
            if matches!(
                te.state(),
                EnrollState::Failed { .. } | EnrollState::Compare { .. }
            ) {
                break;
            }
        }
        let state = te.state();
        if cancelled {
            assert!(
                matches!(&state, EnrollState::Failed { cause } if cause.contains("update the new device")),
                "{state:?}"
            );
        } else {
            assert!(
                matches!(state, EnrollState::Compare { .. }),
                "level {level}: {state:?}"
            );
        }
        w.exchange(&mut ea);
        assert_eq!(ea.base().unwrap(), head, "level {level}: no grant");
    }
}

/// The engine state of an enrollment binds the space of `trusted.done`: a
/// space with another tenant or log ID is refused.
#[test]
fn install_enrollment_refuses_another_space() {
    let (mut w, mut ea) = world_with_new_b();
    let mut te = TrustedEnrollment::new(&ea, None, None).unwrap();
    w.open(&mut ea, &mut te);
    let mut ne = NewEnrollment::new(URL, &w.keys[1], "B", te.payload()).unwrap();
    w.drive(&mut ea, &mut te, &mut ne, (true, true));
    let j = ne.joined().unwrap();
    for (tenant, log) in [
        (encode_id("t_", &[1; 16]), j.log_id.clone()),
        (j.tenant.clone(), encode_id("l_", &[1; 16])),
    ] {
        let mut space = crate::enroll::space_of(&j, URL, APP);
        space.tenant = tenant;
        space.log_id = log;
        let r = install_enrollment(&w.root.join("b"), space, &w.keys[1], &j);
        assert!(matches!(r, Err(EngineError::Invalid(_))), "{r:?}");
    }
}

/// A host key store in memory. A cleared flag makes each read or write
/// fail, as the keychain does without its entitlement (C62) or before the
/// first unlock.
struct MemStore {
    items: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
    readable: std::sync::atomic::AtomicBool,
    writable: std::sync::atomic::AtomicBool,
}

impl MemStore {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            items: std::sync::Mutex::default(),
            readable: true.into(),
            writable: true.into(),
        })
    }

    fn item(&self, account: &str) -> Option<Vec<u8>> {
        self.items.lock().unwrap().get(account).cloned()
    }
}

impl crate::keystore::KeyStore for MemStore {
    fn load(&self, account: &str) -> Result<Option<Vec<u8>>, String> {
        if !self.readable.load(Ordering::SeqCst) {
            return Err("errSecMissingEntitlement".into());
        }
        Ok(self.item(account))
    }

    fn store(&self, account: &str, secret: &[u8]) -> Result<(), String> {
        if !self.writable.load(Ordering::SeqCst) {
            return Err("errSecMissingEntitlement".into());
        }
        self.items
            .lock()
            .unwrap()
            .insert(account.to_owned(), secret.to_vec());
        Ok(())
    }
}

/// C62, T14: the engine does not open or install without the key store. A
/// store failure, a missing item and a damaged item each stop the call, and
/// a failed open writes no state file.
#[test]
fn key_store_failure_stops_open_and_install() {
    let w = World::with_a();
    let store = MemStore::new();
    let fresh = w.root.join("fresh");
    store.readable.store(false, Ordering::SeqCst);
    let e = crate::keystore::open(&fresh, w.space(), store.clone()).err();
    assert!(
        matches!(e, Some(EngineError::KeyStore(ref m)) if m.contains("errSecMissingEntitlement")),
        "{e:?}"
    );
    assert!(!fresh.join(STATE_FILE).exists());
    store.readable.store(true, Ordering::SeqCst);
    let e = crate::keystore::open(&fresh, w.space(), store.clone()).err();
    assert!(matches!(e, Some(EngineError::KeyStore(_))), "{e:?}");
    assert!(!fresh.join(STATE_FILE).exists());
    crate::keystore::KeyStore::store(store.as_ref(), &w.log_id, &[0; 95]).unwrap();
    let e = crate::keystore::open(&fresh, w.space(), store.clone()).err();
    assert!(matches!(e, Some(EngineError::KeyStore(_))), "{e:?}");

    let s = create_space(
        APP,
        &NewDevice {
            keys: w.keys[0].clone(),
            name: "A".into(),
        },
    )
    .unwrap();
    let mut space = w.space();
    space.log_id = s.log_id.clone();
    store.writable.store(false, Ordering::SeqCst);
    let e = crate::keystore::install_setup(
        &w.root.join("c"),
        space,
        &w.keys[0],
        &s.envelopes,
        &w.sign_in(&w.keys[0]).token,
        store.as_ref(),
    )
    .err();
    assert!(matches!(e, Some(EngineError::KeyStore(_))), "{e:?}");
    assert_eq!(store.item(&s.log_id), None);
}

/// [ENR-9], T14: a new device stores keys with no app key at its install.
/// Its first sync opens the app key from the grant and writes it to the key
/// store. If that write fails, the next open writes it. An open of a
/// complete item writes nothing, so a store that refuses writes still
/// opens it.
#[test]
fn enrolled_device_writes_its_app_key_to_the_key_store() {
    let (mut w, mut ea) = world_with_new_b();
    let mut te = TrustedEnrollment::new(&ea, None, None).unwrap();
    w.open(&mut ea, &mut te);
    let mut ne = NewEnrollment::new(URL, &w.keys[1], "B", te.payload()).unwrap();
    w.drive(&mut ea, &mut te, &mut ne, (true, true));
    let j = ne.joined().unwrap();
    let space = crate::enroll::space_of(&j, URL, APP);
    let store = MemStore::new();
    let pb = w.root.join("b");
    crate::keystore::install_enrollment(&pb, space.clone(), &w.keys[1], &j, store.as_ref())
        .unwrap();
    let mut want = [&w.keys[1].sign_seed[..], &w.keys[1].seal_seed[..], &[0; 32]].concat();
    assert_eq!(store.item(&w.log_id), Some(want.clone()));

    let mut eb = crate::keystore::open(&pb, space.clone(), store.clone()).unwrap();
    store.writable.store(false, Ordering::SeqCst);
    let mut s = eb.start_sync();
    let mut failed = None;
    while let Some(req) = s.next_request(&mut eb).unwrap() {
        let resp = w.relay.handle(&to_relay(&req));
        if let Err(e) = s.handle_response(&mut eb, resp.status, &time(&resp), &resp.body) {
            failed = Some(e);
            break;
        }
    }
    assert!(
        matches!(failed, Some(EngineError::KeyStore(_))),
        "{failed:?}"
    );
    assert_eq!(store.item(&w.log_id), Some(want.clone()));
    drop(eb);

    store.writable.store(true, Ordering::SeqCst);
    drop(crate::keystore::open(&pb, space.clone(), store.clone()).unwrap());
    want.truncate(96);
    want.extend_from_slice(&w.keys[0].app_key);
    assert_eq!(store.item(&w.log_id), Some(want.clone()));

    store.writable.store(false, Ordering::SeqCst);
    let eb = crate::keystore::open(&pb, space, store.clone()).unwrap();
    assert_eq!(eb.app_key(), Some(w.keys[0].app_key));
}

// ---------------------------------------------------------------- M7

/// The epoch of each change in the relay log, in log order.
fn change_epochs(w: &World) -> Vec<u64> {
    fetch_all(w)
        .into_iter()
        .filter_map(|(_, json)| {
            let env = snailfish_protocol::envelope::Envelope::parse(json.as_bytes()).unwrap();
            match snailfish_protocol::records::parse_payload(&env.payload_type, &env.payload)
                .unwrap()
                .body
            {
                snailfish_protocol::records::Body::Change { epoch, .. } => Some(epoch),
                _ => None,
            }
        })
        .collect()
}

fn relay_types(w: &World, e: &Engine) -> Vec<String> {
    relay_log(w, e).into_iter().map(|(t, _)| t).collect()
}

/// `specs/spacelog/test.qnt::removalTest`, [LOG-8], T8, `PROTOCOL.md` 13.1
/// and 13.2: A shows the active devices, removes B, and writes the next
/// change with the key of epoch 2. The relay refuses B with `removed`, so
/// B stops. B never receives the new key.
#[test]
fn removal_rotates_the_key_and_stops_the_removed_device() {
    let (mut w, mut a, mut b) = World::new();
    let mut ea = w.engine(&a);
    let mut eb = w.engine(&b);
    w.exchange(&mut ea);
    w.exchange(&mut eb);
    let list = ea.active_devices().unwrap();
    assert_eq!(list.len(), 2);
    let me = list.iter().find(|d| d.this_device).unwrap();
    let other = list.iter().find(|d| !d.this_device).unwrap();
    assert_eq!((me.name.as_str(), other.name.as_str()), ("A", "B"));
    assert!(matches!(
        ea.remove_devices(std::slice::from_ref(&me.id)),
        Err(EngineError::Invalid(_))
    ));
    ea.remove_devices(std::slice::from_ref(&other.id)).unwrap();
    assert!(ea.removal_pending().unwrap());
    assert_eq!(
        ea.removal_to_confirm().unwrap(),
        None,
        "the user confirmed it"
    );
    assert!(
        matches!(
            ea.remove_devices(std::slice::from_ref(&other.id)),
            Err(EngineError::Invalid(_))
        ),
        "a second removal waits for the first"
    );
    w.exchange(&mut ea);
    assert!(!ea.removal_pending().unwrap(), "the verified log holds it");
    assert_eq!(ea.current_epoch().unwrap(), 2);
    assert_eq!(ea.active_devices().unwrap().len(), 1);
    a.edit(&ea, b"after removal");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    assert_eq!(change_epochs(&w), vec![2]);
    assert_eq!(ea.status(), Status::Ok);
    // B holds an edit under the old key. The relay refuses B for ever.
    b.edit(&eb, b"too late");
    b.enqueue(&mut eb);
    w.exchange(&mut eb);
    assert_eq!(eb.status(), Status::Removed);
    assert_eq!(change_epochs(&w), vec![2]);
    // B cannot open the key of epoch 2: the record seals it to A and R only.
    assert_eq!(eb.epoch_key(2).unwrap(), None);
    assert!(ea.epoch_key(2).unwrap().is_some());
}

/// Serve `env` to `e` as the next entry of the relay log, after its verified
/// head, and return the status of the sync. The page head has a wrong digest,
/// so a record that passes the space check stops the sync with a digest
/// cause, not with the cause of the space check.
fn serve_next(w: &World, e: &mut Engine, env: String) -> Status {
    let next = e.verified_head().unwrap().position.checked_add(1).unwrap();
    let body = snailfish_protocol::wire::fetch_response(
        &[(next, env.into())],
        &snailfish_protocol::wire::Head {
            position: next,
            digest: [0; 32],
        },
        false,
        false,
    )
    .unwrap();
    let mut s = e.start_sync();
    steps(w, e, &mut s, 1);
    s.next_request(e).unwrap().unwrap();
    s.handle_response(e, 200, &[], &body).unwrap();
    e.status()
}

/// 10.6 step 13, `specs/spacelog` removal: a relay serves a grant by A that
/// adds the removed device B again. A refuses it as an invalid record and
/// stops. Without this, a relay and one stolen device key could restore a
/// removed device in the verified log.
#[test]
fn grant_of_a_removed_device_from_the_relay_stops() {
    let (mut w, a, b) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let b_id = w.engine(&b).device_id();
    ea.remove_devices(std::slice::from_ref(&b_id)).unwrap();
    w.exchange(&mut ea);
    assert_eq!(ea.current_epoch().unwrap(), 2);
    let base = ea.base().unwrap();
    let env = grant_envelope(&ea.log_id, &w.keys[0], &base, &w.keys[1], "B");
    let st = serve_next(&w, &mut ea, env);
    assert!(
        matches!(st, Status::Fork { ref cause } if cause.contains("removed the device")),
        "{st:?}"
    );
}

/// [VER-7], `specs/levels/test.qnt::downgradeRefusedTest`: a relay serves a
/// device record of A that states the level A already has. A refuses it and
/// stops. Without this, a device record could state a level that the device
/// does not support.
#[test]
fn device_record_without_a_raise_from_the_relay_stops() {
    let (mut w, a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let sk = snailfish_protocol::composite::SecretKey::from_bytes(&w.keys[0].sign_seed);
    let id = keys::device_id(&sk.public(), &keys::seal_public(&w.keys[0].seal_seed));
    let t = "snailfish.device.v2";
    let payload = snailfish_protocol::write::level(&ea.log_id, &id, &ea.base().unwrap(), MAX_LEVEL);
    let sig = Box::new(sk.sign_record(t, &payload).unwrap());
    let env = snailfish_protocol::envelope::write_json(t, &payload, &sig, "d_");
    let st = serve_next(&w, &mut ea, env);
    assert!(
        matches!(st, Status::Fork { ref cause } if cause.contains("not above the device level")),
        "{st:?}"
    );
}

/// 10.6 step 13, `specs/spacelog` `retiredRecoveryIsolation`: after a
/// recovery key replacement, a relay serves a recovery record that makes the
/// retired key current again. A refuses it and stops. Without this, the
/// holder of the old paper key could get its authority back.
#[test]
fn recovery_record_of_a_retired_key_from_the_relay_stops() {
    let (mut w, a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let old = w.recovery_key.clone();
    let new = Engine::new_recovery_key().unwrap();
    ea.replace_recovery_key(&old, &new).unwrap();
    w.exchange(&mut ea);
    w.exchange(&mut ea);
    let cur = crate::removal::RecoverySigner::new(&new, "").unwrap();
    let back = crate::removal::RecoverySigner::new(&old, "").unwrap();
    let back_keys = snailfish_protocol::records::Keys {
        sign: Box::new(back.sign.public()),
        seal: Box::new(keys::seal_public(&back.seal_seed)),
    };
    let epochs = [1, ea.current_epoch().unwrap()];
    let sealed = keys::seal_key_set(
        &back_keys.seal[..],
        &ea.log_id,
        &back.id,
        &epochs,
        &[[7; 32], [8; 32]],
    )
    .unwrap();
    let set = snailfish_protocol::records::KeySet {
        to: snailfish_protocol::records::Author::Recovery(back.id),
        epochs: epochs.to_vec(),
        sealed,
    };
    let proof = back
        .sign
        .sign(&snailfish_protocol::recovery::proof_message(
            &ea.log_id,
            &back_keys.sign,
            &back_keys.seal[..],
        ))
        .unwrap();
    let payload = snailfish_protocol::write::recovery(
        &ea.log_id,
        &snailfish_protocol::records::Author::Recovery(cur.id),
        &ea.base().unwrap(),
        &back_keys,
        &proof,
        &set,
    );
    let t = "snailfish.recovery.v2";
    let sig = Box::new(cur.sign.sign_record(t, &payload).unwrap());
    let env = snailfish_protocol::envelope::write_json(t, &payload, &sig, "r_");
    let st = serve_next(&w, &mut ea, env);
    assert!(
        matches!(st, Status::Fork { ref cause } if cause.contains("not new")),
        "{st:?}"
    );
}

/// `specs/spacelog/test.qnt::resignEpochReconfirmTest`, [LOG-7], T8: A
/// queues the removal of B. Before A syncs, B enrolls D. The active devices
/// changed, so A signs nothing and asks the user again. After the new
/// confirmation, D stays.
#[test]
fn removal_after_a_new_grant_needs_a_new_confirmation() {
    let (mut w, a, b) = World::new();
    let mut ea = w.engine(&a);
    let mut eb = w.engine(&b);
    w.exchange(&mut ea);
    w.exchange(&mut eb);
    let b_id = eb.device_id();
    ea.remove_devices(std::slice::from_ref(&b_id)).unwrap();
    let kd = new_device_keys().unwrap();
    let mut tb = TrustedEnrollment::new(&eb, None, None).unwrap();
    w.open(&mut eb, &mut tb);
    let mut nd = NewEnrollment::new(URL, &kd, "D", tb.payload()).unwrap();
    w.drive(&mut eb, &mut tb, &mut nd, (true, true));
    assert_eq!(tb.state(), EnrollState::Done);
    w.exchange(&mut ea);
    assert_eq!(ea.removal_to_confirm().unwrap(), Some(vec![b_id.clone()]));
    assert_eq!(relay_types(&w, &ea).last().unwrap(), "snailfish.grant.v2");
    ea.remove_devices(std::slice::from_ref(&b_id)).unwrap();
    w.exchange(&mut ea);
    assert_eq!(ea.removal_to_confirm().unwrap(), None);
    assert!(!ea.removal_pending().unwrap());
    let names: Vec<String> = ea
        .active_devices()
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"D".to_owned()) && !names.contains(&"B".to_owned()));
}

/// `specs/spacelog/test.qnt::resignTest` ([LOG-7] [LOG-8]): A sends the
/// epoch record that removes C. B appends a recovery record first, so the
/// relay refuses the record of A with `stale_base`. The device list did not
/// change, so A signs again on the new tip with a new key, sealed to the new
/// recovery key, and asks the user nothing.
#[test]
fn stale_removal_is_signed_again_with_a_new_key() {
    let (mut w, a, b) = World::new();
    let mut ea = w.engine(&a);
    let mut eb = w.engine(&b);
    w.exchange(&mut ea);
    let kc = queue_grant(&ea, "C");
    w.exchange(&mut ea);
    w.exchange(&mut eb);
    let c_id = keys::device_id(
        &snailfish_protocol::composite::SecretKey::from_bytes(&kc.sign_seed).public(),
        &keys::seal_public(&kc.seal_seed),
    );
    ea.remove_devices(&[encode_id("d_", &c_id)]).unwrap();
    let mut sync = ea.start_sync();
    let mut held = None;
    for _ in 0..20 {
        let Some(req) = sync.next_request(&mut ea).unwrap() else {
            break;
        };
        if req.url.ends_with("/append") {
            held = Some(req);
            break;
        }
        let (st, h, body) = w.send(&req);
        sync.handle_response(&mut ea, st, &h, &body).unwrap();
    }
    let held = held.expect("A sends the epoch record");
    let first = held.body.clone();
    // B appends a recovery record before the request of A arrives.
    let new = Engine::new_recovery_key().unwrap();
    eb.replace_recovery_key(&w.recovery_key.clone(), &new)
        .unwrap();
    w.exchange(&mut eb);
    let (st, h, body) = w.send(&held);
    assert!(String::from_utf8_lossy(&body).contains("stale_base"));
    sync.handle_response(&mut ea, st, &h, &body).unwrap();
    drop(sync);
    // The recovery record of B left the device list as it was.
    assert_eq!(ea.removal_to_confirm().unwrap(), None);
    w.exchange(&mut ea);
    assert_eq!(ea.removal_to_confirm().unwrap(), None, "no question");
    assert!(!ea.removal_pending().unwrap());
    let records: Vec<String> = fetch_all(&w)
        .into_iter()
        .map(|(_, json)| json)
        .filter(|json| json.contains("snailfish.epoch.v2"))
        .collect();
    assert_eq!(records.len(), 1, "one epoch record of A");
    assert!(!String::from_utf8_lossy(&first).contains(&records[0]));
    // The new key reaches A and B, not C, and is sealed to the new recovery key.
    assert_eq!(ea.current_epoch().unwrap(), 2);
    assert!(ea.epoch_key(2).unwrap().is_some());
    w.recovery_key = new;
}

/// `specs/epochs/test.qnt::unknownRetryAfterRotationTest` and
/// `knownRetryAfterRotationTest`, [DLV-7]: B holds a change under epoch 1.
/// A replaces the recovery key, which rotates the key. B sends its change:
/// the relay refuses it with `wrong_epoch`, and B encrypts it again with the
/// key of epoch 2 and the same `change_id`. A reads the same bytes.
#[test]
fn change_refused_for_an_old_epoch_is_encrypted_again() {
    let (mut w, mut a, mut b) = World::new();
    let mut ea = w.engine(&a);
    let mut eb = w.engine(&b);
    w.exchange(&mut ea);
    w.exchange(&mut eb);
    let id = b.edit(&eb, b"written under epoch 1");
    b.enqueue(&mut eb);
    let new = Engine::new_recovery_key().unwrap();
    let old = w.recovery_key.clone();
    ea.replace_recovery_key(&old, &new).unwrap();
    w.exchange(&mut ea);
    w.exchange(&mut ea);
    assert_eq!(ea.current_epoch().unwrap(), 2);
    assert!(!ea.removal_pending().unwrap());
    // The first sync gets wrong_epoch, then the next one sends it again.
    w.exchange(&mut eb);
    w.exchange(&mut eb);
    assert_eq!(change_epochs(&w), vec![2]);
    assert_eq!(eb.outbox_len().unwrap(), 0);
    w.exchange(&mut ea);
    a.pull(&ea).unwrap();
    assert!(a.state.contains(&b"written under epoch 1".to_vec()));
    b.pull(&eb).unwrap();
    assert!(
        b.outbox.iter().all(|r| r.change_id != id),
        "B sees its own change"
    );
}

/// `specs/spacelog/test.qnt::recoveryReplaceTest`, T9, `PROTOCOL.md` 13.3:
/// the recovery record that the old key signs, then a rotation by A. The
/// old key no longer works, and the new key does.
#[test]
fn recovery_key_replacement_rotates_the_key() {
    let (mut w, a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let old = w.recovery_key.clone();
    let new = Engine::new_recovery_key().unwrap();
    assert!(matches!(
        ea.replace_recovery_key(&new, &old),
        Err(EngineError::Invalid(_))
    ));
    assert!(matches!(
        ea.replace_recovery_key(&old, &old),
        Err(EngineError::Invalid(_))
    ));
    ea.replace_recovery_key(&old, &new).unwrap();
    w.exchange(&mut ea);
    w.exchange(&mut ea);
    let types = relay_types(&w, &ea);
    assert_eq!(
        types[types.len() - 2..],
        ["snailfish.recovery.v2", "snailfish.epoch.v2"]
    );
    assert!(!ea.removal_pending().unwrap() && !ea.recovery_key_needed().unwrap());
    // The old key is retired: it cannot replace the key again.
    assert!(matches!(
        ea.replace_recovery_key(&old, &Engine::new_recovery_key().unwrap()),
        Err(EngineError::Invalid(_))
    ));
    w.recovery_key = new;
}

/// `specs/spacelog/test.qnt::fullRecoveryTest`, S5, `PROTOCOL.md` 13.4: A
/// and B are lost. A new device N signs in, finds the space in the token
/// response, and opens the engine with the paper recovery key. Its sync
/// verifies the log, the recovery key grants N, and N reads every change.
/// N then removes A and B. A wrong recovery key gets no grant.
#[test]
fn full_recovery_grants_a_new_device_that_removes_the_old_ones() {
    let (mut w, mut a, mut b) = World::new();
    let mut ea = w.engine(&a);
    let mut eb = w.engine(&b);
    w.exchange(&mut ea);
    w.exchange(&mut eb);
    a.edit(&ea, b"from A");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    b.edit(&eb, b"from B");
    b.enqueue(&mut eb);
    w.exchange(&mut eb);
    let kn = new_device_keys().unwrap();
    let token = w.sign_in(&kn);
    assert_eq!(token.spaces.len(), 1);
    assert_eq!(token.spaces[0].log_id, w.log_id);
    assert_eq!(token.spaces[0].app_id, APP);
    let wrong = Engine::new_recovery_key().unwrap();
    let mut bad = Engine::open_recovery(&w.root.join("x"), w.space(), &kn, &wrong, "X").unwrap();
    w.exchange(&mut bad);
    assert!(matches!(bad.status(), Status::Degraded { .. }));
    drop(bad);
    let mut n = w.dev("n");
    let mut en =
        Engine::open_recovery(&n.dir, w.space(), &kn, &w.recovery_key.clone(), "N").unwrap();
    w.exchange(&mut en);
    assert_eq!(en.status(), Status::Ok);
    assert_eq!(en.active_devices().unwrap().len(), 3);
    n.pull(&en).unwrap();
    assert_eq!(n.state.len(), 2, "N reads the changes of A and B");
    let old: Vec<String> = en
        .active_devices()
        .unwrap()
        .into_iter()
        .filter(|d| !d.this_device)
        .map(|d| d.id)
        .collect();
    en.remove_devices(&old).unwrap();
    w.exchange(&mut en);
    assert_eq!(en.active_devices().unwrap().len(), 1);
    assert_eq!(en.current_epoch().unwrap(), 2);
    w.exchange(&mut ea);
    assert_eq!(ea.status(), Status::Removed);
    n.edit(&en, b"from N");
    n.enqueue(&mut en);
    w.exchange(&mut en);
    // fetch_all signs as A, which the relay now refuses: read the log of N.
    let head = en.verified_head().unwrap().position;
    let epochs: Vec<u64> = envelopes(state::log_range(&en.db, 1, head).unwrap())
        .into_iter()
        .filter_map(|(_, json)| {
            let env = snailfish_protocol::envelope::Envelope::parse(json.as_bytes()).unwrap();
            match snailfish_protocol::records::parse_payload(&env.payload_type, &env.payload)
                .unwrap()
                .body
            {
                snailfish_protocol::records::Body::Change { epoch, .. } => Some(epoch),
                _ => None,
            }
        })
        .collect();
    assert_eq!(epochs, vec![1, 1, 2]);
}

/// [STO-12], `PROTOCOL.md` 10.3: the user blocks B on the user page. The
/// relay refuses B with `blocked`, B reports `paused: blocked`, and B syncs
/// again after the unblock.
#[test]
fn blocked_device_pauses_until_the_unblock() {
    let (mut w, _, b) = World::new();
    let mut eb = w.engine(&b);
    w.exchange(&mut eb);
    let tenants = w.relay_data().join("tenants");
    let tdir = std::fs::read_dir(&tenants)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let tc = Connection::open(tdir.join("tenant.db")).unwrap();
    tc.execute(
        "INSERT INTO blocks (kind, id) VALUES ('device', ?1)",
        [eb.device_id()],
    )
    .unwrap();
    w.exchange(&mut eb);
    assert_eq!(eb.status(), Status::Blocked);
    assert_eq!(Status::Blocked.text(), "paused: blocked");
    tc.execute("DELETE FROM blocks", []).unwrap();
    w.exchange(&mut eb);
    assert_eq!(eb.status(), Status::Ok);
}

/// `specs/spacelog/test.qnt::fullRecoveryTest` with a race, [LOG-7],
/// `PROTOCOL.md` 13.4 step 6: A appends a grant while the grant of the full
/// recovery waits, so the relay refuses the recovery grant with
/// `stale_base`. The engine holds the recovery key, so it signs the grant
/// again on the new tip with no question, and N becomes active.
#[test]
fn stale_recovery_grant_is_signed_again() {
    let (mut w, a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let kn = new_device_keys().unwrap();
    let mut en = Engine::open_recovery(
        &w.root.join("n"),
        w.space(),
        &kn,
        &w.recovery_key.clone(),
        "N",
    )
    .unwrap();
    let mut sync = en.start_sync();
    let mut held = None;
    for _ in 0..20 {
        let Some(req) = sync.next_request(&mut en).unwrap() else {
            break;
        };
        if req.url.ends_with("/append") {
            held = Some(req);
            break;
        }
        let (st, h, body) = w.send(&req);
        sync.handle_response(&mut en, st, &h, &body).unwrap();
    }
    let held = held.expect("N sends its grant");
    queue_grant(&ea, "C");
    w.exchange(&mut ea);
    let (st, h, body) = w.send(&held);
    assert!(String::from_utf8_lossy(&body).contains("stale_base"));
    sync.handle_response(&mut en, st, &h, &body).unwrap();
    // The rest of this sync sends no status report: the status route takes
    // no recovery ID, and its refusal would read as a wrong recovery key.
    while let Some(req) = sync.next_request(&mut en).unwrap() {
        assert!(!req.url.ends_with("status"), "{}", req.url);
        let (st, h, body) = w.send(&req);
        sync.handle_response(&mut en, st, &h, &body).unwrap();
    }
    drop(sync);
    assert_eq!(en.status(), Status::Ok);
    assert_eq!(en.grants_to_confirm().unwrap(), Vec::<String>::new());
    w.exchange(&mut en);
    assert_eq!(en.status(), Status::Ok);
    assert!(en.active_devices().unwrap().iter().any(|d| d.this_device));
}

/// [STO-15], T10, `specs/quota/test.qnt::thiefLimitedTest`: the relay
/// refuses a grant and an epoch record past the security record reserve.
/// Both refusals are transient: the engine keeps both records, reports
/// `paused: relay unavailable`, and sends them after the operator raises
/// the reserve.
#[test]
fn security_records_past_the_reserve_wait() {
    let (mut w, a, b) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let mut cfg = relay_config(&w.root);
    cfg.security_reserve = 1;
    w.relay = Relay::open(cfg).unwrap();
    queue_grant(&ea, "C");
    w.exchange(&mut ea);
    assert_eq!(ea.status(), Status::RelayUnavailable);
    assert_eq!(state::grants(&ea.db).unwrap().len(), 1, "the grant waits");
    let eb_id = w.engine(&b).device_id();
    ea.remove_devices(std::slice::from_ref(&eb_id)).unwrap();
    w.exchange(&mut ea);
    assert_eq!(ea.status(), Status::RelayUnavailable);
    assert!(ea.removal_pending().unwrap(), "the removal waits");
    w.relay = Relay::open(relay_config(&w.root)).unwrap();
    w.exchange(&mut ea);
    assert_eq!(state::grants(&ea.db).unwrap(), vec![]);
    // [LOG-7]: the grant of C landed first in the same request, so the
    // device list changed and the user confirms the removal again.
    assert_eq!(ea.removal_to_confirm().unwrap(), Some(vec![eb_id.clone()]));
    ea.remove_devices(std::slice::from_ref(&eb_id)).unwrap();
    w.exchange(&mut ea);
    assert_eq!(ea.status(), Status::Ok);
    assert!(!ea.removal_pending().unwrap());
}

/// [DLV-7], `specs/epochs/test.qnt::repairRetainsRotationTest`: a change
/// that the relay refused with `wrong_epoch` while the relay missed an epoch
/// record goes again as it is once the verified log holds its epoch, for
/// example after a repair. It does not stay in the outbox for ever.
#[test]
fn stale_epoch_row_at_the_current_epoch_is_sent_again() {
    let (mut w, mut a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    a.edit(&ea, b"refused once");
    a.enqueue(&mut ea);
    ea.db
        .execute("UPDATE outbox SET state = ?1", [state::STALE_EPOCH])
        .unwrap();
    w.exchange(&mut ea);
    assert_eq!(ea.outbox_len().unwrap(), 0);
    assert_eq!(change_epochs(&w), vec![1]);
}

/// A space with A, B, D (enrolled by B) and N (by a full recovery), each
/// synced. Returns the world, the engines of A and N, and the device ID
/// texts of B and D.
fn four_devices() -> (World, Engine, Engine, String, String) {
    let (mut w, a, b) = World::new();
    let mut ea = w.engine(&a);
    let mut eb = w.engine(&b);
    w.exchange(&mut eb);
    let kd = new_device_keys().unwrap();
    let mut tb = TrustedEnrollment::new(&eb, None, None).unwrap();
    w.open(&mut eb, &mut tb);
    let mut nd = NewEnrollment::new(URL, &kd, "D", tb.payload()).unwrap();
    w.drive(&mut eb, &mut tb, &mut nd, (true, true));
    assert_eq!(tb.state(), EnrollState::Done);
    let kn = new_device_keys().unwrap();
    let key = w.recovery_key.clone();
    let mut en = Engine::open_recovery(&w.root.join("n"), w.space(), &kn, &key, "N").unwrap();
    w.exchange(&mut en);
    w.exchange(&mut ea);
    let d_id = en
        .active_devices()
        .unwrap()
        .into_iter()
        .find(|d| d.name == "D")
        .unwrap()
        .id;
    let b_id = eb.device_id();
    (w, ea, en, b_id, d_id)
}

/// [LOG-7], `PROTOCOL.md` 13.2: A queues the removal of B. Before A syncs,
/// N removes D. The active devices changed, so A signs nothing and asks the
/// user again. Without this, A would sign on a device list that the user
/// did not confirm.
#[test]
fn removal_after_another_removal_needs_a_new_confirmation() {
    let (mut w, mut ea, mut en, b_id, d_id) = four_devices();
    ea.remove_devices(std::slice::from_ref(&b_id)).unwrap();
    en.remove_devices(std::slice::from_ref(&d_id)).unwrap();
    w.exchange(&mut en);
    w.exchange(&mut ea);
    assert_eq!(ea.removal_to_confirm().unwrap(), Some(vec![b_id]));
    assert_eq!(relay_types(&w, &ea).last().unwrap(), "snailfish.epoch.v2");
    assert_eq!(ea.current_epoch().unwrap(), 2, "only the record of N");
}

/// [LOG-7], `PROTOCOL.md` 13.2: A queues the removal of B and D. Before A
/// syncs, N removes D. A asks the user again, for B only. Without this, A
/// would show a device that is gone, and its record would remove a device
/// that is not active.
#[test]
fn removal_of_a_device_that_another_device_removed_asks_for_the_rest() {
    let (mut w, mut ea, mut en, b_id, d_id) = four_devices();
    ea.remove_devices(&[b_id.clone(), d_id.clone()]).unwrap();
    en.remove_devices(std::slice::from_ref(&d_id)).unwrap();
    w.exchange(&mut en);
    w.exchange(&mut ea);
    assert_eq!(ea.removal_to_confirm().unwrap(), Some(vec![b_id.clone()]));
    ea.remove_devices(std::slice::from_ref(&b_id)).unwrap();
    w.exchange(&mut ea);
    assert!(!ea.removal_pending().unwrap());
    assert_eq!(ea.current_epoch().unwrap(), 3);
}

/// [LOG-7], `PROTOCOL.md` 13.2: A queues the removal of B, but N removes B
/// first. The removal of A has no device left, so A drops it and asks
/// nothing. Without this, `removal_pending` stays true for ever.
#[test]
fn removal_of_a_device_that_another_device_removed_is_dropped() {
    let (mut w, a, b) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let b_id = w.engine(&b).device_id();
    let kn = new_device_keys().unwrap();
    let key = w.recovery_key.clone();
    let mut en = Engine::open_recovery(&w.root.join("n"), w.space(), &kn, &key, "N").unwrap();
    w.exchange(&mut en);
    ea.remove_devices(std::slice::from_ref(&b_id)).unwrap();
    en.remove_devices(std::slice::from_ref(&b_id)).unwrap();
    w.exchange(&mut en);
    w.exchange(&mut ea);
    assert_eq!(ea.removal_to_confirm().unwrap(), None);
    assert!(!ea.removal_pending().unwrap());
    assert_eq!(ea.status(), Status::Ok);
    assert_eq!(ea.current_epoch().unwrap(), 2, "only the record of N");
}

/// T8, `PROTOCOL.md` 13.1: a relay that still serves a removed device (here
/// a relay whose removed table lost its row) sends B its own removal. B
/// stores the epoch record and the entries before it, then stops.
#[test]
fn removed_device_stores_its_removal_and_stops() {
    let (mut w, mut a, b) = World::new();
    let mut ea = w.engine(&a);
    let mut eb = w.engine(&b);
    w.exchange(&mut ea);
    w.exchange(&mut eb);
    a.edit(&ea, b"before the removal");
    a.enqueue(&mut ea);
    w.exchange(&mut ea);
    ea.remove_devices(&[eb.device_id()]).unwrap();
    w.exchange(&mut ea);
    let tenants = w.relay_data().join("tenants");
    let tdir = std::fs::read_dir(&tenants)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let space = std::fs::read_dir(tdir.join("spaces"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let sc = Connection::open(&space).unwrap();
    let id = decode_id::<32>(&eb.device_id(), "d_").unwrap();
    sc.execute("DELETE FROM removed", []).unwrap();
    sc.execute(
        "INSERT INTO devices (device_id, sign_key, position) VALUES (?1, ?2, 3)",
        rusqlite::params![
            &id[..],
            &snailfish_protocol::composite::SecretKey::from_bytes(&w.keys[1].sign_seed).public()[..]
        ],
    )
    .unwrap();
    w.exchange(&mut eb);
    assert_eq!(eb.status(), Status::Removed);
    assert_eq!(
        eb.verified_head().unwrap().position,
        4,
        "genesis, grant, change and the epoch record"
    );
}

/// `PROTOCOL.md` 10.6 and 13.2: a refusal of an epoch record or a recovery
/// record other than the transient ones is final. The engine drops the
/// record and reports `degraded`, and does not sign it again at each sync.
/// The relay answer is the external boundary here, because an honest relay
/// refuses no record that an honest engine signs for ever.
#[test]
fn permanently_refused_security_records_are_dropped() {
    let (mut w, a, b) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let b_id = w.engine(&b).device_id();
    ea.remove_devices(std::slice::from_ref(&b_id)).unwrap();
    let refused = snailfish_protocol::wire::AppendResult::Refused("invalid_record".into());
    crate::removal::answer(&mut ea, &crate::sync::Item::Epoch, &refused).unwrap();
    assert!(!ea.removal_pending().unwrap());
    assert!(matches!(ea.status(), Status::Degraded { .. }));
    let new = Engine::new_recovery_key().unwrap();
    ea.replace_recovery_key(&w.recovery_key.clone(), &new)
        .unwrap();
    crate::removal::answer(&mut ea, &crate::sync::Item::Recovery, &refused).unwrap();
    assert!(!ea.recovery_key_needed().unwrap());
    assert!(
        !ea.removal_pending().unwrap(),
        "the rotation after it goes too"
    );
    let transient = snailfish_protocol::wire::AppendResult::Refused("bad_base".into());
    ea.remove_devices(std::slice::from_ref(&b_id)).unwrap();
    crate::removal::answer(&mut ea, &crate::sync::Item::Epoch, &transient).unwrap();
    assert!(ea.removal_pending().unwrap());
}

/// `PROTOCOL.md` 13.3 step 6: the relay refuses the recovery record with
/// `stale_base`. The engine asks for the current key again, and a new
/// replacement drops the old record and its rotation. Without this, the
/// rotation that waits for the old record blocks the replacement for ever.
#[test]
fn stale_recovery_record_lets_the_user_replace_the_key_again() {
    let (mut w, a, _) = World::new();
    let mut ea = w.engine(&a);
    w.exchange(&mut ea);
    let old = w.recovery_key.clone();
    ea.replace_recovery_key(&old, &Engine::new_recovery_key().unwrap())
        .unwrap();
    let stale = snailfish_protocol::wire::AppendResult::Refused("stale_base".into());
    crate::removal::answer(&mut ea, &crate::sync::Item::Recovery, &stale).unwrap();
    assert!(ea.recovery_key_needed().unwrap());
    assert!(ea.removal_pending().unwrap(), "the rotation waits");
    let new = Engine::new_recovery_key().unwrap();
    ea.replace_recovery_key(&old, &new).unwrap();
    assert!(!ea.recovery_key_needed().unwrap());
    w.exchange(&mut ea);
    w.exchange(&mut ea);
    assert!(!ea.removal_pending().unwrap());
    let types = relay_types(&w, &ea);
    assert_eq!(
        types[types.len() - 2..],
        ["snailfish.recovery.v2", "snailfish.epoch.v2"]
    );
}

/// T9, `PROTOCOL.md` 13.3: A replaces the recovery key, and B replaces it
/// again before A rotates. The rotation of A waited for the key of A, which
/// is now retired, so A drops it, and the rotation of B follows the newest
/// key. Without this, A waits for ever and cannot start a removal.
#[test]
fn rotation_after_a_superseded_recovery_key_is_dropped() {
    let (mut w, a, b) = World::new();
    let mut ea = w.engine(&a);
    let mut eb = w.engine(&b);
    w.exchange(&mut ea);
    w.exchange(&mut eb);
    let by_a = Engine::new_recovery_key().unwrap();
    ea.replace_recovery_key(&w.recovery_key.clone(), &by_a)
        .unwrap();
    w.exchange(&mut ea);
    assert!(
        ea.removal_pending().unwrap(),
        "the rotation waits for the next sync"
    );
    w.exchange(&mut eb);
    let by_b = Engine::new_recovery_key().unwrap();
    eb.replace_recovery_key(&by_a, &by_b).unwrap();
    w.exchange(&mut eb);
    w.exchange(&mut eb);
    w.exchange(&mut ea);
    assert!(!ea.removal_pending().unwrap());
    assert_eq!(ea.current_epoch().unwrap(), 2, "only the rotation of B");
    w.recovery_key = by_b;
}

/// T9, `PROTOCOL.md` 13.3: after the recovery record of A lands, B grants
/// C before the rotation of A. A rotation removes no device, so A signs it
/// on the new list with no question. Without this, the rotation waits for a
/// confirmation that no list can give, and the holder of the old recovery
/// key reads every later change.
#[test]
fn rotation_signs_after_a_new_device_joins() {
    let (mut w, a, b) = World::new();
    let mut ea = w.engine(&a);
    let mut eb = w.engine(&b);
    w.exchange(&mut ea);
    w.exchange(&mut eb);
    let new = Engine::new_recovery_key().unwrap();
    ea.replace_recovery_key(&w.recovery_key.clone(), &new)
        .unwrap();
    w.exchange(&mut ea);
    assert!(ea.removal_pending().unwrap(), "the rotation waits");
    w.exchange(&mut eb);
    queue_grant(&eb, "C");
    w.exchange(&mut eb);
    w.exchange(&mut ea);
    assert_eq!(ea.removal_to_confirm().unwrap(), None);
    assert!(!ea.removal_pending().unwrap());
    assert_eq!(ea.current_epoch().unwrap(), 2);
    assert_eq!(ea.status(), Status::Ok);
    w.recovery_key = new;
}

mod compaction;
mod forkrepair;
