//! The JSON bodies of the HTTP API (`PROTOCOL.md` section 10).
//!
//! The bodies are unsigned. A reader of a response ignores unknown fields
//! ([VER-13]). A reader of a request refuses them (`PROTOCOL.md` section
//! 10). Each
//! envelope inside a body goes through the strict envelope reader of
//! section 4, so a body cannot carry an envelope that the log refuses.

use serde_json::value::RawValue;
use serde_json::{Map, Value, json};

use crate::encoding::{Hash32, decode_b64_strict, decode_id, encode_b64, encode_id};
use crate::envelope::Envelope;

/// The limits of `GET /v1/info` (`PROTOCOL.md` 10.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The largest request body.
    pub max_request_bytes: u64,
    /// The largest decoded payload of a change record.
    pub max_change_bytes: u64,
    /// The largest decoded payload of a snapshot record.
    pub max_snapshot_bytes: u64,
    /// The most envelopes in one append request.
    pub max_append_envelopes: u64,
    /// The most entries in one fetch response.
    pub max_fetch_entries: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            // One append body holds a snapshot of `max_snapshot_bytes` in
            // base64 (`PROTOCOL.md` 10.4).
            max_request_bytes: 24 * 1024 * 1024,
            max_change_bytes: 64 * 1024,
            max_snapshot_bytes: 16 * 1024 * 1024,
            max_append_envelopes: 100,
            max_fetch_entries: 500,
        }
    }
}

/// A body that breaks section 10.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError(pub String);

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for WireError {}

fn bad(msg: impl Into<String>) -> WireError {
    WireError(msg.into())
}

/// One envelope of a request body: the parsed envelope and the exact JSON
/// text, which the relay stores and serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEnvelope {
    /// The parsed envelope.
    pub envelope: Envelope,
    /// The JSON object text as the body held it.
    pub json: String,
}

/// One item of an append request. An envelope that breaks section 4 is
/// still an item, so it gets its own `refused` result (10.6 step 1).
pub type AppendItem = Result<RawEnvelope, String>;

fn raw_envelope(raw: &RawValue) -> AppendItem {
    let text = raw.get();
    Envelope::parse(text.as_bytes())
        .map(|envelope| RawEnvelope {
            envelope,
            json: text.to_owned(),
        })
        .map_err(|e| e.to_string())
}

fn object(body: &[u8]) -> Result<Map<String, Value>, WireError> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err(bad("the body is not a JSON object")),
        Err(e) => Err(bad(format!("the body is not JSON: {e}"))),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AppendBody<'a> {
    #[serde(borrow)]
    envelopes: Vec<&'a RawValue>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisBody<'a> {
    #[serde(borrow)]
    genesis: &'a RawValue,
    setup: String,
}

/// The body of `PUT /v1/t/{tenant}/s/{log}`: the genesis envelope and the
/// setup token (`PROTOCOL.md` 10.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateBody {
    /// The genesis envelope.
    pub genesis: RawEnvelope,
    /// The setup token.
    pub setup: [u8; 32],
}

/// Parse an append request body (`PROTOCOL.md` 10.6).
///
/// # Errors
///
/// Refuses a body that is not an object with an `envelopes` list of 1 to
/// `max` items.
pub fn parse_append(body: &[u8], max: u64) -> Result<Vec<AppendItem>, WireError> {
    let parsed: AppendBody<'_> =
        serde_json::from_slice(body).map_err(|e| bad(format!("append body: {e}")))?;
    let n = parsed.envelopes.len() as u64;
    if n == 0 || n > max {
        return Err(bad(format!(
            "append body: envelopes must hold 1 to {max} items"
        )));
    }
    Ok(parsed.envelopes.into_iter().map(raw_envelope).collect())
}

/// The body of an append request.
#[must_use]
pub fn append_body(envelopes: &[String]) -> Vec<u8> {
    format!("{{\"envelopes\":[{}]}}", envelopes.join(",")).into_bytes()
}

/// Parse the body of `PUT /v1/t/{tenant}/s/{log}` (`PROTOCOL.md` 10.5).
///
/// # Errors
///
/// Refuses a body with a duplicate or unknown field, without a valid setup
/// token, or without a valid `genesis` envelope. The text of a body error starts with
/// `genesis body:`. Each other error is about the envelope.
pub fn parse_genesis(body: &[u8]) -> Result<CreateBody, WireError> {
    let parsed: GenesisBody<'_> =
        serde_json::from_slice(body).map_err(|e| bad(format!("genesis body: {e}")))?;
    let setup = crate::setup::parse_token(crate::setup::TokenKind::Setup, &parsed.setup)
        .map_err(|e| bad(format!("genesis body: setup: {e}")))?;
    let genesis = raw_envelope(parsed.genesis).map_err(WireError)?;
    Ok(CreateBody { genesis, setup })
}

/// The body of a create request.
#[must_use]
pub fn genesis_body(envelope: &str, setup: &[u8; 32]) -> Vec<u8> {
    format!(
        "{{\"genesis\":{envelope},\"setup\":\"{}\"}}",
        crate::setup::token_text(crate::setup::TokenKind::Setup, setup)
    )
    .into_bytes()
}

/// A position and its digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    /// The position.
    pub position: u64,
    /// The log digest at the position.
    pub digest: Hash32,
}

fn head_json(h: &Head) -> Value {
    json!({"position": h.position, "digest": encode_b64(&h.digest)})
}

/// The result of one envelope of an append request (`PROTOCOL.md` 10.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppendResult {
    /// Stored at the position.
    Stored(u64),
    /// An exact retry of the change at the position ([WIR-6]).
    Known(u64),
    /// The same `change_id` with another record hash ([WIR-6]).
    Conflict(u64),
    /// Refused with the code.
    Refused(String),
}

/// The body of an append response.
#[must_use]
pub fn append_response(results: &[AppendResult], head: &Head) -> Vec<u8> {
    let rs: Vec<Value> = results
        .iter()
        .map(|r| match r {
            AppendResult::Stored(p) => json!({"status": "stored", "position": p}),
            AppendResult::Known(p) => json!({"status": "known", "position": p}),
            AppendResult::Conflict(p) => json!({"status": "conflict", "position": p}),
            AppendResult::Refused(c) => json!({"status": "refused", "error": c}),
        })
        .collect();
    json!({"results": rs, "head": head_json(head)})
        .to_string()
        .into_bytes()
}

/// Refuse an object of a request with a field outside `keys`.
fn only(v: Option<&Value>, what: &str, keys: &[&str]) -> Result<(), WireError> {
    only_map(
        v.and_then(Value::as_object)
            .ok_or_else(|| bad(format!("{what} is not an object")))?,
        what,
        keys,
    )
}

fn only_map(m: &Map<String, Value>, what: &str, keys: &[&str]) -> Result<(), WireError> {
    if m.keys().all(|k| keys.contains(&k.as_str())) {
        Ok(())
    } else {
        Err(bad(format!("{what} has an unknown field")))
    }
}

/// [`read_head`] for a request: no unknown field.
fn read_head_strict(v: Option<&Value>, what: &str) -> Result<Head, WireError> {
    only(v, what, &["position", "digest"])?;
    read_head(v)
}

fn read_head(v: Option<&Value>) -> Result<Head, WireError> {
    let v = v.ok_or_else(|| bad("head is missing"))?;
    let position = v
        .get("position")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad("head.position is not an integer"))?;
    let digest = v
        .get("digest")
        .and_then(Value::as_str)
        .and_then(|s| decode_b64_strict(s).ok())
        .and_then(|b| <Hash32>::try_from(b).ok())
        .ok_or_else(|| bad("head.digest is not 32 bytes of base64"))?;
    Ok(Head { position, digest })
}

fn position_of(v: &Value) -> Result<u64, WireError> {
    v.get("position")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad("result.position is not an integer"))
}

/// Parse an append response. Unknown fields are ignored ([VER-13]).
///
/// # Errors
///
/// Refuses a body that is not in the form of 10.6.
pub fn parse_append_response(body: &[u8]) -> Result<(Vec<AppendResult>, Head), WireError> {
    let m = object(body)?;
    let results = m
        .get("results")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("results is not a list"))?
        .iter()
        .map(|r| match r.get("status").and_then(Value::as_str) {
            Some("stored") => position_of(r).map(AppendResult::Stored),
            Some("known") => position_of(r).map(AppendResult::Known),
            Some("conflict") => position_of(r).map(AppendResult::Conflict),
            Some("refused") => r
                .get("error")
                .and_then(Value::as_str)
                .map(|c| AppendResult::Refused(c.to_owned()))
                .ok_or_else(|| bad("result.error is not a string")),
            _ => Err(bad("result.status is unknown")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((results, read_head(m.get("head"))?))
}

/// The body of `PUT /v1/t/{tenant}/s/{log}` on success.
#[must_use]
pub fn head_body(h: &Head) -> Vec<u8> {
    head_json(h).to_string().into_bytes()
}

/// Parse the body of a create response.
///
/// # Errors
///
/// Refuses a body that is not a position object.
pub fn parse_head_body(body: &[u8]) -> Result<Head, WireError> {
    let v: Value = serde_json::from_slice(body).map_err(|e| bad(e.to_string()))?;
    read_head(Some(&v))
}

/// A stub of a fetch entry ([CMP-1]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stub {
    /// The payload type.
    pub payload_type: String,
    /// The change ID text of a change.
    pub change_id: Option<String>,
    /// The record hash.
    pub hash: Hash32,
}

impl Stub {
    /// The stub object of `PROTOCOL.md` 10.7: `type`, then `change_id` for a
    /// change, then `hash`.
    #[must_use]
    pub fn to_json(&self) -> String {
        let s = |v: &str| Value::String(v.to_owned()).to_string();
        match &self.change_id {
            Some(cid) => format!(
                "{{\"type\":{},\"change_id\":{},\"hash\":{}}}",
                s(&self.payload_type),
                s(cid),
                s(&encode_b64(&self.hash))
            ),
            None => format!(
                "{{\"type\":{},\"hash\":{}}}",
                s(&self.payload_type),
                s(&encode_b64(&self.hash))
            ),
        }
    }
}

/// One entry that a relay or an engine writes into a fetch response or a
/// repair body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutEntry {
    /// The stored envelope JSON text.
    Envelope(String),
    /// A stub.
    Stub(Stub),
}

impl From<String> for OutEntry {
    fn from(json: String) -> Self {
        Self::Envelope(json)
    }
}

/// One entry of a fetch response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchEntry {
    /// The full envelope.
    Envelope(RawEnvelope),
    /// A stub ([CMP-1]).
    Stub(Stub),
}

/// A fetch response (`PROTOCOL.md` 10.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetch {
    /// The entries, from position `after + 1`.
    pub entries: Vec<(u64, FetchEntry)>,
    /// The relay head.
    pub head: Head,
    /// More entries follow.
    pub has_more: bool,
    /// The space is on restore hold ([LOG-14]).
    pub hold: bool,
}

/// The body of a fetch response. Each envelope is the stored JSON text.
///
/// # Errors
///
/// Refuses a stored text that is not JSON.
pub fn fetch_response(
    entries: &[(u64, OutEntry)],
    head: &Head,
    has_more: bool,
    hold: bool,
) -> Result<Vec<u8>, WireError> {
    let out = format!(
        "{{\"entries\":[{}],\"head\":{},\"has_more\":{has_more},\"hold\":{hold}}}",
        entry_list(entries)?,
        head_json(head)
    );
    Ok(out.into_bytes())
}

/// The JSON text of a list of entries (`PROTOCOL.md` 10.7 and 10.9),
/// without the brackets.
fn entry_list(entries: &[(u64, OutEntry)]) -> Result<String, WireError> {
    let mut parts = Vec::with_capacity(entries.len());
    for (pos, e) in entries {
        match e {
            OutEntry::Envelope(env) => {
                // The text came from a parsed envelope, so it is JSON. Check
                // it, so that a damaged row cannot break the body syntax.
                serde_json::from_str::<&RawValue>(env).map_err(|e| bad(e.to_string()))?;
                parts.push(format!("{{\"position\":{pos},\"envelope\":{env}}}"));
            }
            OutEntry::Stub(s) => {
                parts.push(format!("{{\"position\":{pos},\"stub\":{}}}", s.to_json()));
            }
        }
    }
    Ok(parts.join(","))
}

#[derive(serde::Deserialize)]
struct FetchBody<'a> {
    #[serde(borrow)]
    entries: Vec<FetchItem<'a>>,
    head: Value,
    has_more: bool,
    #[serde(default)]
    hold: bool,
}

#[derive(serde::Deserialize)]
struct FetchItem<'a> {
    position: u64,
    #[serde(borrow, default)]
    envelope: Option<&'a RawValue>,
    #[serde(default)]
    stub: Option<Value>,
}

fn stub(v: &Value) -> Result<Stub, WireError> {
    let payload_type = v
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("stub.type is not a string"))?
        .to_owned();
    let change_id = match v.get("change_id") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(bad("stub.change_id is not a string")),
    };
    let hash = v
        .get("hash")
        .and_then(Value::as_str)
        .and_then(|s| decode_b64_strict(s).ok())
        .and_then(|b| <Hash32>::try_from(b).ok())
        .ok_or_else(|| bad("stub.hash is not 32 bytes of base64"))?;
    Ok(Stub {
        payload_type,
        change_id,
        hash,
    })
}

/// Parse a fetch response. Unknown fields are ignored ([VER-13]). Each
/// envelope goes through the reader of section 4.
///
/// # Errors
///
/// Refuses a body that is not in the form of 10.7, an entry with both or
/// neither of `envelope` and `stub`, and an envelope that breaks section 4.
pub fn parse_fetch(body: &[u8]) -> Result<Fetch, WireError> {
    let parsed: FetchBody<'_> =
        serde_json::from_slice(body).map_err(|e| bad(format!("fetch body: {e}")))?;
    let mut entries = Vec::with_capacity(parsed.entries.len());
    for item in parsed.entries {
        let entry = match (item.envelope, item.stub) {
            (Some(raw), None) => FetchEntry::Envelope(raw_envelope(raw).map_err(WireError)?),
            (None, Some(s)) => FetchEntry::Stub(stub(&s)?),
            _ => return Err(bad("an entry must hold one of envelope and stub")),
        };
        entries.push((item.position, entry));
    }
    Ok(Fetch {
        entries,
        head: read_head(Some(&parsed.head))?,
        has_more: parsed.has_more,
        hold: parsed.hold,
    })
}

/// A status report (`PROTOCOL.md` 10.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusReport {
    /// The verified head of the device.
    pub tip: Head,
    /// The engine state file is new ([LOG-14]).
    pub fresh: bool,
}

/// The body of a status report.
#[must_use]
pub fn status_body(r: &StatusReport) -> Vec<u8> {
    json!({"tip": head_json(&r.tip), "fresh": r.fresh})
        .to_string()
        .into_bytes()
}

/// Parse a status report body.
///
/// # Errors
///
/// Refuses a body without a position object `tip` and a boolean `fresh`,
/// and a body with an unknown field.
pub fn parse_status(body: &[u8]) -> Result<StatusReport, WireError> {
    let m = object(body)?;
    only_map(&m, "the body", &["tip", "fresh"])?;
    let tip = read_head_strict(m.get("tip"), "tip")?;
    let fresh = m
        .get("fresh")
        .and_then(Value::as_bool)
        .ok_or_else(|| bad("fresh is not a boolean"))?;
    Ok(StatusReport { tip, fresh })
}

/// The body of a status report response.
#[must_use]
pub fn status_response(hold: bool) -> Vec<u8> {
    json!({"hold": hold}).to_string().into_bytes()
}

/// Parse a status report response.
///
/// # Errors
///
/// Refuses a body without a boolean `hold`.
pub fn parse_status_response(body: &[u8]) -> Result<bool, WireError> {
    object(body)?
        .get("hold")
        .and_then(Value::as_bool)
        .ok_or_else(|| bad("hold is not a boolean"))
}

/// One entry of a repair request (`PROTOCOL.md` 10.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairItem {
    /// An envelope in the form of section 4.
    Envelope(RawEnvelope),
    /// A stub.
    Stub(Stub),
    /// An envelope that breaks section 4. It fails the chain check, not the
    /// body parse.
    Invalid(String),
}

/// A repair start body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairStart {
    /// The relay head that the device saw.
    pub base: Head,
    /// The first chunk: position and entry.
    pub entries: Vec<(u64, RepairItem)>,
}

/// A repair chunk body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairChunk {
    /// The session ID.
    pub session: [u8; 16],
    /// The entries.
    pub entries: Vec<(u64, RepairItem)>,
}

/// A repair finish body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairFinish {
    /// The session ID.
    pub session: [u8; 16],
    /// The verified head of the device ([LOG-10]).
    pub tip: Head,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StartBody<'a> {
    base: Value,
    #[serde(borrow)]
    entries: Vec<RequestItem<'a>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ChunkBody<'a> {
    session: Value,
    #[serde(borrow)]
    entries: Vec<RequestItem<'a>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestItem<'a> {
    position: u64,
    #[serde(borrow, default)]
    envelope: Option<&'a RawValue>,
    #[serde(default)]
    stub: Option<Value>,
}

fn session_of(v: Option<&Value>) -> Result<[u8; 16], WireError> {
    v.and_then(Value::as_str)
        .and_then(|s| decode_id::<16>(s, "").ok())
        .ok_or_else(|| bad("session is not 32 lowercase hex digits"))
}

fn repair_entries(
    items: Vec<RequestItem<'_>>,
    max: u64,
) -> Result<Vec<(u64, RepairItem)>, WireError> {
    let n = items.len() as u64;
    if n == 0 || n > max {
        return Err(bad(format!(
            "repair body: entries must hold 1 to {max} items"
        )));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let entry = match (item.envelope, item.stub) {
            (Some(raw), None) => match raw_envelope(raw) {
                Ok(r) => RepairItem::Envelope(r),
                Err(e) => RepairItem::Invalid(e),
            },
            (None, Some(s)) => {
                only(Some(&s), "stub", &["type", "change_id", "hash"])?;
                RepairItem::Stub(stub(&s)?)
            }
            _ => return Err(bad("an entry must hold one of envelope and stub")),
        };
        out.push((item.position, entry));
    }
    Ok(out)
}

/// Parse a repair start body.
///
/// # Errors
///
/// Refuses a body without a position object `base` and 1 to `max` entries
/// in the form of 10.7, and a body with an unknown field. An envelope that
/// breaks section 4 is an [`RepairItem::Invalid`] entry, not an error.
pub fn parse_repair_start(body: &[u8], max: u64) -> Result<RepairStart, WireError> {
    let parsed: StartBody<'_> =
        serde_json::from_slice(body).map_err(|e| bad(format!("repair body: {e}")))?;
    let base = read_head_strict(Some(&parsed.base), "base")?;
    let entries = repair_entries(parsed.entries, max)?;
    Ok(RepairStart { base, entries })
}

/// Parse a repair chunk body, as [`parse_repair_start`].
///
/// # Errors
///
/// Refuses a body without a `session` of 32 lowercase hex digits and 1 to
/// `max` entries.
pub fn parse_repair_chunk(body: &[u8], max: u64) -> Result<RepairChunk, WireError> {
    let parsed: ChunkBody<'_> =
        serde_json::from_slice(body).map_err(|e| bad(format!("repair body: {e}")))?;
    let session = session_of(Some(&parsed.session))?;
    let entries = repair_entries(parsed.entries, max)?;
    Ok(RepairChunk { session, entries })
}

/// Parse a repair finish body.
///
/// # Errors
///
/// Refuses a body without a `session` and a position object `tip`.
pub fn parse_repair_finish(body: &[u8]) -> Result<RepairFinish, WireError> {
    let m = object(body)?;
    only_map(&m, "the body", &["session", "tip"])?;
    Ok(RepairFinish {
        session: session_of(m.get("session"))?,
        tip: read_head_strict(m.get("tip"), "tip")?,
    })
}

/// The body of a repair start. Each envelope is its JSON text.
///
/// # Errors
///
/// Refuses an envelope text that is not JSON.
pub fn repair_start_body(base: &Head, entries: &[(u64, OutEntry)]) -> Result<Vec<u8>, WireError> {
    Ok(format!(
        "{{\"base\":{},\"entries\":[{}]}}",
        head_json(base),
        entry_list(entries)?
    )
    .into_bytes())
}

/// The body of a repair chunk.
///
/// # Errors
///
/// Refuses an envelope text that is not JSON.
pub fn repair_chunk_body(
    session: &[u8; 16],
    entries: &[(u64, OutEntry)],
) -> Result<Vec<u8>, WireError> {
    Ok(format!(
        "{{\"session\":\"{}\",\"entries\":[{}]}}",
        encode_id("", session),
        entry_list(entries)?
    )
    .into_bytes())
}

/// The body of a repair finish.
#[must_use]
pub fn repair_finish_body(f: &RepairFinish) -> Vec<u8> {
    json!({"session": encode_id("", &f.session), "tip": head_json(&f.tip)})
        .to_string()
        .into_bytes()
}

/// The body of a start response: the session and the next position.
#[must_use]
pub fn repair_started_body(session: &[u8; 16], next: u64) -> Vec<u8> {
    json!({"session": encode_id("", session), "next": next})
        .to_string()
        .into_bytes()
}

/// Parse a start response.
///
/// # Errors
///
/// Refuses a body without a `session` and an integer `next`.
pub fn parse_repair_started(body: &[u8]) -> Result<([u8; 16], u64), WireError> {
    let m = object(body)?;
    let next = m
        .get("next")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad("next is not an integer"))?;
    Ok((session_of(m.get("session"))?, next))
}

/// The body of a chunk response.
#[must_use]
pub fn repair_next_body(next: u64) -> Vec<u8> {
    json!({"next": next}).to_string().into_bytes()
}

/// Parse a chunk response.
///
/// # Errors
///
/// Refuses a body without an integer `next`.
pub fn parse_repair_next(body: &[u8]) -> Result<u64, WireError> {
    object(body)?
        .get("next")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad("next is not an integer"))
}

/// The body of a finish response.
#[must_use]
pub fn repair_finished_body(head: &Head) -> Vec<u8> {
    json!({"head": head_json(head)}).to_string().into_bytes()
}

/// Parse a finish response.
///
/// # Errors
///
/// Refuses a body without a position object `head`.
pub fn parse_repair_finished(body: &[u8]) -> Result<Head, WireError> {
    read_head(object(body)?.get("head"))
}

/// A deletion request body (`PROTOCOL.md` 10.12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteBody {
    /// The `snailfish.delete.v2` statement. `Err` holds the reason if it
    /// breaks section 4: the relay answers `invalid_record` (10.12 step 4).
    pub statement: AppendItem,
    /// The setup token of a deletion by the recovery key.
    pub setup: Option<[u8; 32]>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteJson<'a> {
    #[serde(borrow)]
    statement: &'a RawValue,
    #[serde(default)]
    setup: Option<String>,
}

fn setup_token(text: &str) -> Result<[u8; 32], WireError> {
    crate::setup::parse_token(crate::setup::TokenKind::Setup, text)
        .map_err(|e| bad(format!("setup: {e}")))
}

/// Parse a deletion request body (`PROTOCOL.md` 10.12).
///
/// # Errors
///
/// Refuses a body that is not an object with `statement` and an optional
/// valid `setup`, and a body with a duplicate or unknown field.
pub fn parse_delete(body: &[u8]) -> Result<DeleteBody, WireError> {
    let parsed: DeleteJson<'_> =
        serde_json::from_slice(body).map_err(|e| bad(format!("delete body: {e}")))?;
    Ok(DeleteBody {
        statement: raw_envelope(parsed.statement),
        setup: parsed.setup.as_deref().map(setup_token).transpose()?,
    })
}

/// The body of a deletion request.
#[must_use]
pub fn delete_body(statement: &str, setup: Option<&[u8; 32]>) -> Vec<u8> {
    match setup {
        None => format!("{{\"statement\":{statement}}}"),
        Some(t) => format!(
            "{{\"statement\":{statement},\"setup\":\"{}\"}}",
            crate::setup::token_text(crate::setup::TokenKind::Setup, t)
        ),
    }
    .into_bytes()
}

/// The response body of a deletion.
#[must_use]
pub fn deleted_body() -> Vec<u8> {
    b"{\"deleted\":true}".to_vec()
}

/// An import start body (`PROTOCOL.md` 10.13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportStart {
    /// The setup token.
    pub setup: [u8; 32],
    /// The `sign` and `seal` keys of the signing device (`PROTOCOL.md` 6.1).
    pub device: crate::records::Keys,
    /// The first chunk, from position 1.
    pub entries: Vec<(u64, RepairItem)>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportStartJson<'a> {
    setup: String,
    device: Value,
    #[serde(borrow)]
    entries: Vec<RequestItem<'a>>,
}

/// Parse an import start body. A chunk and a finish body have the form of
/// a repair chunk and a repair finish ([`parse_repair_chunk`],
/// [`parse_repair_finish`]).
///
/// # Errors
///
/// Refuses a body without a valid `setup` and 1 to `max` entries in the
/// form of 10.9, and a body with an unknown field.
pub fn parse_import_start(body: &[u8], max: u64) -> Result<ImportStart, WireError> {
    let parsed: ImportStartJson<'_> =
        serde_json::from_slice(body).map_err(|e| bad(format!("import body: {e}")))?;
    let keys = serde_json::to_vec(&parsed.device).map_err(|e| bad(e.to_string()))?;
    let device = crate::records::parse_keys_json(&keys).map_err(|e| bad(format!("device: {e}")))?;
    Ok(ImportStart {
        setup: setup_token(&parsed.setup)?,
        device,
        entries: repair_entries(parsed.entries, max)?,
    })
}

/// The body of an import start.
///
/// # Errors
///
/// Refuses an envelope text that is not JSON.
pub fn import_start_body(
    setup: &[u8; 32],
    device: &crate::records::Keys,
    entries: &[(u64, OutEntry)],
) -> Result<Vec<u8>, WireError> {
    Ok(format!(
        "{{\"setup\":\"{}\",\"device\":{{\"sign\":\"{}\",\"seal\":\"{}\"}},\"entries\":[{}]}}",
        crate::setup::token_text(crate::setup::TokenKind::Setup, setup),
        encode_b64(&device.sign[..]),
        encode_b64(device.seal.as_slice()),
        entry_list(entries)?
    )
    .into_bytes())
}

/// The JSON text of one entry (`PROTOCOL.md` 10.7): an export file line
/// without its LF (section 15).
///
/// # Errors
///
/// Refuses an envelope text that is not JSON.
pub fn entry_json(position: u64, entry: &OutEntry) -> Result<String, WireError> {
    entry_list(&[(position, entry.clone())])
}

/// Parse one entry object in the strict form of a repair entry
/// (`PROTOCOL.md` 10.9): an export file line (section 15).
///
/// # Errors
///
/// Refuses text that is not one entry object with `position` and one of
/// `envelope` and `stub`, or that has an unknown field.
pub fn parse_entry(text: &[u8]) -> Result<(u64, RepairItem), WireError> {
    let item: RequestItem<'_> =
        serde_json::from_slice(text).map_err(|e| bad(format!("entry: {e}")))?;
    let mut v = repair_entries(vec![item], 1)?;
    v.pop().ok_or_else(|| bad("entry: empty"))
}

/// The body of `GET /v1/info` (`PROTOCOL.md` 10.4).
#[must_use]
pub fn info_body(levels: &[u64], limits: &Limits, time: u64) -> Vec<u8> {
    json!({
        "levels": levels,
        "limits": {
            "max_request_bytes": limits.max_request_bytes,
            "max_change_bytes": limits.max_change_bytes,
            "max_snapshot_bytes": limits.max_snapshot_bytes,
            "max_append_envelopes": limits.max_append_envelopes,
            "max_fetch_entries": limits.max_fetch_entries,
        },
        "time": time,
    })
    .to_string()
    .into_bytes()
}

/// The info of `GET /v1/info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// The protocol levels of the relay.
    pub levels: Vec<u64>,
    /// The limits.
    pub limits: Limits,
}

/// The `levels` list of a `GET /v1/info` body ([VER-11]).
///
/// # Errors
///
/// Refuses a body without a `levels` list of integers.
pub fn parse_levels(body: &[u8]) -> Result<Vec<u64>, WireError> {
    object(body)?
        .get("levels")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("levels is not a list"))?
        .iter()
        .map(|v| v.as_u64().ok_or_else(|| bad("a level is not an integer")))
        .collect()
}

/// Parse a `GET /v1/info` body. Unknown fields are ignored ([VER-13]).
///
/// # Errors
///
/// Refuses a body without a `levels` list of integers or without the
/// limits.
pub fn parse_info(body: &[u8]) -> Result<Info, WireError> {
    let levels = parse_levels(body)?;
    let m = object(body)?;
    let l = m.get("limits").ok_or_else(|| bad("limits is missing"))?;
    let get = |name: &str| {
        l.get(name)
            .and_then(Value::as_u64)
            .ok_or_else(|| bad(format!("limits.{name} is not an integer")))
    };
    Ok(Info {
        levels,
        limits: Limits {
            max_request_bytes: get("max_request_bytes")?,
            max_change_bytes: get("max_change_bytes")?,
            max_snapshot_bytes: get("max_snapshot_bytes")?,
            max_append_envelopes: get("max_append_envelopes")?,
            max_fetch_entries: get("max_fetch_entries")?,
        },
    })
}

/// The body of an error response (`PROTOCOL.md` 10.3).
#[must_use]
pub fn error_body(code: &str, message: &str) -> Vec<u8> {
    json!({"error": code, "message": message})
        .to_string()
        .into_bytes()
}

/// The `error` code of an error response, or `None` for a body that is not
/// in the form of 10.3, for example a page from a proxy.
#[must_use]
pub fn parse_error(body: &[u8]) -> Option<String> {
    let m = object(body).ok()?;
    m.get("error").and_then(Value::as_str).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The relay puts the text of a `WireError` in an error response. Without
    /// this, the client would get an empty message.
    #[test]
    fn wire_error_displays_its_text() {
        assert_eq!(bad("genesis body: x").to_string(), "genesis body: x");
    }

    fn env_json() -> String {
        Envelope {
            payload_type: "snailfish.change.v2".into(),
            payload: b"{}".to_vec(),
            sig: Box::new([5; crate::composite::SIG_LEN]),
        }
        .to_json("d_x")
    }

    #[test]
    fn append_items_keep_the_exact_text_and_refuse_one_bad_envelope() {
        let e = env_json();
        let spaced = e.replace(',', " , ");
        let body = format!(r#"{{"envelopes":[{e},{spaced},{{"payloadType":1}}]}}"#);
        let items = parse_append(body.as_bytes(), 8).unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].as_ref().unwrap().json, e);
        assert_eq!(items[1].as_ref().unwrap().json, spaced);
        assert_eq!(
            items[0].as_ref().unwrap().envelope,
            items[1].as_ref().unwrap().envelope
        );
        assert!(items[2].is_err());
        assert!(parse_append(br#"{"envelopes":[]}"#, 8).is_err());
        let three = append_body(&[e.clone(), e.clone(), e.clone()]);
        assert!(parse_append(&three, 2).is_err());
        assert_eq!(parse_append(&three, 3).unwrap().len(), 3);
        assert!(parse_append(b"[]", 8).is_err());
        // A request body refuses an unknown field (section 10).
        let future = format!(r#"{{"envelopes":[{e}],"future":true}}"#);
        assert!(parse_append(future.as_bytes(), 8).is_err());
    }

    #[test]
    fn append_response_round_trip() {
        let h = Head {
            position: 7,
            digest: [4; 32],
        };
        let rs = vec![
            AppendResult::Stored(7),
            AppendResult::Known(3),
            AppendResult::Conflict(4),
            AppendResult::Refused("bad_base".into()),
        ];
        let body = append_response(&rs, &h);
        assert_eq!(parse_append_response(&body).unwrap(), (rs, h));
        assert!(parse_append_response(br#"{"results":[{"status":"x"}],"head":{}}"#).is_err());
    }

    #[test]
    fn fetch_round_trip_and_entry_forms() {
        let e = env_json();
        let h = Head {
            position: 2,
            digest: [1; 32],
        };
        let stub = Stub {
            payload_type: "snailfish.change.v2".into(),
            change_id: Some("c_00".into()),
            hash: [2; 32],
        };
        let body = fetch_response(
            &[
                (1, e.clone().into()),
                (2, e.clone().into()),
                (3, OutEntry::Stub(stub.clone())),
            ],
            &h,
            true,
            true,
        )
        .unwrap();
        let f = parse_fetch(&body).unwrap();
        assert_eq!(f.head, h);
        assert!(f.has_more);
        assert!(f.hold);
        let no_hold = fetch_response(&[], &h, false, false).unwrap();
        assert!(!parse_fetch(&no_hold).unwrap().hold);
        assert_eq!(f.entries.len(), 3);
        assert!(matches!(&f.entries[1], (2, FetchEntry::Envelope(r)) if r.json == e));
        // [CMP-1]: a written stub reads back with its fields.
        assert_eq!(f.entries[2], (3, FetchEntry::Stub(stub)));
        assert!(fetch_response(&[(1, "{".to_owned().into())], &h, false, false).is_err());

        let stub = format!(
            r#"{{"entries":[{{"position":1,"stub":{{"type":"snailfish.change.v2","change_id":"c_00","hash":"{}"}}}}],"head":{{"position":1,"digest":"{}"}},"has_more":false}}"#,
            encode_b64(&[2; 32]),
            encode_b64(&[1; 32])
        );
        let f = parse_fetch(stub.as_bytes()).unwrap();
        // A reader treats a missing `hold` as false (10.7).
        assert!(!f.hold);
        assert!(
            matches!(&f.entries[0].1, FetchEntry::Stub(s) if s.hash == [2; 32] && s.change_id.as_deref() == Some("c_00"))
        );
        let both = stub.replace(r#""stub""#, &format!(r#""envelope":{e},"stub""#));
        assert!(parse_fetch(both.as_bytes()).is_err());
    }

    #[test]
    fn info_and_error_bodies() {
        let l = Limits::default();
        let info = parse_info(&info_body(&[1], &l, 9)).unwrap();
        assert_eq!(
            info,
            Info {
                levels: vec![1],
                limits: l
            }
        );
        assert!(parse_info(br#"{"levels":[1]}"#).is_err());
        assert!(parse_info(br#"{"levels":"1","limits":{}}"#).is_err());
        assert_eq!(parse_levels(br#"{"levels":[0,2]}"#), Ok(vec![0, 2]));
        assert!(parse_levels(br#"{"levels":[-1]}"#).is_err());
        assert_eq!(
            parse_error(&error_body("expired", "x")).as_deref(),
            Some("expired")
        );
        assert_eq!(parse_error(b"<html>"), None);
        assert_eq!(parse_error(br#"{"error":1}"#), None);
        let h = Head {
            position: 1,
            digest: [8; 32],
        };
        assert_eq!(parse_head_body(&head_body(&h)).unwrap(), h);
    }

    #[test]
    fn status_round_trip_and_refusals() {
        let r = StatusReport {
            tip: Head {
                position: 0,
                digest: [3; 32],
            },
            fresh: true,
        };
        assert_eq!(parse_status(&status_body(&r)).unwrap(), r);
        assert!(parse_status(br#"{"tip":{"position":1,"digest":"AA=="},"fresh":true}"#).is_err());
        let d = encode_b64(&[3; 32]);
        let no_fresh = format!(r#"{{"tip":{{"position":1,"digest":"{d}"}}}}"#);
        assert!(parse_status(no_fresh.as_bytes()).is_err());
        let str_fresh = format!(r#"{{"tip":{{"position":1,"digest":"{d}"}},"fresh":"true"}}"#);
        assert!(parse_status(str_fresh.as_bytes()).is_err());
        // A request refuses an unknown field, also inside the tip.
        let extra = format!(r#"{{"tip":{{"position":1,"digest":"{d}","x":1}},"fresh":false}}"#);
        assert!(parse_status(extra.as_bytes()).is_err());
        let top = format!(r#"{{"tip":{{"position":1,"digest":"{d}"}},"fresh":false,"x":1}}"#);
        assert!(parse_status(top.as_bytes()).is_err());
        let neg = format!(r#"{{"tip":{{"position":-1,"digest":"{d}"}},"fresh":false}}"#);
        assert!(parse_status(neg.as_bytes()).is_err());
        assert_eq!(parse_status_response(&status_response(true)), Ok(true));
        assert_eq!(parse_status_response(&status_response(false)), Ok(false));
        assert!(parse_status_response(br#"{"hold":1}"#).is_err());
    }

    #[test]
    fn repair_bodies_round_trip() {
        let e = env_json();
        let head = Head {
            position: 4,
            digest: [9; 32],
        };
        let start =
            repair_start_body(&head, &[(5, e.clone().into()), (6, e.clone().into())]).unwrap();
        let p = parse_repair_start(&start, 2).unwrap();
        assert_eq!(p.base, head);
        assert_eq!(p.entries.len(), 2);
        assert!(matches!(&p.entries[1], (6, RepairItem::Envelope(r)) if r.json == e));
        assert!(parse_repair_start(&start, 1).is_err());
        assert!(
            parse_repair_chunk(&start, 2).is_err(),
            "a start body has no session"
        );

        let sid = [0xab; 16];
        let chunk = repair_chunk_body(&sid, &[(7, e.clone().into())]).unwrap();
        let c = parse_repair_chunk(&chunk, 1).unwrap();
        assert_eq!(c.session, sid);
        assert_eq!(c.entries.len(), 1);
        assert!(
            parse_repair_start(&chunk, 1).is_err(),
            "a chunk body has no base"
        );

        let f = RepairFinish {
            session: sid,
            tip: head,
        };
        assert_eq!(parse_repair_finish(&repair_finish_body(&f)), Ok(f));
        assert_eq!(
            parse_repair_started(&repair_started_body(&sid, 7)),
            Ok((sid, 7))
        );
        assert_eq!(parse_repair_next(&repair_next_body(8)), Ok(8));
        assert_eq!(
            parse_repair_finished(&repair_finished_body(&head)),
            Ok(head)
        );
    }

    #[test]
    fn repair_entries_keep_bad_envelopes_and_refuse_bad_forms() {
        let d = encode_b64(&[1; 32]);
        let body = |entries: &str| {
            format!(r#"{{"base":{{"position":1,"digest":"{d}"}},"entries":[{entries}]}}"#)
        };
        let p = parse_repair_start(
            body(r#"{"position":2,"envelope":{"payloadType":1}}"#).as_bytes(),
            8,
        )
        .unwrap();
        assert!(matches!(p.entries[0], (2, RepairItem::Invalid(_))));
        let stub =
            format!(r#"{{"position":2,"stub":{{"type":"snailfish.change.v2","hash":"{d}"}}}}"#);
        let p = parse_repair_start(body(&stub).as_bytes(), 8).unwrap();
        assert!(matches!(p.entries[0], (2, RepairItem::Stub(_))));
        assert!(parse_repair_start(body("").as_bytes(), 8).is_err());
        assert!(parse_repair_start(body(r#"{"position":2}"#).as_bytes(), 8).is_err());
        let upper = format!(
            r#"{{"session":"{}","tip":{{"position":1,"digest":"{d}"}}}}"#,
            "AB".repeat(16)
        );
        assert!(parse_repair_finish(upper.as_bytes()).is_err());
        let short = format!(
            r#"{{"session":"{}","tip":{{"position":1,"digest":"{d}"}}}}"#,
            "ab".repeat(15)
        );
        assert!(parse_repair_finish(short.as_bytes()).is_err());
    }

    proptest! {
        /// The body readers never panic on any bytes.
        #[test]
        fn readers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = parse_status(&bytes);
            let _ = parse_status_response(&bytes);
            let _ = parse_repair_start(&bytes, 8);
            let _ = parse_repair_chunk(&bytes, 8);
            let _ = parse_repair_finish(&bytes);
            let _ = parse_repair_started(&bytes);
            let _ = parse_repair_next(&bytes);
            let _ = parse_repair_finished(&bytes);
            let _ = parse_append(&bytes, 8);
            let _ = parse_genesis(&bytes);
            let _ = parse_fetch(&bytes);
            let _ = parse_append_response(&bytes);
            let _ = parse_info(&bytes);
            let _ = parse_error(&bytes);
        }
    }
}

// No Kani harness: every function here runs serde_json on a byte slice, and
// CBMC cannot finish a symbolic input through it (see `envelope.rs`). The
// fuzz target `wire` and the property tests cover the readers.
