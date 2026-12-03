//! The writer form of record payloads (`PROTOCOL.md` section 3): the fields
//! in the order of the section 6 tables, with no whitespace.
//!
//! A reader must not depend on this form. The vector test
//! `writer_gives_go_payload_bytes` checks it against the Go payloads.

use crate::composite::SigBytes;
use crate::encoding::{Hash32, encode_b64, encode_id};
use crate::records::{Author, Device, KeySet, Keys, Position};

fn author_text(a: &Author) -> String {
    match a {
        Author::Device(id) => encode_id("d_", id),
        Author::Recovery(id) => encode_id("r_", id),
    }
}

fn string(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_default()
}

fn position(p: &Position) -> String {
    format!(
        r#"{{"position":{},"digest":"{}"}}"#,
        p.position,
        encode_b64(&p.digest)
    )
}

fn keys(k: &Keys) -> String {
    format!(
        r#""sign":"{}","seal":"{}""#,
        encode_b64(&k.sign[..]),
        encode_b64(&k.seal[..])
    )
}

/// The writer form of a keys object (`PROTOCOL.md` 6.1).
#[must_use]
pub fn keys_object(k: &Keys) -> String {
    format!("{{{}}}", keys(k))
}

/// The writer form of a device object (`PROTOCOL.md` 6.1).
#[must_use]
pub fn device(d: &Device) -> String {
    format!(
        r#"{{"id":"{}",{},"name":{},"level":{}}}"#,
        encode_id("d_", &d.id),
        keys(&d.keys),
        string(&d.name),
        d.level
    )
}

fn key_sets(sets: &[KeySet]) -> String {
    let items: Vec<String> = sets
        .iter()
        .map(|k| {
            let epochs: Vec<String> = k.epochs.iter().map(u64::to_string).collect();
            format!(
                r#"{{"to":"{}","epochs":[{}],"sealed":"{}"}}"#,
                author_text(&k.to),
                epochs.join(","),
                encode_b64(&k.sealed)
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

fn common(log: &[u8; 16], author: &Author, base: &Position) -> String {
    format!(
        r#""log":"{}","author":"{}","base":{}"#,
        encode_id("l_", log),
        author_text(author),
        position(base)
    )
}

/// The fields of a genesis record after the common fields.
pub struct Genesis<'a> {
    /// The app ID.
    pub app: &'a str,
    /// The recovery public keys.
    pub recovery: &'a Keys,
    /// The first space write level.
    pub level: u64,
    /// The first device.
    pub device: &'a Device,
    /// The epoch 1 key commitment.
    pub commitment: &'a Hash32,
    /// The key sets to the device and to the recovery ID, sorted by ID.
    pub keys: &'a [KeySet],
}

/// A `snailfish.genesis.v2` payload. The author is the recovery ID and the
/// base is position 0 with `digest(0)`.
#[must_use]
pub fn genesis(log: &[u8; 16], author: &Author, base: &Position, g: &Genesis<'_>) -> Vec<u8> {
    format!(
        r#"{{{},"app":{},"recovery":{{{}}},"level":{},"device":{},"epoch":1,"commitment":"{}","keys":{}}}"#,
        common(log, author, base),
        string(g.app),
        keys(g.recovery),
        g.level,
        device(g.device),
        encode_b64(g.commitment),
        key_sets(g.keys)
    )
    .into_bytes()
}

/// A `snailfish.grant.v2` payload.
#[must_use]
pub fn grant(
    log: &[u8; 16],
    author: &Author,
    base: &Position,
    new_device: &Device,
    key_set: &KeySet,
) -> Vec<u8> {
    format!(
        r#"{{{},"device":{},"keys":{}}}"#,
        common(log, author, base),
        device(new_device),
        key_sets(std::slice::from_ref(key_set))
    )
    .into_bytes()
}

fn id_list(ids: &[Hash32]) -> String {
    let items: Vec<String> = ids
        .iter()
        .map(|id| format!(r#""{}""#, encode_id("d_", id)))
        .collect();
    format!("[{}]", items.join(","))
}

/// The fields of an epoch record after the common fields.
pub struct Epoch<'a> {
    /// The new epoch.
    pub epoch: u64,
    /// The removed devices, sorted by ID.
    pub removed: &'a [Hash32],
    /// The devices that stay, sorted by ID.
    pub stay: &'a [Hash32],
    /// The key commitment of the new epoch.
    pub commitment: &'a Hash32,
    /// One key set to each device in `stay` and one to the current recovery
    /// ID, sorted by ID.
    pub keys: &'a [KeySet],
}

/// A `snailfish.epoch.v2` payload.
#[must_use]
pub fn epoch(log: &[u8; 16], author: &Author, base: &Position, e: &Epoch<'_>) -> Vec<u8> {
    format!(
        r#"{{{},"epoch":{},"removed":{},"stay":{},"commitment":"{}","keys":{}}}"#,
        common(log, author, base),
        e.epoch,
        id_list(e.removed),
        id_list(e.stay),
        encode_b64(e.commitment),
        key_sets(e.keys)
    )
    .into_bytes()
}

/// A `snailfish.recovery.v2` payload. `author` is the current recovery ID.
#[must_use]
pub fn recovery(
    log: &[u8; 16],
    author: &Author,
    base: &Position,
    new_keys: &Keys,
    proof: &SigBytes,
    key_set: &KeySet,
) -> Vec<u8> {
    format!(
        r#"{{{},"recovery":{{{}}},"proof":"{}","keys":{}}}"#,
        common(log, author, base),
        keys(new_keys),
        encode_b64(proof),
        key_sets(std::slice::from_ref(key_set))
    )
    .into_bytes()
}

/// A `snailfish.device.v2` or `snailfish.level.v2` payload: the common
/// fields and `level`.
#[must_use]
pub fn level(log: &[u8; 16], author: &Hash32, base: &Position, level: u64) -> Vec<u8> {
    format!(
        r#"{{{},"level":{}}}"#,
        common(log, &Author::Device(*author), base),
        level
    )
    .into_bytes()
}

/// A `snailfish.change.v2` payload.
#[must_use]
pub fn change(
    log: &[u8; 16],
    author: &Hash32,
    base: &Position,
    epoch: u64,
    change_id: &[u8; 16],
    ciphertext: &[u8],
) -> Vec<u8> {
    format!(
        r#"{{{},"epoch":{},"change_id":"{}","ciphertext":"{}"}}"#,
        common(log, &Author::Device(*author), base),
        epoch,
        encode_id("c_", change_id),
        encode_b64(ciphertext)
    )
    .into_bytes()
}

/// A `snailfish.snapshot.v2` payload (`PROTOCOL.md` 6.2, [CMP-3]).
#[must_use]
pub fn snapshot(
    log: &[u8; 16],
    author: &Hash32,
    base: &Position,
    epoch: u64,
    state: &Position,
    ciphertext: &[u8],
) -> Vec<u8> {
    format!(
        r#"{{{},"epoch":{},"state":{},"ciphertext":"{}"}}"#,
        common(log, &Author::Device(*author), base),
        epoch,
        position(state),
        encode_b64(ciphertext)
    )
    .into_bytes()
}

/// A `snailfish.accept.v2` payload (`PROTOCOL.md` 6.2, [CMP-5]).
#[must_use]
pub fn accept(
    log: &[u8; 16],
    author: &Hash32,
    base: &Position,
    snapshot_position: u64,
    snapshot_hash: &Hash32,
    applied: &Position,
) -> Vec<u8> {
    format!(
        r#"{{{},"snapshot":{{"position":{},"hash":"{}"}},"applied":{}}}"#,
        common(log, &Author::Device(*author), base),
        snapshot_position,
        encode_b64(snapshot_hash),
        position(applied)
    )
    .into_bytes()
}

/// A `snailfish.checkpoint.v2` statement (`PROTOCOL.md` 6.3, [ENR-8]).
#[must_use]
pub fn checkpoint(log: &[u8; 16], author: &Hash32, at: &Position) -> Vec<u8> {
    format!(
        r#"{{"log":"{}","author":"{}","position":{},"digest":"{}"}}"#,
        encode_id("l_", log),
        encode_id("d_", author),
        at.position,
        encode_b64(&at.digest)
    )
    .into_bytes()
}

/// A `snailfish.delete.v2` statement (`PROTOCOL.md` 6.3 and 10.12, [LOG-13]).
#[must_use]
pub fn delete(log: &[u8; 16], author: &Author, head: &Position, expires: u64) -> Vec<u8> {
    format!(
        r#"{{"log":"{}","author":"{}","head":{},"expires":{expires}}}"#,
        encode_id("l_", log),
        author_text(author),
        position(head)
    )
    .into_bytes()
}

/// A `snailfish.confirm.v2` statement (`PROTOCOL.md` 6.3 and 11.2, [ENR-7]).
#[must_use]
pub fn confirm(
    session: &[u8; 16],
    trusted: &Hash32,
    new_device: &Device,
    trusted_nonce: &[u8; 32],
    new_nonce: &[u8; 32],
) -> Vec<u8> {
    format!(
        r#"{{"session":"{}","trusted":"{}","device":{},"trusted_nonce":"{}","new_nonce":"{}"}}"#,
        encode_id("e_", session),
        encode_id("d_", trusted),
        device(new_device),
        encode_b64(trusted_nonce),
        encode_b64(new_nonce)
    )
    .into_bytes()
}

// No Kani harness: each function formats strings and base64, which CBMC
// cannot finish with symbolic lengths. The vector test and the parser
// round trip below cover the writers.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{Body, Statement, parse_payload, parse_statement};
    use proptest::prelude::*;

    proptest! {
        /// A written change parses back to the same fields.
        #[test]
        fn change_round_trip(
            log in any::<[u8; 16]>(),
            author in any::<[u8; 32]>(),
            pos in 1u64..(1 << 53),
            digest in any::<[u8; 32]>(),
            epoch in 1u64..(1 << 53),
            cid in any::<[u8; 16]>(),
            ct in proptest::collection::vec(any::<u8>(), 40..80),
        ) {
            let base = Position { position: pos, digest };
            let p = change(&log, &author, &base, epoch, &cid, &ct);
            let r = parse_payload("snailfish.change.v2", &p).unwrap();
            prop_assert_eq!(r.log, log);
            prop_assert_eq!(r.author, Author::Device(author));
            prop_assert_eq!(r.base, base);
            prop_assert_eq!(r.body, Body::Change { epoch, change_id: cid, ciphertext: ct });
        }

        /// [CMP-3] [CMP-5]: a written snapshot and accept record parse back
        /// to the same fields.
        #[test]
        fn snapshot_and_accept_round_trip(
            log in any::<[u8; 16]>(),
            author in any::<[u8; 32]>(),
            pos in 1u64..(1 << 53),
            digest in any::<[u8; 32]>(),
            epoch in 1u64..(1 << 53),
            sp in 1u64..(1 << 53),
            hash in any::<[u8; 32]>(),
            ct in proptest::collection::vec(any::<u8>(), 40..80),
        ) {
            let base = Position { position: pos, digest };
            let state = Position { position: sp, digest: hash };
            let p = snapshot(&log, &author, &base, epoch, &state, &ct);
            let r = parse_payload("snailfish.snapshot.v2", &p).unwrap();
            prop_assert_eq!((r.log, r.author, r.base), (log, Author::Device(author), base));
            prop_assert_eq!(r.body, Body::Snapshot { epoch, state, ciphertext: ct });
            let p = accept(&log, &author, &base, sp, &hash, &state);
            let r = parse_payload("snailfish.accept.v2", &p).unwrap();
            prop_assert_eq!(r.body, Body::Accept { snapshot_position: sp, snapshot_hash: hash, applied: state });
        }

        /// [ENR-8]: a written checkpoint parses back to the same fields.
        #[test]
        fn checkpoint_round_trip(
            log in any::<[u8; 16]>(),
            author in any::<[u8; 32]>(),
            pos in 1u64..(1 << 53),
            digest in any::<[u8; 32]>(),
        ) {
            let at = Position { position: pos, digest };
            let p = checkpoint(&log, &author, &at);
            prop_assert_eq!(
                parse_statement("snailfish.checkpoint.v2", &p).unwrap(),
                Statement::Checkpoint { log, author, at }
            );
        }

        /// [LOG-13]: a written deletion parses back to the same fields, for a
        /// device author and a recovery author.
        #[test]
        fn delete_round_trip(
            log in any::<[u8; 16]>(),
            id in any::<[u8; 32]>(),
            recovery: bool,
            pos in 0u64..(1 << 53),
            digest in any::<[u8; 32]>(),
            expires in 0u64..(1 << 53),
        ) {
            let author = if recovery { Author::Recovery(id) } else { Author::Device(id) };
            let head = Position { position: pos, digest };
            let p = delete(&log, &author, &head, expires);
            prop_assert_eq!(
                parse_statement("snailfish.delete.v2", &p).unwrap(),
                Statement::Delete { log, author, head, expires }
            );
        }

        /// [ENR-7]: a written confirmation parses back to the same fields,
        /// and a confirmation with an `author` field is refused (6.3).
        #[test]
        fn confirm_round_trip(
            session in any::<[u8; 16]>(),
            trusted in any::<[u8; 32]>(),
            seed in any::<[u8; 32]>(),
            tn in any::<[u8; 32]>(),
            nn in any::<[u8; 32]>(),
        ) {
            let sign = Box::new(crate::composite::SecretKey::from_seeds(&seed, &seed).public());
            let seal = Box::new(crate::keys::seal_public(&seed));
            let d = Device { id: crate::keys::device_id(&sign, &seal), keys: Keys { sign, seal }, name: "Phone".into(), level: 2 };
            let p = confirm(&session, &trusted, &d, &tn, &nn);
            prop_assert_eq!(
                parse_statement("snailfish.confirm.v2", &p).unwrap(),
                Statement::Confirm { session, trusted, device: d, trusted_nonce: tn, new_nonce: nn }
            );
            let text = String::from_utf8(p).unwrap();
            let with_author = text.replacen('{', r#"{"author":"d_00","#, 1);
            prop_assert!(parse_statement("snailfish.confirm.v2", with_author.as_bytes()).is_err());
        }
    }
}
