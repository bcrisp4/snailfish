//! The space-state check of `space` against the Go log in
//! `vectors/protocol.json` (`PROTOCOL.md` 10.5 and 10.6, [LOG-1], [LOG-6],
//! [LOG-8], [WIR-6]).
#![cfg(test)]

use std::path::PathBuf;

use serde_json::Value;
use snailfish_protocol::composite::SecretKey;
use snailfish_protocol::encoding::decode_id;
use snailfish_protocol::envelope::Envelope;
use snailfish_protocol::space::{
    Accepted, Levels, MemorySpace, Mode, Refusal, SpaceView, Verdict, check_append,
    check_append_at, check_genesis,
};

fn vectors() -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/protocol.json");
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

fn env(v: &Value, n: usize) -> Envelope {
    Envelope::parse(
        v["log"]["entries"][n.checked_sub(1).unwrap()]["envelope"]
            .as_str()
            .unwrap()
            .as_bytes(),
    )
    .unwrap()
}

fn device(v: &Value, name: &str) -> ([u8; 32], SecretKey) {
    let d = v["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == name)
        .unwrap();
    let id = decode_id::<32>(d["id"].as_str().unwrap(), "d_").unwrap();
    let seed: [u8; 64] = hex::decode(d["sign_seed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    (id, SecretKey::from_bytes(&seed))
}

fn digest(v: &Value, n: usize) -> [u8; 32] {
    hex::decode(
        v["log"]["entries"][n.checked_sub(1).unwrap()]["digest"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap()
}

fn relay(signer: [u8; 32]) -> Mode {
    Mode::Relay {
        signer,
        max_change_bytes: 65536,
        max_snapshot_bytes: 16_777_216,
        hold: false,
    }
}

fn stored(v: Verdict) -> Accepted {
    match v {
        Verdict::Store(a) => *a,
        other => panic!("expected Store, got {other:?}"),
    }
}

/// The genesis record, the grant to B and the change by A: positions 1 to 3
/// of the Go log.
fn setup(v: &Value) -> MemorySpace {
    let log = decode_id::<16>(v["log"]["log_id"].as_str().unwrap(), "l_").unwrap();
    let (a, _) = device(v, "A");
    let mut s = MemorySpace::new(log);
    let g = check_genesis(&env(v, 1), &log, Some(&a)).unwrap();
    assert_eq!(g.digest, digest(v, 1));
    s.apply(&g);
    for n in [2, 3] {
        let acc = stored(check_append(&s, &env(v, n), relay(a)));
        assert_eq!(
            (acc.position, acc.digest),
            (u64::try_from(n).unwrap(), digest(v, n))
        );
        s.apply(&acc);
    }
    s
}

#[test]
fn go_log_gives_the_same_positions_and_digests() {
    let v = vectors();
    let s = setup(&v);
    let (b, _) = device(&v, "B");
    assert!(s.state.devices.contains_key(&b), "the grant makes B active");
}

/// [WIR-6]: an exact retry is Known, the same `change_id` with another
/// signature is a Conflict, and both name position 3. The relay checks this
/// before the base and the author (10.6 step 2).
#[test]
fn known_and_conflict_name_the_original_position() {
    let v = vectors();
    let s = setup(&v);
    let (a, ka) = device(&v, "A");
    let (c, _) = device(&v, "C");
    let e3 = env(&v, 3);
    assert_eq!(check_append(&s, &e3, relay(a)), Verdict::Known(3));
    assert_eq!(check_append(&s, &e3, relay(c)), Verdict::Known(3));
    // Ed25519 is deterministic, so another signature needs other bytes: a
    // payload with extra whitespace has the same change_id.
    let mut payload = e3.payload.clone();
    payload.push(b' ');
    let other = Envelope {
        sig: Box::new(ka.sign_record(&e3.payload_type, &payload).unwrap()),
        payload,
        payload_type: e3.payload_type.clone(),
    };
    assert_eq!(check_append(&s, &other, relay(a)), Verdict::Conflict(3));
    // The engine treats a second copy of a `change_id` in a fetched log as a relay fault.
    assert_eq!(
        check_append(&s, &e3, Mode::Verify),
        Verdict::Refused(Refusal::DuplicateChange)
    );
}

/// [LOG-8]: the grant to C at position 8 has a base at position 7, so it is
/// refused on a log with head 3. C is not active, so a record by C is refused.
#[test]
fn refusals_follow_the_protocol_order() {
    let v = vectors();
    let s = setup(&v);
    let (a, _) = device(&v, "A");
    let (b, _) = device(&v, "B");
    // Position 10 is a change by B in epoch 2 with a base at 9.
    let e10 = env(&v, 10);
    assert_eq!(
        check_append(&s, &e10, relay(a)),
        Verdict::Refused(Refusal::NotAuthor)
    );
    assert_eq!(
        check_append(&s, &e10, relay(b)),
        Verdict::Refused(Refusal::BadBase)
    );
    // [CMP-3] The snapshot of the Go log (state 3) is valid at position 4.
    assert!(matches!(
        check_append(&s, &env(&v, 4), relay(b)),
        Verdict::Store(a) if a.position == 4
    ));
    // A grant of B again, with its original base 1 before the grant at 2
    // ([LOG-7] comes before the active-device check of the grant).
    assert_eq!(
        check_append(&s, &env(&v, 2), relay(a)),
        Verdict::Refused(Refusal::StaleBase)
    );
    // The genesis record after position 1 has base 0.
    assert!(matches!(
        check_append(&s, &env(&v, 1), relay(a)),
        Verdict::Refused(_)
    ));
    // A too large change.
    let small = Mode::Relay {
        signer: a,
        max_change_bytes: 10,
        max_snapshot_bytes: 16_777_216,
        hold: false,
    };
    let mut s2 = s.clone();
    s2.changes.clear();
    assert_eq!(
        check_append(&s2, &env(&v, 3), small),
        Verdict::Refused(Refusal::TooLarge)
    );
    // A flipped signature bit.
    let mut bad = env(&v, 3);
    bad.sig[0] ^= 1;
    assert!(matches!(
        check_append(&s2, &bad, relay(a)),
        Verdict::Refused(Refusal::InvalidRecord(_))
    ));
}

#[test]
fn genesis_check_refuses_other_logs_signers_and_types() {
    let v = vectors();
    let log = decode_id::<16>(v["log"]["log_id"].as_str().unwrap(), "l_").unwrap();
    let (b, _) = device(&v, "B");
    let g = env(&v, 1);
    assert!(check_genesis(&g, &log, None).is_ok());
    assert_eq!(check_genesis(&g, &log, Some(&b)), Err(Refusal::NotAuthor));
    assert!(check_genesis(&g, &[0; 16], None).is_err());
    assert!(check_genesis(&env(&v, 2), &log, None).is_err());
    let mut bad = g;
    bad.sig[5] ^= 1;
    assert!(check_genesis(&bad, &log, None).is_err());
}

/// The writer gives the exact Go payload bytes of the genesis record, the
/// grant and the change (`PROTOCOL.md` section 3 writer form).
#[test]
fn writer_gives_go_payload_bytes() {
    use snailfish_protocol::records::{Body, parse_payload};
    use snailfish_protocol::write;
    let v = vectors();
    for n in [1, 2, 3, 4, 5, 6, 7, 9, 10, 11] {
        let e = env(&v, n);
        let r = parse_payload(&e.payload_type, &e.payload).unwrap();
        let out = match &r.body {
            Body::Genesis {
                app,
                recovery,
                level,
                device,
                commitment,
                keys,
                ..
            } => write::genesis(
                &r.log,
                &r.author,
                &r.base,
                &write::Genesis {
                    app,
                    recovery,
                    level: *level,
                    device,
                    commitment,
                    keys,
                },
            ),
            Body::Grant { device, keys } => {
                write::grant(&r.log, &r.author, &r.base, device, &keys[0])
            }
            Body::Epoch {
                epoch,
                removed,
                stay,
                commitment,
                keys,
            } => write::epoch(
                &r.log,
                &r.author,
                &r.base,
                &write::Epoch {
                    epoch: *epoch,
                    removed,
                    stay,
                    commitment,
                    keys,
                },
            ),
            Body::Recovery {
                recovery,
                proof,
                keys,
            } => write::recovery(&r.log, &r.author, &r.base, recovery, proof, &keys[0]),
            Body::Device { level } | Body::Level { level } => {
                write::level(&r.log, r.author.id(), &r.base, *level)
            }
            Body::Change {
                epoch,
                change_id,
                ciphertext,
            } => write::change(
                &r.log,
                r.author.id(),
                &r.base,
                *epoch,
                change_id,
                ciphertext,
            ),
            Body::Snapshot {
                epoch,
                state,
                ciphertext,
            } => write::snapshot(&r.log, r.author.id(), &r.base, *epoch, state, ciphertext),
            Body::Accept {
                snapshot_position,
                snapshot_hash,
                applied,
            } => write::accept(
                &r.log,
                r.author.id(),
                &r.base,
                *snapshot_position,
                snapshot_hash,
                applied,
            ),
        };
        assert_eq!(
            String::from_utf8(out).unwrap(),
            String::from_utf8(e.payload).unwrap(),
            "entry {n}"
        );
    }
}

/// The genesis record of the Go log, rewritten with write level `level` and
/// signed by recovery key R1.
fn genesis_at_level(v: &Value, level: u64) -> Envelope {
    genesis_with(v, level, None)
}

/// The genesis record of the Go log at write level 2, with the first device
/// at `device_level`, signed by recovery key R1.
fn genesis_with_device_level(v: &Value, device_level: u64) -> Envelope {
    genesis_with(v, 2, Some(device_level))
}

fn genesis_with(v: &Value, level: u64, device_level: Option<u64>) -> Envelope {
    use snailfish_protocol::records::{Body, parse_payload};
    use snailfish_protocol::write;
    let e = env(v, 1);
    let r = parse_payload(&e.payload_type, &e.payload).unwrap();
    let Body::Genesis {
        app,
        recovery,
        device,
        commitment,
        keys,
        ..
    } = &r.body
    else {
        panic!("entry 1 is a genesis record");
    };
    let mut device = device.clone();
    if let Some(l) = device_level {
        device.level = l;
    }
    let payload = write::genesis(
        &r.log,
        &r.author,
        &r.base,
        &write::Genesis {
            app,
            recovery,
            level,
            device: &device,
            commitment,
            keys,
        },
    );
    let seed: [u8; 64] = hex::decode(v["recovery"][0]["sign_seed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let sig = SecretKey::from_bytes(&seed)
        .sign_record(&e.payload_type, &payload)
        .unwrap();
    Envelope {
        payload_type: e.payload_type,
        payload,
        sig: Box::new(sig),
    }
}

/// A grant of device B with device level `level`, by A, on top of `head`.
fn grant_b(v: &Value, level: u64, head: (u64, [u8; 32])) -> Envelope {
    use snailfish_protocol::records::{Author, Body, Position, parse_payload};
    use snailfish_protocol::write;
    let e = env(v, 2);
    let r = parse_payload(&e.payload_type, &e.payload).unwrap();
    let (a, ka) = device(v, "A");
    let Body::Grant { device: dev, keys } = &r.body else {
        panic!("entry 2 is a grant record");
    };
    let mut new_device = dev.clone();
    new_device.level = level;
    let payload = write::grant(
        &r.log,
        &Author::Device(a),
        &Position {
            position: head.0,
            digest: head.1,
        },
        &new_device,
        &keys[0],
    );
    let sig = ka.sign_record(&e.payload_type, &payload).unwrap();
    Envelope {
        payload_type: e.payload_type,
        payload,
        sig: Box::new(sig),
    }
}

/// [VER-7] The write level of the space comes from the genesis record. A
/// grant of a device below that level is refused, and a device at the level
/// is accepted. Without this, a relay would let a device that cannot read the
/// future record formats join the space.
#[test]
fn grant_below_the_genesis_write_level_is_refused() {
    let v = vectors();
    let log = decode_id::<16>(v["log"]["log_id"].as_str().unwrap(), "l_").unwrap();
    let (a, _) = device(&v, "A");
    let mut s = MemorySpace::new(log);
    let g = check_genesis(&genesis_at_level(&v, 2), &log, Some(&a)).unwrap();
    s.apply(&g);
    assert_eq!(s.state.level, 2);
    let head = (1, g.digest);
    // A device of release 0.2 states level 1.
    match check_append(&s, &grant_b(&v, 1, head), relay(a)) {
        Verdict::Refused(Refusal::InvalidRecord(why)) => assert!(why.contains("write level")),
        other => panic!("expected invalid_record, got {other:?}"),
    }
    stored(check_append(&s, &grant_b(&v, 2, head), relay(a)));
    // A verifier that knows only level 2 cannot judge a record at write
    // level 3 ([VER-9]). D5: a synthetic level 3 with the types of level 2.
    let three = Levels {
        min: 2,
        max: 3,
        retired: &[],
    };
    let mut s3 = MemorySpace::new(log);
    s3.apply(&g);
    s3.state.level = 3;
    stored(check_append_at(
        &s3,
        &grant_b(&v, 3, head),
        relay(a),
        &three,
    ));
    assert_eq!(
        check_append(&s3, &grant_b(&v, 3, head), relay(a)),
        Verdict::Refused(Refusal::Unsupported)
    );
}

/// `PROTOCOL.md` 6.2 and 10.5, [VER-6]: a genesis record must name level 2,
/// the only level of this crate. Without this, a relay of release 0.3 would
/// store a space at level 1, the Ed25519 formats of release 0.2, or at a
/// level whose record set it does not know.
#[test]
fn genesis_outside_level_2_is_refused() {
    let v = vectors();
    let log = decode_id::<16>(v["log"]["log_id"].as_str().unwrap(), "l_").unwrap();
    let (a, _) = device(&v, "A");
    assert!(check_genesis(&genesis_at_level(&v, 2), &log, Some(&a)).is_ok());
    for level in [1, 3, 65535] {
        match check_genesis(&genesis_at_level(&v, level), &log, Some(&a)) {
            Err(Refusal::InvalidRecord(why)) => assert!(why.contains("level"), "{why}"),
            other => panic!("level {level}: expected invalid_record, got {other:?}"),
        }
    }
    // A first device of release 0.2 states level 1.
    match check_genesis(&genesis_with_device_level(&v, 1), &log, Some(&a)) {
        Err(Refusal::InvalidRecord(why)) => assert!(why.contains("device level"), "{why}"),
        other => panic!("device level 1: expected invalid_record, got {other:?}"),
    }
}

/// [DLV-5] A change of exactly `max_change_bytes` is stored. One byte more is
/// `too_large`. Without this, a relay would refuse changes at the limit that
/// the engine is allowed to send, or store changes above it.
#[test]
fn change_size_limit_is_inclusive() {
    use snailfish_protocol::records::Position;
    use snailfish_protocol::write;
    let v = vectors();
    let space = setup(&v);
    let (a, ka) = device(&v, "A");
    let payload = write::change(
        &space.log_id,
        &a,
        &Position {
            position: 3,
            digest: digest(&v, 3),
        },
        1,
        &[0x77; 16],
        &[9; 100],
    );
    let ty = "snailfish.change.v2";
    let env = Envelope {
        payload_type: ty.to_owned(),
        sig: Box::new(ka.sign_record(ty, &payload).unwrap()),
        payload,
    };
    let at = |max| Mode::Relay {
        signer: a,
        max_change_bytes: max,
        max_snapshot_bytes: 16_777_216,
        hold: false,
    };
    stored(check_append(&space, &env, at(env.payload.len())));
    assert_eq!(
        check_append(&space, &env, at(env.payload.len() - 1)),
        Verdict::Refused(Refusal::TooLarge)
    );
}

/// [LOG-7] `specs/spacelog/test.qnt::concurrentGrantsTest`: the log holds the
/// genesis record (1), the grant to B (2) and a change by A (3). A grant with
/// its base before the grant at 2 is `stale_base`, for the relay and for the
/// engine. A base at 2 or 3 passes the rule: the change at 3 does not matter,
/// and the grant then fails only because B is active. Without the rule, two
/// devices could append two security records on the same space state.
#[test]
fn security_base_rule_refuses_a_grant_before_the_last_grant() {
    let v = vectors();
    let s = setup(&v);
    let (a, _) = device(&v, "A");
    let stale = grant_b(&v, 1, (1, digest(&v, 1)));
    assert_eq!(
        check_append(&s, &stale, relay(a)),
        Verdict::Refused(Refusal::StaleBase)
    );
    assert_eq!(
        check_append(&s, &stale, Mode::Verify),
        Verdict::Refused(Refusal::StaleBase)
    );
    for n in [2, 3] {
        let g = grant_b(&v, 1, (n, digest(&v, usize::try_from(n).unwrap())));
        match check_append(&s, &g, relay(a)) {
            Verdict::Refused(Refusal::InvalidRecord(why)) => {
                assert!(why.contains("already active"), "{n}");
            }
            other => panic!("base {n}: expected invalid_record, got {other:?}"),
        }
    }
}

/// [LOG-14]: during a restore hold, the relay refuses a new change with
/// `on_hold`, still answers `known` for a stored change, and checks a
/// security record as usual. The engine (`Mode::Verify`) has no hold.
#[test]
fn hold_refuses_changes_but_not_security_records() {
    let v = vectors();
    let log = decode_id::<16>(v["log"]["log_id"].as_str().unwrap(), "l_").unwrap();
    let (a, _) = device(&v, "A");
    let hold = Mode::Relay {
        signer: a,
        max_change_bytes: 65536,
        max_snapshot_bytes: 16_777_216,
        hold: true,
    };
    let mut g = MemorySpace::new(log);
    g.apply(&check_genesis(&env(&v, 1), &log, Some(&a)).unwrap());
    // The grant to B at position 2 is a security record.
    let acc = stored(check_append(&g, &env(&v, 2), hold));
    g.apply(&acc);
    // The change by A at position 3 is not.
    assert_eq!(
        check_append(&g, &env(&v, 3), hold),
        Verdict::Refused(Refusal::OnHold)
    );
    let s = setup(&v);
    assert_eq!(check_append(&s, &env(&v, 3), hold), Verdict::Known(3));
}

/// The seeds of a recovery key of `protocol.json`.
fn recovery(v: &Value, name: &str) -> ([u8; 32], SecretKey) {
    let r = v["recovery"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap();
    let id = decode_id::<32>(r["id"].as_str().unwrap(), "r_").unwrap();
    let seed: [u8; 64] = hex::decode(r["sign_seed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    (id, SecretKey::from_bytes(&seed))
}

/// The grant of B at position 2, signed again by the key `key` as the
/// recovery ID `rid`, with its base at the genesis record.
fn recovery_grant_b(v: &Value, rid: [u8; 32], key: &SecretKey) -> Envelope {
    use snailfish_protocol::records::{Author, Body, Position, parse_payload};
    use snailfish_protocol::write;
    let e = env(v, 2);
    let r = parse_payload(&e.payload_type, &e.payload).unwrap();
    let Body::Grant { device: dev, keys } = &r.body else {
        panic!("entry 2 is a grant record");
    };
    let payload = write::grant(
        &r.log,
        &Author::Recovery(rid),
        &Position {
            position: 1,
            digest: digest(v, 1),
        },
        dev,
        &keys[0],
    );
    Envelope {
        sig: Box::new(key.sign_record(&e.payload_type, &payload).unwrap()),
        payload_type: e.payload_type,
        payload,
    }
}

/// M4 decision 1 ([LOG-8], `PROTOCOL.md` 10.6 steps 6 to 8): the current
/// recovery key signs a grant, and any active device sends it. The relay
/// and the engine store it and make B active. A grant by another recovery
/// key is `not_active`, and a grant whose signature is not by the named
/// recovery key is `invalid_record`.
#[test]
fn current_recovery_key_signs_a_grant() {
    let v = vectors();
    let log = decode_id::<16>(v["log"]["log_id"].as_str().unwrap(), "l_").unwrap();
    let (a, _) = device(&v, "A");
    let (b, _) = device(&v, "B");
    let (r1, k1) = recovery(&v, "R1");
    let (r2, k2) = recovery(&v, "R2");
    let mut g = MemorySpace::new(log);
    g.apply(&check_genesis(&env(&v, 1), &log, Some(&a)).unwrap());
    let grant = recovery_grant_b(&v, r1, &k1);
    for mode in [relay(a), Mode::Verify] {
        let acc = stored(check_append(&g, &grant, mode));
        assert_eq!(acc.new_device.map(|(id, _)| id), Some(b));
    }
    assert_eq!(
        check_append(&g, &recovery_grant_b(&v, r2, &k2), relay(a)),
        Verdict::Refused(Refusal::NotActive)
    );
    assert!(matches!(
        check_append(&g, &recovery_grant_b(&v, r1, &k2), Mode::Verify),
        Verdict::Refused(Refusal::InvalidRecord(_))
    ));
}

/// [LOG-12], `PROTOCOL.md` 10.9: a repair chain reads the recovery key of
/// the log through the overlay, so a staged grant by the current recovery
/// key passes the chain check.
#[test]
fn overlay_reads_the_recovery_key_of_the_log() {
    let v = vectors();
    let log = decode_id::<16>(v["log"]["log_id"].as_str().unwrap(), "l_").unwrap();
    let (a, _) = device(&v, "A");
    let (r1, k1) = recovery(&v, "R1");
    let (r2, _) = recovery(&v, "R2");
    let mut g = MemorySpace::new(log);
    g.apply(&check_genesis(&env(&v, 1), &log, Some(&a)).unwrap());
    let overlay = snailfish_protocol::space::Overlay::new(&g);
    assert_eq!(
        SpaceView::recovery_key(&overlay, &r1),
        Some(Box::new(k1.public()))
    );
    assert_eq!(SpaceView::recovery_key(&overlay, &r2), None);
    let grant = recovery_grant_b(&v, r1, &k1);
    assert!(matches!(
        check_append(&overlay, &grant, Mode::Verify),
        Verdict::Store(_)
    ));
}

/// [CMP-5] PROTOCOL.md 14.4: an accept names the snapshot by position and
/// record hash, and its applied position is an entry at or before its base.
/// The Go log has the snapshot of B at 4. An accept by A with base 4 and
/// applied position 4 is stored. A wrong snapshot hash and an applied
/// position after the base are refused. Without this, a relay would count an
/// accept of another snapshot, or of state that the device never applied.
#[test]
fn accept_names_the_snapshot_and_an_applied_entry_up_to_its_base() {
    use snailfish_protocol::records::Position;
    use snailfish_protocol::write;
    let v = vectors();
    let mut s = setup(&v);
    let (a, ka) = device(&v, "A");
    let (b, _) = device(&v, "B");
    let snap = stored(check_append(&s, &env(&v, 4), relay(b)));
    s.apply(&snap);
    let base = Position {
        position: 4,
        digest: snap.digest,
    };
    let accept = |hash: &[u8; 32], applied: &Position| {
        let ty = "snailfish.accept.v2";
        let payload = write::accept(&s.log_id, &a, &base, 4, hash, applied);
        Envelope {
            payload_type: ty.to_owned(),
            sig: Box::new(ka.sign_record(ty, &payload).unwrap()),
            payload,
        }
    };
    stored(check_append(
        &s,
        &accept(&snap.record_hash, &base),
        relay(a),
    ));
    let mut wrong = snap.record_hash;
    wrong[0] ^= 1;
    match check_append(&s, &accept(&wrong, &base), relay(a)) {
        Verdict::Refused(Refusal::InvalidRecord(why)) => assert!(why.contains("no snapshot")),
        other => panic!("expected invalid_record, got {other:?}"),
    }
    let after = Position {
        position: 5,
        digest: snap.digest,
    };
    match check_append(&s, &accept(&snap.record_hash, &after), relay(a)) {
        Verdict::Refused(Refusal::InvalidRecord(why)) => assert!(why.contains("applied position")),
        other => panic!("expected invalid_record, got {other:?}"),
    }
}
