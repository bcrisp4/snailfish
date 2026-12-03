//! Fuzz the composite public key parser with arbitrary bytes (`PROTOCOL.md`
//! 7.4 steps 1 and 2).
#![no_main]

use libfuzzer_sys::fuzz_target;
use snailfish_protocol::composite;

fuzz_target!(|data: &[u8]| {
    // The parser must never panic. A key that it accepts is 1,984 bytes and
    // encodes back to the same bytes.
    if let Ok(pk) = composite::PublicKey::from_bytes(data) {
        assert_eq!(data.len(), composite::PK_LEN);
        assert_eq!(&pk.to_bytes()[..], data);
    }
});
