//! Fuzz the composite verifier with arbitrary key and signature bytes
//! (`PROTOCOL.md` 7.4).
#![no_main]

use libfuzzer_sys::fuzz_target;
use snailfish_protocol::composite;

/// The message of the `pae-message` case of `vectors/composite.json`. The
/// seeds hold its key and signature, so the fuzzer starts at a valid pair.
const MSG: &[u8] =
    b"DSSEv1 19 snailfish.change.v2 44 {\"log\":\"l_00000000000000000000000000000000\"}";

fuzz_target!(|data: &[u8]| {
    // The input is `sign_pk || sig`. The verifier must never panic. A wrong
    // length must fail at step 1.
    let (pk, sig) = data.split_at(data.len().min(composite::PK_LEN));
    let r = composite::verify(pk, MSG, sig);
    if pk.len() != composite::PK_LEN || sig.len() != composite::SIG_LEN {
        assert_eq!(r, Err(composite::CompositeError::BadLength));
    }
});
