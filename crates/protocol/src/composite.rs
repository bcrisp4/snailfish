//! The composite ML-DSA-65 and Ed25519 signature (`PROTOCOL.md` 7.4,
//! [WIR-10]).
//!
//! Each signature of protocol level 2 uses it: envelopes, recovery proofs
//! and requests. [`PublicKey::verify`] is the one function that verifies a
//! signature, and it requires both components. No other path of the crate
//! verifies a signature.

use ml_dsa::{MlDsa65, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey, VerifyingKey};

use crate::encoding::frame;
use crate::{pae, sig};

pub use crate::sig::SigError;

/// The label: the FIPS 204 context of the ML-DSA-65 component and the first
/// frame part of the Ed25519 input.
pub const LABEL: &[u8] = b"snailfish.sig.v2";
/// Bytes of the ML-DSA-65 public key (FIPS 204 table 2).
pub const MLDSA_PK_LEN: usize = 1952;
/// Bytes of the ML-DSA-65 signature (FIPS 204 table 2).
pub const MLDSA_SIG_LEN: usize = 3309;
/// Bytes of the Ed25519 public key.
pub const ED_PK_LEN: usize = 32;
/// Bytes of the Ed25519 signature.
pub const ED_SIG_LEN: usize = 64;
/// Bytes of `sign_pk`: `mldsa_pk || ed_pk`.
pub const PK_LEN: usize = MLDSA_PK_LEN + ED_PK_LEN;
/// Bytes of `sig`: `mldsa_sig || ed_sig`.
pub const SIG_LEN: usize = MLDSA_SIG_LEN + ED_SIG_LEN;
/// Bytes of `sign_sk`: `mldsa_seed || ed_seed`.
pub const SK_LEN: usize = 64;

/// The bytes of a composite public key `sign_pk`.
pub type PkBytes = [u8; PK_LEN];
/// The bytes of a composite signature `sig`.
pub type SigBytes = [u8; SIG_LEN];

/// A refused composite key or signature. Each value is one failed step of
/// `PROTOCOL.md` 7.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositeError {
    /// Step 1: `sign_pk` is not 1,984 bytes or `sig` is not 3,373 bytes.
    BadLength,
    /// Step 2: the Ed25519 public key is not a point, not canonical, or of
    /// small order.
    BadKey(SigError),
    /// Step 3 or 4: a component signature does not verify.
    BadSignature,
}

impl std::fmt::Display for CompositeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadLength => f.write_str("composite key or signature has a wrong length"),
            Self::BadKey(e) => write!(f, "composite Ed25519 key: {e}"),
            Self::BadSignature => f.write_str("composite signature does not verify"),
        }
    }
}

impl std::error::Error for CompositeError {}

/// Signing failed: the operating system CSPRNG gave no bytes for the hedged
/// ML-DSA-65 signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignError;

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ML-DSA-65 signing failed")
    }
}

impl std::error::Error for SignError {}

/// Step 1 for `sign_pk`: split it into `mldsa_pk` and `ed_pk`.
fn split_pk(bytes: &[u8]) -> Result<(&[u8; MLDSA_PK_LEN], &[u8; ED_PK_LEN]), CompositeError> {
    let whole: &[u8; PK_LEN] = bytes.try_into().map_err(|_| CompositeError::BadLength)?;
    let (m, e) = whole
        .split_first_chunk::<MLDSA_PK_LEN>()
        .ok_or(CompositeError::BadLength)?;
    let e: &[u8; ED_PK_LEN] = e.try_into().map_err(|_| CompositeError::BadLength)?;
    Ok((m, e))
}

/// Step 1 for `sig`: split it into `mldsa_sig` and `ed_sig`.
fn split_sig(bytes: &[u8]) -> Result<(&[u8; MLDSA_SIG_LEN], &[u8; ED_SIG_LEN]), CompositeError> {
    let whole: &[u8; SIG_LEN] = bytes.try_into().map_err(|_| CompositeError::BadLength)?;
    let (m, e) = whole
        .split_first_chunk::<MLDSA_SIG_LEN>()
        .ok_or(CompositeError::BadLength)?;
    let e: &[u8; ED_SIG_LEN] = e.try_into().map_err(|_| CompositeError::BadLength)?;
    Ok((m, e))
}

/// Steps 3 and 4: accept only if both components verify.
fn both(mldsa_ok: bool, ed: Result<(), SigError>) -> Result<(), CompositeError> {
    if mldsa_ok && ed.is_ok() {
        Ok(())
    } else {
        Err(CompositeError::BadSignature)
    }
}

/// A composite public key that passed steps 1 and 2 of `PROTOCOL.md` 7.4.
///
/// The ML-DSA-65 key is boxed, because its expanded form is tens of KB. A
/// 2 MiB thread stack, for example a test thread or a Tokio worker, must not
/// hold it.
#[derive(Clone)]
pub struct PublicKey {
    mldsa: Box<VerifyingKey<MlDsa65>>,
    ed: sig::PublicKey,
}

impl PublicKey {
    /// Decode `sign_pk`. FIPS 204 `pkDecode` accepts each 1,952-byte string,
    /// so the length is the only check of the ML-DSA-65 part.
    ///
    /// # Errors
    ///
    /// [`CompositeError::BadLength`] or [`CompositeError::BadKey`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CompositeError> {
        let (m, e) = split_pk(bytes)?;
        let ed = sig::PublicKey::from_bytes(e).map_err(CompositeError::BadKey)?;
        let mldsa = Box::new(VerifyingKey::<MlDsa65>::decode(&(*m).into()));
        Ok(Self { mldsa, ed })
    }

    /// The 1,984 bytes of `sign_pk`.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PK_LEN] {
        let mut out = [0u8; PK_LEN];
        let (m, e) = out.split_at_mut(MLDSA_PK_LEN);
        m.copy_from_slice(self.mldsa.encode().as_slice());
        e.copy_from_slice(&self.ed.to_bytes());
        out
    }

    /// Verify `sig` over `msg` (steps 1, 3 and 4 of `PROTOCOL.md` 7.4). Both
    /// components must verify. No other function verifies one component.
    ///
    /// # Errors
    ///
    /// [`CompositeError::BadLength`] or [`CompositeError::BadSignature`].
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), CompositeError> {
        let (m, e) = split_sig(sig)?;
        let mldsa_ok = MlDsaSignature::<MlDsa65>::decode(&(*m).into())
            .is_some_and(|s| self.mldsa.verify_with_context(msg, LABEL, &s));
        let ed = self.ed.verify_raw(&frame(&[LABEL, msg]), e);
        both(mldsa_ok, ed)
    }

    /// Verify a record signature over `PAE(payload_type, payload)`
    /// ([WIR-1]) with [`PublicKey::verify`].
    ///
    /// # Errors
    ///
    /// As [`PublicKey::verify`].
    pub fn verify_record(
        &self,
        payload_type: &str,
        payload: &[u8],
        sig: &[u8],
    ) -> Result<(), CompositeError> {
        self.verify(&pae::encode(payload_type, payload), sig)
    }
}

/// Run each step of `PROTOCOL.md` 7.4 on raw bytes, and report the first step
/// that fails.
///
/// # Errors
///
/// The [`CompositeError`] of the first failed step.
pub fn verify(sign_pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), CompositeError> {
    split_pk(sign_pk)?;
    split_sig(sig)?;
    PublicKey::from_bytes(sign_pk)?.verify(msg, sig)
}

/// A composite signing key: two independent 32-byte seeds. A clone is a
/// second copy of the secret, for an exchange that outlives its engine, for
/// example an import.
///
/// The ML-DSA-65 key is boxed for the same reason as in [`PublicKey`].
#[derive(Clone)]
pub struct SecretKey {
    mldsa: Box<MlDsaSigningKey<MlDsa65>>,
    ed: sig::SecretKey,
}

impl SecretKey {
    /// A signing key from `mldsa_seed` and `ed_seed`. The caller must take
    /// the two seeds from independent random values.
    #[must_use]
    pub fn from_seeds(mldsa_seed: &[u8; 32], ed_seed: &[u8; 32]) -> Self {
        Self {
            mldsa: Box::new(MlDsaSigningKey::from_seed(&(*mldsa_seed).into())),
            ed: sig::SecretKey::from_seed(ed_seed),
        }
    }

    /// A signing key from the 64 bytes of `sign_sk`.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; SK_LEN]) -> Self {
        let (m, e) = bytes.split_at(32);
        let mut ms = [0u8; 32];
        let mut es = [0u8; 32];
        ms.copy_from_slice(m);
        es.copy_from_slice(e);
        Self::from_seeds(&ms, &es)
    }

    /// The composite public key `sign_pk`.
    #[must_use]
    pub fn public(&self) -> [u8; PK_LEN] {
        let mut out = [0u8; PK_LEN];
        let (m, e) = out.split_at_mut(MLDSA_PK_LEN);
        m.copy_from_slice(
            self.mldsa
                .expanded_key()
                .verifying_key()
                .encode()
                .as_slice(),
        );
        e.copy_from_slice(&self.ed.public());
        out
    }

    /// Sign `msg`. The ML-DSA-65 component uses the hedged mode of FIPS 204,
    /// with 32 random bytes from the operating system CSPRNG.
    ///
    /// # Errors
    ///
    /// [`SignError`] if the CSPRNG fails.
    pub fn sign(&self, msg: &[u8]) -> Result<[u8; SIG_LEN], SignError> {
        let m = self
            .mldsa
            .expanded_key()
            .sign_randomized(msg, LABEL, &mut getrandom::SysRng)
            .map_err(|_| SignError)?;
        Ok(self.join(&m, msg))
    }

    /// Sign `PAE(payload_type, payload)` ([WIR-1]) with [`SecretKey::sign`].
    ///
    /// # Errors
    ///
    /// [`SignError`] if the CSPRNG fails.
    pub fn sign_record(&self, payload_type: &str, payload: &[u8]) -> Result<SigBytes, SignError> {
        self.sign(&pae::encode(payload_type, payload))
    }

    /// Sign `PAE(payload_type, payload)` with the deterministic mode, for
    /// the shared test vectors.
    ///
    /// # Errors
    ///
    /// [`SignError`] if ML-DSA-65 refuses the context.
    #[cfg(feature = "test-vectors")]
    pub fn sign_record_deterministic(
        &self,
        payload_type: &str,
        payload: &[u8],
    ) -> Result<SigBytes, SignError> {
        self.sign_deterministic(&pae::encode(payload_type, payload))
    }

    /// Sign `msg` with the deterministic ML-DSA-65 mode, for the shared test
    /// vectors. A device must use [`SecretKey::sign`].
    ///
    /// # Errors
    ///
    /// [`SignError`] if ML-DSA-65 refuses the context.
    #[cfg(feature = "test-vectors")]
    pub fn sign_deterministic(&self, msg: &[u8]) -> Result<[u8; SIG_LEN], SignError> {
        let m = self
            .mldsa
            .expanded_key()
            .sign_deterministic(msg, LABEL)
            .map_err(|_| SignError)?;
        Ok(self.join(&m, msg))
    }

    fn join(&self, m: &MlDsaSignature<MlDsa65>, msg: &[u8]) -> [u8; SIG_LEN] {
        let mut out = [0u8; SIG_LEN];
        let (a, b) = out.split_at_mut(MLDSA_SIG_LEN);
        a.copy_from_slice(m.encode().as_slice());
        b.copy_from_slice(&self.ed.sign_raw(&frame(&[LABEL, msg])));
        out
    }
}

/// Kani harnesses for the composite split and the rule that both components
/// must verify ([WIR-10]).
///
/// No harness covers `PublicKey::from_bytes`, `PublicKey::verify` or
/// `SecretKey`. They run ML-DSA-65 and Ed25519 arithmetic, which CBMC cannot
/// finish. The property tests below, `vectors/composite.json` (Go
/// `crypto/mldsa`) and `vectors/third_party/acvp-mldsa65.json` cover them.
#[cfg(kani)]
mod proofs {
    use super::{
        CompositeError, ED_PK_LEN, ED_SIG_LEN, MLDSA_PK_LEN, MLDSA_SIG_LEN, PK_LEN, SIG_LEN,
        SigError, both, split_pk, split_sig,
    };

    /// [WIR-10] step 1: `split_pk` accepts exactly 1,984 bytes. The ML-DSA-65
    /// part is the first 1,952 bytes and the Ed25519 part is the last 32.
    /// Bound: lengths 0 to 1,985, symbolic content at the part boundaries.
    #[kani::proof]
    fn split_pk_layout() {
        let mut buf = [0u8; PK_LEN + 1];
        let first: u8 = kani::any();
        let last_m: u8 = kani::any();
        let first_e: u8 = kani::any();
        let last: u8 = kani::any();
        buf[0] = first;
        buf[MLDSA_PK_LEN - 1] = last_m;
        buf[MLDSA_PK_LEN] = first_e;
        buf[PK_LEN - 1] = last;
        let n: usize = kani::any_where(|&n| n <= PK_LEN + 1);
        match split_pk(&buf[..n]) {
            Ok((m, e)) => {
                assert!(n == PK_LEN);
                assert!(m.len() == MLDSA_PK_LEN && e.len() == ED_PK_LEN);
                assert!(m[0] == first && m[MLDSA_PK_LEN - 1] == last_m);
                assert!(e[0] == first_e && e[ED_PK_LEN - 1] == last);
            }
            Err(err) => {
                assert!(n != PK_LEN);
                assert!(err == CompositeError::BadLength);
            }
        }
    }

    /// [WIR-10] step 1: `split_sig` accepts exactly 3,373 bytes. The
    /// ML-DSA-65 part is the first 3,309 bytes and the Ed25519 part is the
    /// last 64. Bound: lengths 0 to 3,374, symbolic content at the part
    /// boundaries.
    #[kani::proof]
    fn split_sig_layout() {
        let mut buf = [0u8; SIG_LEN + 1];
        let first: u8 = kani::any();
        let last_m: u8 = kani::any();
        let first_e: u8 = kani::any();
        let last: u8 = kani::any();
        buf[0] = first;
        buf[MLDSA_SIG_LEN - 1] = last_m;
        buf[MLDSA_SIG_LEN] = first_e;
        buf[SIG_LEN - 1] = last;
        let n: usize = kani::any_where(|&n| n <= SIG_LEN + 1);
        match split_sig(&buf[..n]) {
            Ok((m, e)) => {
                assert!(n == SIG_LEN);
                assert!(m.len() == MLDSA_SIG_LEN && e.len() == ED_SIG_LEN);
                assert!(m[0] == first && m[MLDSA_SIG_LEN - 1] == last_m);
                assert!(e[0] == first_e && e[ED_SIG_LEN - 1] == last);
            }
            Err(err) => {
                assert!(n != SIG_LEN);
                assert!(err == CompositeError::BadLength);
            }
        }
    }

    /// [WIR-10] steps 3 and 4: the result is `Ok` only if the ML-DSA-65
    /// component and the Ed25519 component both verify. Bound: every
    /// combination of the two component results.
    #[kani::proof]
    fn both_requires_each_component() {
        let mldsa_ok: bool = kani::any();
        let ed_ok: bool = kani::any();
        let ed = if ed_ok {
            Ok(())
        } else {
            Err(SigError::BadSignature)
        };
        let r = both(mldsa_ok, ed);
        assert!(r.is_ok() == (mldsa_ok && ed_ok));
        if !(mldsa_ok && ed_ok) {
            assert!(r == Err(CompositeError::BadSignature));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn key(m: u8, e: u8) -> SecretKey {
        SecretKey::from_seeds(&[m; 32], &[e; 32])
    }

    #[test]
    fn sizes_match_protocol() {
        assert_eq!((PK_LEN, SIG_LEN, SK_LEN), (1984, 3373, 64));
        assert_eq!(LABEL.len(), 16);
    }

    #[test]
    fn errors_name_the_cause() {
        assert_eq!(
            CompositeError::BadKey(SigError::WeakKey).to_string(),
            "composite Ed25519 key: public key has small order"
        );
        assert_eq!(
            CompositeError::BadSignature.to_string(),
            "composite signature does not verify"
        );
        assert_eq!(SignError.to_string(), "ML-DSA-65 signing failed");
    }

    /// `PROTOCOL.md` 7.4 step 2: the Ed25519 part follows the key rules of
    /// 7.1. The ML-DSA-65 part decodes from any bytes.
    #[test]
    fn refuses_bad_ed25519_parts() {
        let pk = key(1, 2).public();
        let mut small = pk;
        small[MLDSA_PK_LEN..].copy_from_slice(&{
            let mut k = [0u8; 32];
            k[0] = 1;
            k
        });
        assert_eq!(
            PublicKey::from_bytes(&small).map(|_| ()),
            Err(CompositeError::BadKey(SigError::WeakKey))
        );
        let mut alt = small;
        alt[PK_LEN - 1] = 0x80;
        assert_eq!(
            PublicKey::from_bytes(&alt).map(|_| ()),
            Err(CompositeError::BadKey(SigError::NonCanonicalKey))
        );
        let mut zero_mldsa = pk;
        zero_mldsa[..MLDSA_PK_LEN].fill(0);
        assert!(PublicKey::from_bytes(&zero_mldsa).is_ok());
    }

    /// The hedged signature differs on each call, and each verifies.
    #[test]
    fn hedged_signatures_differ_and_verify() {
        let sk = key(3, 4);
        let pk = PublicKey::from_bytes(&sk.public()).unwrap();
        let a = sk.sign(b"m").unwrap();
        let b = sk.sign(b"m").unwrap();
        assert_ne!(a[..MLDSA_SIG_LEN], b[..MLDSA_SIG_LEN]);
        assert_eq!(a[MLDSA_SIG_LEN..], b[MLDSA_SIG_LEN..]);
        assert_eq!(pk.verify(b"m", &a), Ok(()));
        assert_eq!(pk.verify(b"m", &b), Ok(()));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        /// [WIR-10]: sign then verify succeeds. A bit flip in either
        /// component, in the message, or a component of another key is
        /// refused. `sign_pk` round-trips through `from_bytes`.
        #[test]
        fn sign_verify_and_refuse_each_corrupt_component(
            ms in any::<[u8; 32]>(),
            es in any::<[u8; 32]>(),
            msg in proptest::collection::vec(any::<u8>(), 0..64),
            mbit in 0usize..(MLDSA_SIG_LEN * 8),
            ebit in 0usize..(ED_SIG_LEN * 8),
            msg_bit in any::<usize>(),
        ) {
            let sk = SecretKey::from_seeds(&ms, &es);
            let pk_bytes = sk.public();
            let pk = PublicKey::from_bytes(&pk_bytes).unwrap();
            prop_assert_eq!(pk.to_bytes(), pk_bytes);
            let sig = sk.sign(&msg).unwrap();
            prop_assert_eq!(pk.verify(&msg, &sig), Ok(()));
            prop_assert_eq!(verify(&pk_bytes, &msg, &sig), Ok(()));

            let mut bad = sig;
            bad[mbit / 8] ^= 1 << (mbit % 8);
            prop_assert_eq!(pk.verify(&msg, &bad), Err(CompositeError::BadSignature));

            let mut bad = sig;
            bad[MLDSA_SIG_LEN..][ebit / 8] ^= 1 << (ebit % 8);
            prop_assert_eq!(pk.verify(&msg, &bad), Err(CompositeError::BadSignature));

            if !msg.is_empty() {
                let mut bad_msg = msg.clone();
                crate::testutil::flip_bit(&mut bad_msg, msg_bit);
                prop_assert_eq!(pk.verify(&bad_msg, &sig), Err(CompositeError::BadSignature));
            }

            // A valid component of another key, joined to a valid component
            // of this key, is refused. Each component signs the same message.
            let mut other_ms = ms;
            other_ms[0] ^= 1;
            let mut other_es = es;
            other_es[0] ^= 1;
            let other_m = SecretKey::from_seeds(&other_ms, &es).sign(&msg).unwrap();
            let other_e = SecretKey::from_seeds(&ms, &other_es).sign(&msg).unwrap();
            let mut mixed = sig;
            mixed[..MLDSA_SIG_LEN].copy_from_slice(&other_m[..MLDSA_SIG_LEN]);
            prop_assert_eq!(pk.verify(&msg, &mixed), Err(CompositeError::BadSignature));
            let mut mixed = sig;
            mixed[MLDSA_SIG_LEN..].copy_from_slice(&other_e[MLDSA_SIG_LEN..]);
            prop_assert_eq!(pk.verify(&msg, &mixed), Err(CompositeError::BadSignature));
        }

        /// Step 1: each length other than 1,984 and 3,373 is refused before
        /// any crypto runs.
        #[test]
        fn refuses_each_wrong_length(pk_len in 0usize..2100, sig_len in 0usize..3500) {
            let pk = vec![0u8; pk_len];
            let sig = vec![0u8; sig_len];
            if pk_len != PK_LEN || sig_len != SIG_LEN {
                prop_assert_eq!(verify(&pk, b"m", &sig), Err(CompositeError::BadLength));
            }
            if pk_len != PK_LEN {
                prop_assert_eq!(PublicKey::from_bytes(&pk).map(|_| ()), Err(CompositeError::BadLength));
            }
        }
    }
}
