# Design Doc: Post-quantum hybrid signatures

| Field | Value |
| --- | --- |
| Author | Ben |
| Status | Draft |
| Created | 2026-12-02 |
| Updated | 2026-12-02 |
| Target release | 0.3.0 |

## Objective

Snailfish signs each record, statement and request with a composite of ML-DSA-65 and Ed25519, so that a forgery needs a break of both algorithms.

## Background

Each signature in Snailfish is Ed25519 (DESIGN.md "Cryptography"). Key sealing already uses X-Wing, a hybrid of ML-KEM-768 and X25519, so the encrypted data resists a "harvest now, decrypt later" attack.

On 2026-12-02, NSA published "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956). The advisory tells organisations to find each use of EdDSA and of elliptic curves other than P-384 and P-521. A joint ONCD, NSA and CISA statement says that "frontier" SI companies disclosed "discoveries that impact the security of some cryptography currently in use". The statement does not name the algorithms. It says that the advances "do not present an immediate and widespread threat". Filippo Valsorda reads the disclosure as a possible classical attack on Curve25519 and P-256.

DESIGN.md "Security" accepts the Ed25519 limit because only a quantum attacker can forge a signature. That assumption does not hold now. The attack below needs only an Ed25519 forgery:

1. The attacker forges an epoch record with an active device as its author.
2. The forged record holds a new app key that the attacker chose, sealed to each device that stays.
3. Each device verifies the record, opens the key and checks it against the commitment in the same record.
4. Each device encrypts later changes with the attacker key.

X-Wing does not stop this attack. The relay can do it most easily, because it stores and serves the log.

## Goals

- Keep the content of a space secret from a party that can forge Ed25519 signatures.
- Keep the authority over a space (grants, removals, recovery) with the devices and the recovery key, against the same party.
- Keep the security of each signature at least equal to Ed25519 alone, also if ML-DSA or its implementation fails.

## Non-goals

- Post-quantum passkeys. No browser or platform authenticator offers a post-quantum algorithm. A passkey session gives no data access (DESIGN.md C42), so a forged sign-in cannot read or change a space.
- Post-quantum TLS. The compose file runs Caddy 2.11.7, which negotiates X25519MLKEM768 by default. The webhook client uses the rustls `ring` provider, which has no ML-KEM group. A separate change moves the webhook client to a provider with X25519MLKEM768. That change does not touch the protocol.
- Container image signatures. cosign keyless signing uses Sigstore certificates with ECDSA P-256. Sigstore controls that algorithm.
- A migration of 0.2 spaces. See Rollout.
- A larger recovery secret. The secret stays at 128 bits. A Grover search must run HKDF and ML-DSA key generation inside each step, for 2^64 sequential steps.

## Design

### Composite signature

A composite key holds one ML-DSA-65 key (FIPS 204) and one Ed25519 key (RFC 8032). A composite signature holds one signature from each key. Both signatures sign the same message input with the same label.

```text
M          = the signature input of the format (PAE for an envelope, the signature base for a request)
label      = "snailfish.sig.v2"

sign_pk    = mldsa_pk || ed_pk                          1,952 + 32 = 1,984 bytes
sign_sk    = mldsa_seed || ed_seed                      32 + 32 = 64 bytes

mldsa_sig  = ML-DSA-65.Sign(mldsa_sk, M, ctx = label)   pure ML-DSA, hedged
ed_sig     = Ed25519.Sign(ed_sk, frame(label, M))
sig        = mldsa_sig || ed_sig                        3,309 + 64 = 3,373 bytes
```

A verifier accepts `sig` only if all of these hold:

1. `sign_pk` is 1,984 bytes, and `sig` is 3,373 bytes.
2. `mldsa_pk` decodes as an ML-DSA-65 public key.
3. `ed_pk` is a canonical Ed25519 public key that is not of small order (PROTOCOL.md 7.1).
4. ML-DSA-65.Verify accepts `mldsa_sig` over `M` with `ctx = label`.
5. Ed25519 `verify_strict` accepts `ed_sig` over `frame(label, M)`.

- The protocol has one verify function for composite signatures, in the `protocol` crate. The relay and the engine both call it. No code path verifies one component alone.
- The record version fixes the composite algorithm ([VER-2]). No field selects an algorithm, so an attacker cannot downgrade a verifier to one component.
- Each payload names its signer by device ID or recovery ID. The ID is a hash over both public keys, so a signature cannot move to a composite key with another component.
- The two seeds are independent random values for a device. The design never derives the ML-DSA seed from the Ed25519 seed.
- ML-DSA signing uses the hedged mode of FIPS 204, with 32 random bytes from the operating system CSPRNG. The test vectors use the deterministic mode.

### Changed formats

Level 2 is the set of the `v2` types. Each signed payload type moves from `v1` to `v2`, with the same fields. The relay and the engine of 0.3.0 accept only level 2.

| Format | Change |
| --- | --- |
| Payload types (PROTOCOL.md 6.2, 6.3) | `snailfish.<kind>.v1` becomes `snailfish.<kind>.v2` for each record type and each statement |
| `keys` object (6.1) | `sign` is the 1,984-byte composite public key |
| Device ID, recovery ID (2.2) | The labels become `snailfish.device-id.v2` and `snailfish.recovery-id.v2`, over the new `sign_pk` |
| Envelope `sig`, record hash (4, 5) | `sig` is the 3,373-byte composite signature. The record hash formula does not change. |
| Request signatures (8) | `alg="mldsa65-ed25519"`, `tag="snailfish.request.v2"`. The `signature` header holds the composite signature in base64. |
| Recovery key (9) | The derivation below. The text form and the 128-bit secret do not change. |
| Key store item | The device signing key item is 64 bytes |

Recovery key derivation (HKDF-SHA256):

```text
prk        = HKDF-Extract(salt = "snailfish.recovery.v2", ikm = secret)
mldsa_seed = HKDF-Expand(prk, "snailfish.recovery.sign-mldsa65.v2", 32)
ed_seed    = HKDF-Expand(prk, "snailfish.recovery.sign-ed25519.v2", 32)
seal_seed  = HKDF-Expand(prk, "snailfish.recovery.seal.v2", 32)
```

The key set format (PROTOCOL.md 7.3) and the change encryption (7.2) do not change.

### Sizes

| Item | 0.2 | 0.3 |
| --- | --- | --- |
| Signing public key | 32 B | 1,984 B |
| Signature | 64 B | 3,373 B |
| Device signing key in the key store | 32 B | 64 B |
| Public keys in a device object (`sign` and `seal`) | 1,248 B | 3,200 B |
| `signature` request header value | 93 characters | 4,505 characters |
| Small changes before the 1 MiB snapshot trigger | 1,000 | about 200 |

- The `max_request_bytes` rule (PROTOCOL.md 10.4) keeps 65,536 bytes above a snapshot in base64. One composite signature in base64 is 4,500 bytes, so the rule holds.
- DESIGN.md STO-15 estimates 80 security records in 10 years. The new formats add about 3.4 KB to each record and 2 KB to each device object, so the 10-year total becomes about 450 KB. The 16 MiB reserve holds.
- Go `net/http`, which Caddy uses, accepts 1 MiB of request headers by default. One 4,505-character header fits.

## Rollout

0.3.0 replaces the formats. It does not migrate a space.

1. The relay operator deploys the 0.3.0 relay on a new data directory.
2. The user updates each app to an engine of 0.3.0.
3. The first device of each app creates a new space from its app data (scenario S1).
4. The user enrolls each other device into the new space.
5. The relay operator deletes the 0.2 data directory.

- The CHANGELOG entry for 0.3.0 states these steps.
- The 0.3 engine refuses an engine state file of 0.2 and a 32-byte key store item with a distinct error. The app then deletes both and starts scenario S1 or an enrollment, as in fork repair [FRK-6].
- An engine of 0.2 and a relay of 0.3 accept no common level. Milestone 2 checks the status that each side reports and makes it name the update.
- The steps above leave no space that trusts an Ed25519 signature alone.

## Technology choices

| Concern | Choice | Rationale | Swap cost |
| --- | --- | --- | --- |
| Post-quantum signature | ML-DSA-65 (FIPS 204) | NIST category 3, the same category as the ML-KEM-768 in X-Wing. It is a NIST standard. RustCrypto and the Go standard library implement it. | High. A new record version and a new rollout. |
| Classical component | Ed25519, kept from 0.2 | The composite stays at least as strong as 0.2 if ML-DSA or the `ml-dsa` crate fails. The cost is 96 bytes for each key and signature. | Medium. Same record version change. |
| Composite construction | Concatenation, one label, both signatures required | The PAE and the request signature base already give domain separation, so the construction needs only one label. ML-DSA takes the label as its FIPS 204 context. | High. A new record version. |
| Rust implementation | RustCrypto `ml-dsa` 0.1.2 | It is pure Rust. It supports seed key generation, the FIPS 204 context and deterministic signing. Its README states that it has no independent audit. | Low. One module in the `protocol` crate. |
| Second implementation for vectors | Go 1.27 `crypto/mldsa` in `tools/vectorgen` | It is in the Go standard library. It supports seed keys, `Options.Context` and `SignDeterministic`. `mise.toml` already pins Go. | Low. |

## Security

Threat: a party forges Ed25519 signatures, by a classical attack or a quantum computer.

- Each verifier requires a valid ML-DSA-65 signature too. The party must also forge ML-DSA-65.
- Old 0.2 records do not exist in a 0.3 space, so no forged old record can enter a log.

Threat: ML-DSA-65 has a flaw, or the `ml-dsa` crate has a bug in verification.

- Each verifier requires a valid Ed25519 `verify_strict` signature too. The security stays at the 0.2 level.
- The shared vectors check the crate against Go `crypto/mldsa` and against the NIST ACVP ML-DSA-65 vectors.

Threat: a timing leak in ML-DSA signing on a device reveals the ML-DSA key.

- The Ed25519 key still protects each signature.
- The relay only verifies. Verification uses public data only.

Threat: a verifier accepts one component alone, for example after a parser bug or a refactor.

- One verify function holds both checks. A Kani harness and a property test check that a signature with one corrupt component fails.
- A broken variant of each ProVerif model verifies one component only. Its queries must fail.

Threat: an attacker strips the ML-DSA part and presents a v1 record or request.

- The 0.3.0 relay and engine refuse each `v1` payload type and each `snailfish.request.v1` tag.

Residual risk: sign-in uses passkeys with classical algorithms (see Non-goals). A forged sign-in gives a setup token. A setup token creates a new space. Without a device signature or a recovery key signature, it does not read or change a space.

## Verification

AGENTS.md lists the commands. This section lists the evidence for this change.

| Evidence | Purpose |
| --- | --- |
| `tools/vectorgen` makes composite vectors with Go `crypto/mldsa` and `crypto/ed25519`. The Rust `protocol` crate reproduces each byte. | Two implementations from one specification find a misreading of the format. |
| NIST ACVP ML-DSA-65 key generation, signature generation and signature verification vectors in `vectors/third_party/` | They check the `ml-dsa` crate against FIPS 204. |
| The 914 CCTV Ed25519 vectors stay | They record the `verify_strict` behaviour of the Ed25519 component. |
| A property test and a bounded Kani harness for the composite split and verify, with the rule ID | They check that each length error and each corrupt component causes a refusal. |
| A seeded fuzz target for each new parser (composite key, composite signature) | Arbitrary bytes exercise the parser failure paths. |
| ProVerif models of enrollment, removal and sign-in with a composite signature, and an attacker that holds each Ed25519 key | The design queries hold while one component is broken. |
| A broken variant of each model that verifies one component only | The queries fail, so the models can detect the fault. |
| The Swift and Python bindings run the shared vectors. `make test-app` and `make test-app-signed` run with the 64-byte key store item. | A marshalling fault or a Keychain size fault passes the Rust tests. |

The Quint models treat a signature as an abstract value. `specs/coverage.toml` records that the byte format of the composite signature is out of scope for them, and names the vectors and Kani harnesses that cover it.

## Milestones

1. Composite primitive. The `protocol` crate holds the composite sign and verify, with the vectors, the Kani harness, the fuzz targets and the ProVerif changes. DESIGN.md "Security" and "Cryptography" state the new assumption. Demo: the composite vectors pass in Rust, Go, Python and Swift.
2. Level 2 formats. Each record, statement and request uses the composite signature. The relay and the engine accept level 2 only. Demo: `make check`, `make test-demo` and `make test-app` pass, and scenarios S1 to S5 run on the new formats.
3. Release 0.3.0 with the rollout steps in the CHANGELOG.

## Open issues

None.

## Closed issues

- Rollout. An incompatible format change in 0.3.0, with new spaces. The alternative was a rotation record that introduces each composite key with an Ed25519 signature. That record is only as secure as Ed25519 at the time of the rotation, and it adds a permanent migration path. Before 1.0, a minor version can change a format (CHANGELOG), so the break costs one re-creation of each space.
- Parameter set. ML-DSA-65. ML-DSA-44 saves 889 bytes for each signature, at NIST category 2. ML-DSA-87 adds 1,318 bytes for each signature. CNSA 2.0 requires it for national security systems, which Snailfish is not.
- Composite or ML-DSA alone. Composite. ML-DSA alone depends on a crate with no independent audit and on the lattice assumption alone. The composite adds 96 bytes.
- SLH-DSA. Not chosen. SLH-DSA depends only on hash functions, but its smallest signature is 7,856 bytes, and it signs slower than ML-DSA.
- LMS and XMSS. Not chosen. These schemes keep a signature counter as state, and a device restore from a backup can reuse a counter value.
- Space quota. No change. The default `space_bytes` is 256 MiB, and the engine asks for a snapshot after 1 MiB of change envelopes ([CMP-9]). The signatures between two snapshots therefore stay below about 1 MiB.
- Snapshot trigger. No change. The 1 MiB trigger counts whole envelopes, so with small changes it fires after about 200 changes. Each snapshot holds the app state, which is small for the sample task app.
- Engine state of 0.2. The 0.3 engine refuses it and does not convert it. A conversion needs the 0.2 verifier in the 0.3 engine, and the app data already holds each change.
- Scope. Signatures only. The webhook TLS client is a provider change in a separate change (see Non-goals).
