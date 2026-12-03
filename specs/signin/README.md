# Sign-in model (ProVerif)

ProVerif checks the symbolic security of user sign-in and the native setup handoff in `DESIGN.md` "Interfaces" ([USR-1] to [USR-6]) and `PROTOCOL.md` section 12. The tool pin is ProVerif 2.05.

## Files

| File | Content |
| --- | --- |
| `lib.pvl` | Types, functions, the relay, the honest user, the app, the attacker account, the queries and the variant switch. |
| `signin.pv` | The design: `process System(vNone)`. |
| `<variant>.pv` | One deliberate flaw each. |
| `expect.toml` | The expected result of each query in each file. |

## What is modelled

1. The relay operator gives each honest user an invite token on a private channel. The relay stores a hash of the token. A copy of the relay storage is public (T1). [USR-1]
2. The user registers a passkey with the token, and signs in with a passkey assertion over a relay challenge. The relay selects the user only from the passkey. [USR-3]
3. A native app makes a PKCE verifier and asks the signed-in user to approve its challenge. The relay binds the code to the user and the challenge. [USR-4]
4. The redirect is public, because another app can claim the same URL scheme. The app reads a code that the attacker can replace.
5. The app exchanges the code and the verifier in a request that its device key signs. The relay binds the setup token to the device key and the user. [USR-5]
6. The app can leak its setup token. It creates a space with the token in a request that its device key signs. The relay checks the device and the tenant of the token. [USR-6]
7. A device key or a recovery key signs a request body, for example the genesis record of a new space. The app publishes each public key, because the space log holds it.
8. A recovery key signs a deletion or an import finish with a setup token of any device of the tenant (PROTOCOL.md 10.12, 10.13). The relay checks the tenant of the token only. [LOG-13]

## Attacker model

- Dolev-Yao on channel `c`, for an unbounded number of users, apps and sessions.
- TLS is a server-authenticated channel: a client encrypts its request and a fresh reply key to the relay key. The attacker can open such a channel too.
- The attacker holds its own user account on the same relay, with its own passkeys and devices.
- The user approves only a request that the own app starts. A phishing page that asks the user to approve the request of another app is outside the model.
- The passkey signature and SHA-256 are ideal. A passkey uses a classical algorithm, and the attacker does not hold a passkey key (docs/designs/pq-signatures.md "Non-goals").
- Each device key and recovery key signature is the composite of `PROTOCOL.md` 7.4: one ML-DSA-65 signature and one Ed25519 signature over the same message, each an ideal signature. The verifier requires both.
- The attacker holds the Ed25519 private key of each device key and recovery key. `mldsa_broken.pv` gives it the ML-DSA-65 private keys instead.

## Queries and results for the design

| Query | Result | Meaning |
| --- | --- | --- |
| (a) `SpaceCreated(ten(u), d)` for an honest `u` needs `Approves(u, ch)` and `AppStarts(d, ch)` | true | Tenant isolation. A space in the tenant of an honest user needs a device whose sign-in that user approved. The attacker account cannot reach it. |
| (b) `AppGetsToken(d, ten(u))` needs `Approves(u, ch)` and `AppStarts(d, ch)` | true | An injected code cannot move an app into the tenant of the attacker. |
| (c) `PasskeyRegistered(u, p)` for an honest `u` needs `UserRegisters(u, p)` | true | Only the holder of the invite token registers a passkey, also with a copy of the relay storage. |
| (e) `RecoveryUse(ten(u), r)` for an honest `u` needs `Approves(u, ch)` and `AppStarts(d, ch)` | true | A request that a recovery key signs acts in the tenant of an honest user only with a token from a sign-in that this user approved. |
| (f) `PutAccepted(t, d, g)` for the device `d` of an honest app needs `AppPuts(d, t, g)` | true | A space that the relay creates for an honest device holds the genesis record that this app signed. A leaked setup token does not let the attacker choose the content. |
| (g) `RecoveryAccepted(t, r, b)` for an honest recovery key `r` needs `AppRecovers(r, t, b)` | true | The relay accepts a recovery-key request only with the body that the holder of the key signed. |
| Reachability of `TokenIssued`, `SpaceCreated`, `PasskeyRegistered` and `RecoveryUse` for an honest user, and of `PutAccepted` and `RecoveryAccepted` for an honest key | reachable (ProVerif prints "is false") | A full honest run exists, so the passes above are not empty. |

Result of `make verify-crypto`: all 96 query results of this directory match `expect.toml`. Each file takes about 1.5 seconds.

## Variants

| File | Flaw | Attack (one sentence) | Queries that fail |
| --- | --- | --- | --- |
| `no_pkce.pv` | The relay does not check the verifier. | The attacker reads the code from the public redirect and exchanges it with its own device key, or injects a code of its own account into the app. | (a), (b) |
| `unbound_token.pv` | The setup token does not name a device. | The attacker uses a leaked token with its own device key and creates a space in the tenant of the user. | (a) |
| `no_tenant_check.pv` | Space creation and the recovery-key routes do not check the tenant of the token. | The attacker signs in to its own account, gets a token for its own device and creates a space, or deletes one with a recovery key, in the tenant of another user. | (a), (e) |
| `mldsa_broken.pv` | None. The attacker holds the ML-DSA-65 keys, not the Ed25519 keys. | No attack. | None |
| `ed_only.pv` | The relay checks the Ed25519 component only. | The attacker takes a leaked setup token, signs its own genesis record with the Ed25519 key of the device, and the relay creates the space. It signs its own body with the Ed25519 part of a recovery key. | (f), (g) |
| `mldsa_only.pv` | The relay checks the ML-DSA-65 component only, and the attacker holds the ML-DSA-65 keys. | As `ed_only.pv`, with the ML-DSA-65 keys. | (f), (g) |
| `plain_invite.pv` | The relay stores the invite token, not its hash. | The attacker reads the token from a copy of the relay storage and registers its own passkey for the user. | (a), (c) |

## Limits

- A forged passkey assertion is out of scope. It gives a setup token, and a setup token creates a new space only (docs/designs/pq-signatures.md "Security", residual risk).
- The model checks that the composite needs both components. It does not check the byte encoding or a flaw that breaks both components.
- The current recovery key of a log is a relay storage rule. The model lets any recovery key sign, so (e) checks the tenant binding of the token only.
- No time. The 7 day invite expiry, the 60 second code expiry and the 10 minute token expiry are not checked.
- No one-use rule. A ProVerif table row cannot be removed, so the invite token and the code can be read more than once. Rust tests check one use (`specs/coverage.toml` `partial`).
- The redirect URI binding is not modelled. PKCE alone stops the code interception in the model.
- No browser. The Origin and anti-CSRF rules ([USR-7]) and the WebAuthn ceremony are outside the model (`specs/README.md` "Exclusions").
- A new invite that removes the old passkeys, sessions, codes and setup tokens ([USR-2]) is not modelled. ProVerif has no revocation of stored state. `crates/relay/tests/user.rs` checks it.
- ProVerif proves the queries for an unbounded number of sessions. It can say "cannot be proved" for a true query. `expect.toml` has no such entry.

## Rust conformance (M5)

The model results do not verify the Rust code. These tests check the same cases through the public API.

| Model case | Rust and demo tests |
| --- | --- |
| Honest run: invite, passkey, handoff, space creation | `crates/relay/tests/user.rs::handoff_creates_a_space`, `demo/tests/test_users.py::test_first_device_gets_its_tenant_through_the_handoff` |
| `no_pkce.pv`: a wrong verifier | `crates/relay/tests/user.rs::token_exchange_refuses_a_wrong_verifier` |
| `unbound_token.pv`: a token of another device | `crates/relay/tests/user.rs::put_refuses_a_token_of_another_device` |
| `no_tenant_check.pv`: a token of another tenant | `crates/relay/tests/user.rs::put_refuses_a_token_of_another_tenant`, `demo/tests/test_users.py::test_second_user_cannot_reach_the_first_tenant` |
| `plain_invite.pv`: the stored invite | `crates/relay/tests/user.rs::directory_holds_no_invite_token` |

## Run

1. Run `eval $(opam env)` once in the shell.
2. Run `make verify-crypto` from the repo root. It runs this directory, `specs/enrollment` and `specs/removal`.
3. To run one file: `cd specs/signin` then `proverif -lib lib.pvl signin.pv`.
