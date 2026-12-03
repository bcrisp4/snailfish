# Changelog

This file lists the changes in each release of Snailfish. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0, a minor version can change the protocol or a format.

A tag `v<version>` makes a GitHub release with the notes of its section. The Python package uses its own `py-v<version>` tags (see [docs/release.md](docs/release.md)).

## [Unreleased]

### Added

- The composite ML-DSA-65 and Ed25519 signature of `PROTOCOL.md` 7.4 in the `protocol` crate, with shared vectors and the NIST ACVP ML-DSA-65 vectors. No format uses it yet.

### Changed

- The relay webhook client offers the X25519MLKEM768 hybrid post-quantum key exchange first, with X25519 as the fallback. It uses the `aws-lc-rs` provider of rustls, not `ring`.

## [0.2.0] - 2026-12-01

### Added

- The relay image on `ghcr.io/bcrisp4/snailfish-relay` for each push to `main`, each release and each release candidate. Each image has a cosign signature, a build provenance attestation and an SBOM.
- Structured relay logs on stderr with `tracing`. The relay logs its start, its stop, and each error with its cause, also the cause of each `internal` response. `SNAILFISH_LOG` sets the filter, and `SNAILFISH_LOG_FORMAT` selects `text` or `json`. At `debug`, each request logs its method, route pattern, status and duration.

### Changed

- The relay image runs as the numeric user `65532:65532` on distroless Debian 13, with a smaller LTO build of the binary.

### Fixed

- The Swift binding no longer replaces the system SQLite for the other code of an app. The static library kept the symbols of its bundled SQLite global, so an app that also used the system SQLite crashed.

## [0.1.0] - 2026-11-08

The first release. The protocol and the formats can change before 1.0.

### Added

- The protocol in `PROTOCOL.md`, with shared test vectors for Rust, Go, Python and Swift.
- The relay: encrypted append and fetch, one SQLite file for each app of each user, backup and restore, and a container image.
- Log integrity: client checks of the space log, fork detection, rollback repair and the restore hold.
- Device authority: grants, the recovery key, and enrollment through a QR code and a code match.
- Passkey sign-in, invite links, tenant isolation, the user page, quotas and user webhooks.
- The SwiftUI sample app for macOS and iOS, with the Keychain key store.
- Device removal with key rotation, recovery key replacement, full recovery onto a new device, and protocol levels.
- Log compaction with snapshots.
- Space export and import, fork repair, a metrics endpoint, Prometheus alert rules and self-host docs.
- The `snailfish` Python package, version 0.1.0 on PyPI.
