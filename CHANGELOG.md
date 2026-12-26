# Changelog

All notable changes to this workspace will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `docs/SPEC-WIRE-v1.md` and `docs/SPEC-CANONICAL-JSON-v1.md` normative specifications.
- `compat/v1.0/vectors.json` cross-language test vectors and zero-dependency `scripts/verify_vectors.py` verifier.
- Runnable examples: `crates/skidact-core/examples/ticket_gate.rs`, `crates/skidact-net/examples/loopback_rpc.rs`, and `crates/skidact-os/examples/doctor_and_mock.rs`.
- `docs.rs` metadata (`all-features = true`, `--cfg docsrs`) across all three published crates and cross-target metadata on `skidact-os`.
- `SECURITY.md` vulnerability disclosure policy and security invariants summary.

## [1.0.0-rc.3] (`skidact-core`, `skidact-net`) / [0.14.0] (`skidact-os`)

### Changed
- **Packaging & License Hygiene**: Embedded `LICENSE-MIT` and `LICENSE-APACHE` directly in each crate root and mirrored `compat/v1.0` fixtures into `crates/skidact-core/tests/fixtures/v1.0/` for self-contained `cargo package` / `cargo publish`.
- **Platform Support**: Added Linux X11/AT-SPI2 native backends and Windows `UnsupportedPlatform` stubs in `skidact-os` `0.14.0`.
- **Transport**: ALPN `skidact/net/3`, Stream #0 Critical/Optional TLV handshake, literal-IP SSRF validation on `skaddr2_` / `skinv2_` relay URLs.
