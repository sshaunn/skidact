# Changelog

All notable changes to this workspace will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Re-licensed repository, workspace crates, and `adapters/skidact-mcp` to `MITNC-1.1` (`LicenseRef-MITNC-1.1`, `license-file = "LICENSE"`).
- Fixed `skidact-os` `AXSecureTextField` / password-role over-redaction in `macos_walk.rs`, `linux_walk.rs`, and `mock/ax.rs`: `value`/`typed_value` remain `[REDACTED]` while `title`/`placeholder`/`help` preserve control labels (still subject to token/PEM redaction).

### Added
- `docs/SPEC-WIRE-v1.md` and `docs/SPEC-CANONICAL-JSON-v1.md` normative specifications.
- `compat/v1.0/vectors.json` cross-language test vectors and zero-dependency `scripts/verify_vectors.py` verifier.
- Runnable examples: `crates/skidact-core/examples/ticket_gate.rs`, `crates/skidact-net/examples/loopback_rpc.rs`, and `crates/skidact-os/examples/doctor_and_mock.rs`.
- `docs.rs` metadata (`all-features = true`, `--cfg docsrs`) across all three published crates and cross-target metadata on `skidact-os`.
- `SECURITY.md` vulnerability disclosure policy and security invariants summary.

## [0.16.0] (`skidact-os`, `skidact-mcp`)

### Changed
- Migrated `skidact-os` Linux AT-SPI2 backend from `zbus 4.4` to `zbus 6.9` (`zbus::block_on`), bumped `skidact-os` MSRV to `1.91`, and cleared `deny.toml` advisory ignores (`ignore = []`).
- Optimized Linux Wayland AT-SPI2 window verification (`verify_atspi_window`) and deduplicated Linux/macOS/test helpers (`R1`–`R5`, `T1-7`).
- Removed redundant `Default` on `LinuxInputBackend`/`StubInputBackend` (`M5`), added RFC 4648 canonical base64 padding-bit check (`M6`), removed deprecated `ScreenCapture::list_displays` (`M7`), removed `MockClipboard::current_formats` & redundant `platform::*` aliases (`M8`), and removed duplicate stub test (`M9`).

## [1.0.0-rc.6] (`skidact-core`, `skidact-net`)

### Changed
- Added `CONSTITUTION.md` Ch. IV (Deterministic Release Freeze Charter), CI Train 1/Train 2 decoupling & 64% CI deduplication.
- Fixed `skidact-net` unconditional `https://` relay URL validation (`allow_private_relays = true` SSRF/downgrade bypass), `NetConfig::with_max_rpc_bytes` (`64 KiB..=16 MiB`, default `1 MiB`) + deterministic `ProtocolError` on oversized response, and `skidact-core` `WalFile.dirty` live `ENOSPC` compaction guard.

## [1.0.0-rc.3] (`skidact-core`, `skidact-net`) / [0.14.0] (`skidact-os`)

### Changed
- **Packaging & License Hygiene**: Embedded `LICENSE` (MITNC-1.1) directly in each crate root and mirrored `compat/v1.0` fixtures into `crates/skidact-core/tests/fixtures/v1.0/` for self-contained `cargo package` / `cargo publish`.
- **Platform Support**: Added Linux X11/AT-SPI2 native backends and Windows `UnsupportedPlatform` stubs in `skidact-os` `0.14.0`.
- **Transport**: ALPN `skidact/net/3`, Stream #0 Critical/Optional TLV handshake, literal-IP SSRF validation on `skaddr2_` / `skinv2_` relay URLs.
