# skidact (`skidact-core` / `skidact-net` `1.0.0-rc.6`, `skidact-os` `0.16.0`)

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE)

Zero-trust QUIC + capability-gated automation workspace (`skidact-core`, `skidact-net`, `skidact-os` + isolated `adapters/skidact-mcp`, Rust Edition 2024, licensed under `MITNC-1.1` / `LicenseRef-MITNC-1.1`).

> Architecture & LTS 1.x Constitution (Single Source of Truth): [CONSTITUTION.md](./CONSTITUTION.md)
> Normative Specs: [Wire & Persistence v1](./docs/SPEC-WIRE-v1.md) · [Canonical JSON v1](./docs/SPEC-CANONICAL-JSON-v1.md) · [Security Policy](./SECURITY.md)

- `crates/skidact-core` (`1.0.0-rc.6`, MSRV `1.88`): Pure synchronous L0 kernel (0 async, 0 logging, 0 `serde_json`). Ed25519 identity (`NodeKeypair`), 0-unsafe POSIX `node.key` v1 (`SKKY`) & `WAL` v1 (`SKWL`) storage (`fs_unix` with `CRC32C` + persistent clock high-water), `SharedBytes` (0-dep zero-copy) / `SecretBytes` / `SecretString` (drop-scrubbed, CT `Eq`, redacted `Debug`), strongly-typed `NodeId` / `TicketId`, fallible OS CSPRNG, `Skidact Canonical JSON v1` (`&str`-only, `1 MiB` cap, domain-separated `schema_hash` / `action_digest`), opaque `PendingApproval<M>` / `ApprovalVerifier` / `ExecutionLease`, opaque `*Error` + `#[non_exhaustive]` `*ErrorKind`, and `test-util`-gated `FakeClock`.
- `crates/skidact-net` (`1.0.0-rc.6`, MSRV `1.91`): `iroh` QUIC P2P/Relay transport with ALPN `skidact/net/3`, Stream #0 Critical/Optional TLV handshake, centralized QUIC error-code table (`409 -> DisconnectReason::Replaced`), RPC v1 separating transport rejection from app errors, `SharedBytes <-> bytes::Bytes` zero-copy bridge, opaque `NetConfig` (documented & clamped bounds), opaque `NetError`/`RpcCallError`/`UniSendError`/`TransportStats`/`LinkStateWatcher`, deterministic concurrently-idempotent `&self shutdown()` / `close()` with 0 detached spawns, Tokio `current_thread` & cancel-safety guarantees, and opt-in `feature = "tracing"` (off by default, 0 leaked types, 0 secrets).
- `crates/skidact-os` (`0.16.0`, MSRV `1.91`): Default features strictly `["doctor", "ax"]` (zero focus stealing). Cross-platform abstractions (`DisplayId`/`WindowId`/`ElementHandle`/`ClipboardRevision`, normalized `AxRole`, MIME + revision `Clipboard`, unified `InputEvent` + USB HID `KeyCode`, fractional HiDPI `DisplayBounds`, `SharedBytes` `RawFrame`), `platform::<os>` isolation, optional `serde`, and `test-util`/`mock`-gated mocks.
- `adapters/skidact-mcp` (`0.16.0`, `publish = false`, MSRV `1.91`): Strict JSON parser, bounded 256 KiB NDJSON framing, `McpHost`, stdio JSON-RPC bridge, and `skidact-gate` CLI (`keygen`, `expose`, `approve`, `client`).

## Platform Support Matrix (`skidact-os` `0.16.0`)

| Target | `doctor` | `ax` | `foreground-input` | `capture` | `clipboard` | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| macOS (`aarch64-apple-darwin`, `x86_64-apple-darwin`) | Native TCC | Native AXUIElement | Native CGEvent | Native ScreenCaptureKit | Native NSPasteboard | Requires TCC grants for live backends |
| Linux X11 (`x86_64-unknown-linux-gnu`) | Native env/dbus check | Native AT-SPI2 (`zbus`) | Native XTest (`x11rb`) | Native X11/RandR (`x11rb`) | Native X11 Selections (`x11rb`) | XWayland apps may restrict synthetic input / root-window capture |
| Windows (`x86_64-pc-windows-msvc`) | Stub (`UnsupportedPlatform`) | Stub (`UnsupportedPlatform`) | Stub (`UnsupportedPlatform`) | Stub (`UnsupportedPlatform`) | Stub (`UnsupportedPlatform`) | Compiles cleanly; all native calls return `Err(OsError::UnsupportedPlatform)` |

## Security & Operational Caveats

- **Literal-IP SSRF Protection (`skidact-net`)**: `skaddr2_` / `skinv2_` relay URL validation enforces `https://` and blocks literal loopback, RFC 1918 private, link-local, CGNAT, ULA, and reserved IP literals as well as `localhost` / `.local` / `.localhost` hostnames (unless `allow_private_relays = true`). DNS rebinding or hostname-to-private-IP resolution at dial time is mitigated at the network/resolver boundary.
- **Linux XWayland**: Under Wayland sessions, `skidact-os` operates via XWayland / AT-SPI2 where available; pure Wayland surfaces without XWayland or AT-SPI2 exposure cannot be captured or driven via X11/XTest.

## Build & Verify

```sh
make verify       # fmt + clippy (all feature slices) + workspace & adapter tests + dual cargo-deny + >=80% line coverage
make verify-live  # live macOS TCC e2e tests (requires SKIDACT_REQUIRE_LIVE_TCC=1 permissions)
make bench        # release p50/p95/p99/p99.95 benchmarks across core, net, and os
```

> On macOS, `Makefile` sets `SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk` when present so `ring` and `swiftc` build cleanly without Xcode.
