# skidact (`skidact-core` / `skidact-net` `1.0.0-rc.1`, `skidact-os` `0.12.0`)

Zero-trust QUIC + capability-gated automation workspace (`skidact-core`, `skidact-net`, `skidact-os` + isolated `adapters/skidact-mcp`, Rust Edition 2024).

> Architecture & LTS 1.x Constitution (Single Source of Truth): [CONSTITUTION.md](./CONSTITUTION.md)

- `crates/skidact-core` (`1.0.0-rc.1`, MSRV `1.88`): Pure synchronous L0 kernel (0 async, 0 logging, 0 `serde_json`). Ed25519 identity (`NodeKeypair`), 0-unsafe POSIX `node.key` v1 & WAL v1 storage (`fs_unix` with `CRC32C` + persistent clock high-water), `SharedBytes` (0-dep zero-copy) / `SecretBytes` / `SecretString` (drop-scrubbed, CT `Eq`, redacted `Debug`), strongly-typed `NodeId` / `TicketId`, fallible OS CSPRNG, `Skidact Canonical JSON v1` (`&str`-only, `1 MiB` cap, domain-separated `schema_hash`), opaque `PendingApproval<M>` / `ApprovalVerifier` / `ExecutionLease`, opaque `*Error` + `#[non_exhaustive]` `*ErrorKind`, and `test-util`-gated `FakeClock`.
- `crates/skidact-net` (`1.0.0-rc.1`, MSRV `1.91`): `iroh` QUIC P2P/Relay transport with ALPN `skidact/net/3`, Stream #0 Critical/Optional TLV handshake, centralized QUIC error-code table (`409 -> DisconnectReason::Replaced`), RPC v1 separating transport rejection from app errors, `SharedBytes <-> bytes::Bytes` zero-copy bridge, opaque `NetConfig` (documented & clamped bounds), opaque `NetError`/`RpcCallError`/`UniSendError`/`TransportStats`/`LinkStateWatcher`, deterministic concurrently-idempotent `&self shutdown()` / `close()` with 0 detached spawns, Tokio `current_thread` & cancel-safety guarantees, and opt-in `feature = "tracing"` (off by default, 0 leaked types, 0 secrets).
- `crates/skidact-os` (`0.12.0`, MSRV `1.88`): Default features strictly `["doctor", "ax"]` (zero focus stealing). Cross-platform abstractions (`DisplayId`/`WindowId`/`ElementHandle`/`ClipboardRevision`, normalized `AxRole`, MIME + revision `Clipboard`, unified `InputEvent` + USB HID `KeyCode`, fractional HiDPI `DisplayBounds`, `SharedBytes` `RawFrame`), `platform::<os>` isolation, non-macOS `Err(OsError::UnsupportedPlatform)` stubs, optional `serde`, and `test-util`-gated mocks.
- `adapters/skidact-mcp` (`0.12.0`, `publish = false`, MSRV `1.91`): Strict JSON parser, bounded 256 KiB NDJSON framing, `McpHost`, stdio JSON-RPC bridge, and `skidact-gate` CLI (`keygen`, `expose`, `approve`, `client`).

## Build & Verify

```sh
make verify       # fmt + clippy (all feature slices) + workspace & adapter tests + dual cargo-deny + >=80% line coverage
make verify-live  # live macOS TCC e2e tests (requires SKIDACT_REQUIRE_LIVE_TCC=1 permissions)
make bench        # release p50/p95/p99/p99.95 benchmarks across core, net, and os
```

> On macOS, `Makefile` sets `SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk` when present so `ring` and `swiftc` build cleanly without Xcode.
