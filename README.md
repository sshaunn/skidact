# skidact (v0.9.0)

Zero-trust QUIC + capability-gated automation workspace (`skidact-core`, `skidact-net`, `skidact-os` + `adapters/skidact-mcp`).

- `crates/skidact-core`: Ed25519 identity (`NodeKeypair`), 0-unsafe macOS key/WAL storage (`fs_unix`), Typestate one-time/session `SKTK` tickets, crash-safe `RevocationSet` WAL, and clock traits.
- `crates/skidact-net`: `iroh` QUIC P2P/Relay transport with Client→Host capability handshake, `skinv2_` invites with SSRF/TUN guards, `PeerAddr` endpoint addressing, asymmetric RPC, opt-in priority-scheduled `uni-stream` with bounded `DropOldest`/`DropNewest` backpressure and `path_rtt`/`transport_stats`, and auto-reconnecting `PeerLink`.
- `crates/skidact-os`: OS doctor (`OsDoctor`), background accessibility tree/actions (`BackgroundAx` with macOS `NativeAx` live driver and `AXSecureTextField`/secret redaction), foreground input (`InputSession` with 3s stuck-key watchdog, RAII `Drop`, and macOS `MacOsInputBackend`), opt-in single-frame `capture` (`ScreenCapture` / `NativeScreenCapture` via `SCScreenshotManager`), opt-in privacy-aware `clipboard` (`Clipboard` / `MacOsClipboard` with `Transient`/`Concealed` markers and CAS `restore_if_unchanged`), and opt-in `mock` feature (`MockOs`, `MockCapture`, `MockClipboard`).
- `adapters/skidact-mcp`: Strict JSON parser, bounded 256 KiB NDJSON framing, `McpHost`, stdio JSON-RPC bridge, and `skidact-gate` CLI (`keygen`, `expose`, `approve`, `client`).

## Build & Verify

```sh
make verify       # fmt + clippy (all feature slices) + workspace & adapter tests + >=80% line coverage
make verify-live  # live macOS TCC e2e tests (requires SKIDACT_REQUIRE_LIVE_TCC=1 permissions)
make bench        # release p50/p95/p99/p99.95 benchmarks across core, net, and os
```

> On macOS, `Makefile` sets `SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk` when present so `ring` and `swiftc` build cleanly without Xcode.
