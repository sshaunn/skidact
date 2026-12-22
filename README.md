# skidact

Minimal zero-trust QUIC + capability-gated MCP proxy (`skidact` library + `skidact-gate` CLI).

- `auth/`: Ed25519 identity (`NodeKeypair`), 0-unsafe POSIX key/WAL storage (`fs_unix`), Typestate one-time/session `SKTK` tickets, and crash-safe `RevocationSet` WAL.
- `net/`: `iroh` QUIC P2P/Relay transport with Client→Host capability handshake, `skinv2_` invites with SSRF/TUN guards, asymmetric RPC, and lean auto-reconnecting `PeerLink`.
- `gate/`: Atomic `PendingApprovalStore` (`Approved -> Executing`) and single-pass `ApprovalVerifier`.
- `mcp/`: Strict JSON parser, bounded 256 KiB NDJSON framing, `McpHost`, and stdio JSON-RPC bridge.
- `skidact-gate`: `keygen`, `expose` (`--read-only` allowlist; unlisted tools default to mutating), `approve` (zero-blind-signing + ANSI/BiDi sanitizer), and `client`.

## Build & Verify

```sh
make verify
```

> On macOS, `Makefile` sets `SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk` when present so `ring` builds cleanly without Xcode.
