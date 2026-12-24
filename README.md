# skidact (v0.10.1)

Zero-trust QUIC + capability-gated automation workspace (`skidact-core`, `skidact-net`, `skidact-os` + `adapters/skidact-mcp`).

- `crates/skidact-core`: Ed25519 identity (`NodeKeypair`), 0-unsafe macOS key/WAL storage (`fs_unix`), Typestate one-time/session `SKTK` tickets, crash-safe `RevocationSet` WAL (with configurable capacity and explicit `revoke`), and clock traits.
- `crates/skidact-net`: `iroh` QUIC P2P/Relay transport with Client→Host capability handshake, multi-issuer verification, dynamic peer/issuer allowlists (`allow_peer`, `revoke_peer`, `add_ticket_issuer`, `remove_ticket_issuer`), live ticket revocation enforcement, `skinv2_` invites with SSRF/TUN guards and `allow_private_relays`, `PeerAddr` endpoint addressing, asymmetric RPC, opt-in priority-scheduled `uni-stream` (`send_uni_with_priority`), RFC 9221 unreliable QUIC datagrams (`send_datagram`, `open_datagram_receiver`), `TransportStats` (`bandwidth_estimate`, `lost_packets`, `sent_packets`), `network_change`, and auto-reconnecting `PeerLink` (`LinkState`, `dial_with_refresh`, auto-rebinding `open_uni_receiver`).
- `crates/skidact-os`: OS doctor (`OsDoctor`), background accessibility tree/actions (`BackgroundAx` with `AxNode` bounds/subrole/identifier/enabled/selected/typed_value, `snapshot_subtree`, `snapshot_filtered`, non-focus-stealing `AxAction`s, per-window handle budget, dynamic-title tolerance, and `>= 12`-char secret redaction), foreground input (`InputSession` with drag watchdog refresh, `mouse_down_with_clicks`, `ScrollUnit`, `cursor_position`, and 0-unsafe UTF-16 `type_text`), opt-in single-frame `capture` (`source_rect` crop, `scale_factor_milli`, `refresh_hz`, offscreen SCK windows), opt-in privacy-aware `clipboard` (`read_uti`, `write_entries`, incomplete-snapshot restore guard), and opt-in `mock` feature.
- `adapters/skidact-mcp`: Strict JSON parser, bounded 256 KiB NDJSON framing, `McpHost`, stdio JSON-RPC bridge, and `skidact-gate` CLI (`keygen`, `expose`, `approve`, `client`).

## Build & Verify

```sh
make verify       # fmt + clippy (all feature slices) + workspace & adapter tests + >=80% line coverage
make verify-live  # live macOS TCC e2e tests (requires SKIDACT_REQUIRE_LIVE_TCC=1 permissions)
make bench        # release p50/p95/p99/p99.95 benchmarks across core, net, and os
```

> On macOS, `Makefile` sets `SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk` when present so `ring` and `swiftc` build cleanly without Xcode.
