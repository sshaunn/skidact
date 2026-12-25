# skidact (v0.11.1)

Zero-trust QUIC + capability-gated automation workspace (`skidact-core`, `skidact-net`, `skidact-os` + `adapters/skidact-mcp`).

> Architecture & LTS 1.x Constitution (Single Source of Truth): [CONSTITUTION.md](./CONSTITUTION.md)

- `crates/skidact-core`: Ed25519 identity (`NodeKeypair`), 0-unsafe macOS key/WAL storage (`fs_unix`), Typestate one-time/session `SKTK v2` tickets, crash-safe `RevocationSet` WAL (with configurable capacity, torn-tail recovery, and explicit `revoke`), canonical JSON + `ApprovalVerifier`, and clock traits.
- `crates/skidact-net`: `iroh` QUIC P2P/Relay transport with Client→Host capability handshake (session tickets only; `FLAG_ONE_TIME` rejected), `CongestionControl::{Default, Bbr}` (BBRv3), multi-issuer verification, dynamic peer/issuer allowlists (`allow_peer`, `revoke_peer` closing active inbound/outbound conns, `add_ticket_issuer`, `remove_ticket_issuer`), `replace_oldest_on_peer_limit` (authenticated-before-evict `409`), `skinv2_` invites & `skaddr2_` `PeerAddr` codec with SSRF/TUN guards and `allow_private_relays`, asymmetric RPC, runtime opt-in `uni-stream` (`NetConfig::max_uni_streams > 0`, `try_send_uni_with_priority`, multi-subscriber per-topic `open_uni_receiver*`), RFC 9221 unreliable QUIC datagrams (`send_datagram`, `open_datagram_receiver`, `max_datagram_payload_size`), `TransportStats` (`bandwidth_estimate`, `lost_packets`, `sent_packets`, `path_id`, `current_mtu`), `network_change`, and auto-reconnecting `PeerLink` (`dial_with_refresh`, `dial_with_addr_refresh`, single-queue auto-rebinding receivers).
- `crates/skidact-os`: OS doctor (`OsDoctor`), background accessibility tree/actions (`BackgroundAx` with `AxConfig`/`NativeAx::with_config`, `AxNode` bounds/subrole/identifier/enabled/selected/typed_value/placeholder/help/url/focused, `snapshot_subtree`, `snapshot_filtered`, non-focus-stealing `AxAction`s including `SetInt`/`SetFloat`/`Custom`/`SetPosition`/`SetSize`, `AXIdentifier` fallback on dynamic titles, and `>= 12`-char secret redaction), foreground input (`InputSession` with drag watchdog refresh, `mouse_move_relative`, `mouse_down_with_clicks`, `ScrollUnit`, `cursor_position`, and 0-unsafe UTF-16 `type_text`), opt-in `capture` (`active_displays` without TCC, `list_displays`, `source_rect` crop, `scale_factor_milli`, `refresh_hz`, offscreen SCK windows), opt-in privacy-aware `clipboard` (`available_utis`, `read_text_with_count`, `read_uti_with_count`, `write_entries_with_options`, incomplete-snapshot restore guard), and opt-in `mock` feature.
- `adapters/skidact-mcp`: Strict JSON parser, bounded 256 KiB NDJSON framing, `McpHost`, stdio JSON-RPC bridge, and `skidact-gate` CLI (`keygen`, `expose`, `approve`, `client`).

## Build & Verify

```sh
make verify       # fmt + clippy (all feature slices) + workspace & adapter tests + cargo deny + >=80% line coverage
make verify-live  # live macOS TCC e2e tests (requires SKIDACT_REQUIRE_LIVE_TCC=1 permissions)
make bench        # release p50/p95/p99/p99.95 benchmarks across core, net, and os
```

> On macOS, `Makefile` sets `SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk` when present so `ring` and `swiftc` build cleanly without Xcode.
