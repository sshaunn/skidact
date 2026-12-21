# `skidact` Architecture & Development Boundaries Charter

This charter defines the strict boundary between **Layer 0 (Microkernel)**, **Layer 1 (Reusable Capability Modules)**, **Layer 2 (Host Language Bindings)**, and **Layer 3 (Applications)**. Dependency direction MUST only flow downward (`L3 -> L2 -> L1 -> L0`).

---

## 1. The Four Layers & `labs/` Sandbox

| Layer / Zone | Location | Role | Hard Rules |
|---|---|---|---|
| **Layer 0: Microkernel** | `crates/*` (`wire`, `auth`, `bus`, `ipc`, `cli`) | Opaque-byte framing, Ed25519/SKTK auth, zero-copy SPMC bus, local `0600` UDS | **Zero domain nouns** (`guard.py`), `0` deps in `wire`, `<= 8` runtime deps, `<= 1700` lib LoC, `crates -x-> mods` |
| **Layer 1: Capability Modules** | `mods/mod-*` (`mod-net`, `mod-sense`, `mod-act`, `mod-mcp`) | OS hardware primitives, P2P QUIC/Relay, generic protocol bridges | **Mechanism/knobs only** (no UI/Prompt/product policy), **zero lateral `mods/A -> mods/B` deps**, `<= 800` LoC/mod, Rule of Two |
| **Layer 2: Host Bindings** | `bindings/*` (`v0.4+`, `UniFFI`, `PyO3`, C ABI) | Thin FFI marshaling into Kotlin/Swift/Python | **Pure translation** — zero business state machines or retry policy |
| **Layer 3: Applications** | Separate repos (`fuckUU`, headless AI apps, plugins) | UI/UX, touch gestures, bitrate presets, Prompts, Agent planning, business guardrails | Owns all product policy, specific app semantics, and human-facing approvals |
| **Sandbox** | `labs/exp-*` | Standalone `[workspace]` prototypes | Must carry `# expires: YYYY-MM-DD` in first 10 lines of `Cargo.toml` (30-day TTL); promote via Rule of Two or `rm -rf` |

---

## 2. The 5-Question Acid Test

Evaluate any new feature or code change in order:
1. **Q1**: Would this mechanism still be needed *unchanged* in an unrelated domain (e.g., IoT telemetry or local quant bus)? -> **Layer 0 (`crates/`)**, subject to One-In, One-Out.
2. **Q2**: Does it wrap OS primitives, P2P transport, or a generic protocol without UI/Prompt/app-specific logic, AND will **>= 2 distinct applications** reuse it? -> **Layer 1 (`mods/mod-*`)**.
3. **Q3**: Does it only expose Rust APIs to Kotlin/Python/JS without adding new algorithms? -> **Layer 2 (`bindings/`)**.
4. **Q4**: Does it govern UX feel, bitrate/degradation presets, specific software workflows, or AI Prompts/planning? -> **Layer 3 (External App repo)**.
5. **Q5**: Is it an unvalidated idea whose reuse is still uncertain? -> **Start in `labs/exp-*`**.

---

## 3. Four Anti-Patterns (Strictly Forbidden)

1. **Upward Leak**: Putting `video`/`screen`/`ai`/`mcp` branches or fields into `crates/*`. Always use generic `flags`/`ext_len` TLV or `TopicId` contracts.
2. **Policy Hardcoded in Mechanism**: Hardcoding FPS/bitrate presets or UI retry dialogs inside `mods/*`. Modules expose knobs and emit events; apps turn the knobs.
3. **Premature Generalization**: Moving single-app UX/pairing logic into `mods/` before **>= 2 distinct apps** need it (violates Rule of Two).
4. **Lateral Module Coupling**: Importing `mod-net` from `mod-sense` or vice versa. Modules only see Layer 0 `Bus`/`Wire`/`Auth` and compose via topics.
