# `skidact` Agent Instructions

- **Architecture & Boundaries**: Read [README.md](README.md) and [docs/WIRE_SPEC.md](docs/WIRE_SPEC.md) before adding code. Route experiments to `labs/exp-*`, reusable OS/network modules to `mods/mod-*`, and keep `crates/*` strictly domain-free.
- **Commands**: `make dev` (fast check), `make verify` (full gate + `llvm-cov >= 80%`), `make perf` (Clean-CPU tail-latency gate), `make lab NAME=exp-foo`.
- **Gotchas**:
  - On macOS, invoke `make` (it sets `SDKROOT` to avoid CommandLineTools beta `tapi` linker failures).
  - Never use `std::thread::sleep` / `tokio::time::sleep` (enforced by `clippy.toml`); use Tokio virtual time or observable state.
  - Inspect dependency topology anytime with `cargo tree --workspace --depth 1 --edges normal --no-dedupe`.
