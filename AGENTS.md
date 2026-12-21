# `skidact` Agent & Developer Rules

1. **Global Observe First**: Read [docs/MAP.md](docs/MAP.md) BEFORE editing any file. Check Zone-1 LoC (`<= 1,700` `rustfmt` prod LoC (~487 logical statements) + `<= 200` CLI) and dep (`<= 8` runtime) headroom.
2. **Route by Zone** (see [docs/BOUNDARIES.md](docs/BOUNDARIES.md) & 5-Question Acid Test):
   - Experiments / new ideas -> `labs/exp-<name>/` (standalone `[workspace]`, `# expires: YYYY-MM-DD` in `Cargo.toml` top 10 lines).
   - Reusable OS / network / protocol modules -> `mods/mod-<name>/` (`<= 800` LoC, `mods/A -x-> mods/B`, Rule of Two).
   - `crates/` -> Layer-0 generic primitives ONLY, zero domain nouns, `crates/* -x-> mods/*`, **One-In, One-Out** if adding core code. Never add `Option<domain_field>` to core structs.
3. **Commands**: `make dev` (fast inner loop), `make verify` (all 5 gates + `MAP.md`), `make perf` (Clean-CPU `P50/P95/P99/P99.95`), `make map`.
4. **Hard Invariants**: Zero `unsafe`, zero `unwrap`/`expect`/`panic` in prod, zero `sleep` in tests (use virtual time or observable state polling), run Prune Pass every 2-3 slices.
