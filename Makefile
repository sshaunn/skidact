.PHONY: dev deny verify-fast verify verify-live bench

ifeq ($(shell uname -s),Darwin)
  ifeq ($(wildcard /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk),/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk)
    export SDKROOT ?= /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk
  endif
endif

CARGO := PATH="$(HOME)/.cargo/bin:$(PATH)" cargo

dev:
	$(CARGO) fmt --all -- --check
	$(CARGO) fmt --manifest-path adapters/skidact-mcp/Cargo.toml -- --check
	$(CARGO) clippy --workspace --all-targets -- -D warnings
	$(CARGO) clippy --workspace --all-features --all-targets -- -D warnings
	$(CARGO) clippy -p skidact-os --no-default-features --all-targets -- -D warnings
	$(CARGO) clippy -p skidact-os --no-default-features --features doctor --all-targets -- -D warnings
	$(CARGO) clippy -p skidact-os --no-default-features --features ax --all-targets -- -D warnings
	$(CARGO) clippy -p skidact-os --no-default-features --features test-util --all-targets -- -D warnings
	$(CARGO) clippy -p skidact-os --no-default-features --features foreground-input --all-targets -- -D warnings
	$(CARGO) clippy -p skidact-os --no-default-features --features capture --all-targets -- -D warnings
	$(CARGO) clippy -p skidact-os --no-default-features --features clipboard --all-targets -- -D warnings
	$(CARGO) clippy -p skidact-os --no-default-features --features "capture,test-util" --all-targets -- -D warnings
	$(CARGO) clippy -p skidact-os --no-default-features --features "clipboard,test-util" --all-targets -- -D warnings
	$(CARGO) clippy -p skidact-os --no-default-features --features "doctor,test-util" --all-targets -- -D warnings
	$(CARGO) clippy -p skidact-os --no-default-features --features "ax,test-util" --all-targets -- -D warnings
	$(CARGO) clippy -p skidact-os --no-default-features --features "foreground-input,test-util" --all-targets -- -D warnings
	$(CARGO) clippy -p skidact-os --no-default-features --features "default,test-util" --all-targets -- -D warnings
	$(CARGO) clippy -p skidact-os --no-default-features --features "default,serde,test-util" --all-targets -- -D warnings
	$(CARGO) clippy -p skidact-os --no-default-features --features serde --all-targets -- -D warnings
	$(CARGO) clippy --manifest-path adapters/skidact-mcp/Cargo.toml --all-targets -- -D warnings

deny:
	$(CARGO) deny check
	$(CARGO) deny --config deny.toml --manifest-path adapters/skidact-mcp/Cargo.toml check

verify-fast: dev
	$(CARGO) test --workspace
	$(CARGO) test --workspace --all-features
	$(CARGO) test --workspace --doc
	$(CARGO) test --manifest-path adapters/skidact-mcp/Cargo.toml

verify: verify-fast deny
	$(CARGO) llvm-cov --workspace --all-features --fail-under-lines 80
	$(CARGO) llvm-cov --manifest-path adapters/skidact-mcp/Cargo.toml --fail-under-lines 80

verify-live:
	SKIDACT_REQUIRE_LIVE_TCC=1 $(CARGO) test -p skidact-os --all-features --test live_macos -- --nocapture

bench:
	$(CARGO) bench --workspace --all-features
