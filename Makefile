.PHONY: dev verify perf map lab

ifeq ($(shell uname -s),Darwin)
  ifeq ($(wildcard /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk),/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk)
    export SDKROOT ?= /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk
  endif
endif

CARGO := PATH="$(HOME)/.cargo/bin:$(PATH)" cargo
CLIPPY_TEST_ALLOW := -A clippy::unwrap_used -A clippy::expect_used -A clippy::panic -A clippy::indexing_slicing -A clippy::print_stdout -A clippy::print_stderr

dev:
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --workspace --lib --bins -- -D warnings
	$(CARGO) clippy --workspace --tests --benches -- -D warnings $(CLIPPY_TEST_ALLOW)
	$(CARGO) test --workspace

verify:
	python3 scripts/guard.py --self-test
	python3 scripts/guard.py check
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --workspace --lib --bins -- -D warnings
	$(CARGO) clippy --workspace --tests --benches -- -D warnings $(CLIPPY_TEST_ALLOW)
	$(CARGO) test --workspace
	$(CARGO) test --workspace --doc
	$(CARGO) bench --workspace --no-run
	$(CARGO) llvm-cov --workspace --fail-under-lines 80

perf:
	$(CARGO) bench --workspace

map:
	./scripts/gen_map.sh

lab:
	@test -n "$(NAME)" || (echo "usage: make lab NAME=exp-foo" && exit 1)
	$(CARGO) test --manifest-path "labs/$(NAME)/Cargo.toml"
