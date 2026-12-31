# P0-02: Bash is required (Linux, macOS, or Git Bash/WSL on Windows).
# setup verifies pins; use `bash scripts/setup.sh --install` to install tools.
# Ordinary tests are unprivileged; test-lab requires a dedicated Linux lab host.
SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := check

.PHONY: setup check test test-lab test-abuse fuzz build-all packages wintun console console-check site-check
setup:
	bash scripts/setup.sh

check:
	bash scripts/check.sh

test:
	@command -v go >/dev/null || { echo 'Missing Go: install the toolchain pinned in go.mod.' >&2; exit 1; }
	@test -f go.mod || { echo 'Missing go.mod: complete P0-01 first.' >&2; exit 1; }
	@echo 'Unit and non-privileged integration suites (race detector required; a supported host and C compiler are prerequisites).'
	go test -race -count=1 -v ./...

test-lab:
	@test "$$(uname -s)" = Linux || { echo 'test-lab requires an explicitly selected dedicated Linux host/VM.' >&2; exit 1; }
	@command -v ip >/dev/null || { echo 'Missing ip: install iproute2 on the Linux lab host.' >&2; exit 1; }
	@command -v nft >/dev/null || { echo 'Missing nft: install nftables on the Linux lab host.' >&2; exit 1; }
	@test "$$(id -u)" = 0 || { echo 'test-lab requires root on the dedicated Linux lab host; ordinary checks do not.' >&2; exit 1; }
	@test -f test/lab/run.sh || { echo 'Incomplete: test/lab/run.sh is missing (P0-06/P0-07).' >&2; exit 1; }
	bash test/lab/run.sh

test-abuse:
	bash scripts/test-abuse.sh

fuzz:
	bash scripts/fuzz.sh

# P4-02: needs Node and npm as pinned in console/package.json. Go builds without
# this step embed a placeholder page (ADR-215).
console:
	bash scripts/console.sh build

console-check:
	bash scripts/console.sh check

site-check:
	bash scripts/site.sh

build-all:
	bash scripts/build-all.sh

# Needs nfpm from setup. The second line inspects what the first one built (ADR-222).
packages: build-all
	rm -rf dist/packages
	bash scripts/package.sh dist dist/packages
	ZEDHUB_BUILD_DIR="$(CURDIR)/dist" ZEDHUB_PACKAGE_DIR="$(CURDIR)/dist/packages" go test -count=1 ./test/packages ./test/package-tools

# Separate from build-all, which needs no network (ADR-220).
wintun:
	bash scripts/wintun.sh
