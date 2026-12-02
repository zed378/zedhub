#!/usr/bin/env bash
# Verify a disposable Ed25519 test signature or an offline Sigstore bundle via sigstore-go (ADR-052).
# Production signer identity literals remain open under SG-09.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
command -v go >/dev/null || { echo 'release-verify: missing Go' >&2; exit 1; }
go_bin="$(go env GOROOT)/bin/go"
[[ -x $go_bin ]] || { echo "release-verify: missing Go binary at $go_bin" >&2; exit 1; }

if [[ ${1:-} == --self-test ]]; then
  if [[ $# -ne 1 ]]; then
    echo "usage: $0 --self-test" >&2
    exit 2
  fi
  GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$go_bin" run ./test/release-tools self-test
  exit 0
fi

if [[ ${1:-} == --sigstore ]]; then
  if [[ $# -ne 6 ]]; then
    echo "usage: $0 --sigstore ARTIFACT BUNDLE TRUSTED_ROOT ISSUER SUBJECT" >&2
    exit 2
  fi
  GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$go_bin" run ./test/release-tools verify-sigstore \
    -artifact "$2" -bundle "$3" -trusted-root "$4" -issuer "$5" -subject "$6"
  exit 0
fi

if [[ $# -ne 3 ]]; then
  echo "usage: $0 ARTIFACT SIGNATURE PUBLIC_KEY_HEX | $0 --sigstore ARTIFACT BUNDLE TRUSTED_ROOT ISSUER SUBJECT | $0 --self-test" >&2
  exit 2
fi
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off "$go_bin" run ./test/release-tools verify -artifact "$1" -signature "$2" -public-key-hex "$3"
