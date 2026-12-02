#!/usr/bin/env bash
# Verify a disposable test signature with an explicitly supplied public key.
# This is not the production cosign verifier or updater.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
if [[ $# -ne 3 ]]; then
  echo "usage: $0 ARTIFACT SIGNATURE PUBLIC_KEY_HEX" >&2
  exit 2
fi
go run ./test/release-tools verify -artifact "$1" -signature "$2" -public-key-hex "$3"
