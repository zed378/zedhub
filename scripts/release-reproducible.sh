#!/usr/bin/env bash
# Compare two independently produced artifact files.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
if [[ $# -ne 2 ]]; then
  echo "usage: $0 FIRST_ARTIFACT SECOND_ARTIFACT" >&2
  exit 2
fi
[[ -f $1 && -f $2 ]] || { echo 'release-reproducible: both artifacts must exist' >&2; exit 1; }
if cmp -s "$1" "$2"; then
  echo "reproducible: $(basename "$1") and $(basename "$2") match"
else
  echo "reproducibility mismatch: $(basename "$1") and $(basename "$2") differ" >&2
  exit 1
fi
