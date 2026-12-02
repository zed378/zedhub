#!/usr/bin/env bash
# Write deterministic build metadata. This does not sign or publish an artifact.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
if [[ $# -ne 2 ]]; then
  echo "usage: $0 ARTIFACT OUTPUT_MANIFEST" >&2
  exit 2
fi
artifact=$1
output=$2
[[ -f $artifact ]] || { echo "release-manifest: artifact not found: $artifact" >&2; exit 1; }
command -v go >/dev/null || { echo 'release-manifest: missing Go' >&2; exit 1; }
command -v python3 >/dev/null || { echo 'release-manifest: missing python3' >&2; exit 1; }
revision=${SOURCE_REVISION:-$(git rev-parse --verify HEAD 2>/dev/null || echo unknown)}
go_version=$(go version | awk '{print $3}')
target=${TARGET:-unknown}
python3 - "$revision" "$go_version" "$target" "$output" <<'PY'
import json, pathlib, sys
revision, go_version, target, output = sys.argv[1:]
data = {"source_revision": revision, "go_version": go_version, "target": target}
pathlib.Path(output).write_text(json.dumps(data, separators=(",", ":")) + "\n", encoding="utf-8")
PY
echo "wrote $output"
