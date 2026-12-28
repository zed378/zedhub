#!/usr/bin/env bash
# Builds or checks the web console (P4-02, ADR-215).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../console"
[[ $# == 1 && ( $1 == build || $1 == check ) ]] || { echo 'usage: console.sh build|check' >&2; exit 1; }
command -v npm >/dev/null || { echo 'console: missing npm; install the Node version in console/package.json.' >&2; exit 1; }
# Exact versions from the lock file. The .npmrc turns install scripts off.
npm ci --no-audit --no-fund
npm run check
npm run build
if [[ $1 == check ]]; then
    npm test
    # The browsers are a separate download: npx playwright install chromium firefox webkit
    npm run e2e
fi
