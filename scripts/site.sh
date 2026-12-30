#!/usr/bin/env bash
# Checks the landing page (P4-11, ADR-224). It has no build step.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../site"
command -v npm >/dev/null || { echo 'site: missing npm; install the Node version in site/package.json.' >&2; exit 1; }
# Exact versions from the lock file. The .npmrc turns install scripts off.
npm ci --no-audit --no-fund
# The browsers are a separate download: npx playwright install chromium firefox webkit
npm test
