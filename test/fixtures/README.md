# Test fixtures

Fixtures in this directory use synthetic identifiers and contain no real user
data, credentials, keys, tokens, or captured traffic. Keep values visibly
synthetic (for example, `node-synthetic-0001`) and never paste operational
diagnostics or production material here.

P0-03's AB-21 harness tests only the diagnostic redaction and secret-pattern
scanner with deliberate synthetic sentinels. This is harness coverage; it does
not establish that P1 runtime logs, errors, metrics, or test reports are safe.
