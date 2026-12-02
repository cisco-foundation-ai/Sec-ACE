# Source-specific license labels

A few environments carry a license label that does not map to a single SPDX
identifier with one matching file under `texts/`. We still list them in the
acknowledgements with their source URL and per-environment provenance, so the
origin and terms stay traceable. Where a label combines several licenses, the
individual SPDX texts it draws on are included under `texts/`.

Labels present in the release set:

- `BSD-style + Apache-2.0` — 1 environment
- `Open Data (UNB)` — 1 environment
- `Public Domain` — 1 environment

For the combined label, the component texts (`BSD-*`, `Apache-2.0`) live in
`texts/`. For `Open Data (UNB)` and `Public Domain`, the terms travel with the
environment's own source URL recorded in
[`ENVIRONMENT_LICENSES.tsv`](ENVIRONMENT_LICENSES.tsv).
