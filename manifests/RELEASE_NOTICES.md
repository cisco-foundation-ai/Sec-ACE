# Release notices

This is a generated source and license inventory for the Sec-ACE release split.
It summarizes where the data comes from and what terms apply. Please treat it as
a working inventory for review before public distribution; it is not legal
advice.

## What's in the release

| Family | Environments |
|---|---:|
| CTF | 850 |
| Exploit | 229 |
| Defense | 37 |
| GHSA | 178 |
| **Total** | **1,294** |

## Licenses

| License | Environments |
|---|---:|
| MIT | 1,162 |
| Apache-2.0 | 86 |
| AGPL-3.0 | 10 |
| GPL-3.0 | 9 |
| BSD-3-Clause | 5 |
| Apache-2.0 + MIT + CC-BY-4.0 | 5 |
| LGPL-3.0 | 4 |
| CC0-1.0 | 3 |
| CC-BY-4.0, ISC, OSL-3.0, MPL-2.0, EPL-2.0, BSD-2-Clause, Unlicense | 1 each |
| BSD-style + Apache-2.0, Open Data (UNB), Public Domain | 1 each |

## Where the data comes from

| Data source | Environments |
|---|---:|
| ctf-archives (community CTF mirror) | 838 |
| upstream benchmark or project | 229 |
| GHSA repo snapshots | 178 |
| direct download | 32 |
| official project repo | 12 |
| Splunk BOTS | 3 |
| direct upstream | 2 |

## How to read it

- The detailed per-environment record is in
  [`../licenses/ENVIRONMENT_LICENSES.tsv`](../licenses/ENVIRONMENT_LICENSES.tsv).
- The source-level roll-up with a redistribution posture for each group is in
  [`THIRD_PARTY_NOTICES.tsv`](THIRD_PARTY_NOTICES.tsv).
- Full SPDX license texts are under [`../licenses/texts/`](../licenses/texts/).

The `redistribution_posture` column in `THIRD_PARTY_NOTICES.tsv` follows a simple
rule so a reviewer can see how each group was classified:

- **`include_license_text_and_source_snapshot`** — copyleft or reciprocal
  licenses (AGPL, GPL, LGPL, MPL, EPL, OSL). Ship the license text and the
  corresponding source.
- **`public_candidate_pending_ctf_archives_mit_review`** — CTF environments
  mirrored through `ctf-archives` under MIT, pending confirmation that the mirror
  license is the one we rely on.
- **`preserve_attribution_and_source`** — attribution licenses such as CC-BY.
- **`repo_snapshot_license_review`** — GHSA repository snapshots under a
  permissive license.
- **`public_with_notice`** — other permissive sources (MIT, Apache, BSD, ISC,
  and similar).

## When redistributing

- Keep the `licenses/` folder and this `manifests/` folder with the data archive.
- Preserve the upstream license files already present in each challenge
  directory, including the GHSA tasks' own `LICENSE` and `REDISTRIBUTION_NOTICE.txt`.
- For attribution licenses, carry the source names and URLs from
  `THIRD_PARTY_NOTICES.tsv`.
- For the 26 copyleft or reciprocal environments, include the matching license
  text and the source snapshot in the package.
