# License and source notices

This folder documents where every environment in the Sec-ACE release comes from
and the license it carries. It covers all **1,294** release environments
(850 CTF · 229 Exploit · 37 Defense · 178 GHSA).

## What's here

- **`ENVIRONMENT_LICENSES.tsv`** — one row per environment, with its family,
  source, the place we obtained it (`data_source`), the recorded license, the
  upstream URL, and the evidence URL we relied on. This is the detailed record;
  when you want to know about a single environment, look here.
- **`SOURCE_ACKNOWLEDGEMENTS.tsv`** — the same information rolled up by source,
  so each upstream project appears once with its environment count and a few
  example IDs.
- **`LICENSE_SUMMARY.json`** — counts by family, by license, and by data source.
- **`NON_STANDARD_LICENSES.md`** — the handful of labels that need a little extra
  context because they don't map to a single SPDX text.
- **`texts/`** — the full text of each standard SPDX license that appears in the
  release.
- **`SPLUNK_LICENSE.md`** — the Splunk BOTS dataset license, which the Defense
  Splunk environments ask you to accept at first launch.

## How to read the license column

Most CTF environments come through the community
[`ctf-archives`](https://github.com/sajjadium/ctf-archives) mirror and are
recorded as MIT, which is the license that mirror publishes under. The
`data_source` column makes that path explicit, and the evidence URL points at
the exact mirror location, so a reviewer can trace each claim back to its
source. Exploit, Defense, and GHSA environments mostly come straight from the
upstream project and carry that project's own license.

## Copyleft environments

Twenty-six environments are under a copyleft or reciprocal license (AGPL-3.0,
GPL-3.0, LGPL-3.0, MPL-2.0, EPL-2.0, OSL-3.0). For the GHSA tasks among them,
each task directory ships the upstream `LICENSE` and a
`REDISTRIBUTION_NOTICE.txt` alongside the complete corresponding source, as those
licenses require. The grouped list lives in
[`../manifests/THIRD_PARTY_NOTICES.tsv`](../manifests/THIRD_PARTY_NOTICES.tsv).

## Keeping the notices with the data

Please keep this folder next to any copy of the data you distribute. Together
with the per-challenge files it gives downstream users the source, license,
upstream URL, and license texts needed to understand and respect the terms of
everything in the release.
