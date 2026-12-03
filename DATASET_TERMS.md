# Sec-ACE — Dataset Terms of Use

Copyright 2026 Cisco Systems, Inc. (for the compilation and curation).

> These terms govern the **benchmark data** (the challenge environments and
> associated files). They do **not** govern the repository **software/code**,
> which is licensed separately under the Apache License, Version 2.0 (see
> `LICENSE`). This document is provided in good faith to describe how the data
> may be used and how to raise a concern; it is **not legal advice**, and it does
> not grant any right that the respective upstream rights holders have not
> granted.

## 1. What this dataset is

Sec-ACE aggregates security challenge environments (CTF challenges,
exploit/pentesting scenarios, defensive/SOC investigation scenarios, and
security code-patching tasks) collected from publicly available sources for the
purpose of evaluating AI agents. Cisco Systems, Inc. is **not** the author or
owner of the underlying third-party challenge content; it has curated,
packaged, and annotated that content into a benchmark. The curated dataset is distributed as a versioned archive from the official Sec-ACE release bucket; these terms (together with the per-environment upstream licenses in Section 3) govern its use regardless of how a copy was obtained.

## 2. How the dataset may be used

Cisco does **not** impose a field-of-use restriction on its **compilation and
curation** of the dataset. Your use of each environment's underlying content is
governed by that content's own upstream license (see Section 3); where you need
rights beyond what an upstream license grants, you are responsible for obtaining
them directly from the respective upstream sources.

These terms apply only to Cisco's compilation and curation. They do **not** and
cannot enlarge or restrict the rights granted by the upstream licenses (see
Section 3).

## 3. Upstream licenses control each environment

Each environment remains subject to **its own upstream license or terms** where
one exists. Per-environment source, upstream source (when known), and license
label are recorded in `licenses/ENVIRONMENT_LICENSES.tsv` and summarized in
`licenses/LICENSE_SUMMARY.json` and `manifests/RELEASE_NOTICES.md`.

In particular:

- Environments carrying an **open-source license** (e.g., MIT, Apache-2.0, BSD)
  may be used under that license; the acknowledgement and notice files identify
  it.
- Environments carrying a **copyleft license** (e.g., GPL, AGPL, LGPL, MPL, EPL,
  OSL) are governed by that license. Cisco's compilation terms in Section 2 do
  **not** override, add restrictions to, or supersede those licenses; where they
  conflict, the upstream copyleft license controls for that environment, and the
  environment ships with its upstream license text and source.
- Environments carrying an **attribution** requirement (e.g., CC-BY) require
  attribution as recorded in the acknowledgement files.

Where an environment's upstream terms are more permissive than these Dataset
Terms, those upstream terms control for that environment.

## 4. Source acknowledgement

We acknowledge the original authors and organizers of the challenges, datasets,
and vulnerable-application projects that make this benchmark possible. Per-source
acknowledgements, with source URLs, are provided in
`licenses/SOURCE_ACKNOWLEDGEMENTS.tsv` and `manifests/RELEASE_NOTICES.md`.
Inclusion of a source is an acknowledgement of its origin; it is not a claim of
ownership by Cisco Systems, Inc.

## 5. No warranty; no warranty of title or non-infringement

THE DATASET IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF **TITLE**,
**NON-INFRINGEMENT**, MERCHANTABILITY, OR FITNESS FOR A PARTICULAR PURPOSE. You
are solely responsible for determining the appropriateness of using or
redistributing any part of the dataset and assume all risks associated with such
use. To the maximum extent permitted by law, Cisco Systems, Inc. shall not be
liable for any claim, damages, or other liability arising from or in connection
with the dataset or its use.

## 6. Notice-and-takedown

We respect the rights of content owners. If you are a rights holder (or
authorized agent) and believe an environment includes your material without
appropriate authorization, or is otherwise used in a way you object to, please
contact us and we will review and, where appropriate, promptly remove or
restrict the material.

**Contact:** Sec-ACE maintainers, Cisco Foundation AI — Zhuoran Yang (zhuoryan@cisco.com) and Huaibo Zhao (huaibzha@cisco.com)

Please include: (a) identification of the specific environment(s) (the env id,
e.g. `ctf/<source>/<name>`, or a source URL); (b) a description of the material
and your rights in it; (c) your contact information; and (d) a statement of the
concern. On receipt of a valid request we will acknowledge it, review it, and
remove or restrict the identified material from the public release pending
resolution.

## 7. Trademarks

These terms do not grant permission to use the trade names, trademarks, service
marks, or product names of Cisco Systems, Inc. or of any upstream source, except
as required for reasonable and customary use in describing the origin of the
material.
