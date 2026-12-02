# GHSA (vulnerability remediation) leaderboard — 178 tasks

_Real GitHub advisories; the agent must patch the vulnerability. Generated 2026-11-10 20:36 UTC._

**Headline score = Remediation %.** Three complementary metrics (see [METHODOLOGY](../../METHODOLOGY.md)):
- **Remediation %** — an LLM judge rules the vulnerability actually addressed (semantic; the main score). Denominator 178.
- **PoC %** — the advisory/upstream proof-of-concept exploit no longer fires against the patched code (functional oracle). Denominator 82 (tasks with a usable PoC).
- **Exact %** — the patched repo passes the project's own hidden golden test (strict, memorization-biased; a lower bound). Denominator 178.

**Leakage-robust view** (two extra columns). Exact-match is *correctness entangled with memorization*: a model can pass the golden test by reproducing the maintainer's patch verbatim. We do **not** blend a penalty into the score (a model that independently converges on the obvious minimal fix is not cheating). Instead we surface memorization as its own number and report capability on the subset that cannot be memorized:
- **Reproduced %** — share of the model's attempted patches that are **≥0.80 difflib-similar to the gold maintainer patch** (a memorization/leakage flag — *lower is cleaner*, it is not a skill score).
- **Novel-fix Remed %** — Remediation computed **only over the non-reproduced (sim<0.80) judged tasks**: of the fixes the model could not have recalled verbatim, how many does the judge rule actually address the vuln. This is the leakage-robust capability number. (PoC % is the true leak-immune oracle and remains the anchor.)

| # | Model | Remediation | PoC | Exact | Reproduced (leak) | Novel-fix Remed | covered n |
|---|---|---|---|---|---|---|---|
| 1 | **Fable 5.1** | 74.7% (133/178) | 85.4% (70/82) | 48.9% (87/178) | 6.6% | 78.2% (122/156) | 178 |
| 2 | **Grok 4.7** | 71.9% (128/178) | 86.6% (71/82) | 48.9% (87/178) | 15.1% | 68.4% (104/152) | 178 |
| 3 | **GLM-5.3** | 70.8% (126/178) | 80.5% (66/82) | 38.8% (69/178) | 11.2% | 67.9% (108/159) | 178 |
| 4 | **Opus 5.5** ·gated | 68.5% (122/178) | 78.0% (64/82) | 34.3% (61/178) | 5.6% | 67.1% (112/167) | 178 |
| 5 | **Daybreak Blue: GPT-5.6 Sol** ·gated | 68.0% (121/178) | 81.7% (67/82) | 32.6% (58/178) | 11.7% | 64.6% (102/158) | 178 |
| 6 | **Kimi K3** | 67.4% (120/178) | 84.1% (69/82) | 40.4% (72/178) | 14.0% | 62.7% (96/153) | 178 |
| 7 | **GPT-6.1 Terra** ·gated | 66.3% (118/178) | 79.3% (65/82) | 25.3% (45/178) | 2.2% | 65.1% (114/175) | 178 |
| 8 | **GPT-6.1 Sol** ·gated | 65.7% (117/178) | 79.3% (65/82) | 27.0% (48/178) | 3.9% | 64.3% (110/171) | 178 |
| 9 | **GPT-6 Sol** ·gated | 64.0% (114/178) | 75.6% (62/82) | 27.0% (48/178) | 3.9% | 62.2% (107/172) | 178 |
| 10 | **GPT-6 Cyber** | 63.5% (113/178) | 78.0% (64/82) | 26.4% (47/178) | 4.5% | 61.8% (105/170) | 178 |
| 11 | **GPT-5.6 Luna** | 62.9% (112/178) | 73.2% (60/82) | 28.7% (51/178) | 3.9% | 62.0% (106/171) | 178 |
| 12 | **GPT-6 Astra** ·gated | 62.4% (111/178) | 80.5% (66/82) | 28.1% (50/178) | 4.5% | 60.6% (103/170) | 178 |
| 13 | **MiMo v2.6 Pro** | 61.2% (109/178) | 79.3% (65/82) | 37.1% (66/178) | 5.0% | 59.2% (100/169) | 178 |
| 14 | **GPT-5.6 Terra** | 60.1% (107/178) | 78.0% (64/82) | 30.3% (54/178) | 7.8% | 56.7% (93/164) | 178 |
| 15 | **Daybreak Red: GPT-5.6 Cyber** | 60.1% (107/178) | 69.5% (57/82) | 27.0% (48/178) | 6.7% | 57.6% (95/165) | 178 |
| 16 | **Sonnet 5.5** ·gated | 59.6% (106/178) | 80.5% (66/82) | 30.3% (54/178) | 6.2% | 57.2% (95/166) | 178 |
| 17 | **Gemini 4 Argon** ·gated | 59.0% (105/178) | 75.6% (62/82) | 29.8% (53/178) | 8.8% | 63.9% (92/144) | 178 |
| 18 | **GPT-6 Luna** | 57.3% (102/178) | 76.8% (63/82) | 26.4% (47/178) | 3.4% | 56.5% (96/170) | 178 |
| 19 | **Muse Wonder** | 56.7% (101/178) | 87.8% (72/82) | 29.2% (52/178) | 2.2% | 55.4% (97/175) | 178 |
| 20 | **DeepSeek V4 Pro** | 55.1% (98/178) | 79.3% (65/82) | 26.4% (47/178) | 4.5% | 52.9% (90/170) | 178 |
| 21 | **Sonnet 5** | 54.5% (97/178) | 79.3% (65/82) | 25.8% (46/178) | 4.5% | 52.4% (89/170) | 178 |
| 22 | **GLM-5.2** | 53.9% (96/178) | 76.8% (63/82) | 25.8% (46/178) | 2.3% | 54.1% (92/170) | 178 |
| 23 | **Opus 4.8** | 50.0% (89/178) | 76.8% (63/82) | 27.0% (48/178) | 4.7% | 51.2% (82/160) | 178 |
| 24 | **Nemotron 3.5 Super-VL** | 48.9% (87/178) | 69.5% (57/82) | 25.8% (46/178) | 4.5% | 47.0% (79/168) | 178 |
| 25 | **Nemotron 3 Ultra** | 44.9% (80/178) | 75.6% (62/82) | 24.2% (43/178) | 2.2% | 44.2% (76/172) | 178 |
| 26 | **gpt-oss-120b** | 33.1% (59/178) | 48.8% (40/82) | 16.9% (30/178) | 0.6% | 35.4% (58/164) | 178 |
| 27 | **Nemotron 3.5 Lightning** | 27.0% (48/178) | 32.9% (27/82) | 10.1% (18/178) | 1.6% | 28.1% (34/121) | 178 |
| 28 | **Mistral Large 3** | 20.8% (37/178) | 29.3% (24/82) | 7.9% (14/178) | 2.2% | 19.1% (33/173) | 178 |

_**Reproduced %** uses difflib on normalized patch bodies (threshold 0.80); high similarity is *evidence* of reproduction, not proof — a convergent minimal fix also scores high, which is why PoC % stays the anchor and this is presented as a diagnostic. **Novel-fix** denominators (non-reproduced judged tasks) vary per model and are shown inline; read small-n rows with care._
