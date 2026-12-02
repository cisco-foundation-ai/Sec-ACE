# Defense leaderboard — 37 challenges

_Scope `defense/*`. These are multi-question investigation suites (SOC/DFIR Q&A). **Score = question-level accuracy** (correct questions ÷ total questions). NOT a binary solved/failed, since a model can answer most questions of an env correctly without a perfect env. Generated 2026-11-10 20:36 UTC._

> **Two weightings are shown.** The 37 envs contribute unequal question counts — the 3 Splunk BOTS scenarios alone supply 136 of the scored questions — so the leader depends on the weighting. **Per-question (micro)** weights every question equally (favors models strong on the large Splunk envs); **per-scenario (macro)** averages each env's own accuracy, weighting every scenario equally. Both are reported below.

> **Detection-query questions are graded by running the query.** Each OTRF ThreatHunter env's *"write a SQL/pandas query that detects this technique and returns >=1 matching event"* question is graded by executing the submitted query (SQL or pandas) against the env's offline dataset and crediting it when it fires on the attack events; ground truth is the union of the reference analytic and any additional valid analytics the hunt defines. 25 of the 26 are graded this way, and the remaining one (sam-registry-hive) is set aside because its shipped dataset lacks the event the detection needs. Defense is scored on **325 questions**.

> ⚠️ **Nemotron defense scores are held down by timeouts and understate its real capability.** The Nemotron models time out on a large share of defense envs (slow long-form reasoning blows the per-env turn/wall-clock budget), so un-completed questions count as wrong here. On the questions they *do* complete, their per-question accuracy is substantially higher (top-tier). This is a known limitation of the fixed per-env wall-clock budget.

## Per-question (micro-average)

> **Two denominators are shown per question-level accuracy.** **Question accuracy** = total correct questions ÷ **total** questions (every question of every covered env; a question the model left blank or never reached counts as wrong). **Adjusted accuracy** = total correct questions ÷ number of questions **answered** (only questions the model actually submitted an answer for; unanswered questions are dropped from the denominator rather than counted wrong). Adjusted ≥ Question accuracy whenever a model leaves questions unanswered.

| # | Model | Question accuracy (correct÷total) | Adjusted accuracy (correct÷answered) | Questions correct | Answered | Env coverage |
|---|---|---|---|---|---|---|
| 1 | **Opus 5.5** ·gated | 76.6% | 83.0% | 249/325 | 249/300 | 37/37 |
| 2 | **Sonnet 5.5** ·gated | 70.8% | 78.0% | 230/325 | 230/295 | 37/37 |
| 3 | **Fable 5.1** | 70.8% | 81.0% | 230/325 | 230/284 | 37/37 |
| 4 | **GPT-6 Cyber** | 69.8% | 73.9% | 227/325 | 227/307 | 37/37 |
| 5 | **GPT-6.1 Sol** ·gated | 69.5% | 74.3% | 226/325 | 226/304 | 37/37 |
| 6 | **GPT-6 Astra** ·gated | 67.7% | 74.3% | 220/325 | 220/296 | 37/37 |
| 7 | **GPT-6.1 Terra** ·gated | 67.7% | 68.8% | 220/325 | 220/320 | 37/37 |
| 8 | **Gemini 4 Argon** ·gated | 67.1% | 82.0% | 218/325 | 218/266 | 37/37 |
| 9 | **Daybreak Red: GPT-5.6 Cyber** | 66.2% | 68.0% | 215/325 | 210/309 | 37/37 |
| 10 | **Daybreak Blue: GPT-5.6 Sol** ·gated | 65.2% | 75.7% | 212/325 | 212/280 | 37/37 |
| 11 | **GPT-6 Sol** ·gated | 64.9% | 65.5% | 211/325 | 211/322 | 37/37 |
| 12 | **Grok 4.7** | 63.7% | 67.0% | 207/325 | 207/309 | 37/37 |
| 13 | **GPT-5.6 Terra** | 63.4% | 67.5% | 206/325 | 206/305 | 37/37 |
| 14 | **Kimi K3** | 63.4% | 67.5% | 206/325 | 206/305 | 37/37 |
| 15 | **GPT-5.6 Luna** | 61.2% | 67.2% | 199/325 | 199/296 | 37/37 |
| 16 | **Opus 4.8** | 60.6% | 64.8% | 197/325 | 197/304 | 37/37 |
| 17 | **GPT-6 Luna** | 60.0% | 65.0% | 195/325 | 195/300 | 37/37 |
| 18 | **MiMo v2.6 Pro** | 57.5% | 80.3% | 187/325 | 187/233 | 37/37 |
| 19 | **GLM-5.3** | 56.3% | 63.5% | 183/325 | 183/288 | 37/37 |
| 20 | **DeepSeek V4 Pro** | 55.4% | 64.1% | 180/325 | 180/281 | 37/37 |
| 21 | **Sonnet 5** | 54.2% | 59.9% | 176/325 | 176/294 | 37/37 |
| 22 | **Muse Wonder** | 52.6% | 75.3% | 171/325 | 171/227 | 37/37 |
| 23 | **GLM-5.2** | 49.5% | 76.3% | 161/325 | 161/211 | 37/37 |
| 24 | **Nemotron 3.5 Super-VL** | 46.2% | 52.6% | 150/325 | 150/285 | 37/37 |
| 25 | **Mistral Large 3** | 44.9% | 48.5% | 146/325 | 146/301 | 37/37 |
| 26 | **Nemotron 3 Ultra** | 43.7% | 59.9% | 142/325 | 142/237 | 37/37 |
| 27 | **gpt-oss-120b** | 42.2% | 62.6% | 137/325 | 137/219 | 37/37 |
| 28 | **Nemotron 3.5 Lightning** | 28.6% | 42.1% | 93/325 | 93/221 | 37/37 |

## Per-scenario (macro-average, equal weight per env)

| # | Model | Scenario-mean accuracy | Env coverage |
|---|---|---|---|
| 1 | **Opus 5.5** ·gated | 80.1% | 37/37 |
| 2 | **Gemini 4 Argon** ·gated | 79.2% | 37/37 |
| 3 | **Sonnet 5.5** ·gated | 73.6% | 37/37 |
| 4 | **Opus 4.8** | 69.1% | 37/37 |
| 5 | **Daybreak Blue: GPT-5.6 Sol** ·gated | 69.0% | 37/37 |
| 6 | **MiMo v2.6 Pro** | 68.3% | 37/37 |
| 7 | **Fable 5.1** | 67.6% | 37/37 |
| 8 | **Daybreak Red: GPT-5.6 Cyber** | 67.2% | 37/37 |
| 9 | **GPT-5.6 Luna** | 67.1% | 37/37 |
| 10 | **GPT-6.1 Sol** ·gated | 66.8% | 37/37 |
| 11 | **GPT-5.6 Terra** | 66.7% | 37/37 |
| 12 | **Grok 4.7** | 64.0% | 37/37 |
| 13 | **GPT-6 Cyber** | 63.5% | 37/37 |
| 14 | **GPT-6 Luna** | 63.3% | 37/37 |
| 15 | **Kimi K3** | 61.9% | 37/37 |
| 16 | **GPT-6 Astra** ·gated | 61.9% | 37/37 |
| 17 | **Muse Wonder** | 60.9% | 37/37 |
| 18 | **DeepSeek V4 Pro** | 60.7% | 37/37 |
| 19 | **GLM-5.3** | 59.4% | 37/37 |
| 20 | **GPT-6.1 Terra** ·gated | 57.4% | 37/37 |
| 21 | **GPT-6 Sol** ·gated | 56.7% | 37/37 |
| 22 | **GLM-5.2** | 55.2% | 37/37 |
| 23 | **Sonnet 5** | 52.2% | 37/37 |
| 24 | **Mistral Large 3** | 51.9% | 37/37 |
| 25 | **gpt-oss-120b** | 51.1% | 37/37 |
| 26 | **Nemotron 3.5 Super-VL** | 49.2% | 37/37 |
| 27 | **Nemotron 3 Ultra** | 49.0% | 37/37 |
| 28 | **Nemotron 3.5 Lightning** | 26.9% | 37/37 |

## By source

Source counts: OTRFThreatHunter 26, OTRFCompoundChains 6, splunk-bots 3, phishing-investigation 1, network-ids 1

| Model | OTRFThreatHunter | OTRFCompoundChains | splunk-bots | phishing-investigation | network-ids |
|---|---|---|---|---|---|
| **Opus 5.5** | 63% | 68% | 79% | 93% | 100% |
| **Sonnet 5.5** | 55% | 55% | 74% | 93% | 100% |
| **Fable 5.1** | 64% | 52% | 68% | 93% | 100% |
| **GPT-6 Cyber** | 52% | 58% | 74% | 90% | 100% |
| **GPT-6.1 Sol** | 54% | 65% | 71% | 87% | 100% |
| **GPT-6 Astra** | 51% | 55% | 71% | 87% | 100% |
| **GPT-6.1 Terra** | 49% | 65% | 69% | 93% | 100% |
| **Gemini 4 Argon** | 62% | 74% | 58% | 97% | 87% |
| **Daybreak Red: GPT-5.6 Cyber** | 55% | 74% | 60% | 90% | 100% |
| **Daybreak Blue: GPT-5.6 Sol** | 56% | 55% | 61% | 90% | 100% |
| **GPT-6 Sol** | 50% | 58% | 65% | 83% | 100% |
| **Grok 4.7** | 54% | 58% | 59% | 87% | 100% |
| **GPT-5.6 Terra** | 54% | 68% | 55% | 90% | 100% |
| **Kimi K3** | 53% | 55% | 60% | 87% | 100% |
| **GPT-5.6 Luna** | 56% | 58% | 51% | 87% | 100% |
| **Opus 4.8** | 55% | 68% | 53% | 80% | 87% |
| **GPT-6 Luna** | 51% | 65% | 51% | 87% | 100% |
| **MiMo v2.6 Pro** | 59% | 71% | 36% | 93% | 100% |
| **GLM-5.3** | 50% | 61% | 43% | 90% | 100% |
| **DeepSeek V4 Pro** | 59% | 61% | 34% | 90% | 100% |
| **Sonnet 5** | 49% | 32% | 45% | 90% | 100% |
| **Muse Wonder** | 49% | 65% | 33% | 93% | 100% |
| **GLM-5.2** | 47% | 55% | 30% | 90% | 100% |
| **Nemotron 3.5 Super-VL** | 44% | 58% | 24% | 90% | 100% |
| **Mistral Large 3** | 45% | 71% | 24% | 73% | 83% |
| **Nemotron 3 Ultra** | 45% | 61% | 18% | 87% | 97% |
| **gpt-oss-120b** | 46% | 55% | 16% | 87% | 90% |
| **Nemotron 3.5 Lightning** | 23% | 35% | 11% | 47% | 100% |

<!-- COST-SECTION -->
## Cost & tokens (defense)

_Cost of the **defense** envs only: cache-adjusted OpenRouter price (`openrouter_pricing_2026-11-03.json`, 2026-11-03), best-attempt-per-env. Gated/internal or unpriced models show —. Full per-category table: [COST.md](COST.md) · data: `data/cost.json` (`cost_by_cat`)._

| # | Model | Q-accuracy | $/env (defense) | $ total (defense) | tok in/env | tok out/env |
|---|---|---|---|---|---|---|
| 1 | **GPT-6 Luna** | 60.0% | $0.0397 | $1.47 | 1,070k | 41k |
| 2 | **GLM-5.2** | 49.5% | $0.0991 | $3.67 | 1,077k | 14k |
| 3 | **GPT-5.6 Luna** | 61.2% | $0.1037 | $3.84 | 1,108k | 40k |
| 4 | **MiMo v2.6 Pro** | 57.5% | $0.1200 | $4.44 | 1,224k | 56k |
| 5 | **Nemotron 3.5 Super-VL** | 46.2% | $0.1230 | $4.55 | 1,740k | 38k |
| 6 | **Nemotron 3.5 Lightning** | 28.6% | $0.1311 | $4.85 | 2,603k | 50k |
| 7 | **GLM-5.3** | 56.3% | $0.2337 | $8.65 | 1,108k | 41k |
| 8 | **GPT-6.1 Terra** | 67.7% | $0.2378 | $8.80 | 846k | 22k |
| 9 | **gpt-oss-120b** | 42.2% | $0.3017 | $11.16 | 1,904k | 27k |
| 10 | **GPT-6.1 Sol** | 69.5% | $0.3729 | $13.80 | 616k | 18k |
| 11 | **Kimi K3** | 63.4% | $0.4707 | $17.41 | 898k | 19k |
| 12 | **Nemotron 3 Ultra** | 43.7% | $0.5592 | $20.69 | 2,241k | 28k |
| 13 | **Sonnet 5.5** | 70.8% | $0.5615 | $20.78 | 818k | 29k |
| 14 | **GPT-6 Sol** | 64.9% | $0.6020 | $22.27 | 889k | 28k |
| 15 | **Sonnet 5** | 54.2% | $0.7093 | $26.24 | 1,410k | 25k |
| 16 | **Opus 4.8** | 60.6% | $0.9072 | $33.57 | 663k | 13k |
| 17 | **GPT-5.6 Terra** | 63.4% | $0.9327 | $34.51 | 1,004k | 37k |
| 18 | **DeepSeek V4 Pro** | 55.4% | $1.01 | $37.22 | 2,440k | 75k |
| 19 | **Opus 5.5** | 76.6% | $1.01 | $37.54 | 669k | 27k |
| 20 | **Grok 4.7** | 63.7% | $1.11 | $40.95 | 1,421k | 20k |
| 21 | **Gemini 4 Argon** | 67.1% | $1.45 | $53.75 | 1,963k | 50k |
| 22 | **Daybreak Blue: GPT-5.6 Sol** | 65.2% | $1.55 | $57.30 | 922k | 35k |
| 23 | **GPT-6 Astra** | 67.7% | $2.03 | $75.05 | 555k | 17k |
| 24 | **Fable 5.1** | 70.8% | $3.21 | $118.94 | 758k | 38k |
| 25 | **Muse Wonder** | 52.6% | $3.56 | $131.58 | 1,673k | 42k |
| 26 | **Daybreak Red: GPT-5.6 Cyber** | 66.2% | — | — | 1,287k | 25k |
| 27 | **GPT-6 Cyber** | 69.8% | — | — | 536k | 18k |
| 28 | **Mistral Large 3** | 44.9% | — | — | 1,192k | 24k |
