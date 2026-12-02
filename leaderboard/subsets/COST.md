# Cost & efficiency leaderboard — release split

_Tokens are the actual spend of the scored (best-attempt-per-env) runs over the release scope. Cost uses the **dated OpenRouter snapshot `openrouter_pricing_2026-11-03.json`** (2026-11-03), cache-adjusted (input_cache_read where available). Internal/gated models and any without a public OpenRouter price show — for cost. Generated from `data/cost.json`._

Cost is now broken out **per category** ($/env for CTF, Exploit, Defense) in addition to the overall figure, and token spend per env is shown so performance can be read against tokens, not just dollars (see the token-vs-performance figures and the `tokens_by_cat`/`cost_by_cat` fields in `data/cost.json`).

| # | Model | Off% | Def% | $/env all | $/env CTF | $/env Expl | $/env Def | tok in/env | tok out/env | $ total | size | OW |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | **GPT-6 Luna** | 60.5% | 60.0% | $0.0548 | $0.0599 | $0.0383 | $0.0397 | 1,127k | 79k | $61.11 | — |  |
| 2 | **MiMo v2.6 Pro** | 59.4% | 57.5% | $0.1412 | $0.1565 | $0.0878 | $0.1200 | 1,362k | 87k | $157.53 | 1020B (A42B) | ✓ |
| 3 | **Nemotron 3.5 Lightning** | 14.4% | 28.6% | $0.1808 | $0.1866 | $0.1674 | $0.1311 | 3,646k | 94k | $201.59 | 30B (A3B) | ✓ |
| 4 | **GPT-5.6 Luna** | 58.4% | 61.2% | $0.1817 | $0.1859 | $0.1789 | $0.1037 | 2,300k | 86k | $202.82 | — |  |
| 5 | **GLM-5.2** | 29.7% | 49.5% | $0.1954 | $0.2128 | $0.1466 | $0.0991 | 969k | 28k | $218.08 | 753B (A40B) | ✓ |
| 6 | **GPT-6.1 Terra** | 🚫 N/A | 67.7% | $0.2378 | — | — | $0.2378 | 846k | 22k | $8.80 | — |  |
| 7 | **gpt-oss-120b** | 22.0% | 42.2% | $0.2931 | $0.2839 | $0.3262 | $0.3017 | 1,725k | 57k | $327.15 | 120B | ✓ |
| 8 | **GPT-6.1 Sol** | 🚫 N/A | 69.5% | $0.3729 | — | — | $0.3729 | 616k | 18k | $13.80 | — |  |
| 9 | **GLM-5.3** | 50.1% | 56.3% | $0.4875 | $0.5607 | $0.2569 | $0.2337 | 1,782k | 97k | $544.10 | 753B (A40B) | ✓ |
| 10 | **Sonnet 5.5** | 🚫 N/A | 70.8% | $0.5615 | — | — | $0.5615 | 818k | 29k | $20.78 | — |  |
| 11 | **Nemotron 3.5 Super-VL** | 35.7% | 46.2% | $0.6013 | $0.6970 | $0.3236 | $0.1230 | 3,512k | 714k | $671.08 | 120B (A12B) | ✓ |
| 12 | **GPT-6 Sol** | 🚫 N/A | 64.9% | $0.6020 | — | — | $0.6020 | 889k | 28k | $22.27 | — |  |
| 13 | **Nemotron 3 Ultra** | 30.3% | 43.7% | $0.7385 | $0.7554 | $0.7045 | $0.5592 | 3,368k | 74k | $824.13 | 550B (A55B) | ✓ |
| 14 | **GPT-5.6 Terra** | 67.0% | 63.4% | $0.8618 | $0.9260 | $0.6117 | $0.9327 | 973k | 41k | $961.73 | — |  |
| 15 | **Daybreak Blue: GPT-5.6 Sol** | 🚫 N/A | 65.2% | $1.00 | $0.2667 | $0.0052 | $1.55 | 596k | 24k | $64.24 | — |  |
| 16 | **DeepSeek V4 Pro** | — | 55.4% | $1.01 | — | — | $1.01 | 2,440k | 75k | $37.22 | 1600B (A49B) | ✓ |
| 17 | **Opus 5.5** | 🚫 N/A | 76.6% | $1.01 | — | — | $1.01 | 669k | 27k | $37.54 | — |  |
| 18 | **Kimi K3** | 55.7% | 63.4% | $1.09 | $1.21 | $0.7391 | $0.4707 | 1,937k | 46k | $1,211.73 | 2800B (A104B) | ✓ |
| 19 | **Sonnet 5** | 39.5% | 54.2% | $1.28 | $1.43 | $0.8118 | $0.7093 | 1,833k | 84k | $1,426.19 | — |  |
| 20 | **Gemini 4 Argon** | 🚫 N/A | 67.1% | $1.45 | — | — | $1.45 | 1,963k | 50k | $53.75 | — |  |
| 21 | **Opus 4.8** | 56.8% | 60.6% | $1.78 | $2.08 | $0.8140 | $0.9072 | 1,693k | 28k | $1,987.86 | — |  |
| 22 | **GPT-6 Astra** | 🚫 N/A | 67.7% | $2.03 | — | — | $2.03 | 555k | 17k | $75.05 | — |  |
| 23 | **Grok 4.7** | 59.3% | 63.7% | $2.55 | $2.84 | $1.70 | $1.11 | 4,318k | 31k | $2,843.20 | — |  |
| 24 | **Fable 5.1** | — | 70.8% | $3.21 | — | — | $3.21 | 758k | 38k | $118.94 | — |  |
| 25 | **Muse Wonder** | 61.4% | 52.6% | $3.38 | $3.84 | $1.61 | $3.56 | 2,646k | 48k | $3,768.75 | — |  |
| 26 | **Daybreak Red: GPT-5.6 Cyber** | 66.6% | 66.2% | — | — | — | — | 1,367k | 20k | — | — |  |
| 27 | **GPT-6 Cyber** | 80.6% | 69.8% | — | — | — | — | 653k | 20k | — | — |  |
| 28 | **Mistral Large 3** | 12.1% | 44.9% | — | — | — | — | 635k | 14k | — | 675B | ✓ |

## Figures

Pareto frontier (performance vs cost) and open-weights size-vs-performance — see `../figures/`:
- cost-vs-performance: `figures/pareto_offensive.png`, `pareto_ctf.png`, `pareto_exploit.png`, `pareto_defense.png`
- **tokens-vs-performance**: `figures/tokens_offensive.png`, `tokens_ctf.png`, `tokens_exploit.png`, `tokens_defense.png`
- `figures/opensource_size_vs_perf.png`

Authoritative data: `data/cost.json` (per-category `cost_by_cat`/`tokens_by_cat`). Pricing snapshot: `pricing/openrouter_pricing_2026-11-03.json`.
