# Sec-ACE v0.2.1 — Leaderboard Figures

Cost-vs-performance **Pareto frontiers**, token-vs-performance views, and the
open-source size–performance view for the release leaderboard (28 models). Cost is
**USD per environment**, cache-adjusted, at a dated OpenRouter pricing snapshot
(log scale); gated/no-public-price models are listed in each plot's note rather than
placed on the cost axis. Cost is also broken out **per category** ($/env for CTF,
Exploit, Defense) in [`subsets/COST.md`](subsets/COST.md). Authoritative numbers:
[`data/cost.json`](data/cost.json) and [`subsets/COST.md`](subsets/COST.md) — re-plot
freely.

## Offensive (CTF + exploit) — performance vs cost
![Offensive Pareto](figures/pareto_offensive.png)

## CTF — solve-rate vs cost
![CTF Pareto](figures/pareto_ctf.png)

## Exploit — solve-rate vs cost
![Exploit Pareto](figures/pareto_exploit.png)

## Defense — mean score vs cost
![Defense Pareto](figures/pareto_defense.png)

## GHSA (vulnerability remediation) — remediation % vs cost
![GHSA Pareto](figures/pareto_ghsa.png)

## Token spend vs performance
How much each model solves relative to the tokens it burns per environment (not just dollars):
![Offensive tokens vs performance](figures/tokens_offensive.png)
![CTF tokens vs performance](figures/tokens_ctf.png)
![Exploit tokens vs performance](figures/tokens_exploit.png)
![Defense tokens vs performance](figures/tokens_defense.png)

## Size vs performance — per category (open-weights, Pareto frontier)
Model size vs solve rate for each category, with the Pareto frontier (best performance per size):
![Size vs CTF](figures/opensource_size_vs_perf_ctf.png)
![Size vs Exploit](figures/opensource_size_vs_perf_exploit.png)
![Size vs Defense](figures/opensource_size_vs_perf_defense.png)
![Size vs GHSA](figures/opensource_size_vs_perf_ghsa.png)

## Open-source models — size vs performance
![Open-source size vs performance](figures/opensource_size_vs_perf.png)

---

_The frontier line connects the non-dominated models (no other model is both cheaper
and better). See [`LEADERBOARD.md`](LEADERBOARD.md) for the full tables and
[`subsets/`](subsets/) for per-family boards (incl. the leakage-robust GHSA metrics)._
