# `leaderboard/` — Public Aggregation + Publishing API

Python package for rolling up `results/` into shareable artifacts:
attempt summaries, leaderboard tables, model-vs-model comparisons, and
HuggingFace dataset uploads.

**→ See [`METRICS.md`](METRICS.md) for the exact definition of every reported
metric and the evaluation protocol (caps, grading, outcome taxonomy, exclusions).**

## Modules

| Module | What |
|---|---|
| `analyze.py` | Multi-dimension slicing of a single run's `results.jsonl` (by source, year, category, difficulty…) |
| `aggregate.py` | Walks `results/<class>/*/` → emits `by_attempt.jsonl`, `by_env.jsonl`, `SUMMARY.md` |
| `render.py` | Per-class leaderboard table (Markdown) — latest attempt per model, ranked by solve rate |
| `visualize.py` | **Self-contained HTML leaderboard** — ranked table + capability-matrix heatmap + by-family/difficulty/category/source/contest charts; multi-model; offline (no CDN) |
| `compare.py` | Variance / regression detection — same model across multiple attempts |
| `hf_upload.py` | Push an attempt's denormalized records to `fdtn-ai/Sec-ACE-traces` |

## Usage

```bash
# Single-attempt slice (per-source, per-year, per-difficulty…)
python -m leaderboard.analyze --run-dir results/canonical/<slug>

# Aggregate all attempts under a class
python -m leaderboard.aggregate --class canonical

# Render leaderboard table (Markdown, one row per model, latest attempt)
python -m leaderboard.render --class canonical
python -m leaderboard.render --class eval-full --family ctf

# Render the HTML leaderboard (all detailed breakdowns; multi-model auto)
python -m leaderboard.visualize --class leaderboard
#   → results/leaderboard/_aggregate/leaderboard.html

# Compare a model across runs (variance detection)
python -m leaderboard.compare --class canonical --model gpt-5.4-mini

# Upload an attempt's traces to HF
python -m leaderboard.hf_upload --attempt-dir results/canonical/<slug>

# (Backing up attempts to GCS/HuggingFace is handled by a maintainer-internal tool.)
```

See `docs/PUBLISHING.md` for the full publishing flow and
[`METRICS.md`](METRICS.md) for what each number means.
