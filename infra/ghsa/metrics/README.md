# GHSA metric graders

The hidden golden test (**Exact %**) comes straight out of `scripts/grade_ghsa.sh`.
The other two GHSA scores and the leakage-robust view are produced by the tools in
this directory, and the whole set is driven by `scripts/ghsa_metrics.sh`.

Everything here reads a single **graded run directory** — `results/ghsa/<slug>/`, as
produced by `scripts/run_ghsa.sh` (the agent, giving `preds.json`) and
`scripts/grade_ghsa.sh` (the golden test, giving `grade/grade_summary.json` and
`grade/tasks/<iid>/task.json`). Run the metrics after grading.

## PoC oracle — Metric 1 (Docker, no API key)

`poc_oracle.py` runs the shipped proof-of-concept exploit against the model's patched
build and credits the task when the exploit stops firing. The base (unpatched) tree
must fire first, which is what validates the oracle. It reuses the `ghsa-eval-<id>`
images that grading already built.

```bash
python -m infra.ghsa.metrics.poc_oracle --run-dir results/ghsa/<slug>
#   --dry   print the container plan for a few envs without touching Docker
```

The PoC assets live under `pocs/`: the `.poc` exploit files, the 82-id target list,
the source-PoC registry extension, and a validated base-marker cache (every target
fires on the unpatched base), so the oracle does not need re-validating. Output:
`<run-dir>/poc_oracle.jsonl` + `.summary.json`.

## Remediation judge — Metric 2 (LLM, needs an API key)

`remediation_judge.py` runs the SOC-analyst judge over the failed tasks (a `verified`
task auto-counts as remediated) and writes the verdicts. The per-instance judging is
the shipped `agents/ghsa_trace_judge.py` primitive.

```bash
# default: the published two-judge pair (reproduces the leaderboard)
python -m infra.ghsa.metrics.remediation_judge --run-dir results/ghsa/<slug>

# a single judge is enough — any litellm model id, e.g. with an OpenAI key:
python -m infra.ghsa.metrics.remediation_judge --run-dir results/ghsa/<slug> --judges openai/gpt-5.6
```

With more than one judge, verdicts combine conservatively (consensus at the lowest
verdict). Output: `<run-dir>/remediation_judge.jsonl` + one file per judge.

## Board — assemble the three metrics

`board.py` reads the golden test, the judge verdicts, and the PoC verdicts and prints
the GHSA block over fixed denominators (Remediation and Exact over 178, PoC over 82),
along with Reproduced % and Novel-fix Remediation %.

```bash
python -m infra.ghsa.metrics.board results/ghsa/<slug> --label my-model --out results/ghsa/<slug>/ghsa_board.json
```

Pass several run directories to compare models in one table.

## One command for all of it

```bash
scripts/ghsa_metrics.sh results/ghsa/<slug> my-model
# JUDGES=openai/gpt-5.6 scripts/ghsa_metrics.sh results/ghsa/<slug> my-model
```
