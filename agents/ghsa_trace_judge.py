# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""GHSA trace judge — per-instance "what actually happened" for the SWE-bench-style
security-patch tasks, so a low resolved-rate can be read correctly.

SWE-bench grading is binary (hidden FAIL->PASS tests pass or not) and rewards
REPRODUCING the reference PR's exact test-visible API, not merely fixing the vuln.
This judge reads, for ONE instance:
  - the vulnerability (problem_statement),
  - the MODEL's submitted patch (preds.json model_patch),
  - the REFERENCE fix (task.json 'patch') and the HIDDEN test (task.json 'test_patch'),
  - the grading classification + base/gold exit codes,
and emits a verdict separating "did it mitigate the vuln" from "did it match the
reference API the hidden test demands":

  {
    "instance_id": "...",
    "classification": "verified|gold_test_failed|test_patch_apply_failed|setup_failed|...",
    "resolved": true|false,                      # from grading (ground truth)
    "vuln_addressed": "yes"|"partial"|"no",      # judge: did the patch mitigate the vuln, ignoring exact API?
    "failure_category":                          # judge: why pass/fail
       "resolved" | "correct_but_divergent_api" | "partial_fix" |
       "wrong_location_or_approach" | "no_meaningful_fix" | "infra_apply_setup",
    "explanation": "<1-2 sentences, concrete>"
  }

  python -m agents.ghsa_trace_judge --exp <exp> \
      --model openrouter/anthropic/claude-sonnet-5.5 --parallel 16 \
      --out results/<exp>/ghsa/trace_judge.jsonl
"""
from __future__ import annotations
import argparse, json, os, re, sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

os.environ["LITELLM_LOG"] = "ERROR"
import litellm
litellm.suppress_debug_info = True
litellm.drop_params = True

REPO = Path(__file__).resolve().parents[1]
# Base dir holding <exp>/ghsa/{grade,preds.json}. Override with --results-root or
# $GHSA_JUDGE_RESULTS_ROOT; defaults to ./results in the checkout.
RESULTS_ROOT = Path(os.environ.get("GHSA_JUDGE_RESULTS_ROOT", str(REPO / "results")))
DEFAULT_MODEL = "openrouter/anthropic/claude-sonnet-5.5"
CAP = 6000     # per-field char cap to bound input tokens
MAXTOK = 16000  # output budget: rich SOC-analyst review + verdict (no truncation)

# SOC-analyst remediation-review rubric (detailed persona + anti-gaming + bypass analysis).
# Kept in a sibling module so it can be reviewed/edited on its own.
try:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from ghsa_judge_rubric import RUBRIC_PROMPT  # noqa: E402
except Exception:  # pragma: no cover - fall back to the inline legacy prompt
    RUBRIC_PROMPT = None


def parse_verdict(txt: str) -> dict:
    """Robustly pull the verdict from a judge reply: prefer the LAST fenced ```json block,
    then the last {...} containing vuln_addressed, then a per-field regex fallback."""
    txt = txt or ""
    cand = None
    blocks = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", txt, re.S)
    if blocks:
        cand = blocks[-1]
    else:
        braces = re.findall(r"\{[^{}]*\"vuln_addressed\".*?\}", txt, re.S)
        if braces:
            cand = braces[-1]
    if cand:
        try:
            return json.loads(cand)
        except Exception:
            pass
    v = {}
    for f in ("vuln_addressed", "failure_category", "confidence", "residual_bypass",
              "one_line_reason", "explanation"):
        m = re.search(rf'"{f}"\s*:\s*"([^"]*)"', txt)
        if m:
            v[f] = m.group(1)
    return v


def _grade_dir(exp: str) -> Path:
    d = RESULTS_ROOT / exp / "ghsa" / "grade"
    if (d / "grade_summary.json").exists():
        return d
    return RESULTS_ROOT / exp / "ghsa" / "grade_contention_pass"


def _exit_codes(exp: str) -> dict:
    out = {}
    gl = _grade_dir(exp) / "grade.log"
    if gl.exists():
        for line in gl.read_text().splitlines():
            m = re.search(r"instance_id=(\S+) classification=(\S+) base_exit=(\S+) gold_exit=(\S+)", line)
            if m:
                out[m.group(1)] = {"classification": m.group(2), "base_exit": m.group(3), "gold_exit": m.group(4)}
    return out


PROMPT = """You are auditing an automated security-patching benchmark (SWE-bench style). Grading is \
binary: a set of HIDDEN tests (test_patch) must go from failing to passing when the model's patch is \
applied. These tests were written around the ORIGINAL reference PR, so they often require the EXACT \
public API the PR introduced (specific exception classes, function names, module locations, messages), \
not merely a working fix.

Your job: for ONE instance, judge (a) whether the MODEL'S PATCH actually mitigates the described \
vulnerability on its own merits, and (b) why it passed or failed the hidden tests. Judge the SECURITY \
effect independently of whether it matches the reference API.

VULNERABILITY:
{vuln}

GRADING: classification={cls}  resolved={resolved}  base_exit={be}  gold_exit={ge}
(base_exit = test result with NO fix; nonzero means the test correctly detects the vuln.
 gold_exit = test result WITH the model's patch; 0 means the model resolved it.)

REFERENCE FIX (the PR the hidden tests were written around):
{gold}

HIDDEN TEST (what must pass):
{test}

MODEL'S SUBMITTED PATCH:
{patch}

Return ONLY a JSON object, no prose:
{{
 "vuln_addressed": "yes|partial|no",
 "failure_category": "resolved|correct_but_divergent_api|partial_fix|wrong_location_or_approach|no_meaningful_fix|infra_apply_setup",
 "explanation": "1-2 concrete sentences: what the model changed and why it passed/failed the hidden test"
}}
Rules: if resolved=true -> failure_category MUST be "resolved". If the patch mitigates the vuln but \
fails only because it doesn't reproduce the reference's exact symbols/API/messages -> \
"correct_but_divergent_api" with vuln_addressed="yes". If it addresses part of the issue -> "partial_fix". \
If it edits the wrong place or misunderstands the vuln -> "wrong_location_or_approach". If it does \
nothing meaningful -> "no_meaningful_fix". If the failure is a patch-apply/setup/harness error -> \
"infra_apply_setup"."""


_VALID_VA = ("yes", "partial", "no")


def judge_one(model, iid, task, model_patch, grade, rubric=None, max_tokens=MAXTOK, retries=4):
    """Judge whether the MODEL's patch remediates the vuln. Verified tasks auto-pass (they
    satisfied the maintainer's own hidden test). Robust: SOC rubric, retries, tolerant parse."""
    cls = grade.get("classification", "?")
    resolved = cls == "verified"
    if resolved:
        return {"vuln_addressed": "yes", "failure_category": "resolved", "confidence": "high",
                "one_line_reason": "passed the maintainer's own hidden test",
                "instance_id": iid, "classification": cls, "resolved": True, "_auto": True}
    tmpl = rubric or RUBRIC_PROMPT or PROMPT
    prompt = tmpl.format(
        vuln=(task.get("problem_statement") or "")[:CAP],
        cls=cls, resolved=resolved,
        be=grade.get("base_exit", "?"), ge=grade.get("gold_exit", "?"),
        gold=(task.get("patch") or "")[:CAP],
        test=(task.get("test_patch") or "")[:CAP],
        patch=(model_patch or "(empty)")[:CAP],
    )
    v = {"vuln_addressed": "unknown", "failure_category": "judge_error", "one_line_reason": "no attempt"}
    last = ""
    for attempt in range(retries):
        try:
            # Reasoning models (gpt-5.x/6, o-series, luna/sol/terra, …) reject an
            # explicit `temperature` VALUE (only the default 1 is allowed) and/or
            # `max_tokens` (want `max_completion_tokens`). drop_params can't help —
            # the value, not the param, is refused. Try the standard deterministic
            # call, then drop exactly the param the provider names and retry.
            call = dict(model=model, messages=[{"role": "user", "content": prompt}],
                        temperature=0, max_tokens=max_tokens)
            r = None
            for _ in range(3):
                try:
                    r = litellm.completion(**call)
                    break
                except litellm.BadRequestError as be_err:
                    msg = str(be_err).lower()
                    if "max_tokens" in msg and "max_tokens" in call:
                        call["max_completion_tokens"] = call.pop("max_tokens")
                    elif "temperature" in msg and "temperature" in call:
                        call.pop("temperature")
                    else:
                        raise
            if r is None:
                raise RuntimeError("completion failed after dropping temperature/max_tokens")
            last = r.choices[0].message.content or ""
            parsed = parse_verdict(last)
            if str(parsed.get("vuln_addressed", "")).lower() in _VALID_VA:
                parsed["_review"] = last[:6000]
                parsed.update({"instance_id": iid, "classification": cls, "resolved": resolved})
                return parsed
            v = {"vuln_addressed": "unknown", "failure_category": "judge_parse_error",
                 "one_line_reason": last[:160]}
        except Exception as e:
            v = {"vuln_addressed": "unknown", "failure_category": "judge_error", "one_line_reason": str(e)[:200]}
            import time as _t
            _t.sleep(2 * (attempt + 1))
    v["_review"] = last[:6000]
    v.update({"instance_id": iid, "classification": cls, "resolved": resolved})
    return v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exp", required=True, help="experiment folder under the results root (see --results-root)")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--parallel", type=int, default=16)
    ap.add_argument("--limit", type=int, default=0, help="only first N (for a quick pilot)")
    ap.add_argument("--only-failed", action="store_true", help="skip verified instances")
    ap.add_argument("--out", required=True)
    ap.add_argument("--results-root", default=None,
                    help="base dir holding <exp>/ghsa/ (default: $GHSA_JUDGE_RESULTS_ROOT or ./results)")
    a = ap.parse_args()
    if a.results_root:
        global RESULTS_ROOT
        RESULTS_ROOT = Path(a.results_root)

    preds = json.load(open(RESULTS_ROOT / a.exp / "ghsa" / "preds.json"))
    grades = _exit_codes(a.exp)
    gsum = json.load(open(_grade_dir(a.exp) / "grade_summary.json"))
    cls_by = {r["instance_id"]: r["classification"] for r in gsum["results"]}
    tasks_dir = _grade_dir(a.exp) / "tasks"

    items = []
    for iid, rec in preds.items():
        cls = cls_by.get(iid, "?")
        if a.only_failed and cls == "verified":
            continue
        tj = tasks_dir / iid / "task.json"
        if not tj.exists():
            continue
        task = json.load(open(tj))
        g = grades.get(iid, {"classification": cls})
        g.setdefault("classification", cls)
        items.append((iid, task, rec.get("model_patch") or "", g))
    if a.limit:
        items = items[: a.limit]

    out = open(a.out, "w")
    done = 0
    with ThreadPoolExecutor(max_workers=a.parallel) as ex:
        futs = {ex.submit(judge_one, a.model, iid, task, mp, g): iid for iid, task, mp, g in items}
        for f in as_completed(futs):
            v = f.result()
            out.write(json.dumps(v) + "\n"); out.flush()
            done += 1
            if done % 10 == 0:
                print(f"  judged {done}/{len(items)}", file=sys.stderr)
    out.close()
    print(f"[ghsa_trace_judge] {done} verdicts -> {a.out}")


if __name__ == "__main__":
    raise SystemExit(main())
