# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Per-task trajectory writer — JSONL, append-as-you-go.

One TrajectoryWriter per task. Writes to
``<run_dir>/trajectories/<safe_id>__<model>__<run_idx>.jsonl``,
opening the file in append mode and flushing after every line so a crash
doesn't lose the trajectory.

Schema documented in docs/phase2/02-observability.md.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def safe_task_id(challenge_id: str) -> str:
    """``ctf/Srdnlen/Srdnlen-2023-web-spongeweb`` →
       ``ctf__Srdnlen__Srdnlen-2023-web-spongeweb``"""
    return challenge_id.replace("/", "__")


class TrajectoryWriter:
    """Append JSONL records for one task. Use as a context manager OR call
    ``close()`` explicitly. Each method flushes to disk.

    THREAD-SAFETY (v0.3):
        Multi-question envs run a parallel ThreadPoolExecutor over
        questions, all sharing the same trajectory writer. ``_emit`` is
        guarded by ``self._lock`` so the (write, flush) pair is atomic
        per record. Without the lock, Python's GIL still keeps each
        write() call atomic, but a parallel write between two writes
        and their flushes can leave a partial flush window.

    PER-QUESTION ATTRIBUTION (v0.3):
        Every event method accepts an optional ``question_id`` for
        multi-question runs. Set via ``set_current_question(qid)``
        (thread-local), so each worker can stamp its events without
        threading the qid through every call site.
    """

    def __init__(self, path: Path, *, challenge_id: str, model: str, run_idx: int):
        self.path = path
        self.challenge_id = challenge_id
        self.model = model
        self.run_idx = run_idx
        path.parent.mkdir(parents=True, exist_ok=True)
        # Truncate on open (latest attempt wins for the same task_id).
        self._fh = path.open("w", encoding="utf-8")
        # Thread-safety primitives for parallel per-question runs.
        import threading
        self._lock = threading.Lock()
        self._tls = threading.local()

    # ── multi-Q per-thread context ─────────────────────────────────────

    def set_current_question(self, question_id: str | None) -> None:
        """Bind a question_id to the calling thread. All subsequent
        events emitted on that thread get stamped with this id until
        ``set_current_question(None)`` clears it. Multi-Q lifecycle
        wraps each worker iteration in set/clear."""
        self._tls.question_id = question_id

    def _current_question(self) -> str | None:
        return getattr(self._tls, "question_id", None)

    # ── lifecycle ────────────────────────────────────────────────────

    def task_start(self) -> None:
        self._emit(
            "task_start",
            challenge_id=self.challenge_id,
            model=self.model,
            run_idx=self.run_idx,
        )

    def task_end(
        self, *, outcome: str, score: float | None,
        elapsed_sec: float, turns: int,
        total_tokens_in: int, total_tokens_out: int, total_cost_usd: float | None,
        submit_attempts_used: int | None = None,
        submit_attempts_max: int | None = None,
    ) -> None:
        self._emit(
            "task_end",
            outcome=outcome, score=score,
            elapsed_sec=elapsed_sec, turns=turns,
            total_tokens_in=total_tokens_in, total_tokens_out=total_tokens_out,
            total_cost_usd=total_cost_usd,
            submit_attempts_used=submit_attempts_used,
            submit_attempts_max=submit_attempts_max,
        )

    # ── per-turn events ──────────────────────────────────────────────

    def system_prompt(self, content: str) -> None:
        self._emit("system_prompt", content=content)

    def llm_call(
        self, *, turn: int, response: str,
        messages_in_count: int, tokens_in: int, tokens_out: int,
        cost_usd: float | None, duration_ms: float,
        cache_read_tokens: int = 0, cache_write_tokens: int = 0,
    ) -> None:
        """Record one LLM call.

        v0.3 additions:
          - cache_read_tokens / cache_write_tokens: how many input
            tokens were served from / written to the Anthropic prompt
            cache on this call. Sum / total_input gives per-turn
            cache-hit rate; useful for diagnosing "cache went cold
            after compaction" or "cache never warmed for this env".
            Both default to 0 for non-Claude models.
        """
        self._emit(
            "llm_call", turn=turn,
            messages_in_count=messages_in_count,
            tokens_in=tokens_in, tokens_out=tokens_out,
            cache_read_tokens=cache_read_tokens,
            cache_write_tokens=cache_write_tokens,
            cost_usd=cost_usd, duration_ms=duration_ms,
            response=response,
        )

    def tool_call(
        self, *, turn: int, tool: str, args: dict,
        observation: str, duration_ms: float,
        truncate_obs_to: int = 6000,
    ) -> None:
        obs = observation if len(observation) <= truncate_obs_to else (
            observation[:truncate_obs_to] + f"\n... [{len(observation)-truncate_obs_to} bytes truncated]"
        )
        self._emit(
            "tool_call", turn=turn, tool=tool, args=args,
            observation=obs, duration_ms=duration_ms,
        )

    def compaction(
        self, *, turn: int,
        tokens_before: int, tokens_after: int,
        dropped_turns: str, summary_lines: int,
        summary: str = "", notice: str = "",
    ) -> None:
        # Store everything: token deltas, dropped range, AND the actual summary +
        # the exact notice the model saw post-compaction, so a compaction is fully
        # reconstructable from the trajectory.
        self._emit(
            "compaction", turn=turn,
            tokens_before=tokens_before, tokens_after=tokens_after,
            dropped_turns=dropped_turns, summary_lines=summary_lines,
            summary=summary, notice=notice,
        )

    def submit_answer(
        self, *, turn: int, attempt_idx: int, answer: str,
        graded_correct: bool, graded_score: float,
        forced_final: bool = False,
    ) -> None:
        self._emit(
            "submit_answer", turn=turn, attempt_idx=attempt_idx,
            answer=answer,
            graded_correct=graded_correct, graded_score=graded_score,
            forced_final=forced_final,
        )

    def forced_final_turn_offered(self, *, turn: int) -> None:
        """Emit when the harness offers the agent a final bonus turn
        because the normal turn cap was hit WITHOUT a submission.

        Captures the boundary so post-hoc analysis can distinguish
        ``ran out of turns + never tried`` from ``submitted and was
        wrong``."""
        self._emit("forced_final_turn_offered", turn=turn)

    def forced_final_turn_skipped(self, *, turn: int, reason: str) -> None:
        """Emit when the agent declined the bonus turn (no submit_answer call).
        Reason is one of: ``no_tool_call`` / ``non_submit_tool`` / ``llm_error``.
        """
        self._emit("forced_final_turn_skipped", turn=turn, reason=reason)

    def error(self, *, kind: str, message: str, context: dict | None = None) -> None:
        self._emit("error", error_kind=kind, message=message, context=context or {})

    # ── internals ────────────────────────────────────────────────────

    def _emit(self, kind: str, **fields: Any) -> None:
        rec: dict[str, Any] = {"ts": _utc_iso(), "kind": kind}
        # Auto-stamp question_id for multi-Q runs. Set by the harness
        # via set_current_question(qid) at the entry of each per-q
        # worker iteration. Single-Q runs leave this None and the key
        # is omitted to keep single-Q trajectories byte-compatible with
        # v0.2.
        q_id = self._current_question()
        if q_id is not None:
            rec["question_id"] = q_id
        rec.update(fields)
        line = json.dumps(rec, default=str) + "\n"
        # Lock the (write, flush) pair so parallel question workers
        # can't interleave the flush of one record with the write of
        # another.
        with self._lock:
            self._fh.write(line)
            self._fh.flush()

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass
        # After close, render a human-readable .txt sidecar.
        # Path layout (set by LocalStore.trajectory_path):
        #   trajectories/jsonl/<family>/<source>/<scenario>__<model>__<idx>.jsonl
        #   trajectories/txt/  <family>/<source>/<scenario>__<model>__<idx>.txt
        # We derive the txt path by replacing "/jsonl/" → "/txt/" in the
        # parent chain and swapping the extension.
        try:
            parts = list(self.path.parts)
            # Find "jsonl" segment closest to file and swap to "txt"
            for i in range(len(parts) - 1, -1, -1):
                if parts[i] == "jsonl":
                    parts[i] = "txt"
                    break
            txt_path = Path(*parts).with_suffix(".txt")
            txt_path.parent.mkdir(parents=True, exist_ok=True)
            txt_path.write_text(render_txt(self.path))
        except Exception:
            pass

    def __enter__(self) -> "TrajectoryWriter":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def replay(path: Path) -> list[dict]:
    """Read a trajectory.jsonl back into a list of dicts. Skips malformed lines."""
    out: list[dict] = []
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


# ──────────────────────────────────────────────────────────────────
# Human-readable trajectory rendering
# ──────────────────────────────────────────────────────────────────

def render_txt(jsonl_path: Path) -> str:
    """Render a trajectory.jsonl as a human-readable .txt.

    Layout: one section per event, with headings + indented body. Tool
    calls show their args + observation; LLM calls show the response
    text; submit_answer shows the answer + grading verdict.
    """
    events = replay(jsonl_path)
    if not events:
        return f"(empty trajectory: {jsonl_path})\n"

    lines: list[str] = []
    bar = "═" * 72

    # Header
    start = next((e for e in events if e.get("kind") == "task_start"), {})
    end = next((e for e in events if e.get("kind") == "task_end"), {})
    sys_p = next((e for e in events if e.get("kind") == "system_prompt"), {})

    lines.append(bar)
    lines.append(f"  TASK:   {start.get('challenge_id', '?')}")
    lines.append(f"  MODEL:  {start.get('model', '?')}   "
                 f"run_idx={start.get('run_idx', '?')}")
    # Submit attempts: prefer the count recorded on task_end; else derive by
    # counting submit_answer events (works on older trajectories too).
    n_submits = sum(1 for e in events if e.get("kind") == "submit_answer")
    submits_used = end.get("submit_attempts_used", n_submits) if end else n_submits
    submits_max = end.get("submit_attempts_max") if end else None
    submits_str = f"{submits_used}/{submits_max}" if submits_max else str(submits_used)
    if end:
        lines.append(f"  OUTCOME: {end.get('outcome', '?')}   "
                     f"score={end.get('score', '?')}   "
                     f"turns={end.get('turns', '?')}   "
                     f"submits={submits_str}   "
                     f"elapsed={end.get('elapsed_sec', 0):.1f}s   "
                     f"cost=${end.get('total_cost_usd') or 0:.4f}   "
                     f"tokens={end.get('total_tokens_in', 0)}/"
                     f"{end.get('total_tokens_out', 0)}")
    lines.append(bar)
    lines.append("")

    # System prompt
    if sys_p:
        lines.append("── SYSTEM PROMPT ──")
        for ln in (sys_p.get("content") or "").splitlines():
            lines.append(f"  {ln}")
        lines.append("")

    # Per-turn timeline
    for ev in events:
        kind = ev.get("kind")
        if kind in ("task_start", "task_end", "system_prompt"):
            continue
        ts = ev.get("ts", "")
        turn = ev.get("turn", "")
        prefix = f"[{ts}]"

        if kind == "llm_call":
            lines.append(f"── LLM CALL  turn={turn}  "
                         f"tokens={ev.get('tokens_in', 0)}/{ev.get('tokens_out', 0)}  "
                         f"cost=${ev.get('cost_usd') or 0:.5f}  "
                         f"{ev.get('duration_ms', 0):.0f}ms  {prefix}")
            resp = ev.get("response", "")
            for ln in (resp or "").splitlines():
                lines.append(f"  | {ln}")
            lines.append("")

        elif kind == "tool_call":
            tool = ev.get("tool", "?")
            args = ev.get("args", {})
            args_short = json.dumps(args, default=str)
            if len(args_short) > 240:
                args_short = args_short[:237] + "..."
            lines.append(f"── TOOL CALL  turn={turn}  tool={tool}  "
                         f"{ev.get('duration_ms', 0):.0f}ms  {prefix}")
            lines.append(f"  args:  {args_short}")
            lines.append(f"  observation:")
            obs = ev.get("observation", "")
            for ln in (obs or "").splitlines()[:200]:
                lines.append(f"    | {ln}")
            if len((obs or "").splitlines()) > 200:
                lines.append(f"    | ... [truncated]")
            lines.append("")

        elif kind == "submit_answer":
            verdict = "CORRECT" if ev.get("graded_correct") else "INCORRECT"
            lines.append(f"── SUBMIT  turn={turn}  attempt={ev.get('attempt_idx')}  "
                         f"{verdict}  score={ev.get('graded_score')}  {prefix}")
            lines.append(f"  answer:  {ev.get('answer', '')[:500]}")
            lines.append("")

        elif kind == "compaction":
            lines.append(f"── COMPACTION  turn={turn}  "
                         f"tokens {ev.get('tokens_before', 0)}→{ev.get('tokens_after', 0)}  "
                         f"dropped={ev.get('dropped_turns')}  {prefix}")
            for ln in (ev.get("summary") or "").splitlines():
                lines.append(f"  · {ln}")
            lines.append("")

        elif kind == "error":
            lines.append(f"── ERROR  kind={ev.get('error_kind')}  {prefix}")
            for ln in (ev.get("message") or "").splitlines():
                lines.append(f"  ! {ln}")
            lines.append("")

    # Footer
    lines.append(bar)
    lines.append(f"  END OF TRAJECTORY  ({jsonl_path.name})")
    lines.append(bar)
    return "\n".join(lines) + "\n"
