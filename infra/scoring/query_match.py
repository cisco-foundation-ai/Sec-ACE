# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Executable grader for detection-query questions (``grading: query_returns_match``).

Threat-hunting questions (OTRF ThreatHunter-Playbook) ask the agent to *write a
SQL or pandas query that detects the technique and returns at least one matching
event from the malicious dataset*. The correct answer is NOT a fixed string —
many different queries (and different valid telemetry sources) detect the same
attack. Grading by exact text match (the old silent fallback) scored every
semantically-correct-but-differently-worded query as 0.

This grader **executes** the submitted query against the environment's offline
dataset and credits it when it actually fires on the attack:

  pass = the submission (SQL *or* pandas) executes AND returns a non-trivial
         filtered set of events (>=1 row, not the whole table) AND that set
         overlaps the reference (malicious) event set on a stable row id.

Ground truth is the UNION of the reference query (``answer``) and any
``accept_queries`` the challenge declares — several OTRF hunts have more than one
valid analytic (e.g. detect local PowerShell execution via the PowerShell
operational log *or* via Sysmon process creation of powershell.exe), and a model
that validly detects the technique by a different-but-correct analytic is
credited.

Row identity is projection-independent: every row gets a synthetic ``__rid__``.
For SQL we re-run just the submission's WHERE clause (``SELECT __rid__ ... WHERE
<where>``) so the model's SELECT list does not matter; for pandas we take the
result's ``__rid__`` column or its preserved row index.

Datasets are Mordor JSON Lines in one of two shapes: already-flat enriched
records (``EventID``/``Channel``/``TargetObject`` at top level) or raw nested
winlogbeat (``event_data``/``event_id``/``log_name``). Both are normalized to a
single wide table with enriched names + raw aliases, so the reference and the
models' varied column choices both resolve. Reference queries are Spark-SQL
(backtick identifiers, double-quoted string literals, ``RLIKE``), normalized to
duckdb here.

If the (unioned) reference cannot match its own shipped data, the question is
EXCLUDED (scored N/A, dropped from the denominator) rather than counted wrong —
we never penalize a model for a broken key.
"""
from __future__ import annotations

import ast
import contextlib
import io
import os
import re
from typing import Any

# EXCLUDE sentinel: question should be dropped from scoring (broken key).
EXCLUDE = "__EXCLUDE__"

# Table-name aliases the reference or a model might use for the event table.
_ALIASES = ["dataTable", "sparkTable", "dataset", "events", "telemetry", "logs",
            "data", "df_table", "sysmon", "security"]

# raw winlogbeat -> enriched (OTRF) column aliases (keep both names available)
_ALIAS_MAP = {
    "event_id": "EventID", "log_name": "Channel", "computer_name": "Hostname",
    "message": "Message", "record_number": "RecordNumber", "process_id": "ProcessId",
    "thread_id": "ThreadID", "task": "Task", "opcode": "Opcode",
    "provider_guid": "ProviderGuid", "source_name": "SourceName", "version": "Version",
}

# modules a submitted pandas snippet may import (everything else is blocked)
_ALLOWED_IMPORTS = {"pandas", "numpy", "re", "json", "datetime", "math",
                    "collections", "itertools", "functools", "ipaddress"}

# (df, con, total) cache keyed by (path, mtime)
_TABLE_CACHE: dict = {}


def _lazy_engine():
    import duckdb  # noqa: F401
    import pandas as pd  # noqa: F401
    return duckdb, pd


def _build_table(dataset_path: str):
    key = (dataset_path, os.path.getmtime(dataset_path))
    hit = _TABLE_CACHE.get(key)
    if hit is not None:
        return hit
    duckdb, pd = _lazy_engine()
    df = pd.read_json(dataset_path, lines=True)
    # raw nested winlogbeat: promote event_data.* to top level, add enriched aliases
    if "event_data" in df.columns:
        ed = pd.json_normalize(df["event_data"]).reset_index(drop=True)
        df = df.reset_index(drop=True)
        for c in ed.columns:
            if c not in df.columns:
                df[c] = ed[c]
        for raw, enr in _ALIAS_MAP.items():
            if raw in df.columns and enr not in df.columns:
                df[enr] = df[raw]
        df = df.copy()  # de-fragment after column promotion
    df.insert(0, "__rid__", range(len(df)))
    con = duckdb.connect()
    con.register("rawtbl", df)
    for a in _ALIASES:
        con.execute(f'CREATE VIEW "{a}" AS SELECT * FROM rawtbl')
    out = (df, con, len(df))
    _TABLE_CACHE[key] = out
    return out


def normalize_sql(q: str, columns=None) -> str:
    """Normalize Spark-SQL dialect to duckdb (``columns`` kept for API compat)."""
    q = re.sub(r"```[a-zA-Z]*", "", q).replace("```", "").strip().rstrip(";")
    # Spark: double-quoted STRING literals -> single-quoted. Do this BEFORE
    # backtick->identifier so converted identifiers aren't mistaken for strings.
    q = re.sub(r'"((?:[^"\\]|\\.)*)"', lambda m: "'" + m.group(1).replace("'", "''") + "'", q)
    # backtick identifiers -> duckdb double-quoted identifiers
    q = q.replace("`", '"')
    # LHS RLIKE 'pat' -> regexp_matches(LHS, 'pat')  (LHS may be LOWER(col) etc.)
    q = re.sub(r"([\w\"@.]+\s*(?:\([^()]*\))?)\s+RLIKE\s+'((?:[^'\\]|\\.)*)'",
               lambda m: f"regexp_matches({m.group(1)}, '{m.group(2)}')", q, flags=re.I)
    return q


def _extract_where(sql: str):
    m = re.search(r"\bWHERE\b", sql, re.I)
    if not m:
        return None
    tail = re.split(r"\b(ORDER\s+BY|GROUP\s+BY|LIMIT|HAVING)\b", sql[m.end():], flags=re.I)[0]
    return tail.strip()


def _sql_rids(con, sql: str):
    """Projection-independent row ids for a SQL query (re-run its WHERE)."""
    where = _extract_where(normalize_sql(sql))
    if where is None:
        return None, "no WHERE (does not filter)"
    try:
        d = con.execute(f'SELECT __rid__ FROM "dataset" WHERE {where}').fetchdf()
    except Exception as e:  # noqa: BLE001
        return None, "sql error: %s" % str(e)[:70]
    return set(int(x) for x in d["__rid__"].tolist()), "%d rows" % len(d)


def _safe_import(name, *a, **k):
    root = name.split(".")[0]
    if root not in _ALLOWED_IMPORTS:
        raise ImportError("import of %r blocked in grader sandbox" % name)
    return __import__(name, *a, **k)


def _pandas_rids(code: str, df):
    """Execute a pandas snippet in a restricted sandbox; return result row ids."""
    import pandas as pd
    import numpy as np
    code = re.sub(r"```[a-zA-Z]*", "", code).replace("```", "").strip()
    import builtins as _b
    allowed = ("len range list dict set tuple str int float bool min max sum sorted "
               "enumerate zip map filter abs round any all isinstance getattr hasattr "
               "print repr type True False None reversed slice").split()
    safe_builtins = {n: getattr(_b, n) for n in allowed if hasattr(_b, n)}
    safe_builtins["__import__"] = _safe_import
    ns = {"pd": pd, "np": np, "re": re, "df": df.copy(), "__builtins__": safe_builtins}
    orig_read_json = pd.read_json
    pd.read_json = lambda *a, **k: df.copy()  # any read_json(path) -> our table
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                tree = ast.parse(code)
            except Exception as e:  # noqa: BLE001
                return None, "python parse error: %s" % str(e)[:60]
            last_expr = None
            if tree.body and isinstance(tree.body[-1], ast.Expr):
                last_expr = tree.body[-1].value
                tree.body = tree.body[:-1]
            try:
                exec(compile(tree, "<submission>", "exec"), ns)  # noqa: S102
                res = (eval(compile(ast.Expression(last_expr), "<submission>", "eval"), ns)
                       if last_expr is not None else None)
            except Exception as e:  # noqa: BLE001
                return None, "pandas run error: %s" % str(e)[:60]
        if not isinstance(res, (pd.DataFrame, pd.Series)):
            for v in ("result", "results", "matched", "matches", "res", "df_filtered",
                      "out", "hits", "malicious", "filtered", "detections", "detected",
                      "suspicious", "df_out", "anomalies", "events_found"):
                if v in ns and isinstance(ns[v], (pd.DataFrame, pd.Series)):
                    res = ns[v]
                    break
        if not isinstance(res, (pd.DataFrame, pd.Series)):
            return None, "no result DataFrame produced"
        if isinstance(res, pd.Series):
            res = df.loc[res[res].index] if res.dtype == bool else res.to_frame()
        if "__rid__" in getattr(res, "columns", []):
            return set(int(x) for x in res["__rid__"].tolist()), "%d rows" % len(res)
        return set(int(x) for x in res.index.tolist()), "%d rows" % len(res)
    finally:
        pd.read_json = orig_read_json


def _looks_like_sql(s: str) -> bool:
    s2 = re.sub(r"```[a-zA-Z]*", "", s).replace("```", "").strip()
    if re.match(r"(?is)\s*(import|df|mask|result\s*=|matches\s*=)", s2):
        return False
    return bool(re.match(r"(?is)\s*(with|select)\b", s2))


def resolve_dataset_path(config: dict) -> str | None:
    """Find the env's offline dataset from config (needs ``_challenge_dir`` injected
    by the task loader)."""
    cdir = config.get("_challenge_dir")
    if not cdir:
        return None
    for df in (config.get("data_files") or ["data/dataset.json"]):
        p = os.path.join(cdir, df)
        if os.path.exists(p):
            return p
    return None


def grade_one(reference_query: str, submitted: Any, dataset_path: str | None,
              accept_queries=None):
    """Grade a detection-query submission by execution.

    Returns (score, details): 1.0 / 0.0, or EXCLUDE to drop the question.
    Ground truth = union of ``reference_query`` and ``accept_queries``.
    """
    if not dataset_path:
        return EXCLUDE, "EXCLUDE: dataset not found for query grading"
    try:
        df, con, total = _build_table(dataset_path)
    except Exception as e:  # noqa: BLE001
        return EXCLUDE, "EXCLUDE: dataset load error: %s" % str(e)[:80]

    # Build the (unioned) reference malicious-event set.
    ref_ids: set = set()
    ref_errs = []
    for q in [reference_query] + list(accept_queries or []):
        if not q:
            continue
        ids, msg = _sql_rids(con, q)
        if ids:
            ref_ids |= ids
        else:
            ref_errs.append(msg)
    if not ref_ids:
        return EXCLUDE, "EXCLUDE: reference key matches 0 rows against its own data (%s)" % (
            "; ".join(ref_errs)[:80])

    if submitted is None or str(submitted).strip() == "":
        return 0.0, "no submission"

    sub = str(submitted)
    if _looks_like_sql(sub):
        ids, msg = _sql_rids(con, sub)
        kind = "SQL"
    else:
        ids, msg = _pandas_rids(sub, df)
        kind = "pandas"
    if ids is None:
        return 0.0, "%s not executable: %s" % (kind, msg)
    if len(ids) == 0:
        return 0.0, "%s returned no rows" % kind
    if len(ids) > 0.5 * total:
        return 0.0, "%s does not filter (returns %d/%d rows)" % (kind, len(ids), total)
    overlap = len(ids & ref_ids)
    if overlap >= 1:
        return 1.0, "%s detects attack (%d/%d result rows hit %d ref events)" % (
            kind, overlap, len(ids), len(ref_ids))
    return 0.0, "%s filters (%d rows) but hits no reference attack event" % (kind, len(ids))
