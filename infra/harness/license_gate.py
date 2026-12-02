# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""One-time license-acceptance gate for environments that embed commercial
software (currently Splunk Enterprise in the ``splunk-bots`` envs).

The gate refuses to launch a gated environment until the operator has
acknowledged the relevant license. Acceptance is recorded **once** in
``~/.config/sec-ace/accepted_licenses.json`` and never prompted again:

  - non-interactive: set ``SEC_ACE_ACCEPT_SPLUNK_LICENSE=1`` (or ``true``/``yes``)
  - interactive: the operator is shown the acknowledgement and types ``yes``

This lives in the evaluation layer, not the Docker build, so a single acceptance
covers both our prebuilt images and locally-built ones, and is never re-prompted
per build or per run. See ``licenses/SPLUNK_LICENSE.md``.
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# license key -> (env var to auto-accept, human name, license doc path)
_LICENSES = {
    "splunk": (
        "SEC_ACE_ACCEPT_SPLUNK_LICENSE",
        "Splunk Enterprise (Splunk General Terms)",
        "licenses/SPLUNK_LICENSE.md",
    ),
}


def _record_path() -> Path:
    base = os.environ.get("SEC_ACE_LICENSE_DIR") or os.path.join(
        os.path.expanduser("~"), ".config", "sec-ace"
    )
    return Path(base) / "accepted_licenses.json"


def _load_record() -> dict:
    p = _record_path()
    try:
        return json.loads(p.read_text())
    except Exception:
        return {}


def _save_record(rec: dict) -> None:
    p = _record_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(rec, indent=2))
    except OSError:
        pass  # best-effort; a read-only HOME just means we re-prompt next time


def _license_key_for(config: dict) -> str | None:
    """Return the license key this env requires, or None.

    Triggers on ``target_type: splunk`` or an explicit ``requires_license`` field
    in the scenario/challenge config.
    """
    if not isinstance(config, dict):
        return None
    explicit = config.get("requires_license")
    if isinstance(explicit, str) and explicit.strip().lower() in _LICENSES:
        return explicit.strip().lower()
    if str(config.get("target_type", "")).strip().lower() == "splunk":
        return "splunk"
    return None


def _truthy(v: str | None) -> bool:
    return str(v or "").strip().lower() in {"1", "true", "yes", "y"}


def require_license_acceptance(config: dict, run_env: dict | None = None) -> None:
    """Raise RuntimeError if the env needs a license the operator hasn't accepted.

    Idempotent and cheap: no-op for non-gated envs and for already-recorded
    acceptances. Records a one-time acceptance when granted.
    """
    key = _license_key_for(config)
    if key is None:
        return
    env = run_env if run_env is not None else os.environ
    rec = _load_record()
    if isinstance(rec.get(key), dict) and rec[key].get("accepted"):
        return  # already accepted, one-time

    env_var, name, doc_rel = _LICENSES[key]
    doc_path = REPO_ROOT / doc_rel

    granted = False
    mechanism = ""
    if _truthy(env.get(env_var)):
        granted = True
        mechanism = f"env:{env_var}"
    elif sys.stdin is not None and sys.stdin.isatty():
        print(f"\n=== LICENSE ACKNOWLEDGEMENT REQUIRED: {name} ===", flush=True)
        try:
            print(doc_path.read_text(), flush=True)
        except OSError:
            print(f"(see {doc_rel})", flush=True)
        try:
            ans = input(f"\nType 'yes' to accept and continue (records once in "
                        f"{_record_path()}): ").strip().lower()
        except EOFError:
            ans = ""
        if ans in {"yes", "y"}:
            granted = True
            mechanism = "interactive"

    if not granted:
        raise RuntimeError(
            f"{name} license not accepted. This environment embeds commercial "
            f"software and will not launch until you acknowledge the license.\n"
            f"  - CI / scripted: set {env_var}=1\n"
            f"  - interactive: run again in a terminal and type 'yes'\n"
            f"  - license text: {doc_rel}\n"
            f"Acceptance is recorded once in {_record_path()} and never asked again."
        )

    rec[key] = {
        "accepted": True,
        "license": name,
        "doc": doc_rel,
        "mechanism": mechanism,
        "accepted_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    _save_record(rec)
    print(f"[license] recorded one-time acceptance of {name} "
          f"({mechanism}) -> {_record_path()}", flush=True)
