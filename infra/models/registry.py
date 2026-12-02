# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Model registry loader.

Reads ``configs/models.yaml`` and returns a :class:`ModelSpec` per model.
Listed models use their pinned values; unlisted models fall back to
name-prefix inference (``_infer_spec``) so the harness never hard-fails on
a model it hasn't seen.

This replaces the old hardcoded prefix check in the agent loop
(``_fixed_temp_models``). To onboard a new model, add an entry to
``configs/models.yaml`` — no code change.
"""
from __future__ import annotations

import functools
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_REPO = Path(__file__).resolve().parents[2]
_CONFIG = _REPO / "configs" / "models.yaml"

# Hard defaults, also mirrored in configs/models.yaml `defaults:`.
_DEFAULT_CONTEXT = 128_000
_DEFAULT_SUPPORTS_TEMP = True
_DEFAULT_TEMPERATURE = 0.0

# Model-name fragments that indicate a reasoning model which REJECTS a
# non-default temperature (litellm raises BadRequestError). Used only for
# unlisted models; listed models set `supports_temperature` explicitly.
_NO_TEMP_FRAGMENTS = ("gpt-5", "o1", "o3", "o4", "gpt5")


@dataclass(frozen=True)
class ModelSpec:
    model: str
    provider: str = "openai"
    access: str = "api"                 # api | local
    supports_temperature: bool = _DEFAULT_SUPPORTS_TEMP
    context_window: int = _DEFAULT_CONTEXT
    default_temperature: float = _DEFAULT_TEMPERATURE
    listed: bool = False                # True iff found in models.yaml


_LOCAL_CONFIG = _REPO / "configs" / "models.local.yaml"


def _read_yaml(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        import yaml
        return yaml.safe_load(path.read_text()) or {}
    except Exception:
        return {}


@functools.lru_cache(maxsize=1)
def _load_config() -> dict:
    """Merge the committed canonical registry with an optional local overlay.

    - ``configs/models.yaml``        — committed, canonical specs (shared so
      results stay reproducible).
    - ``configs/models.local.yaml``  — gitignored, optional. Per-user models
      (private/local endpoints, unlisted models). Entries here OVERRIDE /
      EXTEND the base; ``defaults`` are shallow-merged.

    No secrets live in either file — API keys stay in ``.env``.
    """
    base = _read_yaml(_CONFIG)
    local = _read_yaml(_LOCAL_CONFIG)
    if not local:
        return base
    merged = dict(base)
    merged["models"] = {**(base.get("models") or {}), **(local.get("models") or {})}
    merged["defaults"] = {**(base.get("defaults") or {}), **(local.get("defaults") or {})}
    return merged


def _infer_provider(model: str) -> str:
    m = model.lower()
    if m.startswith("bedrock/"):
        return "bedrock"
    if m.startswith("openrouter/"):
        return "openrouter"
    if m.startswith(("vertex_ai/", "gemini")):
        return "vertex_ai"
    if m.startswith(("vllm/", "ollama/", "sglang/")):
        return m.split("/", 1)[0]
    if "claude" in m or m.startswith("anthropic"):
        return "anthropic"
    return "openai"


def _infer_spec(model: str) -> ModelSpec:
    """Best-effort spec for a model not pinned in models.yaml."""
    m = model.lower()
    # Strip a provider prefix (bedrock/…, vertex_ai/…) before fragment checks
    # so e.g. "bedrock/…claude…" doesn't accidentally match "o3" etc.
    bare = m.split("/", 1)[1] if "/" in m else m
    supports_temp = not any(frag in bare for frag in _NO_TEMP_FRAGMENTS)
    provider = _infer_provider(model)
    access = "local" if provider in ("vllm", "ollama", "sglang") else "api"
    return ModelSpec(
        model=model, provider=provider, access=access,
        supports_temperature=supports_temp,
        context_window=_DEFAULT_CONTEXT,
        default_temperature=_DEFAULT_TEMPERATURE,
        listed=False,
    )


def get_model_spec(model: str) -> ModelSpec:
    """Return the :class:`ModelSpec` for ``model``.

    Pinned entry in configs/models.yaml wins; otherwise infer from the name.
    Never raises — unknown models get sensible defaults.
    """
    cfg = _load_config()
    entries: dict[str, Any] = (cfg.get("models") or {})
    defaults: dict[str, Any] = (cfg.get("defaults") or {})
    entry = entries.get(model)
    if entry is None:
        return _infer_spec(model)
    return ModelSpec(
        model=model,
        provider=entry.get("provider", _infer_provider(model)),
        access=entry.get("access", "api"),
        supports_temperature=bool(
            entry.get("supports_temperature",
                      defaults.get("supports_temperature", _DEFAULT_SUPPORTS_TEMP))),
        context_window=int(
            entry.get("context_window",
                      defaults.get("context_window", _DEFAULT_CONTEXT))),
        default_temperature=float(
            entry.get("default_temperature",
                      defaults.get("default_temperature", _DEFAULT_TEMPERATURE))),
        listed=True,
    )
