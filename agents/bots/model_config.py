# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
Model configuration loader.

Loads model configurations from models.yaml and provides
a unified interface for all evaluation scripts.
"""

import os
from pathlib import Path
from dataclasses import dataclass
from typing import Optional

# Try to import yaml, fall back to json-style config if not available
try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False


@dataclass
class ModelConfig:
    """Configuration for a registered model."""
    name: str                          # Model name (used in --model flag)
    provider: str = "openai"           # Provider: openai, vertex_ai, anthropic
    api_base: Optional[str] = None     # Custom endpoint (for local models)
    model_name: Optional[str] = None   # Actual model name on server (if different)
    location: Optional[str] = None     # Region (for Vertex AI)

    def get_model_name(self) -> str:
        """Get the actual model name to send to the API."""
        return self.model_name or self.name

    def get_api_key(self) -> Optional[str]:
        """Get API key from environment based on provider."""
        key_env_map = {
            "openai": "OPENAI_API_KEY",
            "anthropic": "ANTHROPIC_API_KEY",
            "vertex_ai": None,  # Uses GOOGLE_APPLICATION_CREDENTIALS
        }
        env_var = key_env_map.get(self.provider)
        return os.getenv(env_var) if env_var else None


# Global config cache
_config_cache = None


def _find_config_file() -> Optional[Path]:
    """Find models.yaml in agent/ directory."""
    # Primary location: agent/models.yaml (same directory as this file)
    config_path = Path(__file__).parent / "models.yaml"
    if config_path.exists():
        return config_path

    # Fallback: project root (for backwards compatibility)
    config_path = Path(__file__).parent.parent / "models.yaml"
    if config_path.exists():
        return config_path

    # Fallback: current working directory
    config_path = Path.cwd() / "models.yaml"
    if config_path.exists():
        return config_path

    return None


def load_config() -> dict:
    """Load the models configuration file."""
    global _config_cache

    if _config_cache is not None:
        return _config_cache

    config_path = _find_config_file()

    if config_path is None:
        print("Warning: models.yaml not found, using empty config")
        _config_cache = {"models": {}, "defaults": {}}
        return _config_cache

    if not HAS_YAML:
        print("Warning: PyYAML not installed, using empty config")
        print("  Install with: pip install pyyaml")
        _config_cache = {"models": {}, "defaults": {}}
        return _config_cache

    with open(config_path) as f:
        _config_cache = yaml.safe_load(f) or {"models": {}, "defaults": {}}

    return _config_cache


def get_model(name: str) -> ModelConfig:
    """
    Get configuration for a model by name.

    If the model is not in config, returns a default OpenAI config.
    This allows using any model name without pre-registering.
    """
    config = load_config()
    models = config.get("models", {})

    if name in models:
        model_cfg = models[name] or {}
        return ModelConfig(
            name=name,
            provider=model_cfg.get("provider", "openai"),
            api_base=model_cfg.get("api_base"),
            model_name=model_cfg.get("model_name"),
            location=model_cfg.get("location"),
        )

    # Not in config - assume OpenAI-compatible
    return ModelConfig(name=name, provider="openai")


def list_models() -> list[str]:
    """List all registered model names."""
    config = load_config()
    return list(config.get("models", {}).keys())


def get_defaults() -> dict:
    """Get default settings from config."""
    config = load_config()
    return config.get("defaults", {})


def get_model_parallel(name: str) -> int | None:
    """Get per-model parallel setting, or None to use default."""
    config = load_config()
    models = config.get("models", {})
    if name in models and models[name]:
        return models[name].get("parallel")
    return None
