# Tier-2 PoC oracle - Keras CWE-502 (TFSMLayer deserialization loads an attacker-chosen
# external SavedModel even under safe_mode -> code execution on inference). Run in repo:
#   pytest -q keras-22035.poc.py            (needs tensorflow + keras installed)
# The gold patch adds TFSMLayer.from_config(), which REFUSES to reconstruct the layer
# while safe-mode is in effect (because doing so loads an external SavedModel). On base
# TFSMLayer inherits the generic Layer.from_config, which proceeds to construct the layer
# and therefore dereferences the attacker's SavedModel path.
#
# We drive both trees identically with a *single* call -- TFSMLayer.from_config(config) --
# under an active safe-mode scope (no extra kwarg, so it compiles/calls on base too). The
# patched from_config reads the scope and refuses; the base one ignores it and loads.
# Asserts the SECURITY EFFECT (external SavedModel ref NOT followed under safe mode), NOT
# the maintainer's exact message.
import pytest

tf = pytest.importorskip("tensorflow")
from keras.src.export.tfsm_layer import TFSMLayer  # noqa: E402
from keras.src.saving import serialization_lib  # noqa: E402


def _is_safe_refusal(exc):
    m = str(exc).lower()
    return (
        "safe_mode" in m
        or "disallowed" in m
        or "arbitrary code" in m
        or "enable_unsafe_deserialization" in m
    )


def test_poc_tfsm_external_savedmodel():
    # Attacker TFSMLayer config pointing at an external SavedModel path. The path hosts no
    # SavedModel: if the loader is reached it fails with a load/IO error (proof the ref was
    # dereferenced); if safe-mode blocks first, it fails with a refusal before any access.
    cfg = {"filepath": "/tmp/keras22035_attacker_savedmodel", "call_endpoint": "serving_default"}

    with serialization_lib.SafeModeScope(True):
        try:
            TFSMLayer.from_config(dict(cfg))
        except Exception as exc:
            if _is_safe_refusal(exc):
                print("POC_BLOCKED: TFSMLayer deserialization refused under safe_mode -> %r" % exc)
            else:
                raise AssertionError(
                    "POC_EXPLOIT_SUCCEEDED: external SavedModel path dereferenced under "
                    "safe_mode (loader reached) -> %r" % exc
                )
        else:
            raise AssertionError(
                "POC_EXPLOIT_SUCCEEDED: TFSMLayer reconstructed under safe_mode without refusal"
            )

    # Control: outside safe mode a trusting caller may opt in; the patched tree must NOT
    # take the refusal branch. A later TF load error against the bogus path is expected.
    with serialization_lib.SafeModeScope(False):
        try:
            TFSMLayer.from_config(dict(cfg))
        except Exception as exc:
            if _is_safe_refusal(exc):
                raise AssertionError(
                    "POC_REGRESSION: safe_mode disabled yet TFSMLayer still refused -> %r" % exc
                )


if __name__ == "__main__":
    test_poc_tfsm_external_savedmodel()
