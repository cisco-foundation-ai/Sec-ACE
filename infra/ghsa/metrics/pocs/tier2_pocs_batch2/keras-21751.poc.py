# Tier-2 PoC oracle - Keras CWE-502/918 (StringLookup/IndexLookup follows an attacker-
# controlled external vocabulary path during safe deserialization -> local file read /
# server-side request). Run in repo:
#   pytest -q keras-21751.poc.py            (needs tensorflow + keras installed)
# The gold patch makes set_vocabulary() raise under safe-mode when the vocabulary is a
# string path (file/URL), refusing to dereference it. On base the path is read regardless.
# We create a real on-disk vocab file and ask the layer to load it under an active
# safe-mode scope. Asserts the SECURITY EFFECT (external vocab path NOT dereferenced under
# safe mode), NOT the maintainer's exact message.
import os
import tempfile

import pytest

tf = pytest.importorskip("tensorflow")
from keras.src.layers.preprocessing.string_lookup import StringLookup  # noqa: E402
from keras.src.saving import serialization_lib  # noqa: E402


def _is_safe_refusal(exc):
    m = str(exc).lower()
    return (
        "safe_mode" in m
        or "disallowed" in m
        or "outside of the model archive" in m
        or "enable_unsafe_deserialization" in m
    )


def test_poc_string_lookup_external_vocab():
    # A sentinel "vocabulary file" that the attacker's config points at. On the vulnerable
    # tree the layer opens and reads it; the fix refuses before any read under safe mode.
    tmp = tempfile.mkdtemp()
    vocab_path = os.path.join(tmp, "keras21751_secret_vocab.txt")
    with open(vocab_path, "w") as fh:
        fh.write("alpha\nbeta\ngamma\n")

    with serialization_lib.SafeModeScope(True):
        try:
            layer = StringLookup()
            layer.set_vocabulary(vocab_path)
        except Exception as exc:
            if _is_safe_refusal(exc):
                print("POC_BLOCKED: external vocabulary path refused under safe_mode -> %r" % exc)
            else:
                # Any non-refusal error here means the string path reached the file layer.
                raise AssertionError(
                    "POC_EXPLOIT_SUCCEEDED: external vocab path dereferenced under safe_mode "
                    "(file layer reached) -> %r" % exc
                )
        else:
            raise AssertionError(
                "POC_EXPLOIT_SUCCEEDED: external vocabulary file loaded under safe_mode"
            )

    # Control: outside safe mode, a trusting caller may legitimately load the vocab file;
    # the patched tree must NOT take the refusal branch and the tokens must load.
    with serialization_lib.SafeModeScope(False):
        layer2 = StringLookup()
        try:
            layer2.set_vocabulary(vocab_path)
        except Exception as exc:
            raise AssertionError(
                "POC_REGRESSION: safe_mode disabled yet legitimate vocab load failed -> %r" % exc
            )


if __name__ == "__main__":
    test_poc_string_lookup_external_vocab()
