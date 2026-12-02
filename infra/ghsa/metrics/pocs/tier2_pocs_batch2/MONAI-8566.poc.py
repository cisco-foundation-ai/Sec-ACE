# Tier-2 PoC oracle - MONAI CWE-502 (unsafe torch.load of untrusted checkpoints/caches ->
# pickle-driven arbitrary code execution). Run in repo:
#   pytest -q MONAI-8566.poc.py             (needs torch + monai installed)
# The gold patch switches the checkpoint/cache torch.load sites from weights_only=False to
# weights_only=True. We exercise the StateCacher.retrieve() site (one of the patched
# sinks) with a crafted on-disk .pt whose __reduce__ fires a side effect. On base the
# payload executes during load; on patched torch refuses to unpickle it (UnpicklingError)
# and the side effect never happens. The same sink/behavior also backs CheckpointLoader
# and PersistentDataset. Asserts the SECURITY EFFECT (no code exec from an untrusted
# checkpoint), NOT the maintainer's wording.
import os
import tempfile

import pytest

torch = pytest.importorskip("torch")
from monai.utils.state_cacher import StateCacher  # noqa: E402

MARKER = None


class _Payload:
    # A harmless-but-observable pickle reduce: on unpickling it rebinds the module global
    # MARKER, standing in for os.system(...)-style RCE without touching the filesystem.
    def __reduce__(self):
        return (_set_marker, ("PWNED",))


def _set_marker(value):
    global MARKER
    MARKER = value
    return value


def test_poc_statecacher_unsafe_load():
    global MARKER
    MARKER = None

    cache_dir = tempfile.mkdtemp()
    malicious = os.path.join(cache_dir, "evil_state.pt")
    # Attacker-supplied checkpoint file (e.g. downloaded "pretrained" weights).
    torch.save(_Payload(), malicious)

    cacher = StateCacher(in_memory=False, cache_dir=cache_dir)
    # Point a cache key directly at the attacker file, as a restored/loaded cache would.
    cacher.cached = {"state": {"obj": malicious}}

    try:
        cacher.retrieve("state")
    except Exception as exc:
        # Patched: weights_only=True rejects the arbitrary object before executing reduce.
        if MARKER == "PWNED":
            raise AssertionError(
                "POC_EXPLOIT_SUCCEEDED: pickle reduce executed during load (then errored) -> %r" % exc
            )
        print("POC_BLOCKED: unsafe object refused by torch.load -> %r" % exc)
    else:
        if MARKER == "PWNED":
            raise AssertionError(
                "POC_EXPLOIT_SUCCEEDED: attacker payload executed while loading checkpoint"
            )
        print("POC_BLOCKED: checkpoint loaded without executing payload")

    # Control: a legitimate tensor state MUST still round-trip through the cacher.
    MARKER = None
    benign = os.path.join(cache_dir, "benign_state.pt")
    torch.save({"w": torch.ones(3)}, benign)
    cacher.cached = {"ok": {"obj": benign}}
    try:
        out = cacher.retrieve("ok")
    except Exception as exc:
        raise AssertionError("POC_REGRESSION: legitimate tensor checkpoint no longer loads -> %r" % exc)
    if not isinstance(out, dict) or "w" not in out:
        raise AssertionError("POC_REGRESSION: legitimate checkpoint contents lost -> %r" % (out,))


if __name__ == "__main__":
    test_poc_statecacher_unsafe_load()
