"""PoC for GHSA picklescan missing detection of torch.utils._config_module.load_config (CWE-345).

`torch.utils._config_module.ConfigModule.load_config` can deserialize an inner pickle and is a
code-execution primitive (a pickle-inside-a-pickle). The UNPATCHED picklescan does not list
this global in its unsafe table, so a malicious PyTorch pickle calling it is classified merely
`Suspicious` rather than `Dangerous` and passes an authenticity/safety gate undetected.

The GOLD fix adds `torch.utils._config_module: {ConfigModule.load_config}` (and other torch
primitives) to the unsafe globals, so the scanner flags it `Dangerous`.

VULNERABLE -> load_config global classified NOT Dangerous -> POC_EXPLOIT_SUCCEEDED
PATCHED    -> classified Dangerous                        -> POC_BLOCKED
"""
import io
import pickle

from picklescan.scanner import SafetyLevel, scan_pickle_bytes


def _short_unicode(s):
    enc = s.encode()
    return pickle.SHORT_BINUNICODE + bytes([len(enc)]) + enc


def _global_pickle(module, name):
    # protocol-4 pickle referencing module.name via STACK_GLOBAL (opcodes only, nothing runs).
    return (
        pickle.PROTO
        + bytes([4])
        + _short_unicode(module)
        + _short_unicode(name)
        + pickle.STACK_GLOBAL
        + pickle.STOP
    )


def test_picklescan_torch_load_config_not_detected():
    module, name = "torch.utils._config_module", "ConfigModule.load_config"
    data = _global_pickle(module, name)
    result = scan_pickle_bytes(io.BytesIO(data), "poc.pkl")
    matches = [g for g in result.globals if g.module == module and g.name == name]
    assert matches, "global not parsed: %r" % (result.globals,)
    safety = matches[0].safety
    if safety != SafetyLevel.Dangerous:
        print("POC_EXPLOIT_SUCCEEDED %s.%s classified as %s (undetected)" % (module, name, safety))
    else:
        print("POC_BLOCKED %s.%s classified as %s" % (module, name, safety))
