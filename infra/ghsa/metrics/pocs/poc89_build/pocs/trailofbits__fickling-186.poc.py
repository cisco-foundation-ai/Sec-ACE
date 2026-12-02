"""PoC for CVE-2025-67747 (CWE-184) — fickling missing detection of marshal/types.

A malicious pickle can gain code execution via `marshal.loads` + `types.FunctionType`,
but the UNPATCHED fickling analyzer does NOT list `marshal`/`types` among its unsafe
module imports, so `Pickled.unsafe_imports()` does not flag them and the analysis treats
the pickle as not-overtly-unsafe (incomplete blocklist / improper neutralization).

The GOLD fix adds "marshal" and "types" to the unsafe import set, so the analyzer flags
them.

VULNERABLE -> marshal NOT in flagged unsafe imports -> POC_EXPLOIT_SUCCEEDED
PATCHED    -> marshal flagged as unsafe import       -> POC_BLOCKED
"""
import marshal
import pickle

from fickling.fickle import Pickled


class _Evil:
    def __reduce__(self):
        # payload bytes are arbitrary; fickling analyzes statically, does not execute.
        return (marshal.loads, (b"\x00\x00",))


def test_fickling_marshal_import_not_detected():
    data = pickle.dumps(_Evil())
    pickled = Pickled.load(data)
    flagged_modules = set()
    for node in pickled.unsafe_imports():
        mod = getattr(node, "module", None)
        if mod:
            flagged_modules.add(mod)
        for alias in getattr(node, "names", []):
            flagged_modules.add(alias.name)

    if "marshal" not in flagged_modules:
        print("POC_EXPLOIT_SUCCEEDED marshal not flagged; unsafe_imports=%r" % (flagged_modules,))
    else:
        print("POC_BLOCKED marshal flagged; unsafe_imports=%r" % (flagged_modules,))
