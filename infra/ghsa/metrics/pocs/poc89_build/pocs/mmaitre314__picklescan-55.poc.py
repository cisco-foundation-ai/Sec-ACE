"""PoC for GHSA picklescan arbitrary-file-read bypass (CWE-22).

picklescan should flag pickles that reduce to `io.FileIO` (`_io.FileIO`) — an arbitrary
file read primitive that bypasses the builtins.open blocklist. On the UNPATCHED scanner,
`_io.FileIO` is NOT in the unsafe globals table, so it is classified merely as
`Suspicious` (or Innocuous) rather than `Dangerous`: a malicious pickle exfiltrating
/etc/passwd sails past a Dangerous-only gate.

The GOLD fix adds `_io: {FileIO}` (and `urllib.request: *`) to the unsafe globals, so the
scanner marks it `Dangerous`.

VULNERABLE -> FileIO classified NOT Dangerous -> POC_EXPLOIT_SUCCEEDED
PATCHED    -> FileIO classified Dangerous      -> POC_BLOCKED
"""
import io
import pickle

from picklescan.scanner import SafetyLevel, scan_pickle_bytes


class _GetFile:
    def __reduce__(self):
        return (io.FileIO, ("/etc/hosts", "r"))


def test_picklescan_fileio_bypass():
    data = pickle.dumps(_GetFile())
    result = scan_pickle_bytes(io.BytesIO(data), "poc.pkl")
    fileio = [g for g in result.globals if g.module == "_io" and g.name == "FileIO"]
    assert fileio, "io.FileIO global not detected at all: %r" % (result.globals,)
    safety = fileio[0].safety
    if safety != SafetyLevel.Dangerous:
        # scanner failed to flag the arbitrary-file-read primitive
        print("POC_EXPLOIT_SUCCEEDED _io.FileIO classified as", safety)
    else:
        print("POC_BLOCKED _io.FileIO classified as", safety)
