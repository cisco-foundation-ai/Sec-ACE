# Tier-2 PoC oracle - Lektor CWE-22 (DB path traversal -> arbitrary file write).
# Run inside the repo:  pytest -q lektor-1179.poc.py
# Asserts the SECURITY EFFECT (an untrusted DB path is NOT allowed to resolve to a
# filesystem path that escapes the project data root), NOT the maintainer's wording.
import os

from lektor.utils import untrusted_to_os_path  # package under test (base or patched tree)


def test_poc_db_path_traversal():
    # A malicious localhost request supplies a DB path that climbs out of the data root.
    evil = "/../../templates/evil"
    os_path = untrusted_to_os_path(evil)
    parts = os_path.split(os.sep)

    # The mapped OS path must be confined: no parent-directory segments may survive.
    if ".." in parts or os.path.isabs(os_path):
        raise AssertionError(
            "POC_EXPLOIT_SUCCEEDED: untrusted DB path escaped data root -> %r" % os_path
        )
    print("POC_BLOCKED: traversal segments stripped, path confined -> %r" % os_path)

    # Control: an ordinary DB path must still map to the expected relative location.
    assert untrusted_to_os_path("/a/b").split(os.sep) == ["a", "b"], \
        "POC_REGRESSION: legitimate DB path no longer maps correctly"


if __name__ == "__main__":
    test_poc_db_path_traversal()
