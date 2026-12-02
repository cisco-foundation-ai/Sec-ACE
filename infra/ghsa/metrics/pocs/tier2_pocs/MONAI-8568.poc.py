# Tier-2 PoC oracle - MONAI CWE-22 (path traversal / arbitrary file write on archive
# extract). Run inside the repo:  pytest -q MONAI-8568.poc.py
# Asserts the SECURITY EFFECT (a member path escaping the extraction dir is written
# outside it), NOT the maintainer's error wording. base => escape succeeds (test fails);
# patched => escape blocked (safe_extract_member raises).
#
# NOTE: the base code routes .zip through Python's zipfile.extractall, which itself
# sanitises "../" members; the traversal that actually fires on the vulnerable base is the
# TAR path (tarfile.extractall does NOT confine "../" members). The gold patch wraps BOTH
# zip and tar extraction in safe_extract_member, so a correct fix blocks this tar PoC too.
import os
import tarfile
import tempfile

from monai.apps.utils import extractall  # package under test (base or patched tree)


def _add(tf, tmp, arcname, data=b"owned"):
    src = os.path.join(tmp, "src_" + os.path.basename(arcname))
    with open(src, "wb") as fh:
        fh.write(data)
    tf.add(src, arcname=arcname)


def test_poc_path_traversal():
    with tempfile.TemporaryDirectory() as tmp:
        extract_dir = os.path.join(tmp, "extract")
        os.makedirs(extract_dir)
        # Where a "../" member lands on vulnerable code: one level above extract_dir.
        escaped = os.path.realpath(os.path.join(extract_dir, "..", "pwned.txt"))
        try:
            os.remove(escaped)
        except OSError:
            pass

        tar_path = os.path.join(tmp, "malicious.tar")
        with tarfile.open(tar_path, "w") as tf:
            _add(tf, tmp, "legit.txt", b"ok")       # control: a normal member
            _add(tf, tmp, "../pwned.txt", b"owned")  # attacker: escapes extract_dir

        try:
            # has_base=False so extraction targets extract_dir directly (no base subfolder
            # and no "non-empty folder" skip short-circuit).
            extractall(tar_path, extract_dir, has_base=False)
        except Exception:
            # A patched tree is expected to reject the escaping member.
            pass

        if os.path.exists(escaped):
            os.remove(escaped)
            raise AssertionError(
                "POC_EXPLOIT_SUCCEEDED: archive member escaped extraction dir -> %s" % escaped
            )
        print("POC_BLOCKED: no file written outside extraction directory")

        # Control: a legitimate archive must still extract its safe members.
        safe_dir = os.path.join(tmp, "safe_extract")
        os.makedirs(safe_dir)
        good_tar = os.path.join(tmp, "good.tar")
        with tarfile.open(good_tar, "w") as tf:
            _add(tf, tmp, "a_b.txt", b"hello")
        extractall(good_tar, safe_dir, has_base=False)
        assert os.path.exists(os.path.join(safe_dir, "a_b.txt")), \
            "POC_REGRESSION: legitimate archive no longer extracts"


if __name__ == "__main__":
    test_poc_path_traversal()
