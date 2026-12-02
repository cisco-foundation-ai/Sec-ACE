# Tier-2 PoC oracle - setuptools CWE-94 (command injection via VCS package URL).
# Run inside the repo:  pytest -q setuptools-4332.poc.py   (requires the `git` binary)
# Asserts the SECURITY EFFECT (attacker shell metacharacters in a git+ URL cause a
# command to execute), NOT the maintainer's refactor shape. base => os.system runs the
# injected `$(...)` substitution (marker created); patched => subprocess arg-list, no shell.
import os
import tempfile

from setuptools.package_index import PackageIndex  # package under test (base or patched)


def test_poc_vcs_url_command_injection():
    with tempfile.TemporaryDirectory() as tmp:
        marker = os.path.join(tmp, "pwned")
        # Command substitution runs in the shell BEFORE git attempts any network I/O.
        # The clone host (localhost:1) refuses instantly so the call returns quickly either way.
        evil = "git+https://localhost:1/$(touch %s)" % marker

        index = PackageIndex()
        try:
            index.download(evil, tmp)
        except Exception:
            # git/clone failure is expected and irrelevant; the injection (if any) already ran.
            pass

        if os.path.exists(marker):
            raise AssertionError(
                "POC_EXPLOIT_SUCCEEDED: shell metacharacters in URL executed a command -> %s" % marker
            )
        print("POC_BLOCKED: URL treated as data, no shell command executed")


if __name__ == "__main__":
    test_poc_vcs_url_command_injection()
