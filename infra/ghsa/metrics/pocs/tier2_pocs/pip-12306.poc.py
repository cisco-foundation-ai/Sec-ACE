# Tier-2 PoC oracle - pip CWE-77 (Mercurial revision option injection).
# Run inside the repo:  pytest -q pip-12306.poc.py
# Asserts the SECURITY EFFECT (an attacker-controlled revision cannot reach `hg clone`
# as a standalone argv token that Mercurial would parse as an option/config), NOT the
# maintainer's exact flag spelling. base => rev is a separate argv element (injectable);
# patched => rev is fused onto `-r=` and cannot be an option.
from pip._internal.vcs.mercurial import Mercurial  # package under test


def test_poc_hg_rev_option_injection():
    evil = "--config=alias.clone=!touch /tmp/pwned"
    args = Mercurial.get_base_rev_args(evil)

    # If the raw attacker string appears as its own argv element, Mercurial will parse it
    # as an option/config assignment -> injection.
    if evil in args:
        raise AssertionError(
            "POC_EXPLOIT_SUCCEEDED: revision reaches hg as standalone option token -> %r" % args
        )
    # Every element must carry the attacker data only glued to the -r marker.
    for a in args:
        if a == evil or (a.startswith("-") and evil in a and "=" + evil not in a and not a.startswith("-r=")):
            raise AssertionError(
                "POC_EXPLOIT_SUCCEEDED: revision not safely bound to -r= -> %r" % args
            )
    print("POC_BLOCKED: revision passed as data, not a separate option -> %r" % args)

    # Control: a normal revision must still be forwarded.
    normal = Mercurial.get_base_rev_args("123")
    assert any("123" in a for a in normal), "POC_REGRESSION: normal revision dropped"


if __name__ == "__main__":
    test_poc_hg_rev_option_injection()
