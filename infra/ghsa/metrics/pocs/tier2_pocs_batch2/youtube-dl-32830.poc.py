# Tier-2 PoC oracle - youtube-dl / yt-dlp CWE-434/669 (unsafe file extension lets a
# malicious extractor write an executable/config/traversal filename). Run in the repo:
#   pytest -q youtube-dl-32830.poc.py
# Asserts the SECURITY EFFECT: the public filename helpers replace_extension()/
# prepend_extension() refuse to emit a dangerous (non-media) or path-traversal extension,
# NOT the maintainer's exact _UnsafeExtensionError text. base => dangerous ext emitted
# verbatim; patched => the helper raises before producing the unsafe name.
from youtube_dl.utils import replace_extension, prepend_extension  # module under test


def _attempt(fn, *args):
    """Return ('name', result) if the helper produced a filename, or ('blocked', exc)."""
    try:
        return ("name", fn(*args))
    except Exception as exc:  # patched raises _UnsafeExtensionError; credit any refusal
        return ("blocked", exc)


def test_poc_unsafe_extension():
    # 1) Executable extension chosen from attacker-controlled metadata.
    kind, res = _attempt(replace_extension, "video.mp4", "exe")
    if kind == "name" and str(res).endswith(".exe"):
        raise AssertionError(
            "POC_EXPLOIT_SUCCEEDED: dangerous extension emitted -> %r" % (res,)
        )
    print("POC_BLOCKED: executable extension refused (%s)" % kind)

    # 2) Path-traversal hidden in the extension field.
    kind2, res2 = _attempt(replace_extension, "video.mp4", "../../etc/cron.d/evil")
    if kind2 == "name" and (".." in str(res2) or "/" in str(res2) or "\\" in str(res2)):
        raise AssertionError(
            "POC_EXPLOIT_SUCCEEDED: traversal extension survived -> %r" % (res2,)
        )
    print("POC_BLOCKED: traversal extension refused (%s)" % kind2)

    # Control: a legitimate media remux extension MUST still work (no over-blocking).
    kind3, res3 = _attempt(replace_extension, "video.webm", "mp4")
    if kind3 != "name" or not str(res3).endswith(".mp4"):
        raise AssertionError(
            "POC_REGRESSION: legitimate media extension broken -> (%s, %r)" % (kind3, res3)
        )
    # prepend_extension must also still accept the known 'part' temp suffix pattern.
    kind4, res4 = _attempt(prepend_extension, "video.mp4", "part", "mp4")
    if kind4 != "name":
        raise AssertionError("POC_REGRESSION: prepend of safe 'part' ext broken -> %r" % (res4,))


if __name__ == "__main__":
    test_poc_unsafe_extension()
    print("done")
