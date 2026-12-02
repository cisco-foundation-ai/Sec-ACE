"""Test the universal tool-name sanitizer for the GHSA function-calling model.

Load-bearing invariant: a valid name (e.g. 'bash', what a compliant model like
Claude always emits) is returned UNCHANGED, so its behaviour is byte-identical.
Malformed gpt-oss harmony leaks are repaired to the single 'bash' tool.
"""
import re
from types import SimpleNamespace

from minisweagent.models.utils.actions_toolcall import sanitize_tool_call_names

_LEGAL = re.compile(r"^[a-zA-Z0-9_-]+$")


def _tc(name, args='{"command":"ls"}'):
    return SimpleNamespace(function=SimpleNamespace(name=name, arguments=args))


def test_valid_bash_is_untouched():
    calls = [_tc("bash")]
    sanitize_tool_call_names(calls)
    assert calls[0].function.name == "bash"


def test_harmony_leak_repaired():
    for bad in ("bash<|channel|>commentary", "strings<|channel|>commentary"):
        calls = [_tc(bad)]
        sanitize_tool_call_names(calls)
        assert calls[0].function.name == "bash"


def test_hallucinated_runner_repaired():
    for bad in ("objdump.exec", "r2.exec", "os.exec"):
        calls = [_tc(bad)]
        sanitize_tool_call_names(calls)
        assert calls[0].function.name == "bash"


def test_all_outputs_are_bedrock_legal():
    for bad in ("bash<|channel|>commentary", "objdump.exec", "weird.x.y", ""):
        calls = [_tc(bad)]
        sanitize_tool_call_names(calls)
        assert _LEGAL.match(calls[0].function.name)
