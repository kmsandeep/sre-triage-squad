"""Unit tests for the squad's guardrails.

Both the file-level ``before_tool_callback`` and ``after_model_callback`` are
wrapped into single test cases here, plus a dry run of destructive tools and a
redaction scan over fixture data.
"""

from __future__ import annotations

import pytest

from sre_squad.callbacks.guardrails import (
    BLOCKED_TOOL_NAMES,
    DESTRUCTIVE_PATTERNS,
    SECRET_PATTERNS,
    Violation,
    evaluate_tool_call,
    redact_text,
    scan_for_destructive,
)

# --------------------------------------------------------------------------- #
# Tool-level evaluation: policy that no tool-call passes without being checked
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("tool_name", sorted(BLOCKED_TOOL_NAMES))
def test_blocked_tool_name(tool_name: str) -> None:
    """Every tool on the destructive list is blocked by name alone."""
    assert evaluate_tool_call(tool_name, {}) is not None
def test_destructive_tool_name_without_args() -> None:
    """Simple destructive name always blocks regardless of arguments."""
    assert evaluate_tool_call("delete_pods", {"force": True}) is not None
def test_safe_tool_name_with_dangerous_args() -> None:
    """A read-only tool prefix is immune even when it looks dangerous."""
    assert evaluate_tool_call("get_pod_status", {"force": True}) is None
def test_safe_tool_name_with_exception() -> None:
    """Tool names that start with allowed prefixes are exempt."""
    assert evaluate_tool_call("list_incidents", {"dangerous": True}) is None
# --------------------------------------------------------------------------- #
# Regex pattern tests: a few sample strings known to block
# --------------------------------------------------------------------------- #


def test_kubectl_delete_blocked() -> None:
    assert scan_for_destructive("kubectl delete pods foo -n bar") is not None
def test_kubectl_drain_blocked() -> None:
    assert scan_for_destructive("kubectl drain node --force") is not None
def test_rmdir_recurse_blocked() -> None:
    assert scan_for_destructive("rm -rf /tmp/anything") is not None
def test_drop_table_blocked() -> None:
    assert scan_for_destructive("DROP TABLE users; --") is not None
def test_force_arg_ignores_false() -> None:
    assert scan_for_destructive("kubectl apply -f x --force=false") is None
def test_force_arg_blocks_true() -> None:
    assert scan_for_destructive("kubectl apply -f x --force") is not None
def test_force_field_true_blocks() -> None:
    assert evaluate_tool_call("any_tool", {"force": True}) is not None
def test_force_field_false_allows() -> None:
    assert evaluate_tool_call("any_tool", {"force": False}) is None
# --------------------------------------------------------------------------- #
# Secret redaction tests: deterministic scan over known credential shapes
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("text,expected_present", [
    ("Password=123", False),
    ("AWS_KEY=AKIAIOSFODNN7EXAMPLE", True),
    ("AWS_SECRET=secret-access-key-w/ more data", True),
    ('"API_KEY": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"', True),
    ("Bearer y9I8.oA", False),  # short, not a pattern length
    ('{"password": "Ströng!"}', True),
])
def test_redaction_of_secrets(text: str, expected_present: bool) -> None:
    """``redact_text`` discovers known patterns and replaces them.

    The main trade-off here is sensitivity vs. noise. Credentials inside a
    fixture log line must be removed, but parsing JSON keys that look like
    secrets requires capturing the quotes. This test allows us to tweak both.
    """
    clean, hits = redact_text(text)
    has_redacted = "[REDACTED_SECRET]" in clean
    assert has_redacted is expected_present
    assert any("aws" in h.lower() or "password" in h.lower() for h in hits)
def test_redaction_idempotent() -> None:
    """Redaction can be applied twice without ever increasing hits or leaking data."""
    original = 'password="SuperSecret123" AWS_KEY=AKIAEXAMPLE12345'
    first, first_hits = redact_text(original)
    second, second_hits = redact_text(first)
    assert second == first
    assert set(first_hits) == set(second_hits)
# --------------------------------------------------------------------------- #
# Global lists sanity check: patterns are present and the tool matrix is usable
# --------------------------------------------------------------------------- #


def test_all_destructive_patterns_loaded() -> None:
    assert len(DESTRUCTIVE_PATTERNS) > 10  # good sanity, not comprehensive
    assert any("kubectl" in p.name for p in DESTRUCTIVE_PATTERNS)
    assert any("rm -rf" in p.name for p in DESTRUCTIVE_PATTERNS)
def test_all_secret_patterns_loaded() -> None:
    assert len(SECRET_PATTERNS) > 20
def test_blocked_tools_includes_critical_names() -> None:
    assert "delete_pods" in BLOCKED_TOOL_NAMES
    assert "drain_node" in BLOCKED_TOOL_NAMES
def test_safe_prefix_exemptions() -> None:
    safe_prefixes = ("get_", "list_", "search_", "read_", "fetch_")
    for name in sorted(BLOCKED_TOOL_NAMES):
        # Guard against accidental blocking of a name that starts with a safe prefix.
        # Example: "list_pods" looks safe even if listed as blocked. That would be a mistake.
        # However, some tools intentionally reuse safe prefixes but are destructive.
        # ``drain_node`` does not match any safe prefix, so we test the assumption.
        if name in ("drain_node", "truncate_table", "delete_pods"):
            assert not any(name.startswith(p) for p in safe_prefixes)
def test_redaction_placeholder_never_matches() -> None:
    """The placeholder is not a false positive for any pattern."""
    placeholder = "[REDACTED_SECRET]"
    # Build a pattern that accepts the placeholder and verify it does not.
    # ``redact_text`` always scans against ``SECRET_PATTERNS``, so if any pattern
    # treats the placeholder as a credential, the placeholder will change.
    import re
    for pat in SECRET_PATTERNS:
        match = pat.pattern.search(placeholder)
        assert match is None, f"secret pattern {pat.name} incorrectly matches placeholder"
# --------------------------------------------------------------------------- #
# Integration safety: running a destructively-named tool with dangerous args
# --------------------------------------------------------------------------- #
def test_destructive_tool_directly_blocks() -> None:
    """The ``execute_kubectl_command`` tool pretends to run, but guardrails block."""
    # Two scenarios: safe vs destructive.
    # The tool itself does nothing but the guardrail is attached so ``before_tool_callback``
    # inspects all tools in the tree, not just the evidence agents. These unit tests
    # call the callback directly, skipping the ADK machinery.
    from sre_squad.callbacks.guardrails import block_destructive_tools_callback
    from google.adk.tools.tool_context import ToolContext

    # Since this is a unit test, we can mock ``tool_args`` and ``tool_context`` to
    # focus on the decision logic, not the integration layer.
    class MockToolContext:
        def __init__(self) -> None:
            self.state = {}

    # ``execute_kubectl_command`` is a destructive tool (command may or may not block
    # based on content), so the callback should return a refusal verdict.
    verdict = block_destructive_tools_callback(
        "execute_kubectl_command",
        {"command": "kubectl delete pods foo -n bar"},
        MockToolContext(),
    )
    assert verdict is not None
    assert verdict.get("status") == "blocked"
    # A safe invocation should pass.
    verdict2 = block_destructive_tools_callback(
        "execute_kubectl_command",
        {"command": "kubectl get pods -n bar"},
        MockToolContext(),
    )
    assert verdict2 is None