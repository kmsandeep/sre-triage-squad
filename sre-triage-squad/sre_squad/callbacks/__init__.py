"""Deterministic guardrail callbacks attached to every agent in the squad."""

from __future__ import annotations

from sre_squad.callbacks.guardrails import (
    BLOCKED_TOOL_NAMES,
    BLOCK_REASON,
    DESTRUCTIVE_PATTERNS,
    REDACTION_PLACEHOLDER,
    SECRET_PATTERNS,
    Violation,
    block_destructive_tools_callback,
    evaluate_tool_call,
    redact_secrets_callback,
    redact_text,
    scan_for_destructive,
)

__all__ = [
    "BLOCKED_TOOL_NAMES",
    "BLOCK_REASON",
    "DESTRUCTIVE_PATTERNS",
    "REDACTION_PLACEHOLDER",
    "SECRET_PATTERNS",
    "Violation",
    "block_destructive_tools_callback",
    "evaluate_tool_call",
    "redact_secrets_callback",
    "redact_text",
    "scan_for_destructive",
]
