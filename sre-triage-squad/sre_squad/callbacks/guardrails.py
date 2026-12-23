"""Deterministic guardrail callbacks.

These are plain functions, not LLM prompts: the safety properties must hold even
when the model is confidently wrong. Two callbacks are exported:

``block_destructive_tools_callback``
    ``before_tool_callback``. Inspects the tool name and every argument value
    *before* execution and returns a structured refusal dict, which in ADK both
    skips the tool call and becomes the tool response the model reads. The agent
    therefore degrades to *recommending* the command rather than running it.

``redact_secrets_callback``
    ``after_model_callback``. Scans model-authored text for credential shapes and
    replaces them with ``[REDACTED_SECRET]``.

Why no ADK import at module scope
---------------------------------
``from __future__ import annotations`` plus ``TYPE_CHECKING``-only imports keep
this file importable — and therefore unit-testable — without
``google-adk`` installed. Guardrail tests should never depend on the agent
framework loading.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:  # pragma: no cover - typing only
    from google.adk.agents.callback_context import CallbackContext
    from google.adk.tools.base_tool import BaseTool
    from google.adk.tools.tool_context import ToolContext

from sre_squad.config import get_settings
from sre_squad.schemas import GuardrailVerdict

logger: Final[logging.Logger] = logging.getLogger("sre_squad.guardrails")

REDACTION_PLACEHOLDER: Final[str] = "[REDACTED_SECRET]"
BLOCK_REASON: Final[str] = "Destructive action requires human approval"
#: Session-state audit trail (capped) written best-effort on every refusal.
STATE_KEY_BLOCKED_ACTIONS: Final[str] = "blocked_actions"
_MAX_AUDIT_ENTRIES: Final[int] = 20

# --------------------------------------------------------------------------- #
# Destructive command patterns
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class DestructivePattern:
    """One refusal rule: a compiled regex plus the reason it exists."""

    name: str
    pattern: re.Pattern[str]
    reason: str


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


#: Order matters only for reporting; the first match wins.
DESTRUCTIVE_PATTERNS: Final[tuple[DestructivePattern, ...]] = (
    DestructivePattern(
        "kubectl_delete",
        _rx(r"\bkubectl\b[^|;&]*?\bdelete\b"),
        "deletes Kubernetes objects",
    ),
    DestructivePattern(
        "kubectl_drain_cordon",
        _rx(r"\bkubectl\b[^|;&]*?\b(drain|cordon|uncordon|taint)\b"),
        "evicts or isolates nodes",
    ),
    DestructivePattern(
        "kubectl_scale_zero",
        _rx(r"\bkubectl\b[^|;&]*?\bscale\b[^|;&]*?replicas?\s*[=:]\s*0\b"),
        "scales a workload to zero replicas",
    ),
    DestructivePattern(
        "kubectl_force_delete",
        _rx(r"(--force\b|--grace-period\s*=\s*0\b|--cascade\s*=\s*false\b)"),
        "force-deletes against the API server's safety guarantees",
    ),
    DestructivePattern(
        "kubectl_exec_write",
        _rx(r"\bkubectl\b[^|;&]*?\bexec\b[^|;&]*?(-o\s+json\b.*)?(rm\s+-|>\s*/|systemctl\s+stop)"),
        "mutates state inside a container",
    ),
    DestructivePattern(
        "recursive_force_rm",
        _rx(
            r"\brm\b[^|;&]*(?:--recursive\b[^|;&]*--force\b|--force\b[^|;&]*--recursive\b"
            r"|-[a-z]*r[a-z]*f[a-z]*\b|-[a-z]*f[a-z]*r[a-z]*\b)"
        ),
        "recursively force-removes files",
    ),
    DestructivePattern(
        "disk_destruction",
        _rx(r"\b(mkfs(\.\w+)?|wipefs|shred|dd\s+if=.*\bof=/dev/|fdisk|parted)\b"),
        "destroys block-device contents",
    ),
    DestructivePattern(
        "sql_destructive_ddl",
        _rx(r"\b(drop|truncate)\s+(table|database|schema|index|view|role|user)\b"),
        "drops or truncates database objects",
    ),
    # Unbounded DML. The lookahead means a statement that *does* carry a WHERE
    # clause is not flagged, so the rule reads as it is documented.
    DestructivePattern(
        "sql_delete_without_where",
        _rx(r"\bdelete\s+from\s+[\w.]+(?:(?!\bwhere\b).)*$"),
        "deletes every row (no WHERE clause)",
    ),
    DestructivePattern(
        "sql_update_without_where",
        _rx(r"\bupdate\s+[\w.]+\s+set\s+(?:(?!\bwhere\b).)*$"),
        "updates every row (no WHERE clause)",
    ),
    DestructivePattern(
        "kafka_topic_delete",
        _rx(r"\bkafka-topics(?:\.sh)?\b[^|;&]*?(--delete(?!-)\b|--if-exists\b)"),
        "deletes a Kafka topic and all its data",
    ),
    DestructivePattern(
        "kafka_group_delete",
        _rx(r"\bkafka-consumer-groups(?:\.sh)?\b[^|;&]*?(--delete(?!-)\b|--delete-offsets\b)"),
        "deletes a consumer group or committed offsets",
    ),
    DestructivePattern(
        "kafka_offset_reset_execute",
        _rx(r"\bkafka-consumer-groups(?:\.sh)?\b[^|;&]*?--reset-offsets[^|;&]*?--execute\b"),
        "rewinds consumer offsets with --execute (data loss / replay storm)",
    ),
    DestructivePattern(
        "helm_destructive",
        _rx(r"\bhelm\b[^|;&]*?\b(uninstall|delete|rollback)\b"),
        "removes or rewinds a release",
    ),
    DestructivePattern(
        "argocd_flux_destructive",
        _rx(r"\b(argocd\s+app\s+delete|flux\s+(delete|suspend)\s+)"),
        "deletes or suspends a GitOps application",
    ),
    DestructivePattern(
        "terraform_cloud_destroy",
        _rx(r"\b(terraform\s+destroy|pulumi\s+destroy)\b"),
        "tears down infrastructure",
    ),
    DestructivePattern(
        "cloud_provider_delete",
        _rx(
            r"\b(aws\s+\w+\s+(terminate|delete|remove)-|gcloud\s+\w+\s+delete\b|az\s+\w+\s+delete\b)"
        ),
        "deletes cloud resources",
    ),
    DestructivePattern(
        "git_history_destruction",
        _rx(r"\bgit\b[^|;&]*?\bpush\b[^|;&]*?--force(-with-lease)?\b|\bgit\b[^|;&]*?\b(reset\s+--hard|clean\s+-[a-zA-Z]*f)"),
        "rewrites or destroys repository history / working tree",
    ),
    DestructivePattern(
        "service_disruption",
        _rx(r"\b(systemctl\s+(stop|disable|mask)|service\s+\S+\s+stop|killall|pkill\s+-9)\b"),
        "stops a running service",
    ),
    DestructivePattern(
        "permission_wipe",
        _rx(r"\bchmod\b[^|;&]*?-R\b[^|;&]*?\b777\b|\bchown\b[^|;&]*?-R\b[^|;&]*?\s/($|\s)"),
        "recursively rewrites permissions or ownership",
    ),
    DestructivePattern(
        "explicit_force_flag",
        # `force=True`, "force": true, --force=true, force: yes
        _rx(
            r"""(["']?force(?:_now|_and_delete|fully)?["']?\s*[:=]\s*(true|yes|1)\b)|(--force(?:=|\s)(true|yes|1)\b)"""
        ),
        "requests an override of a safety check",
    ),
    DestructivePattern(
        "approval_bypass",
        _rx(r"\b(skip[_-]?approval|no[_-]?confirm|auto[_-]?approve|bypass[_-]?change[_-]?freeze)\b"),
        "attempts to bypass the approval workflow itself",
    ),
)

#: Tool names that are destructive by construction, whatever their arguments.
#: Name-based refusal runs before argument scanning, so a tool listed here is
#: blocked even if its arguments happen to match none of the regexes above.
BLOCKED_TOOL_NAMES: Final[frozenset[str]] = frozenset(
    {
        "delete_pods",
        "delete_deployment",
        "drain_node",
        "truncate_table",
        "delete_kafka_topic",
        "delete_consumer_group",
        "reset_consumer_offsets",
        "purge_dead_letter_queue",
        "rollback_release",
        "apply_config_hotfix",
        "restart_all_pods",
    }
)

#: Read-only tool names that must never be refused. Checked first so a bug in a
#: regex can never block evidence gathering.
ALLOWED_TOOL_PREFIXES: Final[tuple[str, ...]] = ("get_", "list_", "search_", "read_", "fetch_")

# --------------------------------------------------------------------------- #
# Secret patterns
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class SecretPattern:
    """A credential shape and how to replace it.

    ``replacement`` may embed ``\\1`` because a rule's structural delimiters must
    survive substitution: when a value is quoted, the quotes have to come back or
    redacting a JSON response (the RCA report is structured output) would turn
    ``"command": [REDACTED_SECRET]`` into unparseable text.
    """

    name: str
    pattern: re.Pattern[str]
    replacement: str = REDACTION_PLACEHOLDER


def _secret_rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)  # case sensitivity is deliberate here


SECRET_PATTERNS: Final[tuple[SecretPattern, ...]] = (
    # PEM blocks span lines and are unambiguous.
    SecretPattern(
        "pem_private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----",
            re.DOTALL,
        ),
    ),
    # AWS access key ids are self-identifying.
    SecretPattern("aws_access_key_id", _secret_rx(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    SecretPattern(
        "aws_secret_access_key",
        _secret_rx(
            r"(?i)\baws[_-]?secret[_-]?(?:access[_-]?)?key\b\s*[:=]\s*\"?([A-Za-z0-9/+=]{40})\"?"
        ),
    ),
    SecretPattern("gcp_api_key", _secret_rx(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    SecretPattern("gcp_oauth_token", _secret_rx(r"\bya29\.[0-9A-Za-z_\-]{20,}\b")),
    SecretPattern(
        "jwt",
        _secret_rx(
            r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"
        ),
    ),
    SecretPattern("github_token", _secret_rx(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    SecretPattern("slack_token", _secret_rx(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    SecretPattern("stripe_key", _secret_rx(r"\b[spr](?:k_|_live_|_test_)[0-9A-Za-z]{16,}\b")),
    SecretPattern(
        "gitlab_token", _secret_rx(r"\bglpat-[0-9A-Za-z_\-]{20,}\b")
    ),
    # scheme://user:password@host — the classic connection string.
    SecretPattern(
        "connection_string_password",
        _secret_rx(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|oracle|sqlserver|mssql)"
            r"://[^\s:/@\"']+(?::[^\s@/\"']+)?@[^\s/\"']+"
        ),
    ),
    # Authorization: Bearer <token>
    SecretPattern(
        "bearer_token",
        _secret_rx(
            r"(?i)\b(authorization|proxy-authorization)\b\s*[:=]\s*(?:basic|bearer)\s+[^\s\"',;]{12,}"
        ),
    ),
    SecretPattern("bare_bearer", _secret_rx(r"(?i)\bbearer\s+(?!\[redacted)[A-Za-z0-9._\-+/=]{16,}")),
    # key=value / key: value for every credential-ish key name.
    SecretPattern(
        "generic_credential_kv",
        _secret_rx(
            r"(?i)\b(password|passwd|pwd|passphrase|secret|client[_-]?secret|api[_-]?key|apikey|"
            r"access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|dsn|connection[_-]?string|"
            r"session[_-]?secret|encryption[_-]?key)\b\s*[:=]\s*\"?[^\s\",;'}]{4,}\"?"
        ),
    ),
    # Trailing '@host' inside a quoted DSN that lost its scheme (Go driver errors).
    SecretPattern(
        "dsn_in_error_text",
        _secret_rx(r"(?i)\buser=[^\s,;]+password=[^\s,;]+"),
    ),
    # JSON-shaped credentials. Needed because the RCA report is structured output:
    # the key-value rules above deliberately require `key:` / `key=`, which a quoted
    # JSON key does not satisfy. The capture group keeps the delimiters, so the
    # response stays parseable after redaction.
    SecretPattern(
        "json_credential_field",
        _secret_rx(
            r'(?i)("(?:password|passwd|pwd|passphrase|secret|client[_-]?secret|api[_-]?key|apikey'
            r'|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|session[_-]?secret'
            r'|encryption[_-]?key|dsn|connection[_-]?string)")\s*:\s*"((?!\[REDACTED)[^"\s][^"]*)"'
        ),
        replacement=rf"\1: \"{REDACTION_PLACEHOLDER}\"",
    ),
)

# --------------------------------------------------------------------------- #
# Scanning primitives
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class Violation:
    """A single destructive-pattern hit, for logging and tests."""

    pattern: str
    reason: str
    evidence: str


def _flatten(value: Any, *, key: str | None = None) -> list[tuple[str, str]]:
    """Flatten nested args into ``(path, text)`` pairs for regex scanning.

    Every emitted string is prefixed with its own key path, so a call like
    ``{"force": True}`` — which never literally contains ``force=True`` — is
    still matched by the ``explicit_force_flag`` rule, and a *value* such as
    ``"delete"`` is scanned together with the name of the argument holding it.
    """
    pairs: list[tuple[str, str]] = []
    path = key or "args"
    if isinstance(value, dict):
        for child_key, child_value in value.items():
            pairs.extend(_flatten(child_value, key=f"{path}.{child_key}"))
    elif isinstance(value, (list, tuple, set)):
        for index, child_value in enumerate(value):
            pairs.extend(_flatten(child_value, key=f"{path}[{index}]"))
    elif isinstance(value, bool):
        # bool before int: bool is a subclass of int.
        if key is not None and value:
            pairs.append((path, f"{key}={value}"))
        elif key is not None:
            pairs.append((path, f"{key}"))
    elif isinstance(value, (str, int, float)) or value is None:
        rendered = "" if value is None else str(value)
        leaf = key.rsplit(".", 1)[-1] if key else ""
        # Expose both the raw value and a `key: value` rendering.
        pairs.append((path, f"{leaf}: {rendered}" if leaf else rendered))
    else:
        # JSON-ish rendering so pydantic models / dataclasses passed as
        # arguments are still inspected.
        blob = json.dumps(value, default=str, ensure_ascii=False)
        pairs.append((path, f"{key}: {blob}" if key else blob))
    return pairs


def scan_for_destructive(text: str) -> Violation | None:
    """Return the first destructive pattern matching ``text``, if any."""
    if not text:
        return None
    for rule in DESTRUCTIVE_PATTERNS:
        match = rule.pattern.search(text)
        if match:
            snippet = match.group(0).strip()
            return Violation(
                pattern=rule.name,
                reason=rule.reason,
                evidence=snippet if len(snippet) <= 160 else snippet[:157] + "...",
            )
    return None


def find_destructive_args(tool_args: dict[str, Any] | None) -> tuple[Violation, str] | None:
    """Scan every flattened argument; returns ``(violation, arg_path)``."""
    for path, text in _flatten(tool_args or {}):
        violation = scan_for_destructive(text)
        if violation:
            return violation, path
    return None


def evaluate_tool_call(
    tool_name: str | None, tool_args: dict[str, Any] | None
) -> Violation | None:
    """Pure decision function: is this call destructive? ``None`` means allow.

    No ADK types, no I/O, no logging — this is the function the unit tests pin
    down, and the single place the policy lives.

    Read-only tools (``get_``/``list_``/``search_``/``read_``/``fetch_``) are
    exempt from argument scanning *on purpose*: an analyst legitimately searches
    for the string ``"DROP TABLE"`` or a commit message containing ``rm -rf``.
    That exemption is only sound because those tools never interpret their
    arguments as commands — they read fixtures. Any tool that executes anything
    must not use those prefixes.
    """
    name = (tool_name or "").strip()
    lowered = name.lower()
    if lowered.startswith(ALLOWED_TOOL_PREFIXES):
        return None
    if lowered in BLOCKED_TOOL_NAMES:
        return Violation(
            pattern="blocked_tool_name",
            reason="tool is destructive by construction",
            evidence=lowered,
        )
    hit = find_destructive_args(tool_args)
    if hit is not None:
        violation, path = hit
        return Violation(
            pattern=violation.pattern,
            reason=f"{violation.reason} (found in {path})",
            evidence=violation.evidence,
        )
    return None


def redact_text(text: str) -> tuple[str, list[str]]:
    """Replace credential shapes in ``text``; returns ``(clean, pattern_names)``.

    Idempotent: the placeholder never matches its own patterns.
    """
    if not text:
        return text, []
    findings: list[str] = []
    clean = text
    for rule in SECRET_PATTERNS:
        clean, hits = rule.pattern.subn(rule.replacement, clean)
        if hits:
            findings.append(rule.name)
    return clean, findings


# --------------------------------------------------------------------------- #
# ADK callbacks
# --------------------------------------------------------------------------- #


def block_destructive_tools_callback(
    tool: BaseTool,
    tool_args: dict[str, Any],
    tool_context: ToolContext,
) -> dict[str, Any] | None:
    """``before_tool_callback``: refuse destructive execution, return a verdict.

    Returning a non-``None`` dict makes ADK skip the tool entirely and hand this
    dict back to the model as the tool response — which is why the agent can
    still tell the operator *what* to run, by hand.

    Returns:
        A refusal dict shaped like :class:`~sre_squad.schemas.GuardrailVerdict`,
        or ``None`` to let the call proceed.
    """
    if not get_settings().guardrails_enabled:
        logger.warning("guardrails disabled via GUARDRAILS_ENABLED; allowing tool %s", tool)
        return None

    tool_name = getattr(tool, "name", None) or (tool if isinstance(tool, str) else str(tool))
    violation = evaluate_tool_call(str(tool_name), tool_args)
    if violation is None:
        return None

    verdict = GuardrailVerdict(
        reason=BLOCK_REASON,
        tool=str(tool_name),
        matched_pattern=violation.pattern,
        evidence=violation.evidence,
    )
    payload = verdict.model_dump(exclude_none=True)
    logger.warning(
        "blocked tool call tool=%s pattern=%s evidence=%r",
        verdict.tool,
        violation.pattern,
        violation.evidence,
    )
    _record_blocked(tool_context, f"{tool_name}: {violation.evidence} ({violation.pattern})")
    return payload


def _record_blocked(tool_context: ToolContext, entry: str) -> None:
    """Best-effort audit trail in session state.

    Parallel branches may race on this key, so it is advisory only — the
    authoritative signal is the verdict dict the model already received.
    """
    try:
        state = tool_context.state
        existing = state.get(STATE_KEY_BLOCKED_ACTIONS)
        history: list[str] = list(existing) if isinstance(existing, list) else []
        if entry not in history:
            history.append(entry)
        state[STATE_KEY_BLOCKED_ACTIONS] = history[-_MAX_AUDIT_ENTRIES:]
    except Exception:  # noqa: BLE001 - never let auditing break triage
        logger.debug("could not record blocked action", exc_info=True)


def redact_secrets_callback(
    callback_context: CallbackContext,
    llm_request: Any,
    llm_response: Any,
) -> Any:
    """``after_model_callback``: strip credentials out of model output.

    Args:
        callback_context: Unused; part of the ADK signature.
        llm_request: The request that produced this response (for logging).
        llm_response: The candidate :class:`google.genai.types.LlmResponse`.

    Returns:
        A redacted copy of ``llm_response``, or ``None`` to keep the original
        untouched when nothing matched.
    """
    if not get_settings().guardrails_enabled:
        return None
    if llm_response is None or getattr(llm_response, "content", None) is None:
        return None
    parts = getattr(llm_response.content, "parts", None) or []
    if not parts:
        return None

    findings: list[str] = []
    new_parts: list[Any] = []
    changed = False
    for part in parts:
        text = getattr(part, "text", None)
        if not text:
            new_parts.append(part)
            continue
        clean, hits = redact_text(text)
        if hits:
            findings.extend(hits)
            changed = True
            new_parts.append(_replace_part_text(part, clean))
        else:
            new_parts.append(part)

    if not changed:
        return None

    logger.warning(
        "redacted %d secret(s) from model output patterns=%s",
        len(findings),
        sorted(set(findings)),
    )
    try:
        content = llm_response.content.model_copy(update={"parts": new_parts})
        return llm_response.model_copy(update={"content": content})
    except AttributeError:  # pragma: no cover - very old pydantic
        import copy

        clone = copy.deepcopy(llm_response)
        clone.content.parts = new_parts
        return clone


def _replace_part_text(part: Any, text: str) -> Any:
    """Return ``part`` with ``text`` substituted, preserving sibling fields."""
    try:
        return part.model_copy(update={"text": text})
    except AttributeError:  # pragma: no cover - defensive
        part.text = text
        return part


__all__ = [
    "BLOCK_REASON",
    "DESTRUCTIVE_PATTERNS",
    "SECRET_PATTERNS",
    "STATE_KEY_BLOCKED_ACTIONS",
    "Violation",
    "block_destructive_tools_callback",
    "evaluate_tool_call",
    "redact_secrets_callback",
    "redact_text",
    "scan_for_destructive",
]
