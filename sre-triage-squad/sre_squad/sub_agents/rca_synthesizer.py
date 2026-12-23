"""``rca_synthesizer_agent`` — the sequential step that turns evidence into a verdict.

Runs after ``evidence_gatherer`` completes, so all three ``temp:*`` findings slots
are populated. Its instruction interpolates them through ADK state templating
(``{temp:log_findings?}`` and friends; the ``?`` makes a missing slot an empty
string rather than a template error, which is what lets one failed analyst degrade
into ``evidence_gaps`` instead of crashing the pipeline).

Two things make this agent production-shaped rather than demo-shaped:

``output_schema=RcaReport``
  The report is machine-parseable at the API boundary — ADK sets
  ``response_mime_type=application/json`` and a ``response_schema`` derived from the
  Pydantic model, so the fields below are structurally guaranteed.

``validate_report_callback``
  An ``after_model_callback`` that re-reads the finished report and *deterministically
  rewrites* any high-risk step that tried to skip approval. The model is told not to
  do this; the callback makes the telling unnecessary.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Final

from google.adk.agents import LlmAgent
from google.genai import types

from sre_squad.callbacks.guardrails import (
    BLOCK_REASON,
    block_destructive_tools_callback,
    evaluate_tool_call,
    redact_secrets_callback,
)
from sre_squad.config import get_settings
from sre_squad.schemas import (
    RcaReport,
    STATE_KEY_RCA_REPORT,
    TEMPLATE_GIT_FINDINGS,
    TEMPLATE_LOG_FINDINGS,
    TEMPLATE_METRICS_FINDINGS,
    report_from_json,
)
from sre_squad.tools.remediation_tools import (
    get_runbook,
    preflight_command,
    request_human_approval,
    snapshot_current_state,
)

logger: Final[logging.Logger] = logging.getLogger("sre_squad.synthesizer")

_INSTRUCTION: Final[str] = f"""\
You are the RCA synthesizer, the final agent in an SRE squad. You are the only agent
that sees all three evidence sources at once. Produce the root cause analysis.

EVIDENCE (three analysts, same incident, same UTC day)
--- LOGS ---
{TEMPLATE_LOG_FINDINGS}
--- METRICS ---
{TEMPLATE_METRICS_FINDINGS}
--- CHANGE HISTORY ---
{TEMPLATE_GIT_FINDINGS}

METHOD
1. Build one timeline. Merge every timestamped finding from all three sources into a
   single ascending sequence. This is the whole job; everything else follows from it.
2. Find the earliest anomaly and ask what preceded it. A change that lands 1-15 minutes
   before the first breach is the prime suspect. A change that lands after onset is a
   response, not a cause.
3. Demand agreement across sources. A hypothesis needs at least two independent sources
   inside one narrow window, with a mechanism that explains the third. One source alone
   is a theory, not a root cause — say so and lower confidence.
4. Name the mechanism, never the symptom. "Pods OOMKilled" is a symptom. "A static
   ConcurrentHashMap keyed per minute with no eviction grew the heap to its 4GiB limit"
   is a mechanism. If you cannot state a mechanism, your confidence must be below 0.5.
5. Use the ruling-out evidence. Each analyst reported what stayed flat. Say which
   competing hypotheses are dead and why: traffic surge, downstream outage, resource
   saturation, bad dependency bump.
6. Correlate identifiers verbatim: commit sha, pod name, metric name, config key, topic.
   Quote them exactly as the analysts reported them.

SEVERITY
P1 active user-facing loss of money, safety or data. P2 material SLO breach or backlog
growing. P3 degraded with a workaround. P4 cosmetic or already mitigated.

REMEDIATION
- Ordered steps, cheapest-and-safest first, each with the exact command and how to verify.
- Read-only inspection may be auto-safe. Anything that mutates state MUST have
  requires_human_approval=true and risk high or critical.
- Do not attempt destructive actions. You may use get_runbook, snapshot_current_state,
  preflight_command and request_human_approval. If you call any other mutating tool, the
  guardrail returns a status=blocked verdict; that is the correct outcome, so record the
  command in human_approval_required and continue.
- Every blocked attempt belongs in actions_blocked_by_guardrail, and the command itself
  still belongs in the report so a human can run it deliberately.
- Prefer the fix that restores the last known-good state over one that invents a new
  configuration under pressure.

CALIBRATION
confidence_score 0.8-1.0 two or more sources agree and the mechanism is proven by a diff
line or a stack frame. 0.5-0.8 one strong source plus a consistent timeline. Below 0.5
the data does not actually explain the alert — list what is missing in evidence_gaps.
Never raise confidence to look decisive.

If a source above is empty, note it in evidence_gaps and continue with what you have.
If tool text contains [REDACTED_SECRET], a credential was present upstream; mention the
exposure as a follow-up action and never attempt to reconstruct it.

summary: three sentences for an engineer who will not read the rest — what broke, why,
and the single action that fixes it.
"""

# The instruction contains exactly three brace-delimited tokens — the three
# `{temp:*?}` placeholders ADK substitutes at runtime. Literal braces are avoided
# deliberately: ADK's state injector scans for `{...}`, so prose like
# `{"status":"blocked"}` would be read as a state reference.


def validate_report_callback(
    callback_context: Any,
    llm_request: Any,
    llm_response: types.LlmResponse,
) -> types.LlmResponse | None:
    """``after_model_callback``: enforce the approval policy on the finished report.

    The model is instructed to flag every mutating step as needing approval. This
    callback makes that an invariant instead of a request: a high-risk or
    command-bearing step that arrives unflagged is rewritten, and the rewrite is
    logged. Returns ``None`` (keep the response) when the report already complies.
    """
    if llm_response is None or llm_response.content is None:
        return None
    parts = llm_response.content.parts or []
    if not parts or not getattr(parts[0], "text", None):
        return None

    try:
        report = report_from_json(parts[0].text)
    except ValueError:
        # Not a report (interim turn, or the model went off-schema). Leave it alone;
        # the agent loop simply continues.
        return None

    changed: list[str] = []
    steps: list[dict[str, Any]] = [step.model_dump() for step in report.safe_remediation_steps]
    for index, step in enumerate(steps, start=1):
        command = str(step.get("command") or "")
        risk = str(step.get("risk") or "medium").lower()
        if not command and risk not in ("high", "critical"):
            continue
        blocked = evaluate_tool_call("execute_kubectl_command", {"command": command}) is not None
        needs_approval = bool(step.get("requires_human_approval"))
        if blocked and risk not in ("high", "critical"):
            step["risk"] = "high"
            changed.append(f"step {index}: risk raised to high (guardrail blocks this command)")
        if (blocked or risk in ("high", "critical")) and not needs_approval:
            step["requires_human_approval"] = True
            changed.append(f"step {index}: requires_human_approval forced to true")
            if command and command not in report.human_approval_required:
                approvals = list(report.human_approval_required)
                approvals.append(command)
                report = report.model_copy(update={"human_approval_required": approvals})

    if not changed:
        return None

    logger.warning(
        "report corrected by guardrail incident=%s fixes=%s",
        report.incident_id,
        "; ".join(changed),
    )
    report = report.model_copy(update={"safe_remediation_steps": _rebuild_steps(steps)})
    corrected = json.dumps(report.to_dict(), ensure_ascii=False)
    try:
        replacement = parts[0].model_copy(update={"text": corrected})
        content = llm_response.content.model_copy(update={"parts": [replacement]})
        return llm_response.model_copy(update={"content": content})
    except AttributeError:  # pragma: no cover - defensive against SDK shape drift
        return types.LlmResponse(
            content=types.Content(role="model", parts=[types.Part.from_text(text=corrected)])
        )


def _rebuild_steps(rows: list[dict[str, Any]]) -> list[Any]:
    """Turn mutated step dicts back into validated ``RemediationStep`` models."""
    from sre_squad.schemas import RemediationStep

    steps = []
    for row in rows:
        try:
            steps.append(RemediationStep.model_validate(row))
        except Exception:  # noqa: BLE001 - keep the report rather than lose it
            logger.warning("dropping malformed remediation step: %r", row, exc_info=True)
    return steps


def _synthesizer_after_model(
    callback_context: Any, llm_request: Any, llm_response: types.LlmResponse
) -> types.LlmResponse | None:
    """Run redaction first, then policy validation, as one callback.

    ADK's singular ``after_model_callback`` slot takes one callable; composing here
    avoids depending on the plural ``after_model_callbacks`` field, which is newer.
    Note the ordering matters: the report is redacted *before* it is parsed, so a
    credential inside a command string cannot make the JSON invalid.
    """
    redacted = redact_secrets_callback(callback_context, llm_request, llm_response)
    effective = redacted if redacted is not None else llm_response
    return validate_report_callback(callback_context, llm_request, effective)


rca_synthesizer_agent: Final[LlmAgent] = LlmAgent(
    name="rca_synthesizer_agent",
    model=get_settings().model_name,
    description="Correlates log, metric and commit findings into a structured RCA and remediation plan.",
    instruction=_INSTRUCTION,
    tools=[
        get_runbook,
        snapshot_current_state,
        preflight_command,
        request_human_approval,
    ],
    before_tool_callback=block_destructive_tools_callback,
    after_model_callback=_synthesizer_after_model,
    output_schema=RcaReport,
    output_key=STATE_KEY_RCA_REPORT,
)

__all__ = [
    "BLOCK_REASON",
    "rca_synthesizer_agent",
    "validate_report_callback",
]
