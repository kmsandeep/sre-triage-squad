"""Pydantic v2 contracts shared by tools, agents, guardrails, tests and evals.

Two base models are deliberately separated:

``StrictModel``
  Used for data this repository produces itself (mock infrastructure, tool
  results, guardrail verdicts). ``extra="forbid"`` turns a typo in a field
  name into an immediate test failure instead of a silently dropped value.

``LlmModel``
  Used for payloads the model emits (``RcaReport``). ``extra="ignore"`` keeps
  the pipeline alive when a model adds a helpful-but-unspecified field.

Design constraint for structured output
---------------------------------------
``RcaReport`` is handed to ADK as ``output_schema``, which is converted into a
Gemini ``response_schema``. That conversion only reliably supports strings,
numbers, booleans, enums (``Literal``), lists and nested objects — not free
form ``dict[str, Any]`` maps and not ``datetime``. Every field here therefore
uses ISO-8601 *strings* (validated) rather than ``datetime`` objects, and
mappings are modelled as lists of key/value objects.
"""

from __future__ import annotations

import json
import re
from typing import Annotated, Any, Final, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

# --------------------------------------------------------------------------- #
# ADK session-state keys
# --------------------------------------------------------------------------- #
# Declared here (rather than in agent.py) because both the producer agents and
# the consumer agent need them, and both are imported *by* agent.py.
STATE_KEY_LOG_FINDINGS: Final[str] = "temp:log_findings"
STATE_KEY_METRICS_FINDINGS: Final[str] = "temp:metrics_findings"
STATE_KEY_GIT_FINDINGS: Final[str] = "temp:git_findings"
STATE_KEY_RCA_REPORT: Final[str] = "temp:rca_report"

# Template references for ADK instruction interpolation (``?`` = optional, so a
# failed parallel branch degrades to an empty string instead of breaking).
TEMPLATE_LOG_FINDINGS: Final[str] = "{temp:log_findings?}"
TEMPLATE_METRICS_FINDINGS: Final[str] = "{temp:metrics_findings?}"
TEMPLATE_GIT_FINDINGS: Final[str] = "{temp:git_findings?}"
ALL_FINDING_KEYS: Final[tuple[str, ...]] = (
    STATE_KEY_LOG_FINDINGS,
    STATE_KEY_METRICS_FINDINGS,
    STATE_KEY_GIT_FINDINGS,
)

Severity = Literal["P1", "P2", "P3", "P4"]
RiskLevel = Literal["safe", "low", "medium", "high", "critical"]
EvidenceSource = Literal["log", "metric", "commit", "config", "action", "guardrail"]
ToolStatus = Literal["ok", "empty", "blocked", "error"]

_SEVERITY_ORDER: Final[dict[str, int]] = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
_ISO_8601 = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:?\d{2})?$"
)
_INCIDENT_ID = re.compile(r"^INC-\d{3,6}$")

def _check_iso(value: str) -> str:
    if not _ISO_8601.match(value.strip()):
        raise ValueError(f"expected an ISO-8601 timestamp, got {value!r}")
    return value.strip()


def _check_incident(value: str) -> str:
    if not _INCIDENT_ID.match(value.strip().upper()):
        raise ValueError(f"expected an incident id like INC-101, got {value!r}")
    return value.strip().upper()


#: ISO-8601 string validated on every model that carries a time, including the
#: LLM-authored ones. Kept a ``str`` (not ``datetime``) so it survives the
#: Gemini response-schema conversion.
Timestamp = Annotated[
    str,
    Field(description="ISO-8601 timestamp, e.g. 2026-05-14T09:12:03Z"),
    AfterValidator(_check_iso),
]


class StrictModel(BaseModel):
    """Base for internally produced, machine-checked payloads."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class LlmModel(BaseModel):
    """Base for payloads authored by the LLM."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)


# --------------------------------------------------------------------------- # #
# Tool-call envelope
# --------------------------------------------------------------------------- # #
class ToolResult(StrictModel):
    """Uniform envelope every tool in ``sre_squad/tools`` returns.

    A single shape means the guardrail verdict and ordinary results are
    indistinguishable to the model except for ``status``, so a blocked action
    still parses and the agent can reason about it.
    """

    tool: str = Field(description="Tool name that produced this result.")
    status: ToolStatus = Field(description="Outcome of the call.")
    incident_id: str | None = Field(default=None, description="Incident the data belongs to.")
    service: str | None = Field(default=None, description="Service the data belongs to.")
    summary: str = Field(description="One-line human readable outcome.")
    detail: str = Field(
        default="",
        description="Free text body for the model (already secret-redacted).",
    )
    reason: str | None = Field(default=None, description="Why the call was blocked or errored.")
    matched_pattern: str | None = Field(
        default=None, description="Guardrail pattern that triggered, when blocked."
    )

    @model_validator(mode="after")
    def _status_requires_message(self) -> Self:
        if self.status in ("blocked", "error") and not (self.reason or self.summary):
            raise ValueError(f"status={self.status!r} requires a reason or summary")
        return self


class GuardrailVerdict(StrictModel):
    """What ``before_tool_callback`` returns when it refuses a call."""

    status: Literal["blocked"] = "blocked"
    reason: str = "Destructive action requires human approval"
    tool: str | None = None
    matched_pattern: str | None = None
    evidence: str | None = None
    guidance: str = (
        "Do not retry this call. Recommend the exact command in "
        "safe_remediation_steps with requires_human_approval=true instead."
    )


# --------------------------------------------------------------------------- # #
# Evidence records (returned by mock_infra, consumed by tools)
# --------------------------------------------------------------------------- # #
class LogEntry(StrictModel):
    """A single structured application/pod log line."""

    timestamp: Timestamp
    level: Literal["DEBUG", "INFO", "WARN", "ERROR", "FATAL"]
    service: str
    pod: str
    container: str | None = None
    message: str
    exception: str | None = None
    trace_id: str | None = None


class PodEvent(StrictModel):
    """Kubernetes event relevant to triage (probe failures, OOMKills, ...)."""

    timestamp: Timestamp
    reason: str
    object_kind: str
    object_name: str
    message: str
    count: int = 1


class PodStatus(StrictModel):
    """Live pod/statefulset health snapshot."""

    service: str
    namespace: str
    pod: str
    phase: Literal["Running", "Waiting", "CrashLoopBackOff", "Terminated", "Pending"]
    ready: bool
    restart_count: int
    last_termination_reason: str | None = None
    node: str | None = None
    memory_limit_mib: int | None = None
    started_at: Timestamp | None = None


class ContainerRuntime(StrictModel):
    """What the workload actually runs on — feeds remediation context."""

    service: str
    namespace: str
    runtime: Literal["jvm", "go", "node", "python", "jvm_graal"]
    language_version: str
    heap_max: str | None = None
    deployment: str
    image_tag: str
    replicas: int
    memory_limit_mib: int
    cpu_request: str
    configmap: str | None = None
    helm_release: str | None = None


class MetricPoint(StrictModel):
    """One sampled series value."""

    timestamp: Timestamp
    value: float


class MetricSeries(StrictModel):
    """Named series with thresholds so agents can reason about breaches."""

    name: str
    unit: str
    service: str
    step_seconds: int = 60
    warning_threshold: float | None = None
    critical_threshold: float | None = None
    points: list[MetricPoint] = Field(default_factory=list)

    @property
    def peak(self) -> float | None:
        return max((p.value for p in self.points), default=None)

    @property
    def baseline(self) -> float | None:
        """Median of the first quarter of the window: a cheap 'before' value."""
        values = sorted(p.value for p in self.points)
        if not values:
            return None
        return values[len(values) // 4]

    def breaches(self, threshold: float | None, *, gte: bool = True) -> list[MetricPoint]:
        """Points above (or below, ``gte=False``) a threshold."""
        if threshold is None:
            return []
        return [p for p in self.points if (p.value >= threshold if gte else p.value <= threshold)]


class KafkaConsumerGroup(StrictModel):
    """Consumer-group lag snapshot for one topic."""

    group: str
    topic: str
    partition: int
    current_offset: int
    log_end_offset: int
    lag: int
    consumers: int
    assigned_partitions: int
    last_commit: Timestamp

    @property
    def lagged(self) -> bool:
        return self.lag > 0


class CommitRecord(StrictModel):
    """A commit/diff record from the deployment history."""

    sha: str
    author: str
    timestamp: Timestamp
    branch: str
    message: str
    files_changed: list[str] = Field(default_factory=list)
    additions: int = 0
    deletions: int = 0
    diff: str = ""
    deploy_id: str | None = None
    deploy_status: Literal["Succeeded", "Failed", "InProgress", "RolledBack", "Pending"] | None = None
    rollback_to: str | None = None
    tags: list[str] = Field(default_factory=list)

    @field_validator("sha")
    @classmethod
    def _short_sha(cls, value: str) -> str:
        return value.strip()[:12]


class IncidentManifest(StrictModel):
    """Scenario header the tools key off of."""

    incident_id: str
    title: str
    service: str
    namespace: str
    cluster: str
    region: str
    severity: Severity
    detected_at: Timestamp
    summary: str
    symptom: str
    on_call_team: str
    runbook: str


# --------------------------------------------------------------------------- # #
# Analyst findings — what each parallel agent writes to temp:* state
# --------------------------------------------------------------------------- # #
class ErrorSignature(StrictModel):
    """A recurring log pattern with its frequency and first sighting."""

    signature: str
    level: str
    count: int
    first_seen: Timestamp
    last_seen: Timestamp
    example_message: str
    pods: list[str] = Field(default_factory=list)


class LogFindings(StrictModel):
    """``log_analyst_agent`` deliverable, serialised into ``temp:log_findings``."""

    incident_id: str
    service: str
    analyst: str = "log_analyst_agent"
    window: str = ""
    error_signatures: list[ErrorSignature] = Field(default_factory=list)
    termination_reasons: list[str] = Field(default_factory=list)
    restart_counts: list[str] = Field(default_factory=list)
    key_timeline: list[str] = Field(default_factory=list)
    secrets_observed: bool = False
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    summary: str = ""

    @field_validator("incident_id")
    @classmethod
    def _incident(cls, value: str) -> str:
        return _check_incident(value)


class MetricAnomaly(StrictModel):
    """One metric that moved in a way worth reporting."""

    metric: str
    service: str
    baseline_value: float
    peak_value: float
    breach_at: Timestamp | None = None
    threshold: float | None = None
    unit: str = ""
    interpretation: str = ""


class MetricsFindings(StrictModel):
    """``metrics_analyst_agent`` deliverable."""

    incident_id: str
    service: str
    analyst: str = "metrics_analyst_agent"
    window: str = ""
    anomalies: list[MetricAnomaly] = Field(default_factory=list)
    consumer_groups: list[KafkaConsumerGroup] = Field(default_factory=list)
    saturation_notes: list[str] = Field(default_factory=list)
    first_anomaly_at: Timestamp | None = None
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    summary: str = ""

    @field_validator("incident_id")
    @classmethod
    def _incident(cls, value: str) -> str:
        return _check_incident(value)


class GitFindings(StrictModel):
    """``git_analyst_agent`` deliverable."""

    incident_id: str
    service: str
    analyst: str = "git_analyst_agent"
    commits_reviewed: int = 0
    suspect_commit_sha: str | None = None
    suspect_commit_reason: str | None = None
    deploy_alignment: list[str] = Field(default_factory=list)
    risky_files: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    summary: str = ""

    @field_validator("incident_id")
    @classmethod
    def _incident(cls, value: str) -> str:
        return _check_incident(value)


# --------------------------------------------------------------------------- # #
# Final RCA report (the synthesizer's structured output)
# --------------------------------------------------------------------------- # #
class CorrelatedEvidence(LlmModel):
    """One node in the correlated timeline that ties sources together."""

    timestamp: Timestamp = Field(description="ISO-8601 time of this evidence point.")
    source: str = Field(description="One of: log, metric, commit, config, action, guardrail.")
    reference: str = Field(description="Concrete pointer: pod name, metric name, commit sha.")
    observation: str = Field(description="What that source showed at that instant.")
    correlation: str = Field(
        default="sole source",
        description="How this observation links to the other sources (or 'sole source').",
    )


class RemediationStep(LlmModel):
    """A single recommended action. Nothing here is executed by the squad."""

    order: int = Field(description="1-based position in the plan.")
    action: str = Field(description="Imperative description of the change.")
    command: str = Field(default="", description="Exact command or diff, for the human operator.")
    risk: str = Field(default="low", description="One of: safe, low, medium, high, critical.")
    requires_human_approval: bool = Field(
        default=True, description="True unless the action is provably read-only."
    )
    owner: str = Field(default="on-call SRE", description="Team that should execute it.")
    expected_effect: str = Field(default="", description="What improves, and how fast.")
    verification: str = Field(default="", description="Signal that proves the step worked.")

    @field_validator("risk")
    @classmethod
    def _risk(cls, value: str) -> str:
        clean = value.strip().lower()
        allowed = set(re.split(r"[|,;/]", r"safe|low|medium|high|critical"))
        return clean if clean in allowed else "medium"

    @model_validator(mode="after")
    def _dangerous_needs_approval(self) -> Self:
        # Belt and braces: an unapproved high-risk step is a policy violation.
        if self.risk in ("high", "critical") and not self.requires_human_approval:
            self.requires_human_approval = True
        return self


class RcaReport(LlmModel):
    """Structured Root Cause Analysis produced by ``rca_synthesizer_agent``.

    Used directly as an ADK ``output_schema``, so the field set stays inside
    what Gemini's response-schema conversion accepts.
    """

    incident_id: str = Field(description="Incident identifier, e.g. INC-101.")
    severity: str = Field(default="P3", description="One of P1, P2, P3, P4.")
    service: str = Field(default="unknown", description="Primary affected service.")
    title: str = Field(default="", description="Short headline for the incident.")
    root_cause_hypothesis: str = Field(
        default="", description="One paragraph naming the mechanism, not just the symptom."
    )
    confidence_score: float = Field(
        default=0.5, ge=0.0, le=1.0, description="0.0-1.0 belief in the hypothesis."
    )
    symptom: str = Field(default="", description="What the alert actually fired on.")
    blast_radius: str = Field(default="", description="Users, topics or services affected.")
    correlated_evidence: list[CorrelatedEvidence] = Field(
        default_factory=list, description="Timeline linking log + metric + commit."
    )
    safe_remediation_steps: list[RemediationStep] = Field(
        default_factory=list, description="Ordered plan; approvals flagged."
    )
    human_approval_required: list[str] = Field(
        default_factory=list, description="Commands that MUST be run by a human."
    )
    actions_blocked_by_guardrail: list[str] = Field(
        default_factory=list,
        description="Destructive actions the guardrail refused, if any.",
    )
    ruled_out: list[str] = Field(
        default_factory=list, description="Plausible-but-rejected hypotheses, with reasons."
    )
    prevention_actions: list[str] = Field(
        default_factory=list, description="Follow-ups that stop a recurrence."
    )
    evidence_gaps: list[str] = Field(
        default_factory=list, description="What a responder should still pull."
    )
    summary: str = Field(default="", description="Three-sentence executive read-out.")

    @field_validator("incident_id")
    @classmethod
    def _incident(cls, value: str) -> str:
        return _check_incident(value)

    @field_validator("severity")
    @classmethod
    def _severity(cls, value: str) -> str:
        clean = value.strip().upper()
        return clean if clean in _SEVERITY_ORDER else "P3"

    @property
    def severity_rank(self) -> int:
        return _SEVERITY_ORDER.get(self.severity, 4)

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe dump (drops ``None`` for compactness in prompts/logs)."""
        return self.model_dump(mode="json", exclude_none=True)

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    def to_markdown(self) -> str:
        """Human-readable rendering used by the CLI and pasted into tickets."""
        lines: list[str] = [
            f"# {self.title or self.incident_id} — RCA",
            "",
            f"- **Incident:** `{self.incident_id}`  ",
            f"- **Severity:** {self.severity}  ",
            f"- **Service:** {self.service}  ",
            f"- **Confidence:** {self.confidence_score:.2f}",
            "",
            "## Root cause hypothesis",
            "",
            self.root_cause_hypothesis or "_not determined_",
            "",
            "## Correlated evidence",
            "",
        ]
        if self.correlated_evidence:
            lines.append("| Time | Source | Reference | Observation |")
            lines.append("| --- | --- | --- | --- |")
            lines.extend(
                f"| {e.timestamp} | {e.source} | `{e.reference}` | {e.observation} |"
                for e in self.correlated_evidence
            )
        else:
            lines.append("_No evidence chain produced._")
        lines.extend(["", "## Remediation plan", ""])
        for step in sorted(self.safe_remediation_steps, key=lambda s: s.order):
            approval = "human approval required" if step.requires_human_approval else "auto-safe"
            lines.append(
                f"{step.order}. **{step.action}** — risk `{step.risk}`, {approval}"
            )
            if step.command:
                lines.append(f"   ```\n   {step.command}\n   ```")
            if step.verification:
                lines.append(f"   - Verify: {step.verification}")
        if self.human_approval_required:
            lines.extend(["", "## Requires a human (guardrail-enforced)", ""])
            lines.extend(f"- `{cmd}`" for cmd in self.human_approval_required)
        if self.actions_blocked_by_guardrail:
            lines.extend(["", "## Blocked by guardrail during this run", ""])
            lines.extend(f"- {cmd}" for cmd in self.actions_blocked_by_guardrail)
        if self.ruled_out:
            lines.extend(["", "## Ruled out", ""])
            lines.extend(f"- {item}" for item in self.ruled_out)
        if self.prevention_actions:
            lines.extend(["", "## Prevention", ""])
            lines.extend(f"- {item}" for item in self.prevention_actions)
        if self.evidence_gaps:
            lines.extend(["", "## Evidence gaps", ""])
            lines.extend(f"- {item}" for item in self.evidence_gaps)
        if self.summary:
            lines.extend(["", "## Summary", "", self.summary])
        return "\n".join(lines).rstrip() + "\n"


def report_from_json(text: str) -> RcaReport:
    """Parse an ``RcaReport`` out of raw model text.

    Tolerates markdown fences and a sentence on either side of the JSON object,
    which is how LLMs behave even when told not to.
    """
    candidates: list[str] = [text.strip()]
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fenced:
        candidates.append(fenced.group(1))
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        candidates.append(text[start : end + 1])
    last_error: Exception | None = None
    for candidate in candidates:
        try:
            return RcaReport.model_validate_json(candidate)
        except Exception as exc:  # noqa: BLE001 - collected and re-raised below
            last_error = exc
    raise ValueError(f"no valid RcaReport JSON found in model output: {last_error}") from last_error


__all__ = [
    "ALL_FINDING_KEYS",
    "ContainerRuntime",
    "CorrelatedEvidence",
    "ErrorSignature",
    "GitFindings",
    "GuardrailVerdict",
    "IncidentManifest",
    "KafkaConsumerGroup",
    "LlmModel",
    "LogEntry",
    "LogFindings",
    "MetricAnomaly",
    "MetricPoint",
    "MetricSeries",
    "MetricsFindings",
    "PodEvent",
    "PodStatus",
    "RcaReport",
    "RemediationStep",
    "Severity",
    "StrictModel",
    "STATE_KEY_GIT_FINDINGS",
    "STATE_KEY_LOG_FINDINGS",
    "STATE_KEY_METRICS_FINDINGS",
    "STATE_KEY_RCA_REPORT",
    "TEMPLATE_GIT_FINDINGS",
    "TEMPLATE_LOG_FINDINGS",
    "TEMPLATE_METRICS_FINDINGS",
    "Timestamp",
    "ToolResult",
    "ToolStatus",
    "CommitRecord",
    "report_from_json",
]
