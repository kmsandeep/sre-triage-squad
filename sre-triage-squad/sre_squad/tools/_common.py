"""Shared plumbing for the tool layer.

Every tool in this package follows the same contract:

* plain Python function, JSON-serializable parameters only (``str`` / ``int`` /
  ``bool`` / ``None``), so ADK derives a valid ``FunctionDeclaration``;
* returns :class:`dict` (never a pydantic model) so ADK can serialise it;
* first argument is always ``query`` — an incident id, service name or loose
  alias — because a model that has to remember two identifiers gets them wrong;
* never raises for a bad identifier. It returns ``status="empty"`` plus the list
  of known incidents, which lets the agent recover instead of hallucinating;
* secrets inside fixture data are redacted *at ingest*, not only at egress.
"""

from __future__ import annotations

import logging
import re
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from typing import Any, Final

from pydantic import BaseModel, ValidationError

from sre_squad.callbacks.guardrails import redact_text
from sre_squad.mock_infra.scenarios import (
    SCENARIOS,
    IncidentScenario,
    get_scenario,
    list_incidents,
    resolve_incident_id,
)
from sre_squad.schemas import ToolResult, ToolStatus, RcaReport, RemediationStep, ContainerRuntime

logger: Final[logging.Logger] = logging.getLogger("sre_squad.tools")

_MAX_POINTS: Final[int] = 240
_TIME_ONLY = re.compile(r"^(\d{1,2}):(\d{2})(?::(\d{2}))?$")
_DATE_ONLY = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def resolve(query: str | None) -> IncidentScenario | None:
    """Look a scenario up from any identifier the model might produce."""
    return get_scenario(query)


def empty_result(tool: str, query: str | None, *, hint: str = "") -> dict[str, Any]:
    """Standard 'I could not find that' payload, with recovery instructions."""
    known = ", ".join(sorted(SCENARIOS))
    services = ", ".join(scenario.service for scenario in SCENARIOS.values())
    summary = f"no incident matched {query!r}."
    detail = (
        f"{summary}\nKnown incidents: {known}.\nKnown services: {services}.\n"
        "Call list_incidents() to see every seeded incident."
    )
    if hint:
        detail += f"\nHint: {hint}"
    return ToolResult(tool=tool, status="empty", summary=summary, detail=detail).model_dump(
        exclude_none=True
    )


def envelope(
    tool: str,
    scenario: IncidentScenario,
    status: ToolStatus,
    summary: str,
    detail: str,
    **extra: Any,
) -> dict[str, Any]:
    """Build a redacted, JSON-safe tool result.

    Redaction happens here so a credential in a log line or diff never reaches
    the model, the session history, or a subsequent request — the
    ``redact_secrets_callback`` on model output is the second layer, not the
    first.
    """
    clean_detail, findings = redact_text(detail)
    if findings:
        logger.info(
            "redacted %d secret(s) at ingest tool=%s incident=%s patterns=%s",
            len(findings),
            tool,
            scenario.incident_id,
            sorted(set(findings)),
        )
    payload: dict[str, Any] = ToolResult(
        tool=tool,
        status=status,
        incident_id=scenario.incident_id,
        service=scenario.service,
        summary=summary,
        detail=clean_detail,
    ).model_dump(exclude_none=True)
    if findings:
        payload["secrets_redacted"] = len(findings)
    payload.update(extra)
    return redact_dict(payload)


def redact_dict(payload: dict[str, Any]) -> dict[str, Any]:
    """Walk a structured payload and redact every string leaf.

    Applied to ``extra`` fields too, because the interesting secrets in these
    fixtures live inside structured records (exception strings, diffs, DSNs).
    """
    findings: list[str] = []

    def walk(value: Any) -> Any:
        if isinstance(value, str):
            clean, hits = redact_text(value)
            findings.extend(hits)
            return clean
        if isinstance(value, list):
            return [walk(item) for item in value]
        if isinstance(value, tuple):
            return [walk(item) for item in value]
        if isinstance(value, dict):
            return {key: walk(item) for key, item in value.items()}
        return value

    result = walk(payload)
    if findings:
        result["secrets_redacted"] = int(result.get("secrets_redacted", 0)) + len(findings)
    return result


def dump_model(model: Any) -> dict[str, Any]:
    """Pydantic model -> plain JSON-safe dict.

    ``exclude_none`` keeps tool payloads tight (token bill), and the dataclass
    branch exists because ``__slots__`` classes have no ``__dict__`` for
    ``vars()`` to read.
    """
    if isinstance(model, BaseModel):
        return model.model_dump(mode="json", exclude_none=True)
    if is_dataclass(model) and not isinstance(model, type):
        raw = asdict(model)
        return {key: value for key, value in raw.items() if value is not None}
    if isinstance(model, dict):
        return dict(model)
    raise TypeError(f"cannot serialise {type(model).__name__} as a tool record")


def validate_into(model: type[Any], payload: dict[str, Any]) -> Any:
    """Coerce a dict into a pydantic model, dropping offending keys on failure.

    Fixtures are authored by hand; a typo should degrade one field, not make an
    entire tool unusable during a live demo.
    """
    try:
        return model.model_validate(payload)
    except ValidationError as exc:  # pragma: no cover - guards fixture edits
        logger.warning("fixture failed %s validation: %s", model.__name__, exc, exc_info=True)
        return payload


def scenario_date(scenario: IncidentScenario) -> str:
    """The single UTC date every fixture timestamp shares."""
    return scenario.manifest.detected_at[:10]


def coerce_timestamp(
    raw: str | None, scenario: IncidentScenario, *, end_of_day: bool = False
) -> str | None:
    """Normalise a user-supplied time into a comparable ``YYYY-MM-DDTHH:MM:SSZ``.

    Accepts a full ISO-8601 timestamp, a bare date, or a bare ``HH:MM[:SS]``
    (placed on the incident's own day). Bare clock times are what a human types
    into ``adk web``, so the demo stays frictionless.

    Returns ``None`` when the value cannot be understood.
    """
    if raw is None or not raw.strip():
        return None
    value = raw.strip()
    if _TIME_ONLY.match(value):
        parts = [int(p or 0) for p in _TIME_ONLY.match(value).groups()]  # type: ignore[union-attr]
        while len(parts) < 3:
            parts.append(59 if end_of_day else 0)
        return f"{scenario_date(scenario)}T{parts[0]:02d}:{parts[1]:02d}:{parts[2]:02d}Z"
    if _DATE_ONLY.match(value):
        return f"{value}T{'23:59:59' if end_of_day else '00:00:00'}Z"
    normalised = value.replace(" ", "T")
    if normalised.endswith("Z") or re.search(r"[+-]\d{2}:?\d{2}$", normalised):
        stamp = normalised[:-1] if normalised.endswith("Z") else re.split(r"[+-]\d{2}:?\d{2}$", normalised)[0]
    else:
        stamp = normalised
        if len(stamp) == 16:  # 2026-05-14T09:00
            stamp += ":00"
        stamp += "Z"
    try:
        parsed = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        try:
            parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00")).replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            logger.debug("unparseable timestamp %r", raw)
            return None
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")


def in_window(stamp: str, since: str | None, until: str | None) -> bool:
    """Inclusive window test. Valid because every stamp is fixed-width UTC."""
    if since is not None and stamp < since:
        return False
    return not (until is not None and stamp > until)


def clip_points(points: list[dict[str, Any]], limit: int = _MAX_POINTS) -> list[dict[str, Any]]:
    """Keep the window bounded, always preserving the final sample."""
    if len(points) <= limit:
        return points
    head = points[: limit - 1]
    return [*head, points[-1]]


def fmt_float(value: float) -> str:
    """Compact, human-oriented number formatting for the detail strings."""
    if abs(value) >= 1000:
        return f"{value:,.0f}"
    if abs(value) >= 10:
        return f"{value:.1f}"
    return f"{value:.3f}".rstrip("0").rstrip(".")


__all__ = [
    "clip_points",
    "coerce_timestamp",
    "dump_model",
    "empty_result",
    "envelope",
    "fmt_float",
    "get_scenario",
    "in_window",
    "list_incidents",
    "logger",
    "redact_dict",
    "resolve",
    "resolve_incident_id",
    "scenario_date",
    "validate_into",
]
