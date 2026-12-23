"""Kubernetes and application log tools used by ``log_analyst_agent``.

All read-only, all served from :mod:`sre_squad.mock_infra.scenarios`. Function
signatures stay in JSON-friendly primitives; optional multi-value filters are
comma-separated strings rather than ``list[str]`` because a model that emits
``levels="ERROR"`` for an array parameter produces a hard validation error,
whereas a string always parses.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any, Final

from sre_squad.mock_infra.scenarios import list_incidents as _all_manifests
from sre_squad.schemas import LogEntry, PodEvent
from sre_squad.tools._common import (
    coerce_timestamp,
    dump_model,
    empty_result,
    envelope,
    in_window,
    logger,
    resolve,
)

#: Levels at or above these are the ones that matter during triage.
_ERROR_LEVELS: Final[frozenset[str]] = frozenset({"ERROR", "FATAL"})
_MAX_LINES: Final[int] = 60


def _parse_levels(levels: str | None) -> frozenset[str] | None:
    if not levels or not levels.strip():
        return None
    wanted = {token.strip().upper() for token in levels.split(",") if token.strip()}
    return wanted or None


def _signature(line: LogEntry) -> str:
    """Collapse a log line into a repeatable fingerprint.

    Strips identifiers (pods, durations, counts, hex traces) so 400 near-identical
    lines group as one error signature instead of 400 findings.
    """
    text = line.message.split("\n", 1)[0]
    text = re.sub(r"\b\d+(\.\d+)?\b", "N", text)
    text = re.sub(r"\b[0-9a-f]{8}\b", "HASH", text, flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", text).strip()[:160]


def list_incidents() -> dict[str, Any]:
    """List every incident the platform knows about, with its service and severity.

    Call this first when the alert text does not contain an ``INC-###`` id.

    Returns:
        dict with ``incidents`` (manifest records) and a ``detail`` block that
        names the service alias each incident can be queried by.
    """
    manifests = _all_manifests()
    detail_lines = [
        f"- {m.incident_id} [{m.severity}] {m.service} — {m.title} ({m.symptom})" for m in manifests
    ]
    logger.info("listed %d incidents", len(manifests))
    return {
        "tool": "list_incidents",
        "status": "ok",
        "summary": f"{len(manifests)} incidents seeded",
        "detail": "\n".join(detail_lines),
        "incidents": [dump_model(manifest) for manifest in manifests],
    }


def get_incident_context(query: str) -> dict[str, Any]:
    """Fetch the incident header, runtime profile and pod inventory.

    Args:
        query: ``INC-###`` id, service name, or any known alias.

    Returns:
        dict with ``manifest``, ``runtime`` and ``pods`` records. ``runtime`` tells
        you what the workload runs on (JVM/Go/Node), which is what decides whether
        a heap ramp or a goroutine leak is even possible.
    """
    scenario = resolve(query)
    if scenario is None:
        return empty_result("get_incident_context", query)
    pods = [dump_model(pod) for pod in scenario.pods]
    crashing = [p["pod"] for p in pods if p.get("phase") == "CrashLoopBackOff"]
    summary = (
        f"{scenario.manifest.incident_id} / {scenario.service} in "
        f"{scenario.manifest.namespace}@{scenario.manifest.cluster}: "
        f"{len(pods)} pods, {len(crashing)} crash-looping"
    )
    detail = "\n".join(
        [
            f"Title:    {scenario.manifest.title}",
            f"Severity: {scenario.manifest.severity}",
            f"Alert:    {scenario.manifest.symptom}",
            f"Detected: {scenario.manifest.detected_at}",
            f"Summary:  {scenario.manifest.summary}",
            f"Runtime:  {scenario.runtime.runtime} {scenario.runtime.language_version}"
            + (f" heap={scenario.runtime.heap_max}" if scenario.runtime.heap_max else ""),
            f"Image:    {scenario.runtime.image_tag} (deployment {scenario.runtime.deployment})",
            f"Limits:   {scenario.runtime.memory_limit_mib}MiB, cpu {scenario.runtime.cpu_request}",
            f"Runbook:  {scenario.manifest.runbook} (owner {scenario.manifest.on_call_team})",
            "",
            "Pods:",
            *(
                f"  {p['pod']}: {p['phase']} ready={p['ready']} "
                f"restarts={p['restart_count']} last={p.get('last_termination_reason', '-')}"
                for p in pods
            ),
        ]
    )
    return envelope(
        "get_incident_context",
        scenario,
        "ok",
        summary,
        detail,
        manifest=dump_model(scenario.manifest),
        runtime=dump_model(scenario.runtime),
        pods=pods,
    )


def get_recent_logs(
    query: str,
    levels: str | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: int = _MAX_LINES,
) -> dict[str, Any]:
    """Pull application/pod log lines for an incident, newest last.

    Args:
        query: ``INC-###`` id, service name, or alias.
        levels: Comma-separated levels to keep, e.g. ``"ERROR,FATAL"``. All when unset.
        since: Window start; accepts ``"09:00"``, ``"2026-05-14"`` or a full ISO timestamp.
        until: Window end, same formats.
        limit: Maximum lines returned (default 60, hard cap 60).

    Returns:
        dict with ``logs`` (structured records incl. ``exception`` where present)
        and a ``detail`` rendering suitable for quoting in findings.
    """
    scenario = resolve(query)
    if scenario is None:
        return empty_result("get_recent_logs", query)
    low, high = coerce_timestamp(since, scenario), coerce_timestamp(until, scenario, end_of_day=True)
    wanted = _parse_levels(levels)

    selected = [
        line
        for line in scenario.logs
        if in_window(line.timestamp, low, high) and (wanted is None or line.level in wanted)
    ]
    total_matched = len(selected)
    capped = selected[: max(1, min(int(limit) if limit else _MAX_LINES, _MAX_LINES))]

    if not capped:
        available = ", ".join(sorted({line.level for line in scenario.logs}))
        return envelope(
            "get_recent_logs",
            scenario,
            "empty",
            f"no log lines matched levels={levels or 'ANY'} window={low or '-'}..{high or '-'}",
            f"Levels present in this incident: {available}. "
            "Retry without the levels filter or widen the window.",
        )

    detail = "\n".join(
        f"{line.timestamp} {line.level:<5} {line.pod} "
        f"{line.message}"
        + (f"\n        ! {line.exception}" if line.exception else "")
        for line in capped
    )
    fatal = sum(1 for line in capped if line.level in _ERROR_LEVELS)
    return envelope(
        "get_recent_logs",
        scenario,
        "ok",
        f"{len(capped)} of {total_matched} log lines returned ({fatal} at ERROR/FATAL)",
        detail,
        logs=[dump_model(line) for line in capped],
        truncated=total_matched > len(capped),
        filters={"levels": levels, "since": low, "until": high},
    )


def search_logs(query: str, pattern: str, max_results: int = 20) -> dict[str, Any]:
    """Regex-search log messages and exception text.

    Args:
        query: ``INC-###`` id, service name, or alias.
        pattern: Python regex, case-insensitive. Examples:
            ``"OOM|OutOfMemory|137"``, ``"lag\\s+\\d+"``, ``"timeout"``.
        max_results: Cap on returned matches.

    Returns:
        dict with matching ``logs`` and the ``pattern`` echoed back for citation.
    """
    scenario = resolve(query)
    if scenario is None:
        return empty_result("search_logs", query)
    try:
        rx = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        return envelope(
            "search_logs",
            scenario,
            "error",
            f"invalid regex {pattern!r}",
            f"regex error: {exc}. Use a simple alternation, e.g. \"OOM|OutOfMemory\".",
            reason=str(exc),
        )

    matches: list[LogEntry | PodEvent] = [
        line for line in scenario.logs if rx.search(f"{line.message} {line.exception or ''}")
    ]
    matches += [event for event in scenario.events if rx.search(event.message)]
    head = matches[: max(1, int(max_results) if max_results else 20)]
    if not head:
        return envelope(
            "search_logs",
            scenario,
            "empty",
            f"no log or event lines matched {pattern!r}",
            f"No hits for {pattern!r} in {len(scenario.logs)} log lines. "
            "Try get_recent_logs without a filter to see what is actually there.",
        )
    detail = "\n".join(
        f"{item.timestamp} {getattr(item, 'level', 'EVENT')} "
        f"{getattr(item, 'pod', None) or getattr(item, 'object_name', '?')} "
        f"{getattr(item, 'message', '')}"
        for item in head
    )
    return envelope(
        "search_logs",
        scenario,
        "ok",
        f"{len(head)} matches for {pattern!r}",
        detail,
        matches=[dump_model(item) for item in head],
        pattern=pattern,
    )


def get_pod_status(query: str) -> dict[str, Any]:
    """Current pod phases, readiness, restart counts and termination reasons.

    Args:
        query: ``INC-###`` id, service name, or alias.

    Returns:
        dict with ``pods`` and a ``detail`` table; ``termination_reasons`` lists the
        distinct reasons (``OOMKilled``, ``Error``, ...) for fast triage.
    """
    scenario = resolve(query)
    if scenario is None:
        return empty_result("get_pod_status", query)
    pods = [dump_model(pod) for pod in scenario.pods]
    reasons = sorted({p["last_termination_reason"] for p in pods if p.get("last_termination_reason")})
    detail = "\n".join(
        f"{p['pod']:<42} {p['phase']:<17} ready={str(p['ready']):<5} "
        f"restarts={p['restart_count']:<2} last_exit={p.get('last_termination_reason', '-'):<12} "
        f"limit={p.get('memory_limit_mib', '-')}MiB"
        for p in pods
    )
    return envelope(
        "get_pod_status",
        scenario,
        "ok",
        f"{len(pods)} pods; termination reasons: {', '.join(reasons) or 'none'}",
        detail,
        pods=pods,
        termination_reasons=reasons,
    )


def get_k8s_events(query: str, reason_filter: str | None = None) -> dict[str, Any]:
    """Kubernetes events (probes, OOM kills, rollouts, volume mounts).

    Args:
        query: ``INC-###`` id, service name, or alias.
        reason_filter: Only events whose ``reason`` contains this text, e.g. ``"OOM"``.

    Returns:
        dict with ``events`` ordered by time and a ``detail`` rendering.
    """
    scenario = resolve(query)
    if scenario is None:
        return empty_result("get_k8s_events", query)
    needle = (reason_filter or "").strip().lower()
    events = [
        event
        for event in scenario.events
        if not needle or needle in event.reason.lower() or needle in event.message.lower()
    ]
    if not events:
        return envelope(
            "get_k8s_events",
            scenario,
            "empty",
            f"no events matching {reason_filter!r}",
            f"Reasons present: {', '.join(sorted({e.reason for e in scenario.events}))}.",
        )
    detail = "\n".join(
        f"{event.timestamp} {event.reason:<14} {event.object_kind}/{event.object_name} "
        f"count={event.count} {event.message}"
        for event in events
    )
    return envelope(
        "get_k8s_events",
        scenario,
        "ok",
        f"{len(events)} events",
        detail,
        events=[dump_model(event) for event in events],
    )


def group_errors(query: str, top: int = 8) -> dict[str, Any]:
    """Cluster ERROR/FATAL log lines into signatures with first/last sighting.

    This is the deterministic version of "what is actually repeating", so the
    analyst spends its reasoning on correlation rather than counting.

    Args:
        query: ``INC-###`` id, service name, or alias.
        top: How many signatures to return, most frequent first.

    Returns:
        dict with ``signatures`` (incl. ``first_seen``, ``last_seen``, ``pods``) and a
        ``detail`` ranking. Timestamps here are the ones to correlate against metrics
        and commits.
    """
    scenario = resolve(query)
    if scenario is None:
        return empty_result("group_errors", query)

    grouped: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"count": 0, "first_seen": "", "last_seen": "", "pods": set(), "levels": set(), "example": ""}
    )
    for line in scenario.logs:
        if line.level not in _ERROR_LEVELS and line.level != "WARN":
            continue
        key = _signature(line)
        bucket = grouped[key]
        bucket["count"] += 1
        bucket["first_seen"] = min(bucket["first_seen"] or line.timestamp, line.timestamp)
        bucket["last_seen"] = max(bucket["last_seen"], line.timestamp)
        bucket["pods"].add(line.pod)
        bucket["levels"].add(line.level)
        bucket["example"] = bucket["example"] or line.message
        if line.exception and not bucket.get("example_exception"):
            bucket["example_exception"] = line.exception

    if not grouped:
        return envelope(
            "group_errors", scenario, "empty", "no WARN/ERROR/FATAL lines", "This incident has no error-level logs."
        )
    ranked = sorted(grouped.items(), key=lambda kv: (-kv[1]["count"], kv[1]["first_seen"]))[: max(
        1, int(top) if top else 8
    )]
    signatures = [
        {
            "signature": key,
            "count": data["count"],
            "levels": sorted(data["levels"]),
            "first_seen": data["first_seen"],
            "last_seen": data["last_seen"],
            "pods": sorted(data["pods"]),
            "example_message": data["example"],
            "example_exception": data.get("example_exception", ""),
        }
        for key, data in ranked
    ]
    detail = "\n".join(
        f"{sig['count']:>3}x  [{','.join(sig['levels'])}]  "
        f"{sig['first_seen']} -> {sig['last_seen']}  {sig['signature']}"
        for sig in signatures
    )
    counts = Counter(sig["levels"][0] for sig in signatures)
    return envelope(
        "group_errors",
        scenario,
        "ok",
        f"top {len(signatures)} signatures ({', '.join(f'{v} {k}' for k, v in counts.items())})",
        detail,
        signatures=signatures,
    )


__all__ = [
    "get_incident_context",
    "get_k8s_events",
    "get_pod_status",
    "get_recent_logs",
    "group_errors",
    "list_incidents",
    "search_logs",
]
