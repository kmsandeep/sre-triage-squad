"""Prometheus-style metrics and Kafka lag tools used by ``metrics_analyst_agent``.

The interesting part is ``detect_anomalies``: the mock series carry authored
``warning_threshold`` / ``critical_threshold`` values, so the tool can report the
baseline, the peak and — crucially — the timestamp of the *first* breach. That
timestamp is what makes cross-source correlation with commits possible.
"""

from __future__ import annotations

from typing import Any, Final

from sre_squad.schemas import MetricSeries
from sre_squad.tools._common import (
    clip_points,
    coerce_timestamp,
    dump_model,
    empty_result,
    envelope,
    fmt_float,
    in_window,
    resolve,
)

_MAX_SERIES: Final[int] = 100


def _series_with_window(series: MetricSeries, low: str | None, high: str | None) -> MetricSeries:
    """Return a copy of ``series`` restricted to a time window."""
    points = [p for p in series.points if in_window(p.timestamp, low, high)]
    return series.model_copy(update={"points": points})


def list_metrics(query: str) -> dict[str, Any]:
    """Names, units and thresholds of every series available for an incident.

    Args:
        query: ``INC-###`` id, service name, or alias.

    Returns:
        dict with ``metrics`` records (``name``, ``unit``, ``service``, thresholds,
        ``samples``). Call this before ``query_metric`` so you ask for names that exist.
    """
    scenario = resolve(query)
    if scenario is None:
        return empty_result("list_metrics", query)
    records = [
        {
            "name": series.name,
            "unit": series.unit,
            "service": series.service,
            "step_seconds": series.step_seconds,
            "samples": len(series.points),
            "warning_threshold": series.warning_threshold,
            "critical_threshold": series.critical_threshold,
            "window": f"{series.points[0].timestamp} .. {series.points[-1].timestamp}"
            if series.points
            else "empty",
        }
        for series in scenario.metrics
    ]
    detail = "\n".join(
        f"- {r['name']} ({r['unit']}) host={r['service']} samples={r['samples']} "
        f"warn={r['warning_threshold'] if r['warning_threshold'] is not None else '-'} "
        f"crit={r['critical_threshold'] if r['critical_threshold'] is not None else '-'}"
        for r in records
    )
    return envelope(
        "list_metrics", scenario, "ok", f"{len(records)} series for {scenario.service}", detail, metrics=records
    )


def query_metric(
    query: str,
    metric_name: str,
    start_time: str | None = None,
    end_time: str | None = None,
    max_points: int = 40,
) -> dict[str, Any]:
    """Read one time series, summarised, with min/max/first/last.

    Args:
        query: ``INC-###`` id, service name, or alias.
        metric_name: Exact series name from ``list_metrics``; a case-insensitive
            substring match is accepted when the exact name is not found.
        start_time: Window start; ``"09:00"``, a date, or an ISO timestamp.
        end_time: Window end, same formats.
        max_points: How many samples to return (default 40). The peak sample is
            always retained regardless of this cap.

    Returns:
        dict with ``series`` (points), ``stats`` (``baseline``, ``peak``, ``last``,
        ``breaches``) and a sparkline-ish ``detail``.
    """
    scenario = resolve(query)
    if scenario is None:
        return empty_result("query_metric", query)

    needle = metric_name.strip().lower()
    series = next((s for s in scenario.metrics if s.name.lower() == needle), None)
    if series is None:
        series = next((s for s in scenario.metrics if needle in s.name.lower()), None)
    if series is None:
        available = ", ".join(s.name for s in scenario.metrics)
        return envelope(
            "query_metric",
            scenario,
            "empty",
            f"series {metric_name!r} not found",
            f"Available series for {scenario.service}: {available}. Call list_metrics() for thresholds.",
        )

    low, high = coerce_timestamp(start_time, scenario), coerce_timestamp(end_time, scenario, end_of_day=True)
    scoped = _series_with_window(series, low, high)
    points = scoped.points
    if not points:
        return envelope(
            "query_metric",
            scenario,
            "empty",
            f"{series.name} has no samples in {low or '-'}..{high or '-'}",
            f"Series window is {series.points[0].timestamp} .. {series.points[-1].timestamp}.",
        )

    values = [p.value for p in points]
    peak_point = max(points, key=lambda p: p.value)
    baseline = sorted(values)[max(0, len(values) // 4)]
    breach_at = scoped.breaches(scoped.critical_threshold) or scoped.breaches(scoped.warning_threshold)
    kept = [p for p in clip_points([dump_model(p) for p in points], max(2, int(max_points) if max_points else 40))]
    # Never lose the peak — it is usually the number the report quotes.
    if all(k["timestamp"] != peak_point.timestamp for k in kept):
        kept.append(dump_model(peak_point))
        kept.sort(key=lambda p: p["timestamp"])

    detail = "\n".join(
        [
            f"{series.name} [{series.unit}] over {points[0].timestamp} .. {points[-1].timestamp}",
            f"  baseline={fmt_float(baseline)}  peak={fmt_float(peak_point.value)} @ {peak_point.timestamp}"
            f"  last={fmt_float(values[-1])}",
            f"  threshold: warn={scoped.warning_threshold if scoped.warning_threshold is not None else '-'} "
            f"crit={scoped.critical_threshold if scoped.critical_threshold is not None else '-'} "
            f"-> {'BREACHED ' + breach_at[0].timestamp if breach_at else 'not breached'}",
            "  samples:",
            *(f"    {p['timestamp']}  {fmt_float(float(p['value']))}" for p in kept),
        ]
    )
    return envelope(
        "query_metric",
        scenario,
        "ok",
        f"{series.name}: baseline {fmt_float(baseline)} -> peak {fmt_float(peak_point.value)} "
        f"at {peak_point.timestamp}",
        detail,
        series={
            "name": series.name,
            "unit": series.unit,
            "service": series.service,
            "points": kept,
        },
        stats={
            "baseline": round(baseline, 4),
            "peak": round(peak_point.value, 4),
            "peak_at": peak_point.timestamp,
            "last": round(values[-1], 4),
            "samples": len(points),
            "first_breach_at": breach_at[0].timestamp if breach_at else None,
        },
    )


def get_kafka_consumer_lag(query: str, topic: str | None = None) -> dict[str, Any]:
    """Consumer-group lag per partition, plus who else consumes the topic.

    Args:
        query: ``INC-###`` id, service name, or alias.
        topic: Restrict to one topic, e.g. ``"vehicle-events"``. All when unset.

    Returns:
        dict with ``consumer_groups``, ``total_lag`` and ``worst_partition``. A lag
        number with a *healthy* group on the same topic means the broker is fine and
        the fault is in this consumer's path.
    """
    scenario = resolve(query)
    if scenario is None:
        return empty_result("get_kafka_consumer_lag", query)
    groups = scenario.consumer_groups
    needle = (topic or "").strip().lower()
    if needle:
        groups = [g for g in groups if g.topic.lower() == needle or needle in g.topic.lower()]
    if not groups:
        topics = ", ".join(sorted({g.topic for g in scenario.consumer_groups})) or "none seeded"
        return envelope(
            "get_kafka_consumer_lag",
            scenario,
            "empty",
            f"no consumer groups for topic {topic!r}",
            f"Topics with lag data: {topics}.",
        )
    records = [dump_model(g) for g in groups]
    total = sum(g.lag for g in groups)
    worst = max(groups, key=lambda g: g.lag)
    detail = "\n".join(
        [
            f"topic partitions/groups for {scenario.service}:",
            *(
                f"  group={g.group:<20} topic={g.topic:<16} p{g.partition} "
                f"lag={g.lag:>9,}  log_end={g.log_end_offset:,} committed={g.current_offset:,} "
                f"consumers={g.consumers} last_commit={g.last_commit}"
                for g in groups
            ),
            "",
            f"total lag {total:,} messages; worst partition p{worst.partition} at {worst.lag:,}",
        ]
    )
    return envelope(
        "get_kafka_consumer_lag",
        scenario,
        "ok",
        f"{len(groups)} group/partition rows, total lag {total:,}",
        detail,
        consumer_groups=records,
        total_lag=total,
        worst_partition={
            "group": worst.group,
            "topic": worst.topic,
            "partition": worst.partition,
            "lag": worst.lag,
            "last_commit": worst.last_commit,
        },
    )


def detect_anomalies(query: str) -> dict[str, Any]:
    """Every series that crossed a threshold, with the first breach timestamp.

    Args:
        query: ``INC-###`` id, service name, or alias.

    Returns:
        dict with ``anomalies`` sorted by earliest breach (``metric``, ``baseline``,
        ``peak``, ``breach_at``, ``threshold``, ``interpretation``) and ``flat_series``
        listing what stayed normal — negative evidence matters just as much.
    """
    scenario = resolve(query)
    if scenario is None:
        return empty_result("detect_anomalies", query)

    anomalies: list[dict[str, Any]] = []
    flat: list[dict[str, Any]] = []
    for series in scenario.metrics:
        if not series.points:
            continue
        threshold = series.critical_threshold if series.critical_threshold is not None else series.warning_threshold
        values = [p.value for p in series.points]
        baseline = sorted(values)[max(0, len(values) // 4)]
        peak_point = max(series.points, key=lambda p: p.value)
        breached = series.breaches(threshold) if threshold is not None else []
        if not breached:
            flat.append(
                {
                    "metric": series.name,
                    "unit": series.unit,
                    "baseline": round(baseline, 4),
                    "peak": round(peak_point.value, 4),
                    "threshold": threshold,
                }
            )
            continue
        anomalies.append(
            {
                "metric": series.name,
                "unit": series.unit,
                "service": series.service,
                "baseline": round(baseline, 4),
                "peak": round(peak_point.value, 4),
                "threshold": threshold,
                "breach_at": breached[0].timestamp,
                "breached_samples": len(breached),
                "interpretation": _interpret(series.name, baseline, peak_point.value, series.unit),
            }
        )

    anomalies.sort(key=lambda a: a["breach_at"])
    if not anomalies:
        return envelope(
            "detect_anomalies",
            scenario,
            "empty",
            "no series crossed its authored threshold",
            "Nothing anomalous. Check log_tools and git_tools: the incident may be "
            "config-only, or the alert may have fired on a threshold this data does not model.",
            flat_series=flat,
        )
    detail = "\n".join(
        [
            f"first breach at {anomalies[0]['breach_at']} — {anomalies[0]['metric']}",
            "",
            *(
                f"{a['breach_at']}  {a['metric']:<52} "
                f"{fmt_float(a['baseline'])} -> {fmt_float(a['peak'])} {a['unit']} "
                f"(threshold {fmt_float(float(a['threshold'])) if a['threshold'] is not None else '-'})"
                for a in anomalies
            ),
            "",
            "flat (rules these out):",
            *(f"  - {f['metric']} held ~{fmt_float(f['peak'])} {f['unit']}" for f in flat),
        ]
    )
    return envelope(
        "detect_anomalies",
        scenario,
        "ok",
        f"{len(anomalies)} series breached; first at {anomalies[0]['breach_at']}",
        detail,
        anomalies=anomalies,
        flat_series=flat,
        first_anomaly_at=anomalies[0]["breach_at"],
    )


def compare_periods(query: str, metric_name: str) -> dict[str, Any]:
    """Before/after split of one series around the incident's detected_at.

    Args:
        query: ``INC-###`` id, service name, or alias.
        metric_name: Exact or substring series name.

    Returns:
        dict with ``before``/``after`` means and a ``delta_pct``. Answers "did this
        actually change, or has it always been like that?"
    """
    scenario = resolve(query)
    if scenario is None:
        return empty_result("compare_periods", query)
    needle = metric_name.strip().lower()
    series = next((s for s in scenario.metrics if s.name.lower() == needle), None) or next(
        (s for s in scenario.metrics if needle in s.name.lower()), None
    )
    if series is None:
        return envelope(
            "compare_periods",
            scenario,
            "empty",
            f"series {metric_name!r} not found",
            f"Available: {', '.join(s.name for s in scenario.metrics)}",
        )
    pivot = scenario.manifest.detected_at
    before = [p.value for p in series.points if p.timestamp < pivot]
    after = [p.value for p in series.points if p.timestamp >= pivot]
    if not before or not after:
        return envelope(
            "compare_periods",
            scenario,
            "empty",
            f"{series.name} has samples on only one side of {pivot}",
            "Use query_metric with an explicit window instead.",
        )
    mean_before = sum(before) / len(before)
    mean_after = sum(after) / len(after)
    delta_pct = ((mean_after - mean_before) / mean_before * 100.0) if mean_before else float("inf")
    return envelope(
        "compare_periods",
        scenario,
        "ok",
        f"{series.name}: {fmt_float(mean_before)} -> {fmt_float(mean_after)} {series.unit} "
        f"({delta_pct:+.0f}% around detection)",
        f"{series.name} [{series.unit}] pivot={pivot}\n"
        f"  before: n={len(before)} mean={fmt_float(mean_before)} max={fmt_float(max(before))}\n"
        f"  after:  n={len(after)} mean={fmt_float(mean_after)} max={fmt_float(max(after))}\n"
        f"  change: {delta_pct:+.1f}%",
        stats={
            "metric": series.name,
            "unit": series.unit,
            "pivot": pivot,
            "before_mean": round(mean_before, 4),
            "after_mean": round(mean_after, 4),
            "delta_pct": None if delta_pct == float("inf") else round(delta_pct, 1),
        },
    )


def _interpret(name: str, baseline: float, peak: float, unit: str) -> str:
    """Short mechanism hint attached to an anomaly, keyed off the metric name."""
    lowered = name.lower()
    growth = f"{peak / baseline:.1f}x baseline" if baseline else "from ~0"
    table: tuple[tuple[str, str], ...] = (
        ("working_set", f"container memory climbing to {fmt_float(peak)}{unit} ({growth}) — leak or unbounded growth, not load"),
        ("restarts", "pods are dying and being recreated; pair with termination reasons (OOMKilled vs Error)"),
        ("gc_pause", "GC pauses grew with occupancy — heap exhaustion is upstream of the latency"),
        ("heap", f"heap pressure at {fmt_float(peak)}{unit} ({growth}) — allocation outliving the collection cycle"),
        ("lag", f"consumer falling behind to {fmt_float(peak)}{unit} — the pipeline is slower than the producer"),
        ("timeout", "connection acquisition timeouts — a pool ceiling, not a host limit"),
        ("5xx", f"server errors at {fmt_float(peak)}{unit} ({growth}) — something upstream is failing"),
        ("latency", f"tail latency at {fmt_float(peak)}{unit} ({growth}) — queueing or a slow dependency"),
        ("locks", "row/table lock contention — a long-running DDL or transaction"),
        ("activity", f"active connections pinned near the ceiling at {fmt_float(peak)}{unit} — pool exhaustion"),
        ("retry", "replay amplification: retries are being counted as fresh work"),
        ("cpu", f"cpu saturation at {fmt_float(peak)}{unit} — throttle or genuine compute-bound load"),
    )
    for token, note in table:
        if token in lowered:
            return note
    return f"rose from {fmt_float(baseline)} to {fmt_float(peak)} {unit} ({growth})"


__all__ = [
    "compare_periods",
    "detect_anomalies",
    "get_kafka_consumer_lag",
    "list_metrics",
    "query_metric",
]
