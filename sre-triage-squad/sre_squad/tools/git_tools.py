"""Recent-commit and diff tools used by ``git_analyst_agent``.

The correlation trick these tools exist to support: a deployment commit's
timestamp is the *strongest* prior in incident triage. ``align_with_incident``
sorts commits by how close they landed to the first anomaly, which turns "was it
a deploy?" from a guess into arithmetic.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Final

from sre_squad.tools._common import (
    dump_model,
    empty_result,
    envelope,
    logger,
    resolve,
)

_FMT: Final[str] = "%Y-%m-%dT%H:%M:%SZ"


def _epoch(stamp: str) -> float:
    """Seconds since epoch for a fixture timestamp (defensive on junk)."""
    try:
        return datetime.strptime(stamp, _FMT).replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        logger.debug("unparseable fixture timestamp %r", stamp)
        return 0.0


def list_recent_commits(query: str, limit: int = 10) -> dict[str, Any]:
    """Most recent commits and deploys touching a service, newest first.

    Args:
        query: ``INC-###`` id, service name, or alias.
        limit: How many records to return (default 10).

    Returns:
        dict with ``commits`` (``sha``, ``author``, ``timestamp``, ``message``,
        ``tags``, ``deploy_id``/``deploy_status`` when present) and a ``detail`` list.
    """
    scenario = resolve(query)
    if scenario is None:
        return empty_result("list_recent_commits", query)
    commits = sorted(scenario.commits, key=lambda c: c.timestamp, reverse=True)
    head = commits[: max(1, int(limit) if limit else 10)]
    detail = "\n".join(
        f"{c.timestamp}  {c.sha}  {c.branch:<20} {c.author:<28} {c.message}"
        + (f"   [deploy {c.deploy_id}: {c.deploy_status}]" if c.deploy_id else "")
        + (f"   tags={','.join(c.tags)}" if c.tags else "")
        for c in head
    )
    return envelope(
        "list_recent_commits",
        scenario,
        "ok",
        f"{len(head)} of {len(commits)} commits for {scenario.service}",
        detail,
        commits=[dump_model(c) for c in head],
    )


def get_commit_diff(query: str, sha: str) -> dict[str, Any]:
    """Full diff of one commit.

    Args:
        query: ``INC-###`` id, service name, or alias.
        sha: Any unique prefix of the commit hash (``7c4a1e9`` works).

    Returns:
        dict with ``commit`` and its ``diff``. ``status="empty"`` plus the valid shas
        is returned for an unknown hash so the agent can retry rather than invent one.
    """
    scenario = resolve(query)
    if scenario is None:
        return empty_result("get_commit_diff", query)
    needle = sha.strip().lower()
    commit = next(
        (c for c in scenario.commits if c.sha.lower() == needle or c.sha.lower().startswith(needle)),
        None,
    )
    if commit is None:
        return envelope(
            "get_commit_diff",
            scenario,
            "empty",
            f"commit {sha!r} not in this incident's history",
            "Known commits: "
            + ", ".join(f"{c.sha} ({c.message[:40]})" for c in scenario.commits)
            + ". Call list_recent_commits() for the full log.",
        )
    if not commit.diff:
        summary = f"{commit.sha} touched {len(commit.files_changed)} file(s) (no diff recorded)"
    else:
        summary = f"{commit.sha} +{commit.additions}/-{commit.deletions} in {', '.join(commit.files_changed)}"
    detail = "\n".join(
        [
            f"commit {commit.sha}  ({commit.branch})  {commit.author}",
            f"date:    {commit.timestamp}",
            f"message: {commit.message}",
            f"files:   {', '.join(commit.files_changed) or '-'}  +{commit.additions}/-{commit.deletions}",
            f"tags:    {', '.join(commit.tags) or '-'}",
            "",
            commit.diff or "(no diff body recorded)",
        ]
    )
    return envelope(
        "get_commit_diff",
        scenario,
        "ok",
        summary,
        detail,
        commit=dump_model(commit),
    )


def get_deployments(query: str) -> dict[str, Any]:
    """Deploys/rollouts around the incident, with their status.

    Args:
        query: ``INC-###`` id, service name, or alias.

    Returns:
        dict with ``deployments`` and a ``detail`` timeline. A deploy that
        ``Succeeded`` is exactly what a bad config looks like from the pipeline's side.
    """
    scenario = resolve(query)
    if scenario is None:
        return empty_result("get_deployments", query)
    deploys = [c for c in scenario.commits if c.deploy_id]
    if not deploys:
        return envelope(
            "get_deployments",
            scenario,
            "empty",
            f"no deployment records for {scenario.service}",
            "This incident has no deploy tied to it; check config commits via list_recent_commits().",
        )
    ordered = sorted(deploys, key=lambda c: c.timestamp)
    rows = [dump_model(c) for c in ordered]
    body = "\n".join(
        [
            f"deploy timeline for {scenario.service} (detected {scenario.manifest.detected_at}):",
            *(
                f"  {c.timestamp}  {c.deploy_id}  {c.deploy_status}  {c.sha}  "
                f"image/message: {c.message}"
                + (f"  rollback_to={c.rollback_to}" if c.rollback_to else "")
                for c in ordered
            ),
        ]
    )
    return envelope(
        "get_deployments",
        scenario,
        "ok",
        f"{len(rows)} deploy records; latest {ordered[-1].deploy_id} {ordered[-1].deploy_status}",
        body,
        deployments=rows,
    )


def align_with_incident(query: str, reference_time: str | None = None) -> dict[str, Any]:
    """Rank commits by temporal proximity to the incident's first anomaly.

    Args:
        query: ``INC-###`` id, service name, or alias.
        reference_time: Timestamp to align against (from
            ``metrics_tools.detect_anomalies`` -> ``first_anomaly_at``). Defaults to
            the alert's ``detected_at``.

    Returns:
        dict with ``alignments`` — each commit plus ``delta_minutes`` and a ``verdict``
        of ``before_onset`` (could have caused it), ``after_onset`` (a response, not a
        cause) or ``stale`` (>6h earlier). This is the arithmetic behind "was it the deploy?".
    """
    scenario = resolve(query)
    if scenario is None:
        return empty_result("align_with_incident", query)
    pivot = reference_time or scenario.manifest.detected_at
    pivot_epoch = _epoch(pivot)
    rows: list[dict[str, Any]] = []
    for commit in scenario.commits:
        delta_seconds = pivot_epoch - _epoch(commit.timestamp)
        delta_minutes = round(delta_seconds / 60.0, 1)
        if delta_minutes < 0:
            verdict = "after_onset"
        elif delta_minutes <= 180:
            verdict = "before_onset"
        else:
            verdict = "stale"
        rows.append(
            {
                "sha": commit.sha,
                "timestamp": commit.timestamp,
                "message": commit.message,
                "author": commit.author,
                "delta_minutes": delta_minutes,
                "verdict": verdict,
                "tags": commit.tags,
                "files_changed": commit.files_changed,
            }
        )
    # Most plausible causes: candidates first, then nearest in time.
    order = {"before_onset": 0, "stale": 1, "after_onset": 2}
    rows.sort(key=lambda r: (order[r["verdict"]], abs(r["delta_minutes"])))
    candidates = [r for r in rows if r["verdict"] == "before_onset"]
    detail = "\n".join(
        [
            f"pivot = {pivot} ({'reference_time' if reference_time else 'detected_at'})",
            "",
            *(
                f"  {r['verdict']:<13} {r['delta_minutes']:>8.1f}m  {r['sha']}  "
                f"{r['timestamp']}  {r['message'][:64]}"
                for r in rows
            ),
            "",
            f"{len(candidates)} commit(s) landed before onset and could be causal"
            + (f": {', '.join(r['sha'] for r in candidates)}" if candidates else ""),
        ]
    )
    return envelope(
        "align_with_incident",
        scenario,
        "ok",
        f"{len(candidates)} of {len(rows)} commits precede onset",
        detail,
        alignments=rows,
        candidates=[r["sha"] for r in candidates],
        pivot=pivot,
    )


def blame_file(query: str, path: str) -> dict[str, Any]:
    """Which commits most recently touched a file.

    Args:
        query: ``INC-###`` id, service name, or alias.
        path: File path or a substring of it, e.g. ``"FxRateCache.java"``.

    Returns:
        dict with ``touches`` (commits ordered newest-first that changed that path).
    """
    scenario = resolve(query)
    if scenario is None:
        return empty_result("blame_file", query)
    needle = path.strip().lower()
    hits = [
        c for c in scenario.commits if any(needle in changed.lower() for changed in c.files_changed)
    ]
    if not hits:
        seen = sorted({f for c in scenario.commits for f in c.files_changed})
        return envelope(
            "blame_file",
            scenario,
            "empty",
            f"no commit in this incident's history touched {path!r}",
            "Paths that were touched: " + ", ".join(seen),
        )
    hits.sort(key=lambda c: c.timestamp, reverse=True)
    detail = "\n".join(
        f"{c.timestamp}  {c.sha}  {c.author}  {c.message}  ({', '.join(c.files_changed)})" for c in hits
    )
    return envelope(
        "blame_file",
        scenario,
        "ok",
        f"{len(hits)} commit(s) touched {path}",
        detail,
        touches=[dump_model(c) for c in hits],
    )


__all__ = [
    "align_with_incident",
    "blame_file",
    "get_commit_diff",
    "get_deployments",
    "list_recent_commits",
]
