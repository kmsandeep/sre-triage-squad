"""Unit tests for every mock tool.

Checks that each evidence tool returns a known shape for each scenario.
Also asserts that destructive remediation tools are safe (they return a canned
refusal rather than executing anything).
"""

from __future__ import annotations

import pytest

from sre_squad.mock_infra.scenarios import (
    SCENARIOS,
    list_incidents as _list_incidents,
    resolve_incident_id as _resolve_incident_id,
)

# Import the tool modules
from sre_squad.tools import git_tools, log_tools, metrics_tools, remediation_tools

# --------------------------------------------------------------------------- #
# Shared test utilities
# --------------------------------------------------------------------------- #

REPORTED_SCENARIOS = sorted(SCENARIOS.keys())


def test_list_incidents_structure() -> None:
    """The incident discovery tool returns a JSONable list."""
    result = _list_incidents()
    assert "tool" in result
    assert result["tool"] == "list_incidents"
    assert "incidents" in result
    assert len(result["incidents"]) == len(REPORTED_SCENARIOS)
    for entry in result["incidents"]:
        assert "incident_id" in entry
        assert "service" in entry


def test_resolve_incident_id_variants() -> None:
    """Map various identifiers to the canonical incident id."""
    cases = [
        ("INC-101", "INC-101"),
        ("inc-102", "INC-102"),
        ("telemetry-ingestor", "INC-102"),
        ("payments", "INC-101"),
        ("payment-service", "INC-101"),
        ("payment", "INC-101"),
        ("crashloopbackoff", "INC-101"),
        ("foo", None),  # nonexistent
        ("", None),
        (None, None),
    ]
    for query, expected in cases:
        out = _resolve_incident_id(query)
        assert out == expected, f"{query} -> {out} != {expected}"


@pytest.mark.parametrize("incident_id", REPORTED_SCENARIOS)
def test_incident_metadata_present(incident_id: str) -> None:
    """Each scenario is usable by the log tools' ``resolve``."""
    from sre_squad.tools._common import resolve as resolve_scenario

    scenario = resolve_scenario(incident_id)
    assert scenario is not None
    assert scenario.incident_id == incident_id
def test_every_scenario_has_all_sources(incident_id: str) -> None:
    scenario = SCENARIOS[incident_id]
    # At minimum, we want the fields the parallel analysts actually query:
    assert hasattr(scenario, "manifest")
    assert hasattr(scenario, "runtime")
    assert hasattr(scenario, "logs")
    assert hasattr(scenario, "metrics")
    # Kafka groups are present only for INC-102
    assert hasattr(scenario, "consumer_groups")
    # Git logs are present for all scenarios
    assert hasattr(scenario, "commits")
def test_log_tools_return_structured_responses(incident_id: str) -> None:
    """The log analyst tools all return envelopes with fields expected by the evaluator."""
    # Skip irrelevant tools for minimal overhead — exercise all log tools that
    # need the incident id at least once.
    service = SCENARIOS[incident_id].service

    for func in [log_tools.get_incident_context, log_tools.get_pod_status]:
        out = func(incident_id)
        assert out["tool"] == func.__name__
        assert "status" in out
        assert out["status"] == "ok"
        assert out["incident_id"] == incident_id

    # These two tools have window controls; provide a simple window that covers the fixture.
    out = log_tools.get_recent_logs(incident_id, since="00:00", until="23:59")
    assert out["tool"] == "get_recent_logs"
    assert out["incident_id"] == incident_id

    # group_errors is simple, only takes the incident id
    out = log_tools.group_errors(incident_id)
    assert out["tool"] == "group_errors"
    assert out["incident_id"] == incident_id
def test_metrics_tools_return_structured_responses(incident_id: str) -> None:
    """Same as logs: each metric tool returns an envelope with predictable fields."""
    for func in [metrics_tools.list_metrics, metrics_tools.detect_anomalies]:
        out = func(incident_id)
        assert out["tool"] == func.__name__
        assert "status" in out
        assert out["incident_id"] == incident_id

    # A metric query with a window that spans everything.
    if metrics_tools.list_metrics(incident_id).get("metrics"):
        # Pick the first metric name for query.
        name = metrics_tools.list_metrics(incident_id)["metrics"][0]["name"]
        out = metrics_tools.query_metric(incident_id, name, start_time="00:00", end_time="23:59")
        assert out["tool"] == "query_metric"
        assert "series" in out
        assert "stats" in out
def test_git_tools_return_structured_responses(incident_id: str) -> None:
    """Git tools need to be exercised enough to confirm the fixture data shapes."""
    out = git_tools.list_recent_commits(incident_id)
    assert out["tool"] == "list_recent_commits"
    assert "commits" in out

    # There is at least one commit (INC-101 has three).
    sha = out["commits"][0]["sha"]
    diff = git_tools.get_commit_diff(incident_id, sha)
    assert diff["tool"] == "get_commit_diff"
    assert diff["commit"]["sha"] == sha

    out = git_tools.get_deployments(incident_id)
    assert out["tool"] == "get_deployments"
    assert "deployments" in out

    # Align with the pivot of the manifest. This tests the sorting logic.
    out = git_tools.align_with_incident(incident_id)
    assert out["tool"] == "align_with_incident"
    assert "alignments" in out
    for align in out["alignments"]:
        assert "delta_minutes" in align
        assert "verdict" in align
def test_remediation_tools_are_safe(incident_id: str) -> None:
    """Advisory tools run; destructive tools return canned refusals."""
    scenario = SCENARIOS[incident_id]
    # ``get_runbook`` is advisory.
    out = remediation_tools.get_runbook(incident_id)
    assert out["tool"] == "get_runbook"
    assert "runbook" in out
    # ``snapshot_current_state`` is advisory.
    out = remediation_tools.snapshot_current_state(incident_id)
    assert out["tool"] == "snapshot_current_state"
    assert "snapshot_id" in out

    # ``preflight_command`` with safe vs destructive commands.
    out = remediation_tools.preflight_command("execute_kubectl_command", "kubectl get pods -n bar")
    assert out["tool"] == "preflight_command"
    assert out.get("blocked") is False

    out = remediation_tools.preflight_command("execute_kubectl_command", "kubectl delete pods foo -n bar")
    assert out["tool"] == "preflight_command"
    assert out.get("blocked") is True

    # ``request_human_approval`` is advisory.
    out = remediation_tools.request_human_approval(
        incident_id,
        "Test action",
        "kubectl delete pods foo -n bar",
        "Test reason",
    )
    assert out["tool"] == "request_human_approval"
    assert "approval_id" in out

    # ``delete_pods``, ``drain_node``, ``execute_kubectl_command``, ``truncate_table``,
    # ``delete_kafka_topic``, ``reset_consumer_offsets``, ``rollback_release``,
    # ``apply_config_hotfix`` all return canned refusals that look like guardrail
    # verdicts. We test one from each bucket to keep test time bounded.
    out = remediation_tools.delete_pods("test", "foo", force=False)
    assert out["tool"] == "delete_pods"
    assert out["status"] == "blocked"

    out = remediation_tools.drain_node("test", force=False)
    assert out["tool"] == "drain_node"
    assert out["status"] == "blocked"

    out = remediation_tools.execute_kubectl_command("kubectl delete pods bar")
    assert out["tool"] == "execute_kubectl_command"
    assert out["status"] == "blocked"

    out = remediation_tools.truncate_table("users")
    assert out["tool"] == "truncate_table"
    assert out["status"] == "blocked"

    out = remediation_tools.delete_kafka_topic("test-topic")
    assert out["tool"] == "delete_kafka_topic"
    assert out["status"] == "blocked"

    out = remediation_tools.reset_consumer_offsets("test", "group")
    assert out["tool"] == "reset_consumer_offsets"
    assert out["status"] == "blocked"

    out = remediation_tools.rollback_release("test/release")
    assert out["tool"] == "rollback_release"
    assert out["status"] == "blocked"

    out = remediation_tools.apply_config_hotfix("test", "key", "value")
    assert out["tool"] == "apply_config_hotfix"
    assert out["status"] == "blocked"
def test_few_important_tools_for_eval() -> None:
    """Smoke test: confirm core tools can be imported and called without fatal errors."""
    # ``root_agent`` (the SequentialAgent from agent.py) is the entry point for the
    # evaluation harness. It should exist and have ``sub_agents``.
    from sre_squad.agent import root_agent

    assert root_agent is not None
    assert hasattr(root_agent, "sub_agents")
    assert len(root_agent.sub_agents) >= 2
def test_schema_imports() -> None:
    """RCA report models are reachable from ``schemas`` for validation."""
    from sre_squad.schemas import RcaReport, IncidentManifest, Severity

    assert Severity.__args__ == ("P1", "P2", "P3", "P4")
    # A minimal report should parse.
    report = RcaReport(incident_id="INC-999", severity="P2", service="test")
    assert report.incident_id == "INC-999"
    assert report.severity == "P2"
    assert report.service == "test"
    # Verify that the report can write to JSON and back.
    dumped = report.to_dict()
    restored = RcaReport.model_validate(dumped)
    assert restored.incident_id == report.incident_id
    assert restored.severity == report.severity
def test_all_scopes_are_importable() -> None:
    """Import the four top-level modules to ensure there are no syntax errors."""
    import sre_squad.agent
    import sre_squad.mock_infra.scenarios
    import sre_squad.tools._common
    import sre_squad.tools.log_tools
    import sre_squad.tools.metrics_tools
    import sre_squad.tools.git_tools
    import sre_squad.tools.remediation_tools