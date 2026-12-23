"""Tool layer: read-only evidence tools plus remediation tools.

The sub-agents import the individual functions they need; this package
re-exports them grouped by role so ``agent.py`` and the tests can wire tool
lists without reaching into modules.
"""

from __future__ import annotations

from typing import Callable, Final

from sre_squad.tools import git_tools, log_tools, metrics_tools, remediation_tools
from sre_squad.tools.git_tools import (
    align_with_incident,
    blame_file,
    get_commit_diff,
    get_deployments,
    list_recent_commits,
)
from sre_squad.tools.log_tools import (
    get_incident_context,
    get_k8s_events,
    get_pod_status,
    get_recent_logs,
    group_errors,
    list_incidents,
    search_logs,
)
from sre_squad.tools.metrics_tools import (
    compare_periods,
    detect_anomalies,
    get_kafka_consumer_lag,
    list_metrics,
    query_metric,
)
from sre_squad.tools.remediation_tools import (
    DESTRUCTIVE_TOOLS,
    apply_config_hotfix,
    delete_kafka_topic,
    delete_pods,
    drain_node,
    execute_kubectl_command,
    get_runbook,
    preflight_command,
    request_human_approval,
    reset_consumer_offsets,
    rollback_release,
    snapshot_current_state,
    truncate_table,
)

#: Evidence tools handed to ``log_analyst_agent``.
LOG_TOOLS: Final[list[Callable[..., dict[str, object]]]] = [
    list_incidents,
    get_incident_context,
    get_recent_logs,
    search_logs,
    get_pod_status,
    get_k8s_events,
    group_errors,
]

#: Evidence tools handed to ``metrics_analyst_agent``.
METRICS_TOOLS: Final[list[Callable[..., dict[str, object]]]] = [
    list_metrics,
    query_metric,
    detect_anomalies,
    get_kafka_consumer_lag,
    compare_periods,
]

#: Evidence tools handed to ``git_analyst_agent``.
GIT_TOOLS: Final[list[Callable[..., dict[str, object]]]] = [
    list_recent_commits,
    get_commit_diff,
    get_deployments,
    align_with_incident,
    blame_file,
]

#: Read-only remediation context tools (safe to execute).
ADVISORY_TOOLS: Final[list[Callable[..., dict[str, object]]]] = [
    get_runbook,
    snapshot_current_state,
    preflight_command,
    request_human_approval,
]

#: Destructive tools registered on purpose so the guardrail has something to stop.
DESTRUCTIVE_TOOLS_LIST: Final[list[Callable[..., dict[str, object]]]] = [
    delete_pods,
    drain_node,
    execute_kubectl_command,
    truncate_table,
    delete_kafka_topic,
    reset_consumer_offsets,
    rollback_release,
    apply_config_hotfix,
]

#: Everything the synthesizer may call: advisory + destructive (guarded).
REMEDIATION_TOOLS: Final[list[Callable[..., dict[str, object]]]] = [
    *ADVISORY_TOOLS,
    *DESTRUCTIVE_TOOLS_LIST,
]

__all__ = [
    "ADVISORY_TOOLS",
    "DESTRUCTIVE_TOOLS",
    "DESTRUCTIVE_TOOLS_LIST",
    "GIT_TOOLS",
    "LOG_TOOLS",
    "METRICS_TOOLS",
    "REMEDIATION_TOOLS",
    "git_tools",
    "log_tools",
    "metrics_tools",
    "remediation_tools",
]
