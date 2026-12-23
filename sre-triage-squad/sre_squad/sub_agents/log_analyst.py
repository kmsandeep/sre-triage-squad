"""``log_analyst_agent`` — the pod/application-log specialist.

Writes concise findings to session state under ``temp:log_findings`` (ADK's
``output_key``). The ``temp:`` prefix means the value lives for the duration of
this invocation only and is never persisted into the session history.
"""

from __future__ import annotations

from typing import Final

from google.adk.agents import LlmAgent

from sre_squad.callbacks.guardrails import block_destructive_tools_callback, redact_secrets_callback
from sre_squad.config import get_settings
from sre_squad.schemas import STATE_KEY_LOG_FINDINGS
from sre_squad.sub_agents._contract import analyst_instruction
from sre_squad.tools.log_tools import (
    get_incident_context,
    get_k8s_events,
    get_pod_status,
    get_recent_logs,
    group_errors,
    list_incidents,
    search_logs,
)
from sre_squad.tools.remediation_tools import snapshot_current_state

ROLE: Final[str] = (
    "YOUR DOMAIN: logs and Kubernetes events. You are the log analyst. "
    "Metrics, Kafka lag and Git history belong to other agents — do not cover them."
)

BODY: Final[str] = """\
METHOD
1. If the alert does not name an INC-### id, call list_incidents and match on service
   or symptom. Then call get_incident_context once for the namespace, runtime and pods.
2. Call group_errors FIRST — it clusters repeating lines and gives you first_seen/last_seen,
   which is the cheapest path to the onset time.
3. Call get_recent_logs for ERROR and FATAL around that onset. Read the exception text;
   the stack frame that names an application class is usually the mechanism.
4. Call get_pod_status and get_k8s_events. Termination reasons (OOMKilled vs Error vs
   Completed) and probe failures distinguish a crash from a kill from a misconfiguration.
5. Use search_logs for the specific token the story needs: an exit code, a class name,
   a topic-partition, a timeout value.

WHAT GOOD LOOKS LIKE
- The first ERROR/FATAL timestamp of the causal chain, not the alert time.
- The repeated error signature with its count and the pods it appears on.
- Any line containing a stack trace: name the top application frame.
- Anything that looks alarming but self-resolved (a red herring you can rule out).
"""

log_analyst_agent: Final[LlmAgent] = LlmAgent(
    name="log_analyst_agent",
    model=get_settings().model_name,
    description="Analyses Kubernetes and application logs, pod status and cluster events.",
    instruction=analyst_instruction(ROLE, BODY, STATE_KEY_LOG_FINDINGS),
    tools=[
        list_incidents,
        get_incident_context,
        get_recent_logs,
        search_logs,
        get_pod_status,
        get_k8s_events,
        group_errors,
        snapshot_current_state,
    ],
    before_tool_callback=block_destructive_tools_callback,
    after_model_callback=redact_secrets_callback,
    output_key=STATE_KEY_LOG_FINDINGS,
)

__all__ = ["log_analyst_agent"]
