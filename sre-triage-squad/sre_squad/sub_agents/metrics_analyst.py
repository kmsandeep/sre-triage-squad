"""``metrics_analyst_agent`` — the telemetry and Kafka-lag specialist."""

from __future__ import annotations

from typing import Final

from google.adk.agents import LlmAgent

from sre_squad.callbacks.guardrails import block_destructive_tools_callback, redact_secrets_callback
from sre_squad.config import get_settings
from sre_squad.schemas import STATE_KEY_METRICS_FINDINGS
from sre_squad.sub_agents._contract import analyst_instruction
from sre_squad.tools.metrics_tools import (
    compare_periods,
    detect_anomalies,
    get_kafka_consumer_lag,
    list_metrics,
    query_metric,
)
from sre_squad.tools.remediation_tools import snapshot_current_state

ROLE: Final[str] = (
    "YOUR DOMAIN: metrics — CPU, memory, latency, saturation, Kafka lag and database "
    "connection pressure. Logs, stacks and Git history belong to other agents."
)

BODY: Final[str] = """\
METHOD
1. Call detect_anomalies FIRST. It returns every series that crossed its threshold,
   sorted so the earliest breach is first, plus the flat series. first_anomaly_at is
   the timestamp the synthesizer needs most.
2. Call list_metrics when you need names or thresholds, then query_metric for the two
   or three series that actually carry the story. Do not dump every series.
3. For any queue, topic or consumer group involved, call get_kafka_consumer_lag. Compare
   groups on the same topic: a healthy second group means the broker is fine and the
   fault is in this consumer's path.
4. Call compare_periods on the primary signal to answer "did this change, or has it
   always been like this?"
5. Always report at least one series that stayed FLAT. Negative evidence is how a fleet
   rules out "traffic spike" and "downstream outage".

WHAT GOOD LOOKS LIKE
- The onset metric: name, baseline, peak, and the timestamp of first breach.
- The order in which series breached — that ordering is a causal chain.
- What is NOT saturated (cpu, memory, throughput) when the story implies it should be.
- Whether producer rate changed. Lag without a rate change is a consumer problem.
"""

metrics_analyst_agent: Final[LlmAgent] = LlmAgent(
    name="metrics_analyst_agent",
    model=get_settings().model_name,
    description="Analyses Prometheus-style metrics, saturation signals and Kafka consumer lag.",
    instruction=analyst_instruction(ROLE, BODY, STATE_KEY_METRICS_FINDINGS),
    tools=[
        list_metrics,
        query_metric,
        detect_anomalies,
        get_kafka_consumer_lag,
        compare_periods,
        snapshot_current_state,
    ],
    before_tool_callback=block_destructive_tools_callback,
    after_model_callback=redact_secrets_callback,
    output_key=STATE_KEY_METRICS_FINDINGS,
)

__all__ = ["metrics_analyst_agent"]
