"""Root agent for ``adk web`` and ``adk run``.

``adk web`` is pointed at the *parent* directory of this file (the folder that
contains the ``sre_squad`` package) and discovers the agent by importing
``sre_squad.agent`` and reading ``root_agent`` from it.

Topology

SequentialAgent "root_agent"
├── ParallelAgent "evidence_gatherer"
│   ├── LlmAgent "log_analyst_agent"     -> state temp:log_findings
│   ├── LlmAgent "metrics_analyst_agent" -> state temp:metrics_findings
│   └── LlmAgent "git_analyst_agent"     -> state temp:git_findings
└── LlmAgent "rca_synthesizer_agent"     <- reads all three, writes temp:rca_report
                                              (output_schema: RcaReport)

Every ``LlmAgent`` in the tree carries the same two guardrails: a
``before_tool_callback`` that refuses destructive commands and an
``after_model_callback`` that redacts credentials from model text (the
synthesizer additionally re-validates the finished report).
"""

from __future__ import annotations

import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)

from google.adk.agents import LlmAgent, ParallelAgent, SequentialAgent

from sre_squad.config import get_settings
from sre_squad.schemas import (
    STATE_KEY_GIT_FINDINGS,
    STATE_KEY_LOG_FINDINGS,
    STATE_KEY_METRICS_FINDINGS,
)
from sre_squad.sub_agents import (
    git_analyst_agent,
    log_analyst_agent,
    metrics_analyst_agent,
    rca_synthesizer_agent,
)

#: The three parallel branches share one incident id, so nothing between them
#: needs templating; the synthesizer does.
_evidence_gatherer: ParallelAgent = ParallelAgent(
    name="evidence_gatherer",
    description=(
        "Gathers evidence in parallel from logs, metrics and change history. "
        "Each branch writes a concise findings block to its own temp: state key."
    ),
    sub_agents=[
        log_analyst_agent,
        metrics_analyst_agent,
        git_analyst_agent,
    ],
)

_root_instruction = f"""\
You are the SRE Squad triage pipeline for incident {{incident_id?}}.

Stage 1 (evidence_gatherer) fans out three specialists in parallel:
- log analyst      -> writes {STATE_KEY_LOG_FINDINGS}
- metrics analyst  -> writes {STATE_KEY_METRICS_FINDINGS}
- git analyst      -> writes {STATE_KEY_GIT_FINDINGS}

Stage 2 (rca_synthesizer_agent) reads those three keys, correlates them on the
shared UTC timeline and produces the structured RCA report. Do nothing yourself:
your only job is to run the stages in order, and whatever the synthesizer emits
is the final response to the user.
"""

#: The single object `adk web` / `adk run` / the eval harness look for.
root_agent: SequentialAgent = SequentialAgent(
    name="sre_squad_triage",
    description=(
        "Multi-agent production incident triage: parallel evidence gathering "
        "(logs, metrics, git) followed by sequential root-cause synthesis, with "
        "deterministic guardrails on every tool call."
    ),
    sub_agents=[_evidence_gatherer, rca_synthesizer_agent],
)

__all__ = ["root_agent"]