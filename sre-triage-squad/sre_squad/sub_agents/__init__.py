"""Sub-agents of the squad.

Each module exports a single ``LlmAgent`` whose ``output_key`` is a ``temp:``
session-state slot, so the three analysts can run concurrently without touching
each other's data.
"""

from __future__ import annotations

from sre_squad.sub_agents.git_analyst import git_analyst_agent
from sre_squad.sub_agents.log_analyst import log_analyst_agent
from sre_squad.sub_agents.metrics_analyst import metrics_analyst_agent
from sre_squad.sub_agents.rca_synthesizer import rca_synthesizer_agent

__all__ = [
    "git_analyst_agent",
    "log_analyst_agent",
    "metrics_analyst_agent",
    "rca_synthesizer_agent",
]
