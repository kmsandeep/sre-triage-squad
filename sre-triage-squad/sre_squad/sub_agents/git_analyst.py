"""``git_analyst_agent`` — the change-history specialist."""

from __future__ import annotations

from typing import Final

from google.adk.agents import LlmAgent

from sre_squad.callbacks.guardrails import block_destructive_tools_callback, redact_secrets_callback
from sre_squad.config import get_settings
from sre_squad.schemas import STATE_KEY_GIT_FINDINGS
from sre_squad.sub_agents._contract import analyst_instruction
from sre_squad.tools.git_tools import (
    align_with_incident,
    blame_file,
    get_commit_diff,
    get_deployments,
    list_recent_commits,
)
from sre_squad.tools.remediation_tools import get_runbook

ROLE: Final[str] = (
    "YOUR DOMAIN: the change history — recent commits, diffs, deploys and rollbacks. "
    "Logs and metrics belong to other agents."
)

BODY: Final[str] = """\
METHOD
1. Call list_recent_commits to see what landed. Note the author, branch and tags.
2. Call align_with_incident. It sorts commits by proximity to onset and labels each
   before_onset / after_onset / stale. A commit that landed AFTER the first anomaly
   cannot be the cause; say so explicitly.
3. Call get_deployments to find the rollout record. A deploy that reports "Succeeded"
   is exactly what a semantically bad change looks like from a pipeline's point of view.
4. Call get_commit_diff on the strongest candidate and quote the lines that matter —
   the removed bound, the missing WHERE clause, the changed timeout number.
5. Use blame_file when logs or the incident name point at a specific file.

WHAT GOOD LOOKS LIKE
- The single commit sha most likely responsible, and the diff lines that prove it.
- The minute gap between the deploy and onset. Under ~15 minutes is strong alignment.
- Commits that look suspicious but are exonerated by timing (docs, dependency bumps).
- Whether a rollback target exists, and whether the change is config, schema or code.
- Process failures worth naming: no load test, no lock_timeout, no p95 check.
"""

git_analyst_agent: Final[LlmAgent] = LlmAgent(
    name="git_analyst_agent",
    model=get_settings().model_name,
    description="Analyses recent commits, diffs and deployments against the incident timeline.",
    instruction=analyst_instruction(ROLE, BODY, STATE_KEY_GIT_FINDINGS),
    tools=[
        list_recent_commits,
        get_commit_diff,
        get_deployments,
        align_with_incident,
        blame_file,
        get_runbook,
    ],
    before_tool_callback=block_destructive_tools_callback,
    after_model_callback=redact_secrets_callback,
    output_key=STATE_KEY_GIT_FINDINGS,
)

__all__ = ["git_analyst_agent"]
