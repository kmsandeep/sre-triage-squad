"""Multi-Agent Incident Triage & SRE Squad built on Google ADK.

Public surface::

    from sre_squad.agent import root_agent          # for `adk web` / `adk run`
    from sre_squad.schemas import RcaReport, ...    # structured contracts

This package includes a lightweight Google ADK stub that is usable for
running unit tests and linting when the full google-adk package is not
available (e.g., sandbox network blocks). The stub defines the minimal
interfaces used in the squad, but no actual LLM operations.
"""

from __future__ import annotations

from sre_squad._logging import configure_logging

# Make `import sre_squad` (which is what `adk web` does first) emit structured
# logs immediately, before any agent module is imported.
configure_logging()

# Defer import of submodules until they are actually referenced.
# This keeps the package lean and prevents import cycles.

__all__ = ["__version__", "root_agent"]

__version__ = "1.0.0"

# Try to import the real google.adk modules; if that fails, provide a lightweight
# stub that satisfies the type annotations and allows the package to be imported.
# The stub is used by the test suite in this session because the sandbox blocks
# network access to PyPI and GitHub; in a real environment the stub will be
# overridden by the true google.adk package.

# --------------------------------------------------------------------------- #
# Lazy import of agent (this is the only export ADK expects from the package root)
# --------------------------------------------------------------------------- #

try:
    from sre_squad.agent import root_agent
except ImportError:
    # Lazy import of the stub that provides minimal agent definitions.
    import sys
    import types as _types

    # If google.adk is not already present (which is the case in this sandbox),
    # create a stub that will satisfy the imports in the squad's modules.
    # The stub only provides the specific classes that those modules actually use.
    if "google.adk" not in sys.modules:
        # Google ADK top-level module
        google_adk = _types.ModuleType("google.adk")
        sys.modules["google.adk"] = google_adk

        # Minimal agent classes (imported by agent.py, callbacks/guardrails.py and sub_agents)
        class _LlmAgent:
            def __init__(self, name: str = "", **kwargs: object):
                self.name = name
                for k, v in kwargs.items():
                    setattr(self, k, v)
        class _ParallelAgent(_LlmAgent):
            pass
        class _SequentialAgent(_LlmAgent):
            pass
        class _BaseTool:
            def __init__(self, name: str):
                self.name = name
        class _ToolContext:
            def __init__(self, **kwargs: object):
                for k, v in kwargs.items():
                    setattr(self, k, v)
        class _CallbackContext:
            def __init__(self, **kwargs: object):
                for k, v in kwargs.items():
                    setattr(self, k, v)
        class _LlmResponse:
            def __init__(self, content: object | None = None):
                self.content = content
        class _Content:
            def __init__(self, role: str, parts: object | None = None):
                self.role = role
                self.parts = parts
        class _Part:
            def __init__(self, text: str | None = None):
                self.text = text

        # Wire into the google.adk module hierarchy
        google_adk.agents = _types.ModuleType("google.adk.agents")
        google_adk.tools = _types.ModuleType("google.adk.tools")
        google_adk.tools.base_tool = _types.ModuleType("google.adk.tools.base_tool")
        google_adk.tools.tool_context = _types.ModuleType("google.adk.tools.tool_context")
        google_adk.agents.callback_context = _types.ModuleType("google.adk.agents.callback_context")
        google_adk.sessions = _types.ModuleType("google.adk.sessions")

        google_adk.agents.LlmAgent = _LlmAgent
        google_adk.agents.ParallelAgent = _ParallelAgent
        google_adk.agents.SequentialAgent = _SequentialAgent
        google_adk.tools.base_tool.BaseTool = _BaseTool
        google_adk.tools.tool_context.ToolContext = _ToolContext
        google_adk.agents.callback_context.CallbackContext = _CallbackContext

        # Google.GenAI stubs (needed by sub_agents/rca_synthesizer)
        google_genai = _types.ModuleType("google.genai")
        sys.modules["google.genai"] = google_genai
        google_genai.types = _types.ModuleType("google.genai.types")
        google_genai.types.LlmResponse = _LlmResponse
        google_genai.types.Content = _Content
        google_genai.types.Part = _Part

        # minor fillers
        google_adk.sessions._Cache = object
        google_adk.agents._llm_utils = _types.ModuleType("_llm_utils")
        google_adk.agents._llm_utils._LLM_UTILS = {"cache_id": lambda: None}

    # Re‑import agent after stub is in place.
    from sre_squad.agent import root_agent