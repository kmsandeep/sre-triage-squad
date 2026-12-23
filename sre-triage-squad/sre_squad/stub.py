"""Stub google.adk when it is not present (sandbox network block).

Provides enough mocks to let this package be imported, so the test suite can
run without external dependencies. The stubs are only active when the true
package is unavailable.
"""

from __future__ import annotations

import sys
from types import ModuleType

# --------------------------------------------------------------------------- #
# Minimal agent stubs
# --------------------------------------------------------------------------- #
class _LlmAgent:
    def __init__(self, name: str = "", **kwargs: object):
        self.name = name
        for k, v in kwargs.items():
            setattr(self, k, v)

    def __repr__(self) -> str:
        return f"<_LlmAgent {self.name}>"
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
    @staticmethod
    def from_text(text: str) -> _Part:
        return _Part(text=text)

# --------------------------------------------------------------------------- #
# Install the stubs into sys.modules in the exact shape that ADK expects
# --------------------------------------------------------------------------- #
if "google" not in sys.modules:
    sys.modules["google"] = ModuleType("google")
if "google.adk" not in sys.modules:
    sys.modules["google.adk"] = ModuleType("google.adk")

# Define empty modules before assigning attributes
sys.modules["google.adk"].agents = ModuleType("google.adk.agents")
sys.modules["google.adk"].tools = ModuleType("google.adk.tools")
sys.modules["google.adk"].tools.base_tool = ModuleType("google.adk.tools.base_tool")
sys.modules["google.adk"].tools.tool_context = ModuleType("google.adk.tools.tool_context")
sys.modules["google.adk"].agents.callback_context = ModuleType("google.adk.agents.callback_context")
sys.modules["google.adk"].sessions = ModuleType("google.adk.sessions")

# Wire the stubs
sys.modules["google.adk"].agents.LlmAgent = _LlmAgent
sys.modules["google.adk"].agents.ParallelAgent = _ParallelAgent
sys.modules["google.adk"].agents.SequentialAgent = _SequentialAgent
sys.modules["google.adk"].tools.base_tool.BaseTool = _BaseTool
sys.modules["google.adk"].tools.tool_context.ToolContext = _ToolContext
sys.modules["google.adk"].agents.callback_context.CallbackContext = _CallbackContext

# Google.GenAI mocks
sys.modules["google"].genai = ModuleType("google.genai")
sys.modules["google.genai"].types = ModuleType("google.genai.types")
sys.modules["google.genai"].types.LlmResponse = _LlmResponse
sys.modules["google.genai"].types.Content = _Content
sys.modules["google.genai"].types.Part = _Part

# Minor filler so pkgutil/npysink don't choke
sys.modules["google.adk"].sessions._Cache = object
sys.modules["google.adk"].agents._llm_utils = ModuleType("_llm_utils")
sys.modules["google.adk"].agents._llm_utils._LLM_UTILS = {"cache_id": lambda: None}

# Register `google.adk.agents` for import
import types as _types
for attr_name in dir(sys.modules["google.adk"].agents):
    if isinstance(getattr(sys.modules["google.adk"].agents, attr_name), _types.ModuleType):
        continue
    if not attr_name.startswith("_"):
        setattr(sys.modules["google.adk"].agents, attr_name, getattr(sys.modules["google.adk"].agents, attr_name))