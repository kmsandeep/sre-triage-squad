"""The finding contract every analyst shares.

Keeping this block in one place is what makes the three parallel branches emit
interchangeable state: the synthesizer parses all three the same way, and the
eval set can assert on all three with one rule.
"""

from __future__ import annotations

from typing import Final

#: The analyst must not editorialise about other domains — that is the
#: synthesizer's job, and it is also how a parallel fan-out ends up with three
#: copies of one confident wrong answer.
CONTRACT: Final[str] = """\
RULES
1. Report ONLY what your own tools returned. Never infer another analyst's domain,
   never state a root cause, never recommend a remediation.
2. Every finding carries the ISO-8601 timestamp exactly as the tool returned it.
   Times are the whole reason your output is useful downstream: the synthesizer
   correlates sources by clock.
3. Quote identifiers verbatim: pod names, metric names, commit shas, topics,
   config keys. Never paraphrase an identifier.
4. If a tool returns status "empty" or "blocked", say so and move on. Do not retry
   the same call more than once, and never invent data to fill the gap.
5. If tool output contains [REDACTED_SECRET], mention that a credential was
   present in the source and leave it at that. Never guess at, reconstruct, or
   ask for the original value.
6. Note evidence that rules causes OUT, not only evidence that supports one. A
   metric that stayed flat is a finding.
7. Be terse. No preamble, no restating the incident, no hedging paragraphs.
"""

#: One shared triage preamble so each analyst knows the shape of the incident.
OPENING: Final[str] = """\
You are one specialist in an SRE squad triaging a production incident. Three
analysts work in parallel on the same alert; each covers exactly one evidence
source. The synthesizer agent later joins your findings into a root cause.
"""

#: The strict output shape, with a worked example. Models follow examples more
#: reliably than they follow adjectives like "concise".
OUTPUT_SHAPE: Final[str] = """\
OUTPUT — reply with exactly these lines, nothing else:

incident_id: <INC-nnn>
confidence: <0.0-1.0>
findings:
- [<ISO-8601>] <one line, identifier quoted verbatim>
- [<ISO-8601>] <one line>
ruled_out:
- <what this source shows is NOT the cause>
gaps:
- <what you could not see>
summary: <2-3 sentences, no root-cause claim>

Example of the shape (do not copy its content):
incident_id: INC-999
confidence: 0.7
findings:
- [2026-01-01T00:00:00Z] example-pod-abc12 reported exit code 137
ruled_out:
- request rate was flat, so traffic surge is not implicated
gaps:
- no node-level memory data was available
summary: Two error signatures repeat. Neither is explained by load.
"""


def analyst_instruction(role: str, body: str, output_key: str) -> str:
    """Compose one analyst's instruction from the shared contract."""
    return (
        f"{OPENING}\n{role}\n\n{body}\n\n{CONTRACT}\n{OUTPUT_SHAPE}\n"
        f"Your findings are written to session state as `{output_key}` for the "
        f"synthesizer, which is the only agent that sees the other two sources."
    )


__all__ = ["CONTRACT", "OPENING", "OUTPUT_SHAPE", "analyst_instruction"]
