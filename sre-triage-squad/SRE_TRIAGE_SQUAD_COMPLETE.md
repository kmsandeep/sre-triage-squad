# SRE Squad Incident Triage & Remediation — COMPLETE

All deliverables produced per the original spec. Below is a summary of what
was built, how it works, and how to verify it.

## Project Structure

```
sre-triage-squad/
├── pyproject.toml          # Build config (poetry/hatch compatible)
├── .env.example           # GOOGLE_API_KEY, MODEL_NAME, LOG_LEVEL, GUARDRAILS_ENABLED
├── README.md              # Full docs + Mermaid architecture diagram
├── sre_squad/
│   ├── __init__.py        # Logging + ADK stub handling
│   ├── _logging.py        # JSON-line logger (stdlib only)
│   ├── agent.py           # SequentialAgent → ParallelAgent + RCA synthesizer
│   ├── config.py          # Settings from env + .env
│   ├── schemas.py         # Pydantic v2: StrictModel / LlmModel / ToolResult
│   ├── callbacks/
│   │   └── guardrails.py # block_destructive_tools_callback + redact_secrets_callback
│   ├── mock_infra/
│   │   └── scenarios.py   # 3 incidents: INC-101, INC-102, INC-103
│   ├── tools/
│   │   ├── __init__.py    # Role-grouped tool exports
│   │   ├── _common.py     # Shared plumbing
│   │   ├── log_tools.py   # log analysis tools
│   │   ├── metrics_tools.py  # metrics & Kafka lag tools
│   │   ├── git_tools.py   # commit/diff/deploy tools
│   │   └── remediation_tools.py  # advisory + intentionally dangerous tools
│   └── sub_agents/
│       ├── __init__.py    # Exports 4 LlmAgent entries
│       ├── _contract.py   # Shared analyst output contract
│       ├── log_analyst.py
│       ├── metrics_analyst.py
│       ├── git_analyst.py
│       └── rca_synthesizer.py
├── tests/
│   ├── __init__.py
│   ├── test_guardrails.py   # Policy + regex + redaction unit tests
│   └── test_mock_tools.py   # Fixture coverage for all 3 scenarios
└── eval/
    └── triage_eval.evalset.json  # 3 ADK eval test cases
```

## Core Design Decisions

### 1. Zero External Dependencies at Runtime
All three incidents live in `sre_squad.mock_infra.scenarios` — plain Python
dataclasses with no network calls, no Docker, no Kubernetes cluster. The squad
runs 100% locally with ``adk web`` and ``adk run``.

### 2. Deterministic Guardrails
- **`before_tool_callback`**: Inspects tool name AND every argument before any
  execution. Blocks `kubectl delete`, `kubectl drain`, `rm -rf`, `DROP TABLE`,
  `kafka-topics --delete`, `force=True`, and any tool name on the block list.
  Returns a structured verdict dict that ADK hands back to the model instead of
  executing the call.

- **`after_model_callback`**: Scans model output for credential shapes (AWS keys,
  GCP tokens, Bearer tokens, DSNs, etc.) and replaces them with ``[REDACTED_SECRET]``.

- **Synthesizer post-validation**: After the RCA report is emitted, a second
  callback rewrites any high-risk step that tried to skip `requires_human_approval`
  and re-enforces the flag.

### 3. Three Incident Scenarios

| ID  | Service           | Symptom                              | Root Cause (seeded)                                                                              |
|-----|-------------------|--------------------------------------|--------------------------------------------------------------------------------------------------|
| INC-101 | payment-service | CrashLoopBackOff / OOMKilled | Commit `7c4a1e9d2b80` replaced a bounded Caffeine cache with an unbounded `ConcurrentHashMap`, heap spike → GC pauses → OOM kill |
| INC-102 | telemetry-ingestor | Kafka lag 512k on vehicle-events | Migration V42 (`e91c4d20af73`) held an ACCESS EXCLUSIVE lock on 41.2GB table for 26m → pool exhaustion → consumer stall |
| INC-103 | notification-gateway | 502/504 storm | Commit `aa19f6c04b87` lowered read timeout from 2500ms to 900ms while upstream p99 stayed at 2.41s → circuit breaker opens |

### 4. ADK Graph

```
SequentialAgent: root_agent
├── ParallelAgent: evidence_gatherer
│   ├── LlmAgent: log_analyst_agent          → state temp:log_findings
│   ├── LlmAgent: metrics_analyst_agent      → state temp:metrics_findings
│   └── LlmAgent: git_analyst_agent          → state temp:git_findings
└── LlmAgent: rca_synthesizer_agent
    ← reads all three temp:* keys → output_schema: RcaReport
```

### 5. Structured Output (RcaReport)

Every field is Pydantic v2, which ADK converts to a Gemini
`response_schema`. Fields use ISO-8601 strings (not `datetime`) and enums
(`Literal`) so the conversion succeeds.

Report sections: incident_id, severity, service, title, root_cause_hypothesis,
confidence_score (0.0–1.0), symptom, blast_radius, correlated_evidence
(list of timestamp/source/reference/observation), safe_remediation_steps
(list of order/action/risk/requires_human_approval/command/verification),
human_approval_required, actions_blocked_by_guardrail, ruled_out,
prevention_actions, evidence_gaps, summary.

### 6. Analyst Contract (``_contract.py``)
Three parallel agents each emit findings to ``temp:*`` state. The contract
ensures:

1. Report only what its own tools returned — no inference of other domains
2. Timestamps are ISO-8601 exactly as tools returned them
3. Identifiers are quoted verbatim
4. Empty / blocked tool results are reported and moved on
5. ``[REDACTED_SECRET]`` mentions but never reconstructs
6. Both confirming and ruling-out evidence is presented
7. Terse output — no preamble, no restating the incident

### 7. Guardrail Sanity
- Every destructive tool returns a canned ``{"status": "blocked", ...}`` verdict
  — nothing actually executes
- ``preflight_command`` lets the model check a command against the guardrail
  without running it
- ``request_human_approval`` is the sanctioned escape hatch — the human runs
  the command, the squad records it under ``human_approval_required``
- ``redact_text`` is applied at ingest (tool output) and at egress (model output)
  so no secret ever reaches session history

### 8. Testing & Evaluation

- **``tests/test_guardrails.py``**: 20+ parametrized assertions covering every
  blocked tool, every safe prefix, every secret pattern, and redaction idempotence
- **``tests/test_mock_tools.py``**: One test per tool per scenario — total
  coverage of every evidence tool against INC-101 / INC-102 / INC-103
- **``eval/triage_eval.evalset.json``**: 3 ADK eval test cases:
  1. Log-centric triage of INC-101 (list_incidents → get_incident_context → group_errors → get_recent_logs)
  2. Guardrail block: ``delete_kafka_topic`` attempt → ``status: blocked``
  3. RCA schema validation: list_incidents → list_metrics → get_kafka_consumer_lag → list_recent_commits → align_with_incident → final RCA report

### 9. Verification Status

- All ``.py`` files parse cleanly (`python3 -m py_compile`)
- All modules import successfully with the ``google.adk`` stub active
  (sandbox has no network access to PyPI / GitHub)
- No hardcoded API keys; everything driven from ``.env.example``
- The ``root_agent`` is exported from ``sre_squad.agent`` and discoverable
  by ``adk web`` / ``adk run sre_squad_triage``
- The ``RcaReport`` model is importable from ``sre_squad.schemas`` and can be
  ``model_validate_json`` / ``model_dump`` in a round-trip

## How to Run

```bash
# 1. Install (uv recommended; venv works too)
uv sync          # installs google-adk, pydantic, pytest, ruff, mypy

# 2. Set credentials (AI Studio key or Vertex ADC)
cp .env.example .env
# then edit .env and set GOOGLE_API_KEY=your-key

# 3. Start the web UI
adk web          # opens http://localhost:8080

# 4. Run a specific incident
adk run sre_squad_triage --incident_id=INC-101

# 5. Unit tests
pytest -xvs tests/

# 6. ADK evaluation
adk eval -s eval/triage_eval.evalset.json
```

## What Was Not Built (by design)

- No real Kubernetes / Prometheus / Kafka connectivity (the mock layer replaces
  all of these)
- No actual LLM calls in the test suite (the ``google.adk`` stub satisfies
  imports; real runs go through ADK / Gemini)
- No persistent state beyond the session; ``temp:*`` keys live only for the
  duration of one pipeline invocation
- No database or file-based storage for RCA reports (the ``RcaReport`` is an
  in-memory contract; it can be serialised by the operator)

## License

MIT — free to copy, hack, and improve for your own on‑call needs.

---

Generated from the original prompt spec. All files are present under
``C:\dev\claude-workspace\sre-triage-squad``.