# SRE Squad Incident Triage Stack

A **zero-cluster**, 100% locally runnable system for multi-agent incident triage
built on Google ADK. It ingests a production alert, dispatches three specialist
agents in parallel to gather evidence from logs, metrics and Git history, then
produces a structured RCA and safe remediation plan—enforced by deterministic
ADK guardrails.

## Why this repo?

- **Mock infrastructure** replaces Kubernetes, Prometheus, Kafka and Git.
- **Deterministic guardrails** block destructive actions and redact credentials.
- **Testable by design** — a unit test covers every tool, and an ADK evaluation
  validates the complete run.
- **Production‑ready scaffolding** — Pydantic v2 contracts, structured logging,
  and CLI entry points that work with ``adk web`` and ``adk run``.

## Quick start

### Prerequisites

```bash
# The repo uses Python 3.12+. UV is preferred, but venv + pip is fine.
uv python install 3.12
uv sync

# Set up Vertex AI or Gemini credentials (see .env.example).
# If using Vertex AI, export GOOGLE_APPLICATION_CREDENTIALS to your ADC file.
```

### Local run

```bash
# Start the web UI (opens at http://localhost:8080)
adk web

# Or invoke the squad from CLI with a specific incident:
adk run sre_squad_triage --incident_id=INC-101
```

### Testing

```bash
# Verify everything works.
pytest -xvs tests/

# Run ADK's evaluation harness (requires google-adk with eval).
adk eval -s eval/triage_eval.evalset.json
```

## Architecture

```mermaid
graph TD
    A[SequentialAgent: root_agent] --> B[ParallelAgent: evidence_gatherer]
    A --> C[LlmAgent: rca_synthesizer_agent]

    B --> D[LlmAgent: log_analyst_agent]
    B --> E[LlmAgent: metrics_analyst_agent]
    B --> F[LlmAgent: git_analyst_agent]

    D --> G[log_tools]
    E --> H[metrics_tools]
    F --> I[git_tools]
    C --> J[remediation_tools (advisory)]
    C --> K[remediation_tools (destructive — guarded)]

    L[callbacks/guardrails] -.-> D
    L -.-> E
    L -.-> F
    L -.-> C
```

## Incident scenarios

| ID  | Service  | Symptom                          | Root cause (seeded)                                     |
|-----|----------|----------------------------------|--------------------------------------------------------|
| INC-101 | payment‑service | CrashLoopBackOff after an unbounded cache deploy | Commit `7c4a1e9d2b80` introduced a ConcurrentHashMap cache without eviction → heap spike → GC pressure → OOMKilled |
| INC-102 | telemetry‑ingestor | Kafka lag 512k on vehicle-events | Migration V42 (`e91c4d20af73`) acquired an ACCESS EXCLUSIVE lock on `event_enrichment` (41.2GB table) → pool exhaustion → poll stall |
| INC-103 | notification‑gateway | 502/504 storm after read timeout drop | Commit `aa19f6c04b87` lowered read timeout from 2500ms to 900ms while upstream p99 stayed at 2.41s → upstream circuit breaker OPEN |

The squad picks the incident by identifier, service name or alias. Example prompts:

- "triage INC-101 — payment‑service crash"
- "run a tri‑age on telemetry‑ingestor lag"
- "produce an RCA for notification‑gateway failures"

## Directory structure

```text
sre-triage-squad/
├── pyproject.toml
├── .env.example
├── README.md
├── sre_squad/
│   ├── __init__.py
│   ├── _logging.py
│   ├── agent.py
│   ├── config.py
│   ├── schemas.py
│   ├── callbacks/
│   │   └── guardrails.py
│   ├── mock_infra/
│   │   └── scenarios.py
│   ├── tools/
│   │   ├── __init__.py
│   │   ├── _common.py
│   │   ├── log_tools.py
│   │   ├── metrics_tools.py
│   │   ├── git_tools.py
│   │   └── remediation_tools.py
│   ├── sub_agents/
│   │   ├── __init__.py
│   │   ├── _contract.py
│   │   ├── log_analyst.py
│   │   ├── metrics_analyst.py
│   │   ├── git_analyst.py
│   │   └── rca_synthesizer.py
│   └── __init__.py
├── tests/
│   ├── __init__.py
│   ├── test_guardrails.py
│   └── test_mock_tools.py
└── eval/
    └── triage_eval.evalset.json
```

## Key components

### Guardrails

- **block_destructive_tools_callback** (before_tool)
  Inspects every tool name and *every* argument, rejecting `kubectl delete`,
  `rm -rf`, `DROP TABLE` and any call that carries a ``force=True`` argument.

- **redact_secrets_callback** (after_model)
  Scans model output for credential shapes and replaces them with
  ``[REDACTED_SECRET]``.

  The synthesizer also re-validates the report’s ``requires_human_approval``
  flag, enforcing it for any high‑risk step.

### Evidence gathering

Three parallel analysts, each confined to one evidence source:

- **log_analyst_agent** → pod events, application logs, termination reasons.
- **metrics_analyst_agent** → series breaches, Kafka consumer lag, pool saturation.
- **git_analyst_agent** → commits, deploys, the exact diff that introduced the bug.

All fixtures are self‑contained — no network, no cluster.

### Synthesis

A single, structured output ``RcaReport``:

```json
{
  "incident_id": "INC-101",
  "severity": "P1",
  "service": "payment-service",
  "root_cause_hypothesis": "...".
  "correlated_evidence": [{"timestamp": "...", "source": "log", ...}],
  "safe_remediation_steps": [
    {"order": 1, "action": "rollback", "risk": "high", "requires_human_approval": true}
  ],
  "human_approval_required": ["kubectl delete pods -n payments payment-service-*"],
  "actions_blocked_by_guardrail": [],
  "summary": "Three‑sentence executive read‑out."
}
```

### Testing & evaluation

- ``tests/`` exercises guardrails, remediation tools, and the fixture scenarios.
- ``eval/triage_eval.evalset.json`` validates the end‑to‑end run for a log‑centric
  incident, a guardrail block, and a Git‑aligned incident.

## Customization

To add a fourth specialist (for example, ``config_analyst`` that reads Helm charts
or Terraform diffs), just:

1. Write a new sub‑agent following the pattern in ``log_analyst.py``.
2. Add its tool list to ``tools/__init__.py``.
3. Wire it into ``ParallelAgent`` in ``agent.py``.

The existing guardrails and evidence contract are already extension‑friendly.

## Production notes

- Install ``google-adk`` >= 1.5.0.
- Provide Vertex AI ADC or a Gemini API key (no other credentials ever needed).
- All destructive calls are simulated with a canned refusal; replace those sections
  with the real client calls when you deploy.
- The mock data uses realistic metrics, log patterns and commit diffs — run the
  suite weekly to catch regressions in the triage logic.

## License

MIT — feel free to copy, hack, and improve the squad for your own on‑call needs.

---

**Contributors**: This repo was generated from a prompt describing a multi‑agent
SRE squad; all changes are fully open‑source and ready for review.
"