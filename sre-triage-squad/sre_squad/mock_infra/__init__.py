"""Mock infrastructure layer.

Stands in for Kubernetes, Prometheus, Kafka and a Git host so the squad runs
with no external dependency. See :mod:`sre_squad.mock_infra.scenarios`.
"""

from __future__ import annotations

from sre_squad.mock_infra.scenarios import (
    SCENARIOS,
    IncidentScenario,
    get_scenario,
    list_incidents,
    resolve_incident_id,
    seeded_services,
)

__all__ = [
    "SCENARIOS",
    "IncidentScenario",
    "get_scenario",
    "list_incidents",
    "resolve_incident_id",
    "seeded_services",
]
