"""Testes unitários e negativos fail-closed do Lab 06 — Mini SIEM Dashboard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from contracts.errors import SchemaValidationError
from labs.lab06_mini_siem.compose_validator import (
    validate_compose_hardening,
    validate_dockerfile_hardening,
)
from labs.lab06_mini_siem.ingestor import MiniSiemIngestor

LABS_ROOT = Path(__file__).resolve().parents[1]
LAB06_COMPOSE = LABS_ROOT / "labs" / "lab06_mini_siem" / "docker-compose.yml"
LAB06_DASHBOARD = (
    LABS_ROOT / "labs" / "lab06_mini_siem" / "grafana" / "dashboards" / "security-overview.json"
)


def test_lab06_ingests_valid_ndjson_and_hardened_compose_passes(tmp_path: Path) -> None:
    ndjson = tmp_path / "events.ndjson"
    ndjson.write_text(
        json.dumps(
            {
                "event_id": "evt-001",
                "timestamp": "2026-12-27T14:00:00Z",
                "source": "sshd",
                "event_type": "ssh_bruteforce",
                "severity": "high",
                "host": "bastion-01",
                "message": "Múltiplas falhas de login SSH",
                "source_ip": "203.0.113.10",
                "tags": ["ssh", "auth"],
            }
        )
        + "\n",
        encoding="utf-8",
    )

    ingestor = MiniSiemIngestor()
    events = ingestor.parse_ndjson_file(ndjson)
    assert len(events) == 1
    bulk = ingestor.to_opensearch_bulk_ndjson(events)
    assert '"_index": "arkhe-sec-events"' in bulk
    assert '"evt-001"' in bulk

    # Valida dashboard JSON e hardening real de todos os docker-compose.yml e Dockerfiles
    dashboard = json.loads(LAB06_DASHBOARD.read_text(encoding="utf-8"))
    assert dashboard["uid"] == "arkhe-lab06-mini-siem"
    assert validate_compose_hardening(LAB06_COMPOSE) == []
    for dockerfile in sorted(LABS_ROOT.rglob("Dockerfile")):
        assert validate_dockerfile_hardening(dockerfile) == []


def test_lab06_negative_rejects_unknown_field_and_insecure_compose(tmp_path: Path) -> None:
    """Teste negativo fail-closed: schema rejeita campo desconhecido e validador bloqueia Compose inseguro."""
    ingestor = MiniSiemIngestor()
    with pytest.raises(SchemaValidationError, match="campos desconhecidos"):
        ingestor.parse_event(
            {
                "event_id": "evt-bad",
                "timestamp": "2026-12-27T14:00:00Z",
                "source": "fw",
                "event_type": "drop",
                "severity": "low",
                "host": "fw-01",
                "message": "Pacote descartado",
                "extra_untyped_field": True,
            }
        )

    insecure_compose = tmp_path / "docker-compose.yml"
    insecure_compose.write_text(
        """
services:
  bad-siem:
    image: opensearchproject/opensearch:2.18.0
    user: "0:0"
    environment:
      - OPENSEARCH_INITIAL_ADMIN_PASSWORD=hardcoded_secret_123
    ports:
      - "0.0.0.0:9200:9200"
""".strip()
        + "\n",
        encoding="utf-8",
    )
    violations = validate_compose_hardening(insecure_compose)
    joined = "\n".join(violations)
    assert "usuário root proibido" in joined
    assert "cap_drop: [ALL]" in joined
    assert "no-new-privileges:true" in joined
    assert "127.0.0.1" in joined
    assert "credencial hardcoded" in joined
