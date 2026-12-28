"""Lab 06 — Mini SIEM Dashboard: ingestor com schema fechado para OpenSearch/ELK e Grafana."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from contracts.errors import InputLimitError, SchemaValidationError
from contracts.schemas import SiemEvent

MAX_BATCH_EVENTS = 10_000


class MiniSiemIngestor:
    """Valida eventos com schema fechado e gera payload NDJSON compatível com OpenSearch Bulk API."""

    def __init__(
        self, *, index_name: str = "arkhe-sec-events", max_batch: int = MAX_BATCH_EVENTS
    ) -> None:
        if not index_name or not index_name.replace("-", "").replace("_", "").isalnum():
            raise SchemaValidationError(f"Nome de índice OpenSearch inválido: {index_name!r}")
        self._index_name = index_name
        self._max_batch = max_batch

    def parse_event(self, payload: Mapping[str, Any]) -> SiemEvent:
        return SiemEvent.from_dict(payload)

    def parse_ndjson_file(self, path: Path) -> list[SiemEvent]:
        if not path.exists() or not path.is_file():
            raise InputLimitError(f"Arquivo de eventos não encontrado: {path}")
        events: list[SiemEvent] = []
        with path.open("r", encoding="utf-8") as handle:
            for lineno, raw_line in enumerate(handle, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                if len(events) >= self._max_batch:
                    raise InputLimitError(
                        f"Lote excede o limite máximo de {self._max_batch} eventos (fail-closed)."
                    )
                try:
                    decoded = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise SchemaValidationError(
                        f"JSON inválido na linha {lineno} de {path.name}: {exc}"
                    ) from exc
                events.append(self.parse_event(decoded))
        return events

    def to_opensearch_bulk_ndjson(self, events: Sequence[SiemEvent]) -> str:
        """Serializa eventos validados no formato Bulk API do OpenSearch/Elasticsearch."""
        lines: list[str] = []
        for event in events:
            action = {"index": {"_index": self._index_name, "_id": event.event_id}}
            doc: dict[str, Any] = {
                "event_id": event.event_id,
                "timestamp": event.timestamp,
                "source": event.source,
                "event_type": event.event_type,
                "severity": event.severity.value,
                "host": event.host,
                "message": event.message,
                "source_ip": event.source_ip,
                "tags": list(event.tags),
            }
            lines.append(json.dumps(action, ensure_ascii=False))
            lines.append(json.dumps(doc, ensure_ascii=False))
        return ("\n".join(lines) + "\n") if lines else ""
