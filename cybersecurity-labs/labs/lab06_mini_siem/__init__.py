"""Lab 06 — Mini SIEM Dashboard."""

from __future__ import annotations

from labs.lab06_mini_siem.compose_validator import (
    validate_compose_hardening,
    validate_dockerfile_hardening,
)
from labs.lab06_mini_siem.ingestor import MiniSiemIngestor

__all__ = [
    "MiniSiemIngestor",
    "validate_compose_hardening",
    "validate_dockerfile_hardening",
]
