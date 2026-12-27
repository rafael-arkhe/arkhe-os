"""Configuração pytest para incluir cybersecurity-labs no sys.path."""

from __future__ import annotations

import sys
from pathlib import Path

LABS_ROOT = Path(__file__).resolve().parents[1]
if str(LABS_ROOT) not in sys.path:
    sys.path.insert(0, str(LABS_ROOT))
