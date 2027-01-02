"""Suíte consumidora fail-closed para ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1.

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1.schema.json`
sob `python3 -O` (usando `_require`, imune à remoção de `assert`), cobrindo os
8 perfis discriminados de subordinação de runtimes e gateways externos ao Arkhe-OS.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1.schema.json"
)
WORKFLOW_REL_PATH = Path(".github/workflows/contracts-guard.yml")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v0.1/"
    "ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1.schema.json"
)
EXPECTED_CONTRACT_ID = "ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1"
EXPECTED_PROFILES: tuple[str, ...] = (
    "ARKHE-AGI-SSH-GATEWAY-SPEC-v0.1",
    "ARKHE-AGENSH-INTEGRATION-CONTRACT-v0.1",
    "ARKHE-LANGGRAPH-INTEGRATION-CONTRACT-v0.1",
    "ARKHE-E2B-INTEGRATION-CONTRACT-v0.1",
    "ARKHE-ADK-INTEGRATION-CONTRACT-v0.1",
    "ARKHE-OPENHANDS-INTEGRATION-CONTRACT-v0.1",
    "ARKHE-OPENAI-AGENTS-INTEGRATION-CONTRACT-v0.1",
    "ARKHE-PYDANTIC-AI-INTEGRATION-CONTRACT-v0.1",
)
EXPECTED_EPISTEMIC_LOCKS: dict[str, str] = {
    "epistemic_status": "SPECIFIED_DRAFT",
    "CROSS_CONTRACT_SEMANTIC_CONSISTENCY": "NOT_ESTABLISHED",
    "FORMAL_VERIFICATION": "NOT_PERFORMED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
}
EXPECTED_READONLY_SCHEMA_PATHS: tuple[str, ...] = (
    "docs/contracts/AOS-AUTH-001.schema.json",
    "docs/contracts/AOS-EFFECT-001.schema.json",
    "docs/contracts/AOS-RECOVERY-001.schema.json",
    "docs/contracts/AOS-PROVENANCE-001.schema.json",
    "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json",
    "docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json",
)


def _require(condition: bool, message: str) -> None:
    """Asserção explícita imune a `python3 -O` (`PYTHONOPTIMIZE=1`)."""
    if not condition:
        raise AssertionError(message)


def _load_schema(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    schema_path = repo_root / SCHEMA_REL_PATH
    _require(
        schema_path.is_file(),
        f"FAIL_CLOSED: schema de subordinação ausente em {SCHEMA_REL_PATH.as_posix()}",
    )
    return json.loads(schema_path.read_text(encoding="utf-8"))


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    """Verifica recursivamente que todo nó `type: object` declara `additionalProperties: false`."""
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            errors.append(f"{path}: nó de objeto sem additionalProperties: false")
        for key, value in node.items():
            if key in ("x-arkhe-contract", "x-aos-contract"):
                continue
            _check_closed_objects(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", errors)


def test_schema_is_valid_draft_2020_12_and_recursively_closed() -> None:
    schema = _load_schema()
    Draft202012Validator.check_schema(schema)
    _require(schema.get("$schema") == EXPECTED_DRAFT, "$schema deve ser Draft 2020-12")
    _require(schema.get("$id") == EXPECTED_SCHEMA_ID, "$id divergente do canônico")

    errors: list[str] = []
    _check_closed_objects(schema, "$", errors)
    _require(not errors, f"Objetos abertos encontrados no schema: {errors}")


def test_schema_metadata_epistemic_locks_and_readonly_refs() -> None:
    schema = _load_schema()
    meta = schema.get("x-arkhe-contract")
    _require(isinstance(meta, dict), "x-arkhe-contract ausente")
    _require(meta.get("contract_id") == EXPECTED_CONTRACT_ID, "contract_id divergente")
    _require(
        meta.get("epistemic_locks") == EXPECTED_EPISTEMIC_LOCKS,
        f"Travas epistêmicas divergentes: {meta.get('epistemic_locks')}",
    )
    _require(meta.get("pqc_cutoff_date") == "2028-01-01", "Corte PQC deve ser 2028-01-01")
    _require(meta.get("gate_g0_mutation_allowed") is False, "Mutação Gate G0 deve ser proibida")

    profiles = meta.get("discriminated_profiles", [])
    profile_ids = tuple(item["profile_id"] for item in profiles)
    _require(
        profile_ids == EXPECTED_PROFILES,
        f"Inventário de 8 perfis divergente: {profile_ids}",
    )

    for rel_path in EXPECTED_READONLY_SCHEMA_PATHS:
        target = REPO_ROOT / rel_path
        _require(target.is_file(), f"Contrato somente-leitura referenciado ausente: {rel_path}")
