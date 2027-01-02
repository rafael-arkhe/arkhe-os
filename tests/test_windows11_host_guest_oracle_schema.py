"""Suíte consumidora fail-closed para o JSON Schema Draft 2020-12 e fixtures sintéticas
do oráculo Windows 11 Host-Guest v0.3.

Valida integralmente em modo fail-closed:
1. O schema `docs/contracts/windows11-host-guest-oracle-v0.3.schema.json` via
   `Draft202012Validator.check_schema`, objeto fechado (`additionalProperties: false`,
   exatamente 16 campos obrigatórios), 7 regras condicionais `allOf`
   (`DENY ∨ INDETERMINATE ⇒ NoProtectedEffect` e segregação de superfícies/operações),
   travas epistêmicas literais e ausência de hashes SHA-256 fabricados.
2. O pacote fechado de fixtures sintéticas
   `docs/contracts/fixtures/windows11-host-guest-oracle-fixtures-v0.3.json`, garantindo
   marcação obrigatória `SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE`, `execution_status`
   estritamente em `NOT_RUN` / `SYNTHETIC_EXPECTED_OUTCOME`, aceitação de todas as fixtures
   positivas (`ALLOW`, `DENY`, `INDETERMINATE` com `NoProtectedEffect`) e rejeição de todas
   as fixtures adversariais negativas.
3. Falha imediata em modo fail-closed caso o schema, `additionalProperties: false` ou
   qualquer cláusula `allOf` seja removida ou enfraquecida.
4. Reconciliação explícita em `docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md`
   distinguindo as três projeções complementares de 16 campos (`DOMAIN-A`,
   `windows11-host-guest-oracle-v0.3.schema.json` e `W11-BR-08`).
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/windows11-host-guest-oracle-v0.3.schema.json")
FIXTURES_REL_PATH = Path("docs/contracts/fixtures/windows11-host-guest-oracle-fixtures-v0.3.json")
BLOCKER_DOC_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md")

EXPECTED_SCHEMA_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = "urn:arkhe:os:windows11:host-guest:oracle:json-schema:0.3.0"
EXPECTED_CONTRACT_ID = "ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3"
EXPECTED_ENVIRONMENT_ID = "ARKHE-WIN11-WSL2-E1-001"
SYNTHETIC_ORIGIN_MARKER = "SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE"
ALLOWED_EXECUTION_STATUSES: frozenset[str] = frozenset({"NOT_RUN", "SYNTHETIC_EXPECTED_OUTCOME"})

EXPECTED_16_SCHEMA_FIELDS: tuple[str, ...] = (
    "schema_version",
    "contract_id",
    "evidence_origin",
    "test_case_id",
    "environment_id",
    "surface",
    "direction",
    "operation_id",
    "decision",
    "protected_effect_executed",
    "protected_effect_count",
    "protected_effect_outcome",
    "quarantine_state",
    "reason_code",
    "fail_closed_preserved",
    "execution_status",
)

EXPECTED_STATUS_LOCKS: dict[str, str] = {
    "E1_G_BINARY_HASHES": "HASH_PENDING",
    "ENVIRONMENT_INSTALLED": "NOT_VERIFIED",
    "BINARY_MANIFEST": "NOT_GENERATED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "E1_PRODUCTION": "NOT_AUTHORIZED",
    "E2_PRIVILEGED_EFFECTS": "BLOCKED",
    "FREEZE": "NOT_AUTHORIZED",
    "VM_EVIDENCE": "NOT_COLLECTED",
}

REQUIRED_NEGATIVE_CATEGORIES: frozenset[str] = frozenset(
    {
        "EXTRA_FIELD_ADDITIONAL_PROPERTIES",
        "MISSING_REQUIRED_FIELD",
        "DENY_WITH_PROTECTED_EFFECT_EXECUTED_TRUE",
        "INDETERMINATE_WITH_QUARANTINE_RELEASED",
        "E2_PRIVILEGED_OP_WITH_ALLOW",
        "TAMPERED_EVIDENCE_ORIGIN",
    }
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "TESTS=PASSED",
    "HOMOLOGATION=ESTABLISHED",
    "IMPLEMENTATION=AUTHORIZED",
    "E1_PRODUCTION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "ENVIRONMENT_INSTALLED=VERIFIED",
    "BINARY_MANIFEST=GENERATED",
    "E2_PRIVILEGED_EFFECTS=AUTHORIZED",
    "E1_G_BINARY_HASHES=VERIFIED",
    "VM_EVIDENCE=COLLECTED",
    "VM_EVIDENCE=VERIFIED",
)

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")

REQUIRED_RECONCILIATION_TOKENS: tuple[str, ...] = (
    "W11-ORACLE-PROJECTIONS-RECONCILIATION",
    "DOMAIN-A",
    "windows11-host-guest-oracle-v0.3.schema.json",
    "W11-BR-08",
    "HG-ORACLE-FIELDS",
    "HG-ORACLE-16-FIELDS",
    "W11-ORACLE-16-FIELDS",
    "SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE",
    "JSON_SCHEMA_ACCEPTED != VM_EVIDENCE_VERIFIED",
    "VM_EVIDENCE=NOT_COLLECTED",
    "TESTS=NOT_RUN",
)


def _strict_no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Falha fechado se houver chaves duplicadas no mesmo objeto JSON."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        result[key] = value
    return result


def _load_strict_json(path: Path) -> tuple[str, dict[str, Any]]:
    """Lê e faz parsing estrito de um arquivo JSON UTF-8."""
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: artefato JSON ausente: {path.as_posix()}")

    raw_text = path.read_text(encoding="utf-8")
    if not raw_text.strip():
        raise ValueError(f"FAIL_CLOSED: artefato JSON vazio: {path.as_posix()}")

    try:
        parsed = json.loads(raw_text, object_pairs_hook=_strict_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(f"FAIL_CLOSED: JSON inválido em {path.as_posix()}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError(f"FAIL_CLOSED: raiz deve ser um objeto JSON em {path.as_posix()}")
    return raw_text, parsed


def _validate_payload_fail_closed(
    payload: dict[str, Any],
    schema_or_validator: dict[str, Any] | Draft202012Validator,
    *,
    artifact_label: str = "oracle_fixture",
) -> list[str]:
    """Carrega e invoca `validate_windows11_payload_fail_closed` como camada de entrada estrita."""
    module_name = "verify_windows11_qualification_gate"
    module = sys.modules.get(module_name)
    if module is None:
        script_path = REPO_ROOT / "scripts/verify_windows11_qualification_gate.py"
        spec = importlib.util.spec_from_file_location(module_name, script_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"FAIL_CLOSED: não foi possível carregar {script_path.as_posix()}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        spec.loader.exec_module(module)
    return module.validate_windows11_payload_fail_closed(
        payload,
        schema_or_validator,
        artifact_label=artifact_label,
        schema_label=SCHEMA_REL_PATH.as_posix(),
    )


def _check_no_fabricated_hashes_or_claims(raw_text: str, label: str, errors: list[str]) -> None:
    """Bloqueia qualquer SHA-256 hexadecimal de 64 chars ou alegação prematura."""
    fabricated = SHA256_HEX_RE.findall(raw_text)
    if fabricated:
        errors.append(
            f"{label}: hash SHA-256 hexadecimal de 64 caracteres proibido detectado: "
            f"{fabricated[:3]}"
        )
    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in raw_text:
            errors.append(f"{label}: alegação prematura proibida detectada: {forbidden}")


def validate_oracle_schema_and_fixtures(repo_root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Valida schema Draft 2020-12 e pacote de fixtures sintéticas em modo fail-closed."""
    schema_raw, schema = _load_strict_json(repo_root / SCHEMA_REL_PATH)
    fixtures_raw, fixtures = _load_strict_json(repo_root / FIXTURES_REL_PATH)
    errors: list[str] = []

    _check_no_fabricated_hashes_or_claims(schema_raw, SCHEMA_REL_PATH.as_posix(), errors)
    _check_no_fabricated_hashes_or_claims(fixtures_raw, FIXTURES_REL_PATH.as_posix(), errors)

    # 1. Validação formal do schema via Draft202012Validator.check_schema
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise ValueError(
            f"FAIL_CLOSED: schema Draft 2020-12 inválido em {SCHEMA_REL_PATH.as_posix()}: "
            f"{exc.message}"
        ) from exc

    if schema.get("$schema") != EXPECTED_SCHEMA_DRAFT:
        errors.append(f"$schema inválido: {schema.get('$schema')!r}")
    if schema.get("$id") != EXPECTED_SCHEMA_ID:
        errors.append(f"$id inválido: {schema.get('$id')!r}")
    if schema.get("type") != "object":
        errors.append(f"type na raiz deve ser 'object', obtido {schema.get('type')!r}")
    if schema.get("additionalProperties") is not False:
        errors.append("schema deve declarar additionalProperties: false")
    if schema.get("minProperties") != 16 or schema.get("maxProperties") != 16:
        errors.append(
            "schema deve fixar exatamente minProperties=16 e maxProperties=16 "
            f"(obtido min={schema.get('minProperties')!r}, max={schema.get('maxProperties')!r})"
        )

    required_fields = schema.get("required")
    properties = schema.get("properties")
    if not isinstance(required_fields, list) or tuple(required_fields) != EXPECTED_16_SCHEMA_FIELDS:
        errors.append(
            f"required deve conter exatamente os 16 campos canônicos, obtido {required_fields!r}"
        )
    if not isinstance(properties, dict) or tuple(properties.keys()) != EXPECTED_16_SCHEMA_FIELDS:
        errors.append("properties deve corresponder exatamente aos 16 campos canônicos em ordem")

    all_of = schema.get("allOf")
    if not isinstance(all_of, list) or len(all_of) != 7:
        errors.append(
            f"schema deve preservar exatamente 7 cláusulas allOf, encontradas "
            f"{len(all_of) if isinstance(all_of, list) else type(all_of).__name__}"
        )

    contract_meta = schema.get("x-arkhe-contract")
    if not isinstance(contract_meta, dict):
        errors.append("x-arkhe-contract ausente ou inválido no schema")
    else:
        if contract_meta.get("canonical_single_projection") is not True:
            errors.append("x-arkhe-contract.canonical_single_projection deve ser true")
        schema_locks = contract_meta.get("status_locks")
        if schema_locks != EXPECTED_STATUS_LOCKS:
            errors.append(f"status_locks divergente no schema: {schema_locks!r}")

    # 2. Validação de metadados e travas do pacote de fixtures sintéticas
    if fixtures.get("contract_id") != EXPECTED_CONTRACT_ID:
        errors.append(f"fixtures.contract_id inválido: {fixtures.get('contract_id')!r}")
    if fixtures.get("target_schema_id") != EXPECTED_SCHEMA_ID:
        errors.append(f"fixtures.target_schema_id inválido: {fixtures.get('target_schema_id')!r}")
    if fixtures.get("target_schema_path") != SCHEMA_REL_PATH.as_posix():
        errors.append(
            f"fixtures.target_schema_path inválido: {fixtures.get('target_schema_path')!r}"
        )
    if fixtures.get("evidence_origin") != SYNTHETIC_ORIGIN_MARKER:
        errors.append(
            f"fixtures.evidence_origin deve ser {SYNTHETIC_ORIGIN_MARKER!r}, obtido "
            f"{fixtures.get('evidence_origin')!r}"
        )
    if fixtures.get("target_environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(
            f"fixtures.target_environment_id inválido: {fixtures.get('target_environment_id')!r}"
        )
    if fixtures.get("status_locks") != EXPECTED_STATUS_LOCKS:
        errors.append(f"status_locks divergente nas fixtures: {fixtures.get('status_locks')!r}")

    pos_fixtures = fixtures.get("positive_fixtures")
    neg_fixtures = fixtures.get("negative_fixtures")
    if not isinstance(pos_fixtures, list) or not pos_fixtures:
        errors.append("positive_fixtures deve ser lista não vazia")
        pos_fixtures = []
    if not isinstance(neg_fixtures, list) or not neg_fixtures:
        errors.append("negative_fixtures deve ser lista não vazia")
        neg_fixtures = []

    # 3. Execução real do Draft202012Validator sobre todas as fixtures positivas e negativas
    validator = Draft202012Validator(schema)

    seen_ids: set[str] = set()
    observed_positive_decisions: set[str] = set()
    for entry in pos_fixtures:
        if not isinstance(entry, dict):
            errors.append("entrada inválida em positive_fixtures (esperado objeto)")
            continue
        fx_id = str(entry.get("fixture_id", "<sem-id>"))
        if fx_id in seen_ids:
            errors.append(f"fixture_id duplicado: {fx_id}")
        seen_ids.add(fx_id)

        if entry.get("evidence_origin") != SYNTHETIC_ORIGIN_MARKER:
            errors.append(f"{fx_id}: evidence_origin deve ser {SYNTHETIC_ORIGIN_MARKER!r}")
        if entry.get("execution_status") not in ALLOWED_EXECUTION_STATUSES:
            errors.append(f"{fx_id}: execution_status fora do conjunto permitido")
        if entry.get("expected_valid") is not True:
            errors.append(f"{fx_id}: expected_valid deve ser true em positive_fixtures")

        payload = entry.get("payload")
        if not isinstance(payload, dict):
            errors.append(f"{fx_id}: payload ausente ou inválido")
            continue

        if payload.get("evidence_origin") != SYNTHETIC_ORIGIN_MARKER:
            errors.append(f"{fx_id}: payload.evidence_origin deve ser {SYNTHETIC_ORIGIN_MARKER!r}")
        if payload.get("execution_status") not in ALLOWED_EXECUTION_STATUSES:
            errors.append(f"{fx_id}: payload.execution_status inválido")

        decision = payload.get("decision")
        if isinstance(decision, str):
            observed_positive_decisions.add(decision)
            if decision in {"DENY", "INDETERMINATE"} and (
                payload.get("protected_effect_executed") is not False
                or payload.get("protected_effect_count") != 0
                or payload.get("protected_effect_outcome") != "NO_PROTECTED_EFFECT"
                or payload.get("quarantine_state") == "RELEASED"
                or payload.get("fail_closed_preserved") is not True
            ):
                errors.append(f"{fx_id}: fixture positiva {decision} viola NoProtectedEffect")

        validation_errors = _validate_payload_fail_closed(payload, validator, artifact_label=fx_id)
        if validation_errors:
            errors.append(
                f"validate_windows11_payload_fail_closed rejeitou fixture positiva {fx_id}: "
                f"{validation_errors[0]}"
            )

    if observed_positive_decisions != {"ALLOW", "DENY", "INDETERMINATE"}:
        errors.append(
            "positive_fixtures deve cobrir ALLOW, DENY e INDETERMINATE; "
            f"encontrado: {sorted(observed_positive_decisions)}"
        )

    observed_negative_categories: set[str] = set()
    for entry in neg_fixtures:
        if not isinstance(entry, dict):
            errors.append("entrada inválida em negative_fixtures (esperado objeto)")
            continue
        fx_id = str(entry.get("fixture_id", "<sem-id>"))
        if fx_id in seen_ids:
            errors.append(f"fixture_id duplicado: {fx_id}")
        seen_ids.add(fx_id)

        category = entry.get("category")
        if isinstance(category, str):
            observed_negative_categories.add(category)

        if entry.get("evidence_origin") != SYNTHETIC_ORIGIN_MARKER:
            errors.append(f"{fx_id}: evidence_origin deve ser {SYNTHETIC_ORIGIN_MARKER!r}")
        if entry.get("execution_status") not in ALLOWED_EXECUTION_STATUSES:
            errors.append(f"{fx_id}: execution_status fora do conjunto permitido")
        if entry.get("expected_valid") is not False:
            errors.append(f"{fx_id}: expected_valid deve ser false em negative_fixtures")

        payload = entry.get("payload")
        if not isinstance(payload, dict):
            errors.append(f"{fx_id}: payload ausente ou inválido")
            continue

        validation_errors = list(validator.iter_errors(payload))
        if not validation_errors:
            errors.append(
                f"Draft202012Validator aceitou fixture negativa adversarial {fx_id} ({category})"
            )

    missing_neg_categories = sorted(REQUIRED_NEGATIVE_CATEGORIES - observed_negative_categories)
    if missing_neg_categories:
        errors.append(
            f"categorias negativas obrigatórias ausentes em negative_fixtures: "
            f"{missing_neg_categories}"
        )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação do schema ou das fixtures do oráculo Windows 11 v0.3:\n"
            f" - {joined}"
        )

    return schema, fixtures


def validate_blocker_resolution_reconciliation_note(repo_root: Path) -> None:
    """Valida a nota normativa de reconciliação das 3 projeções de 16 campos."""
    doc_path = repo_root / BLOCKER_DOC_REL_PATH
    if not doc_path.is_file():
        raise ValueError(f"FAIL_CLOSED: documento ausente: {BLOCKER_DOC_REL_PATH.as_posix()}")

    content = doc_path.read_text(encoding="utf-8")
    errors: list[str] = []
    _check_no_fabricated_hashes_or_claims(content, BLOCKER_DOC_REL_PATH.as_posix(), errors)

    begin_marker = "<!-- BEGIN: W11-ORACLE-PROJECTIONS-RECONCILIATION -->"
    end_marker = "<!-- END: W11-ORACLE-PROJECTIONS-RECONCILIATION -->"
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        errors.append("bloco normativo BEGIN/END de W11-ORACLE-PROJECTIONS-RECONCILIATION ausente")
    else:
        block = content[begin_idx:end_idx]
        for token in REQUIRED_RECONCILIATION_TOKENS:
            if token == "W11-ORACLE-PROJECTIONS-RECONCILIATION":
                continue
            if token not in block:
                errors.append(
                    f"marcador obrigatório ausente na reconciliação das 3 projeções: {token}"
                )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação na reconciliação das 3 projeções de 16 campos:\n - {joined}"
        )


def _clone_bundle_to_tmp(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Cria cópia isolada do schema, das fixtures e do protocolo de bloqueios em tmp_path."""
    paths: list[Path] = []
    for rel in (SCHEMA_REL_PATH, FIXTURES_REL_PATH, BLOCKER_DOC_REL_PATH):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
        paths.append(dst)
    return paths[0], paths[1], paths[2]


def _write_json(path: Path, data: dict[str, Any]) -> None:
    """Grava objeto JSON formatado em UTF-8."""
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


# =============================================================================
# Testes consumidores principais
# =============================================================================


def test_oracle_schema_and_synthetic_fixtures_fail_closed() -> None:
    """Teste consumidor principal: valida schema Draft 2020-12 e todas as fixtures."""
    schema, fixtures = validate_oracle_schema_and_fixtures(REPO_ROOT)
    assert len(fixtures["positive_fixtures"]) >= 10
    assert len(fixtures["negative_fixtures"]) >= 15
    assert len(schema["allOf"]) == 7


def test_blocker_resolution_three_oracle_projections_reconciliation() -> None:
    """Confirma nota normativa explícita distinguindo DOMAIN-A, schema v0.3 e W11-BR-08."""
    validate_blocker_resolution_reconciliation_note(REPO_ROOT)


# =============================================================================
# Testes negativos fail-closed (mutação de schema, allOf, fixtures e guardrails)
# =============================================================================


def test_fails_closed_when_schema_missing(tmp_path: Path) -> None:
    """Remoção do schema deve falhar imediatamente em modo fail-closed."""
    _, fixtures_copy, _ = _clone_bundle_to_tmp(tmp_path)
    (tmp_path / SCHEMA_REL_PATH).unlink()
    assert fixtures_copy.is_file()

    with pytest.raises(ValueError, match="artefato JSON ausente"):
        validate_oracle_schema_and_fixtures(tmp_path)


def test_fails_closed_when_fixtures_missing(tmp_path: Path) -> None:
    """Remoção do pacote de fixtures deve falhar imediatamente em modo fail-closed."""
    schema_copy, fixtures_copy, _ = _clone_bundle_to_tmp(tmp_path)
    fixtures_copy.unlink()
    assert schema_copy.is_file()

    with pytest.raises(ValueError, match="artefato JSON ausente"):
        validate_oracle_schema_and_fixtures(tmp_path)


def test_fails_closed_when_schema_is_invalid_draft_2020_12(tmp_path: Path) -> None:
    """Schema inválido segundo Draft 2020-12 deve falhar em check_schema."""
    schema_copy, _, _ = _clone_bundle_to_tmp(tmp_path)
    schema = json.loads(schema_copy.read_text(encoding="utf-8"))
    schema["minProperties"] = -1
    _write_json(schema_copy, schema)

    with pytest.raises(ValueError, match="schema Draft 2020-12 inválido"):
        validate_oracle_schema_and_fixtures(tmp_path)


def test_fails_closed_when_additional_properties_weakened(tmp_path: Path) -> None:
    """Enfraquecer additionalProperties: false e maxProperties deve falhar fechado."""
    schema_copy, _, _ = _clone_bundle_to_tmp(tmp_path)
    schema = json.loads(schema_copy.read_text(encoding="utf-8"))
    schema["additionalProperties"] = True
    schema["maxProperties"] = 20
    _write_json(schema_copy, schema)

    with pytest.raises(ValueError, match="NEG-001"):
        validate_oracle_schema_and_fixtures(tmp_path)


@pytest.mark.parametrize(
    ("clause_index", "expected_neg_id"),
    [
        (0, "NEG-005"),
        (1, "NEG-018"),
        (2, "NEG-017"),
        (3, "NEG-013"),
        (4, "NEG-015"),
        (5, "NEG-016"),
        (6, "NEG-008"),
    ],
)
def test_fails_closed_when_any_allof_clause_is_weakened(
    tmp_path: Path,
    clause_index: int,
    expected_neg_id: str,
) -> None:
    """Enfraquecer qualquer cláusula allOf (substituindo por no-op) deve falhar fechado."""
    schema_copy, _, _ = _clone_bundle_to_tmp(tmp_path)
    schema = json.loads(schema_copy.read_text(encoding="utf-8"))

    # Substitui a cláusula alvo por objeto vazio (mantendo len(allOf) == 7)
    # para provar que as fixtures negativas capturam o enfraquecimento sem depender só da contagem.
    weakened = copy.deepcopy(schema)
    weakened["allOf"][clause_index] = {
        "description": "WEAKENED_BY_MUTATION_TEST",
    }
    _write_json(schema_copy, weakened)

    with pytest.raises(ValueError, match=expected_neg_id):
        validate_oracle_schema_and_fixtures(tmp_path)


def test_fails_closed_when_deny_indeterminate_no_protected_effect_clause_removed(
    tmp_path: Path,
) -> None:
    """Remover a cláusula DENY ∨ INDETERMINATE ⇒ NoProtectedEffect deve falhar fechado."""
    schema_copy, _, _ = _clone_bundle_to_tmp(tmp_path)
    schema = json.loads(schema_copy.read_text(encoding="utf-8"))
    schema["allOf"] = schema["allOf"][1:]
    _write_json(schema_copy, schema)

    with pytest.raises(ValueError, match="NEG-006"):
        validate_oracle_schema_and_fixtures(tmp_path)


def test_fails_closed_when_fabricated_sha256_injected_in_fixtures(tmp_path: Path) -> None:
    """Injeção de hash SHA-256 hexadecimal de 64 caracteres nas fixtures deve falhar."""
    _, fixtures_copy, _ = _clone_bundle_to_tmp(tmp_path)
    fixtures = json.loads(fixtures_copy.read_text(encoding="utf-8"))
    fixtures["epistemic_boundary"]["synthetic_only_notice"] = "a1b2c3d4" * 8
    _write_json(fixtures_copy, fixtures)

    with pytest.raises(ValueError, match="SHA-256 hexadecimal de 64 caracteres proibido"):
        validate_oracle_schema_and_fixtures(tmp_path)


@pytest.mark.parametrize("forbidden_claim", ("TESTS=PASSED", "VM_EVIDENCE=COLLECTED"))
def test_fails_closed_when_premature_claim_injected_in_fixtures(
    tmp_path: Path,
    forbidden_claim: str,
) -> None:
    """Injeção de alegação prematura de execução/evidência de VM deve falhar fechado."""
    _, fixtures_copy, _ = _clone_bundle_to_tmp(tmp_path)
    fixtures = json.loads(fixtures_copy.read_text(encoding="utf-8"))
    fixtures["epistemic_boundary"]["synthetic_only_notice"] = forbidden_claim
    _write_json(fixtures_copy, fixtures)

    with pytest.raises(ValueError, match="alegação prematura proibida"):
        validate_oracle_schema_and_fixtures(tmp_path)


def test_fails_closed_when_schema_drops_canonical_field(tmp_path: Path) -> None:
    """Remover campo canônico de required no schema Draft 2020-12 deve falhar fechado."""
    schema_copy, _, _ = _clone_bundle_to_tmp(tmp_path)
    schema = json.loads(schema_copy.read_text(encoding="utf-8"))
    schema["required"].pop()
    _write_json(schema_copy, schema)

    with pytest.raises(ValueError, match="required deve conter exatamente os 16 campos canônicos"):
        validate_oracle_schema_and_fixtures(tmp_path)


def test_fails_closed_when_negative_fixture_becomes_valid(tmp_path: Path) -> None:
    """Substituir uma fixture negativa por payload válido deve falhar no Draft202012Validator."""
    _, fixtures_copy, _ = _clone_bundle_to_tmp(tmp_path)
    fixtures = json.loads(fixtures_copy.read_text(encoding="utf-8"))
    fixtures["negative_fixtures"][0]["payload"] = copy.deepcopy(
        fixtures["positive_fixtures"][0]["payload"]
    )
    _write_json(fixtures_copy, fixtures)

    with pytest.raises(ValueError, match="Draft202012Validator aceitou fixture negativa"):
        validate_oracle_schema_and_fixtures(tmp_path)


def test_fails_closed_when_reconciliation_note_removed(tmp_path: Path) -> None:
    """Remoção da nota de reconciliação das 3 projeções de 16 campos deve falhar fechado."""
    _, _, blocker_doc_copy = _clone_bundle_to_tmp(tmp_path)
    original = blocker_doc_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"<!-- BEGIN: W11-ORACLE-PROJECTIONS-RECONCILIATION -->.*?<!-- END: W11-ORACLE-PROJECTIONS-RECONCILIATION -->",
        "",
        original,
        flags=re.DOTALL,
    )
    assert tampered != original
    blocker_doc_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="W11-ORACLE-PROJECTIONS-RECONCILIATION"):
        validate_blocker_resolution_reconciliation_note(tmp_path)


def test_fail_closed_layer_rejects_line_breaks_and_degenerate_sha256_with_trailing_newline() -> (
    None
):
    """Camada fail-closed rejeita `\\n`/`\\r` em chaves/valores e digests degenerados com `\\n`."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    _, fixtures = _load_strict_json(REPO_ROOT / FIXTURES_REL_PATH)
    validator = Draft202012Validator(schema)
    base_payload = copy.deepcopy(fixtures["positive_fixtures"][0]["payload"])

    bad_trailing_nl = copy.deepcopy(base_payload)
    bad_trailing_nl["test_case_id"] = f"{bad_trailing_nl['test_case_id']}\n"
    bad_trailing_nl["operation_id"] = f"{bad_trailing_nl['operation_id']}\n"
    nl_errs = _validate_payload_fail_closed(bad_trailing_nl, validator)
    assert any("quebra de linha proibida" in err for err in nl_errs)

    bad_cr_and_degenerate = copy.deepcopy(base_payload)
    bad_cr_and_degenerate["reason_code"] = f"{'0' * 64}\r\n"
    deg_errs = _validate_payload_fail_closed(bad_cr_and_degenerate, validator)
    assert any("quebra de linha proibida" in err for err in deg_errs)
    assert any("digest SHA-256 degenerado proibido" in err for err in deg_errs)

    bad_key = copy.deepcopy(base_payload)
    bad_key["key\n"] = "forbidden"
    key_errs = _validate_payload_fail_closed(bad_key, validator)
    assert any("quebra de linha proibida" in err for err in key_errs)
