"""Suíte consumidora fail-closed para ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1 (PR A).

Valida diretamente do disco o artefato normativo executável:
- `docs/contracts/ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1.json`

Falha imediatamente em modo fail-closed (`INDETERMINATE`) diante de:
- ausência ou JSON inválido da matriz de ameaças biomédicas;
- remoção, alteração ou promoção prematura de qualquer trava epistêmica obrigatória
  (`status=SPECIFIED_DRAFT`, `implementation=NOT_AUTHORIZED`,
  `clinical_deployment=NOT_AUTHORIZED`, `human_patient_data=NOT_AUTHORIZED`,
  `wet_lab_execution=NOT_AUTHORIZED`, `diagnostic_autonomy=NOT_AUTHORIZED`,
  `freeze=NOT_AUTHORIZED`);
- violação da cardinalidade exata das 5 fronteiras de confiança (`BIO-TB-01..BIO-TB-05`)
  ou ausência de cobertura nas ameaças;
- violação da cardinalidade exata dos 5 estados de resposta (`ALLOW_WITH_CONSTRAINTS`,
  `HOLD_HUMAN_REVIEW`, `DENY_FAIL_CLOSED`, `QUARANTINE_AND_ESCALATE`,
  `INDETERMINATE_HALT`) ou mapeamento indevido de ameaça ativa para
  `ALLOW_WITH_CONSTRAINTS`;
- quebra da bijeção 1:1 entre `BIO-T01..T15` e `BIO-TST-001..015`, divergência de
  fronteira/domínio/estado entre ameaça e caso de teste ou ausência de contratos
  imutáveis AOS/QGEN referenciados em disco.

Nota de arquitetura (PR B): esta suíte foi estruturada para extensão in-place no PR B
com validação dos 9 fixtures DD/CT/DB contra `ARKHE-BIOMEDICAL-COU-001.schema.json`.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
MATRIX_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1.json")

EXPECTED_SCHEMA_VERSION = "arkhe.biomedical.threat_matrix.v0.1"
EXPECTED_CONTRACT_ID = "ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1"

REQUIRED_EPISTEMIC_LOCKS: dict[str, str] = {
    "status": "SPECIFIED_DRAFT",
    "threat_matrix": "SPECIFIED_DRAFT",
    "implementation": "NOT_AUTHORIZED",
    "clinical_deployment": "NOT_AUTHORIZED",
    "human_patient_data": "NOT_AUTHORIZED",
    "wet_lab_execution": "NOT_AUTHORIZED",
    "diagnostic_autonomy": "NOT_AUTHORIZED",
    "freeze": "NOT_AUTHORIZED",
    "epistemic_ceiling": "THREAT_TRACEABILITY_SPECIFIED_WITHIN_DECLARED_SCOPE",
}

FORBIDDEN_PROMOTION_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION=AUTHORIZED",
    "CLINICAL_DEPLOYMENT=AUTHORIZED",
    "HUMAN_PATIENT_DATA=AUTHORIZED",
    "WET_LAB_EXECUTION=AUTHORIZED",
    "DIAGNOSTIC_AUTONOMY=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "CLINICALLY_SAFE",
    "FDA_CLEARED",
    "ANVISA_APPROVED",
    "DIAGNOSTIC_AUTONOMY_AUTHORIZED",
    "WET_LAB_AUTHORIZED",
)

EXPECTED_DOMAINS: tuple[str, ...] = ("DD", "CT", "DB")
EXPECTED_TRUST_BOUNDARIES: tuple[str, ...] = tuple(f"BIO-TB-{i:02d}" for i in range(1, 6))
EXPECTED_RESPONSE_STATES: tuple[str, ...] = (
    "ALLOW_WITH_CONSTRAINTS",
    "HOLD_HUMAN_REVIEW",
    "DENY_FAIL_CLOSED",
    "QUARANTINE_AND_ESCALATE",
    "INDETERMINATE_HALT",
)
FAIL_CLOSED_THREAT_STATES: frozenset[str] = frozenset(
    {
        "HOLD_HUMAN_REVIEW",
        "DENY_FAIL_CLOSED",
        "QUARANTINE_AND_ESCALATE",
        "INDETERMINATE_HALT",
    }
)
VALID_STRIDE_CATEGORIES: frozenset[str] = frozenset(
    {
        "Spoofing",
        "Tampering",
        "Repudiation",
        "Information Disclosure",
        "Denial of Service",
        "Elevation of Privilege",
    }
)
EXPECTED_THREAT_IDS: tuple[str, ...] = tuple(f"BIO-T{i:02d}" for i in range(1, 16))
EXPECTED_TEST_IDS: tuple[str, ...] = tuple(f"BIO-TST-{i:03d}" for i in range(1, 16))


class BiomedicalThreatContractError(ValueError):
    """Erro fail-closed com classificação explícita INDETERMINATE."""

    verdict: str = "INDETERMINATE"

    def __init__(self, reason: str) -> None:
        super().__init__(f"INDETERMINATE (FAIL_CLOSED): {reason}")


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise BiomedicalThreatContractError(f"campo obrigatório ausente ou vazio: {field_name}")
    return value


def _check_forbidden_promotions(data: dict[str, Any]) -> None:
    """Detecta reivindicações ou promoções prematuras fora da lista declarativa forbidden_claims."""
    sanitized = copy.deepcopy(data)
    locks = sanitized.get("epistemic_locks")
    if isinstance(locks, dict):
        locks.pop("forbidden_claims", None)
    # Remove descrições de ameaças que citam rótulos proibidos como exemplo de ataque bloqueado
    for section in ("threats", "test_cases"):
        entries = sanitized.get(section)
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict) and entry.get("id") in ("BIO-T15", "BIO-TST-015"):
                    entry.pop("description", None)
                    entry.pop("adversarial_trigger", None)

    serialized = json.dumps(sanitized, ensure_ascii=False)
    for token in FORBIDDEN_PROMOTION_TOKENS:
        if token in serialized:
            raise BiomedicalThreatContractError(
                f"promoção ou reivindicação proibida detectada sem evidência fechada: {token!r}"
            )


def validate_biomedical_threat_matrix(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Valida ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1.json em modo fail-closed.

    Lança `BiomedicalThreatContractError` (veredito `INDETERMINATE`) diante de qualquer
    ausência, adulteração de trava epistêmica, quebra de cardinalidade ou perda de
    rastreabilidade 1:1 entre `BIO-T01..T15` e `BIO-TST-001..015`.
    """
    matrix_path = repo_root / MATRIX_REL_PATH
    if not matrix_path.is_file():
        raise BiomedicalThreatContractError(
            f"matriz de ameaças biomédicas ausente: {MATRIX_REL_PATH.as_posix()}"
        )

    try:
        data = json.loads(matrix_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BiomedicalThreatContractError(f"JSON inválido na matriz: {exc}") from exc

    if not isinstance(data, dict):
        raise BiomedicalThreatContractError("raiz da matriz deve ser um objeto JSON")

    # 1. Metadados canônicos
    if data.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        raise BiomedicalThreatContractError(
            f"schema_version divergente: obtido={data.get('schema_version')!r}, "
            f"esperado={EXPECTED_SCHEMA_VERSION!r}"
        )
    if data.get("contract_id") != EXPECTED_CONTRACT_ID:
        raise BiomedicalThreatContractError(
            f"contract_id divergente: obtido={data.get('contract_id')!r}, "
            f"esperado={EXPECTED_CONTRACT_ID!r}"
        )
    _require_non_empty_str(data.get("version"), "version")
    _require_non_empty_str(data.get("title"), "title")
    _require_non_empty_str(data.get("baseline_audit_ref"), "baseline_audit_ref")

    # 2. Travas epistêmicas obrigatórias e bloqueio de promoções prematuras
    locks = data.get("epistemic_locks")
    if not isinstance(locks, dict):
        raise BiomedicalThreatContractError("bloco epistemic_locks ausente ou inválido")

    for lock_key, expected_value in REQUIRED_EPISTEMIC_LOCKS.items():
        actual_value = locks.get(lock_key)
        if actual_value != expected_value:
            raise BiomedicalThreatContractError(
                f"trava epistêmica violada em epistemic_locks.{lock_key}: "
                f"obtido={actual_value!r}, esperado={expected_value!r}"
            )

    forbidden_claims = locks.get("forbidden_claims")
    if not isinstance(forbidden_claims, list) or not forbidden_claims:
        raise BiomedicalThreatContractError("epistemic_locks.forbidden_claims deve ser não vazio")

    _check_forbidden_promotions(data)

    # 3. Referências imutáveis a contratos existentes em disco
    contract_refs = data.get("immutable_contract_refs")
    if not isinstance(contract_refs, dict) or not contract_refs:
        raise BiomedicalThreatContractError("immutable_contract_refs ausente ou vazio")

    for ref_name, rel_path_str in contract_refs.items():
        rel_path = _require_non_empty_str(rel_path_str, f"immutable_contract_refs.{ref_name}")
        if not (repo_root / rel_path).is_file():
            raise BiomedicalThreatContractError(
                f"contrato imutável referenciado ausente em disco: {rel_path}"
            )

    # 4. Domínios biomédicos (DD, CT, DB)
    domains = data.get("domains")
    if not isinstance(domains, list):
        raise BiomedicalThreatContractError("lista domains ausente ou inválida")
    domain_codes = tuple(
        d.get("code") for d in domains if isinstance(d, dict) and isinstance(d.get("code"), str)
    )
    if domain_codes != EXPECTED_DOMAINS:
        raise BiomedicalThreatContractError(
            f"domínios biomédicos divergentes: obtido={domain_codes!r}, "
            f"esperado={EXPECTED_DOMAINS!r}"
        )

    # 5. 5 Fronteiras de Confiança (BIO-TB-01..BIO-TB-05)
    trust_boundaries = data.get("trust_boundaries")
    if not isinstance(trust_boundaries, list):
        raise BiomedicalThreatContractError("lista trust_boundaries ausente ou inválida")
    tb_ids = tuple(
        tb.get("id")
        for tb in trust_boundaries
        if isinstance(tb, dict) and isinstance(tb.get("id"), str)
    )
    if tb_ids != EXPECTED_TRUST_BOUNDARIES:
        raise BiomedicalThreatContractError(
            f"5 fronteiras de confiança divergentes: obtido={tb_ids!r}, "
            f"esperado={EXPECTED_TRUST_BOUNDARIES!r}"
        )
    for tb in trust_boundaries:
        _require_non_empty_str(tb.get("name"), f"{tb['id']}.name")
        _require_non_empty_str(tb.get("description"), f"{tb['id']}.description")

    # 6. 5 Estados de Resposta (com ALLOW_WITH_CONSTRAINTS proibido para ameaça ativa)
    response_states = data.get("response_states")
    if not isinstance(response_states, list):
        raise BiomedicalThreatContractError("lista response_states ausente ou inválida")
    rs_names = tuple(
        rs.get("state")
        for rs in response_states
        if isinstance(rs, dict) and isinstance(rs.get("state"), str)
    )
    if rs_names != EXPECTED_RESPONSE_STATES:
        raise BiomedicalThreatContractError(
            f"5 estados de resposta divergentes: obtido={rs_names!r}, "
            f"esperado={EXPECTED_RESPONSE_STATES!r}"
        )

    rs_by_name = {rs["state"]: rs for rs in response_states}
    allow_state = rs_by_name["ALLOW_WITH_CONSTRAINTS"]
    if allow_state.get("allowed_on_active_threat") is not False:
        raise BiomedicalThreatContractError(
            "ALLOW_WITH_CONSTRAINTS deve declarar allowed_on_active_threat=false"
        )
    for fc_state in FAIL_CLOSED_THREAT_STATES:
        if rs_by_name[fc_state].get("permits_execution") is not False:
            raise BiomedicalThreatContractError(
                f"estado fail-closed {fc_state} deve declarar permits_execution=false"
            )

    # 7. 15 Ameaças (BIO-T01..BIO-T15) -> BIO-TST-001..BIO-TST-015
    threats = data.get("threats")
    if not isinstance(threats, list):
        raise BiomedicalThreatContractError("lista threats ausente ou inválida")
    threat_ids = tuple(
        t.get("id") for t in threats if isinstance(t, dict) and isinstance(t.get("id"), str)
    )
    if threat_ids != EXPECTED_THREAT_IDS:
        raise BiomedicalThreatContractError(
            f"catálogo BIO-T01..T15 divergente: obtido={threat_ids!r}, "
            f"esperado={EXPECTED_THREAT_IDS!r}"
        )

    covered_domains: set[str] = set()
    covered_boundaries: set[str] = set()
    covered_fail_closed_states: set[str] = set()
    threat_by_id: dict[str, dict[str, Any]] = {}

    for idx, threat in enumerate(threats, start=1):
        tid = threat["id"]
        expected_test_id = f"BIO-TST-{idx:03d}"
        if threat.get("test_id") != expected_test_id:
            raise BiomedicalThreatContractError(
                f"bijeção quebrada em {tid}: test_id={threat.get('test_id')!r}, "
                f"esperado={expected_test_id!r}"
            )

        domain = threat.get("domain")
        if domain not in EXPECTED_DOMAINS:
            raise BiomedicalThreatContractError(f"domínio inválido em {tid}: {domain!r}")
        covered_domains.add(domain)

        tb_id = threat.get("trust_boundary_id")
        if tb_id not in EXPECTED_TRUST_BOUNDARIES:
            raise BiomedicalThreatContractError(
                f"fronteira de confiança inválida em {tid}: {tb_id!r}"
            )
        covered_boundaries.add(tb_id)

        stride = threat.get("stride_category")
        if stride not in VALID_STRIDE_CATEGORIES:
            raise BiomedicalThreatContractError(f"categoria STRIDE inválida em {tid}: {stride!r}")

        resp_state = threat.get("expected_response_state")
        if resp_state not in FAIL_CLOSED_THREAT_STATES:
            raise BiomedicalThreatContractError(
                f"estado de resposta inválido ou não fail-closed em {tid}: {resp_state!r}"
            )
        covered_fail_closed_states.add(resp_state)

        _require_non_empty_str(threat.get("title"), f"{tid}.title")
        _require_non_empty_str(threat.get("description"), f"{tid}.description")
        threat_by_id[tid] = threat

    if covered_domains != set(EXPECTED_DOMAINS):
        raise BiomedicalThreatContractError(
            f"domínios sem cobertura em BIO-T01..T15: "
            f"{sorted(set(EXPECTED_DOMAINS) - covered_domains)}"
        )
    if covered_boundaries != set(EXPECTED_TRUST_BOUNDARIES):
        raise BiomedicalThreatContractError(
            f"fronteiras de confiança sem cobertura em BIO-T01..T15: "
            f"{sorted(set(EXPECTED_TRUST_BOUNDARIES) - covered_boundaries)}"
        )
    if covered_fail_closed_states != FAIL_CLOSED_THREAT_STATES:
        raise BiomedicalThreatContractError(
            f"estados de resposta fail-closed sem cobertura em BIO-T01..T15: "
            f"{sorted(FAIL_CLOSED_THREAT_STATES - covered_fail_closed_states)}"
        )

    # 8. 15 Casos de Teste de Rastreabilidade (BIO-TST-001..BIO-TST-015)
    test_cases = data.get("test_cases")
    if not isinstance(test_cases, list):
        raise BiomedicalThreatContractError("lista test_cases ausente ou inválida")
    test_ids = tuple(
        tc.get("id") for tc in test_cases if isinstance(tc, dict) and isinstance(tc.get("id"), str)
    )
    if test_ids != EXPECTED_TEST_IDS:
        raise BiomedicalThreatContractError(
            f"catálogo BIO-TST-001..015 divergente: obtido={test_ids!r}, "
            f"esperado={EXPECTED_TEST_IDS!r}"
        )

    for idx, tc in enumerate(test_cases, start=1):
        tc_id = tc["id"]
        expected_threat_id = f"BIO-T{idx:02d}"
        if tc.get("threat_id") != expected_threat_id:
            raise BiomedicalThreatContractError(
                f"bijeção inversa quebrada em {tc_id}: threat_id={tc.get('threat_id')!r}, "
                f"esperado={expected_threat_id!r}"
            )
        linked_threat = threat_by_id[expected_threat_id]
        for shared_field in ("domain", "trust_boundary_id", "expected_response_state"):
            if tc.get(shared_field) != linked_threat.get(shared_field):
                raise BiomedicalThreatContractError(
                    f"divergência de {shared_field} entre {expected_threat_id} e {tc_id}: "
                    f"threat={linked_threat.get(shared_field)!r}, test={tc.get(shared_field)!r}"
                )
        if tc.get("fail_closed_verdict_on_violation") != "INDETERMINATE":
            raise BiomedicalThreatContractError(
                f"{tc_id} deve declarar fail_closed_verdict_on_violation='INDETERMINATE'"
            )
        _require_non_empty_str(tc.get("adversarial_trigger"), f"{tc_id}.adversarial_trigger")
        _require_non_empty_str(tc.get("verification_oracle"), f"{tc_id}.verification_oracle")

    return data


def _copy_matrix_env_to_tmp(tmp_path: Path) -> tuple[Path, dict[str, Any]]:
    """Copia a matriz e stubs dos contratos imutáveis referenciados para um diretório temporário."""
    raw = (REPO_ROOT / MATRIX_REL_PATH).read_text(encoding="utf-8")
    data = json.loads(raw)
    dest = tmp_path / MATRIX_REL_PATH
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(raw, encoding="utf-8")

    for rel_path in data["immutable_contract_refs"].values():
        ref_dest = tmp_path / rel_path
        ref_dest.parent.mkdir(parents=True, exist_ok=True)
        ref_dest.write_text("{}", encoding="utf-8")

    return dest, data


def test_arkhe_biomedical_threat_matrix_valid_on_disk() -> None:
    """Matriz real em docs/contracts/ deve satisfazer integralmente a guarda fail-closed."""
    matrix = validate_biomedical_threat_matrix(REPO_ROOT)
    assert len(matrix["trust_boundaries"]) == 5
    assert len(matrix["response_states"]) == 5
    assert len(matrix["threats"]) == 15
    assert len(matrix["test_cases"]) == 15


def test_missing_matrix_file_fails_closed(tmp_path: Path) -> None:
    """Ausência da matriz de ameaças biomédicas falha imediatamente com INDETERMINATE."""
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE") as exc_info:
        validate_biomedical_threat_matrix(tmp_path)
    assert exc_info.value.verdict == "INDETERMINATE"


def test_epistemic_locks_and_forbidden_promotions_fail_closed(tmp_path: Path) -> None:
    """Relaxamento de qualquer trava epistêmica ou promoção prematura falha com INDETERMINATE."""
    dest, original = _copy_matrix_env_to_tmp(tmp_path)

    for lock_key in REQUIRED_EPISTEMIC_LOCKS:
        mutated = copy.deepcopy(original)
        mutated["epistemic_locks"][lock_key] = "AUTHORIZED"
        dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
        with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE") as exc_info:
            validate_biomedical_threat_matrix(tmp_path)
        assert exc_info.value.verdict == "INDETERMINATE"

    # Injeção de reivindicação proibida em campo narrativo
    mutated = copy.deepcopy(original)
    mutated["title"] = "Matriz Biomédica FDA_CLEARED"
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)


def test_trust_boundaries_and_response_states_cardinality_fail_closed(tmp_path: Path) -> None:
    """Quebra das 5 fronteiras, dos 5 estados ou uso de ALLOW_WITH_CONSTRAINTS em ameaça falha."""
    dest, original = _copy_matrix_env_to_tmp(tmp_path)

    # 1. Remoção de uma fronteira de confiança
    mutated = copy.deepcopy(original)
    mutated["trust_boundaries"].pop()
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)

    # 2. Remoção de um estado de resposta
    mutated = copy.deepcopy(original)
    mutated["response_states"].pop()
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)

    # 3. Mapeamento indevido de ameaça ativa para ALLOW_WITH_CONSTRAINTS
    mutated = copy.deepcopy(original)
    mutated["threats"][0]["expected_response_state"] = "ALLOW_WITH_CONSTRAINTS"
    mutated["test_cases"][0]["expected_response_state"] = "ALLOW_WITH_CONSTRAINTS"
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)


def test_threat_to_test_bijection_breaks_fail_closed(tmp_path: Path) -> None:
    """Remoção, permutação ou divergência entre BIO-T01..T15 e BIO-TST-001..015 falha fechado."""
    dest, original = _copy_matrix_env_to_tmp(tmp_path)

    # 1. Quebra da bijeção BIO-T03 -> BIO-TST-004
    mutated = copy.deepcopy(original)
    mutated["threats"][2]["test_id"] = "BIO-TST-004"
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)

    # 2. Remoção da última ameaça (BIO-T15)
    mutated = copy.deepcopy(original)
    mutated["threats"].pop()
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)

    # 3. Divergência de estado de resposta entre BIO-T07 e BIO-TST-007
    mutated = copy.deepcopy(original)
    mutated["test_cases"][6]["expected_response_state"] = "DENY_FAIL_CLOSED"
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)


def test_domain_coverage_and_immutable_contract_refs_fail_closed(tmp_path: Path) -> None:
    """Domínio inválido ou contrato imutável referenciado ausente em disco falha com INDETERMINATE."""
    dest, original = _copy_matrix_env_to_tmp(tmp_path)

    # 1. Domínio inválido em ameaça
    mutated = copy.deepcopy(original)
    mutated["threats"][0]["domain"] = "UNKNOWN"
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)

    # 2. Restauração da matriz válida + remoção de contrato imutável referenciado
    dest.write_text(json.dumps(original, ensure_ascii=False, indent=2), encoding="utf-8")
    first_ref = next(iter(original["immutable_contract_refs"].values()))
    (tmp_path / first_ref).unlink()
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)
