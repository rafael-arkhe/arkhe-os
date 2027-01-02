"""Suíte consumidora fail-closed para ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.

Exerce diretamente o motor canônico `scripts/verify_asfc_contract.py` (SSOT) sobre
`docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json`
e sua integração em `.github/workflows/contracts-guard.yml`, garantindo sob `python3 -O`:
- fechamento recursivo `additionalProperties: false` em todos os nós de objeto;
- máquina de estados `AUTHORITY_STATE_MACHINE(scope_id, authority_epoch)` (`ASFC-I01..I05`) e
  vínculo por digest de artefatos imutáveis fora da máquina de estados (`ASFC-I06`);
- modelos aceitos (`SHARED_AUTHORITY_ORDER`, `SOURCE_PREPARE_AND_FENCE`,
  `AUTHORITY_INGESTION_ORDER` com trava
  `REVOCATION_EFFECTIVE_FOR_ARKHE = AUTHORITY_EVENT_ADMISSION != GLOBAL_IMMEDIATE_REVOCATION`) e
  rejeição determinística de `SNAPSHOT_ONLY` (`REVOCATION_COVERAGE_NOT_ESTABLISHED`);
- `ExecutionFence` no recurso alvo (`TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT`,
  `ACCEPTED_GENERATION(n+1) > ACCEPTED_GENERATION(n)`, `FENCING != ROLLBACK`);
- `EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE` sem *retry* cego (`ASFC-I08`, `ASFC-I11`);
- 5 propriedades candidatas à formalização (`NOT_PERFORMED`), catálogo `ASFC-41..60`,
  matriz de rastreamento do Delta `RA-01.2` preservando Gate G0 (`AOS-AUTH-001`,
  `AOS-EFFECT-001`, `AOS-RECOVERY-001`), vínculo bilateral somente-leitura com fronteira UCF
  (`AOS-INTENT-001` / `UCF-I31`, `UCF-I32`) e travas epistêmicas literais não promovíveis.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_asfc_contract as asfc_verifier  # noqa: E402

SCHEMA_PATH = REPO_ROOT / asfc_verifier.DEFAULT_SCHEMA_REL
WORKFLOW_REL_PATH = Path(".github/workflows/contracts-guard.yml")


def _require(condition: bool, message: str) -> None:
    """Asserção explícita imune a `python3 -O` (`PYTHONOPTIMIZE=1`)."""
    if not condition:
        raise AssertionError(message)


def _load_schema() -> dict[str, Any]:
    schema, _, _ = asfc_verifier.load_strict_json_file(SCHEMA_PATH)
    return schema


def _violation_codes(violations: list[asfc_verifier.GateViolation]) -> set[str]:
    return {item.code for item in violations}


def test_asfc_schema_present_and_closed_in_contracts_guard() -> None:
    """Teste consumidor obrigatório: schema presente, válido Draft 2020-12, fechado e registrado em CI."""
    schema = _load_schema()
    violations, summary = asfc_verifier.verify_schema_object(schema, repo_root=REPO_ROOT)
    _require(not violations, f"Schema ASFC violou verificador canônico: {violations!r}")
    _require(summary["sections_count"] == 7, f"Seções ASFC-01..07 incompletas: {summary!r}")
    _require(
        summary["invariants_count"] == 11, f"Invariantes ASFC-I01..I11 incompletos: {summary!r}"
    )
    _require(summary["scenarios_count"] == 20, f"Catálogo ASFC-41..60 incompleto: {summary!r}")
    _require(
        summary["formalization_properties_count"] == 5,
        f"Propriedades candidatas incompletas: {summary!r}",
    )
    _require(summary["gate_g0_refs_count"] == 3, f"Referências Gate G0 incompletas: {summary!r}")
    _require(
        summary["ucf_boundary_refs_count"] == 1,
        f"Referência de fronteira UCF (AOS-INTENT-001) ausente: {summary!r}",
    )

    # Verifica registro explícito no workflow contracts-guard.yml.
    workflow_path = REPO_ROOT / WORKFLOW_REL_PATH
    _require(workflow_path.is_file(), "Workflow .github/workflows/contracts-guard.yml ausente")
    workflow_text = workflow_path.read_text(encoding="utf-8")
    _require(
        asfc_verifier.DEFAULT_SCHEMA_REL.as_posix() in workflow_text,
        "Caminho do schema ASFC ausente em .github/workflows/contracts-guard.yml",
    )
    _require(
        "tests/test_asfc_authority_fencing_contract.py" in workflow_text,
        "Caminho da suíte ASFC ausente em .github/workflows/contracts-guard.yml",
    )
    _require(
        "python3 -O -m pytest tests/test_asfc_authority_fencing_contract.py -v" in workflow_text,
        "Step fail-closed sob python3 -O da suíte ASFC ausente em .github/workflows/contracts-guard.yml",
    )


@pytest.mark.parametrize("model_id", list(asfc_verifier.EXPECTED_ACCEPTED_REVOCATION_MODELS))
def test_asfc_accepts_valid_vectors_for_all_three_models(model_id: str) -> None:
    """Vetores positivos válidos para os 3 modelos de ordenação aceitos por ASFC-03."""
    schema = _load_schema()
    record = asfc_verifier.build_valid_record_fixture(model_id=model_id)
    violations, _ = asfc_verifier.verify_record_object(schema, record)
    _require(not violations, f"Vetor válido para {model_id} foi rejeitado: {violations!r}")


def test_asfc_accepts_unknown_effect_with_quarantine_or_reconcile_and_no_retry() -> None:
    """Vetor positivo: EFFECT_STATE_UNKNOWN direcionado a QUARANTINE_OR_RECONCILE sem retry."""
    schema = _load_schema()
    record = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-56")
    record["effect_reconciliation"]["effect_state"] = "EFFECT_STATE_UNKNOWN"
    record["effect_reconciliation"]["disposition"] = "QUARANTINE_OR_RECONCILE"
    record["effect_reconciliation"]["automatic_retry_allowed"] = False
    violations, _ = asfc_verifier.verify_record_object(schema, record)
    _require(not violations, f"Vetor válido de quarentena/reconciliação rejeitado: {violations!r}")


def test_asfc_rejects_snapshot_only_and_stale_generation_fail_closed() -> None:
    """Teste consumidor obrigatório: rejeição fail-closed de SNAPSHOT_ONLY e geração obsoleta no alvo."""
    schema = _load_schema()

    # 1. SNAPSHOT_ONLY deve falhar determinísticamente com SNAPSHOT_ONLY_FORBIDDEN.
    snapshot_only = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-45")
    snapshot_only["revocation_ordering_model"]["model_id"] = "SNAPSHOT_ONLY"
    snapshot_violations, _ = asfc_verifier.verify_record_object(schema, snapshot_only)
    _require(
        "SNAPSHOT_ONLY_FORBIDDEN" in _violation_codes(snapshot_violations),
        f"Rejeição de SNAPSHOT_ONLY deve emitir SNAPSHOT_ONLY_FORBIDDEN: {snapshot_violations!r}",
    )
    _require(
        any("REVOCATION_COVERAGE_NOT_ESTABLISHED" in v.message for v in snapshot_violations),
        f"Rejeição de SNAPSHOT_ONLY deve citar REVOCATION_COVERAGE_NOT_ESTABLISHED: {snapshot_violations!r}",
    )

    # 2. Geração obsoleta no recurso alvo (TOKEN_GENERATION < TARGET_MAX_GENERATION) com ACCEPT falha.
    stale_gen = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-50")
    stale_gen["execution_fence"]["token_generation"] = 13
    stale_gen["execution_fence"]["target_max_generation"] = 14
    stale_gen["execution_fence"]["fence_decision"] = "ACCEPT"
    stale_violations, _ = asfc_verifier.verify_record_object(schema, stale_gen)
    _require(
        "STALE_GENERATION_FORBIDDEN" in _violation_codes(stale_violations),
        f"Geração obsoleta com ACCEPT deveria falhar com STALE_GENERATION_FORBIDDEN: {stale_violations!r}",
    )

    # 3. Mesma geração obsoleta com REJECT é um registro de rejeição válido.
    stale_rejected = copy.deepcopy(stale_gen)
    stale_rejected["execution_fence"]["fence_decision"] = "REJECT"
    rejected_violations, _ = asfc_verifier.verify_record_object(schema, stale_rejected)
    _require(
        not rejected_violations,
        f"Rejeição explícita de token obsoleto (fence_decision=REJECT) deve ser aceita: {rejected_violations!r}",
    )

    # 4. Reapresentação não-monotônica (ACCEPTED_GENERATION(n+1) == ACCEPTED_GENERATION(n)) falha.
    non_monotonic = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-51")
    non_monotonic["execution_fence"]["token_generation"] = 14
    non_monotonic["execution_fence"]["target_max_generation"] = 14
    non_monotonic["execution_fence"]["previous_accepted_generation"] = 14
    non_monotonic["execution_fence"]["fence_decision"] = "ACCEPT"
    non_mono_violations, _ = asfc_verifier.verify_record_object(schema, non_monotonic)
    _require(
        "STALE_GENERATION_FORBIDDEN" in _violation_codes(non_mono_violations),
        f"Geração não estritamente monotônica deveria ser rejeitada: {non_mono_violations!r}",
    )


def test_asfc_rejects_fencing_as_rollback_and_ingestion_global_revocation() -> None:
    """Rejeita FENCING == ROLLBACK e tentativa de promover AUTHORITY_INGESTION_ORDER a revogação global."""
    schema = _load_schema()

    fencing_rollback = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-52")
    fencing_rollback["execution_fence"]["fencing_is_rollback"] = True
    rollback_violations, _ = asfc_verifier.verify_record_object(schema, fencing_rollback)
    _require(
        "FENCING_ROLLBACK_FORBIDDEN" in _violation_codes(rollback_violations),
        f"fencing_is_rollback=True deve ser rejeitado (FENCING != ROLLBACK): {rollback_violations!r}",
    )

    missing_lock = asfc_verifier.build_valid_record_fixture(
        model_id="AUTHORITY_INGESTION_ORDER", scenario_id="ASFC-48"
    )
    del missing_lock["revocation_ordering_model"]["revocation_effectiveness_semantics"]
    missing_violations, _ = asfc_verifier.verify_record_object(schema, missing_lock)
    _require(
        "SEMANTIC_LOCK_VIOLATION" in _violation_codes(missing_violations),
        f"AUTHORITY_INGESTION_ORDER sem revocation_effectiveness_semantics deve ser rejeitado: {missing_violations!r}",
    )

    global_immediate = asfc_verifier.build_valid_record_fixture(
        model_id="AUTHORITY_INGESTION_ORDER", scenario_id="ASFC-48"
    )
    global_immediate["revocation_ordering_model"]["revocation_effectiveness_semantics"][
        "equals_global_immediate_revocation"
    ] = True
    global_violations, _ = asfc_verifier.verify_record_object(schema, global_immediate)
    _require(
        "SEMANTIC_LOCK_VIOLATION" in _violation_codes(global_violations),
        f"AUTHORITY_INGESTION_ORDER alegando GLOBAL_IMMEDIATE_REVOCATION deve ser rejeitado: {global_violations!r}",
    )


def test_asfc_rejects_blind_retry_on_effect_state_unknown() -> None:
    """Rejeita retry automático ou promoção para PROCEED quando effect_state == EFFECT_STATE_UNKNOWN."""
    schema = _load_schema()

    blind_retry = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-54")
    blind_retry["effect_reconciliation"]["effect_state"] = "EFFECT_STATE_UNKNOWN"
    blind_retry["effect_reconciliation"]["disposition"] = "QUARANTINE_OR_RECONCILE"
    blind_retry["effect_reconciliation"]["automatic_retry_allowed"] = True
    retry_violations, _ = asfc_verifier.verify_record_object(schema, blind_retry)
    _require(
        "UNKNOWN_EFFECT_RECONCILIATION_VIOLATION" in _violation_codes(retry_violations),
        f"Retry automático em EFFECT_STATE_UNKNOWN deve ser rejeitado: {retry_violations!r}",
    )

    silent_proceed = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-55")
    silent_proceed["effect_reconciliation"]["effect_state"] = "EFFECT_STATE_UNKNOWN"
    silent_proceed["effect_reconciliation"]["disposition"] = "PROCEED"
    silent_proceed["effect_reconciliation"]["automatic_retry_allowed"] = False
    proceed_violations, _ = asfc_verifier.verify_record_object(schema, silent_proceed)
    _require(
        "UNKNOWN_EFFECT_RECONCILIATION_VIOLATION" in _violation_codes(proceed_violations),
        f"Promoção para PROCEED em EFFECT_STATE_UNKNOWN deve ser rejeitada: {proceed_violations!r}",
    )


def test_asfc_enforces_state_machine_and_external_digest_invariants() -> None:
    """Enforça CONSUMED_COUNT <= 1, REVOCATION < COMMIT => NO_GRANT, MANDATORY_CONDITION_UNKNOWN => NO_GRANT e ASFC-I06."""
    schema = _load_schema()

    double_consume = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-41")
    double_consume["authority_state_machine"]["consumed_count"] = 2
    dc_violations, _ = asfc_verifier.verify_record_object(schema, double_consume)
    _require(
        "DOUBLE_CONSUME_FORBIDDEN" in _violation_codes(dc_violations),
        f"CONSUMED_COUNT > 1 deve ser rejeitado: {dc_violations!r}",
    )

    revoked_grant = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-46")
    revoked_grant["revocation_ordering_model"]["revocation_before_authorization_commit"] = True
    revoked_grant["authority_state_machine"]["grant_decision"] = "GRANT"
    rg_violations, _ = asfc_verifier.verify_record_object(schema, revoked_grant)
    _require(
        "REVOCATION_BEFORE_COMMIT_GRANT_FORBIDDEN" in _violation_codes(rg_violations),
        f"REVOCATION < AUTHORIZATION_COMMIT com GRANT deve ser rejeitado: {rg_violations!r}",
    )

    unknown_cond_grant = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-44")
    unknown_cond_grant["authority_state_machine"]["mandatory_condition_state"] = "UNKNOWN"
    unknown_cond_grant["authority_state_machine"]["grant_decision"] = "GRANT"
    uc_violations, _ = asfc_verifier.verify_record_object(schema, unknown_cond_grant)
    _require(
        "MANDATORY_CONDITION_UNKNOWN_GRANT_FORBIDDEN" in _violation_codes(uc_violations),
        f"MANDATORY_CONDITION_UNKNOWN com GRANT deve ser rejeitado: {uc_violations!r}",
    )

    inline_mutable = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-42")
    inline_mutable["immutable_artifact_bindings"][0]["stored_outside_state_machine"] = False
    im_violations, _ = asfc_verifier.verify_record_object(schema, inline_mutable)
    _require(
        "ASFC_I06_VIOLATION" in _violation_codes(im_violations),
        f"Artefato armazenado dentro da máquina de estados deve violar ASFC-I06: {im_violations!r}",
    )


@pytest.mark.parametrize(
    ("lock_key", "illegal_value"),
    [
        ("epistemic_status", "IMPLEMENTED"),
        ("CROSS_CONTRACT_SEMANTIC_CONSISTENCY", "ESTABLISHED"),
        ("FORMAL_VERIFICATION", "VERIFIED"),
        ("IMPLEMENTATION", "AUTHORIZED"),
        ("FREEZE", "AUTHORIZED"),
    ],
)
def test_asfc_rejects_epistemic_lock_promotion_and_unknown_fields(
    lock_key: str, illegal_value: str
) -> None:
    """Rejeita qualquer promoção das travas epistêmicas literais e campos adicionais desconhecidos."""
    schema = _load_schema()

    promoted = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-57")
    promoted["epistemic_locks"][lock_key] = illegal_value
    lock_violations, _ = asfc_verifier.verify_record_object(schema, promoted)
    _require(
        "EPISTEMIC_LOCK_VIOLATION" in _violation_codes(lock_violations),
        f"Promoção ilegal de trava epistêmica {lock_key}={illegal_value!r} deveria falhar: {lock_violations!r}",
    )

    extra_field = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-60")
    extra_field["unexpected_extra_field"] = True
    extra_violations, _ = asfc_verifier.verify_record_object(schema, extra_field)
    _require(
        "SCHEMA_VALIDATION_FAILED" in _violation_codes(extra_violations),
        f"Campo adicional desconhecido deve ser rejeitado por additionalProperties: false: {extra_violations!r}",
    )

    gate_mutation = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-59")
    gate_mutation["ra_01_2_traceability_matrix"]["gate_g0_mutation_allowed"] = True
    gm_violations, _ = asfc_verifier.verify_record_object(schema, gate_mutation)
    _require(
        "GATE_G0_MUTATION_FORBIDDEN" in _violation_codes(gm_violations),
        f"Tentativa de autorizar mutação em Gate G0 deve ser rejeitada: {gm_violations!r}",
    )


def test_asfc_traceability_matrix_links_aos_intent_001_readonly_ucf_i31_i32() -> None:
    """Guarda consumidora fail-closed (python3 -O): vínculo somente-leitura ASFC -> AOS-INTENT-001 (UCF-I31/UCF-I32)."""
    schema = _load_schema()
    ucf_refs = schema["x-arkhe-contract"]["ra_01_2_traceability_matrix"][
        "ucf_boundary_contracts_readonly"
    ]
    ucf_violations, count = asfc_verifier.verify_ucf_boundary_reference(
        ucf_refs, repo_root=REPO_ROOT
    )
    _require(not ucf_violations and count == 1, f"Referência UCF inválida: {ucf_violations!r}")

    # Vetor negativo 0: omissão completa de ucf_boundary_contracts_readonly deve falhar fechado.
    missing_ucf = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-59")
    del missing_ucf["ra_01_2_traceability_matrix"]["ucf_boundary_contracts_readonly"]
    missing_violations, _ = asfc_verifier.verify_record_object(schema, missing_ucf)
    _require(
        {"UCF_BOUNDARY_REFS_MISMATCH", "SCHEMA_VALIDATION_FAILED"}.issubset(
            _violation_codes(missing_violations)
        ),
        f"Omissão de ucf_boundary_contracts_readonly deve falhar no schema e verificador: {missing_violations!r}",
    )

    # Vetor negativo 1: mutação da relação somente-leitura deve falhar fechado.
    bad_relation = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-59")
    bad_relation["ra_01_2_traceability_matrix"]["ucf_boundary_contracts_readonly"][0][
        "relation"
    ] = "MUTABLE_REFERENCE"
    rel_violations, _ = asfc_verifier.verify_record_object(schema, bad_relation)
    _require(
        "UCF_BOUNDARY_REF_INVALID" in _violation_codes(rel_violations),
        f"Relação mutável em ucf_boundary_contracts_readonly deve ser rejeitada: {rel_violations!r}",
    )

    # Vetor negativo 2: remoção de UCF-I32 dos invariantes alinhados deve falhar fechado.
    missing_inv = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-59")
    missing_inv["ra_01_2_traceability_matrix"]["ucf_boundary_contracts_readonly"][0][
        "aligned_invariants"
    ] = ["UCF-I31"]
    inv_violations, _ = asfc_verifier.verify_record_object(schema, missing_inv)
    _require(
        "UCF_BOUNDARY_INVARIANTS_MISMATCH" in _violation_codes(inv_violations),
        f"Omissão de UCF-I32 em ucf_boundary_contracts_readonly deve ser rejeitada: {inv_violations!r}",
    )

    # Vetor negativo 3: $id adulterado deve falhar fechado.
    forged_id = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-59")
    forged_id["ra_01_2_traceability_matrix"]["ucf_boundary_contracts_readonly"][0]["schema_id"] = (
        "https://example.invalid/AOS-INTENT-001.schema.json"
    )
    id_violations, _ = asfc_verifier.verify_record_object(schema, forged_id)
    _require(
        "UCF_BOUNDARY_REF_INVALID" in _violation_codes(id_violations),
        f"$id adulterado de AOS-INTENT-001 deve ser rejeitado: {id_violations!r}",
    )

    # Vetor negativo 4: campo desconhecido em UcfBoundaryContractRef deve falhar (additionalProperties: false).
    extra_ucf_field = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-60")
    extra_ucf_field["ra_01_2_traceability_matrix"]["ucf_boundary_contracts_readonly"][0][
        "unexpected_field"
    ] = True
    extra_violations, _ = asfc_verifier.verify_record_object(schema, extra_ucf_field)
    _require(
        {"UCF_BOUNDARY_REF_INVALID", "SCHEMA_VALIDATION_FAILED"}.issubset(
            _violation_codes(extra_violations)
        ),
        f"Campo adicional em UcfBoundaryContractRef deve ser rejeitado: {extra_violations!r}",
    )


def test_asfc_verifier_cli_self_test_validates_ucf_boundary_contracts_readonly() -> None:
    """Teste consumidor obrigatório: verify_asfc_contract.py --self-test --json valida ucf_boundary_contracts_readonly."""
    proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(REPO_ROOT / "scripts/verify_asfc_contract.py"),
            "--self-test",
            "--json",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    _require(
        proc.returncode == 0,
        f"verify_asfc_contract.py --self-test --json falhou: {proc.stdout}\n{proc.stderr}",
    )
    payload = json.loads(proc.stdout)
    _require(payload.get("passed") is True, f"self-test deve passar: {payload!r}")
    _require(
        payload.get("epistemic_locks") == asfc_verifier.EXPECTED_EPISTEMIC_LOCKS,
        f"Travas epistêmicas alteradas no relatório CLI: {payload.get('epistemic_locks')!r}",
    )
    _require(
        payload.get("schema_summary", {}).get("ucf_boundary_refs_count") == 1,
        f"schema_summary deve reportar ucf_boundary_refs_count == 1: {payload.get('schema_summary')!r}",
    )
    case_ids = {
        case.get("case_id")
        for case in payload.get("self_test_summary", {}).get("cases", [])
        if isinstance(case, dict)
    }
    required_ucf_cases = {
        "negative_ucf_boundary_missing",
        "negative_ucf_boundary_mutable_relation",
        "negative_ucf_boundary_missing_ucf_i32",
        "negative_ucf_boundary_forged_schema_id",
        "negative_schema_missing_ucf_boundary",
        "negative_schema_tampered_ucf_invariants",
    }
    _require(
        required_ucf_cases.issubset(case_ids),
        f"self-test deve cobrir casos negativos de ucf_boundary_contracts_readonly "
        f"(AOS-INTENT-001 / UCF-I31 / UCF-I32): ausentes={sorted(required_ucf_cases - case_ids)}",
    )


@pytest.mark.parametrize(
    ("case_name", "raw_payload"),
    [
        ("nfc_collision", r'{"caf\u00e9": 1, "cafe\u0301": 2}'),
        ("ieee754_overflow", '{"a": 1e309}'),
        ("utf8_surrogate", r'{"a": "\ud800"}'),
    ],
)
def test_asfc_rejects_strict_json_f01_violations_fail_closed(
    tmp_path: Path,
    case_name: str,
    raw_payload: str,
) -> None:
    """Teste consumidor fail-closed AACA/F0.1: colisão NFC, overflow IEEE-754 e surrogate UTF-8."""
    with pytest.raises(asfc_verifier.AsfcContractError) as exc_info:
        asfc_verifier.loads_strict_json_object(raw_payload, f"{case_name}.json")
    _require(
        bool(exc_info.value.code),
        f"AsfcContractError deve reportar código não vazio para {case_name}",
    )

    bad_file = tmp_path / f"{case_name}.json"
    bad_file.write_text(raw_payload, encoding="utf-8")
    with pytest.raises(asfc_verifier.AsfcContractError) as file_exc:
        asfc_verifier.load_strict_json_file(bad_file)
    _require(
        bool(file_exc.value.code),
        f"load_strict_json_file deve rejeitar {case_name} com AsfcContractError",
    )


@pytest.mark.parametrize(
    ("case_id", "poisoned_json", "expected_code"),
    [
        ("nfc_key_collision", '{"caf\u00e9": 1, "cafe\u0301": 2}', "JSON_DUPLICATE_KEY"),
        (
            "nested_nfc_key_collision",
            '{"outer": {"caf\u00e9": 1, "cafe\u0301": 2}}',
            "JSON_DUPLICATE_KEY",
        ),
        ("float_overflow_pos", '{"score": 1e309}', "JSON_NON_FINITE"),
        ("float_overflow_neg", '{"score": -1e309}', "JSON_NON_FINITE"),
        ("surrogate_in_value", '{"bad": "\\ud800"}', "JSON_UTF8_INVALID"),
        ("surrogate_in_key", '{"\\ud800": 1}', "JSON_UTF8_INVALID"),
        ("surrogate_nested_list", '{"items": [{"nested": "\\udfff"}]}', "JSON_UTF8_INVALID"),
    ],
)
def test_asfc_f01_strict_json_rejects_nfc_collision_overflow_and_surrogates(
    tmp_path: Path,
    case_id: str,
    poisoned_json: str,
    expected_code: str,
) -> None:
    """Contrato F0.1: loads_strict_json_object rejeita colisão NFC, overflow 1e309 e surrogate \\ud800."""
    with pytest.raises(asfc_verifier.AsfcContractError) as exc_direct:
        asfc_verifier.loads_strict_json_object(poisoned_json, f"memory:{case_id}")
    _require(
        exc_direct.value.code == expected_code,
        f"{case_id}: esperado {expected_code!r}, obtido {exc_direct.value.code!r}",
    )

    poisoned_file = tmp_path / f"{case_id}.json"
    poisoned_file.write_text(poisoned_json, encoding="utf-8")
    with pytest.raises(asfc_verifier.AsfcContractError) as exc_file:
        asfc_verifier.load_strict_json_file(poisoned_file)
    _require(
        exc_file.value.code == expected_code,
        f"{case_id} (arquivo): esperado {expected_code!r}, obtido {exc_file.value.code!r}",
    )


@pytest.mark.parametrize("suffix", ["\n", "\r", "\x00"])
def test_asfc_rejects_trailing_newline_and_control_chars_on_artifact_digest(
    suffix: str,
) -> None:
    """Teste consumidor sob python3 -O: rejeita \\n/\\r/\\x00 em immutable_artifact_bindings[0].digest."""
    schema, _, _ = asfc_verifier.load_strict_json_file(
        REPO_ROOT
        / "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
    )
    record = asfc_verifier.build_valid_record_fixture(scenario_id="ASFC-43")
    record["immutable_artifact_bindings"][0]["digest"] = (
        f"{record['immutable_artifact_bindings'][0]['digest']}{suffix}"
    )
    violations, _ = asfc_verifier.verify_record_object(schema, record)
    codes = {v.code for v in violations}
    _require(
        "DEGENERATE_DIGEST_FORBIDDEN" in codes,
        f"digest com {suffix!r} deve falhar com DEGENERATE_DIGEST_FORBIDDEN, obtido {codes!r}",
    )
