"""Suíte consumidora fail-closed para ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.

Valida o contrato JSON Schema Draft 2020-12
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
  `AOS-EFFECT-001`, `AOS-RECOVERY-001`) e travas epistêmicas literais não promovíveis.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
)
WORKFLOW_REL_PATH = Path(".github/workflows/contracts-guard.yml")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v0.1/"
    "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
)
EXPECTED_CONTRACT_ID = "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1"
EXPECTED_SECTIONS = [f"ASFC-0{idx}" for idx in range(1, 8)]
EXPECTED_SCENARIOS = [f"ASFC-{idx}" for idx in range(41, 61)]
EXPECTED_FORMALIZATION_PROPERTIES = [
    ("ASFC-P01", "CONSUMED_COUNT <= 1"),
    ("ASFC-P02", "REVOCATION < AUTHORIZATION_COMMIT => NO_GRANT"),
    ("ASFC-P03", "ACCEPTED_GENERATION(n+1) > ACCEPTED_GENERATION(n)"),
    ("ASFC-P04", "EFFECT_STATE_UNKNOWN => NO_AUTOMATIC_RETRY"),
    ("ASFC-P05", "MANDATORY_CONDITION_UNKNOWN => NO_GRANT"),
]
EXPECTED_EPISTEMIC_LOCKS = {
    "epistemic_status": "SPECIFIED_DRAFT",
    "CROSS_CONTRACT_SEMANTIC_CONSISTENCY": "NOT_ESTABLISHED",
    "FORMAL_VERIFICATION": "NOT_PERFORMED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
}
EXPECTED_GATE_G0_REFS = {
    "AOS-AUTH-001": (
        "docs/contracts/AOS-AUTH-001.schema.json",
        "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
    ),
    "AOS-EFFECT-001": (
        "docs/contracts/AOS-EFFECT-001.schema.json",
        "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
    ),
    "AOS-RECOVERY-001": (
        "docs/contracts/AOS-RECOVERY-001.schema.json",
        "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json",
    ),
}
EXPECTED_AOS_INTENT_REF = {
    "contract_id": "AOS-INTENT-001",
    "schema_path": "docs/contracts/AOS-INTENT-001.schema.json",
    "schema_id": "https://arkhe.computer/schemas/aos/v1/AOS-INTENT-001.schema.json",
    "relation": "READ_ONLY_REFERENCE",
    "aligned_invariants": ["UCF-I31", "UCF-I32"],
    "covered_sections": ["ASFC-04", "ASFC-05", "ASFC-07"],
}


def _require(condition: bool, message: str) -> None:
    """Asserção explícita imune a `python3 -O` (`PYTHONOPTIMIZE=1`)."""
    if not condition:
        raise AssertionError(message)


def _load_schema(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    schema_path = repo_root / SCHEMA_REL_PATH
    _require(
        schema_path.is_file(),
        f"FAIL_CLOSED: schema ASFC ausente em {SCHEMA_REL_PATH.as_posix()}",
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


def _validate_asfc_record(schema: dict[str, Any], record: dict[str, Any]) -> list[str]:
    """Valida um registro ASFC via Draft202012Validator + invariantes numéricos cross-field."""
    errors: list[str] = []

    rev_model = record.get("revocation_ordering_model")
    if isinstance(rev_model, dict) and rev_model.get("model_id") == "SNAPSHOT_ONLY":
        errors.append(
            "$.revocation_ordering_model.model_id: REVOCATION_COVERAGE_NOT_ESTABLISHED "
            "(SNAPSHOT_ONLY rejeitado fail-closed)"
        )

    validator = Draft202012Validator(schema)
    for err in validator.iter_errors(record):
        path = ".".join(str(part) for part in err.absolute_path) or "$"
        errors.append(f"{path}: {err.message}")

    fence = record.get("execution_fence")
    if isinstance(fence, dict):
        token_gen = fence.get("token_generation")
        target_max = fence.get("target_max_generation")
        prev_accepted = fence.get("previous_accepted_generation")
        decision = fence.get("fence_decision")
        if (
            isinstance(token_gen, int)
            and not isinstance(token_gen, bool)
            and isinstance(target_max, int)
            and not isinstance(target_max, bool)
        ):
            if token_gen < target_max and decision != "REJECT":
                errors.append(
                    "$.execution_fence: TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT violado"
                )
        if (
            decision == "ACCEPT"
            and isinstance(token_gen, int)
            and not isinstance(token_gen, bool)
            and isinstance(prev_accepted, int)
            and not isinstance(prev_accepted, bool)
            and token_gen <= prev_accepted
        ):
            errors.append(
                "$.execution_fence: ACCEPTED_GENERATION(n+1) > ACCEPTED_GENERATION(n) violado"
            )

    return errors


def _make_valid_record(
    *,
    model_id: str = "SHARED_AUTHORITY_ORDER",
    scenario_id: str = "ASFC-41",
) -> dict[str, Any]:
    revocation_model: dict[str, Any] = {
        "model_id": model_id,
        "revocation_before_authorization_commit": False,
        "snapshot_only_rejected_with": "REVOCATION_COVERAGE_NOT_ESTABLISHED",
    }
    if model_id == "AUTHORITY_INGESTION_ORDER":
        revocation_model["revocation_effectiveness_semantics"] = {
            "revocation_effective_for_arkhe": "AUTHORITY_EVENT_ADMISSION",
            "equals_global_immediate_revocation": False,
            "semantic_lock": (
                "REVOCATION_EFFECTIVE_FOR_ARKHE = AUTHORITY_EVENT_ADMISSION "
                "!= GLOBAL_IMMEDIATE_REVOCATION"
            ),
        }

    return {
        "schema_version": "arkhe.aos.asfc.v0.1",
        "contract_id": EXPECTED_CONTRACT_ID,
        "delta_id": "RA-01.2",
        "scenario_id": scenario_id,
        "authority_state_machine": {
            "scope_id": "scope:aos:ledger:primary",
            "authority_epoch": 7,
            "serial_sequence": 12,
            "state": "ACTIVE",
            "consumed_count": 1,
            "mandatory_condition_state": "SATISFIED",
            "grant_decision": "GRANT",
            "invariants_enforced": [
                "ASFC-I01",
                "ASFC-I02",
                "ASFC-I03",
                "ASFC-I04",
                "ASFC-I05",
            ],
        },
        "immutable_artifact_bindings": [
            {
                "artifact_id": "cap-env-0001",
                "artifact_kind": "CAPABILITY_ENVELOPE",
                "digest": "sha256:" + ("a" * 64),
                "stored_outside_state_machine": True,
                "mutable_inline_payload_allowed": False,
            }
        ],
        "revocation_ordering_model": revocation_model,
        "execution_fence": {
            "target_resource_id": "resource:storage:vault-01",
            "token_generation": 15,
            "target_max_generation": 14,
            "previous_accepted_generation": 14,
            "fence_decision": "ACCEPT",
            "stale_token_rule": "TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT",
            "monotonic_generation_rule": "ACCEPTED_GENERATION(n+1) > ACCEPTED_GENERATION(n)",
            "fencing_is_rollback": False,
            "fencing_semantics_lock": "FENCING != ROLLBACK",
        },
        "effect_reconciliation": {
            "effect_state": "CONFIRMED_COMMITTED",
            "disposition": "RECORD_FINAL",
            "automatic_retry_allowed": False,
            "blind_retry_prohibited": True,
            "unknown_effect_rule": "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
            "invariants_applied": ["ASFC-I08", "ASFC-I11"],
        },
        "formalization_candidate_properties": [
            {
                "property_id": prop_id,
                "formula": formula,
                "verification_status": "NOT_PERFORMED",
            }
            for prop_id, formula in EXPECTED_FORMALIZATION_PROPERTIES
        ],
        "ra_01_2_traceability_matrix": {
            "delta_id": "RA-01.2",
            "covered_sections": list(EXPECTED_SECTIONS),
            "gate_g0_contracts_readonly": [
                {
                    "contract_id": "AOS-AUTH-001",
                    "schema_path": "docs/contracts/AOS-AUTH-001.schema.json",
                    "schema_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
                    "relation": "READ_ONLY_REFERENCE",
                    "covered_sections": ["ASFC-02", "ASFC-03"],
                },
                {
                    "contract_id": "AOS-EFFECT-001",
                    "schema_path": "docs/contracts/AOS-EFFECT-001.schema.json",
                    "schema_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
                    "relation": "READ_ONLY_REFERENCE",
                    "covered_sections": ["ASFC-04", "ASFC-05"],
                },
                {
                    "contract_id": "AOS-RECOVERY-001",
                    "schema_path": "docs/contracts/AOS-RECOVERY-001.schema.json",
                    "schema_id": "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json",
                    "relation": "READ_ONLY_REFERENCE",
                    "covered_sections": ["ASFC-05", "ASFC-07"],
                },
            ],
            "ucf_boundary_contracts_readonly": [copy.deepcopy(EXPECTED_AOS_INTENT_REF)],
            "gate_g0_mutation_allowed": False,
        },
        "epistemic_locks": dict(EXPECTED_EPISTEMIC_LOCKS),
    }


def test_asfc_schema_present_and_closed_in_contracts_guard() -> None:
    """Teste consumidor obrigatório: schema presente, válido Draft 2020-12, fechado e registrado em CI."""
    schema = _load_schema()
    Draft202012Validator.check_schema(schema)

    _require(schema.get("$schema") == EXPECTED_DRAFT, "Schema deve usar Draft 2020-12")
    _require(schema.get("$id") == EXPECTED_SCHEMA_ID, "$id do schema ASFC divergente")

    object_errors: list[str] = []
    _check_closed_objects(schema, "$", object_errors)
    _require(
        not object_errors,
        f"Schema ASFC possui objetos abertos sem additionalProperties: false: {object_errors}",
    )

    meta = schema.get("x-arkhe-contract", {})
    _require(
        meta.get("contract_id") == EXPECTED_CONTRACT_ID, "contract_id divergente nos metadados"
    )
    _require(meta.get("delta_id") == "RA-01.2", "delta_id deve ser RA-01.2")
    _require(
        meta.get("epistemic_locks") == EXPECTED_EPISTEMIC_LOCKS,
        f"Travas epistêmicas divergentes em x-arkhe-contract: {meta.get('epistemic_locks')}",
    )

    sections = [s.get("section_id") for s in meta.get("sections", [])]
    _require(sections == EXPECTED_SECTIONS, f"Seções ASFC-01..07 incompletas: {sections}")

    scenarios = [s.get("scenario_id") for s in meta.get("scenario_catalog", [])]
    _require(scenarios == EXPECTED_SCENARIOS, f"Catálogo ASFC-41..60 incompleto: {scenarios}")

    props = [
        (p.get("property_id"), p.get("formula"), p.get("verification_status"))
        for p in meta.get("formalization_candidate_properties", [])
    ]
    _require(
        props
        == [(pid, formula, "NOT_PERFORMED") for pid, formula in EXPECTED_FORMALIZATION_PROPERTIES],
        f"Propriedades candidatas divergentes: {props}",
    )

    # Verifica que os contratos Gate G0 existem e preservam os $ids referenciados (somente-leitura).
    for contract_id, (rel_path, expected_id) in EXPECTED_GATE_G0_REFS.items():
        gate_path = REPO_ROOT / rel_path
        _require(gate_path.is_file(), f"Contrato Gate G0 ausente: {rel_path}")
        gate_schema = json.loads(gate_path.read_text(encoding="utf-8"))
        _require(
            gate_schema.get("$id") == expected_id,
            f"$id divergente para {contract_id}: {gate_schema.get('$id')!r} != {expected_id!r}",
        )

    # Verifica registro explícito no workflow contracts-guard.yml.
    workflow_path = REPO_ROOT / WORKFLOW_REL_PATH
    _require(workflow_path.is_file(), "Workflow .github/workflows/contracts-guard.yml ausente")
    workflow_text = workflow_path.read_text(encoding="utf-8")
    _require(
        SCHEMA_REL_PATH.as_posix() in workflow_text,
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


@pytest.mark.parametrize(
    "model_id",
    [
        "SHARED_AUTHORITY_ORDER",
        "SOURCE_PREPARE_AND_FENCE",
        "AUTHORITY_INGESTION_ORDER",
    ],
)
def test_asfc_accepts_valid_vectors_for_all_three_models(model_id: str) -> None:
    """Vetores positivos válidos para os 3 modelos de ordenação aceitos por ASFC-03."""
    schema = _load_schema()
    record = _make_valid_record(model_id=model_id)
    errors = _validate_asfc_record(schema, record)
    _require(not errors, f"Vetor válido para {model_id} foi rejeitado: {errors}")


def test_asfc_accepts_unknown_effect_with_quarantine_or_reconcile_and_no_retry() -> None:
    """Vetor positivo: EFFECT_STATE_UNKNOWN direcionado a QUARANTINE_OR_RECONCILE sem retry."""
    schema = _load_schema()
    record = _make_valid_record(scenario_id="ASFC-56")
    record["effect_reconciliation"]["effect_state"] = "EFFECT_STATE_UNKNOWN"
    record["effect_reconciliation"]["disposition"] = "QUARANTINE_OR_RECONCILE"
    record["effect_reconciliation"]["automatic_retry_allowed"] = False
    errors = _validate_asfc_record(schema, record)
    _require(not errors, f"Vetor válido de quarentena/reconciliação rejeitado: {errors}")


def test_asfc_rejects_snapshot_only_and_stale_generation_fail_closed() -> None:
    """Teste consumidor obrigatório: rejeição fail-closed de SNAPSHOT_ONLY e geração obsoleta no alvo."""
    schema = _load_schema()

    # 1. SNAPSHOT_ONLY deve falhar determinísticamente com REVOCATION_COVERAGE_NOT_ESTABLISHED.
    snapshot_only = _make_valid_record(scenario_id="ASFC-45")
    snapshot_only["revocation_ordering_model"]["model_id"] = "SNAPSHOT_ONLY"
    snapshot_errors = _validate_asfc_record(schema, snapshot_only)
    _require(bool(snapshot_errors), "SNAPSHOT_ONLY deveria ser rejeitado fail-closed")
    _require(
        any("REVOCATION_COVERAGE_NOT_ESTABLISHED" in err for err in snapshot_errors),
        f"Rejeição de SNAPSHOT_ONLY deve emitir REVOCATION_COVERAGE_NOT_ESTABLISHED: {snapshot_errors}",
    )

    # 2. Geração obsoleta no recurso alvo (TOKEN_GENERATION < TARGET_MAX_GENERATION) com ACCEPT falha.
    stale_gen = _make_valid_record(scenario_id="ASFC-50")
    stale_gen["execution_fence"]["token_generation"] = 13
    stale_gen["execution_fence"]["target_max_generation"] = 14
    stale_gen["execution_fence"]["fence_decision"] = "ACCEPT"
    stale_errors = _validate_asfc_record(schema, stale_gen)
    _require(bool(stale_errors), "Geração obsoleta com ACCEPT deveria ser rejeitada fail-closed")
    _require(
        any("TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT" in err for err in stale_errors),
        f"Erro de geração obsoleta inesperado: {stale_errors}",
    )

    # 3. Mesma geração obsoleta com REJECT é um registro de rejeição válido.
    stale_rejected = copy.deepcopy(stale_gen)
    stale_rejected["execution_fence"]["fence_decision"] = "REJECT"
    _require(
        not _validate_asfc_record(schema, stale_rejected),
        "Rejeição explícita de token obsoleto (fence_decision=REJECT) deve ser aceita",
    )

    # 4. Reapresentação não-monotônica (ACCEPTED_GENERATION(n+1) == ACCEPTED_GENERATION(n)) falha.
    non_monotonic = _make_valid_record(scenario_id="ASFC-51")
    non_monotonic["execution_fence"]["token_generation"] = 14
    non_monotonic["execution_fence"]["target_max_generation"] = 14
    non_monotonic["execution_fence"]["previous_accepted_generation"] = 14
    non_monotonic["execution_fence"]["fence_decision"] = "ACCEPT"
    non_mono_errors = _validate_asfc_record(schema, non_monotonic)
    _require(bool(non_mono_errors), "Geração não estritamente monotônica deveria ser rejeitada")


def test_asfc_rejects_fencing_as_rollback_and_ingestion_global_revocation() -> None:
    """Rejeita FENCING == ROLLBACK e tentativa de promover AUTHORITY_INGESTION_ORDER a revogação global."""
    schema = _load_schema()

    fencing_rollback = _make_valid_record(scenario_id="ASFC-52")
    fencing_rollback["execution_fence"]["fencing_is_rollback"] = True
    _require(
        bool(_validate_asfc_record(schema, fencing_rollback)),
        "fencing_is_rollback=True deve ser rejeitado (FENCING != ROLLBACK)",
    )

    missing_lock = _make_valid_record(model_id="AUTHORITY_INGESTION_ORDER", scenario_id="ASFC-48")
    del missing_lock["revocation_ordering_model"]["revocation_effectiveness_semantics"]
    _require(
        bool(_validate_asfc_record(schema, missing_lock)),
        "AUTHORITY_INGESTION_ORDER sem revocation_effectiveness_semantics deve ser rejeitado",
    )

    global_immediate = _make_valid_record(
        model_id="AUTHORITY_INGESTION_ORDER", scenario_id="ASFC-48"
    )
    global_immediate["revocation_ordering_model"]["revocation_effectiveness_semantics"][
        "equals_global_immediate_revocation"
    ] = True
    _require(
        bool(_validate_asfc_record(schema, global_immediate)),
        "AUTHORITY_INGESTION_ORDER alegando GLOBAL_IMMEDIATE_REVOCATION deve ser rejeitado",
    )


def test_asfc_rejects_blind_retry_on_effect_state_unknown() -> None:
    """Rejeita retry automático ou promoção para PROCEED quando effect_state == EFFECT_STATE_UNKNOWN."""
    schema = _load_schema()

    blind_retry = _make_valid_record(scenario_id="ASFC-54")
    blind_retry["effect_reconciliation"]["effect_state"] = "EFFECT_STATE_UNKNOWN"
    blind_retry["effect_reconciliation"]["disposition"] = "QUARANTINE_OR_RECONCILE"
    blind_retry["effect_reconciliation"]["automatic_retry_allowed"] = True
    _require(
        bool(_validate_asfc_record(schema, blind_retry)),
        "Retry automático em EFFECT_STATE_UNKNOWN deve ser rejeitado (ASFC-I08/ASFC-I11)",
    )

    silent_proceed = _make_valid_record(scenario_id="ASFC-55")
    silent_proceed["effect_reconciliation"]["effect_state"] = "EFFECT_STATE_UNKNOWN"
    silent_proceed["effect_reconciliation"]["disposition"] = "PROCEED"
    silent_proceed["effect_reconciliation"]["automatic_retry_allowed"] = False
    _require(
        bool(_validate_asfc_record(schema, silent_proceed)),
        "Promoção para PROCEED em EFFECT_STATE_UNKNOWN deve ser rejeitada",
    )


def test_asfc_enforces_state_machine_and_external_digest_invariants() -> None:
    """Enforça CONSUMED_COUNT <= 1, REVOCATION < COMMIT => NO_GRANT, MANDATORY_CONDITION_UNKNOWN => NO_GRANT e ASFC-I06."""
    schema = _load_schema()

    double_consume = _make_valid_record(scenario_id="ASFC-41")
    double_consume["authority_state_machine"]["consumed_count"] = 2
    _require(
        bool(_validate_asfc_record(schema, double_consume)),
        "CONSUMED_COUNT > 1 deve ser rejeitado",
    )

    revoked_grant = _make_valid_record(scenario_id="ASFC-46")
    revoked_grant["revocation_ordering_model"]["revocation_before_authorization_commit"] = True
    revoked_grant["authority_state_machine"]["grant_decision"] = "GRANT"
    _require(
        bool(_validate_asfc_record(schema, revoked_grant)),
        "REVOCATION < AUTHORIZATION_COMMIT com GRANT deve ser rejeitado",
    )

    unknown_cond_grant = _make_valid_record(scenario_id="ASFC-44")
    unknown_cond_grant["authority_state_machine"]["mandatory_condition_state"] = "UNKNOWN"
    unknown_cond_grant["authority_state_machine"]["grant_decision"] = "GRANT"
    _require(
        bool(_validate_asfc_record(schema, unknown_cond_grant)),
        "MANDATORY_CONDITION_UNKNOWN com GRANT deve ser rejeitado",
    )

    inline_mutable = _make_valid_record(scenario_id="ASFC-42")
    inline_mutable["immutable_artifact_bindings"][0]["stored_outside_state_machine"] = False
    _require(
        bool(_validate_asfc_record(schema, inline_mutable)),
        "Artefato armazenado dentro da máquina de estados deve violar ASFC-I06",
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

    promoted = _make_valid_record(scenario_id="ASFC-57")
    promoted["epistemic_locks"][lock_key] = illegal_value
    _require(
        bool(_validate_asfc_record(schema, promoted)),
        f"Promoção ilegal de trava epistêmica {lock_key}={illegal_value!r} deveria falhar",
    )

    extra_field = _make_valid_record(scenario_id="ASFC-60")
    extra_field["unexpected_extra_field"] = True
    _require(
        bool(_validate_asfc_record(schema, extra_field)),
        "Campo adicional desconhecido deve ser rejeitado por additionalProperties: false",
    )

    gate_mutation = _make_valid_record(scenario_id="ASFC-59")
    gate_mutation["ra_01_2_traceability_matrix"]["gate_g0_mutation_allowed"] = True
    _require(
        bool(_validate_asfc_record(schema, gate_mutation)),
        "Tentativa de autorizar mutação em Gate G0 deve ser rejeitada",
    )


def test_asfc_traceability_matrix_links_aos_intent_001_readonly_ucf_i31_i32() -> None:
    """Guarda consumidora fail-closed (python3 -O): vínculo somente-leitura ASFC -> AOS-INTENT-001 (UCF-I31/UCF-I32)."""
    schema = _load_schema()
    meta = schema.get("x-arkhe-contract", {})
    matrix = meta.get("ra_01_2_traceability_matrix", {})

    _require(
        matrix.get("gate_g0_mutation_allowed") is False,
        "ra_01_2_traceability_matrix.gate_g0_mutation_allowed deve permanecer false",
    )
    _require(
        meta.get("epistemic_locks") == EXPECTED_EPISTEMIC_LOCKS,
        f"Travas epistêmicas ASFC alteradas indevidamente: {meta.get('epistemic_locks')}",
    )

    ucf_refs = matrix.get("ucf_boundary_contracts_readonly")
    _require(
        isinstance(ucf_refs, list) and len(ucf_refs) == 1,
        f"ucf_boundary_contracts_readonly deve conter exatamente 1 entrada (AOS-INTENT-001): {ucf_refs!r}",
    )
    _require(
        ucf_refs[0] == EXPECTED_AOS_INTENT_REF,
        f"Referência somente-leitura a AOS-INTENT-001 divergente: {ucf_refs[0]!r} != {EXPECTED_AOS_INTENT_REF!r}",
    )

    # Verifica que o contrato alvo AOS-INTENT-001 existe, mantém o $id canônico e declara UCF-I31/UCF-I32.
    intent_path = REPO_ROOT / EXPECTED_AOS_INTENT_REF["schema_path"]
    _require(intent_path.is_file(), f"Contrato alvo ausente: {intent_path}")
    intent_schema = json.loads(intent_path.read_text(encoding="utf-8"))
    _require(
        intent_schema.get("$id") == EXPECTED_AOS_INTENT_REF["schema_id"],
        f"$id de AOS-INTENT-001 divergente: {intent_schema.get('$id')!r}",
    )
    intent_invariants = intent_schema.get("x-aos-contract", {}).get("invariants", [])
    for inv in ("UCF-I31", "UCF-I32"):
        _require(
            inv in intent_invariants,
            f"AOS-INTENT-001 deve declarar o invariante {inv} em x-aos-contract.invariants",
        )

    # Vetor negativo 1: mutação da relação somente-leitura deve falhar fechado.
    bad_relation = _make_valid_record(scenario_id="ASFC-59")
    bad_relation["ra_01_2_traceability_matrix"]["ucf_boundary_contracts_readonly"][0][
        "relation"
    ] = "MUTABLE_REFERENCE"
    _require(
        bool(_validate_asfc_record(schema, bad_relation)),
        "Relação mutável em ucf_boundary_contracts_readonly deve ser rejeitada fail-closed",
    )

    # Vetor negativo 2: remoção de UCF-I32 dos invariantes alinhados deve falhar fechado.
    missing_inv = _make_valid_record(scenario_id="ASFC-59")
    missing_inv["ra_01_2_traceability_matrix"]["ucf_boundary_contracts_readonly"][0][
        "aligned_invariants"
    ] = ["UCF-I31"]
    _require(
        bool(_validate_asfc_record(schema, missing_inv)),
        "Omissão de UCF-I32 em ucf_boundary_contracts_readonly deve ser rejeitada fail-closed",
    )

    # Vetor negativo 3: $id adulterado deve falhar fechado.
    forged_id = _make_valid_record(scenario_id="ASFC-59")
    forged_id["ra_01_2_traceability_matrix"]["ucf_boundary_contracts_readonly"][0]["schema_id"] = (
        "https://example.invalid/AOS-INTENT-001.schema.json"
    )
    _require(
        bool(_validate_asfc_record(schema, forged_id)),
        "$id adulterado de AOS-INTENT-001 deve ser rejeitado fail-closed",
    )

    # Vetor negativo 4: campo desconhecido em UcfBoundaryContractRef deve falhar (additionalProperties: false).
    extra_ucf_field = _make_valid_record(scenario_id="ASFC-60")
    extra_ucf_field["ra_01_2_traceability_matrix"]["ucf_boundary_contracts_readonly"][0][
        "unexpected_field"
    ] = True
    _require(
        bool(_validate_asfc_record(schema, extra_ucf_field)),
        "Campo adicional em UcfBoundaryContractRef deve ser rejeitado por additionalProperties: false",
    )


def test_asfc_ucf_intent_bilateral_readonly_link_preserves_locks() -> None:
    """Guarda consumidora sob python3 -O: vínculo bilateral somente-leitura ASFC-v0.1 <-> AOS-INTENT-001."""
    schema = _load_schema()
    meta = schema.get("x-arkhe-contract", {})

    # 1. Travas epistêmicas preservadas sem promoção.
    locks = meta.get("epistemic_locks", {})
    _require(
        locks.get("epistemic_status") == "SPECIFIED_DRAFT",
        f"epistemic_status deve permanecer SPECIFIED_DRAFT: {locks!r}",
    )
    _require(
        locks.get("CROSS_CONTRACT_SEMANTIC_CONSISTENCY") == "NOT_ESTABLISHED",
        f"CROSS_CONTRACT_SEMANTIC_CONSISTENCY deve permanecer NOT_ESTABLISHED: {locks!r}",
    )
    _require(
        locks.get("FORMAL_VERIFICATION") == "NOT_PERFORMED",
        f"FORMAL_VERIFICATION deve permanecer NOT_PERFORMED: {locks!r}",
    )
    _require(
        locks.get("IMPLEMENTATION") == "NOT_AUTHORIZED",
        f"IMPLEMENTATION deve permanecer NOT_AUTHORIZED: {locks!r}",
    )
    _require(
        locks.get("FREEZE") == "NOT_AUTHORIZED",
        f"FREEZE deve permanecer NOT_AUTHORIZED: {locks!r}",
    )

    # 2. Matriz RA-01.2 preserva gate_g0_mutation_allowed is False e referencia AOS-INTENT-001 (UCF-I31, UCF-I32).
    matrix = meta.get("ra_01_2_traceability_matrix", {})
    _require(
        matrix.get("gate_g0_mutation_allowed") is False,
        "ra_01_2_traceability_matrix.gate_g0_mutation_allowed deve ser estritamente False",
    )
    gate_g0_ids = [
        item.get("contract_id")
        for item in matrix.get("gate_g0_contracts_readonly", [])
        if isinstance(item, dict)
    ]
    _require(
        gate_g0_ids == list(EXPECTED_GATE_G0_REFS.keys()),
        f"gate_g0_contracts_readonly não pode ser alterado: {gate_g0_ids!r}",
    )

    ucf_boundary = matrix.get("ucf_boundary_contracts_readonly", [])
    _require(
        isinstance(ucf_boundary, list) and len(ucf_boundary) >= 1,
        "ra_01_2_traceability_matrix deve declarar ucf_boundary_contracts_readonly",
    )
    intent_entries = [
        entry
        for entry in ucf_boundary
        if isinstance(entry, dict) and entry.get("contract_id") == "AOS-INTENT-001"
    ]
    _require(
        len(intent_entries) == 1,
        f"AOS-INTENT-001 deve aparecer exatamente uma vez em ucf_boundary_contracts_readonly: {ucf_boundary!r}",
    )
    intent_entry = intent_entries[0]

    expected_intent_path = "docs/contracts/AOS-INTENT-001.schema.json"
    expected_intent_id = "https://arkhe.computer/schemas/aos/v1/AOS-INTENT-001.schema.json"
    _require(
        intent_entry.get("schema_path") == expected_intent_path,
        f"schema_path inesperado para AOS-INTENT-001: {intent_entry.get('schema_path')!r}",
    )
    _require(
        intent_entry.get("schema_id") == expected_intent_id,
        f"schema_id inesperado para AOS-INTENT-001: {intent_entry.get('schema_id')!r}",
    )
    _require(
        intent_entry.get("relation") == "READ_ONLY_REFERENCE",
        f"relation de AOS-INTENT-001 deve ser READ_ONLY_REFERENCE: {intent_entry.get('relation')!r}",
    )
    _require(
        {"UCF-I31", "UCF-I32"}.issubset(set(intent_entry.get("aligned_invariants", []))),
        f"AOS-INTENT-001 deve referenciar UCF-I31 e UCF-I32: {intent_entry.get('aligned_invariants')!r}",
    )
    _require(
        {"ASFC-04", "ASFC-05"}.issubset(set(intent_entry.get("covered_sections", []))),
        f"AOS-INTENT-001 deve cobrir ASFC-04 e ASFC-05: {intent_entry.get('covered_sections')!r}",
    )

    # 3. Vínculo bilateral reverso em docs/contracts/AOS-INTENT-001.schema.json.
    intent_path = REPO_ROOT / expected_intent_path
    _require(intent_path.is_file(), f"Schema {expected_intent_path} ausente")
    intent_schema = json.loads(intent_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(intent_schema)
    _require(
        intent_schema.get("$id") == expected_intent_id,
        f"$id de AOS-INTENT-001 divergente: {intent_schema.get('$id')!r}",
    )
    intent_meta = intent_schema.get("x-aos-contract", {})
    _require(
        intent_meta.get("immutable_contract_refs", {}).get("asfc") == EXPECTED_SCHEMA_ID,
        "AOS-INTENT-001 deve referenciar o $id canônico de ASFC-v0.1 em immutable_contract_refs.asfc",
    )
    alignment = intent_meta.get("asfc_alignment", {})
    _require(
        alignment.get("relation") == "READ_ONLY_ALIGNMENT",
        f"asfc_alignment.relation deve ser READ_ONLY_ALIGNMENT: {alignment!r}",
    )
    _require(
        alignment.get("CROSS_CONTRACT_SEMANTIC_CONSISTENCY") == "NOT_ESTABLISHED",
        f"asfc_alignment deve preservar CROSS_CONTRACT_SEMANTIC_CONSISTENCY = NOT_ESTABLISHED: {alignment!r}",
    )


def test_asfc_verifier_cli_self_test_validates_ucf_boundary_contracts_readonly() -> None:
    """Teste fail-first: verify_asfc_contract.py --self-test --json deve validar ucf_boundary_contracts_readonly."""
    import subprocess
    import sys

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
