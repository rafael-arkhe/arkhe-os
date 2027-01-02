"""Suíte consumidora fail-closed para ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1.

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1.schema.json`
e sua execução sob `python3 -O` em `.github/workflows/contracts-guard.yml`
(usando `_require`, imune à remoção de `assert`), cobrindo os 8 perfis discriminados
de subordinação de runtimes e gateways externos ao Arkhe-OS:
1. `ARKHE-AGI-SSH-GATEWAY-SPEC-v0.1`
2. `ARKHE-AGENSH-INTEGRATION-CONTRACT-v0.1`
3. `ARKHE-LANGGRAPH-INTEGRATION-CONTRACT-v0.1`
4. `ARKHE-E2B-INTEGRATION-CONTRACT-v0.1`
5. `ARKHE-ADK-INTEGRATION-CONTRACT-v0.1`
6. `ARKHE-OPENHANDS-INTEGRATION-CONTRACT-v0.1`
7. `ARKHE-OPENAI-AGENTS-INTEGRATION-CONTRACT-v0.1`
8. `ARKHE-PYDANTIC-AI-INTEGRATION-CONTRACT-v0.1`
"""

from __future__ import annotations

import ast
import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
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
EXPECTED_WORKFLOW_CMD = (
    "python3 -O -m pytest tests/test_external_runtime_subordination_contract.py -q"
)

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

EXPECTED_READONLY_SCHEMAS: dict[str, str] = {
    "docs/contracts/AOS-AUTH-001.schema.json": (
        "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json"
    ),
    "docs/contracts/AOS-EFFECT-001.schema.json": (
        "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json"
    ),
    "docs/contracts/AOS-RECOVERY-001.schema.json": (
        "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
    ),
    "docs/contracts/AOS-PROVENANCE-001.schema.json": (
        "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
    ),
    "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json": (
        "https://arkhe.computer/schemas/aos/v0.1/"
        "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
    ),
    "docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json": (
        "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
    ),
}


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


def _check_execution_fence(fence: Any, prefix: str, errors: list[str]) -> None:
    """Valida invariantes numéricos de ExecutionFence no recurso alvo."""
    if not isinstance(fence, dict):
        return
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
            errors.append(f"{prefix}: TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT violado")
    if (
        decision == "ACCEPT"
        and isinstance(token_gen, int)
        and not isinstance(token_gen, bool)
        and isinstance(prev_accepted, int)
        and not isinstance(prev_accepted, bool)
        and token_gen <= prev_accepted
    ):
        errors.append(f"{prefix}: ACCEPTED_GENERATION(n+1) > ACCEPTED_GENERATION(n) violado")


def _validate_subordination_record(schema: dict[str, Any], record: dict[str, Any]) -> list[str]:
    """Valida registro via Draft202012Validator + invariantes cross-field numéricos."""
    errors: list[str] = []
    validator = Draft202012Validator(schema)
    for err in validator.iter_errors(record):
        path = ".".join(str(part) for part in err.absolute_path) or "$"
        errors.append(f"{path}: {err.message}")

    profile = record.get("subordination_profile")
    if not isinstance(profile, dict):
        return errors

    profile_id = record.get("profile_id")
    if profile_id == "ARKHE-AGI-SSH-GATEWAY-SPEC-v0.1":
        _check_execution_fence(
            profile.get("target_execution_fence"),
            "$.subordination_profile.target_execution_fence",
            errors,
        )
    elif profile_id == "ARKHE-LANGGRAPH-INTEGRATION-CONTRACT-v0.1":
        eff = profile.get("effect_idempotency_and_fence")
        if isinstance(eff, dict):
            _check_execution_fence(
                eff.get("execution_fence"),
                "$.subordination_profile.effect_idempotency_and_fence.execution_fence",
                errors,
            )
    elif profile_id == "ARKHE-AGENSH-INTEGRATION-CONTRACT-v0.1":
        uid_iso = profile.get("uid_secret_isolation")
        if isinstance(uid_iso, dict):
            r_uid = uid_iso.get("runtime_uid")
            s_uid = uid_iso.get("secret_custody_uid")
            if (
                isinstance(r_uid, int)
                and not isinstance(r_uid, bool)
                and isinstance(s_uid, int)
                and not isinstance(s_uid, bool)
                and r_uid == s_uid
            ):
                errors.append(
                    "$.subordination_profile.uid_secret_isolation: "
                    "runtime_uid não pode ser igual a secret_custody_uid"
                )
        rot = profile.get("secret_service_generational_rotation")
        if isinstance(rot, dict):
            gen_id = rot.get("generation_id")
            prev_gen = rot.get("previous_generation_id")
            if (
                isinstance(gen_id, int)
                and not isinstance(gen_id, bool)
                and isinstance(prev_gen, int)
                and not isinstance(prev_gen, bool)
                and gen_id <= prev_gen
            ):
                errors.append(
                    "$.subordination_profile.secret_service_generational_rotation: "
                    "generation_id deve ser estritamente maior que previous_generation_id"
                )

    return errors


def _valid_readonly_contract_refs() -> dict[str, Any]:
    return {
        "gate_g0_contracts_readonly": [
            {
                "contract_id": "AOS-AUTH-001",
                "schema_path": "docs/contracts/AOS-AUTH-001.schema.json",
                "schema_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
                "relation": "READ_ONLY_REFERENCE",
            },
            {
                "contract_id": "AOS-EFFECT-001",
                "schema_path": "docs/contracts/AOS-EFFECT-001.schema.json",
                "schema_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
                "relation": "READ_ONLY_REFERENCE",
            },
            {
                "contract_id": "AOS-RECOVERY-001",
                "schema_path": "docs/contracts/AOS-RECOVERY-001.schema.json",
                "schema_id": "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json",
                "relation": "READ_ONLY_REFERENCE",
            },
        ],
        "provenance_contract_readonly": {
            "contract_id": "AOS-PROVENANCE-001",
            "schema_path": "docs/contracts/AOS-PROVENANCE-001.schema.json",
            "schema_id": "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json",
            "relation": "READ_ONLY_REFERENCE",
        },
        "asfc_contract_readonly": {
            "contract_id": "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1",
            "short_id": "ASFC-v0.1",
            "schema_path": (
                "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
            ),
            "schema_id": (
                "https://arkhe.computer/schemas/aos/v0.1/"
                "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
            ),
            "relation": "READ_ONLY_REFERENCE",
        },
        "pqc_transition_policy_readonly": {
            "contract_id": "AOS-PQC-TRANSITION-POLICY-v0.1",
            "schema_path": "docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json",
            "schema_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
            ),
            "cutoff_date": "2028-01-01",
            "relation": "READ_ONLY_REFERENCE",
        },
        "gate_g0_mutation_allowed": False,
    }


def _valid_target_execution_fence(target_resource_id: str) -> dict[str, Any]:
    return {
        "target_resource_id": target_resource_id,
        "token_generation": 4,
        "target_max_generation": 3,
        "previous_accepted_generation": 3,
        "fence_decision": "ACCEPT",
        "stale_token_rule": "TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT",
        "monotonic_generation_rule": "ACCEPTED_GENERATION(n+1) > ACCEPTED_GENERATION(n)",
        "fencing_is_rollback": False,
        "fencing_semantics_lock": "FENCING != ROLLBACK",
    }


def _valid_profile_payloads() -> dict[str, dict[str, Any]]:
    return {
        "ARKHE-AGI-SSH-GATEWAY-SPEC-v0.1": {
            "profile_id": "ARKHE-AGI-SSH-GATEWAY-SPEC-v0.1",
            "distributed_single_use_consumption": {
                "gap_id": "GAP-06",
                "consumed_count": 1,
                "distributed_store_atomic_cas": True,
                "local_only_nonce_cache_allowed": False,
                "replay_disposition": "REJECT",
            },
            "admission_quarantine_atomicity": {
                "gap_id": "GAP-07",
                "atomic_admission_and_quarantine": True,
                "quarantine_state": "CLEAR",
                "admission_decision": "ADMIT",
            },
            "target_execution_fence": _valid_target_execution_fence("ssh://prod-bastion-01"),
        },
        "ARKHE-AGENSH-INTEGRATION-CONTRACT-v0.1": {
            "profile_id": "ARKHE-AGENSH-INTEGRATION-CONTRACT-v0.1",
            "secret_service_generational_rotation": {
                "service_name": "secret-service",
                "generation_id": 5,
                "previous_generation_id": 4,
                "monotonic_rotation_required": True,
                "stale_generation_rejected": True,
            },
            "delivery_receipts_subordination": {
                "source_module": "delivery_receipts.ts",
                "subordinated_to": ["AOS-EFFECT-001", "ASFC-v0.1"],
                "transport_ack_proves_effect_commit": False,
                "unknown_effect_disposition": "QUARANTINE_OR_RECONCILE",
            },
            "uid_secret_isolation": {
                "runtime_uid": 1001,
                "secret_custody_uid": 2001,
                "same_uid_execution_allowed": False,
                "uid_separation_enforced": True,
            },
        },
        "ARKHE-LANGGRAPH-INTEGRATION-CONTRACT-v0.1": {
            "profile_id": "ARKHE-LANGGRAPH-INTEGRATION-CONTRACT-v0.1",
            "durable_execution_semantics": {
                "semantic_lock": "DURABLE_EXECUTION != IDEMPOTENT_EFFECT",
                "durable_execution_implies_idempotent_effect": False,
            },
            "hitl_resume_authority_boundary": {
                "semantic_lock": "HITL_RESUME != AUTHORIZATION",
                "hitl_resume_grants_authorization": False,
                "guarded_entrypoints": [
                    "Command(resume=...)",
                    "update_state",
                    "fork",
                    "RetryPolicy",
                ],
                "aos_auth_revalidation_required": True,
            },
            "effect_idempotency_and_fence": {
                "idempotency_key_symbol": "K_idem",
                "idempotency_key_digest": "sha256:" + "a" * 64,
                "execution_fence": _valid_target_execution_fence("langgraph://effect-sink-01"),
            },
        },
        "ARKHE-E2B-INTEGRATION-CONTRACT-v0.1": {
            "profile_id": "ARKHE-E2B-INTEGRATION-CONTRACT-v0.1",
            "envd_internal_boundary": {
                "service_name": "envd",
                "x_internal": True,
                "port": 49983,
                "public_exposure_allowed": False,
            },
            "pause_fork_lifecycle_rotation": {
                "trigger_operations": ["pause", "fork()"],
                "lifecycle_id_rotated": True,
                "envd_access_token_rotated": True,
                "prior_leases_invalidated": True,
            },
            "unknown_idempotency_outcome": {
                "http_status": 422,
                "error_code": "idempotency_outcome_unknown",
                "aos_effect_state": "UNCONFIRMED",
                "mapping_rule": "422 idempotency_outcome_unknown -> UNCONFIRMED",
                "automatic_retry_allowed": False,
            },
            "signed_file_url_provenance_boundary": {
                "artifact_kind": "signedFileUrl",
                "token_prefix": "v1_",
                "semantic_lock": "signedFileUrl v1_ != AOS-PROVENANCE-001",
                "satisfies_aos_provenance_001": False,
            },
        },
        "ARKHE-ADK-INTEGRATION-CONTRACT-v0.1": {
            "profile_id": "ARKHE-ADK-INTEGRATION-CONTRACT-v0.1",
            "tool_confirmation_boundary": {
                "mechanism": "ToolConfirmation",
                "semantic_lock": "confirmed != HumanBoundary",
                "confirmed_satisfies_human_boundary": False,
                "aos_auth_001_required": True,
            },
            "tool_call_integrity_blindspot_mitigation": {
                "plugin_name": "ToolCallIntegrityPlugin",
                "mac_format_prefix": "v1:",
                "mac_algorithm": "HMAC-SHA256",
                "blindspot_contexts": ["Workflow", "resume"],
                "mitigation_enforced": True,
                "hmac_substitutes_aos_auth": False,
            },
            "kms_revocation_revalidation": {
                "in_memory_cache_sufficient": False,
                "kms_revocation_revalidation_required": True,
                "revocation_ordering_model": "SHARED_AUTHORITY_ORDER",
            },
        },
        "ARKHE-OPENHANDS-INTEGRATION-CONTRACT-v0.1": {
            "profile_id": "ARKHE-OPENHANDS-INTEGRATION-CONTRACT-v0.1",
            "auth_fallback_prohibition": {
                "anonymous_fallback_allowed": False,
                "implicit_internal_credential_allowed": False,
                "forbidden_modes": ["ANONYMOUS", "INTERNAL"],
            },
            "secret_exposure_enclave_guard": {
                "header_name": "X-Expose-Secrets",
                "header_value": "plaintext",
                "allowed_outside_enclave": False,
                "disposition_outside_enclave": "REJECT",
            },
            "conversation_lease_cross_host_guard": {
                "lease_type": "ConversationLease",
                "rejected_modes": ["HOST_LOCAL_ADVISORY", "SNAPSHOT_ONLY"],
                "cross_host_authority_accepted": False,
                "rejection_code": "REVOCATION_COVERAGE_NOT_ESTABLISHED",
            },
        },
        "ARKHE-OPENAI-AGENTS-INTEGRATION-CONTRACT-v0.1": {
            "profile_id": "ARKHE-OPENAI-AGENTS-INTEGRATION-CONTRACT-v0.1",
            "run_state_mount_authority_redaction": {
                "state_container": "RunState",
                "mount_authority_redacted": True,
                "plaintext_mount_credentials_in_state_allowed": False,
            },
            "a2a_approval_subordination": {
                "handler_name": "A2AApprovalHandler",
                "subordinated_to": "AOS-AUTH-001",
                "standalone_approval_grants_authority": False,
            },
            "encrypted_session_pqc_boundary": {
                "session_mechanism": "EncryptedSession",
                "cipher_suite": "Fernet+HKDF-SHA256",
                "pqc_attestation_status": "NOT_PQC_ATTESTATION",
                "satisfies_pqc_transition_policy": False,
                "pqc_cutoff_date": "2028-01-01",
            },
        },
        "ARKHE-PYDANTIC-AI-INTEGRATION-CONTRACT-v0.1": {
            "profile_id": "ARKHE-PYDANTIC-AI-INTEGRATION-CONTRACT-v0.1",
            "secret_transport_protection": {
                "transport_surface": "ParameterTransports",
                "protected_secret_types": ["SecretStr", "SecretBytes"],
                "plaintext_serialization_allowed": False,
            },
            "hook_bypass_prohibition": {
                "guarded_hook_prefix": "before_*",
                "wrapping_hook_prefix": "wrap_*",
                "bypass_before_via_wrap_allowed": False,
            },
            "ui_adapter_sanitization_boundary": {
                "method_name": "UIAdapter.sanitize_messages",
                "provides_approval_proof": False,
                "substitutes_aos_auth_001": False,
            },
            "authority_workspace_read_capping": {
                "component_name": "AuthorityWorkspace",
                "permitted_role": "READ_CAPPING_ONLY",
                "grants_write_or_execution_authority": False,
            },
        },
    }


def _make_valid_record(profile_id: str) -> dict[str, Any]:
    payloads = _valid_profile_payloads()
    _require(profile_id in payloads, f"Perfil desconhecido: {profile_id}")
    return {
        "schema_version": "arkhe.aos.external_runtime_subordination.v0.1",
        "contract_id": EXPECTED_CONTRACT_ID,
        "profile_id": profile_id,
        "subordination_profile": copy.deepcopy(payloads[profile_id]),
        "readonly_contract_refs": _valid_readonly_contract_refs(),
        "epistemic_locks": copy.deepcopy(EXPECTED_EPISTEMIC_LOCKS),
    }


def test_suite_uses_no_bare_assert_statements() -> None:
    """Garante imunidade real a `python3 -O` verificando ausência de `assert` via AST."""
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    _require(
        not assert_lines,
        f"FAIL_CLOSED: declarações assert proibidas em suíte -O nas linhas {assert_lines}",
    )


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

    for rel_path, expected_id in EXPECTED_READONLY_SCHEMAS.items():
        target = REPO_ROOT / rel_path
        _require(target.is_file(), f"Contrato somente-leitura referenciado ausente: {rel_path}")
        ref_doc = json.loads(target.read_text(encoding="utf-8"))
        _require(
            ref_doc.get("$id") == expected_id,
            f"$id divergente em {rel_path}: {ref_doc.get('$id')} != {expected_id}",
        )


@pytest.mark.parametrize("profile_id", EXPECTED_PROFILES)
def test_positive_valid_records_for_all_eight_profiles(profile_id: str) -> None:
    schema = _load_schema()
    record = _make_valid_record(profile_id)
    errors = _validate_subordination_record(schema, record)
    _require(not errors, f"Registro válido rejeitado para {profile_id}: {errors}")


def test_ssh_gateway_quarantined_denied_is_valid() -> None:
    schema = _load_schema()
    record = _make_valid_record("ARKHE-AGI-SSH-GATEWAY-SPEC-v0.1")
    record["subordination_profile"]["admission_quarantine_atomicity"]["quarantine_state"] = (
        "QUARANTINED"
    )
    record["subordination_profile"]["admission_quarantine_atomicity"]["admission_decision"] = "DENY"
    errors = _validate_subordination_record(schema, record)
    _require(not errors, f"Estado QUARANTINED + DENY deveria ser aceito: {errors}")


def _mutate_ssh_double_consume(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["distributed_single_use_consumption"]["consumed_count"] = 2


def _mutate_ssh_local_nonce_cache(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["distributed_single_use_consumption"][
        "local_only_nonce_cache_allowed"
    ] = True


def _mutate_ssh_quarantined_admit(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["admission_quarantine_atomicity"]["quarantine_state"] = (
        "QUARANTINED"
    )
    rec["subordination_profile"]["admission_quarantine_atomicity"]["admission_decision"] = "ADMIT"


def _mutate_ssh_revoked_admit(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["admission_quarantine_atomicity"]["quarantine_state"] = "REVOKED"
    rec["subordination_profile"]["admission_quarantine_atomicity"]["admission_decision"] = "ADMIT"


def _mutate_ssh_stale_fence_accept(rec: dict[str, Any]) -> None:
    fence = rec["subordination_profile"]["target_execution_fence"]
    fence["token_generation"] = 2
    fence["target_max_generation"] = 5
    fence["fence_decision"] = "ACCEPT"


def _mutate_ssh_non_monotonic_fence(rec: dict[str, Any]) -> None:
    fence = rec["subordination_profile"]["target_execution_fence"]
    fence["token_generation"] = 3
    fence["target_max_generation"] = 3
    fence["previous_accepted_generation"] = 3
    fence["fence_decision"] = "ACCEPT"


def _mutate_ssh_fence_is_rollback(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["target_execution_fence"]["fencing_is_rollback"] = True


def _mutate_agensh_non_monotonic_rotation(rec: dict[str, Any]) -> None:
    rot = rec["subordination_profile"]["secret_service_generational_rotation"]
    rot["generation_id"] = 4
    rot["previous_generation_id"] = 4


def _mutate_agensh_missing_asfc_subordination(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["delivery_receipts_subordination"]["subordinated_to"] = [
        "AOS-EFFECT-001"
    ]


def _mutate_agensh_ack_proves_commit(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["delivery_receipts_subordination"][
        "transport_ack_proves_effect_commit"
    ] = True


def _mutate_agensh_same_uid_numeric(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["uid_secret_isolation"]["secret_custody_uid"] = 1001


def _mutate_agensh_same_uid_allowed(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["uid_secret_isolation"]["same_uid_execution_allowed"] = True


def _mutate_langgraph_durable_equals_idempotent(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["durable_execution_semantics"][
        "durable_execution_implies_idempotent_effect"
    ] = True


def _mutate_langgraph_hitl_grants_auth(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["hitl_resume_authority_boundary"][
        "hitl_resume_grants_authorization"
    ] = True


def _mutate_langgraph_missing_retry_policy(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["hitl_resume_authority_boundary"]["guarded_entrypoints"] = [
        "Command(resume=...)",
        "update_state",
        "fork",
    ]


def _mutate_langgraph_stale_fence(rec: dict[str, Any]) -> None:
    fence = rec["subordination_profile"]["effect_idempotency_and_fence"]["execution_fence"]
    fence["token_generation"] = 1
    fence["target_max_generation"] = 4
    fence["fence_decision"] = "ACCEPT"


def _mutate_e2b_envd_not_internal(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["envd_internal_boundary"]["x_internal"] = False


def _mutate_e2b_envd_wrong_port(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["envd_internal_boundary"]["port"] = 8080


def _mutate_e2b_pause_no_rotation(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["pause_fork_lifecycle_rotation"]["lifecycle_id_rotated"] = False


def _mutate_e2b_pause_leases_not_invalidated(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["pause_fork_lifecycle_rotation"]["prior_leases_invalidated"] = (
        False
    )


def _mutate_e2b_422_promoted_to_completed(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["unknown_idempotency_outcome"]["aos_effect_state"] = "COMPLETED"


def _mutate_e2b_signed_url_as_provenance(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["signed_file_url_provenance_boundary"][
        "satisfies_aos_provenance_001"
    ] = True


def _mutate_adk_confirmed_as_human_boundary(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["tool_confirmation_boundary"][
        "confirmed_satisfies_human_boundary"
    ] = True


def _mutate_adk_blindspot_unmitigated(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["tool_call_integrity_blindspot_mitigation"][
        "mitigation_enforced"
    ] = False


def _mutate_adk_hmac_substitutes_auth(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["tool_call_integrity_blindspot_mitigation"][
        "hmac_substitutes_aos_auth"
    ] = True


def _mutate_adk_kms_cache_sufficient(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["kms_revocation_revalidation"]["in_memory_cache_sufficient"] = True


def _mutate_adk_kms_snapshot_only(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["kms_revocation_revalidation"]["revocation_ordering_model"] = (
        "SNAPSHOT_ONLY"
    )


def _mutate_openhands_anonymous_fallback(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["auth_fallback_prohibition"]["anonymous_fallback_allowed"] = True


def _mutate_openhands_implicit_internal(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["auth_fallback_prohibition"][
        "implicit_internal_credential_allowed"
    ] = True


def _mutate_openhands_expose_secrets_outside_enclave(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["secret_exposure_enclave_guard"]["allowed_outside_enclave"] = True


def _mutate_openhands_lease_cross_host_accepted(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["conversation_lease_cross_host_guard"][
        "cross_host_authority_accepted"
    ] = True


def _mutate_openai_run_state_unredacted(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["run_state_mount_authority_redaction"][
        "mount_authority_redacted"
    ] = False


def _mutate_openai_a2a_standalone_authority(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["a2a_approval_subordination"][
        "standalone_approval_grants_authority"
    ] = True


def _mutate_openai_encrypted_session_as_pqc(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["encrypted_session_pqc_boundary"]["pqc_attestation_status"] = (
        "PQC_ATTESTED"
    )


def _mutate_pydantic_secret_plaintext_transport(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["secret_transport_protection"][
        "plaintext_serialization_allowed"
    ] = True


def _mutate_pydantic_bypass_before_via_wrap(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["hook_bypass_prohibition"]["bypass_before_via_wrap_allowed"] = True


def _mutate_pydantic_ui_sanitize_as_proof(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["ui_adapter_sanitization_boundary"]["provides_approval_proof"] = (
        True
    )


def _mutate_pydantic_workspace_write_authority(rec: dict[str, Any]) -> None:
    rec["subordination_profile"]["authority_workspace_read_capping"][
        "grants_write_or_execution_authority"
    ] = True


NEGATIVE_PROFILE_VECTORS: list[tuple[str, str, Callable[[dict[str, Any]], None]]] = [
    ("ssh_gap06_double_consume", "ARKHE-AGI-SSH-GATEWAY-SPEC-v0.1", _mutate_ssh_double_consume),
    (
        "ssh_gap06_local_nonce_cache",
        "ARKHE-AGI-SSH-GATEWAY-SPEC-v0.1",
        _mutate_ssh_local_nonce_cache,
    ),
    (
        "ssh_gap07_quarantined_admit",
        "ARKHE-AGI-SSH-GATEWAY-SPEC-v0.1",
        _mutate_ssh_quarantined_admit,
    ),
    ("ssh_gap07_revoked_admit", "ARKHE-AGI-SSH-GATEWAY-SPEC-v0.1", _mutate_ssh_revoked_admit),
    (
        "ssh_stale_fence_accept",
        "ARKHE-AGI-SSH-GATEWAY-SPEC-v0.1",
        _mutate_ssh_stale_fence_accept,
    ),
    (
        "ssh_non_monotonic_fence",
        "ARKHE-AGI-SSH-GATEWAY-SPEC-v0.1",
        _mutate_ssh_non_monotonic_fence,
    ),
    ("ssh_fence_is_rollback", "ARKHE-AGI-SSH-GATEWAY-SPEC-v0.1", _mutate_ssh_fence_is_rollback),
    (
        "agensh_non_monotonic_rotation",
        "ARKHE-AGENSH-INTEGRATION-CONTRACT-v0.1",
        _mutate_agensh_non_monotonic_rotation,
    ),
    (
        "agensh_missing_asfc_subordination",
        "ARKHE-AGENSH-INTEGRATION-CONTRACT-v0.1",
        _mutate_agensh_missing_asfc_subordination,
    ),
    (
        "agensh_ack_proves_commit",
        "ARKHE-AGENSH-INTEGRATION-CONTRACT-v0.1",
        _mutate_agensh_ack_proves_commit,
    ),
    (
        "agensh_same_uid_numeric",
        "ARKHE-AGENSH-INTEGRATION-CONTRACT-v0.1",
        _mutate_agensh_same_uid_numeric,
    ),
    (
        "agensh_same_uid_allowed",
        "ARKHE-AGENSH-INTEGRATION-CONTRACT-v0.1",
        _mutate_agensh_same_uid_allowed,
    ),
    (
        "langgraph_durable_equals_idempotent",
        "ARKHE-LANGGRAPH-INTEGRATION-CONTRACT-v0.1",
        _mutate_langgraph_durable_equals_idempotent,
    ),
    (
        "langgraph_hitl_grants_auth",
        "ARKHE-LANGGRAPH-INTEGRATION-CONTRACT-v0.1",
        _mutate_langgraph_hitl_grants_auth,
    ),
    (
        "langgraph_missing_retry_policy",
        "ARKHE-LANGGRAPH-INTEGRATION-CONTRACT-v0.1",
        _mutate_langgraph_missing_retry_policy,
    ),
    (
        "langgraph_stale_fence",
        "ARKHE-LANGGRAPH-INTEGRATION-CONTRACT-v0.1",
        _mutate_langgraph_stale_fence,
    ),
    ("e2b_envd_not_internal", "ARKHE-E2B-INTEGRATION-CONTRACT-v0.1", _mutate_e2b_envd_not_internal),
    ("e2b_envd_wrong_port", "ARKHE-E2B-INTEGRATION-CONTRACT-v0.1", _mutate_e2b_envd_wrong_port),
    (
        "e2b_pause_no_rotation",
        "ARKHE-E2B-INTEGRATION-CONTRACT-v0.1",
        _mutate_e2b_pause_no_rotation,
    ),
    (
        "e2b_pause_leases_not_invalidated",
        "ARKHE-E2B-INTEGRATION-CONTRACT-v0.1",
        _mutate_e2b_pause_leases_not_invalidated,
    ),
    (
        "e2b_422_promoted_to_completed",
        "ARKHE-E2B-INTEGRATION-CONTRACT-v0.1",
        _mutate_e2b_422_promoted_to_completed,
    ),
    (
        "e2b_signed_url_as_provenance",
        "ARKHE-E2B-INTEGRATION-CONTRACT-v0.1",
        _mutate_e2b_signed_url_as_provenance,
    ),
    (
        "adk_confirmed_as_human_boundary",
        "ARKHE-ADK-INTEGRATION-CONTRACT-v0.1",
        _mutate_adk_confirmed_as_human_boundary,
    ),
    (
        "adk_blindspot_unmitigated",
        "ARKHE-ADK-INTEGRATION-CONTRACT-v0.1",
        _mutate_adk_blindspot_unmitigated,
    ),
    (
        "adk_hmac_substitutes_auth",
        "ARKHE-ADK-INTEGRATION-CONTRACT-v0.1",
        _mutate_adk_hmac_substitutes_auth,
    ),
    (
        "adk_kms_cache_sufficient",
        "ARKHE-ADK-INTEGRATION-CONTRACT-v0.1",
        _mutate_adk_kms_cache_sufficient,
    ),
    (
        "adk_kms_snapshot_only",
        "ARKHE-ADK-INTEGRATION-CONTRACT-v0.1",
        _mutate_adk_kms_snapshot_only,
    ),
    (
        "openhands_anonymous_fallback",
        "ARKHE-OPENHANDS-INTEGRATION-CONTRACT-v0.1",
        _mutate_openhands_anonymous_fallback,
    ),
    (
        "openhands_implicit_internal",
        "ARKHE-OPENHANDS-INTEGRATION-CONTRACT-v0.1",
        _mutate_openhands_implicit_internal,
    ),
    (
        "openhands_expose_secrets_outside_enclave",
        "ARKHE-OPENHANDS-INTEGRATION-CONTRACT-v0.1",
        _mutate_openhands_expose_secrets_outside_enclave,
    ),
    (
        "openhands_lease_cross_host_accepted",
        "ARKHE-OPENHANDS-INTEGRATION-CONTRACT-v0.1",
        _mutate_openhands_lease_cross_host_accepted,
    ),
    (
        "openai_run_state_unredacted",
        "ARKHE-OPENAI-AGENTS-INTEGRATION-CONTRACT-v0.1",
        _mutate_openai_run_state_unredacted,
    ),
    (
        "openai_a2a_standalone_authority",
        "ARKHE-OPENAI-AGENTS-INTEGRATION-CONTRACT-v0.1",
        _mutate_openai_a2a_standalone_authority,
    ),
    (
        "openai_encrypted_session_as_pqc",
        "ARKHE-OPENAI-AGENTS-INTEGRATION-CONTRACT-v0.1",
        _mutate_openai_encrypted_session_as_pqc,
    ),
    (
        "pydantic_secret_plaintext_transport",
        "ARKHE-PYDANTIC-AI-INTEGRATION-CONTRACT-v0.1",
        _mutate_pydantic_secret_plaintext_transport,
    ),
    (
        "pydantic_bypass_before_via_wrap",
        "ARKHE-PYDANTIC-AI-INTEGRATION-CONTRACT-v0.1",
        _mutate_pydantic_bypass_before_via_wrap,
    ),
    (
        "pydantic_ui_sanitize_as_proof",
        "ARKHE-PYDANTIC-AI-INTEGRATION-CONTRACT-v0.1",
        _mutate_pydantic_ui_sanitize_as_proof,
    ),
    (
        "pydantic_workspace_write_authority",
        "ARKHE-PYDANTIC-AI-INTEGRATION-CONTRACT-v0.1",
        _mutate_pydantic_workspace_write_authority,
    ),
]


@pytest.mark.parametrize(
    ("vector_id", "profile_id", "mutator"),
    NEGATIVE_PROFILE_VECTORS,
    ids=[item[0] for item in NEGATIVE_PROFILE_VECTORS],
)
def test_negative_profile_vectors_fail_closed(
    vector_id: str,
    profile_id: str,
    mutator: Callable[[dict[str, Any]], None],
) -> None:
    schema = _load_schema()
    record = _make_valid_record(profile_id)
    mutator(record)
    errors = _validate_subordination_record(schema, record)
    _require(
        bool(errors),
        f"FAIL_CLOSED: vetor negativo {vector_id} ({profile_id}) foi aceito indevidamente",
    )


def test_cross_profile_discriminator_mismatch_rejected() -> None:
    schema = _load_schema()
    record = _make_valid_record("ARKHE-AGI-SSH-GATEWAY-SPEC-v0.1")
    record["profile_id"] = "ARKHE-E2B-INTEGRATION-CONTRACT-v0.1"
    errors = _validate_subordination_record(schema, record)
    _require(bool(errors), "Divergência entre profile_id raiz e payload deveria ser rejeitada")


def test_unknown_fields_rejected_at_root_and_nested_profile() -> None:
    schema = _load_schema()

    root_extra = _make_valid_record("ARKHE-PYDANTIC-AI-INTEGRATION-CONTRACT-v0.1")
    root_extra["campo_nao_declarado"] = True
    _require(
        bool(_validate_subordination_record(schema, root_extra)),
        "Campo desconhecido na raiz deveria ser rejeitado por additionalProperties: false",
    )

    nested_extra = _make_valid_record("ARKHE-OPENHANDS-INTEGRATION-CONTRACT-v0.1")
    nested_extra["subordination_profile"]["extra_bypass"] = "allow"
    _require(
        bool(_validate_subordination_record(schema, nested_extra)),
        "Campo desconhecido no perfil deveria ser rejeitado por additionalProperties: false",
    )


@pytest.mark.parametrize(
    ("lock_key", "bad_value"),
    [
        ("epistemic_status", "FROZEN"),
        ("IMPLEMENTATION", "AUTHORIZED"),
        ("FREEZE", "AUTHORIZED"),
        ("FORMAL_VERIFICATION", "VERIFIED"),
        ("CROSS_CONTRACT_SEMANTIC_CONSISTENCY", "ESTABLISHED"),
    ],
)
def test_epistemic_lock_promotion_rejected(lock_key: str, bad_value: str) -> None:
    schema = _load_schema()
    record = _make_valid_record("ARKHE-ADK-INTEGRATION-CONTRACT-v0.1")
    record["epistemic_locks"][lock_key] = bad_value
    errors = _validate_subordination_record(schema, record)
    _require(
        bool(errors),
        f"Promoção indevida da trava {lock_key}={bad_value} deveria ser rejeitada",
    )


def test_gate_g0_mutation_and_pqc_cutoff_drift_rejected() -> None:
    schema = _load_schema()

    g0_mut = _make_valid_record("ARKHE-OPENAI-AGENTS-INTEGRATION-CONTRACT-v0.1")
    g0_mut["readonly_contract_refs"]["gate_g0_mutation_allowed"] = True
    _require(
        bool(_validate_subordination_record(schema, g0_mut)),
        "gate_g0_mutation_allowed=True deveria ser rejeitado",
    )

    pqc_drift = _make_valid_record("ARKHE-OPENAI-AGENTS-INTEGRATION-CONTRACT-v0.1")
    pqc_drift["readonly_contract_refs"]["pqc_transition_policy_readonly"]["cutoff_date"] = (
        "2030-01-01"
    )
    _require(
        bool(_validate_subordination_record(schema, pqc_drift)),
        "Desvio da data de corte PQC 2028-01-01 deveria ser rejeitado",
    )


def test_contracts_guard_workflow_executes_suite_under_python_dash_o() -> None:
    workflow_path = REPO_ROOT / WORKFLOW_REL_PATH
    _require(workflow_path.is_file(), f"Workflow ausente: {WORKFLOW_REL_PATH.as_posix()}")
    content = workflow_path.read_text(encoding="utf-8")
    _require(
        EXPECTED_WORKFLOW_CMD in content,
        f"Workflow contracts-guard.yml deve executar `{EXPECTED_WORKFLOW_CMD}`",
    )
