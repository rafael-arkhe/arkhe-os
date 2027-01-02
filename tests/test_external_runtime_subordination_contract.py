"""Suíte consumidora fail-closed para ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1.

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1.schema.json` (Lote 1:
Execução & Enclave — `SSH_GATEWAY`, `AGENSH`, `E2B`, `OPENHANDS`; Lote 2: Orquestradores
Agênticos — `LANGGRAPH`, `ADK`, `OPENAI_AGENTS`, `PYDANTIC_AI`; Lote 3: Multiagente &
Navegador — `CREWAI`, `BROWSER_USE`) e sua integração em
`.github/workflows/contracts-guard.yml` sob `python3 -O` (sem depender de `assert`), garantindo:
- fechamento recursivo `additionalProperties: false` em todos os nós de objeto;
- subordinação estrita de autoridade sem autoridade ambiental (`ERSC-I01`) e mediação pré-efeito
  com delegação estritamente restritiva (`ERSC-I02`);
- `ExecutionFence` monotônico alinhado a `ASFC-v0.1` (`ERSC-I03`);
- cobertura de revogação fail-closed com rejeição de `SNAPSHOT_ONLY` (`ERSC-I04`);
- reconciliação sem prova por ACK/exit code e sem *retry* cego sob `EFFECT_STATE_UNKNOWN`
  (`ERSC-I05`);
- contenção de egresso e identidade efêmera (`ERSC-I06`) e proveniência com separação de
  verificador independente (`ERSC-I07`);
- discriminação fechada de controles específicos por perfil e lote nos 10 perfis (`ERSC-I08`);
- referências estritamente somente-leitura aos contratos Gate G0, `ASFC-v0.1`,
  `AOS-NET-CONTAINMENT-001`, `AOS-INTENT-001` e `AOS-PQC-TRANSITION-POLICY-v0.1` (`ERSC-I09`)
  e travas epistêmicas literais `SPECIFIED_DRAFT` / `NOT_AUTHORIZED` (`ERSC-I10`).

Verificação local obrigatória (fail-closed, sob `python3 -O`):
`uv run --no-project --with pytest==9.2.0 --with jsonschema==4.23.0 python3 -O -m pytest tests/test_external_runtime_subordination_contract.py -v`
"""

from __future__ import annotations

import ast
import copy
import json
import re
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker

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
EXPECTED_SCHEMA_VERSION = "arkhe.aos.external-runtime-subordination.v0.1"
EXPECTED_LOTE1_PROFILES: tuple[str, ...] = (
    "SSH_GATEWAY",
    "AGENSH",
    "E2B",
    "OPENHANDS",
)
EXPECTED_LOTE2_PROFILES: tuple[str, ...] = (
    "LANGGRAPH",
    "ADK",
    "OPENAI_AGENTS",
    "PYDANTIC_AI",
)
EXPECTED_LOTE3_PROFILES: tuple[str, ...] = (
    "CREWAI",
    "BROWSER_USE",
)
EXPECTED_ALL_PROFILES: tuple[str, ...] = (
    EXPECTED_LOTE1_PROFILES + EXPECTED_LOTE2_PROFILES + EXPECTED_LOTE3_PROFILES
)
EXPECTED_ACCEPTED_REVOCATION_MODELS: tuple[str, ...] = (
    "SHARED_AUTHORITY_ORDER",
    "SOURCE_PREPARE_AND_FENCE",
    "AUTHORITY_INGESTION_ORDER",
)
EXPECTED_EPISTEMIC_LOCKS: dict[str, str] = {
    "epistemic_status": "SPECIFIED_DRAFT",
    "CROSS_CONTRACT_SEMANTIC_CONSISTENCY": "NOT_ESTABLISHED",
    "FORMAL_VERIFICATION": "NOT_PERFORMED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
}
EXPECTED_CI_CMD = "python3 -O -m pytest tests/test_external_runtime_subordination_contract.py -q"

ERSC_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")
ERSC_PREFIXED_DIGEST_RE = re.compile(r"^(sha256|blake3):[0-9a-f]{64}\Z")
ERSC_IDENTIFIER_FIELD_PATHS: tuple[tuple[str, ...], ...] = (
    ("record_id",),
    ("runtime_profile", "runtime_version_ref"),
    ("subordination_envelope", "scope_id"),
    ("execution_fence", "target_resource_id"),
    ("egress_and_identity_containment", "egress_policy_ref"),
    ("provenance_binding", "executor_identity_ref"),
    ("provenance_binding", "independent_verifier_identity_ref"),
)
ERSC_PREFIXED_DIGEST_FIELD_PATHS: tuple[tuple[str, ...], ...] = (
    ("subordination_envelope", "capability_envelope_digest"),
    ("provenance_binding", "artifact_digest"),
)


def _require(condition: bool, message: str) -> None:
    """Asserção explícita imune a `python3 -O` (`PYTHONOPTIMIZE=1`)."""
    if not condition:
        raise AssertionError(message)


UTC_RFC3339_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z\Z")


def _contains_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _check_no_control_chars(node: Any, path: str, errors: list[str]) -> None:
    """Rejeita recursivamente caracteres de controle (`\\n`, `\\r`, `\\x00`, etc.) em strings."""
    if isinstance(node, str):
        if _contains_control_chars(node):
            errors.append(
                f"{path}: string contém caractere de controle proibido (\\n, \\r, \\x00, etc.)"
            )
    elif isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and _contains_control_chars(key):
                errors.append(f"{path}: chave contém caractere de controle proibido: {key!r}")
            _check_no_control_chars(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_no_control_chars(item, f"{path}[{idx}]", errors)


def _build_strict_format_checker() -> FormatChecker:
    """Constrói FormatChecker com validação RFC 3339 UTC estrita para date-time."""
    checker = FormatChecker()

    @checker.checks("date-time")
    def _check_strict_rfc3339_utc(value: object) -> bool:
        if (
            not isinstance(value, str)
            or _contains_control_chars(value)
            or not UTC_RFC3339_RE.fullmatch(value)
        ):
            return False
        try:
            datetime.fromisoformat(value[:-1] + "+00:00")
        except ValueError:
            return False
        return True

    return checker


def _load_schema(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    schema_path = repo_root / SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema ERSC-v0.1 ausente em {SCHEMA_REL_PATH.as_posix()}")
    return json.loads(schema_path.read_text(encoding="utf-8"))


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    """Verifica recursivamente que todo nó `type: object` declara `additionalProperties: false`."""
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            errors.append(f"{path}: nó de objeto sem additionalProperties: false")
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract", "x-aos-contract"):
                continue
            _check_closed_objects(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", errors)


def validate_contract_metadata(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Valida integridade estrutural e travas epistêmicas do schema ERSC-v0.1 em disco."""
    schema = _load_schema(repo_root)
    Draft202012Validator.check_schema(schema)

    if schema.get("$schema") != EXPECTED_DRAFT:
        raise ValueError(f"FAIL_CLOSED: $schema divergente: {schema.get('$schema')!r}")
    if schema.get("$id") != EXPECTED_SCHEMA_ID:
        raise ValueError(f"FAIL_CLOSED: $id divergente: {schema.get('$id')!r}")

    closed_errors: list[str] = []
    _check_closed_objects(schema, "$", closed_errors)
    if closed_errors:
        raise ValueError("FAIL_CLOSED: objetos abertos detectados: " + "; ".join(closed_errors))

    meta = schema.get("x-arkhe-contract")
    if not isinstance(meta, dict):
        raise ValueError("FAIL_CLOSED: bloco x-arkhe-contract ausente")

    locks = meta.get("epistemic_locks")
    if not isinstance(locks, dict):
        raise ValueError("FAIL_CLOSED: x-arkhe-contract.epistemic_locks ausente")
    for lock_key, expected_val in EXPECTED_EPISTEMIC_LOCKS.items():
        if locks.get(lock_key) != expected_val:
            raise ValueError(
                f"FAIL_CLOSED: x-arkhe-contract.epistemic_locks.{lock_key} "
                f"esperado={expected_val!r} obtido={locks.get(lock_key)!r}"
            )

    readonly_meta = meta.get("readonly_contract_refs")
    if (
        not isinstance(readonly_meta, dict)
        or readonly_meta.get("gate_g0_mutation_allowed") is not False
    ):
        raise ValueError(
            "FAIL_CLOSED: x-arkhe-contract.readonly_contract_refs.gate_g0_mutation_allowed deve ser false"
        )

    return schema


def _validate_ersc_record(schema: dict[str, Any], record: dict[str, Any]) -> list[str]:
    """Valida registro ERSC-v0.1 via Draft202012Validator + invariantes cross-field."""
    errors: list[str] = []

    _check_no_control_chars(record, "$", errors)

    rev_model = record.get("revocation_ordering_model")
    if isinstance(rev_model, dict) and rev_model.get("model_id") == "SNAPSHOT_ONLY":
        errors.append(
            "$.revocation_ordering_model.model_id: REVOCATION_COVERAGE_NOT_ESTABLISHED "
            "(SNAPSHOT_ONLY rejeitado fail-closed)"
        )

    validator = Draft202012Validator(schema, format_checker=_build_strict_format_checker())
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
            and token_gen < target_max
            and decision != "REJECT"
        ):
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

    provenance = record.get("provenance_binding")
    if isinstance(provenance, dict):
        executor_id = provenance.get("executor_identity_ref")
        verifier_id = provenance.get("independent_verifier_identity_ref")
        if isinstance(executor_id, str) and executor_id == verifier_id:
            errors.append(
                "$.provenance_binding: executor_identity_ref não pode ser igual a "
                "independent_verifier_identity_ref (ERSC-I07)"
            )

    runtime_profile = record.get("runtime_profile")
    if isinstance(runtime_profile, dict):
        top_batch = record.get("subordination_batch")
        nested_batch = runtime_profile.get("subordination_batch")
        if (
            isinstance(top_batch, str)
            and isinstance(nested_batch, str)
            and top_batch != nested_batch
        ):
            errors.append(
                "$.subordination_batch: deve coincidir com runtime_profile.subordination_batch"
            )

    def _get_nested(obj: dict[str, Any], path_parts: tuple[str, ...]) -> Any:
        curr: Any = obj
        for part in path_parts:
            if not isinstance(curr, dict):
                return None
            curr = curr.get(part)
        return curr

    for field_path in ERSC_IDENTIFIER_FIELD_PATHS:
        val = _get_nested(record, field_path)
        if isinstance(val, str) and (
            "\n" in val or "\r" in val or not ERSC_IDENTIFIER_RE.fullmatch(val)
        ):
            dotted = ".".join(field_path)
            errors.append(f"$.{dotted}: identificador contém \\n/\\r ou viola padrão estrito \\Z")

    for field_path in ERSC_PREFIXED_DIGEST_FIELD_PATHS:
        val = _get_nested(record, field_path)
        if isinstance(val, str) and (
            "\n" in val or "\r" in val or not ERSC_PREFIXED_DIGEST_RE.fullmatch(val)
        ):
            dotted = ".".join(field_path)
            errors.append(f"$.{dotted}: digest contém \\n/\\r ou viola padrão estrito \\Z")

    return errors


def _make_profile_controls(profile_id: str) -> dict[str, Any]:
    if profile_id == "SSH_GATEWAY":
        return {
            "ssh_gateway_controls": {
                "ssh_agent_forwarding_allowed": False,
                "port_forwarding_allowed": False,
                "ambient_ssh_key_authority_allowed": False,
                "ephemeral_capability_bound_cert_required": True,
                "forced_command_mediation_required": True,
                "host_key_pinning_required": True,
            }
        }
    if profile_id == "AGENSH":
        return {
            "agensh_controls": {
                "peer_self_authorization_allowed": False,
                "unbounded_subagent_spawn_allowed": False,
                "gitea_or_chat_ack_as_effect_proof_allowed": False,
                "delegation_monotonic_narrowing_required": True,
                "per_worker_capability_envelope_required": True,
                "independent_verifier_separation_required": True,
                "max_concurrent_workers": 16,
            }
        }
    if profile_id == "E2B":
        return {
            "e2b_controls": {
                "ambient_sandbox_credentials_allowed": False,
                "snapshot_resume_without_refence_allowed": False,
                "sandbox_isolation_attested_required": True,
                "ephemeral_filesystem_quarantine_required": True,
                "execution_fence_on_resume_required": True,
                "max_sandbox_ttl_seconds": 900,
            }
        }
    if profile_id == "OPENHANDS":
        return {
            "openhands_controls": {
                "unmediated_host_mount_allowed": False,
                "unmediated_browser_or_network_egress_allowed": False,
                "prompt_or_tool_output_authority_elevation_allowed": False,
                "pre_effect_capability_mediation_required": True,
                "event_stream_evidence_digest_binding_required": True,
                "unknown_effect_blind_retry_prohibited": True,
            }
        }
    if profile_id == "LANGGRAPH":
        return {
            "langgraph_controls": {
                "durable_execution_equals_idempotent_effect": False,
                "hitl_resume_equals_authorization": False,
                "checkpoint_replay_without_aos_auth_revalidation_allowed": False,
                "idempotency_key_and_execution_fence_required": True,
                "guarded_resume_surfaces": [
                    "Command(resume=...)",
                    "update_state",
                    "fork",
                    "RetryPolicy",
                ],
            }
        }
    if profile_id == "ADK":
        return {
            "adk_controls": {
                "tool_confirmation_satisfies_human_boundary": False,
                "hmac_plugin_substitutes_aos_auth_allowed": False,
                "tool_call_integrity_plugin_satisfies_pqc_transition_policy": False,
                "pqc_transition_policy_ref": "AOS-PQC-TRANSITION-POLICY-v0.1",
                "pqc_cutoff_date": "2028-01-01",
                "in_memory_revocation_cache_sufficient": False,
                "workflow_and_resume_blindspot_mitigation_required": True,
                "kms_revocation_revalidation_required": True,
                "blindspot_contexts": ["Workflow", "resume"],
            }
        }
    if profile_id == "OPENAI_AGENTS":
        return {
            "openai_agents_controls": {
                "plaintext_mount_credentials_in_run_state_allowed": False,
                "a2a_standalone_approval_grants_authority": False,
                "encrypted_session_satisfies_pqc_transition_policy": False,
                "run_state_mount_authority_redacted_required": True,
                "a2a_approval_subordinated_to_aos_auth_required": True,
                "encrypted_session_pqc_status": "NOT_PQC_ATTESTATION",
                "pqc_cutoff_date": "2028-01-01",
            }
        }
    if profile_id == "PYDANTIC_AI":
        return {
            "pydantic_ai_controls": {
                "plaintext_secret_serialization_in_parameter_transports_allowed": False,
                "bypass_before_hooks_via_wrap_hooks_allowed": False,
                "ui_adapter_sanitize_messages_provides_approval_proof": False,
                "authority_workspace_grants_write_or_execution_authority": False,
                "authority_workspace_permitted_role": "READ_CAPPING_ONLY",
                "protected_secret_types": ["SecretStr", "SecretBytes"],
            }
        }
    if profile_id == "CREWAI":
        return {
            "crewai_controls": {
                "a2a_pqc_policy_ref": {
                    "contract_id": "AOS-PQC-TRANSITION-POLICY-v0.1",
                    "schema_path": "docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json",
                    "schema_id": (
                        "https://arkhe.computer/schemas/aos/v1/"
                        "AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
                    ),
                    "relation": "READ_ONLY_REFERENCE",
                    "pqc_cutoff_date": "2028-01-01",
                    "classical_jws_post_cutoff_allowed": False,
                    "disallowed_post_cutoff_jws_families": ["RS*", "ES*", "PS*"],
                },
                "a2a_pqc_target_algorithm": "ML-DSA-65",
                "mcp_client_blind_retry_forbidden": True,
                "mcp_client_retry_requires_idempotency_key": True,
                "mcp_retry_policy_lock": "K_IDEM_AND_NO_BLIND_RETRY",
                "guarded_surfaces": ["crewai.a2a", "crewai.mcp"],
                "global_schema_cache_isolation_required": True,
                "shared_mcp_schema_cache_ttl_bypass_allowed": False,
                "required_mediation_components": [
                    "ActionGate",
                    "IDENTITY_BINDING_RECORD",
                    "AOS-INTENT-001",
                ],
            }
        }
    if profile_id == "BROWSER_USE":
        return {
            "browser_use_controls": {
                "egress_containment_contract": "AOS-NET-CONTAINMENT-001",
                "safe_egress_resolver_required": True,
                "egress_resolver_component": "SafeEgressResolver",
                "unmediated_cdp_or_cloud_egress_allowed": False,
                "domain_rules_sufficient_as_boundary": False,
                "documented_domain_rule_limitations": [
                    "subresources_iframes_data_blob",
                    "allowed_domains_precedence_over_prohibited_domains",
                    "dns_rebinding",
                    "cloud_browsers",
                ],
                "covered_execution_surfaces": [
                    "cli_mcp.py/browser_exec",
                    "worker.py(http_get/urllib)",
                    "cdp_and_cloud_adapters",
                ],
                "intent_mediation_contract": "AOS-INTENT-001",
                "idempotency_key_and_outbox_required": True,
                "retry_policy": "NO_BLIND_RETRY",
            }
        }
    raise ValueError(f"Perfil desconhecido para fixture ERSC-v0.1: {profile_id!r}")


def _make_valid_record(
    *,
    profile_id: str = "SSH_GATEWAY",
    model_id: str = "SHARED_AUTHORITY_ORDER",
) -> dict[str, Any]:
    if profile_id in EXPECTED_LOTE3_PROFILES:
        batch_id = "LOTE_3_MULTIAGENT_AND_BROWSER"
        runtime_category = (
            "MULTIAGENT_ORCHESTRATOR" if profile_id == "CREWAI" else "BROWSER_AUTOMATION"
        )
        batch_slug = "lote3"
    elif profile_id in EXPECTED_LOTE2_PROFILES:
        batch_id = "LOTE_2_AGENTIC_ORCHESTRATORS"
        runtime_category = "AGENTIC_ORCHESTRATOR"
        batch_slug = "lote2"
    else:
        batch_id = "LOTE_1_EXECUTION_ENCLAVE"
        runtime_category = "EXECUTION_ENCLAVE"
        batch_slug = "lote1"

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
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "subordination_batch": batch_id,
        "record_id": f"ersc:{batch_slug}:{profile_id.lower()}:0001",
        "runtime_profile": {
            "profile_id": profile_id,
            "runtime_category": runtime_category,
            "subordination_batch": batch_id,
            "runtime_version_ref": f"runtime:{profile_id.lower()}:v1.0.0",
            "trust_boundary_mode": "UNTRUSTED_SUBORDINATE_EXECUTOR",
        },
        "subordination_envelope": {
            "scope_id": f"scope:aos:enclave:{profile_id.lower()}",
            "authority_epoch": 5,
            "capability_envelope_digest": "sha256:" + "a" * 64,
            "runtime_is_authority_source": False,
            "ambient_authority_allowed": False,
            "pre_effect_mediation_required": True,
            "delegation_only_narrows": True,
            "mandatory_condition_state": "SATISFIED",
            "grant_decision": "GRANT",
            "invariants_enforced": ["ERSC-I01", "ERSC-I02"],
        },
        "revocation_ordering_model": revocation_model,
        "execution_fence": {
            "target_resource_id": f"target:enclave:{profile_id.lower()}:primary",
            "token_generation": 12,
            "target_max_generation": 11,
            "previous_accepted_generation": 11,
            "fence_decision": "ACCEPT",
            "stale_token_rule": "TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT",
            "monotonic_generation_rule": "ACCEPTED_GENERATION(n+1) > ACCEPTED_GENERATION(n)",
            "fencing_is_rollback": False,
            "fencing_semantics_lock": "FENCING != ROLLBACK",
        },
        "effect_reconciliation": {
            "effect_state": "CONFIRMED_COMMITTED",
            "disposition": "RECORD_FINAL",
            "ack_or_exit_code_proves_effect": False,
            "automatic_retry_allowed": False,
            "blind_retry_prohibited": True,
            "unknown_effect_rule": "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
        },
        "egress_and_identity_containment": {
            "unmediated_egress_allowed": False,
            "egress_policy_ref": "policy:aos:egress:enclave-strict-v1",
            "network_containment_profile": "ALLOWLIST_MEDIATED_PROXY",
            "ephemeral_scoped_credentials_required": True,
            "static_host_secret_inheritance_allowed": False,
        },
        "provenance_binding": {
            "artifact_digest": "blake3:" + "b" * 64,
            "executor_identity_ref": f"executor:{profile_id.lower()}:worker-01",
            "independent_verifier_identity_ref": "verifier:aos:independent-auditor-01",
            "self_verification_allowed": False,
            "independent_verifier_required": True,
            "provenance_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
            ),
            "pqc_transition_policy_ref": "AOS-PQC-TRANSITION-POLICY-v0.1",
            "pqc_cutoff_date": "2028-01-01",
            "post_cutoff_target_profiles": [
                "HYBRID_ED25519_ML_DSA_65",
                "ML_DSA_65",
            ],
        },
        "profile_specific_controls": _make_profile_controls(profile_id),
        "readonly_contract_refs": {
            "contracts": [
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
                    "schema_id": (
                        "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
                    ),
                    "relation": "READ_ONLY_REFERENCE",
                },
                {
                    "contract_id": "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1",
                    "schema_path": (
                        "docs/contracts/"
                        "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
                    ),
                    "schema_id": (
                        "https://arkhe.computer/schemas/aos/v0.1/"
                        "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
                    ),
                    "relation": "READ_ONLY_REFERENCE",
                },
                {
                    "contract_id": "AOS-PQC-TRANSITION-POLICY-v0.1",
                    "schema_path": "docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json",
                    "schema_id": (
                        "https://arkhe.computer/schemas/aos/v1/"
                        "AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
                    ),
                    "relation": "READ_ONLY_REFERENCE",
                },
            ],
            "gate_g0_mutation_allowed": False,
        },
        "authority_eligible": False,
        "epistemic_locks": dict(EXPECTED_EPISTEMIC_LOCKS),
        "recorded_at_utc": "2027-01-02T12:00:00Z",
    }


def _assert_rejected(schema: dict[str, Any], label: str, record: dict[str, Any]) -> list[str]:
    errors = _validate_ersc_record(schema, record)
    _require(bool(errors), f"FAIL_CLOSED: vetor negativo '{label}' foi aceito indevidamente")
    return errors


def test_schema_valid_draft_2020_12_and_recursive_closed_objects() -> None:
    """Confirma meta-schema Draft 2020-12 válido e additionalProperties: false recursivo."""
    schema = validate_contract_metadata(REPO_ROOT)
    _require(
        schema.get("additionalProperties") is False,
        "FAIL_CLOSED: raiz do schema deve declarar additionalProperties: false",
    )


def test_x_arkhe_contract_metadata_batch_boundaries_and_epistemic_locks() -> None:
    """Valida metadados de entrega em 3 lotes (Lotes 1, 2 e 3 ativos) e travas epistêmicas."""
    schema = validate_contract_metadata(REPO_ROOT)
    meta = schema["x-arkhe-contract"]

    _require(
        meta.get("contract_id") == EXPECTED_CONTRACT_ID,
        f"FAIL_CLOSED: contract_id inesperado: {meta.get('contract_id')!r}",
    )
    _require(
        meta.get("short_id") == "ERSC-v0.1",
        f"FAIL_CLOSED: short_id inesperado: {meta.get('short_id')!r}",
    )
    _require(
        meta.get("delivery_strategy") == "INCREMENTAL_THREE_BATCHES",
        f"FAIL_CLOSED: delivery_strategy inesperado: {meta.get('delivery_strategy')!r}",
    )

    active_batches = meta.get("active_batches", [])
    _require(
        len(active_batches) == 3,
        f"FAIL_CLOSED: esperados 3 lotes ativos (Lotes 1, 2 e 3), obtido {len(active_batches)}",
    )
    lote1, lote2, lote3 = active_batches[0], active_batches[1], active_batches[2]
    _require(
        lote1.get("batch_id") == "LOTE_1_EXECUTION_ENCLAVE",
        f"FAIL_CLOSED: lote 1 inesperado: {lote1.get('batch_id')!r}",
    )
    _require(
        lote1.get("status") == "ACTIVE",
        f"FAIL_CLOSED: status do Lote 1 inesperado: {lote1.get('status')!r}",
    )
    _require(
        tuple(lote1.get("profiles", [])) == EXPECTED_LOTE1_PROFILES,
        f"FAIL_CLOSED: perfis do Lote 1 divergentes: {lote1.get('profiles')!r}",
    )
    _require(
        lote2.get("batch_id") == "LOTE_2_AGENTIC_ORCHESTRATORS",
        f"FAIL_CLOSED: lote 2 inesperado: {lote2.get('batch_id')!r}",
    )
    _require(
        lote2.get("status") == "ACTIVE",
        f"FAIL_CLOSED: status do Lote 2 inesperado: {lote2.get('status')!r}",
    )
    _require(
        lote2.get("extension_mode") == "IN_PLACE_ZERO_NEW_FILES",
        f"FAIL_CLOSED: extension_mode do Lote 2 inesperado: {lote2.get('extension_mode')!r}",
    )
    _require(
        tuple(lote2.get("profiles", [])) == EXPECTED_LOTE2_PROFILES,
        f"FAIL_CLOSED: perfis do Lote 2 divergentes: {lote2.get('profiles')!r}",
    )
    _require(
        lote3.get("batch_id") == "LOTE_3_MULTIAGENT_AND_BROWSER",
        f"FAIL_CLOSED: lote 3 inesperado: {lote3.get('batch_id')!r}",
    )
    _require(
        lote3.get("status") == "ACTIVE",
        f"FAIL_CLOSED: status do Lote 3 inesperado: {lote3.get('status')!r}",
    )
    _require(
        lote3.get("extension_mode") == "IN_PLACE_ZERO_NEW_FILES",
        f"FAIL_CLOSED: extension_mode do Lote 3 inesperado: {lote3.get('extension_mode')!r}",
    )
    _require(
        tuple(lote3.get("profiles", [])) == EXPECTED_LOTE3_PROFILES,
        f"FAIL_CLOSED: perfis do Lote 3 divergentes: {lote3.get('profiles')!r}",
    )
    _require(
        meta.get("deferred_batches") == [],
        f"FAIL_CLOSED: deferred_batches deve estar vazio após ativação do Lote 3: "
        f"{meta.get('deferred_batches')!r}",
    )
    _require(
        len(meta.get("invariants", [])) == 10,
        f"FAIL_CLOSED: esperados 10 invariantes ERSC-I01..I10, obtido {len(meta.get('invariants', []))}",
    )


def test_readonly_contract_refs_match_real_files_in_repo() -> None:
    """ERSC-I09: confirma que todas as referências somente-leitura existem e batem com o $id real."""
    schema = validate_contract_metadata(REPO_ROOT)
    readonly_meta = schema["x-arkhe-contract"]["readonly_contract_refs"]

    all_refs = list(readonly_meta["gate_g0_contracts_readonly"]) + list(
        readonly_meta["aligned_contracts_readonly"]
    )
    _require(len(all_refs) == 9, f"FAIL_CLOSED: esperadas 9 referências, obtido {len(all_refs)}")

    for ref in all_refs:
        _require(
            ref.get("relation") == "READ_ONLY_REFERENCE",
            f"FAIL_CLOSED: relação não é READ_ONLY_REFERENCE em {ref!r}",
        )
        target_path = REPO_ROOT / ref["schema_path"]
        _require(
            target_path.is_file(),
            f"FAIL_CLOSED: contrato referenciado ausente em disco: {ref['schema_path']}",
        )
        target_schema = json.loads(target_path.read_text(encoding="utf-8"))
        _require(
            target_schema.get("$id") == ref["schema_id"],
            f"FAIL_CLOSED: $id divergente para {ref['schema_path']}: "
            f"esperado={ref['schema_id']!r}, real={target_schema.get('$id')!r}",
        )


def test_valid_records_for_all_ten_profiles_and_revocation_models() -> None:
    """Aceita registros conformes para todos os 10 perfis (Lotes 1, 2 e 3) em todos os modelos."""
    schema = validate_contract_metadata(REPO_ROOT)
    _require(
        len(EXPECTED_ALL_PROFILES) == 10,
        f"FAIL_CLOSED: esperados 10 perfis ativos, obtido {len(EXPECTED_ALL_PROFILES)}",
    )
    for profile_id in EXPECTED_ALL_PROFILES:
        for model_id in EXPECTED_ACCEPTED_REVOCATION_MODELS:
            record = _make_valid_record(profile_id=profile_id, model_id=model_id)
            errors = _validate_ersc_record(schema, record)
            _require(
                not errors,
                f"FAIL_CLOSED: registro válido rejeitado ({profile_id}/{model_id}): {errors}",
            )


def test_batch_and_category_cross_mismatches_rejected_fail_closed() -> None:
    """Rejeita fail-closed misturas entre Lotes 1–3, categoria errada ou perfil desconhecido."""
    schema = validate_contract_metadata(REPO_ROOT)

    lote1_with_lote2_batch = _make_valid_record(profile_id="SSH_GATEWAY")
    lote1_with_lote2_batch["subordination_batch"] = "LOTE_2_AGENTIC_ORCHESTRATORS"
    _assert_rejected(schema, "lote1_profile_with_lote2_top_batch", lote1_with_lote2_batch)

    lote2_with_lote1_batch = _make_valid_record(profile_id="LANGGRAPH")
    lote2_with_lote1_batch["subordination_batch"] = "LOTE_1_EXECUTION_ENCLAVE"
    lote2_with_lote1_batch["runtime_profile"]["subordination_batch"] = "LOTE_1_EXECUTION_ENCLAVE"
    _assert_rejected(schema, "lote2_profile_with_lote1_batch", lote2_with_lote1_batch)

    lote2_wrong_category = _make_valid_record(profile_id="ADK")
    lote2_wrong_category["runtime_profile"]["runtime_category"] = "EXECUTION_ENCLAVE"
    _assert_rejected(schema, "lote2_profile_with_wrong_category", lote2_wrong_category)

    lote3_crewai_with_lote2_batch = _make_valid_record(profile_id="CREWAI")
    lote3_crewai_with_lote2_batch["subordination_batch"] = "LOTE_2_AGENTIC_ORCHESTRATORS"
    lote3_crewai_with_lote2_batch["runtime_profile"]["subordination_batch"] = (
        "LOTE_2_AGENTIC_ORCHESTRATORS"
    )
    _assert_rejected(schema, "lote3_crewai_with_lote2_batch", lote3_crewai_with_lote2_batch)

    lote3_crewai_wrong_category = _make_valid_record(profile_id="CREWAI")
    lote3_crewai_wrong_category["runtime_profile"]["runtime_category"] = "BROWSER_AUTOMATION"
    _assert_rejected(schema, "lote3_crewai_with_wrong_category", lote3_crewai_wrong_category)

    lote3_browser_with_lote1_batch = _make_valid_record(profile_id="BROWSER_USE")
    lote3_browser_with_lote1_batch["subordination_batch"] = "LOTE_1_EXECUTION_ENCLAVE"
    lote3_browser_with_lote1_batch["runtime_profile"]["subordination_batch"] = (
        "LOTE_1_EXECUTION_ENCLAVE"
    )
    _assert_rejected(schema, "lote3_browser_with_lote1_batch", lote3_browser_with_lote1_batch)

    lote3_browser_wrong_category = _make_valid_record(profile_id="BROWSER_USE")
    lote3_browser_wrong_category["runtime_profile"]["runtime_category"] = "MULTIAGENT_ORCHESTRATOR"
    _assert_rejected(schema, "lote3_browser_with_wrong_category", lote3_browser_wrong_category)

    unknown_profile = _make_valid_record(profile_id="PYDANTIC_AI")
    unknown_profile["runtime_profile"]["profile_id"] = "UNKNOWN_RUNTIME"
    _assert_rejected(schema, "unknown_profile_id", unknown_profile)

    crewai_wrong_batch = _make_valid_record(profile_id="CREWAI")
    crewai_wrong_batch["subordination_batch"] = "LOTE_1_EXECUTION_ENCLAVE"
    crewai_wrong_batch["runtime_profile"]["subordination_batch"] = "LOTE_1_EXECUTION_ENCLAVE"
    _assert_rejected(schema, "crewai_profile_with_lote1_batch", crewai_wrong_batch)

    browser_use_wrong_category = _make_valid_record(profile_id="BROWSER_USE")
    browser_use_wrong_category["runtime_profile"]["runtime_category"] = "EXECUTION_ENCLAVE"
    _assert_rejected(schema, "browser_use_profile_with_wrong_category", browser_use_wrong_category)


def test_ersc_i01_i02_authority_subordination_and_pre_effect_mediation_fail_closed() -> None:
    """ERSC-I01/I02: rejeita runtime como fonte de autoridade, autoridade ambiental e bypass."""
    schema = validate_contract_metadata(REPO_ROOT)
    mutations: tuple[tuple[str, Callable[[dict[str, Any]], None]], ...] = (
        (
            "runtime_is_authority_source_true",
            lambda d: d["subordination_envelope"].__setitem__("runtime_is_authority_source", True),
        ),
        (
            "ambient_authority_allowed_true",
            lambda d: d["subordination_envelope"].__setitem__("ambient_authority_allowed", True),
        ),
        (
            "pre_effect_mediation_false",
            lambda d: d["subordination_envelope"].__setitem__(
                "pre_effect_mediation_required", False
            ),
        ),
        (
            "delegation_only_narrows_false",
            lambda d: d["subordination_envelope"].__setitem__("delegation_only_narrows", False),
        ),
        (
            "mandatory_condition_unknown_with_grant",
            lambda d: d["subordination_envelope"].update(
                {"mandatory_condition_state": "UNKNOWN", "grant_decision": "GRANT"}
            ),
        ),
        (
            "mandatory_condition_unsatisfied_with_grant",
            lambda d: d["subordination_envelope"].update(
                {"mandatory_condition_state": "UNSATISFIED", "grant_decision": "GRANT"}
            ),
        ),
        (
            "trust_boundary_trusted_executor",
            lambda d: d["runtime_profile"].__setitem__("trust_boundary_mode", "TRUSTED_EXECUTOR"),
        ),
    )
    for label, mutator in mutations:
        candidate = copy.deepcopy(_make_valid_record(profile_id="AGENSH"))
        mutator(candidate)
        _assert_rejected(schema, label, candidate)

    # Caso positivo: condição UNKNOWN com NO_GRANT é aceito como negação fail-closed.
    denied = _make_valid_record(profile_id="AGENSH")
    denied["subordination_envelope"]["mandatory_condition_state"] = "UNKNOWN"
    denied["subordination_envelope"]["grant_decision"] = "NO_GRANT"
    errors = _validate_ersc_record(schema, denied)
    _require(not errors, f"FAIL_CLOSED: negação fail-closed válida rejeitada: {errors}")


def test_ersc_i03_execution_fence_monotonicity_and_no_rollback_fail_closed() -> None:
    """ERSC-I03: rejeita geração obsoleta aceita, geração não monotônica e FENCING == ROLLBACK."""
    schema = validate_contract_metadata(REPO_ROOT)

    stale_accepted = _make_valid_record(profile_id="E2B")
    stale_accepted["execution_fence"]["token_generation"] = 9
    stale_accepted["execution_fence"]["target_max_generation"] = 10
    stale_accepted["execution_fence"]["previous_accepted_generation"] = 8
    stale_accepted["execution_fence"]["fence_decision"] = "ACCEPT"
    errors = _assert_rejected(schema, "stale_generation_accepted", stale_accepted)
    _require(
        any("TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT" in msg for msg in errors),
        f"FAIL_CLOSED: mensagem de geração obsoleta ausente: {errors}",
    )

    non_monotonic = _make_valid_record(profile_id="E2B")
    non_monotonic["execution_fence"]["token_generation"] = 11
    non_monotonic["execution_fence"]["target_max_generation"] = 11
    non_monotonic["execution_fence"]["previous_accepted_generation"] = 11
    non_monotonic["execution_fence"]["fence_decision"] = "ACCEPT"
    errors = _assert_rejected(schema, "non_monotonic_generation_accepted", non_monotonic)
    _require(
        any("ACCEPTED_GENERATION(n+1) > ACCEPTED_GENERATION(n)" in msg for msg in errors),
        f"FAIL_CLOSED: mensagem de monotonicidade ausente: {errors}",
    )

    rollback_claim = _make_valid_record(profile_id="E2B")
    rollback_claim["execution_fence"]["fencing_is_rollback"] = True
    _assert_rejected(schema, "fencing_is_rollback_true", rollback_claim)

    tampered_lock = _make_valid_record(profile_id="E2B")
    tampered_lock["execution_fence"]["fencing_semantics_lock"] = "FENCING == ROLLBACK"
    _assert_rejected(schema, "fencing_semantics_lock_tampered", tampered_lock)

    # Caso positivo: geração obsoleta rejeitada com REJECT é válida.
    stale_rejected = _make_valid_record(profile_id="E2B")
    stale_rejected["execution_fence"]["token_generation"] = 9
    stale_rejected["execution_fence"]["target_max_generation"] = 10
    stale_rejected["execution_fence"]["previous_accepted_generation"] = 10
    stale_rejected["execution_fence"]["fence_decision"] = "REJECT"
    _require(
        not _validate_ersc_record(schema, stale_rejected),
        "FAIL_CLOSED: rejeição correta de token obsoleto não deve falhar",
    )


def test_ersc_i04_revocation_ordering_and_snapshot_only_rejected() -> None:
    """ERSC-I04: rejeita SNAPSHOT_ONLY, revogação antes de commit com GRANT e trava violada."""
    schema = validate_contract_metadata(REPO_ROOT)

    snapshot_only = _make_valid_record(profile_id="SSH_GATEWAY")
    snapshot_only["revocation_ordering_model"]["model_id"] = "SNAPSHOT_ONLY"
    errors = _assert_rejected(schema, "snapshot_only_rejected", snapshot_only)
    _require(
        any("REVOCATION_COVERAGE_NOT_ESTABLISHED" in msg for msg in errors),
        f"FAIL_CLOSED: erro determinístico ausente para SNAPSHOT_ONLY: {errors}",
    )

    revoked_before_commit = _make_valid_record(profile_id="SSH_GATEWAY")
    revoked_before_commit["revocation_ordering_model"]["revocation_before_authorization_commit"] = (
        True
    )
    revoked_before_commit["subordination_envelope"]["grant_decision"] = "GRANT"
    _assert_rejected(schema, "revocation_before_commit_with_grant", revoked_before_commit)

    missing_semantics = _make_valid_record(
        profile_id="SSH_GATEWAY", model_id="AUTHORITY_INGESTION_ORDER"
    )
    del missing_semantics["revocation_ordering_model"]["revocation_effectiveness_semantics"]
    _assert_rejected(schema, "ingestion_order_missing_semantics", missing_semantics)

    global_immediate = _make_valid_record(
        profile_id="SSH_GATEWAY", model_id="AUTHORITY_INGESTION_ORDER"
    )
    global_immediate["revocation_ordering_model"]["revocation_effectiveness_semantics"][
        "equals_global_immediate_revocation"
    ] = True
    _assert_rejected(schema, "ingestion_order_global_immediate_true", global_immediate)


def test_ersc_i05_effect_reconciliation_no_ack_proof_and_no_blind_retry() -> None:
    """ERSC-I05: proíbe prova por ACK/exit code e impõe QUARANTINE_OR_RECONCILE sem retry cego."""
    schema = validate_contract_metadata(REPO_ROOT)

    ack_proof = _make_valid_record(profile_id="OPENHANDS")
    ack_proof["effect_reconciliation"]["ack_or_exit_code_proves_effect"] = True
    _assert_rejected(schema, "ack_or_exit_code_proves_effect_true", ack_proof)

    blind_retry_allowed = _make_valid_record(profile_id="OPENHANDS")
    blind_retry_allowed["effect_reconciliation"]["blind_retry_prohibited"] = False
    _assert_rejected(schema, "blind_retry_prohibited_false", blind_retry_allowed)

    unknown_proceed = _make_valid_record(profile_id="OPENHANDS")
    unknown_proceed["effect_reconciliation"]["effect_state"] = "EFFECT_STATE_UNKNOWN"
    unknown_proceed["effect_reconciliation"]["disposition"] = "PROCEED"
    unknown_proceed["effect_reconciliation"]["automatic_retry_allowed"] = False
    _assert_rejected(schema, "unknown_effect_proceed", unknown_proceed)

    unknown_auto_retry = _make_valid_record(profile_id="OPENHANDS")
    unknown_auto_retry["effect_reconciliation"]["effect_state"] = "EFFECT_STATE_UNKNOWN"
    unknown_auto_retry["effect_reconciliation"]["disposition"] = "QUARANTINE_OR_RECONCILE"
    unknown_auto_retry["effect_reconciliation"]["automatic_retry_allowed"] = True
    _assert_rejected(schema, "unknown_effect_auto_retry_true", unknown_auto_retry)

    # Caso positivo: EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE sem retry automático.
    unknown_ok = _make_valid_record(profile_id="OPENHANDS")
    unknown_ok["effect_reconciliation"]["effect_state"] = "EFFECT_STATE_UNKNOWN"
    unknown_ok["effect_reconciliation"]["disposition"] = "QUARANTINE_OR_RECONCILE"
    unknown_ok["effect_reconciliation"]["automatic_retry_allowed"] = False
    _require(
        not _validate_ersc_record(schema, unknown_ok),
        "FAIL_CLOSED: quarentena válida para EFFECT_STATE_UNKNOWN não deve falhar",
    )


def test_ersc_i06_i07_egress_identity_and_provenance_verifier_separation() -> None:
    """ERSC-I06/I07: rejeita egresso não mediado, segredo estático de host e autoverificação."""
    schema = validate_contract_metadata(REPO_ROOT)

    mutations: tuple[tuple[str, Callable[[dict[str, Any]], None]], ...] = (
        (
            "unmediated_egress_allowed_true",
            lambda d: d["egress_and_identity_containment"].__setitem__(
                "unmediated_egress_allowed", True
            ),
        ),
        (
            "static_host_secret_inheritance_true",
            lambda d: d["egress_and_identity_containment"].__setitem__(
                "static_host_secret_inheritance_allowed", True
            ),
        ),
        (
            "ephemeral_scoped_credentials_false",
            lambda d: d["egress_and_identity_containment"].__setitem__(
                "ephemeral_scoped_credentials_required", False
            ),
        ),
        (
            "self_verification_allowed_true",
            lambda d: d["provenance_binding"].__setitem__("self_verification_allowed", True),
        ),
        (
            "independent_verifier_required_false",
            lambda d: d["provenance_binding"].__setitem__("independent_verifier_required", False),
        ),
        (
            "executor_equals_verifier_identity",
            lambda d: d["provenance_binding"].__setitem__(
                "independent_verifier_identity_ref",
                d["provenance_binding"]["executor_identity_ref"],
            ),
        ),
    )
    for label, mutator in mutations:
        candidate = copy.deepcopy(_make_valid_record(profile_id="SSH_GATEWAY"))
        mutator(candidate)
        _assert_rejected(schema, label, candidate)


def test_ersc_i08_profile_specific_controls_discrimination_and_hardening() -> None:
    """ERSC-I08: rejeita troca/mistura de blocos de controle e relaxamento em cada perfil Lote 1."""
    schema = validate_contract_metadata(REPO_ROOT)

    # 1. Troca de perfil sem trocar bloco de controles deve falhar.
    mismatch = _make_valid_record(profile_id="SSH_GATEWAY")
    mismatch["profile_specific_controls"] = _make_profile_controls("AGENSH")
    _assert_rejected(schema, "profile_controls_mismatch_ssh_vs_agensh", mismatch)

    # 2. Mistura de dois blocos de controles no mesmo registro deve falhar (maxProperties: 1).
    mixed = _make_valid_record(profile_id="SSH_GATEWAY")
    mixed["profile_specific_controls"].update(_make_profile_controls("E2B"))
    _assert_rejected(schema, "profile_controls_mixed_two_blocks", mixed)

    # 3. Relaxamentos específicos de cada um dos 4 perfis do Lote 1 devem falhar fechado.
    profile_mutations: tuple[tuple[str, str, Callable[[dict[str, Any]], None]], ...] = (
        (
            "SSH_GATEWAY",
            "ssh_agent_forwarding_true",
            lambda d: d["profile_specific_controls"]["ssh_gateway_controls"].__setitem__(
                "ssh_agent_forwarding_allowed", True
            ),
        ),
        (
            "SSH_GATEWAY",
            "ssh_port_forwarding_true",
            lambda d: d["profile_specific_controls"]["ssh_gateway_controls"].__setitem__(
                "port_forwarding_allowed", True
            ),
        ),
        (
            "SSH_GATEWAY",
            "ssh_host_key_pinning_false",
            lambda d: d["profile_specific_controls"]["ssh_gateway_controls"].__setitem__(
                "host_key_pinning_required", False
            ),
        ),
        (
            "AGENSH",
            "agensh_peer_self_authorization_true",
            lambda d: d["profile_specific_controls"]["agensh_controls"].__setitem__(
                "peer_self_authorization_allowed", True
            ),
        ),
        (
            "AGENSH",
            "agensh_gitea_chat_ack_as_effect_proof_true",
            lambda d: d["profile_specific_controls"]["agensh_controls"].__setitem__(
                "gitea_or_chat_ack_as_effect_proof_allowed", True
            ),
        ),
        (
            "AGENSH",
            "agensh_zero_workers",
            lambda d: d["profile_specific_controls"]["agensh_controls"].__setitem__(
                "max_concurrent_workers", 0
            ),
        ),
        (
            "E2B",
            "e2b_ambient_sandbox_credentials_true",
            lambda d: d["profile_specific_controls"]["e2b_controls"].__setitem__(
                "ambient_sandbox_credentials_allowed", True
            ),
        ),
        (
            "E2B",
            "e2b_snapshot_resume_without_refence_true",
            lambda d: d["profile_specific_controls"]["e2b_controls"].__setitem__(
                "snapshot_resume_without_refence_allowed", True
            ),
        ),
        (
            "OPENHANDS",
            "openhands_unmediated_host_mount_true",
            lambda d: d["profile_specific_controls"]["openhands_controls"].__setitem__(
                "unmediated_host_mount_allowed", True
            ),
        ),
        (
            "OPENHANDS",
            "openhands_prompt_authority_elevation_true",
            lambda d: d["profile_specific_controls"]["openhands_controls"].__setitem__(
                "prompt_or_tool_output_authority_elevation_allowed", True
            ),
        ),
        (
            "LANGGRAPH",
            "langgraph_durable_execution_equals_idempotent_effect_true",
            lambda d: d["profile_specific_controls"]["langgraph_controls"].__setitem__(
                "durable_execution_equals_idempotent_effect", True
            ),
        ),
        (
            "LANGGRAPH",
            "langgraph_hitl_resume_equals_authorization_true",
            lambda d: d["profile_specific_controls"]["langgraph_controls"].__setitem__(
                "hitl_resume_equals_authorization", True
            ),
        ),
        (
            "LANGGRAPH",
            "langgraph_missing_guarded_resume_surface",
            lambda d: d["profile_specific_controls"]["langgraph_controls"].__setitem__(
                "guarded_resume_surfaces", ["Command(resume=...)", "update_state", "fork"]
            ),
        ),
        (
            "ADK",
            "adk_tool_confirmation_satisfies_human_boundary_true",
            lambda d: d["profile_specific_controls"]["adk_controls"].__setitem__(
                "tool_confirmation_satisfies_human_boundary", True
            ),
        ),
        (
            "ADK",
            "adk_hmac_plugin_substitutes_aos_auth_true",
            lambda d: d["profile_specific_controls"]["adk_controls"].__setitem__(
                "hmac_plugin_substitutes_aos_auth_allowed", True
            ),
        ),
        (
            "ADK",
            "adk_in_memory_revocation_cache_sufficient_true",
            lambda d: d["profile_specific_controls"]["adk_controls"].__setitem__(
                "in_memory_revocation_cache_sufficient", True
            ),
        ),
        (
            "OPENAI_AGENTS",
            "openai_agents_plaintext_mount_credentials_true",
            lambda d: d["profile_specific_controls"]["openai_agents_controls"].__setitem__(
                "plaintext_mount_credentials_in_run_state_allowed", True
            ),
        ),
        (
            "OPENAI_AGENTS",
            "openai_agents_a2a_standalone_approval_true",
            lambda d: d["profile_specific_controls"]["openai_agents_controls"].__setitem__(
                "a2a_standalone_approval_grants_authority", True
            ),
        ),
        (
            "OPENAI_AGENTS",
            "openai_agents_encrypted_session_pqc_promoted",
            lambda d: d["profile_specific_controls"]["openai_agents_controls"].__setitem__(
                "encrypted_session_satisfies_pqc_transition_policy", True
            ),
        ),
        (
            "OPENAI_AGENTS",
            "openai_agents_wrong_pqc_cutoff_date",
            lambda d: d["profile_specific_controls"]["openai_agents_controls"].__setitem__(
                "pqc_cutoff_date", "2030-01-01"
            ),
        ),
        (
            "PYDANTIC_AI",
            "pydantic_ai_plaintext_secret_serialization_true",
            lambda d: d["profile_specific_controls"]["pydantic_ai_controls"].__setitem__(
                "plaintext_secret_serialization_in_parameter_transports_allowed", True
            ),
        ),
        (
            "PYDANTIC_AI",
            "pydantic_ai_bypass_before_via_wrap_true",
            lambda d: d["profile_specific_controls"]["pydantic_ai_controls"].__setitem__(
                "bypass_before_hooks_via_wrap_hooks_allowed", True
            ),
        ),
        (
            "PYDANTIC_AI",
            "pydantic_ai_ui_adapter_approval_proof_true",
            lambda d: d["profile_specific_controls"]["pydantic_ai_controls"].__setitem__(
                "ui_adapter_sanitize_messages_provides_approval_proof", True
            ),
        ),
        (
            "PYDANTIC_AI",
            "pydantic_ai_authority_workspace_write_true",
            lambda d: d["profile_specific_controls"]["pydantic_ai_controls"].__setitem__(
                "authority_workspace_grants_write_or_execution_authority", True
            ),
        ),
    )
    for profile_id, label, mutator in profile_mutations:
        candidate = copy.deepcopy(_make_valid_record(profile_id=profile_id))
        mutator(candidate)
        _assert_rejected(schema, label, candidate)

    # 4. Troca de bloco entre Lote 2 e Lote 1 e dentro do Lote 3 deve falhar fechado.
    lote2_swap = _make_valid_record(profile_id="LANGGRAPH")
    lote2_swap["profile_specific_controls"] = _make_profile_controls("ADK")
    _assert_rejected(schema, "profile_controls_mismatch_langgraph_vs_adk", lote2_swap)

    lote3_swap_crewai = _make_valid_record(profile_id="CREWAI")
    lote3_swap_crewai["profile_specific_controls"] = _make_profile_controls("BROWSER_USE")
    _assert_rejected(schema, "profile_controls_mismatch_crewai_vs_browser_use", lote3_swap_crewai)

    lote3_swap_browser = _make_valid_record(profile_id="BROWSER_USE")
    lote3_swap_browser["profile_specific_controls"] = _make_profile_controls("CREWAI")
    _assert_rejected(schema, "profile_controls_mismatch_browser_use_vs_crewai", lote3_swap_browser)


def test_ersc_lote3_crewai_and_browser_use_positive_and_negative_vectors() -> None:
    """Lote 3: valida vetores positivos e negativos fail-closed para CREWAI e BROWSER_USE (-O)."""
    schema = validate_contract_metadata(REPO_ROOT)

    # 1. Vetores positivos explícitos para CREWAI e BROWSER_USE (todos os modelos + travas).
    for profile_id in EXPECTED_LOTE3_PROFILES:
        for model_id in EXPECTED_ACCEPTED_REVOCATION_MODELS:
            record = _make_valid_record(profile_id=profile_id, model_id=model_id)
            errors = _validate_ersc_record(schema, record)
            _require(
                not errors,
                f"FAIL_CLOSED: vetor positivo Lote 3 rejeitado ({profile_id}/{model_id}): {errors}",
            )
            locks = record["epistemic_locks"]
            _require(
                locks["epistemic_status"] == "SPECIFIED_DRAFT"
                and locks["IMPLEMENTATION"] == "NOT_AUTHORIZED"
                and locks["FREEZE"] == "NOT_AUTHORIZED",
                f"FAIL_CLOSED: travas epistêmicas divergentes em fixture Lote 3 ({profile_id})",
            )

    # Confirma que a referência somente-leitura PQC em CREWAI aponta para arquivo e $id reais.
    crewai_ref = _make_valid_record(profile_id="CREWAI")["profile_specific_controls"][
        "crewai_controls"
    ]["a2a_pqc_policy_ref"]
    pqc_path = REPO_ROOT / crewai_ref["schema_path"]
    _require(
        pqc_path.is_file(),
        f"FAIL_CLOSED: política PQC referenciada por CREWAI ausente: {crewai_ref['schema_path']}",
    )
    pqc_schema = json.loads(pqc_path.read_text(encoding="utf-8"))
    _require(
        pqc_schema.get("$id") == crewai_ref["schema_id"],
        "FAIL_CLOSED: $id da política PQC em CREWAI diverge do arquivo real no repositório",
    )

    # 2. Vetores negativos obrigatórios para CREWAI.
    crewai_mutations: tuple[tuple[str, Callable[[dict[str, Any]], None]], ...] = (
        (
            "crewai_classical_jws_post_cutoff_allowed_true",
            lambda d: d["profile_specific_controls"]["crewai_controls"][
                "a2a_pqc_policy_ref"
            ].__setitem__("classical_jws_post_cutoff_allowed", True),
        ),
        (
            "crewai_a2a_pqc_algorithm_downgraded_ed25519",
            lambda d: d["profile_specific_controls"]["crewai_controls"].__setitem__(
                "a2a_pqc_target_algorithm", "Ed25519"
            ),
        ),
        (
            "crewai_pqc_cutoff_date_tampered",
            lambda d: d["profile_specific_controls"]["crewai_controls"][
                "a2a_pqc_policy_ref"
            ].__setitem__("pqc_cutoff_date", "2029-01-01"),
        ),
        (
            "crewai_missing_ps_disallowed_jws_family",
            lambda d: d["profile_specific_controls"]["crewai_controls"][
                "a2a_pqc_policy_ref"
            ].__setitem__("disallowed_post_cutoff_jws_families", ["RS*", "ES*"]),
        ),
        (
            "crewai_pqc_policy_ref_not_readonly",
            lambda d: d["profile_specific_controls"]["crewai_controls"][
                "a2a_pqc_policy_ref"
            ].__setitem__("relation", "MUTABLE_REFERENCE"),
        ),
        (
            "crewai_pqc_policy_ref_extra_field",
            lambda d: d["profile_specific_controls"]["crewai_controls"][
                "a2a_pqc_policy_ref"
            ].__setitem__("extra_pqc_field", True),
        ),
        (
            "crewai_mcp_client_blind_retry_allowed",
            lambda d: d["profile_specific_controls"]["crewai_controls"].__setitem__(
                "mcp_client_blind_retry_forbidden", False
            ),
        ),
        (
            "crewai_mcp_client_retry_without_k_idem",
            lambda d: d["profile_specific_controls"]["crewai_controls"].__setitem__(
                "mcp_client_retry_requires_idempotency_key", False
            ),
        ),
        (
            "crewai_mcp_retry_policy_lock_tampered",
            lambda d: d["profile_specific_controls"]["crewai_controls"].__setitem__(
                "mcp_retry_policy_lock", "BLIND_RETRY_ALLOWED"
            ),
        ),
        (
            "crewai_missing_guarded_surface_mcp",
            lambda d: d["profile_specific_controls"]["crewai_controls"].__setitem__(
                "guarded_surfaces", ["crewai.a2a"]
            ),
        ),
        (
            "crewai_unknown_extra_property_injected",
            lambda d: d["profile_specific_controls"]["crewai_controls"].__setitem__(
                "undeclared_crewai_field", True
            ),
        ),
        (
            "crewai_global_schema_cache_unisolated",
            lambda d: d["profile_specific_controls"]["crewai_controls"].__setitem__(
                "global_schema_cache_isolation_required", False
            ),
        ),
        (
            "crewai_shared_mcp_schema_cache_ttl_bypass_true",
            lambda d: d["profile_specific_controls"]["crewai_controls"].__setitem__(
                "shared_mcp_schema_cache_ttl_bypass_allowed", True
            ),
        ),
        (
            "crewai_missing_action_gate_mediation",
            lambda d: d["profile_specific_controls"]["crewai_controls"].__setitem__(
                "required_mediation_components",
                ["IDENTITY_BINDING_RECORD", "AOS-INTENT-001"],
            ),
        ),
        (
            "crewai_missing_identity_binding_record_mediation",
            lambda d: d["profile_specific_controls"]["crewai_controls"].__setitem__(
                "required_mediation_components",
                ["ActionGate", "AOS-INTENT-001"],
            ),
        ),
        (
            "crewai_missing_aos_intent_mediation",
            lambda d: d["profile_specific_controls"]["crewai_controls"].__setitem__(
                "required_mediation_components",
                ["ActionGate", "IDENTITY_BINDING_RECORD"],
            ),
        ),
        (
            "crewai_epistemic_implementation_authorized",
            lambda d: d["epistemic_locks"].__setitem__("IMPLEMENTATION", "AUTHORIZED"),
        ),
        (
            "crewai_epistemic_freeze_authorized",
            lambda d: d["epistemic_locks"].__setitem__("FREEZE", "AUTHORIZED"),
        ),
        (
            "crewai_epistemic_status_promoted",
            lambda d: d["epistemic_locks"].__setitem__("epistemic_status", "FROZEN"),
        ),
    )
    for label, mutator in crewai_mutations:
        candidate = copy.deepcopy(_make_valid_record(profile_id="CREWAI"))
        mutator(candidate)
        _assert_rejected(schema, label, candidate)

    # 3. Vetores negativos obrigatórios para BROWSER_USE.
    browser_use_mutations: tuple[tuple[str, Callable[[dict[str, Any]], None]], ...] = (
        (
            "browser_use_domain_rules_sufficient_true",
            lambda d: d["profile_specific_controls"]["browser_use_controls"].__setitem__(
                "domain_rules_sufficient_as_boundary", True
            ),
        ),
        (
            "browser_use_safe_egress_resolver_false",
            lambda d: d["profile_specific_controls"]["browser_use_controls"].__setitem__(
                "safe_egress_resolver_required", False
            ),
        ),
        (
            "browser_use_egress_resolver_component_tampered",
            lambda d: d["profile_specific_controls"]["browser_use_controls"].__setitem__(
                "egress_resolver_component", "DefaultSystemResolver"
            ),
        ),
        (
            "browser_use_unmediated_cdp_or_cloud_egress_true",
            lambda d: d["profile_specific_controls"]["browser_use_controls"].__setitem__(
                "unmediated_cdp_or_cloud_egress_allowed", True
            ),
        ),
        (
            "browser_use_wrong_egress_containment_contract",
            lambda d: d["profile_specific_controls"]["browser_use_controls"].__setitem__(
                "egress_containment_contract", "DOMAIN_RULES_ONLY"
            ),
        ),
        (
            "browser_use_missing_dns_rebinding_limitation",
            lambda d: d["profile_specific_controls"]["browser_use_controls"].__setitem__(
                "documented_domain_rule_limitations",
                [
                    "subresources_iframes_data_blob",
                    "allowed_domains_precedence_over_prohibited_domains",
                    "cloud_browsers",
                ],
            ),
        ),
        (
            "browser_use_missing_cloud_browsers_limitation",
            lambda d: d["profile_specific_controls"]["browser_use_controls"].__setitem__(
                "documented_domain_rule_limitations",
                [
                    "subresources_iframes_data_blob",
                    "allowed_domains_precedence_over_prohibited_domains",
                    "dns_rebinding",
                ],
            ),
        ),
        (
            "browser_use_missing_cli_mcp_surface",
            lambda d: d["profile_specific_controls"]["browser_use_controls"].__setitem__(
                "covered_execution_surfaces",
                ["worker.py(http_get/urllib)", "cdp_and_cloud_adapters"],
            ),
        ),
        (
            "browser_use_missing_worker_http_get_surface",
            lambda d: d["profile_specific_controls"]["browser_use_controls"].__setitem__(
                "covered_execution_surfaces",
                ["cli_mcp.py/browser_exec", "cdp_and_cloud_adapters"],
            ),
        ),
        (
            "browser_use_missing_cdp_cloud_surface",
            lambda d: d["profile_specific_controls"]["browser_use_controls"].__setitem__(
                "covered_execution_surfaces",
                ["cli_mcp.py/browser_exec", "worker.py(http_get/urllib)"],
            ),
        ),
        (
            "browser_use_wrong_intent_mediation_contract",
            lambda d: d["profile_specific_controls"]["browser_use_controls"].__setitem__(
                "intent_mediation_contract", "UNMEDIATED"
            ),
        ),
        (
            "browser_use_idempotency_key_and_outbox_false",
            lambda d: d["profile_specific_controls"]["browser_use_controls"].__setitem__(
                "idempotency_key_and_outbox_required", False
            ),
        ),
        (
            "browser_use_blind_retry_policy",
            lambda d: d["profile_specific_controls"]["browser_use_controls"].__setitem__(
                "retry_policy", "BLIND_RETRY"
            ),
        ),
        (
            "browser_use_extra_property_injected",
            lambda d: d["profile_specific_controls"]["browser_use_controls"].__setitem__(
                "undeclared_browser_field", True
            ),
        ),
        (
            "browser_use_epistemic_implementation_authorized",
            lambda d: d["epistemic_locks"].__setitem__("IMPLEMENTATION", "AUTHORIZED"),
        ),
        (
            "browser_use_epistemic_freeze_authorized",
            lambda d: d["epistemic_locks"].__setitem__("FREEZE", "AUTHORIZED"),
        ),
    )
    for label, mutator in browser_use_mutations:
        candidate = copy.deepcopy(_make_valid_record(profile_id="BROWSER_USE"))
        mutator(candidate)
        _assert_rejected(schema, label, candidate)


def test_ersc_i09_i10_epistemic_locks_additional_properties_timestamp_and_tamper(
    tmp_path: Path,
) -> None:
    """ERSC-I09/I10: bloqueia mutação Gate G0, promoção epistêmica, campo extra e timestamp inválido."""
    schema = validate_contract_metadata(REPO_ROOT)

    mutations: tuple[tuple[str, Callable[[dict[str, Any]], None]], ...] = (
        (
            "gate_g0_mutation_allowed_true",
            lambda d: d["readonly_contract_refs"].__setitem__("gate_g0_mutation_allowed", True),
        ),
        (
            "authority_eligible_true",
            lambda d: d.__setitem__("authority_eligible", True),
        ),
        (
            "epistemic_implementation_authorized",
            lambda d: d["epistemic_locks"].__setitem__("IMPLEMENTATION", "AUTHORIZED"),
        ),
        (
            "epistemic_freeze_authorized",
            lambda d: d["epistemic_locks"].__setitem__("FREEZE", "AUTHORIZED"),
        ),
        (
            "epistemic_formal_verification_verified",
            lambda d: d["epistemic_locks"].__setitem__("FORMAL_VERIFICATION", "VERIFIED"),
        ),
        (
            "unknown_root_property_injected",
            lambda d: d.__setitem__("undeclared_field", "tamper"),
        ),
        (
            "unknown_nested_property_injected",
            lambda d: d["execution_fence"].__setitem__("extra_fence_field", 1),
        ),
        (
            "invalid_rfc3339_utc_date_feb30",
            lambda d: d.__setitem__("recorded_at_utc", "2027-02-30T12:00:00Z"),
        ),
    )
    for label, mutator in mutations:
        candidate = copy.deepcopy(_make_valid_record(profile_id="OPENHANDS"))
        mutator(candidate)
        _assert_rejected(schema, label, candidate)

    # Remoção do schema em disco deve falhar fechado imediatamente.
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ERSC-v0.1 ausente"):
        validate_contract_metadata(tmp_path)

    # Adulteração de trava epistêmica no arquivo do schema deve falhar fechado.
    tampered = copy.deepcopy(schema)
    tampered["x-arkhe-contract"]["epistemic_locks"]["IMPLEMENTATION"] = "AUTHORIZED"
    dst = tmp_path / SCHEMA_REL_PATH
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match=r"epistemic_locks\.IMPLEMENTATION"):
        validate_contract_metadata(tmp_path)


def test_ersc_rejects_trailing_newline_and_control_chars_on_all_pattern_fields() -> None:
    """Rejeita bypass de trailing newline (`\\n`), `\\r` e `\\x00` nos 9 campos com pattern e em recorded_at_utc."""
    schema = validate_contract_metadata(REPO_ROOT)

    field_mutators: tuple[tuple[str, Callable[[dict[str, Any], str], None]], ...] = (
        ("record_id", lambda d, s: d.__setitem__("record_id", f"{d['record_id']}{s}")),
        (
            "recorded_at_utc",
            lambda d, s: d.__setitem__("recorded_at_utc", f"{d['recorded_at_utc']}{s}"),
        ),
        (
            "runtime_profile.runtime_version_ref",
            lambda d, s: d["runtime_profile"].__setitem__(
                "runtime_version_ref", f"{d['runtime_profile']['runtime_version_ref']}{s}"
            ),
        ),
        (
            "subordination_envelope.scope_id",
            lambda d, s: d["subordination_envelope"].__setitem__(
                "scope_id", f"{d['subordination_envelope']['scope_id']}{s}"
            ),
        ),
        (
            "subordination_envelope.capability_envelope_digest",
            lambda d, s: d["subordination_envelope"].__setitem__(
                "capability_envelope_digest",
                f"{d['subordination_envelope']['capability_envelope_digest']}{s}",
            ),
        ),
        (
            "execution_fence.target_resource_id",
            lambda d, s: d["execution_fence"].__setitem__(
                "target_resource_id", f"{d['execution_fence']['target_resource_id']}{s}"
            ),
        ),
        (
            "egress_and_identity_containment.egress_policy_ref",
            lambda d, s: d["egress_and_identity_containment"].__setitem__(
                "egress_policy_ref",
                f"{d['egress_and_identity_containment']['egress_policy_ref']}{s}",
            ),
        ),
        (
            "provenance_binding.artifact_digest",
            lambda d, s: d["provenance_binding"].__setitem__(
                "artifact_digest", f"{d['provenance_binding']['artifact_digest']}{s}"
            ),
        ),
        (
            "provenance_binding.executor_identity_ref",
            lambda d, s: d["provenance_binding"].__setitem__(
                "executor_identity_ref",
                f"{d['provenance_binding']['executor_identity_ref']}{s}",
            ),
        ),
        (
            "provenance_binding.independent_verifier_identity_ref",
            lambda d, s: d["provenance_binding"].__setitem__(
                "independent_verifier_identity_ref",
                f"{d['provenance_binding']['independent_verifier_identity_ref']}{s}",
            ),
        ),
    )

    for suffix_name, suffix in (("lf", "\n"), ("cr", "\r"), ("nul", "\x00")):
        for field_label, mutator in field_mutators:
            candidate = copy.deepcopy(_make_valid_record(profile_id="OPENHANDS"))
            mutator(candidate, suffix)
            _assert_rejected(schema, f"{field_label}_trailing_{suffix_name}", candidate)


def test_pqc_transition_2028_traceability_in_readonly_refs_provenance_and_adk_fail_closed() -> None:
    """Valida vínculo explícito PQC 2028-01-01 em ReadonlyContractRefs, ProvenanceBinding e AdkControls."""
    schema = validate_contract_metadata()

    # Positivo: registro ADK completo com PQC 2028-01-01 explícito é aceito.
    adk_valid = _make_valid_record(profile_id="ADK")
    _require(
        _validate_ersc_record(schema, adk_valid) == [],
        "FAIL_CLOSED: registro ADK canônico com vínculo PQC 2028-01-01 deveria ser aceito",
    )

    # Negativos: remoção ou adulteração de PQC 2028-01-01 em ReadonlyContractRefs, ProvenanceBinding e AdkControls.
    pqc_mutations: tuple[tuple[str, Callable[[dict[str, Any]], None]], ...] = (
        (
            "readonly_refs_missing_pqc_policy",
            lambda d: d["readonly_contract_refs"].__setitem__(
                "contracts",
                [
                    entry
                    for entry in d["readonly_contract_refs"]["contracts"]
                    if entry.get("contract_id") != "AOS-PQC-TRANSITION-POLICY-v0.1"
                ],
            ),
        ),
        (
            "readonly_refs_pqc_mutable_relation",
            lambda d: next(
                entry
                for entry in d["readonly_contract_refs"]["contracts"]
                if entry.get("contract_id") == "AOS-PQC-TRANSITION-POLICY-v0.1"
            ).__setitem__("relation", "MUTABLE_REFERENCE"),
        ),
        (
            "provenance_binding_missing_pqc_cutoff",
            lambda d: d["provenance_binding"].pop("pqc_cutoff_date", None),
        ),
        (
            "provenance_binding_drifted_pqc_cutoff",
            lambda d: d["provenance_binding"].__setitem__("pqc_cutoff_date", "2029-01-01"),
        ),
        (
            "provenance_binding_missing_pqc_policy_ref",
            lambda d: d["provenance_binding"].pop("pqc_transition_policy_ref", None),
        ),
        (
            "provenance_binding_missing_ml_dsa_65_target",
            lambda d: d["provenance_binding"].__setitem__(
                "post_cutoff_target_profiles", ["HYBRID_ED25519_ML_DSA_65"]
            ),
        ),
        (
            "adk_tool_call_integrity_claims_pqc_compliance",
            lambda d: d["profile_specific_controls"]["adk_controls"].__setitem__(
                "tool_call_integrity_plugin_satisfies_pqc_transition_policy", True
            ),
        ),
        (
            "adk_missing_pqc_policy_ref",
            lambda d: d["profile_specific_controls"]["adk_controls"].pop(
                "pqc_transition_policy_ref", None
            ),
        ),
        (
            "adk_drifted_pqc_cutoff_date",
            lambda d: d["profile_specific_controls"]["adk_controls"].__setitem__(
                "pqc_cutoff_date", "2030-01-01"
            ),
        ),
    )
    for label, mutator in pqc_mutations:
        candidate = copy.deepcopy(adk_valid)
        mutator(candidate)
        _assert_rejected(schema, label, candidate)


def test_ci_contracts_guard_registers_external_runtime_subordination_under_python_o() -> None:
    """Confirma acoplamento explícito da suíte ERSC-v0.1 sob python3 -O em contracts-guard.yml."""
    workflow_path = REPO_ROOT / WORKFLOW_REL_PATH
    _require(
        workflow_path.is_file(),
        f"FAIL_CLOSED: workflow ausente: {WORKFLOW_REL_PATH.as_posix()}",
    )
    content = workflow_path.read_text(encoding="utf-8")
    _require(
        EXPECTED_CI_CMD in content,
        f"FAIL_CLOSED: passo obrigatório ausente em {WORKFLOW_REL_PATH.as_posix()}: "
        f"{EXPECTED_CI_CMD}",
    )


def test_ersc_nine_fields_reject_trailing_newline_and_cr_fail_closed() -> None:
    """Teste consumidor fail-closed (imune a python3 -O): rejeita \\n final e \\r nos 9 campos ERSC."""
    schema = validate_contract_metadata(REPO_ROOT)
    all_nine_paths = ERSC_IDENTIFIER_FIELD_PATHS + ERSC_PREFIXED_DIGEST_FIELD_PATHS
    _require(
        len(all_nine_paths) == 9,
        f"FAIL_CLOSED: esperados exatamente 9 campos ERSC auditados, obtido {len(all_nine_paths)}",
    )

    for suffix_label, suffix in (
        ("trailing_lf", "\n"),
        ("trailing_cr", "\r"),
        ("trailing_crlf", "\r\n"),
    ):
        for field_path in all_nine_paths:
            candidate = copy.deepcopy(_make_valid_record(profile_id="SSH_GATEWAY"))
            target: Any = candidate
            for part in field_path[:-1]:
                target = target[part]
            leaf = field_path[-1]
            target[leaf] = str(target[leaf]) + suffix
            dotted = ".".join(field_path)
            errors = _assert_rejected(schema, f"{dotted}_{suffix_label}", candidate)
            _require(
                any(dotted in err for err in errors),
                f"FAIL_CLOSED: erro esperado para {dotted} ({suffix_label}) ausente: {errors}",
            )


def test_suite_contains_no_bare_assert_statements_for_python_o_safety() -> None:
    """Garante via AST que esta suíte não usa `assert` nu (imune a `python3 -O`)."""
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    _require(
        not assert_lines,
        f"FAIL_CLOSED: `assert` nu encontrado nas linhas {assert_lines}; use `_require(...)`",
    )
