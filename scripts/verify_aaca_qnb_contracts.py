#!/usr/bin/env python3
"""Verificador CLI offline fail-closed para os contratos AACA-QNB do Arkhe-OS.

Valida em modo determinístico, 100% offline e compatível com `python3 -O` (sem uso de
`assert` em nenhuma verificação):

1. `--check-contracts`: valida o contrato fechado
   `docs/contracts/AACA-QNB-EVIDENCE-001.schema.json` e sua dependência somente-leitura
   `docs/contracts/AOS-PROVENANCE-001.schema.json`:
   - conformidade JSON Schema Draft 2020-12 (`Draft202012Validator.check_schema`);
   - fechamento recursivo de objetos estruturais (`additionalProperties: false`);
   - declaração completa dos 8 invariantes `QNB-I01..QNB-I08`, travas epistêmicas
     fail-closed e composição por `$ref` imutável para `AOS-PROVENANCE-001.schema.json`.
2. `--record <path>`: executa validação explícita em 2 camadas sobre um registro
   `aaca.qnb.evidence.v0.1`:
   - Camada 1: JSON Schema Draft 2020-12 com `referencing.Registry` offline e
     `FormatChecker` RFC 3339 UTC estrito;
   - Camada 2: Validação semântica e cross-field (`QNB-I04` sem autoverificação,
     `QNB-I06` intervalo de incerteza coerente e não-supressão de negativos,
     `QNB-I07` digests não degenerados e datas calendáricas gregorianas reais).
3. `--self-test`: executa `--check-contracts` no repositório alvo e uma bateria
   determinística em memória cobrindo casos positivos (4 tipos de registro + proveniência
   v0.1/v0.4), casos negativos para todos os invariantes `QNB-I01..QNB-I08`, parser JSON
   estrito (BOM, chaves duplicadas, `NaN`/`Infinity`) e mutações de schema.
4. `--json`: emite relatório JSON determinístico (`sort_keys=True`).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError
from referencing import Registry, Resource

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[1]

CONTRACT_ID = "AACA-QNB-EVIDENCE-001"
RECORD_SCHEMA_VERSION = "aaca.qnb.evidence.v0.1"
REPORT_SCHEMA_VERSION = "aaca.qnb.contracts.verifier_report.v0.1"
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

EVIDENCE_SCHEMA_REL = Path("docs/contracts/AACA-QNB-EVIDENCE-001.schema.json")
PROVENANCE_SCHEMA_REL = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")

EXPECTED_EVIDENCE_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aaca-qnb/v1/AACA-QNB-EVIDENCE-001.schema.json"
)
EXPECTED_PROVENANCE_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
)
EXPECTED_AUTH_SCHEMA_ID = "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json"
EXPECTED_EFFECT_SCHEMA_ID = "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json"
EXPECTED_RECOVERY_SCHEMA_ID = "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"

EXPECTED_INVARIANTS: tuple[str, ...] = tuple(f"QNB-I{i:02d}" for i in range(1, 9))
EXPECTED_EVIDENCE_TIERS: tuple[str, ...] = (
    "LITERATURE_SYNTHESIS",
    "THEORETICAL_MODEL",
    "NUMERICAL_SIMULATION",
    "IN_VITRO_BENCH",
    "IN_VIVO_CONTROLLED",
)
EXPECTED_RECORD_TYPES: tuple[str, ...] = (
    "AI_HYPOTHESIS",
    "SIMULATION_RESULT",
    "EXPERIMENTAL_MEASUREMENT",
    "INDEPENDENT_VALIDATION_REPORT",
)
EXPECTED_EPISTEMIC_LOCKS: dict[str, str] = {
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "DEPLOYMENT": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
    "CLINICAL_APPLICATION": "NOT_AUTHORIZED",
    "HUMAN_SUBJECT_DATA": "NOT_AUTHORIZED",
    "FAIL_CLOSED_VERDICT": "INDETERMINATE",
}
EXPECTED_ATTESTATION_KEYS: tuple[str, ...] = (
    "qnb_i01_tiered_epistemic_separation",
    "qnb_i02_no_ai_or_sim_as_experiment",
    "qnb_i03_readonly_provenance_bound",
    "qnb_i04_no_self_verification",
    "qnb_i05_authority_ineligible_action_gate",
    "qnb_i06_uncertainty_and_negative_results_preserved",
    "qnb_i07_draft202012_rfc3339_f01_hygiene",
    "qnb_i08_fail_closed_epistemic_locks",
)

UTC_TIMESTAMP_RE = re.compile(
    r"\A[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,9})?Z\Z",
    re.ASCII,
)
PREFIXED_DIGEST_RE = re.compile(r"\A(sha256|blake3):[0-9a-f]{64}\Z", re.ASCII)
DEGENERATE_DIGESTS: frozenset[str] = frozenset(
    {
        f"sha256:{'0' * 64}",
        f"sha256:{'f' * 64}",
        f"blake3:{'0' * 64}",
        f"blake3:{'f' * 64}",
    }
)
GENESIS_DIGESTS: frozenset[str] = frozenset(
    {
        f"sha256:{'0' * 64}",
        f"blake3:{'0' * 64}",
    }
)


class AacaQnbVerifierError(ValueError):
    """Erro fail-closed lançado em violações de leitura JSON, schema ou invariantes AACA-QNB."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Violation:
    """Violação fail-closed estruturada e determinística."""

    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


@dataclass(frozen=True)
class VerifierReport:
    """Relatório consolidado e determinístico do verificador AACA-QNB."""

    mode: str
    passed: bool
    status: str
    verdict: str
    repo_root: str
    artifacts: tuple[dict[str, str], ...]
    checks_summary: dict[str, Any]
    violations: tuple[Violation, ...]
    record_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "artifacts": list(self.artifacts),
            "checks_summary": self.checks_summary,
            "contract_id": CONTRACT_ID,
            "epistemic_locks": dict(EXPECTED_EPISTEMIC_LOCKS),
            "invariants": list(EXPECTED_INVARIANTS),
            "mode": self.mode,
            "passed": self.passed,
            "repo_root": self.repo_root,
            "schema_version": REPORT_SCHEMA_VERSION,
            "status": self.status,
            "verdict": self.verdict,
            "violations": [item.to_dict() for item in self.violations],
        }
        if self.record_summary is not None:
            payload["record_summary"] = self.record_summary
        if self.self_test_summary is not None:
            payload["self_test_summary"] = self.self_test_summary
        return payload


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves duplicadas no mesmo objeto JSON em modo fail-closed (QNB-I07)."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AacaQnbVerifierError(
                "JSON_DUPLICATE_KEY",
                f"chave JSON duplicada detectada (fail-closed): {key!r}",
            )
        result[key] = value
    return result


def _reject_non_finite_constant(token: str) -> Any:
    """Rejeita constantes JSON não finitas (`NaN`, `Infinity`, `-Infinity`) (QNB-I07)."""
    raise AacaQnbVerifierError(
        "JSON_NON_FINITE",
        f"constante JSON não finita proibida: {token!r}",
    )


def loads_strict_json_object(raw_text: str, source_label: str) -> dict[str, Any]:
    """Decodifica texto JSON como objeto estrito sem chaves duplicadas nem NaN/Infinity."""
    if not raw_text.strip():
        raise AacaQnbVerifierError("JSON_EMPTY", f"conteúdo JSON vazio em {source_label}")
    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
        )
    except json.JSONDecodeError as exc:
        raise AacaQnbVerifierError(
            "JSON_INVALID",
            f"JSON inválido em {source_label}: {exc}",
        ) from exc

    if not isinstance(parsed, dict):
        raise AacaQnbVerifierError(
            "JSON_ROOT_NOT_OBJECT",
            f"raiz JSON deve ser um objeto em {source_label}",
        )
    return parsed


def load_strict_json_file(path: Path) -> tuple[dict[str, Any], str]:
    """Lê arquivo JSON UTF-8 sem BOM e retorna `(objeto, sha256:<hex>)`."""
    if not path.is_file():
        raise AacaQnbVerifierError(
            "MISSING_ARTIFACT",
            f"artefato JSON obrigatório ausente: {path.as_posix()}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise AacaQnbVerifierError(
            "IO_READ_ERROR",
            f"falha ao ler arquivo {path.as_posix()}: {exc}",
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise AacaQnbVerifierError(
            "JSON_UTF8_BOM_FORBIDDEN",
            f"UTF-8 BOM proibido em {path.as_posix()}",
        )
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AacaQnbVerifierError(
            "JSON_INVALID_UTF8",
            f"UTF-8 inválido em {path.as_posix()}: {exc}",
        ) from exc

    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    obj = loads_strict_json_object(raw_text, path.as_posix())
    return obj, digest


def is_valid_strict_rfc3339_utc(value: object) -> bool:
    """Valida timestamp UTC RFC 3339 estrito com checagem de calendário gregoriano real."""
    if not isinstance(value, str):
        return False
    if UTC_TIMESTAMP_RE.fullmatch(value) is None:
        return False
    iso_candidate = value[:-1] + "+00:00"
    try:
        datetime.fromisoformat(iso_candidate)
    except ValueError:
        return False
    return True


def build_strict_format_checker() -> FormatChecker:
    """Constrói FormatChecker com validação RFC 3339 UTC estrita para date-time."""
    checker = FormatChecker()

    @checker.checks("date-time")
    def _check_date_time(value: object) -> bool:
        return is_valid_strict_rfc3339_utc(value)

    return checker


def check_closed_objects_recursive(node: Any, path: str, violations: list[Violation]) -> None:
    """Verifica recursivamente se objetos estruturais declaram additionalProperties: false."""
    if isinstance(node, dict):
        is_discriminated_payload = path == "$.properties.payload"
        if (
            node.get("type") == "object"
            and not is_discriminated_payload
            and node.get("additionalProperties") is not False
        ):
            violations.append(
                Violation(
                    "QNB_I07_UNCLOSED_OBJECT",
                    f"{path}: objeto estrutural sem additionalProperties: false",
                )
            )
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract"):
                continue
            check_closed_objects_recursive(value, f"{path}.{key}", violations)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            check_closed_objects_recursive(item, f"{path}[{idx}]", violations)


def build_l1_validator(
    evidence_schema: dict[str, Any],
    provenance_schema: dict[str, Any],
) -> Draft202012Validator:
    """Instancia Draft202012Validator com Registry 100% offline para AOS-PROVENANCE-001."""
    try:
        Draft202012Validator.check_schema(evidence_schema)
    except SchemaError as exc:
        raise AacaQnbVerifierError(
            "QNB_I07_INVALID_SCHEMA",
            f"AACA-QNB-EVIDENCE-001 inválido em Draft 2020-12: {exc.message}",
        ) from exc

    try:
        Draft202012Validator.check_schema(provenance_schema)
    except SchemaError as exc:
        raise AacaQnbVerifierError(
            "QNB_I03_INVALID_PROVENANCE_SCHEMA",
            f"AOS-PROVENANCE-001 inválido em Draft 2020-12: {exc.message}",
        ) from exc

    registry = Registry().with_resources(
        [
            (EXPECTED_PROVENANCE_SCHEMA_ID, Resource.from_contents(provenance_schema)),
            (EXPECTED_EVIDENCE_SCHEMA_ID, Resource.from_contents(evidence_schema)),
        ]
    )
    return Draft202012Validator(
        evidence_schema,
        registry=registry,
        format_checker=build_strict_format_checker(),
    )


def validate_evidence_schema(
    evidence_schema: dict[str, Any],
    provenance_schema: dict[str, Any],
) -> list[Violation]:
    """Valida a integridade normativa do schema AACA-QNB-EVIDENCE-001 (QNB-I01..QNB-I08)."""
    violations: list[Violation] = []

    if evidence_schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            Violation(
                "QNB_I07_INVALID_DRAFT",
                f"$schema esperado {JSON_SCHEMA_DRAFT_2020_12!r}, "
                f"obtido {evidence_schema.get('$schema')!r}",
            )
        )
    if evidence_schema.get("$id") != EXPECTED_EVIDENCE_SCHEMA_ID:
        violations.append(
            Violation(
                "QNB_I07_INVALID_SCHEMA_ID",
                f"$id esperado {EXPECTED_EVIDENCE_SCHEMA_ID!r}, "
                f"obtido {evidence_schema.get('$id')!r}",
            )
        )
    if provenance_schema.get("$id") != EXPECTED_PROVENANCE_SCHEMA_ID:
        violations.append(
            Violation(
                "QNB_I03_PROVENANCE_ID_MISMATCH",
                f"AOS-PROVENANCE-001 $id esperado {EXPECTED_PROVENANCE_SCHEMA_ID!r}, "
                f"obtido {provenance_schema.get('$id')!r}",
            )
        )

    check_closed_objects_recursive(evidence_schema, "$", violations)

    contract = evidence_schema.get("x-arkhe-contract")
    if not isinstance(contract, dict):
        violations.append(
            Violation("QNB_I08_MISSING_METADATA", "bloco x-arkhe-contract ausente ou inválido")
        )
        return violations

    if contract.get("contract_id") != CONTRACT_ID:
        violations.append(
            Violation(
                "QNB_I07_CONTRACT_ID_MISMATCH",
                f"x-arkhe-contract.contract_id esperado {CONTRACT_ID!r}",
            )
        )
    if contract.get("epistemic_status") != "SPECIFIED":
        violations.append(
            Violation(
                "QNB_I08_EPISTEMIC_STATUS_DRIFT",
                "x-arkhe-contract.epistemic_status deve permanecer 'SPECIFIED'",
            )
        )

    actual_invariants = tuple(contract.get("invariants", []))
    if actual_invariants != EXPECTED_INVARIANTS:
        violations.append(
            Violation(
                "QNB_INVARIANTS_MISMATCH",
                f"invariantes divergentes: esperado {EXPECTED_INVARIANTS}, "
                f"obtido {actual_invariants}",
            )
        )

    actual_locks = contract.get("epistemic_locks")
    if actual_locks != EXPECTED_EPISTEMIC_LOCKS:
        violations.append(
            Violation(
                "QNB_I08_EPISTEMIC_LOCKS_MISMATCH",
                f"epistemic_locks divergente: esperado {EXPECTED_EPISTEMIC_LOCKS}, "
                f"obtido {actual_locks!r}",
            )
        )

    props = evidence_schema.get("properties", {})
    actual_tiers = tuple(props.get("evidence_tier", {}).get("enum", []))
    if actual_tiers != EXPECTED_EVIDENCE_TIERS:
        violations.append(
            Violation(
                "QNB_I01_TIERS_MISMATCH",
                f"evidence_tier.enum divergente: esperado {EXPECTED_EVIDENCE_TIERS}, "
                f"obtido {actual_tiers}",
            )
        )

    actual_types = tuple(props.get("evidence_record_type", {}).get("enum", []))
    if actual_types != EXPECTED_RECORD_TYPES:
        violations.append(
            Violation(
                "QNB_I02_RECORD_TYPES_MISMATCH",
                f"evidence_record_type.enum divergente: esperado {EXPECTED_RECORD_TYPES}, "
                f"obtido {actual_types}",
            )
        )

    provenance_ref = props.get("provenance", {}).get("$ref")
    if provenance_ref != EXPECTED_PROVENANCE_SCHEMA_ID:
        violations.append(
            Violation(
                "QNB_I03_PROVENANCE_REF_MISSING",
                f"properties.provenance.$ref deve apontar para {EXPECTED_PROVENANCE_SCHEMA_ID!r}, "
                f"obtido {provenance_ref!r}",
            )
        )

    if props.get("self_verification_allowed", {}).get("const") is not False:
        violations.append(
            Violation(
                "QNB_I04_SELF_VERIFICATION_NOT_LOCKED",
                "properties.self_verification_allowed.const deve ser false",
            )
        )
    if props.get("authority_eligible", {}).get("const") is not False:
        violations.append(
            Violation(
                "QNB_I05_AUTHORITY_NOT_LOCKED",
                "properties.authority_eligible.const deve ser false",
            )
        )
    if props.get("clinical_or_human_intervention_authorized", {}).get("const") is not False:
        violations.append(
            Violation(
                "QNB_I05_CLINICAL_NOT_LOCKED",
                "properties.clinical_or_human_intervention_authorized.const deve ser false",
            )
        )
    if props.get("suppress_negative_results", {}).get("const") is not False:
        violations.append(
            Violation(
                "QNB_I06_NEGATIVE_SUPPRESSION_NOT_LOCKED",
                "properties.suppress_negative_results.const deve ser false",
            )
        )

    defs = evidence_schema.get("$defs", {})
    attestation_req = tuple(defs.get("QnbInvariantsAttestation", {}).get("required", []))
    if attestation_req != EXPECTED_ATTESTATION_KEYS:
        violations.append(
            Violation(
                "QNB_ATTESTATION_KEYS_MISMATCH",
                f"QnbInvariantsAttestation.required divergente: esperado "
                f"{EXPECTED_ATTESTATION_KEYS}, obtido {attestation_req}",
            )
        )

    immutable_refs = contract.get("immutable_contract_refs", {})
    expected_refs = {
        "provenance": EXPECTED_PROVENANCE_SCHEMA_ID,
        "auth": EXPECTED_AUTH_SCHEMA_ID,
        "effect": EXPECTED_EFFECT_SCHEMA_ID,
        "recovery": EXPECTED_RECOVERY_SCHEMA_ID,
    }
    if immutable_refs != expected_refs:
        violations.append(
            Violation(
                "QNB_I03_IMMUTABLE_REFS_MISMATCH",
                f"x-arkhe-contract.immutable_contract_refs divergente: esperado {expected_refs}",
            )
        )

    return violations


def validate_record_2_layers(
    record: dict[str, Any],
    validator: Draft202012Validator,
) -> list[Violation]:
    """Valida um registro AACA-QNB-EVIDENCE-001 em 2 camadas fail-closed (L1 Schema + L2 Semântica)."""
    violations: list[Violation] = []

    # Camada 1: JSON Schema Draft 2020-12 + $ref offline AOS-PROVENANCE-001 + RFC 3339
    l1_errors = sorted(validator.iter_errors(record), key=lambda err: (list(err.path), err.message))
    for err in l1_errors:
        loc = ".".join(str(part) for part in err.path) or "$"
        violations.append(Violation("L1_SCHEMA_VIOLATION", f"{loc}: {err.message}"))

    # Camada 2: Validação semântica e cross-field (fail-closed)
    producer_id = record.get("producer_identity_ref")
    verifier_id = record.get("verifier_identity_ref")
    if (
        isinstance(producer_id, str)
        and isinstance(verifier_id, str)
        and producer_id.strip() == verifier_id.strip()
    ):
        violations.append(
            Violation(
                "QNB_I04_SELF_VERIFICATION_DETECTED",
                "verifier_identity_ref não pode ser igual a producer_identity_ref",
            )
        )

    provenance = record.get("provenance")
    if isinstance(provenance, dict):
        if provenance.get("schema_version") == "aos.ucf.provenance.v0.1":
            exec_id = provenance.get("executor_identity_ref")
            indep_id = provenance.get("independent_verifier_identity_ref")
            if isinstance(exec_id, str) and isinstance(indep_id, str) and exec_id == indep_id:
                violations.append(
                    Violation(
                        "QNB_I04_PROVENANCE_SELF_VERIFICATION",
                        "provenance.independent_verifier_identity_ref deve diferir de "
                        "provenance.executor_identity_ref",
                    )
                )
            prov_ts = provenance.get("recorded_at_utc")
            if not is_valid_strict_rfc3339_utc(prov_ts):
                violations.append(
                    Violation(
                        "QNB_I07_INVALID_PROVENANCE_TIMESTAMP",
                        f"provenance.recorded_at_utc inválido: {prov_ts!r}",
                    )
                )
        elif provenance.get("schema_version") == "aos.ucf.provenance.v0.4":
            eval_ts = provenance.get("evaluated_at_utc")
            if not is_valid_strict_rfc3339_utc(eval_ts):
                violations.append(
                    Violation(
                        "QNB_I07_INVALID_PROVENANCE_TIMESTAMP",
                        f"provenance.evaluated_at_utc inválido: {eval_ts!r}",
                    )
                )

    entry_digest = record.get("entry_digest")
    if isinstance(entry_digest, str) and entry_digest in DEGENERATE_DIGESTS:
        violations.append(
            Violation(
                "QNB_I07_DEGENERATE_ENTRY_DIGEST",
                f"entry_digest degenerado proibido: {entry_digest}",
            )
        )

    prev_digest = record.get("previous_entry_digest")
    seq_num = record.get("sequence_number")
    if (
        isinstance(prev_digest, str)
        and isinstance(seq_num, int)
        and not isinstance(seq_num, bool)
        and seq_num > 0
        and prev_digest in DEGENERATE_DIGESTS
    ):
        violations.append(
            Violation(
                "QNB_I07_DEGENERATE_PREVIOUS_DIGEST",
                "previous_entry_digest degenerado só é permitido na entrada gênese "
                "(sequence_number == 0)",
            )
        )
    if (
        isinstance(prev_digest, str)
        and isinstance(seq_num, int)
        and not isinstance(seq_num, bool)
        and seq_num == 0
        and prev_digest not in GENESIS_DIGESTS
    ):
        violations.append(
            Violation(
                "QNB_I07_INVALID_GENESIS_PREVIOUS_DIGEST",
                "entrada gênese (sequence_number == 0) deve usar previous_entry_digest zero",
            )
        )

    if (
        isinstance(entry_digest, str)
        and isinstance(prev_digest, str)
        and entry_digest == prev_digest
    ):
        violations.append(
            Violation(
                "QNB_I07_SELF_REFERENTIAL_DIGEST",
                "entry_digest não pode ser igual a previous_entry_digest",
            )
        )

    recorded_at = record.get("recorded_at_utc")
    if not is_valid_strict_rfc3339_utc(recorded_at):
        violations.append(
            Violation(
                "QNB_I07_INVALID_RECORDED_AT_UTC",
                f"recorded_at_utc não é um timestamp UTC RFC 3339 válido: {recorded_at!r}",
            )
        )

    payload = record.get("payload")
    if isinstance(payload, dict):
        ui = payload.get("uncertainty_interval")
        if isinstance(ui, dict):
            lb = ui.get("lower_bound")
            ub = ui.get("upper_bound")
            if (
                isinstance(lb, (int, float))
                and not isinstance(lb, bool)
                and isinstance(ub, (int, float))
                and not isinstance(ub, bool)
                and lb > ub
            ):
                violations.append(
                    Violation(
                        "QNB_I06_INVERTED_UNCERTAINTY_INTERVAL",
                        f"uncertainty_interval invertido: lower_bound ({lb}) > upper_bound ({ub})",
                    )
                )

        raw_digest = payload.get("raw_data_digest")
        if isinstance(raw_digest, str) and raw_digest in DEGENERATE_DIGESTS:
            violations.append(
                Violation(
                    "QNB_I07_DEGENERATE_RAW_DATA_DIGEST",
                    f"payload.raw_data_digest degenerado proibido: {raw_digest}",
                )
            )

        val_id = payload.get("validator_identity_ref")
        if isinstance(val_id, str) and isinstance(producer_id, str) and val_id == producer_id:
            violations.append(
                Violation(
                    "QNB_I04_VALIDATOR_EQUALS_PRODUCER",
                    "payload.validator_identity_ref não pode coincidir com producer_identity_ref",
                )
            )

    return violations


def valid_provenance_v01() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.1."""
    return {
        "schema_version": "aos.ucf.provenance.v0.1",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-aaca-qnb-0001",
        "hash_chain_profile": "AOS-EFFECT-HASH-1",
        "previous_record_digest": "sha256:" + "0" * 64,
        "current_record_digest": "sha256:" + "1" * 64,
        "external_checkpoint_digest": "sha256:" + "2" * 64,
        "executor_identity_ref": "aaca-qnb-executor-01",
        "independent_verifier_identity_ref": "aaca-qnb-verifier-02",
        "self_verification_allowed": False,
        "fail_closed_on_fork_or_wal_corruption": True,
        "wal_tail_truncation_audit_required": True,
        "risk_tier": "R2",
        "recorded_at_utc": "2026-12-31T12:00:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": EXPECTED_AUTH_SCHEMA_ID,
            "effect_contract_id": EXPECTED_EFFECT_SCHEMA_ID,
            "recovery_contract_id": EXPECTED_RECOVERY_SCHEMA_ID,
        },
    }


def valid_provenance_v04() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.4 (integridade != confiança)."""
    return {
        "schema_version": "aos.ucf.provenance.v0.4",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-aaca-qnb-0002",
        "artifact_digest": "blake3:" + "b" * 64,
        "integrity": "INTACT",
        "trust": "TRUSTED_ANCHOR",
        "scope_of_assertion": {
            "asserted_claims": ["DIGEST_INTACT", "SIGNATURE_VERIFIED_BY_TRUSTED_ANCHOR"],
            "excluded_claims": ["CLINICAL_EFFICACY_NOT_ASSERTED"],
            "trust_anchor_ref": "arkhe-qnb-root-anchor-v1",
            "integrity_implies_trust": False,
        },
        "evaluated_at_utc": "2026-12-31T12:05:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": EXPECTED_AUTH_SCHEMA_ID,
            "effect_contract_id": EXPECTED_EFFECT_SCHEMA_ID,
            "recovery_contract_id": EXPECTED_RECOVERY_SCHEMA_ID,
        },
    }


def build_base_record(
    *,
    evidence_tier: str,
    evidence_record_type: str,
    epistemic_status: str,
    protocol_homologation_status: str,
    experimental_measurement_performed: bool,
    payload: dict[str, Any],
    provenance: dict[str, Any] | None = None,
    sequence_number: int = 1,
    previous_entry_digest: str | None = None,
    negative_closure_state: str = "NONE",
) -> dict[str, Any]:
    """Constrói um registro AACA-QNB-EVIDENCE-001 válido para testes determinísticos."""
    prev_digest = (
        previous_entry_digest
        if previous_entry_digest is not None
        else ("sha256:" + ("0" * 64 if sequence_number == 0 else "a" * 64))
    )
    return {
        "schema_version": RECORD_SCHEMA_VERSION,
        "contract_id": CONTRACT_ID,
        "ledger_id": "aaca-qnb-ledger-main",
        "entry_id": f"qnb-{evidence_record_type.lower()}-001",
        "sequence_number": sequence_number,
        "previous_entry_digest": prev_digest,
        "entry_digest": "sha256:" + "c" * 64,
        "evidence_tier": evidence_tier,
        "evidence_record_type": evidence_record_type,
        "epistemic_status": epistemic_status,
        "protocol_homologation_status": protocol_homologation_status,
        "experimental_measurement_performed": experimental_measurement_performed,
        "no_silent_promotion": True,
        "authority_eligible": False,
        "action_gate_required": True,
        "clinical_or_human_intervention_authorized": False,
        "producer_identity_ref": "aaca-qnb-producer-01",
        "verifier_identity_ref": "aaca-qnb-independent-verifier-02",
        "self_verification_allowed": False,
        "uncertainty_quantified": True,
        "approximations_declared": True,
        "suppress_negative_results": False,
        "negative_closure_state": negative_closure_state,
        "summary": "Registro científico AACA-QNB sob disciplina epistêmica fail-closed.",
        "provenance": provenance if provenance is not None else valid_provenance_v01(),
        "payload": payload,
        "invariants_attestation": {key: True for key in EXPECTED_ATTESTATION_KEYS},
        "epistemic_locks": dict(EXPECTED_EPISTEMIC_LOCKS),
        "recorded_at_utc": "2026-12-31T12:15:00Z",
        "immutable_contract_refs": {
            "provenance_contract_id": EXPECTED_PROVENANCE_SCHEMA_ID,
            "auth_contract_id": EXPECTED_AUTH_SCHEMA_ID,
            "effect_contract_id": EXPECTED_EFFECT_SCHEMA_ID,
            "recovery_contract_id": EXPECTED_RECOVERY_SCHEMA_ID,
        },
    }


def sample_ai_hypothesis_record() -> dict[str, Any]:
    return build_base_record(
        evidence_tier="THEORETICAL_MODEL",
        evidence_record_type="AI_HYPOTHESIS",
        epistemic_status="HYPOTHESIS_UNVALIDATED",
        protocol_homologation_status="NOT_HOMOLOGATED",
        experimental_measurement_performed=False,
        sequence_number=0,
        payload={
            "model_id": "aaca-qnb-hypothesis-gen",
            "model_version": "0.1.0",
            "hypothesis_statement": (
                "Acoplamento de spin radical-pair candidato sob temperatura fisiológica."
            ),
            "confidence_score": 0.42,
            "uncertainty_interval": {
                "lower_bound": 0.25,
                "upper_bound": 0.58,
                "confidence_level": 0.95,
            },
            "reproducibility_seed": 1337,
            "requires_independent_experiment": True,
            "promoted_to_experimental_evidence": False,
        },
    )


def sample_simulation_result_record() -> dict[str, Any]:
    return build_base_record(
        evidence_tier="NUMERICAL_SIMULATION",
        evidence_record_type="SIMULATION_RESULT",
        epistemic_status="SIMULATION_ONLY",
        protocol_homologation_status="NOT_HOMOLOGATED",
        experimental_measurement_performed=False,
        provenance=valid_provenance_v04(),
        negative_closure_state="DECOHERENCE_DOMINATED",
        payload={
            "simulator_id": "qnb-open-quantum-lindblad",
            "simulator_version": "0.2.1",
            "model_assumptions": [
                "Aproximação de banho Markoviano de Lindblad",
                "Temperatura isotérmica de 310 K sem ruído eletromagnético externo",
            ],
            "temperature_kelvin": 310.0,
            "decoherence_time_ns": 1.25,
            "reproducibility_seed": 2026,
            "uncertainty_interval": {
                "lower_bound": 0.10,
                "upper_bound": 0.30,
                "confidence_level": 0.95,
            },
            "requires_independent_experiment": True,
            "promoted_to_experimental_evidence": False,
        },
    )


def sample_experimental_measurement_record() -> dict[str, Any]:
    return build_base_record(
        evidence_tier="IN_VITRO_BENCH",
        evidence_record_type="EXPERIMENTAL_MEASUREMENT",
        epistemic_status="EXPERIMENTALLY_OBSERVED",
        protocol_homologation_status="BENCH_PRELIMINARY",
        experimental_measurement_performed=True,
        provenance=valid_provenance_v04(),
        payload={
            "protocol_id": "qnb-invitro-epr-2026-01",
            "assay_modality": "in-vitro-spectroscopy-non-human",
            "facility_id": "ext-metrology-lab-04",
            "raw_data_digest": "sha256:" + "d" * 64,
            "sample_size": 24,
            "replicate_count": 3,
            "classical_control_included": True,
            "uncertainty_interval": {
                "lower_bound": 0.55,
                "upper_bound": 0.72,
                "confidence_level": 0.95,
            },
            "measurements_summary": "Medição in vitro com controle clássico pareado em 3 réplicas.",
            "independent_of_ai_generator": True,
        },
    )


def sample_validation_report_record() -> dict[str, Any]:
    return build_base_record(
        evidence_tier="IN_VITRO_BENCH",
        evidence_record_type="INDEPENDENT_VALIDATION_REPORT",
        epistemic_status="INDEPENDENTLY_VALIDATED",
        protocol_homologation_status="INDEPENDENTLY_REPRODUCED",
        experimental_measurement_performed=True,
        provenance=valid_provenance_v01(),
        payload={
            "target_entry_ids": [
                "qnb-ai_hypothesis-001",
                "qnb-experimental_measurement-001",
            ],
            "validator_identity_ref": "aaca-qnb-audit-panel-09",
            "verdict": "PARTIALLY_CONFIRMED",
            "self_validation_allowed": False,
            "calibration_metrics": {
                "ece": 0.05,
                "brier_score": 0.14,
                "abstention_rate": 0.22,
            },
            "findings_summary": (
                "Reprodução independente confirmou limites de bancada sem evidência clínica."
            ),
        },
    )


def run_self_test(
    evidence_schema: dict[str, Any],
    provenance_schema: dict[str, Any],
    validator: Draft202012Validator,
) -> tuple[list[Violation], dict[str, Any]]:
    """Executa bateria determinística em memória de casos positivos e negativos (QNB-I01..I08)."""
    violations: list[Violation] = []
    positive_cases: tuple[tuple[str, dict[str, Any]], ...] = (
        ("pos_ai_hypothesis_v01", sample_ai_hypothesis_record()),
        ("pos_simulation_result_v04", sample_simulation_result_record()),
        ("pos_experimental_measurement_v04", sample_experimental_measurement_record()),
        ("pos_validation_report_v01", sample_validation_report_record()),
    )

    for label, rec in positive_cases:
        errs = validate_record_2_layers(rec, validator)
        if errs:
            violations.append(
                Violation(
                    "SELF_TEST_POSITIVE_REJECTED",
                    f"caso positivo {label} rejeitado: {errs[0].code} - {errs[0].message}",
                )
            )

    negative_cases: tuple[
        tuple[str, Callable[[], dict[str, Any]], Callable[[dict[str, Any]], None]], ...
    ] = (
        (
            "neg_qnb_i01_non_empirical_claims_measurement",
            sample_ai_hypothesis_record,
            lambda r: r.__setitem__("experimental_measurement_performed", True),
        ),
        (
            "neg_qnb_i01_simulation_claims_homologated",
            sample_simulation_result_record,
            lambda r: r.__setitem__("protocol_homologation_status", "HOMOLOGATED"),
        ),
        (
            "neg_qnb_i02_ai_promoted_to_experimental",
            sample_ai_hypothesis_record,
            lambda r: r["payload"].__setitem__("promoted_to_experimental_evidence", True),
        ),
        (
            "neg_qnb_i02_simulation_wrong_status",
            sample_simulation_result_record,
            lambda r: r.__setitem__("epistemic_status", "EXPERIMENTALLY_OBSERVED"),
        ),
        (
            "neg_qnb_i03_provenance_integrity_implies_trust",
            sample_experimental_measurement_record,
            lambda r: r["provenance"]["scope_of_assertion"].__setitem__(
                "integrity_implies_trust", True
            ),
        ),
        (
            "neg_qnb_i04_self_verification_equal_ids",
            sample_experimental_measurement_record,
            lambda r: r.__setitem__("verifier_identity_ref", r["producer_identity_ref"]),
        ),
        (
            "neg_qnb_i04_provenance_self_verification",
            sample_validation_report_record,
            lambda r: r["provenance"].__setitem__(
                "independent_verifier_identity_ref",
                r["provenance"]["executor_identity_ref"],
            ),
        ),
        (
            "neg_qnb_i05_authority_eligible_true",
            sample_validation_report_record,
            lambda r: r.__setitem__("authority_eligible", True),
        ),
        (
            "neg_qnb_i05_clinical_authorized_true",
            sample_experimental_measurement_record,
            lambda r: r.__setitem__("clinical_or_human_intervention_authorized", True),
        ),
        (
            "neg_qnb_i06_suppress_negative_results",
            sample_simulation_result_record,
            lambda r: r.__setitem__("suppress_negative_results", True),
        ),
        (
            "neg_qnb_i06_inverted_uncertainty_interval",
            sample_ai_hypothesis_record,
            lambda r: r["payload"]["uncertainty_interval"].update(
                {"lower_bound": 0.9, "upper_bound": 0.2}
            ),
        ),
        (
            "neg_qnb_i07_invalid_gregorian_date",
            sample_ai_hypothesis_record,
            lambda r: r.__setitem__("recorded_at_utc", "2026-02-30T12:00:00Z"),
        ),
        (
            "neg_qnb_i07_degenerate_entry_digest",
            sample_experimental_measurement_record,
            lambda r: r.__setitem__("entry_digest", "sha256:" + "0" * 64),
        ),
        (
            "neg_qnb_i07_unknown_extra_property",
            sample_validation_report_record,
            lambda r: r.__setitem__("tamper_field", "injected"),
        ),
        (
            "neg_qnb_i08_epistemic_lock_unlocked",
            sample_ai_hypothesis_record,
            lambda r: r["epistemic_locks"].__setitem__("IMPLEMENTATION", "AUTHORIZED"),
        ),
        (
            "neg_qnb_i08_attestation_false",
            sample_ai_hypothesis_record,
            lambda r: r["invariants_attestation"].__setitem__(
                "qnb_i08_fail_closed_epistemic_locks", False
            ),
        ),
    )

    for label, factory, mutator in negative_cases:
        rec = copy.deepcopy(factory())
        mutator(rec)
        errs = validate_record_2_layers(rec, validator)
        if not errs:
            violations.append(
                Violation(
                    "SELF_TEST_NEGATIVE_ACCEPTED",
                    f"caso negativo {label} deveria ter sido rejeitado em modo fail-closed",
                )
            )

    # Testes negativos do parser JSON estrito (F0.1 / QNB-I07)
    parser_negative_cases: tuple[tuple[str, str], ...] = (
        ("json_duplicate_key", '{"a": 1, "a": 2}'),
        ("json_nan_constant", '{"score": NaN}'),
        ("json_infinity_constant", '{"score": Infinity}'),
        ("json_root_array", '["not", "object"]'),
    )
    for label, raw_json in parser_negative_cases:
        try:
            loads_strict_json_object(raw_json, label)
        except AacaQnbVerifierError:
            pass
        else:
            violations.append(
                Violation(
                    "SELF_TEST_PARSER_NEGATIVE_ACCEPTED",
                    f"entrada JSON malformada {label} deveria falhar fechado",
                )
            )

    # Teste negativo de mutação de schema (remoção de $ref para AOS-PROVENANCE-001)
    tampered_schema = copy.deepcopy(evidence_schema)
    tampered_schema["properties"]["provenance"] = {
        "type": "object",
        "additionalProperties": False,
    }
    tampered_violations = validate_evidence_schema(tampered_schema, provenance_schema)
    if not tampered_violations:
        violations.append(
            Violation(
                "SELF_TEST_SCHEMA_MUTATION_ACCEPTED",
                "remoção do $ref AOS-PROVENANCE-001 deveria falhar fechado",
            )
        )

    total_cases = len(positive_cases) + len(negative_cases) + len(parser_negative_cases) + 1
    summary = {
        "negative_cases": len(negative_cases),
        "parser_negative_cases": len(parser_negative_cases),
        "passed": len(violations) == 0,
        "positive_cases": len(positive_cases),
        "schema_mutation_cases": 1,
        "total_cases": total_cases,
        "violation_count": len(violations),
    }
    return violations, summary


def _format_human_report(report: VerifierReport) -> str:
    lines = [
        f"AACA-QNB Contracts Verifier ({report.mode})",
        f"Status: {report.status} | Verdict: {report.verdict}",
        f"Repo: {report.repo_root}",
    ]
    if report.self_test_summary is not None:
        lines.append(
            f"Self-test: {report.self_test_summary['total_cases']} casos "
            f"(violações={report.self_test_summary['violation_count']})"
        )
    if report.violations:
        lines.append("Violações:")
        for item in report.violations:
            lines.append(f"  - [{item.code}] {item.message}")
    return "\n".join(lines)


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=("Verificador CLI offline fail-closed para os contratos AACA-QNB do Arkhe-OS.")
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT_DEFAULT,
        help="Raiz do repositório arkhe-os (padrão: raiz detectada a partir deste script).",
    )
    parser.add_argument(
        "--check-contracts",
        action="store_true",
        help="Valida o schema AACA-QNB-EVIDENCE-001 e sua composição com AOS-PROVENANCE-001.",
    )
    parser.add_argument(
        "--record",
        type=Path,
        default=None,
        help="Valida um registro JSON aaca.qnb.evidence.v0.1 em 2 camadas fail-closed.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Executa --check-contracts e bateria determinística positiva/negativa em memória.",
    )
    parser.add_argument(
        "--json",
        dest="emit_json",
        action="store_true",
        help="Emite relatório JSON determinístico (sort_keys=True).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    repo_root = args.repo_root.resolve()

    run_check = args.check_contracts
    run_record = args.record is not None
    run_selftest = args.self_test
    if not (run_check or run_record or run_selftest):
        run_check = True

    active_modes: list[str] = []
    if run_check or run_selftest:
        active_modes.append("check-contracts")
    if run_record:
        active_modes.append("record")
    if run_selftest:
        active_modes.append("self-test")
    mode_label = "+".join(active_modes)

    violations: list[Violation] = []
    artifacts_meta: list[dict[str, str]] = []
    checks_summary: dict[str, Any] = {}
    record_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None

    try:
        evidence_schema, evidence_sha = load_strict_json_file(repo_root / EVIDENCE_SCHEMA_REL)
        artifacts_meta.append({"path": EVIDENCE_SCHEMA_REL.as_posix(), "sha256": evidence_sha})

        provenance_schema, provenance_sha = load_strict_json_file(repo_root / PROVENANCE_SCHEMA_REL)
        artifacts_meta.append({"path": PROVENANCE_SCHEMA_REL.as_posix(), "sha256": provenance_sha})

        schema_violations = validate_evidence_schema(evidence_schema, provenance_schema)
        checks_summary["aaca_qnb_evidence_schema"] = {
            "passed": len(schema_violations) == 0,
            "violation_count": len(schema_violations),
        }
        violations.extend(schema_violations)

        validator = build_l1_validator(evidence_schema, provenance_schema)

        if run_record and args.record is not None:
            record_path = args.record.resolve()
            record_obj, record_sha = load_strict_json_file(record_path)
            rec_violations = validate_record_2_layers(record_obj, validator)
            violations.extend(rec_violations)
            record_summary = {
                "entry_id": record_obj.get("entry_id"),
                "passed": len(rec_violations) == 0,
                "path": record_path.as_posix(),
                "sha256": record_sha,
                "violation_count": len(rec_violations),
            }

        if run_selftest:
            st_violations, self_test_summary = run_self_test(
                evidence_schema,
                provenance_schema,
                validator,
            )
            violations.extend(st_violations)

    except AacaQnbVerifierError as exc:
        violations.append(Violation(exc.code, exc.message))

    passed = len(violations) == 0
    report = VerifierReport(
        mode=mode_label,
        passed=passed,
        status="PASS" if passed else "FAIL_CLOSED",
        verdict="VERIFIED_WITHIN_DECLARED_SCOPE" if passed else "INDETERMINATE",
        repo_root=repo_root.as_posix(),
        artifacts=tuple(artifacts_meta),
        checks_summary=checks_summary,
        violations=tuple(violations),
        record_summary=record_summary,
        self_test_summary=self_test_summary,
    )

    if args.emit_json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False, sort_keys=True))
    else:
        print(_format_human_report(report))

    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
