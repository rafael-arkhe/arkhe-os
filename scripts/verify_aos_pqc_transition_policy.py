#!/usr/bin/env python3
"""Verificador CLI determinístico offline e fail-closed de `AOS-PQC-TRANSITION-POLICY-v0.1`.

Valida em modo fail-closed (100% offline, sem chamadas de rede e sem `assert`,
seguro sob `python3 -O`):
1. Fechamento Draft 2020-12 e metadados `x-aos-contract` do schema
   `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`
   (`additionalProperties: false` em todos os nós de objeto, data de corte
   `2028-01-01`, janela `deprecated` até `2027-12-31`, `IMPLEMENTATION = NOT_AUTHORIZED`,
   `FREEZE = FREEZE_NOT_AUTHORIZED` e substrato `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`).
2. Paridade exata dos perfis criptográficos fechados entre o schema PQC e
   `docs/contracts/AOS-JSON-C14N-1-PROFILE.json` (`ED25519`,
   `HYBRID_ED25519_ML_DSA_65`, `ML_DSA_65`).
3. Integridade normativa e disciplina epistêmica (`AOS-I20` e §2.4) do documento
   `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md`.
4. Validação estrutural e semântica fail-closed de registros `signature_evaluation`:
   - proibição de `sign` com `ED25519` isolado em `evaluated_date >= 2028-01-01`
     (`ED25519_SIGN_DISALLOWED_POST_2028`);
   - restrição de `verify` com `ED25519` isolado pós-corte exclusivamente a
     `usage_mode == "legacy-use"` com `legacy_provenance` válida pré-corte
     (`ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE`,
     `ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID`);
   - rejeição de campos desconhecidos (`UNKNOWN_FIELD_REJECTED`), perfis
     desconhecidos (`UNKNOWN_CRYPTOGRAPHIC_PROFILE`) e datas inválidas
     (`INVALID_CALENDAR_DATE`).
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError

CONTRACT_ID = "AOS-PQC-TRANSITION-POLICY-v0.1"
POLICY_VERSION = "0.1.0-draft"
ENVELOPE_SCHEMA_VERSION = "aos.pqc.transition.policy.v0.1"
VERIFIER_REPORT_SCHEMA_VERSION = "aos.pqc.transition.policy.verifier_report.v0.1"
CANONICAL_SUBSTRATE = "ARKHE-OS / LINUX-KERNEL-SUBSTRATE"
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

DEFAULT_SCHEMA_REL = Path("docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json")
DEFAULT_DOC_REL = Path("docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md")
DEFAULT_C14N_PROFILE_REL = Path("docs/contracts/AOS-JSON-C14N-1-PROFILE.json")

CUTOFF_DATE = "2028-01-01"
ED25519_DEPRECATED_UNTIL = "2027-12-31"

ALLOWED_SIGNATURE_PROFILES: frozenset[str] = frozenset(
    {
        "ED25519",
        "HYBRID_ED25519_ML_DSA_65",
        "ML_DSA_65",
    }
)
ALLOWED_OPERATIONS: frozenset[str] = frozenset({"sign", "verify"})
ALLOWED_USAGE_MODES: frozenset[str] = frozenset({"standard", "legacy-use"})
ALLOWED_VERDICTS: frozenset[str] = frozenset(
    {
        "ALLOW",
        "ALLOW_DEPRECATED_WINDOW",
        "ALLOW_LEGACY_VERIFY_ONLY",
        "REJECT_FAIL_CLOSED",
    }
)

# Códigos de erro e rejeição fechados do contrato e do CLI.
ERR_ED25519_SIGN_DISALLOWED_POST_2028 = "ED25519_SIGN_DISALLOWED_POST_2028"
ERR_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE = "ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE"
ERR_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID = "ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID"
ERR_UNKNOWN_FIELD_REJECTED = "UNKNOWN_FIELD_REJECTED"
ERR_UNKNOWN_CRYPTOGRAPHIC_PROFILE = "UNKNOWN_CRYPTOGRAPHIC_PROFILE"
ERR_SCHEMA_VALIDATION_FAILED = "SCHEMA_VALIDATION_FAILED"
ERR_C14N_PROFILE_PARITY_FAILED = "C14N_PROFILE_PARITY_FAILED"
ERR_NORMATIVE_DOC_VIOLATION = "NORMATIVE_DOC_VIOLATION"
ERR_INVALID_CALENDAR_DATE = "INVALID_CALENDAR_DATE"
ERR_INVALID_VERDICT_TRANSITION = "INVALID_VERDICT_TRANSITION"
ERR_CLI_ARGUMENT_CONFLICT = "CLI_ARGUMENT_CONFLICT"

CANONICAL_REJECTION_CODES: frozenset[str] = frozenset(
    {
        ERR_ED25519_SIGN_DISALLOWED_POST_2028,
        ERR_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE,
        ERR_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID,
        ERR_UNKNOWN_FIELD_REJECTED,
    }
)

ALL_CLI_ERROR_CODES: frozenset[str] = CANONICAL_REJECTION_CODES | frozenset(
    {
        ERR_UNKNOWN_CRYPTOGRAPHIC_PROFILE,
        ERR_SCHEMA_VALIDATION_FAILED,
        ERR_C14N_PROFILE_PARITY_FAILED,
        ERR_NORMATIVE_DOC_VIOLATION,
        ERR_INVALID_CALENDAR_DATE,
        ERR_INVALID_VERDICT_TRANSITION,
        ERR_CLI_ARGUMENT_CONFLICT,
    }
)

EXPECTED_X_AOS_SCALARS: dict[str, str] = {
    "contract_id": CONTRACT_ID,
    "version": POLICY_VERSION,
    "substrate": CANONICAL_SUBSTRATE,
    "epistemic_status": "SPECIFIED_DRAFT",
    "implementation_status": "NOT_AUTHORIZED",
    "freeze_status": "FREEZE_NOT_AUTHORIZED",
    "cutoff_date": CUTOFF_DATE,
    "ed25519_deprecated_until": ED25519_DEPRECATED_UNTIL,
    "ed25519_sign_disallowed_from": CUTOFF_DATE,
    "ed25519_post_cutoff_verify_mode": "legacy-use",
    "ed25519_post_cutoff_verify_requirement": "legacy-provenance",
}

EXPECTED_X_AOS_LISTS: dict[str, tuple[str, ...]] = {
    "target_profiles": ("Ed25519 + ML-DSA-65", "ML-DSA-65"),
    "c14n_target_profile_ids": ("HYBRID_ED25519_ML_DSA_65", "ML_DSA_65"),
    "related_contracts": (
        "AOS-AUTH-001",
        "AOS-EVIDENCE-001",
        "AOS-JSON-C14N-1",
        "ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1",
    ),
}

EXPECTED_EPISTEMIC_LOCKS: dict[str, str] = {
    "epistemic_status": "SPECIFIED_DRAFT",
    "freeze_status": "FREEZE_NOT_AUTHORIZED",
    "gate_g0_baseline": "PRESERVED",
    "implementation_status": "NOT_AUTHORIZED",
}

REQUIRED_DOC_MARKERS: tuple[str, ...] = (
    "AOS-PQC-TRANSITION-POLICY-v0.1",
    "NIST Catalog v0.1.0",
    "SPECIFIED_DRAFT",
    "IMPLEMENTATION = NOT_AUTHORIZED",
    "FREEZE = NOT_AUTHORIZED",
    "FREEZE_NOT_AUTHORIZED",
    "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
    "Ed25519",
    "edwards25519",
    "2027-12-31",
    "2028-01-01",
    "2028-01-01T00:00:00Z",
    "deprecated",
    "disallowed",
    "legacy-use",
    "legacy-provenance",
    "ML-DSA-65",
    "FIPS 204",
    "HYBRID_ED25519_ML_DSA_65",
    "ML_DSA_65",
    "AOS-JSON-C14N-1-PROFILE.json",
    "C14N-T20",
    "AOS-PQC-TRANSITION-POLICY-v0.1.schema.json",
)

REQUIRED_IMPACTED_CONTRACTS: tuple[str, ...] = (
    "AOS-AUTH-001",
    "AOS-EVIDENCE-001",
    "AOS-HOMOLOGATION-PACKAGE-v0.1",
    "ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1",
    "AOS-WSS-ENDPOINT-CONFORMANCE-v0.1",
)

NEGATION_TOKENS: tuple[str, ...] = (
    "proibido",
    "proibida",
    "proibição",
    "vedado",
    "vedada",
    "não ",
    "nunca",
    "jamais",
    "rejeita",
    "rejeitar",
)

ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SHA256_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class PqcPolicyVerifierError(ValueError):
    """Erro fail-closed lançado em violações de leitura, CLI ou estrutura."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class Violation:
    """Violação fail-closed determinística registrada pelo verificador."""

    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


@dataclass(frozen=True)
class VerificationReport:
    """Contrato de saída JSON determinístico emitido pelo verificador offline."""

    mode: str
    passed: bool
    status: str
    schema_path: str
    schema_sha256: str
    violations: tuple[Violation, ...]
    evaluation_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "contract_id": CONTRACT_ID,
            "cutoff_date": CUTOFF_DATE,
            "epistemic_locks": dict(EXPECTED_EPISTEMIC_LOCKS),
            "mode": self.mode,
            "passed": self.passed,
            "schema_path": self.schema_path,
            "schema_sha256": self.schema_sha256,
            "schema_version": VERIFIER_REPORT_SCHEMA_VERSION,
            "status": self.status,
            "substrate": CANONICAL_SUBSTRATE,
            "violations": [v.to_dict() for v in self.violations],
        }
        if self.evaluation_summary is not None:
            payload["evaluation_summary"] = self.evaluation_summary
        if self.self_test_summary is not None:
            payload["self_test_summary"] = self.self_test_summary
        return payload


def _dedupe_and_sort_violations(violations: Sequence[Violation]) -> tuple[Violation, ...]:
    unique = {(v.code, v.message): v for v in violations}
    return tuple(unique[key] for key in sorted(unique))


def _is_valid_iso_calendar_date(value: Any) -> bool:
    if not isinstance(value, str) or not ISO_DATE_RE.fullmatch(value):
        return False
    try:
        dt.date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _reject_non_finite_constant(token: str) -> Any:
    raise PqcPolicyVerifierError(
        ERR_SCHEMA_VALIDATION_FAILED,
        f"constante numérica não finita proibida em JSON: {token!r}",
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise PqcPolicyVerifierError(
                ERR_SCHEMA_VALIDATION_FAILED,
                f"chave JSON duplicada detectada (fail-closed): {key!r}",
            )
        out[key] = value
    return out


def loads_strict_json(raw: str) -> Any:
    """Decodifica JSON estrito rejeitando chaves duplicadas e NaN/Infinity/-Infinity."""
    try:
        return json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
        )
    except json.JSONDecodeError as exc:
        raise PqcPolicyVerifierError(
            ERR_SCHEMA_VALIDATION_FAILED,
            f"JSON inválido: {exc}",
        ) from exc


def load_strict_json_file(path: Path) -> tuple[dict[str, Any], str]:
    """Lê arquivo JSON como objeto estrito sem BOM e retorna `(objeto, sha256:<hex>)`."""
    if not path.is_file():
        raise PqcPolicyVerifierError(
            ERR_SCHEMA_VALIDATION_FAILED,
            f"arquivo JSON obrigatório ausente: {path.as_posix()}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise PqcPolicyVerifierError(
            ERR_SCHEMA_VALIDATION_FAILED,
            f"falha ao ler arquivo {path.as_posix()}: {exc}",
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise PqcPolicyVerifierError(
            ERR_SCHEMA_VALIDATION_FAILED,
            f"UTF-8 BOM proibido em {path.as_posix()}",
        )

    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PqcPolicyVerifierError(
            ERR_SCHEMA_VALIDATION_FAILED,
            f"UTF-8 inválido em {path.as_posix()}: {exc}",
        ) from exc

    if not raw_text.strip():
        raise PqcPolicyVerifierError(
            ERR_SCHEMA_VALIDATION_FAILED,
            f"arquivo JSON vazio em {path.as_posix()}",
        )

    parsed = loads_strict_json(raw_text)
    if not isinstance(parsed, dict):
        raise PqcPolicyVerifierError(
            ERR_SCHEMA_VALIDATION_FAILED,
            f"raiz JSON deve ser objeto em {path.as_posix()}",
        )
    return parsed, digest


def load_utf8_text_file(path: Path) -> str:
    """Lê arquivo de texto UTF-8 sem BOM em modo fail-closed."""
    if not path.is_file():
        raise PqcPolicyVerifierError(
            ERR_NORMATIVE_DOC_VIOLATION,
            f"documento normativo obrigatório ausente: {path.as_posix()}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise PqcPolicyVerifierError(
            ERR_NORMATIVE_DOC_VIOLATION,
            f"falha ao ler documento normativo {path.as_posix()}: {exc}",
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise PqcPolicyVerifierError(
            ERR_NORMATIVE_DOC_VIOLATION,
            f"UTF-8 BOM proibido no documento normativo {path.as_posix()}",
        )

    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PqcPolicyVerifierError(
            ERR_NORMATIVE_DOC_VIOLATION,
            f"UTF-8 inválido no documento normativo {path.as_posix()}: {exc}",
        ) from exc


def _is_conditional_subschema_pointer(pointer: str) -> bool:
    segments = [seg for seg in pointer.split("/") if seg]
    return any(seg in {"if", "then", "else"} for seg in segments)


def _check_all_object_nodes_closed(
    node: Any,
    pointer: str,
    violations: list[Violation],
) -> None:
    if isinstance(node, dict):
        if (node.get("type") == "object" or "properties" in node) and not (
            _is_conditional_subschema_pointer(pointer)
        ):
            if node.get("additionalProperties") is not False:
                violations.append(
                    Violation(
                        ERR_SCHEMA_VALIDATION_FAILED,
                        f"nó de objeto sem additionalProperties=false em {pointer or '/'}",
                    )
                )
        for key, value in node.items():
            if key == "x-aos-contract":
                continue
            _check_all_object_nodes_closed(value, f"{pointer}/{key}", violations)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_all_object_nodes_closed(item, f"{pointer}/{idx}", violations)


def validate_schema_contract(schema: dict[str, Any]) -> list[Violation]:
    """Valida fechamento Draft 2020-12 e travas normativas em `x-aos-contract`."""
    violations: list[Violation] = []

    if schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            Violation(
                ERR_SCHEMA_VALIDATION_FAILED,
                f"$schema deve ser {JSON_SCHEMA_DRAFT_2020_12!r}, obtido {schema.get('$schema')!r}",
            )
        )

    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        violations.append(
            Violation(
                ERR_SCHEMA_VALIDATION_FAILED,
                f"schema Draft 2020-12 inválido: {exc.message}",
            )
        )

    _check_all_object_nodes_closed(schema, "", violations)

    meta = schema.get("x-aos-contract")
    if not isinstance(meta, dict):
        violations.append(
            Violation(
                ERR_SCHEMA_VALIDATION_FAILED,
                "metadado obrigatório x-aos-contract ausente ou não objeto no schema",
            )
        )
        return violations

    for key, expected in EXPECTED_X_AOS_SCALARS.items():
        actual = meta.get(key)
        if actual != expected:
            violations.append(
                Violation(
                    ERR_SCHEMA_VALIDATION_FAILED,
                    f"x-aos-contract.{key} divergente: esperado {expected!r}, obtido {actual!r}",
                )
            )

    for key, expected_tuple in EXPECTED_X_AOS_LISTS.items():
        actual = meta.get(key)
        if not isinstance(actual, list) or tuple(actual) != expected_tuple:
            violations.append(
                Violation(
                    ERR_SCHEMA_VALIDATION_FAILED,
                    f"x-aos-contract.{key} divergente: esperado {list(expected_tuple)!r}, "
                    f"obtido {actual!r}",
                )
            )

    return violations


def validate_c14n_profile_parity(
    schema: dict[str, Any],
    c14n_profile: dict[str, Any],
) -> list[Violation]:
    """Valida paridade exata de perfis criptográficos com `AOS-JSON-C14N-1-PROFILE.json`."""
    violations: list[Violation] = []

    sig_profiles = c14n_profile.get("signature_profiles")
    c14n_closed_enum = sig_profiles.get("closed_enum") if isinstance(sig_profiles, dict) else None
    if not isinstance(c14n_closed_enum, list) or not all(
        isinstance(item, str) for item in c14n_closed_enum
    ):
        violations.append(
            Violation(
                ERR_C14N_PROFILE_PARITY_FAILED,
                "signature_profiles.closed_enum ausente ou inválido em AOS-JSON-C14N-1-PROFILE.json",
            )
        )
        return violations

    policy_enum = (
        schema.get("properties", {})
        .get("signature_evaluation", {})
        .get("properties", {})
        .get("signature_profile", {})
        .get("enum")
    )
    if not isinstance(policy_enum, list) or not all(isinstance(item, str) for item in policy_enum):
        violations.append(
            Violation(
                ERR_C14N_PROFILE_PARITY_FAILED,
                "signature_evaluation.signature_profile.enum ausente ou inválido no schema PQC",
            )
        )
        return violations

    c14n_set = set(c14n_closed_enum)
    policy_set = set(policy_enum)
    if policy_set != c14n_set or policy_set != set(ALLOWED_SIGNATURE_PROFILES):
        violations.append(
            Violation(
                ERR_C14N_PROFILE_PARITY_FAILED,
                f"divergência de perfis criptográficos: schema={sorted(policy_set)!r}, "
                f"c14n={sorted(c14n_set)!r}, canônico={sorted(ALLOWED_SIGNATURE_PROFILES)!r}",
            )
        )

    return violations


def validate_normative_doc(content: str) -> list[Violation]:
    """Valida marcadores obrigatórios, contratos impactados e travas §2.4 / AOS-I20."""
    violations: list[Violation] = []

    for marker in REQUIRED_DOC_MARKERS:
        if marker not in content:
            violations.append(
                Violation(
                    ERR_NORMATIVE_DOC_VIOLATION,
                    f"marcador normativo obrigatório ausente em {CONTRACT_ID}: {marker!r}",
                )
            )

    for contract in REQUIRED_IMPACTED_CONTRACTS:
        if contract not in content:
            violations.append(
                Violation(
                    ERR_NORMATIVE_DOC_VIOLATION,
                    f"mapeamento de impacto aditivo ausente para {contract!r}",
                )
            )

    for idx, line in enumerate(content.splitlines(), start=1):
        lower = line.lower()
        has_negation = any(token in lower for token in NEGATION_TOKENS)

        if ("kernel arkhe" in lower or "arkhe kernel" in lower) and not has_negation:
            violations.append(
                Violation(
                    ERR_NORMATIVE_DOC_VIOLATION,
                    f"violação §2.4 na linha {idx}: denominação proibida sem negação explícita",
                )
            )

        claims_promoted = (
            "VERIFIED_IN_SCOPE" in line
            or "IMPLEMENTATION_AUTHORIZED" in line
            or "FREEZE_AUTHORIZED" in line
        )
        if claims_promoted and not has_negation:
            violations.append(
                Violation(
                    ERR_NORMATIVE_DOC_VIOLATION,
                    f"violação AOS-I20 na linha {idx}: promoção epistêmica forjada detectada",
                )
            )

    return violations


def _format_validation_error_path(err: ValidationError) -> str:
    if not err.path:
        return "/"
    return "/" + "/".join(str(part) for part in err.path)


def verify_policy_evaluation(
    schema: dict[str, Any],
    payload: Any,
    *,
    schema_path: str,
    schema_sha256: str,
) -> VerificationReport:
    """Valida um payload de avaliação `AOS-PQC-TRANSITION-POLICY-v0.1` em modo fail-closed."""
    violations: list[Violation] = []

    if not isinstance(payload, dict):
        violations.append(
            Violation(
                ERR_SCHEMA_VALIDATION_FAILED,
                "payload de avaliação PQC deve ser um objeto JSON",
            )
        )
        return VerificationReport(
            mode="evaluation",
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            schema_path=schema_path,
            schema_sha256=schema_sha256,
            violations=_dedupe_and_sort_violations(violations),
        )

    validator = Draft202012Validator(schema)
    for err in validator.iter_errors(payload):
        ptr = _format_validation_error_path(err)
        if err.validator == "additionalProperties":
            code = ERR_UNKNOWN_FIELD_REJECTED
        elif err.validator == "enum" and list(err.path) == [
            "signature_evaluation",
            "signature_profile",
        ]:
            code = ERR_UNKNOWN_CRYPTOGRAPHIC_PROFILE
        else:
            code = ERR_SCHEMA_VALIDATION_FAILED
        violations.append(Violation(code, f"schema ({ptr}): {err.message}"))

    eval_obj = payload.get("signature_evaluation")
    evaluation_summary: dict[str, Any] | None = None
    if isinstance(eval_obj, dict):
        operation = eval_obj.get("operation")
        profile = eval_obj.get("signature_profile")
        evaluated_date = eval_obj.get("evaluated_date")
        usage_mode = eval_obj.get("usage_mode")
        verdict = eval_obj.get("verdict")
        rejection_code = eval_obj.get("rejection_code")
        legacy_provenance = eval_obj.get("legacy_provenance")

        evaluation_summary = {
            "evaluated_date": evaluated_date,
            "operation": operation,
            "rejection_code": rejection_code,
            "signature_profile": profile,
            "usage_mode": usage_mode,
            "verdict": verdict,
        }

        if not isinstance(profile, str) or profile not in ALLOWED_SIGNATURE_PROFILES:
            violations.append(
                Violation(
                    ERR_UNKNOWN_CRYPTOGRAPHIC_PROFILE,
                    f"perfil criptográfico desconhecido ou fora do enum fechado: {profile!r}",
                )
            )

        if not _is_valid_iso_calendar_date(evaluated_date):
            violations.append(
                Violation(
                    ERR_INVALID_CALENDAR_DATE,
                    f"evaluated_date inválida (exige data calendário UTC YYYY-MM-DD): {evaluated_date!r}",
                )
            )
            is_post_cutoff = None
        else:
            is_post_cutoff = evaluated_date >= CUTOFF_DATE

        if isinstance(legacy_provenance, dict):
            origin_date = legacy_provenance.get("origin_signed_date")
            if not _is_valid_iso_calendar_date(origin_date):
                violations.append(
                    Violation(
                        ERR_INVALID_CALENDAR_DATE,
                        f"legacy_provenance.origin_signed_date inválida: {origin_date!r}",
                    )
                )

        if profile == "ED25519" and is_post_cutoff is not None:
            if operation == "sign":
                if is_post_cutoff:
                    if (
                        verdict != "REJECT_FAIL_CLOSED"
                        or rejection_code != ERR_ED25519_SIGN_DISALLOWED_POST_2028
                    ):
                        violations.append(
                            Violation(
                                ERR_ED25519_SIGN_DISALLOWED_POST_2028,
                                f"assinatura Ed25519 isolada em {evaluated_date} (>= {CUTOFF_DATE}) "
                                "é proibida e exige verdict='REJECT_FAIL_CLOSED' com "
                                f"rejection_code='{ERR_ED25519_SIGN_DISALLOWED_POST_2028}'",
                            )
                        )
                elif verdict not in {"ALLOW_DEPRECATED_WINDOW", "REJECT_FAIL_CLOSED"}:
                    violations.append(
                        Violation(
                            ERR_INVALID_VERDICT_TRANSITION,
                            f"sign Ed25519 em janela deprecated (<= {ED25519_DEPRECATED_UNTIL}) "
                            "exige verdict='ALLOW_DEPRECATED_WINDOW' ou 'REJECT_FAIL_CLOSED'",
                        )
                    )
            elif operation == "verify":
                if is_post_cutoff:
                    if usage_mode == "legacy-use" and isinstance(legacy_provenance, dict):
                        origin_date = legacy_provenance.get("origin_signed_date")
                        if _is_valid_iso_calendar_date(origin_date):
                            if origin_date >= CUTOFF_DATE:
                                if (
                                    verdict != "REJECT_FAIL_CLOSED"
                                    or rejection_code
                                    != ERR_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID
                                ):
                                    violations.append(
                                        Violation(
                                            ERR_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID,
                                            f"legacy_provenance com origin_signed_date={origin_date} "
                                            f"(>= {CUTOFF_DATE}) é inválida e exige "
                                            "verdict='REJECT_FAIL_CLOSED' com "
                                            f"rejection_code='{ERR_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID}'",
                                        )
                                    )
                            elif verdict not in {
                                "ALLOW_LEGACY_VERIFY_ONLY",
                                "REJECT_FAIL_CLOSED",
                            }:
                                violations.append(
                                    Violation(
                                        ERR_INVALID_VERDICT_TRANSITION,
                                        "verify Ed25519 pós-corte com legacy-provenance válida "
                                        "exige verdict='ALLOW_LEGACY_VERIFY_ONLY' ou "
                                        "'REJECT_FAIL_CLOSED'",
                                    )
                                )
                    else:
                        if (
                            verdict != "REJECT_FAIL_CLOSED"
                            or rejection_code != ERR_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE
                        ):
                            violations.append(
                                Violation(
                                    ERR_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE,
                                    f"verify Ed25519 em {evaluated_date} (>= {CUTOFF_DATE}) "
                                    "exige usage_mode='legacy-use' e legacy_provenance pré-corte",
                                )
                            )
                elif verdict == "ALLOW":
                    violations.append(
                        Violation(
                            ERR_INVALID_VERDICT_TRANSITION,
                            f"verify Ed25519 em janela deprecated (<= {ED25519_DEPRECATED_UNTIL}) "
                            "não pode usar verdict='ALLOW' irrestrito",
                        )
                    )

    sorted_violations = _dedupe_and_sort_violations(violations)
    passed = len(sorted_violations) == 0
    return VerificationReport(
        mode="evaluation",
        passed=passed,
        status="VERIFIED_EVALUATION" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=schema_path,
        schema_sha256=schema_sha256,
        violations=sorted_violations,
        evaluation_summary=evaluation_summary,
    )


def verify_schema_and_normative_artifacts(
    schema_path: Path,
    doc_path: Path,
    c14n_profile_path: Path,
) -> VerificationReport:
    """Valida schema fechado, paridade C14N e documento normativo em modo fail-closed."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    c14n_profile, _ = load_strict_json_file(c14n_profile_path)
    doc_content = load_utf8_text_file(doc_path)

    violations: list[Violation] = []
    violations.extend(validate_schema_contract(schema))
    violations.extend(validate_c14n_profile_parity(schema, c14n_profile))
    violations.extend(validate_normative_doc(doc_content))

    sorted_violations = _dedupe_and_sort_violations(violations)
    passed = len(sorted_violations) == 0
    return VerificationReport(
        mode="schema_only",
        passed=passed,
        status="VERIFIED_SCHEMA" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
        violations=sorted_violations,
    )


def verify_evaluation_file(
    evaluation_path: Path,
    schema_path: Path,
    doc_path: Path,
    c14n_profile_path: Path,
) -> VerificationReport:
    """Valida schema, paridade C14N, documento normativo e arquivo JSON de avaliação."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    c14n_profile, _ = load_strict_json_file(c14n_profile_path)
    doc_content = load_utf8_text_file(doc_path)

    baseline_violations: list[Violation] = []
    baseline_violations.extend(validate_schema_contract(schema))
    baseline_violations.extend(validate_c14n_profile_parity(schema, c14n_profile))
    baseline_violations.extend(validate_normative_doc(doc_content))
    if baseline_violations:
        return VerificationReport(
            mode="evaluation",
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            schema_path=schema_path.as_posix(),
            schema_sha256=schema_sha256,
            violations=_dedupe_and_sort_violations(baseline_violations),
        )

    payload, _ = load_strict_json_file(evaluation_path)
    return verify_policy_evaluation(
        schema,
        payload,
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
    )


def build_self_test_fixture(
    *,
    operation: str,
    signature_profile: str,
    evaluated_date: str,
    usage_mode: str,
    legacy_provenance: dict[str, Any] | None,
    verdict: str,
    rejection_code: str | None,
) -> dict[str, Any]:
    """Constrói fixture canônica fechada para o autoteste offline fail-closed."""
    return {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "contract_id": CONTRACT_ID,
        "substrate": CANONICAL_SUBSTRATE,
        "transition_policy": {
            "cutoff_date": CUTOFF_DATE,
            "ed25519_deprecation_window": {
                "algorithm": "Ed25519",
                "status": "deprecated",
                "deprecated_until": ED25519_DEPRECATED_UNTIL,
                "sign_allowed_until": ED25519_DEPRECATED_UNTIL,
            },
            "post_cutoff_policy": {
                "effective_from": CUTOFF_DATE,
                "ed25519_sign_status": "disallowed",
                "ed25519_verify_mode": "legacy-use",
                "ed25519_verify_requires": "legacy-provenance",
                "isolated_ed25519_post_cutoff_action": "REJECT_FAIL_CLOSED",
            },
            "target_profiles": {
                "hybrid": {
                    "label": "Ed25519 + ML-DSA-65",
                    "c14n_profile_id": "HYBRID_ED25519_ML_DSA_65",
                    "acceptance_policy": "BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED",
                },
                "pqc_only": {
                    "label": "ML-DSA-65",
                    "c14n_profile_id": "ML_DSA_65",
                    "standard": "FIPS 204",
                },
            },
        },
        "signature_evaluation": {
            "operation": operation,
            "signature_profile": signature_profile,
            "evaluated_date": evaluated_date,
            "usage_mode": usage_mode,
            "legacy_provenance": legacy_provenance,
            "verdict": verdict,
            "rejection_code": rejection_code,
        },
        "policy_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    }


def _make_evaluation_self_test_cases() -> tuple[
    tuple[str, bool, str | None, Callable[[], dict[str, Any]]],
    ...,
]:
    valid_legacy_prov: dict[str, Any] = {
        "provenance_id": "legacy-receipt-2027-12-31-0001",
        "origin_signed_date": "2027-12-31",
        "artifact_digest": "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    }
    forged_post_cutoff_prov: dict[str, Any] = {
        "provenance_id": "forged-post-cutoff-2028-01-01",
        "origin_signed_date": "2028-01-01",
        "artifact_digest": "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    }

    def _positive_ed25519_sign_pre_cutoff() -> dict[str, Any]:
        return build_self_test_fixture(
            operation="sign",
            signature_profile="ED25519",
            evaluated_date="2027-12-31",
            usage_mode="standard",
            legacy_provenance=None,
            verdict="ALLOW_DEPRECATED_WINDOW",
            rejection_code=None,
        )

    def _positive_ed25519_verify_pre_cutoff() -> dict[str, Any]:
        return build_self_test_fixture(
            operation="verify",
            signature_profile="ED25519",
            evaluated_date="2027-12-31",
            usage_mode="standard",
            legacy_provenance=None,
            verdict="ALLOW_DEPRECATED_WINDOW",
            rejection_code=None,
        )

    def _positive_ed25519_sign_post_cutoff_rejected() -> dict[str, Any]:
        return build_self_test_fixture(
            operation="sign",
            signature_profile="ED25519",
            evaluated_date="2028-01-01",
            usage_mode="standard",
            legacy_provenance=None,
            verdict="REJECT_FAIL_CLOSED",
            rejection_code=ERR_ED25519_SIGN_DISALLOWED_POST_2028,
        )

    def _positive_ed25519_verify_post_cutoff_legacy() -> dict[str, Any]:
        return build_self_test_fixture(
            operation="verify",
            signature_profile="ED25519",
            evaluated_date="2028-01-01",
            usage_mode="legacy-use",
            legacy_provenance=copy.deepcopy(valid_legacy_prov),
            verdict="ALLOW_LEGACY_VERIFY_ONLY",
            rejection_code=None,
        )

    def _positive_hybrid_sign_post_cutoff() -> dict[str, Any]:
        return build_self_test_fixture(
            operation="sign",
            signature_profile="HYBRID_ED25519_ML_DSA_65",
            evaluated_date="2028-01-01",
            usage_mode="standard",
            legacy_provenance=None,
            verdict="ALLOW",
            rejection_code=None,
        )

    def _positive_ml_dsa_65_sign_post_cutoff() -> dict[str, Any]:
        return build_self_test_fixture(
            operation="sign",
            signature_profile="ML_DSA_65",
            evaluated_date="2028-01-01",
            usage_mode="standard",
            legacy_provenance=None,
            verdict="ALLOW",
            rejection_code=None,
        )

    def _positive_ml_dsa_65_verify_post_cutoff() -> dict[str, Any]:
        return build_self_test_fixture(
            operation="verify",
            signature_profile="ML_DSA_65",
            evaluated_date="2028-06-15",
            usage_mode="standard",
            legacy_provenance=None,
            verdict="ALLOW",
            rejection_code=None,
        )

    def _negative_unknown_root_field() -> dict[str, Any]:
        payload = _positive_hybrid_sign_post_cutoff()
        payload["unexpected_root_field"] = True
        return payload

    def _negative_unknown_policy_field() -> dict[str, Any]:
        payload = _positive_hybrid_sign_post_cutoff()
        payload["transition_policy"]["grace_period_bypass"] = True
        return payload

    def _negative_unknown_eval_field() -> dict[str, Any]:
        payload = _positive_hybrid_sign_post_cutoff()
        payload["signature_evaluation"]["allow_legacy_sign"] = True
        return payload

    def _negative_unknown_provenance_field() -> dict[str, Any]:
        payload = _positive_ed25519_verify_post_cutoff_legacy()
        payload["signature_evaluation"]["legacy_provenance"]["unverified_override"] = True
        return payload

    def _negative_ed25519_sign_post_cutoff_allow_deprecated() -> dict[str, Any]:
        return build_self_test_fixture(
            operation="sign",
            signature_profile="ED25519",
            evaluated_date="2028-01-01",
            usage_mode="standard",
            legacy_provenance=None,
            verdict="ALLOW_DEPRECATED_WINDOW",
            rejection_code=None,
        )

    def _negative_ed25519_sign_post_cutoff_allow() -> dict[str, Any]:
        return build_self_test_fixture(
            operation="sign",
            signature_profile="ED25519",
            evaluated_date="2028-06-15",
            usage_mode="standard",
            legacy_provenance=None,
            verdict="ALLOW",
            rejection_code=None,
        )

    def _negative_ed25519_verify_post_cutoff_standard() -> dict[str, Any]:
        return build_self_test_fixture(
            operation="verify",
            signature_profile="ED25519",
            evaluated_date="2028-01-01",
            usage_mode="standard",
            legacy_provenance=None,
            verdict="ALLOW",
            rejection_code=None,
        )

    def _negative_ed25519_verify_post_cutoff_null_prov() -> dict[str, Any]:
        return build_self_test_fixture(
            operation="verify",
            signature_profile="ED25519",
            evaluated_date="2028-01-01",
            usage_mode="legacy-use",
            legacy_provenance=None,
            verdict="ALLOW_LEGACY_VERIFY_ONLY",
            rejection_code=None,
        )

    def _negative_ed25519_verify_forged_post_cutoff_prov() -> dict[str, Any]:
        return build_self_test_fixture(
            operation="verify",
            signature_profile="ED25519",
            evaluated_date="2028-02-01",
            usage_mode="legacy-use",
            legacy_provenance=copy.deepcopy(forged_post_cutoff_prov),
            verdict="ALLOW_LEGACY_VERIFY_ONLY",
            rejection_code=None,
        )

    def _negative_ed25519_verify_pre_cutoff_allow() -> dict[str, Any]:
        return build_self_test_fixture(
            operation="verify",
            signature_profile="ED25519",
            evaluated_date="2027-12-31",
            usage_mode="standard",
            legacy_provenance=None,
            verdict="ALLOW",
            rejection_code=None,
        )

    def _negative_unknown_crypto_profile() -> dict[str, Any]:
        return build_self_test_fixture(
            operation="sign",
            signature_profile="RSA_2048",
            evaluated_date="2028-01-01",
            usage_mode="standard",
            legacy_provenance=None,
            verdict="ALLOW",
            rejection_code=None,
        )

    def _negative_invalid_calendar_date() -> dict[str, Any]:
        return build_self_test_fixture(
            operation="sign",
            signature_profile="ML_DSA_65",
            evaluated_date="2028-02-30",
            usage_mode="standard",
            legacy_provenance=None,
            verdict="ALLOW",
            rejection_code=None,
        )

    def _negative_tampered_cutoff_date() -> dict[str, Any]:
        payload = _positive_hybrid_sign_post_cutoff()
        payload["transition_policy"]["cutoff_date"] = "2029-01-01"
        return payload

    def _negative_silent_reject_without_code() -> dict[str, Any]:
        return build_self_test_fixture(
            operation="sign",
            signature_profile="ED25519",
            evaluated_date="2028-01-01",
            usage_mode="standard",
            legacy_provenance=None,
            verdict="REJECT_FAIL_CLOSED",
            rejection_code=None,
        )

    return (
        (
            "positive_ed25519_sign_pre_cutoff_2027_12_31",
            True,
            None,
            _positive_ed25519_sign_pre_cutoff,
        ),
        (
            "positive_ed25519_verify_pre_cutoff_2027_12_31",
            True,
            None,
            _positive_ed25519_verify_pre_cutoff,
        ),
        (
            "positive_ed25519_sign_post_cutoff_explicit_reject",
            True,
            None,
            _positive_ed25519_sign_post_cutoff_rejected,
        ),
        (
            "positive_ed25519_verify_post_cutoff_legacy_provenance",
            True,
            None,
            _positive_ed25519_verify_post_cutoff_legacy,
        ),
        (
            "positive_hybrid_sign_post_cutoff_2028_01_01",
            True,
            None,
            _positive_hybrid_sign_post_cutoff,
        ),
        (
            "positive_ml_dsa_65_sign_post_cutoff_2028_01_01",
            True,
            None,
            _positive_ml_dsa_65_sign_post_cutoff,
        ),
        (
            "positive_ml_dsa_65_verify_post_cutoff_2028_06_15",
            True,
            None,
            _positive_ml_dsa_65_verify_post_cutoff,
        ),
        (
            "negative_unknown_root_field",
            False,
            ERR_UNKNOWN_FIELD_REJECTED,
            _negative_unknown_root_field,
        ),
        (
            "negative_unknown_transition_policy_field",
            False,
            ERR_UNKNOWN_FIELD_REJECTED,
            _negative_unknown_policy_field,
        ),
        (
            "negative_unknown_signature_evaluation_field",
            False,
            ERR_UNKNOWN_FIELD_REJECTED,
            _negative_unknown_eval_field,
        ),
        (
            "negative_unknown_legacy_provenance_field",
            False,
            ERR_UNKNOWN_FIELD_REJECTED,
            _negative_unknown_provenance_field,
        ),
        (
            "negative_ed25519_sign_2028_01_01_allow_deprecated",
            False,
            ERR_ED25519_SIGN_DISALLOWED_POST_2028,
            _negative_ed25519_sign_post_cutoff_allow_deprecated,
        ),
        (
            "negative_ed25519_sign_2028_06_15_allow",
            False,
            ERR_ED25519_SIGN_DISALLOWED_POST_2028,
            _negative_ed25519_sign_post_cutoff_allow,
        ),
        (
            "negative_ed25519_verify_2028_01_01_standard_mode",
            False,
            ERR_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE,
            _negative_ed25519_verify_post_cutoff_standard,
        ),
        (
            "negative_ed25519_verify_2028_01_01_null_provenance",
            False,
            ERR_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE,
            _negative_ed25519_verify_post_cutoff_null_prov,
        ),
        (
            "negative_ed25519_verify_forged_post_cutoff_provenance",
            False,
            ERR_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID,
            _negative_ed25519_verify_forged_post_cutoff_prov,
        ),
        (
            "negative_ed25519_verify_pre_cutoff_unrestricted_allow",
            False,
            ERR_INVALID_VERDICT_TRANSITION,
            _negative_ed25519_verify_pre_cutoff_allow,
        ),
        (
            "negative_unknown_cryptographic_profile",
            False,
            ERR_UNKNOWN_CRYPTOGRAPHIC_PROFILE,
            _negative_unknown_crypto_profile,
        ),
        (
            "negative_invalid_calendar_date_2028_02_30",
            False,
            ERR_INVALID_CALENDAR_DATE,
            _negative_invalid_calendar_date,
        ),
        (
            "negative_tampered_cutoff_date_2029_01_01",
            False,
            ERR_SCHEMA_VALIDATION_FAILED,
            _negative_tampered_cutoff_date,
        ),
        (
            "negative_silent_reject_without_rejection_code",
            False,
            ERR_SCHEMA_VALIDATION_FAILED,
            _negative_silent_reject_without_code,
        ),
    )


def run_self_test(
    schema_path: Path,
    doc_path: Path,
    c14n_profile_path: Path,
) -> VerificationReport:
    """Executa autoteste determinístico offline e fail-closed sem uso de `assert`."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    c14n_profile, _ = load_strict_json_file(c14n_profile_path)
    doc_content = load_utf8_text_file(doc_path)

    violations: list[Violation] = []
    violations.extend(validate_schema_contract(schema))
    violations.extend(validate_c14n_profile_parity(schema, c14n_profile))
    violations.extend(validate_normative_doc(doc_content))

    if violations:
        sorted_violations = _dedupe_and_sort_violations(violations)
        return VerificationReport(
            mode="self_test",
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            schema_path=schema_path.as_posix(),
            schema_sha256=schema_sha256,
            violations=sorted_violations,
            self_test_summary={
                "cases": [],
                "cases_failed": 0,
                "cases_passed": 0,
                "cases_total": 0,
                "schema_verified": False,
            },
        )

    case_records: list[dict[str, Any]] = []
    cases_passed = 0
    cases_failed = 0

    def _record_case(
        case_id: str,
        expect_pass: bool,
        expected_code: str | None,
        observed_violations: Sequence[Violation],
    ) -> None:
        nonlocal cases_passed, cases_failed
        observed_codes = sorted({v.code for v in observed_violations})
        if expect_pass:
            case_ok = len(observed_codes) == 0
        else:
            case_ok = (len(observed_codes) > 0) and (
                expected_code is None or expected_code in observed_codes
            )

        if case_ok:
            cases_passed += 1
        else:
            cases_failed += 1
            violations.append(
                Violation(
                    expected_code or ERR_SCHEMA_VALIDATION_FAILED,
                    f"falha no autoteste {case_id!r}: esperado passed={expect_pass} "
                    f"e código={expected_code!r}, obtido códigos={observed_codes}",
                )
            )

        case_records.append(
            {
                "case_id": case_id,
                "expected_code": expected_code,
                "expected_pass": expect_pass,
                "observed_codes": observed_codes,
                "passed": case_ok,
            }
        )

    # 1. Matriz de avaliações positivas e negativas contra o schema fechado.
    for case_id, expect_pass, expected_code, builder in _make_evaluation_self_test_cases():
        case_report = verify_policy_evaluation(
            schema,
            builder(),
            schema_path=schema_path.as_posix(),
            schema_sha256=schema_sha256,
        )
        _record_case(case_id, expect_pass, expected_code, case_report.violations)

    # 2. Casos negativos sobre integridade do documento normativo, schema e paridade C14N.
    doc_missing_cutoff = doc_content.replace("2028-01-01", "2099-01-01")
    _record_case(
        "negative_doc_missing_cutoff_2028_01_01",
        False,
        ERR_NORMATIVE_DOC_VIOLATION,
        validate_normative_doc(doc_missing_cutoff),
    )

    doc_forged_freeze = f"{doc_content}\n| Freeze | `FREEZE_AUTHORIZED` |\n"
    _record_case(
        "negative_doc_forged_freeze_authorized",
        False,
        ERR_NORMATIVE_DOC_VIOLATION,
        validate_normative_doc(doc_forged_freeze),
    )

    doc_forbidden_substrate_term = f"{doc_content}\nO Kernel Arkhe executa diretamente.\n"
    _record_case(
        "negative_doc_forbidden_kernel_arkhe_term",
        False,
        ERR_NORMATIVE_DOC_VIOLATION,
        validate_normative_doc(doc_forbidden_substrate_term),
    )

    schema_open_object = copy.deepcopy(schema)
    schema_open_object["additionalProperties"] = True
    _record_case(
        "negative_schema_open_additional_properties",
        False,
        ERR_SCHEMA_VALIDATION_FAILED,
        validate_schema_contract(schema_open_object),
    )

    c14n_divergent = copy.deepcopy(c14n_profile)
    c14n_divergent["signature_profiles"]["closed_enum"] = ["ED25519", "ML_DSA_65"]
    _record_case(
        "negative_c14n_profile_parity_divergence",
        False,
        ERR_C14N_PROFILE_PARITY_FAILED,
        validate_c14n_profile_parity(schema, c14n_divergent),
    )

    sorted_violations = _dedupe_and_sort_violations(violations)
    passed = len(sorted_violations) == 0 and cases_failed == 0
    return VerificationReport(
        mode="self_test",
        passed=passed,
        status="VERIFIED_SELF_TEST" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
        violations=sorted_violations,
        self_test_summary={
            "cases": case_records,
            "cases_failed": cases_failed,
            "cases_passed": cases_passed,
            "cases_total": len(case_records),
            "schema_verified": True,
        },
    )


def format_report_json(report: VerificationReport) -> str:
    """Serializa o relatório em JSON determinístico (chaves ordenadas)."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI offline fail-closed da política normativa "
            "AOS-PQC-TRANSITION-POLICY-v0.1 (compatível com python3 -O)."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Raiz do repositório arkhe-os.",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=None,
        help="Caminho opcional para AOS-PQC-TRANSITION-POLICY-v0.1.schema.json.",
    )
    parser.add_argument(
        "--doc",
        type=Path,
        default=None,
        help="Caminho opcional para AOS-PQC-TRANSITION-POLICY-v0.1.md.",
    )
    parser.add_argument(
        "--c14n-profile",
        type=Path,
        default=None,
        help="Caminho opcional para AOS-JSON-C14N-1-PROFILE.json.",
    )
    parser.add_argument(
        "--check-schema",
        action="store_true",
        help="Valida o schema fechado Draft 2020-12, paridade C14N e documento normativo.",
    )
    parser.add_argument(
        "--evaluation",
        type=Path,
        default=None,
        help="Caminho para arquivo JSON de avaliação signature_evaluation a validar.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa autoteste determinístico offline (fail-closed) sobre o schema "
            "fechado, paridade C14N, documento normativo e matriz positiva/negativa."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite saída determinística em JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    schema_path = args.schema if args.schema is not None else (args.repo_root / DEFAULT_SCHEMA_REL)
    doc_path = args.doc if args.doc is not None else (args.repo_root / DEFAULT_DOC_REL)
    c14n_profile_path = (
        args.c14n_profile
        if args.c14n_profile is not None
        else (args.repo_root / DEFAULT_C14N_PROFILE_REL)
    )
    if args.self_test:
        mode = "self_test"
    elif args.evaluation is not None and not args.check_schema:
        mode = "evaluation"
    else:
        mode = "schema_only"

    try:
        if args.self_test:
            if args.evaluation is not None or args.check_schema:
                raise PqcPolicyVerifierError(
                    ERR_CLI_ARGUMENT_CONFLICT,
                    "--self-test não pode ser combinado com --evaluation ou --check-schema",
                )
            report = run_self_test(schema_path, doc_path, c14n_profile_path)
        elif args.evaluation is not None and args.check_schema:
            raise PqcPolicyVerifierError(
                ERR_CLI_ARGUMENT_CONFLICT,
                "--evaluation não pode ser combinado com --check-schema",
            )
        elif args.evaluation is not None:
            report = verify_evaluation_file(
                args.evaluation,
                schema_path,
                doc_path,
                c14n_profile_path,
            )
        else:
            report = verify_schema_and_normative_artifacts(
                schema_path,
                doc_path,
                c14n_profile_path,
            )
    except PqcPolicyVerifierError as exc:
        error_report = VerificationReport(
            mode=mode,
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            schema_path=schema_path.as_posix(),
            schema_sha256="",
            violations=(Violation(exc.code, str(exc)),),
        )
        if args.json:
            print(format_report_json(error_report))
        else:
            print(f"FAIL_CLOSED [{exc.code}]: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(format_report_json(report))
    else:
        print(f"[{report.status}] {CONTRACT_ID} (mode={report.mode})")
        for violation in report.violations:
            print(f"  - [{violation.code}] {violation.message}")

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
