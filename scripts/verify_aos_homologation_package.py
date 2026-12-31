#!/usr/bin/env python3
"""Verificador CLI offline fail-closed do pacote `AOS-HOMOLOGATION-PACKAGE-v0.1`.

Valida em modo fail-closed:
1. Fechamento estrutural Draft 2020-12 e metadados `x-aos-contract` de
   `docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json`
   (`additionalProperties: false` em todos os nós de objeto, travas
   `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = FREEZE_NOT_AUTHORIZED`,
   `PREF/PEI != prova criptográfica ou garantia formal de não-vazamento`,
   regra `G12: verifier_identity != executor_identity` e catálogos integrais).
2. Conformidade estrutural e invariantes semânticos do envelope `HOMOLOGATION-REPORT`:
   - proibição de auto-atestação no Gate `G12` (`SELF_ATTESTATION_DETECTED`);
   - exigência de digests canônicos `^sha256:[0-9a-f]{64}$` em `report_digest`,
     `evidence_bundle_sha256` e nos critérios/gates promovidos (`MISSING_EVIDENCE_SHA256`,
     `FORGED_AC_PROMOTION`);
   - preservação integral da trava literal `PREF/PEI` (`PREF_PEI_OVERCLAIM_FORBIDDEN`);
   - bloqueio de promoção epistêmica e de `FREEZE_AUTHORIZED` sem homologação
     completa e reprodução independente (`FALSE_EPISTEMIC_PROMOTION`,
     `FREEZE_WITHOUT_HOMOLOGATION`);
   - cobertura exata e sem duplicatas de `G0..G12` (`INCOMPLETE_GATE_COVERAGE`) e
     `AOS-AC01..AC20` (`INCOMPLETE_CRITERIA_COVERAGE`);
   - consistência estrita de `violation_codes` (obrigatório e não vazio em
     `REJECTED_FAIL_CLOSED`; vazio em `DRAFT_NOT_ESTABLISHED` e
     `HOMOLOGATION_VERIFIED_IN_SCOPE`);
   - preservação do substrato oficial `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (§2.4).
3. Autoteste determinístico offline (`--self-test`) sem uso de `assert`
   (compatível com `python3 -O`), emitindo saída JSON determinística.
"""

from __future__ import annotations

import argparse
import copy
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

PACKAGE_ID = "AOS-HOMOLOGATION-PACKAGE"
PACKAGE_VERSION = "0.1.0-draft"
CONTRACT_ID = "AOS-HOMOLOGATION-PACKAGE-v0.1"
ENVELOPE_SCHEMA_VERSION = "aos.homologation.report.v0.1"
VERIFIER_REPORT_SCHEMA_VERSION = "aos.homologation.verifier_report.v0.1"
ENVELOPE_KIND = "HOMOLOGATION-REPORT"
CANONICAL_SUBSTRATE = "ARKHE-OS / LINUX-KERNEL-SUBSTRATE"
NORMATIVE_DOC_PATH = "docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.md"
DEFAULT_SCHEMA_REL = Path("docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json")
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

PREF_PEI_DISCLAIMER = "PREF/PEI != prova criptográfica ou garantia formal de não-vazamento"
G12_IDENTITY_RULE = "verifier_identity != executor_identity"

REQUIRED_CONTRACTS: tuple[str, ...] = (
    "AOS-HW-001",
    "AOS-BOOT-001",
    "AOS-PROC-001",
    "AOS-MEM-001",
    "AOS-IPC-001",
    "AOS-DEV-001",
    "AOS-FS-001",
    "AOS-AUTH-001",
    "AOS-EFFECT-001",
    "AOS-RECOVERY-001",
    "AOS-EVIDENCE-001",
)
REQUIRED_FIXTURES: tuple[str, ...] = tuple(f"AOS-FX-{i:03d}" for i in range(1, 41))
REQUIRED_ACCEPTANCE_CRITERIA: tuple[str, ...] = tuple(f"AOS-AC{i:02d}" for i in range(1, 21))
REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"AOS-I{i:02d}" for i in range(1, 21))
REQUIRED_MEMORY_INVARIANTS: tuple[str, ...] = tuple(f"AOS-MEM-I{i:02d}" for i in range(1, 9))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"AOS-T{i:02d}" for i in range(1, 25))
REQUIRED_TEST_LEVELS: tuple[str, ...] = tuple(f"T{i}" for i in range(8))
REQUIRED_GATES: tuple[str, ...] = tuple(f"G{i}" for i in range(13))

CANONICAL_VIOLATION_CODES: frozenset[str] = frozenset(
    {
        "SELF_ATTESTATION_DETECTED",
        "MISSING_EVIDENCE_SHA256",
        "FORGED_AC_PROMOTION",
        "FALSE_EPISTEMIC_PROMOTION",
        "FREEZE_WITHOUT_HOMOLOGATION",
        "PREF_PEI_OVERCLAIM_FORBIDDEN",
        "INCOMPLETE_CRITERIA_COVERAGE",
        "INCOMPLETE_GATE_COVERAGE",
        "UNKNOWN_FIELD_REJECTED",
    }
)

EXPECTED_X_AOS_SCALARS: dict[str, str] = {
    "package_id": PACKAGE_ID,
    "version": PACKAGE_VERSION,
    "normative_document_path": NORMATIVE_DOC_PATH,
    "substrate": CANONICAL_SUBSTRATE,
    "epistemic_status": "SPECIFIED_DRAFT",
    "implementation_status": "NOT_AUTHORIZED",
    "tests_status": "NOT_RUN",
    "homologation_status": "NOT_ESTABLISHED",
    "reproduction_status": "PENDING",
    "freeze_status": "FREEZE_NOT_AUTHORIZED",
    "pref_pei_epistemic_lock": PREF_PEI_DISCLAIMER,
    "g12_independent_verifier_rule": G12_IDENTITY_RULE,
}

EXPECTED_X_AOS_LISTS: dict[str, tuple[str, ...]] = {
    "closed_contracts": REQUIRED_CONTRACTS,
    "fixtures": REQUIRED_FIXTURES,
    "acceptance_criteria": REQUIRED_ACCEPTANCE_CRITERIA,
    "invariants": REQUIRED_INVARIANTS,
    "memory_invariants": REQUIRED_MEMORY_INVARIANTS,
    "threats": REQUIRED_THREATS,
    "test_levels": REQUIRED_TEST_LEVELS,
    "gates": REQUIRED_GATES,
}

SHA256_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class HomologationVerifierError(ValueError):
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
    """Resumo JSON determinístico emitido pelo verificador offline."""

    mode: str
    passed: bool
    status: str
    schema_path: str
    schema_sha256: str
    violations: tuple[Violation, ...]
    report_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "contract_id": CONTRACT_ID,
            "mode": self.mode,
            "package_id": PACKAGE_ID,
            "passed": self.passed,
            "pref_pei_epistemic_lock": PREF_PEI_DISCLAIMER,
            "schema_path": self.schema_path,
            "schema_sha256": self.schema_sha256,
            "schema_version": VERIFIER_REPORT_SCHEMA_VERSION,
            "status": self.status,
            "substrate": CANONICAL_SUBSTRATE,
            "violations": [v.to_dict() for v in self.violations],
        }
        if self.report_summary is not None:
            payload["report_summary"] = self.report_summary
        if self.self_test_summary is not None:
            payload["self_test_summary"] = self.self_test_summary
        return payload


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_valid_sha256_prefixed(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA256_PREFIXED_RE.fullmatch(value))


def _reject_non_finite_constant(token: str) -> Any:
    raise HomologationVerifierError(
        "SCHEMA_VALIDATION_FAILED",
        f"constante numérica não finita proibida em JSON: {token!r}",
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise HomologationVerifierError(
                "SCHEMA_VALIDATION_FAILED",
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
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"JSON inválido: {exc}",
        ) from exc


def load_strict_json_file(path: Path) -> tuple[dict[str, Any], str]:
    """Lê arquivo JSON como objeto estrito sem BOM e retorna `(objeto, sha256:<hex>)`."""
    if not path.is_file():
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"arquivo JSON obrigatório ausente: {path.as_posix()}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"falha ao ler arquivo {path.as_posix()}: {exc}",
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"UTF-8 BOM proibido em {path.as_posix()}",
        )

    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"UTF-8 inválido em {path.as_posix()}: {exc}",
        ) from exc

    if not raw_text.strip():
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"arquivo JSON vazio em {path.as_posix()}",
        )

    parsed = loads_strict_json(raw_text)
    if not isinstance(parsed, dict):
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"raiz JSON deve ser objeto em {path.as_posix()}",
        )
    return parsed, digest


def _is_inside_conditional_branch(pointer: str) -> bool:
    segments = [seg for seg in pointer.split("/") if seg]
    return any(seg in {"if", "then", "else"} for seg in segments)


def _check_all_object_nodes_closed(
    node: Any,
    pointer: str,
    violations: list[Violation],
) -> None:
    if isinstance(node, dict):
        if (node.get("type") == "object" or "properties" in node) and not (
            _is_inside_conditional_branch(pointer)
        ):
            if node.get("additionalProperties") is not False:
                violations.append(
                    Violation(
                        "UNKNOWN_FIELD_REJECTED",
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
    """Valida fechamento Draft 2020-12 e metadados normativos `x-aos-contract`."""
    violations: list[Violation] = []

    if schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            Violation(
                "SCHEMA_VALIDATION_FAILED",
                f"$schema deve ser {JSON_SCHEMA_DRAFT_2020_12!r}, obtido {schema.get('$schema')!r}",
            )
        )

    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        violations.append(
            Violation(
                "SCHEMA_VALIDATION_FAILED",
                f"schema Draft 2020-12 inválido: {exc.message}",
            )
        )

    _check_all_object_nodes_closed(schema, "", violations)

    meta = schema.get("x-aos-contract")
    if not isinstance(meta, dict):
        violations.append(
            Violation(
                "SCHEMA_VALIDATION_FAILED",
                "metadado obrigatório x-aos-contract ausente ou inválido no schema",
            )
        )
        return violations

    for key, expected_val in EXPECTED_X_AOS_SCALARS.items():
        observed = meta.get(key)
        if observed != expected_val:
            code = (
                "PREF_PEI_OVERCLAIM_FORBIDDEN"
                if key == "pref_pei_epistemic_lock"
                else "SCHEMA_VALIDATION_FAILED"
            )
            violations.append(
                Violation(
                    code,
                    f"x-aos-contract.{key} divergente: esperado {expected_val!r}, "
                    f"obtido {observed!r}",
                )
            )

    for key, expected_items in EXPECTED_X_AOS_LISTS.items():
        observed_list = meta.get(key)
        if not isinstance(observed_list, list) or tuple(observed_list) != expected_items:
            violations.append(
                Violation(
                    "SCHEMA_VALIDATION_FAILED",
                    f"x-aos-contract.{key} divergente do catálogo canônico "
                    f"(esperado {len(expected_items)} itens ordenados)",
                )
            )

    return violations


def _classify_schema_error(error: ValidationError) -> str:
    path_parts = [str(part) for part in error.absolute_path]
    path_str = "/".join(path_parts)

    if error.validator == "additionalProperties":
        return "UNKNOWN_FIELD_REJECTED"
    if any(part.startswith("pref_pei_") for part in path_parts):
        return "PREF_PEI_OVERCLAIM_FORBIDDEN"
    if "self_attestation_allowed" in path_parts or "independent_verifier_required" in path_parts:
        return "SELF_ATTESTATION_DETECTED"
    if "evidence_sha256" in path_parts or "evidence_bundle_sha256" in path_parts:
        return "MISSING_EVIDENCE_SHA256"
    if "report_digest" in path_parts:
        return "MISSING_EVIDENCE_SHA256"
    if "freeze_status" in path_parts or (
        len(path_parts) >= 2 and path_parts[0] == "package_status" and path_parts[1] == "freeze"
    ):
        return "FREEZE_WITHOUT_HOMOLOGATION"
    if "gate_evaluations" in path_parts:
        return "INCOMPLETE_GATE_COVERAGE"
    if "acceptance_criteria_results" in path_parts:
        return "INCOMPLETE_CRITERIA_COVERAGE"
    if "epistemic_boundaries" in path_parts or "package_status" in path_parts:
        return "FALSE_EPISTEMIC_PROMOTION"
    if path_str == "violation_codes" or "violation_codes" in path_parts:
        return "VIOLATION_CODES_INVALID"
    return "SCHEMA_VALIDATION_FAILED"


def _dedupe_and_sort_violations(violations: Sequence[Violation]) -> tuple[Violation, ...]:
    seen: set[tuple[str, str]] = set()
    unique: list[Violation] = []
    for violation in violations:
        key = (violation.code, violation.message)
        if key not in seen:
            seen.add(key)
            unique.append(violation)
    unique.sort(key=lambda item: (item.code, item.message))
    return tuple(unique)


def verify_homologation_report(
    schema: dict[str, Any],
    report: dict[str, Any],
    *,
    schema_path: str,
    schema_sha256: str,
) -> VerificationReport:
    """Valida um envelope `HOMOLOGATION-REPORT` contra o schema e regras semânticas fail-closed."""
    violations: list[Violation] = list(validate_schema_contract(schema))

    validator = Draft202012Validator(schema)
    schema_errors = sorted(
        validator.iter_errors(report),
        key=lambda err: (
            "/".join(str(p) for p in err.absolute_path),
            err.validator,
            err.message,
        ),
    )
    for err in schema_errors:
        ptr = "/" + "/".join(str(p) for p in err.absolute_path) if err.absolute_path else "/"
        violations.append(
            Violation(
                _classify_schema_error(err),
                f"schema ({ptr}): {err.message}",
            )
        )

    # 1. Regra terminológica de substrato (§2.4).
    substrate = report.get("substrate")
    if substrate != CANONICAL_SUBSTRATE:
        violations.append(
            Violation(
                "FALSE_EPISTEMIC_PROMOTION",
                f"substrato inválido (§2.4): esperado {CANONICAL_SUBSTRATE!r}, obtido {substrate!r}",
            )
        )

    # 2. Digest canônico do envelope.
    report_digest = report.get("report_digest")
    if not _is_valid_sha256_prefixed(report_digest):
        violations.append(
            Violation(
                "MISSING_EVIDENCE_SHA256",
                "report_digest deve obedecer ao formato canônico ^sha256:[0-9a-f]{64}$",
            )
        )

    # 3. Verificação independente e proibição de auto-atestação (Gate G12).
    indep = report.get("independent_verification")
    if isinstance(indep, dict):
        if indep.get("self_attestation_allowed") is not False:
            violations.append(
                Violation(
                    "SELF_ATTESTATION_DETECTED",
                    "independent_verification.self_attestation_allowed deve ser false",
                )
            )
        if indep.get("independent_verifier_required") is not True:
            violations.append(
                Violation(
                    "SELF_ATTESTATION_DETECTED",
                    "independent_verification.independent_verifier_required deve ser true",
                )
            )
        exec_id = indep.get("executor_identity")
        verifier_id = indep.get("verifier_identity")
        if _is_non_empty_str(exec_id) and _is_non_empty_str(verifier_id):
            if exec_id.strip().casefold() == verifier_id.strip().casefold():
                violations.append(
                    Violation(
                        "SELF_ATTESTATION_DETECTED",
                        "auto-atestação proibida no Gate G12: "
                        "verifier_identity deve diferir de executor_identity",
                    )
                )
        repro_status = indep.get("reproduction_status")
        g12_sep = indep.get("g12_identity_separation_verified")
        if repro_status == "INDEPENDENTLY_REPRODUCED" and g12_sep is not True:
            violations.append(
                Violation(
                    "SELF_ATTESTATION_DETECTED",
                    "reproduction_status=INDEPENDENTLY_REPRODUCED exige "
                    "g12_identity_separation_verified=true",
                )
            )
    else:
        violations.append(
            Violation(
                "SELF_ATTESTATION_DETECTED",
                "bloco independent_verification ausente ou inválido",
            )
        )

    # 4. Travas literais de PREF/PEI (AOS-I20).
    epistemic = report.get("epistemic_boundaries")
    if isinstance(epistemic, dict):
        if epistemic.get("pref_pei_is_cryptographic_proof") is not False:
            violations.append(
                Violation(
                    "PREF_PEI_OVERCLAIM_FORBIDDEN",
                    "epistemic_boundaries.pref_pei_is_cryptographic_proof deve ser false",
                )
            )
        if epistemic.get("pref_pei_is_formal_non_leakage_guarantee") is not False:
            violations.append(
                Violation(
                    "PREF_PEI_OVERCLAIM_FORBIDDEN",
                    "epistemic_boundaries.pref_pei_is_formal_non_leakage_guarantee deve ser false",
                )
            )
        if epistemic.get("pref_pei_disclaimer") != PREF_PEI_DISCLAIMER:
            violations.append(
                Violation(
                    "PREF_PEI_OVERCLAIM_FORBIDDEN",
                    f"epistemic_boundaries.pref_pei_disclaimer deve preservar a cláusula "
                    f"literal {PREF_PEI_DISCLAIMER!r}",
                )
            )
    else:
        violations.append(
            Violation(
                "PREF_PEI_OVERCLAIM_FORBIDDEN",
                "bloco epistemic_boundaries ausente ou inválido",
            )
        )

    # 5. Cobertura exata e sem duplicatas dos 13 Gates (G0..G12).
    gates_raw = report.get("gate_evaluations")
    gate_items: list[dict[str, Any]] = []
    if isinstance(gates_raw, list):
        seen_gates: set[str] = set()
        for idx, item in enumerate(gates_raw):
            if not isinstance(item, dict):
                violations.append(
                    Violation(
                        "INCOMPLETE_GATE_COVERAGE",
                        f"gate_evaluations[{idx}] deve ser objeto",
                    )
                )
                continue
            gate_items.append(item)
            gid = item.get("gate_id")
            if not isinstance(gid, str) or gid not in REQUIRED_GATES:
                violations.append(
                    Violation(
                        "INCOMPLETE_GATE_COVERAGE",
                        f"gate_id inválido em gate_evaluations[{idx}]: {gid!r}",
                    )
                )
            elif gid in seen_gates:
                violations.append(
                    Violation(
                        "INCOMPLETE_GATE_COVERAGE",
                        f"gate duplicado em gate_evaluations: {gid}",
                    )
                )
            else:
                seen_gates.add(gid)
            if item.get("status") == "VERIFIED_IN_SCOPE" and not _is_valid_sha256_prefixed(
                item.get("evidence_sha256")
            ):
                violations.append(
                    Violation(
                        "MISSING_EVIDENCE_SHA256",
                        f"gate {gid!r} em VERIFIED_IN_SCOPE exige evidence_sha256 canônico",
                    )
                )
        for req_gate in REQUIRED_GATES:
            if req_gate not in seen_gates:
                violations.append(
                    Violation(
                        "INCOMPLETE_GATE_COVERAGE",
                        f"gate obrigatório ausente em gate_evaluations: {req_gate}",
                    )
                )
    else:
        violations.append(
            Violation(
                "INCOMPLETE_GATE_COVERAGE",
                "gate_evaluations ausente ou não é lista",
            )
        )

    # 6. Cobertura exata e sem duplicatas dos 20 critérios (AOS-AC01..AC20).
    criteria_raw = report.get("acceptance_criteria_results")
    criteria_items: list[dict[str, Any]] = []
    if isinstance(criteria_raw, list):
        seen_criteria: set[str] = set()
        for idx, item in enumerate(criteria_raw):
            if not isinstance(item, dict):
                violations.append(
                    Violation(
                        "INCOMPLETE_CRITERIA_COVERAGE",
                        f"acceptance_criteria_results[{idx}] deve ser objeto",
                    )
                )
                continue
            criteria_items.append(item)
            cid = item.get("criterion_id")
            if not isinstance(cid, str) or cid not in REQUIRED_ACCEPTANCE_CRITERIA:
                violations.append(
                    Violation(
                        "INCOMPLETE_CRITERIA_COVERAGE",
                        f"criterion_id inválido em acceptance_criteria_results[{idx}]: {cid!r}",
                    )
                )
            elif cid in seen_criteria:
                violations.append(
                    Violation(
                        "INCOMPLETE_CRITERIA_COVERAGE",
                        f"critério duplicado em acceptance_criteria_results: {cid}",
                    )
                )
            else:
                seen_criteria.add(cid)
            if item.get("status") == "VERIFIED_IN_SCOPE" and not _is_valid_sha256_prefixed(
                item.get("evidence_sha256")
            ):
                violations.append(
                    Violation(
                        "MISSING_EVIDENCE_SHA256",
                        f"critério {cid!r} em VERIFIED_IN_SCOPE exige evidence_sha256 canônico",
                    )
                )
        for req_ac in REQUIRED_ACCEPTANCE_CRITERIA:
            if req_ac not in seen_criteria:
                violations.append(
                    Violation(
                        "INCOMPLETE_CRITERIA_COVERAGE",
                        f"critério obrigatório ausente em acceptance_criteria_results: {req_ac}",
                    )
                )
    else:
        violations.append(
            Violation(
                "INCOMPLETE_CRITERIA_COVERAGE",
                "acceptance_criteria_results ausente ou não é lista",
            )
        )

    # 7. Consistência de promoção epistêmica, homologação e freeze (AOS-I20 / §15.4).
    verdict = report.get("report_verdict")
    pkg_status = (
        report.get("package_status") if isinstance(report.get("package_status"), dict) else {}
    )
    ep_dict = epistemic if isinstance(epistemic, dict) else {}
    indep_dict = indep if isinstance(indep, dict) else {}

    declared_epistemic = ep_dict.get("declared_epistemic_status")
    homologation_state = pkg_status.get("homologation")
    freeze_epistemic = ep_dict.get("freeze_status")
    freeze_pkg = pkg_status.get("freeze")

    wants_freeze = freeze_epistemic == "FREEZE_AUTHORIZED" or freeze_pkg == "FREEZE_AUTHORIZED"
    is_promoted = (
        verdict == "HOMOLOGATION_VERIFIED_IN_SCOPE"
        or declared_epistemic == "VERIFIED_IN_SCOPE"
        or homologation_state == "HOMOLOGATION_ESTABLISHED"
        or wants_freeze
    )

    if wants_freeze:
        freeze_preconditions_ok = (
            freeze_epistemic == "FREEZE_AUTHORIZED"
            and freeze_pkg == "FREEZE_AUTHORIZED"
            and verdict == "HOMOLOGATION_VERIFIED_IN_SCOPE"
            and homologation_state == "HOMOLOGATION_ESTABLISHED"
            and pkg_status.get("reproduction") == "INDEPENDENTLY_REPRODUCED"
            and indep_dict.get("g12_identity_separation_verified") is True
            and indep_dict.get("reproduction_status") == "INDEPENDENTLY_REPRODUCED"
            and _is_valid_sha256_prefixed(indep_dict.get("evidence_bundle_sha256"))
            and declared_epistemic == "VERIFIED_IN_SCOPE"
            and _is_non_empty_str(ep_dict.get("homologation_report_ref"))
        )
        if not freeze_preconditions_ok:
            violations.append(
                Violation(
                    "FREEZE_WITHOUT_HOMOLOGATION",
                    "FREEZE_AUTHORIZED exige homologação estabelecida, "
                    "reprodução independente G12 e evidência SHA-256 completa",
                )
            )

    if is_promoted:
        if verdict != "HOMOLOGATION_VERIFIED_IN_SCOPE":
            violations.append(
                Violation(
                    "FALSE_EPISTEMIC_PROMOTION",
                    "promoção exige report_verdict=HOMOLOGATION_VERIFIED_IN_SCOPE",
                )
            )
        if declared_epistemic != "VERIFIED_IN_SCOPE":
            violations.append(
                Violation(
                    "FALSE_EPISTEMIC_PROMOTION",
                    "promoção exige epistemic_boundaries.declared_epistemic_status=VERIFIED_IN_SCOPE",
                )
            )
        if homologation_state != "HOMOLOGATION_ESTABLISHED":
            violations.append(
                Violation(
                    "FALSE_EPISTEMIC_PROMOTION",
                    "promoção exige package_status.homologation=HOMOLOGATION_ESTABLISHED",
                )
            )
        if pkg_status.get("reproduction") != "INDEPENDENTLY_REPRODUCED":
            violations.append(
                Violation(
                    "FALSE_EPISTEMIC_PROMOTION",
                    "promoção exige package_status.reproduction=INDEPENDENTLY_REPRODUCED",
                )
            )
        if pkg_status.get("tests") != "EXECUTED_T0_T7":
            violations.append(
                Violation(
                    "FALSE_EPISTEMIC_PROMOTION",
                    "promoção exige package_status.tests=EXECUTED_T0_T7",
                )
            )
        if not _is_non_empty_str(ep_dict.get("homologation_report_ref")):
            violations.append(
                Violation(
                    "FALSE_EPISTEMIC_PROMOTION",
                    "promoção exige epistemic_boundaries.homologation_report_ref não vazio",
                )
            )
        if indep_dict.get("g12_identity_separation_verified") is not True or (
            indep_dict.get("reproduction_status") != "INDEPENDENTLY_REPRODUCED"
        ):
            violations.append(
                Violation(
                    "SELF_ATTESTATION_DETECTED",
                    "promoção exige verificação independente G12 concluída",
                )
            )
        if not _is_valid_sha256_prefixed(indep_dict.get("evidence_bundle_sha256")):
            violations.append(
                Violation(
                    "MISSING_EVIDENCE_SHA256",
                    "promoção exige independent_verification.evidence_bundle_sha256 canônico",
                )
            )

        for gate in gate_items:
            gid = gate.get("gate_id", "?")
            if gate.get("status") != "VERIFIED_IN_SCOPE" or not _is_valid_sha256_prefixed(
                gate.get("evidence_sha256")
            ):
                violations.append(
                    Violation(
                        "MISSING_EVIDENCE_SHA256",
                        f"gate {gid!r} deve estar VERIFIED_IN_SCOPE com evidence_sha256 válida",
                    )
                )

        for item in criteria_items:
            cid = item.get("criterion_id", "?")
            if item.get("status") != "VERIFIED_IN_SCOPE" or not _is_valid_sha256_prefixed(
                item.get("evidence_sha256")
            ):
                violations.append(
                    Violation(
                        "FORGED_AC_PROMOTION",
                        f"critério {cid!r} deve estar VERIFIED_IN_SCOPE com evidence_sha256 válida",
                    )
                )
    else:
        for item in criteria_items:
            cid = item.get("criterion_id", "?")
            if item.get("status") == "VERIFIED_IN_SCOPE":
                violations.append(
                    Violation(
                        "FORGED_AC_PROMOTION",
                        f"critério {cid!r} não pode ser promovido para VERIFIED_IN_SCOPE "
                        "sem relatório de homologação válido",
                    )
                )

    # 8. Consistência de violation_codes com report_verdict (rejeição explícita).
    raw_violation_codes = report.get("violation_codes")
    if not isinstance(raw_violation_codes, list):
        violations.append(
            Violation(
                "VIOLATION_CODES_INVALID",
                "violation_codes deve ser uma lista",
            )
        )
    else:
        invalid_entries = [
            code
            for code in raw_violation_codes
            if not isinstance(code, str) or code not in CANONICAL_VIOLATION_CODES
        ]
        if invalid_entries:
            violations.append(
                Violation(
                    "VIOLATION_CODES_INVALID",
                    f"violation_codes contém código fora do catálogo canônico: {invalid_entries!r}",
                )
            )
        if verdict == "REJECTED_FAIL_CLOSED" and len(raw_violation_codes) == 0:
            violations.append(
                Violation(
                    "VIOLATION_CODES_INVALID",
                    "report_verdict=REJECTED_FAIL_CLOSED exige violation_codes não vazio "
                    "(rejeição silenciosa proibida)",
                )
            )
        if verdict in {"DRAFT_NOT_ESTABLISHED", "HOMOLOGATION_VERIFIED_IN_SCOPE"} and (
            len(raw_violation_codes) > 0
        ):
            violations.append(
                Violation(
                    "VIOLATION_CODES_INVALID",
                    f"report_verdict={verdict} exige violation_codes vazio",
                )
            )

    deduped = _dedupe_and_sort_violations(violations)
    passed = len(deduped) == 0
    return VerificationReport(
        mode="report",
        passed=passed,
        status="VERIFIED_REPORT" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=schema_path,
        schema_sha256=schema_sha256,
        violations=deduped,
        report_summary={
            "criteria_count": len(criteria_items),
            "gates_count": len(gate_items),
            "report_id": report.get("report_id")
            if isinstance(report.get("report_id"), str)
            else "",
            "report_verdict": verdict if isinstance(verdict, str) else "",
        },
    )


def verify_schema_file(schema_path: Path) -> VerificationReport:
    """Valida apenas o schema fechado Draft 2020-12 do pacote de homologação."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    violations = _dedupe_and_sort_violations(validate_schema_contract(schema))
    passed = len(violations) == 0
    return VerificationReport(
        mode="schema_only",
        passed=passed,
        status="VERIFIED_SCHEMA" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
        violations=violations,
    )


def verify_report_file(report_path: Path, schema_path: Path) -> VerificationReport:
    """Carrega e valida um arquivo JSON de envelope `HOMOLOGATION-REPORT`."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    report, _ = load_strict_json_file(report_path)
    return verify_homologation_report(
        schema,
        report,
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
    )


def build_self_test_report_fixture(*, verified: bool) -> dict[str, Any]:
    """Constrói fixture determinística em memória para o `--self-test` (rascunho ou homologado)."""
    sha = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    gate_evaluations: list[dict[str, Any]] = []
    for gate in REQUIRED_GATES:
        if verified:
            status = "VERIFIED_IN_SCOPE"
        elif gate == "G0":
            status = "SPECIFIED_DRAFT"
        elif gate == "G11":
            status = "NOT_ESTABLISHED"
        elif gate == "G12":
            status = "PENDING"
        else:
            status = "NOT_STARTED"
        gate_evaluations.append(
            {
                "gate_id": gate,
                "status": status,
                "evidence_sha256": sha if verified else None,
            }
        )

    acceptance_criteria_results: list[dict[str, Any]] = []
    for idx in range(1, 21):
        gate = REQUIRED_GATES[(idx - 1) % len(REQUIRED_GATES)]
        contract = REQUIRED_CONTRACTS[(idx - 1) % len(REQUIRED_CONTRACTS)]
        mem_invs = ["AOS-MEM-I01", "AOS-MEM-I02"] if idx in {7, 8} else []
        acceptance_criteria_results.append(
            {
                "criterion_id": f"AOS-AC{idx:02d}",
                "status": "VERIFIED_IN_SCOPE" if verified else "NOT_RUN",
                "gates": [gate],
                "contracts": [contract],
                "invariants": [f"AOS-I{idx:02d}"],
                "memory_invariants": mem_invs,
                "threats": [f"AOS-T{idx:02d}"],
                "fixtures": [f"AOS-FX-{idx:03d}"],
                "test_levels": ["T0", "T1", "T2", "T7"],
                "evidence_sha256": sha if verified else None,
            }
        )

    return {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "package_id": PACKAGE_ID,
        "envelope_kind": ENVELOPE_KIND,
        "substrate": CANONICAL_SUBSTRATE,
        "report_id": (
            "homologation-report-v0.1-g12-001" if verified else "homologation-draft-v0.1-000"
        ),
        "package_status": {
            "architecture": "APPROVED_G0" if verified else "SPECIFIED_DRAFT",
            "implementation": "IMPLEMENTED_IN_SCOPE" if verified else "NOT_AUTHORIZED",
            "tests": "EXECUTED_T0_T7" if verified else "NOT_RUN",
            "homologation": "HOMOLOGATION_ESTABLISHED" if verified else "NOT_ESTABLISHED",
            "reproduction": "INDEPENDENTLY_REPRODUCED" if verified else "PENDING",
            "freeze": "FREEZE_NOT_AUTHORIZED",
        },
        "independent_verification": {
            "executor_identity": "aos-executor-ci-runner-01",
            "verifier_identity": "aos-independent-auditor-02",
            "self_attestation_allowed": False,
            "independent_verifier_required": True,
            "g12_identity_separation_verified": verified,
            "reproduction_status": "INDEPENDENTLY_REPRODUCED" if verified else "PENDING",
            "evidence_bundle_sha256": sha if verified else None,
        },
        "epistemic_boundaries": {
            "pref_pei_is_cryptographic_proof": False,
            "pref_pei_is_formal_non_leakage_guarantee": False,
            "pref_pei_disclaimer": PREF_PEI_DISCLAIMER,
            "declared_epistemic_status": "VERIFIED_IN_SCOPE" if verified else "SPECIFIED_DRAFT",
            "homologation_report_ref": (
                "docs/homologation/report-v0.1-g12.json" if verified else None
            ),
            "freeze_status": "FREEZE_NOT_AUTHORIZED",
        },
        "gate_evaluations": gate_evaluations,
        "acceptance_criteria_results": acceptance_criteria_results,
        "report_verdict": (
            "HOMOLOGATION_VERIFIED_IN_SCOPE" if verified else "DRAFT_NOT_ESTABLISHED"
        ),
        "violation_codes": [],
        "report_digest": sha,
    }


def _make_self_test_cases() -> tuple[
    tuple[str, bool, bool, str | None, Callable[[dict[str, Any]], None]],
    ...,
]:
    """Retorna matriz determinística `(case_id, use_verified_base, expect_pass, expected_code, mutator)`."""
    valid_sha = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    def _noop(_: dict[str, Any]) -> None:
        return None

    def _explicit_rejected(doc: dict[str, Any]) -> None:
        doc["report_verdict"] = "REJECTED_FAIL_CLOSED"
        doc["violation_codes"] = ["SELF_ATTESTATION_DETECTED"]

    def _self_attestation(doc: dict[str, Any]) -> None:
        doc["independent_verification"]["verifier_identity"] = "AOS-EXECUTOR-CI-RUNNER-01"

    def _self_attest_flag_true(doc: dict[str, Any]) -> None:
        doc["independent_verification"]["self_attestation_allowed"] = True

    def _no_independent_verifier(doc: dict[str, Any]) -> None:
        doc["independent_verification"]["independent_verifier_required"] = False

    def _ac01_null_sha(doc: dict[str, Any]) -> None:
        doc["acceptance_criteria_results"][0]["evidence_sha256"] = None

    def _ac20_bad_sha(doc: dict[str, Any]) -> None:
        doc["acceptance_criteria_results"][19]["evidence_sha256"] = "sha256:not-a-valid-hex-digest"

    def _forged_ac_in_draft(doc: dict[str, Any]) -> None:
        doc["acceptance_criteria_results"][0]["status"] = "VERIFIED_IN_SCOPE"
        doc["acceptance_criteria_results"][0]["evidence_sha256"] = valid_sha

    def _forged_verified_status(doc: dict[str, Any]) -> None:
        doc["epistemic_boundaries"]["declared_epistemic_status"] = "VERIFIED_IN_SCOPE"

    def _forged_freeze_status(doc: dict[str, Any]) -> None:
        doc["epistemic_boundaries"]["freeze_status"] = "FREEZE_AUTHORIZED"

    def _pref_pei_crypto_true(doc: dict[str, Any]) -> None:
        doc["epistemic_boundaries"]["pref_pei_is_cryptographic_proof"] = True

    def _pref_pei_nonleak_true(doc: dict[str, Any]) -> None:
        doc["epistemic_boundaries"]["pref_pei_is_formal_non_leakage_guarantee"] = True

    def _pref_pei_disclaimer_changed(doc: dict[str, Any]) -> None:
        doc["epistemic_boundaries"]["pref_pei_disclaimer"] = "PREF/PEI equivale a prova formal"

    def _silent_reject(doc: dict[str, Any]) -> None:
        doc["report_verdict"] = "REJECTED_FAIL_CLOSED"
        doc["violation_codes"] = []

    def _violation_codes_in_draft(doc: dict[str, Any]) -> None:
        doc["violation_codes"] = ["SELF_ATTESTATION_DETECTED"]

    def _unknown_root_field(doc: dict[str, Any]) -> None:
        doc["unexpected_field"] = True

    def _unknown_nested_field(doc: dict[str, Any]) -> None:
        doc["independent_verification"]["bypass_g12"] = True

    def _duplicate_gate(doc: dict[str, Any]) -> None:
        doc["gate_evaluations"][12]["gate_id"] = "G0"

    def _duplicate_criterion(doc: dict[str, Any]) -> None:
        doc["acceptance_criteria_results"][19]["criterion_id"] = "AOS-AC01"

    def _forbidden_substrate(doc: dict[str, Any]) -> None:
        doc["substrate"] = "Kernel Arkhe"

    return (
        ("positive_draft_report", False, True, None, _noop),
        ("positive_verified_report", True, True, None, _noop),
        ("positive_explicit_rejected_report", False, True, None, _explicit_rejected),
        (
            "negative_g12_self_attestation",
            True,
            False,
            "SELF_ATTESTATION_DETECTED",
            _self_attestation,
        ),
        (
            "negative_self_attestation_allowed_true",
            False,
            False,
            "SELF_ATTESTATION_DETECTED",
            _self_attest_flag_true,
        ),
        (
            "negative_independent_verifier_required_false",
            False,
            False,
            "SELF_ATTESTATION_DETECTED",
            _no_independent_verifier,
        ),
        (
            "negative_ac01_null_evidence_sha256",
            True,
            False,
            "MISSING_EVIDENCE_SHA256",
            _ac01_null_sha,
        ),
        (
            "negative_ac20_invalid_evidence_sha256",
            True,
            False,
            "MISSING_EVIDENCE_SHA256",
            _ac20_bad_sha,
        ),
        ("negative_forged_ac_in_draft", False, False, "FORGED_AC_PROMOTION", _forged_ac_in_draft),
        (
            "negative_forged_verified_epistemic_status",
            False,
            False,
            "FALSE_EPISTEMIC_PROMOTION",
            _forged_verified_status,
        ),
        (
            "negative_forged_freeze_authorized",
            False,
            False,
            "FREEZE_WITHOUT_HOMOLOGATION",
            _forged_freeze_status,
        ),
        (
            "negative_pref_pei_cryptographic_proof_true",
            False,
            False,
            "PREF_PEI_OVERCLAIM_FORBIDDEN",
            _pref_pei_crypto_true,
        ),
        (
            "negative_pref_pei_non_leakage_true",
            False,
            False,
            "PREF_PEI_OVERCLAIM_FORBIDDEN",
            _pref_pei_nonleak_true,
        ),
        (
            "negative_pref_pei_disclaimer_tampered",
            False,
            False,
            "PREF_PEI_OVERCLAIM_FORBIDDEN",
            _pref_pei_disclaimer_changed,
        ),
        (
            "negative_silent_rejection_without_violation_codes",
            False,
            False,
            "VIOLATION_CODES_INVALID",
            _silent_reject,
        ),
        (
            "negative_violation_codes_in_draft_verdict",
            False,
            False,
            "VIOLATION_CODES_INVALID",
            _violation_codes_in_draft,
        ),
        (
            "negative_unknown_root_field",
            False,
            False,
            "UNKNOWN_FIELD_REJECTED",
            _unknown_root_field,
        ),
        (
            "negative_unknown_nested_field",
            False,
            False,
            "UNKNOWN_FIELD_REJECTED",
            _unknown_nested_field,
        ),
        (
            "negative_duplicate_gate_coverage",
            False,
            False,
            "INCOMPLETE_GATE_COVERAGE",
            _duplicate_gate,
        ),
        (
            "negative_duplicate_criteria_coverage",
            True,
            False,
            "INCOMPLETE_CRITERIA_COVERAGE",
            _duplicate_criterion,
        ),
        (
            "negative_forbidden_substrate_terminology",
            False,
            False,
            "FALSE_EPISTEMIC_PROMOTION",
            _forbidden_substrate,
        ),
    )


def run_self_test(schema_path: Path) -> VerificationReport:
    """Executa autoteste determinístico offline e fail-closed sem uso de `assert`."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    violations = list(validate_schema_contract(schema))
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

    draft_base = build_self_test_report_fixture(verified=False)
    verified_base = build_self_test_report_fixture(verified=True)

    case_records: list[dict[str, Any]] = []
    cases_passed = 0
    cases_failed = 0

    for case_id, use_verified_base, expect_pass, expected_code, mutator in _make_self_test_cases():
        candidate = copy.deepcopy(verified_base if use_verified_base else draft_base)
        mutator(candidate)
        case_report = verify_homologation_report(
            schema,
            candidate,
            schema_path=schema_path.as_posix(),
            schema_sha256=schema_sha256,
        )
        observed_codes = sorted({v.code for v in case_report.violations})
        if expect_pass:
            case_ok = case_report.passed and len(observed_codes) == 0
        else:
            case_ok = (not case_report.passed) and (
                expected_code is None or expected_code in observed_codes
            )

        if case_ok:
            cases_passed += 1
        else:
            cases_failed += 1
            violations.append(
                Violation(
                    expected_code or "SCHEMA_VALIDATION_FAILED",
                    f"falha no autoteste {case_id!r}: esperado passed={expect_pass} "
                    f"e código={expected_code!r}, obtido passed={case_report.passed} "
                    f"e códigos={observed_codes}",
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
            "Verificador CLI offline fail-closed do pacote "
            "AOS-HOMOLOGATION-PACKAGE-v0.1 (compatível com python3 -O)."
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
        help="Caminho opcional para AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json.",
    )
    parser.add_argument(
        "--check-schema",
        action="store_true",
        help="Valida apenas o schema fechado Draft 2020-12 (modo padrão se --report for omitido).",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Caminho para arquivo JSON de envelope HOMOLOGATION-REPORT a validar.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa autoteste determinístico offline (fail-closed) sobre o schema "
            "e vetores positivos/negativos de HOMOLOGATION-REPORT."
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
    if args.self_test:
        mode = "self_test"
    elif args.report is not None and not args.check_schema:
        mode = "report"
    else:
        mode = "schema_only"

    try:
        if args.self_test:
            if args.report is not None or args.check_schema:
                raise HomologationVerifierError(
                    "CLI_ARGUMENT_CONFLICT",
                    "--self-test não pode ser combinado com --report ou --check-schema",
                )
            report = run_self_test(schema_path)
        elif args.report is not None and args.check_schema:
            raise HomologationVerifierError(
                "CLI_ARGUMENT_CONFLICT",
                "--report não pode ser combinado com --check-schema",
            )
        elif args.report is not None:
            report = verify_report_file(args.report, schema_path)
        else:
            report = verify_schema_file(schema_path)
    except HomologationVerifierError as exc:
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
