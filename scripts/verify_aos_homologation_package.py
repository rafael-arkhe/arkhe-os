#!/usr/bin/env python3
"""Verificador CLI determinístico offline de `AOS-HOMOLOGATION-PACKAGE-v0.1`.

Valida em modo fail-closed (100% offline e sem `assert`, seguro sob `python3 -O`):
1. Integridade normativa e fechamento Draft 2020-12 do schema
   `docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json`
   (`additionalProperties: false` em todos os nós de objeto, travas
   `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = NOT_AUTHORIZED` /
   `FREEZE_NOT_AUTHORIZED`, cláusula literal `PREF/PEI`, regra `G12` e
   inventário completo de contratos, fixtures, critérios, invariantes,
   ameaças, níveis e gates).
2. Estrutura e invariantes semânticos do envelope `HOMOLOGATION-REPORT`:
   - rejeição de auto-atestação (`verifier_identity == executor_identity` ->
     `SELF_ATTESTATION_DETECTED`);
   - bloqueio de promoção de qualquer critério `AOS-AC01..AC20` (ou gate
     `G0..G12`) para `VERIFIED_IN_SCOPE` sem `evidence_sha256` casando
     `^sha256:[0-9a-f]{64}$`;
   - preservação estrita de `pref_pei_is_cryptographic_proof == false`,
     `pref_pei_is_formal_non_leakage_guarantee == false` e disclaimer literal
     `PREF/PEI != prova criptográfica ou garantia formal de não-vazamento`;
   - consistência entre `report_verdict` e `violation_codes`
     (`REJECTED_FAIL_CLOSED` exige `violation_codes` não vazio; demais
     vereditos exigem vazio);
   - cobertura integral e sem duplicatas de `AOS-AC01..AC20` e `G0..G12`;
   - consistência fail-closed de promoções epistêmicas (`VERIFIED_IN_SCOPE`,
     `HOMOLOGATION_ESTABLISHED`, `FREEZE_AUTHORIZED`).
3. Auto-teste determinístico (`--self-test`) com fixtures positivas e negativas
   em memória e emissão de resumo JSON determinístico (`--json`).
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
CONTRACT_ID = "AOS-HOMOLOGATION-PACKAGE-v0.1"
ENVELOPE_SCHEMA_VERSION = "aos.homologation.report.v0.1"
VERIFIER_REPORT_SCHEMA_VERSION = "aos.homologation.package.verifier_report.v0.1"
ENVELOPE_KIND = "HOMOLOGATION-REPORT"
CANONICAL_SUBSTRATE = "ARKHE-OS / LINUX-KERNEL-SUBSTRATE"
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
DEFAULT_SCHEMA_REL = Path("docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json")

PREF_PEI_DISCLAIMER = "PREF/PEI != prova criptográfica ou garantia formal de não-vazamento"
G12_INDEPENDENT_VERIFIER_RULE = "verifier_identity != executor_identity"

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
REQUIRED_FIXTURES: tuple[str, ...] = tuple(f"AOS-FX-{idx:03d}" for idx in range(1, 41))
REQUIRED_CRITERIA: tuple[str, ...] = tuple(f"AOS-AC{idx:02d}" for idx in range(1, 21))
REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"AOS-I{idx:02d}" for idx in range(1, 21))
REQUIRED_MEMORY_INVARIANTS: tuple[str, ...] = tuple(f"AOS-MEM-I{idx:02d}" for idx in range(1, 9))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"AOS-T{idx:02d}" for idx in range(1, 25))
REQUIRED_TEST_LEVELS: tuple[str, ...] = tuple(f"T{idx}" for idx in range(8))
REQUIRED_GATES: tuple[str, ...] = tuple(f"G{idx}" for idx in range(13))

EXPECTED_PACKAGE_LOCKS: dict[str, str] = {
    "epistemic_status": "SPECIFIED_DRAFT",
    "implementation": "NOT_AUTHORIZED",
    "tests": "NOT_RUN",
    "homologation": "NOT_ESTABLISHED",
    "reproduction": "PENDING",
    "freeze": "NOT_AUTHORIZED",
    "freeze_status": "FREEZE_NOT_AUTHORIZED",
}

ALLOWED_VERDICTS: frozenset[str] = frozenset(
    {
        "DRAFT_NOT_ESTABLISHED",
        "HOMOLOGATION_VERIFIED_IN_SCOPE",
        "REJECTED_FAIL_CLOSED",
    }
)

SHA256_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class HomologationVerifierError(ValueError):
    """Erro fail-closed lançado quando a verificação do pacote de homologação falha."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class Violation:
    """Violação fail-closed determinística com código canônico do contrato."""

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
            "g12_independent_verifier_rule": G12_INDEPENDENT_VERIFIER_RULE,
            "mode": self.mode,
            "package_id": PACKAGE_ID,
            "package_locks": dict(EXPECTED_PACKAGE_LOCKS),
            "passed": self.passed,
            "pref_pei_disclaimer": PREF_PEI_DISCLAIMER,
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


def _is_valid_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA256_PREFIXED_RE.match(value))


def _is_non_empty_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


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
            "SCHEMA_VALIDATION_FAILED", f"JSON inválido: {exc}"
        ) from exc


def load_strict_json_file(path: Path) -> tuple[dict[str, Any], str]:
    """Lê arquivo JSON como objeto estrito e retorna `(objeto, sha256:<hex>)`."""
    if not path.is_file():
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"arquivo JSON obrigatório ausente: {path}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"falha ao ler arquivo {path}: {exc}",
        ) from exc

    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"UTF-8 inválido em {path}: {exc}",
        ) from exc

    parsed = loads_strict_json(raw_text)
    if not isinstance(parsed, dict):
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"raiz JSON deve ser objeto em {path}",
        )
    return parsed, digest


def _is_inside_conditional_branch(pointer: str) -> bool:
    if not pointer:
        return False
    segments = pointer.strip("/").split("/")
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
                        "SCHEMA_NOT_CLOSED",
                        f"nó de objeto sem additionalProperties=false em {pointer or '/'}",
                    )
                )
        for key, value in node.items():
            if key == "x-aos-contract":
                continue
            child_ptr = f"{pointer}/{key}"
            _check_all_object_nodes_closed(value, child_ptr, violations)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_all_object_nodes_closed(item, f"{pointer}/{idx}", violations)


def validate_schema_contract(schema: dict[str, Any]) -> list[Violation]:
    """Valida fechamento Draft 2020-12 e travas normativas do schema fechado."""
    violations: list[Violation] = []

    if schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            Violation(
                "SCHEMA_DRAFT_INVALID",
                f"$schema deve ser {JSON_SCHEMA_DRAFT_2020_12!r}, obtido {schema.get('$schema')!r}",
            )
        )

    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        violations.append(
            Violation("SCHEMA_DRAFT_INVALID", f"schema Draft 2020-12 inválido: {exc.message}")
        )

    _check_all_object_nodes_closed(schema, "", violations)

    meta = schema.get("x-aos-contract")
    if not isinstance(meta, dict):
        violations.append(
            Violation("SCHEMA_METADATA_INVALID", "bloco obrigatório x-aos-contract ausente")
        )
        return violations

    expected_scalars: tuple[tuple[str, str, str], ...] = (
        ("package_id", PACKAGE_ID, "SCHEMA_METADATA_INVALID"),
        ("substrate", CANONICAL_SUBSTRATE, "SCHEMA_METADATA_INVALID"),
        ("epistemic_status", "SPECIFIED_DRAFT", "FALSE_EPISTEMIC_PROMOTION"),
        ("implementation_status", "NOT_AUTHORIZED", "FALSE_EPISTEMIC_PROMOTION"),
        ("tests_status", "NOT_RUN", "FALSE_EPISTEMIC_PROMOTION"),
        ("homologation_status", "NOT_ESTABLISHED", "FALSE_EPISTEMIC_PROMOTION"),
        ("reproduction_status", "PENDING", "FALSE_EPISTEMIC_PROMOTION"),
        ("freeze_status", "FREEZE_NOT_AUTHORIZED", "FREEZE_WITHOUT_HOMOLOGATION"),
        ("pref_pei_epistemic_lock", PREF_PEI_DISCLAIMER, "PREF_PEI_OVERCLAIM_FORBIDDEN"),
        (
            "g12_independent_verifier_rule",
            G12_INDEPENDENT_VERIFIER_RULE,
            "SELF_ATTESTATION_DETECTED",
        ),
    )
    for field_name, expected_val, code in expected_scalars:
        actual = meta.get(field_name)
        if actual != expected_val:
            violations.append(
                Violation(
                    code,
                    f"x-aos-contract.{field_name} deve ser {expected_val!r}, obtido {actual!r}",
                )
            )

    expected_lists: tuple[tuple[str, tuple[str, ...], str], ...] = (
        ("closed_contracts", REQUIRED_CONTRACTS, "SCHEMA_METADATA_INVALID"),
        ("fixtures", REQUIRED_FIXTURES, "SCHEMA_METADATA_INVALID"),
        ("acceptance_criteria", REQUIRED_CRITERIA, "INCOMPLETE_CRITERIA_COVERAGE"),
        ("invariants", REQUIRED_INVARIANTS, "SCHEMA_METADATA_INVALID"),
        ("memory_invariants", REQUIRED_MEMORY_INVARIANTS, "SCHEMA_METADATA_INVALID"),
        ("threats", REQUIRED_THREATS, "SCHEMA_METADATA_INVALID"),
        ("test_levels", REQUIRED_TEST_LEVELS, "SCHEMA_METADATA_INVALID"),
        ("gates", REQUIRED_GATES, "INCOMPLETE_GATE_COVERAGE"),
    )
    for field_name, expected_items, code in expected_lists:
        actual = meta.get(field_name)
        if not isinstance(actual, list) or tuple(actual) != expected_items:
            violations.append(
                Violation(
                    code,
                    f"x-aos-contract.{field_name} diverge do inventário normativo fechado "
                    f"(esperado {len(expected_items)} itens)",
                )
            )

    return violations


def _classify_schema_error(err: ValidationError) -> str:
    if err.validator == "additionalProperties":
        return "UNKNOWN_FIELD_REJECTED"

    path_parts = [str(part) for part in err.absolute_path]
    joined = "/".join(path_parts)

    if any(
        token in joined
        for token in (
            "pref_pei_is_cryptographic_proof",
            "pref_pei_is_formal_non_leakage_guarantee",
            "pref_pei_disclaimer",
        )
    ):
        return "PREF_PEI_OVERCLAIM_FORBIDDEN"
    if "evidence_sha256" in joined or "evidence_bundle_sha256" in joined:
        return "MISSING_EVIDENCE_SHA256"
    if "freeze" in joined:
        return "FREEZE_WITHOUT_HOMOLOGATION"
    if "self_attestation_allowed" in joined or "independent_verifier_required" in joined:
        return "SELF_ATTESTATION_DETECTED"
    if "gate_evaluations" in joined:
        return "INCOMPLETE_GATE_COVERAGE"
    if "acceptance_criteria_results" in joined:
        return "INCOMPLETE_CRITERIA_COVERAGE"
    if "violation_codes" in joined or "report_verdict" in joined:
        return "FALSE_EPISTEMIC_PROMOTION"
    if "declared_epistemic_status" in joined or "homologation" in joined:
        return "FALSE_EPISTEMIC_PROMOTION"
    return "SCHEMA_VALIDATION_FAILED"


def _format_error_path(err: ValidationError) -> str:
    if not err.absolute_path:
        return "/"
    return "/" + "/".join(str(part) for part in err.absolute_path)


def verify_homologation_report(
    schema: dict[str, Any],
    envelope: Any,
    *,
    schema_path: str = DEFAULT_SCHEMA_REL.as_posix(),
    schema_sha256: str = "",
) -> VerificationReport:
    """Valida um envelope `HOMOLOGATION-REPORT` contra o schema e regras semânticas fail-closed."""
    violations: list[Violation] = []

    schema_violations = validate_schema_contract(schema)
    violations.extend(schema_violations)

    if not isinstance(envelope, dict):
        violations.append(
            Violation(
                "SCHEMA_VALIDATION_FAILED",
                "envelope HOMOLOGATION-REPORT deve ser um objeto JSON",
            )
        )
        return VerificationReport(
            mode="report",
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            schema_path=schema_path,
            schema_sha256=schema_sha256,
            violations=tuple(sorted(violations, key=lambda v: (v.code, v.message))),
        )

    if not schema_violations:
        validator = Draft202012Validator(schema)
        for err in sorted(
            validator.iter_errors(envelope), key=lambda e: str(list(e.absolute_path))
        ):
            violations.append(
                Violation(
                    _classify_schema_error(err),
                    f"schema violation em {_format_error_path(err)}: {err.message}",
                )
            )

    # 1. Travas epistêmicas PREF/PEI (explícitas, independentes do validador de schema).
    epistemic = envelope.get("epistemic_boundaries")
    if isinstance(epistemic, dict):
        if epistemic.get("pref_pei_is_cryptographic_proof") is not False:
            violations.append(
                Violation(
                    "PREF_PEI_OVERCLAIM_FORBIDDEN",
                    "epistemic_boundaries.pref_pei_is_cryptographic_proof deve ser estritamente false",
                )
            )
        if epistemic.get("pref_pei_is_formal_non_leakage_guarantee") is not False:
            violations.append(
                Violation(
                    "PREF_PEI_OVERCLAIM_FORBIDDEN",
                    "epistemic_boundaries.pref_pei_is_formal_non_leakage_guarantee deve ser estritamente false",
                )
            )
        if epistemic.get("pref_pei_disclaimer") != PREF_PEI_DISCLAIMER:
            violations.append(
                Violation(
                    "PREF_PEI_OVERCLAIM_FORBIDDEN",
                    f"epistemic_boundaries.pref_pei_disclaimer deve ser exatamente {PREF_PEI_DISCLAIMER!r}",
                )
            )
    else:
        violations.append(
            Violation(
                "PREF_PEI_OVERCLAIM_FORBIDDEN",
                "bloco obrigatório epistemic_boundaries ausente ou inválido",
            )
        )

    # 2. Separação de identidades no Gate G12 (rejeição fail-closed de auto-atestação).
    independent = envelope.get("independent_verification")
    if isinstance(independent, dict):
        exec_id = independent.get("executor_identity")
        verifier_id = independent.get("verifier_identity")
        if _is_non_empty_text(exec_id) and _is_non_empty_text(verifier_id):
            if exec_id.strip().lower() == verifier_id.strip().lower():
                violations.append(
                    Violation(
                        "SELF_ATTESTATION_DETECTED",
                        "auto-atestação proibida no Gate G12: verifier_identity deve diferir de executor_identity",
                    )
                )
        if independent.get("self_attestation_allowed") is not False:
            violations.append(
                Violation(
                    "SELF_ATTESTATION_DETECTED",
                    "independent_verification.self_attestation_allowed deve ser estritamente false",
                )
            )
        if independent.get("independent_verifier_required") is not True:
            violations.append(
                Violation(
                    "SELF_ATTESTATION_DETECTED",
                    "independent_verification.independent_verifier_required deve ser estritamente true",
                )
            )
        if (
            independent.get("reproduction_status") == "INDEPENDENTLY_REPRODUCED"
            and independent.get("g12_identity_separation_verified") is not True
        ):
            violations.append(
                Violation(
                    "SELF_ATTESTATION_DETECTED",
                    "reproduction_status=INDEPENDENTLY_REPRODUCED exige g12_identity_separation_verified=true",
                )
            )
    else:
        violations.append(
            Violation(
                "SELF_ATTESTATION_DETECTED",
                "bloco obrigatório independent_verification ausente ou inválido",
            )
        )

    # 3. Consistência entre report_verdict e violation_codes.
    verdict = envelope.get("report_verdict")
    reported_violations = envelope.get("violation_codes")
    if isinstance(reported_violations, list):
        if verdict == "REJECTED_FAIL_CLOSED" and len(reported_violations) == 0:
            violations.append(
                Violation(
                    "FALSE_EPISTEMIC_PROMOTION",
                    "report_verdict=REJECTED_FAIL_CLOSED exige violation_codes não vazio",
                )
            )
        if verdict in {"DRAFT_NOT_ESTABLISHED", "HOMOLOGATION_VERIFIED_IN_SCOPE"} and (
            len(reported_violations) > 0
        ):
            violations.append(
                Violation(
                    "FALSE_EPISTEMIC_PROMOTION",
                    f"report_verdict={verdict} exige violation_codes vazio",
                )
            )

    # 4. Cobertura integral e sem duplicatas dos 13 gates G0..G12.
    gates = envelope.get("gate_evaluations")
    seen_gates: set[str] = set()
    gates_verified = 0
    if isinstance(gates, list):
        for gate in gates:
            if not isinstance(gate, dict):
                violations.append(
                    Violation(
                        "INCOMPLETE_GATE_COVERAGE",
                        "entrada inválida em gate_evaluations (esperado objeto)",
                    )
                )
                continue
            gid = gate.get("gate_id")
            if not isinstance(gid, str):
                violations.append(
                    Violation("INCOMPLETE_GATE_COVERAGE", "gate_id ausente em gate_evaluations")
                )
                continue
            if gid in seen_gates:
                violations.append(
                    Violation(
                        "INCOMPLETE_GATE_COVERAGE", f"gate duplicado em gate_evaluations: {gid}"
                    )
                )
            seen_gates.add(gid)
            g_status = gate.get("status")
            g_sha = gate.get("evidence_sha256")
            if g_status == "VERIFIED_IN_SCOPE":
                gates_verified += 1
                if not _is_valid_sha256(g_sha):
                    violations.append(
                        Violation(
                            "MISSING_EVIDENCE_SHA256",
                            f"gate {gid} marcado como VERIFIED_IN_SCOPE sem evidence_sha256 válido",
                        )
                    )
        missing_gates = [g for g in REQUIRED_GATES if g not in seen_gates]
        if missing_gates:
            violations.append(
                Violation(
                    "INCOMPLETE_GATE_COVERAGE",
                    f"cobertura incompleta de gates G0..G12; ausentes: {', '.join(missing_gates)}",
                )
            )
    else:
        violations.append(
            Violation("INCOMPLETE_GATE_COVERAGE", "gate_evaluations ausente ou não é lista")
        )

    # 5. Cobertura integral e sem duplicatas dos 20 critérios AOS-AC01..AC20.
    criteria = envelope.get("acceptance_criteria_results")
    seen_criteria: set[str] = set()
    criteria_verified = 0
    if isinstance(criteria, list):
        for item in criteria:
            if not isinstance(item, dict):
                violations.append(
                    Violation(
                        "INCOMPLETE_CRITERIA_COVERAGE",
                        "entrada inválida em acceptance_criteria_results (esperado objeto)",
                    )
                )
                continue
            cid = item.get("criterion_id")
            if not isinstance(cid, str):
                violations.append(
                    Violation(
                        "INCOMPLETE_CRITERIA_COVERAGE",
                        "criterion_id ausente em acceptance_criteria_results",
                    )
                )
                continue
            if cid in seen_criteria:
                violations.append(
                    Violation(
                        "INCOMPLETE_CRITERIA_COVERAGE",
                        f"critério duplicado em acceptance_criteria_results: {cid}",
                    )
                )
            seen_criteria.add(cid)
            c_status = item.get("status")
            c_sha = item.get("evidence_sha256")
            if c_status == "VERIFIED_IN_SCOPE":
                criteria_verified += 1
                if not _is_valid_sha256(c_sha):
                    violations.append(
                        Violation(
                            "MISSING_EVIDENCE_SHA256",
                            f"critério {cid} promovido para VERIFIED_IN_SCOPE sem evidence_sha256 válido",
                        )
                    )
        missing_criteria = [c for c in REQUIRED_CRITERIA if c not in seen_criteria]
        if missing_criteria:
            violations.append(
                Violation(
                    "INCOMPLETE_CRITERIA_COVERAGE",
                    "cobertura incompleta de critérios AOS-AC01..AC20; ausentes: "
                    + ", ".join(missing_criteria),
                )
            )
    else:
        violations.append(
            Violation(
                "INCOMPLETE_CRITERIA_COVERAGE",
                "acceptance_criteria_results ausente ou não é lista",
            )
        )

    # 6. Consistência de promoção epistêmica, homologação e freeze (AOS-I20).
    pkg_status = (
        envelope.get("package_status") if isinstance(envelope.get("package_status"), dict) else {}
    )
    declared_epistemic = (
        epistemic.get("declared_epistemic_status") if isinstance(epistemic, dict) else None
    )
    homologation_state = pkg_status.get("homologation")
    pkg_freeze_state = pkg_status.get("freeze")
    epistemic_freeze_state = epistemic.get("freeze_status") if isinstance(epistemic, dict) else None

    is_freeze_promoted = (
        epistemic_freeze_state == "FREEZE_AUTHORIZED" or pkg_freeze_state == "FREEZE_AUTHORIZED"
    )
    is_promoted = (
        verdict == "HOMOLOGATION_VERIFIED_IN_SCOPE"
        or declared_epistemic == "VERIFIED_IN_SCOPE"
        or homologation_state == "HOMOLOGATION_ESTABLISHED"
        or is_freeze_promoted
    )

    if is_freeze_promoted:
        if epistemic_freeze_state != "FREEZE_AUTHORIZED" or pkg_freeze_state != "FREEZE_AUTHORIZED":
            violations.append(
                Violation(
                    "FREEZE_WITHOUT_HOMOLOGATION",
                    "FREEZE_AUTHORIZED exige concordância entre package_status.freeze e epistemic_boundaries.freeze_status",
                )
            )
        if homologation_state != "HOMOLOGATION_ESTABLISHED" or (
            pkg_status.get("reproduction") != "INDEPENDENTLY_REPRODUCED"
        ):
            violations.append(
                Violation(
                    "FREEZE_WITHOUT_HOMOLOGATION",
                    "FREEZE_AUTHORIZED proibido sem homologation=HOMOLOGATION_ESTABLISHED e reproduction=INDEPENDENTLY_REPRODUCED",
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
        if isinstance(independent, dict):
            if independent.get("g12_identity_separation_verified") is not True:
                violations.append(
                    Violation(
                        "SELF_ATTESTATION_DETECTED",
                        "promoção exige g12_identity_separation_verified=true no Gate G12",
                    )
                )
            if independent.get("reproduction_status") != "INDEPENDENTLY_REPRODUCED":
                violations.append(
                    Violation(
                        "FALSE_EPISTEMIC_PROMOTION",
                        "promoção exige independent_verification.reproduction_status=INDEPENDENTLY_REPRODUCED",
                    )
                )
            if not _is_valid_sha256(independent.get("evidence_bundle_sha256")):
                violations.append(
                    Violation(
                        "MISSING_EVIDENCE_SHA256",
                        "promoção exige independent_verification.evidence_bundle_sha256 válido",
                    )
                )
        if isinstance(epistemic, dict) and not _is_non_empty_text(
            epistemic.get("homologation_report_ref")
        ):
            violations.append(
                Violation(
                    "FALSE_EPISTEMIC_PROMOTION",
                    "promoção exige epistemic_boundaries.homologation_report_ref não vazio",
                )
            )
        if isinstance(gates, list):
            for gate in gates:
                if not isinstance(gate, dict):
                    continue
                gid = gate.get("gate_id", "?")
                if gate.get("status") != "VERIFIED_IN_SCOPE" or not _is_valid_sha256(
                    gate.get("evidence_sha256")
                ):
                    violations.append(
                        Violation(
                            "MISSING_EVIDENCE_SHA256",
                            f"promoção exige gate {gid} em VERIFIED_IN_SCOPE com evidence_sha256 válido",
                        )
                    )
        if isinstance(criteria, list):
            for item in criteria:
                if not isinstance(item, dict):
                    continue
                cid = item.get("criterion_id", "?")
                if item.get("status") != "VERIFIED_IN_SCOPE" or not _is_valid_sha256(
                    item.get("evidence_sha256")
                ):
                    violations.append(
                        Violation(
                            "FORGED_AC_PROMOTION",
                            f"promoção exige critério {cid} em VERIFIED_IN_SCOPE com evidence_sha256 válido",
                        )
                    )
    else:
        if isinstance(criteria, list):
            for item in criteria:
                if not isinstance(item, dict):
                    continue
                cid = item.get("criterion_id", "?")
                if item.get("status") == "VERIFIED_IN_SCOPE":
                    violations.append(
                        Violation(
                            "FORGED_AC_PROMOTION",
                            f"critério {cid} não pode ser promovido para VERIFIED_IN_SCOPE sem relatório de homologação válido",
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
            "criteria_total": len(seen_criteria),
            "criteria_verified": criteria_verified,
            "declared_epistemic_status": declared_epistemic,
            "freeze_status": epistemic_freeze_state,
            "gates_total": len(seen_gates),
            "gates_verified": gates_verified,
            "homologation_status": homologation_state,
            "report_id": envelope.get("report_id"),
            "report_verdict": verdict,
        },
    )


def _dedupe_and_sort_violations(violations: list[Violation]) -> tuple[Violation, ...]:
    unique = {(v.code, v.message): v for v in violations}
    return tuple(unique[key] for key in sorted(unique))


def verify_schema_file(schema_path: Path) -> VerificationReport:
    """Valida apenas o schema fechado em disco."""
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
    """Valida um arquivo JSON contendo um envelope `HOMOLOGATION-REPORT`."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    envelope, _ = load_strict_json_file(report_path)
    return verify_homologation_report(
        schema,
        envelope,
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
    )


def build_homologation_report_fixture(*, verified: bool) -> dict[str, Any]:
    """Constrói uma fixture determinística canônica em memória para `HOMOLOGATION-REPORT`."""
    sha = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    gate_evaluations: list[dict[str, Any]] = []
    for gate in REQUIRED_GATES:
        if verified:
            g_status = "VERIFIED_IN_SCOPE"
            g_sha: str | None = sha
        else:
            if gate == "G0":
                g_status = "SPECIFIED_DRAFT"
            elif gate == "G11":
                g_status = "NOT_ESTABLISHED"
            elif gate == "G12":
                g_status = "PENDING"
            else:
                g_status = "NOT_STARTED"
            g_sha = None
        gate_evaluations.append(
            {
                "gate_id": gate,
                "status": g_status,
                "evidence_sha256": g_sha,
            }
        )

    acceptance_criteria_results: list[dict[str, Any]] = []
    for idx, cid in enumerate(REQUIRED_CRITERIA, start=1):
        gate = REQUIRED_GATES[(idx - 1) % len(REQUIRED_GATES)]
        contract = REQUIRED_CONTRACTS[(idx - 1) % len(REQUIRED_CONTRACTS)]
        mem_invs = ["AOS-MEM-I01", "AOS-MEM-I02"] if idx in {7, 8} else []
        acceptance_criteria_results.append(
            {
                "criterion_id": cid,
                "status": "VERIFIED_IN_SCOPE" if verified else "NOT_RUN",
                "gates": [gate],
                "contracts": [contract],
                "invariants": [f"AOS-I{idx:02d}"],
                "memory_invariants": mem_invs,
                "threats": [f"AOS-T{idx:02d}"],
                "fixtures": [f"AOS-FX-{idx:03d}"],
                "test_levels": ["T0", "T1"],
                "evidence_sha256": f"sha256:{idx:064x}" if verified else None,
            }
        )

    return {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "package_id": PACKAGE_ID,
        "envelope_kind": ENVELOPE_KIND,
        "substrate": CANONICAL_SUBSTRATE,
        "report_id": (
            "aos-homologation-report-verified-0001"
            if verified
            else "aos-homologation-report-draft-0001"
        ),
        "package_status": {
            "architecture": "APPROVED_G0" if verified else "SPECIFIED_DRAFT",
            "implementation": "IMPLEMENTED_IN_SCOPE" if verified else "NOT_AUTHORIZED",
            "tests": "EXECUTED_T0_T7" if verified else "NOT_RUN",
            "homologation": "HOMOLOGATION_ESTABLISHED" if verified else "NOT_ESTABLISHED",
            "reproduction": "INDEPENDENTLY_REPRODUCED" if verified else "PENDING",
            "freeze": "FREEZE_NOT_AUTHORIZED" if verified else "NOT_AUTHORIZED",
        },
        "independent_verification": {
            "executor_identity": "aos-executor-ci-runner-01",
            "verifier_identity": "aos-independent-verifier-lab-02",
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
                "aos-homologation-report-verified-0001" if verified else None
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
    tuple[str, bool, bool, str | None, Callable[[dict[str, Any]], None]], ...
]:
    """Retorna vetores determinísticos `(case_id, use_verified_base, expect_pass, expected_code, mutator)`."""

    def _noop(_payload: dict[str, Any]) -> None:
        return None

    def _explicit_rejected(payload: dict[str, Any]) -> None:
        payload["report_verdict"] = "REJECTED_FAIL_CLOSED"
        payload["violation_codes"] = ["SELF_ATTESTATION_DETECTED"]

    def _self_attestation_exact(payload: dict[str, Any]) -> None:
        payload["independent_verification"]["verifier_identity"] = payload[
            "independent_verification"
        ]["executor_identity"]

    def _self_attestation_case_space(payload: dict[str, Any]) -> None:
        exec_id = payload["independent_verification"]["executor_identity"]
        payload["independent_verification"]["verifier_identity"] = f"  {exec_id.upper()}  "

    def _missing_ac_sha256(payload: dict[str, Any]) -> None:
        payload["acceptance_criteria_results"][0]["evidence_sha256"] = None

    def _invalid_ac_sha256(payload: dict[str, Any]) -> None:
        payload["acceptance_criteria_results"][5]["evidence_sha256"] = "sha256:not-a-valid-digest"

    def _forged_ac_in_draft(payload: dict[str, Any]) -> None:
        payload["acceptance_criteria_results"][0]["status"] = "VERIFIED_IN_SCOPE"
        payload["acceptance_criteria_results"][0]["evidence_sha256"] = "sha256:" + "a" * 64

    def _pref_pei_bool_tampered(payload: dict[str, Any]) -> None:
        payload["epistemic_boundaries"]["pref_pei_is_cryptographic_proof"] = True

    def _pref_pei_disclaimer_tampered(payload: dict[str, Any]) -> None:
        payload["epistemic_boundaries"]["pref_pei_disclaimer"] = "PREF/PEI é prova criptográfica"

    def _rejected_empty_violations(payload: dict[str, Any]) -> None:
        payload["report_verdict"] = "REJECTED_FAIL_CLOSED"
        payload["violation_codes"] = []

    def _approved_with_violations(payload: dict[str, Any]) -> None:
        payload["violation_codes"] = ["MISSING_EVIDENCE_SHA256"]

    def _duplicate_ac_incomplete_coverage(payload: dict[str, Any]) -> None:
        payload["acceptance_criteria_results"][-1]["criterion_id"] = "AOS-AC01"

    def _duplicate_gate_incomplete_coverage(payload: dict[str, Any]) -> None:
        payload["gate_evaluations"][-1]["gate_id"] = "G0"

    def _freeze_without_homologation(payload: dict[str, Any]) -> None:
        payload["epistemic_boundaries"]["freeze_status"] = "FREEZE_AUTHORIZED"

    def _unknown_field_root(payload: dict[str, Any]) -> None:
        payload["unexpected_extra_field"] = True

    def _unknown_field_nested(payload: dict[str, Any]) -> None:
        payload["independent_verification"]["bypass_g12"] = True

    return (
        ("positive_draft_not_established", False, True, None, _noop),
        ("positive_verified_in_scope_complete", True, True, None, _noop),
        ("positive_explicit_rejected_fail_closed", False, True, None, _explicit_rejected),
        (
            "negative_self_attestation_exact",
            True,
            False,
            "SELF_ATTESTATION_DETECTED",
            _self_attestation_exact,
        ),
        (
            "negative_self_attestation_case_whitespace",
            True,
            False,
            "SELF_ATTESTATION_DETECTED",
            _self_attestation_case_space,
        ),
        (
            "negative_missing_ac_evidence_sha256",
            True,
            False,
            "MISSING_EVIDENCE_SHA256",
            _missing_ac_sha256,
        ),
        (
            "negative_invalid_ac_evidence_sha256",
            True,
            False,
            "MISSING_EVIDENCE_SHA256",
            _invalid_ac_sha256,
        ),
        (
            "negative_forged_ac_promotion_in_draft",
            False,
            False,
            "FORGED_AC_PROMOTION",
            _forged_ac_in_draft,
        ),
        (
            "negative_pref_pei_boolean_tampered",
            False,
            False,
            "PREF_PEI_OVERCLAIM_FORBIDDEN",
            _pref_pei_bool_tampered,
        ),
        (
            "negative_pref_pei_disclaimer_tampered",
            False,
            False,
            "PREF_PEI_OVERCLAIM_FORBIDDEN",
            _pref_pei_disclaimer_tampered,
        ),
        (
            "negative_rejected_verdict_empty_violations",
            False,
            False,
            "FALSE_EPISTEMIC_PROMOTION",
            _rejected_empty_violations,
        ),
        (
            "negative_approved_verdict_with_violations",
            True,
            False,
            "FALSE_EPISTEMIC_PROMOTION",
            _approved_with_violations,
        ),
        (
            "negative_incomplete_criteria_coverage",
            False,
            False,
            "INCOMPLETE_CRITERIA_COVERAGE",
            _duplicate_ac_incomplete_coverage,
        ),
        (
            "negative_incomplete_gate_coverage",
            False,
            False,
            "INCOMPLETE_GATE_COVERAGE",
            _duplicate_gate_incomplete_coverage,
        ),
        (
            "negative_freeze_without_homologation",
            False,
            False,
            "FREEZE_WITHOUT_HOMOLOGATION",
            _freeze_without_homologation,
        ),
        (
            "negative_unknown_field_root",
            False,
            False,
            "UNKNOWN_FIELD_REJECTED",
            _unknown_field_root,
        ),
        (
            "negative_unknown_field_nested",
            False,
            False,
            "UNKNOWN_FIELD_REJECTED",
            _unknown_field_nested,
        ),
    )


def run_self_test(schema_path: Path) -> VerificationReport:
    """Executa auto-teste determinístico offline e fail-closed com fixtures em memória."""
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

    draft_base = build_homologation_report_fixture(verified=False)
    verified_base = build_homologation_report_fixture(verified=True)
    case_records: list[dict[str, Any]] = []
    cases_passed = 0
    cases_failed = 0

    for case_id, use_verified, expect_pass, expected_code, mutator in _make_self_test_cases():
        candidate = copy.deepcopy(verified_base if use_verified else draft_base)
        mutator(candidate)
        case_report = verify_homologation_report(
            schema,
            candidate,
            schema_path=schema_path.as_posix(),
            schema_sha256=schema_sha256,
        )
        observed_codes = sorted({v.code for v in case_report.violations})
        if expect_pass:
            case_ok = case_report.passed and not observed_codes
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
                    expected_code or "SELF_TEST_FAILED",
                    f"falha no auto-teste {case_id!r}: esperado passed={expect_pass} "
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
    passed = not sorted_violations and cases_failed == 0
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


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI determinístico offline do pacote "
            "AOS-HOMOLOGATION-PACKAGE-v0.1 (fail-closed)."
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
        "--report",
        type=Path,
        default=None,
        help="Caminho para arquivo JSON contendo um envelope HOMOLOGATION-REPORT a validar.",
    )
    parser.add_argument(
        "--check-schema",
        action="store_true",
        help="Valida apenas o schema fechado do pacote (modo padrão se --report e --self-test forem omitidos).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa auto-teste determinístico offline (fail-closed) sobre o schema fechado "
            "e fixtures positivas/negativas em memória de HOMOLOGATION-REPORT."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite resumo determinístico em JSON.",
    )
    return parser


def format_report_json(report: VerificationReport) -> str:
    """Serializa o relatório em JSON determinístico (chaves ordenadas)."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False)


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    schema_path = args.schema if args.schema is not None else (args.repo_root / DEFAULT_SCHEMA_REL)
    mode = (
        "self_test"
        if args.self_test
        else ("report" if args.report is not None and not args.check_schema else "schema_only")
    )

    try:
        if args.self_test:
            if args.report is not None or args.check_schema:
                raise HomologationVerifierError(
                    "INVALID_CLI_ARGS",
                    "--self-test não pode ser combinado com --report ou --check-schema",
                )
            report = run_self_test(schema_path)
        elif args.report is not None:
            if args.check_schema:
                raise HomologationVerifierError(
                    "INVALID_CLI_ARGS",
                    "--report não pode ser combinado com --check-schema",
                )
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
