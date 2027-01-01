#!/usr/bin/env python3
"""Verificador CLI offline fail-closed do envelope de homologação Android 17 (v0.1).

Delega a validação estrutural ao `jsonschema.Draft202012Validator` sobre
`docs/contracts/android17-homologation-envelope-v0.1.schema.json`, expondo
`--envelope`, `--self-test` e `--json` de forma compatível com `python3 -O`
(sem uso de `assert` nu).

Contrato de códigos de saída:
- `0` (`EXIT_OK`): envelope válido ou autoteste (`--self-test`) aprovado.
- `1` (`EXIT_FAIL_CLOSED`): violação fail-closed de schema/envelope/autoteste,
  erro de leitura/JSON ou conflito de argumentos CLI.
- `2` (`EXIT_USAGE_ERROR`): erro de sintaxe de linha de comando (`argparse`).
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

CONTRACT_ID = "ARKHE-ANDROID17-HOMOLOGATION-ENVELOPE-v0.1"
ENVELOPE_VERSION = "arkhe.android17.homologation.envelope.v0.1"
PROTOCOL_ID = "ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1"
VERIFIER_REPORT_SCHEMA_VERSION = "arkhe.android17.homologation.envelope.verifier_report.v0.1"
DEFAULT_SCHEMA_REL = Path("docs/contracts/android17-homologation-envelope-v0.1.schema.json")
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

REQUIRED_DOMAINS: tuple[str, ...] = tuple(f"DOM-{i:02d}" for i in range(1, 17))
REQUIRED_EVIDENCE_IDS: tuple[str, ...] = tuple(f"EV-{i:02d}" for i in range(1, 19))

EXIT_OK = 0
EXIT_FAIL_CLOSED = 1
EXIT_USAGE_ERROR = 2


class EnvelopeVerifierError(ValueError):
    """Erro fail-closed lançado em violações de leitura, CLI ou schema."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class Violation:
    """Violação fail-closed determinística registrada pelo verificador."""

    code: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "path": self.path,
            "message": self.message,
        }


@dataclass(frozen=True)
class SelfTestVectorResult:
    """Resultado individual de um vetor determinístico do modo `--self-test`."""

    vector_id: str
    expected_valid: bool
    actual_valid: bool
    passed: bool
    error_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "vector_id": self.vector_id,
            "expected_valid": self.expected_valid,
            "actual_valid": self.actual_valid,
            "passed": self.passed,
            "error_count": self.error_count,
        }


@dataclass(frozen=True)
class VerificationReport:
    """Relatório determinístico emitido pelo verificador CLI."""

    mode: str
    passed: bool
    status: str
    schema_path: str
    violations: tuple[Violation, ...]
    envelope_path: str | None = None
    self_test_vectors: tuple[SelfTestVectorResult, ...] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "contract_id": CONTRACT_ID,
            "envelope_version": ENVELOPE_VERSION,
            "mode": self.mode,
            "passed": self.passed,
            "protocol_id": PROTOCOL_ID,
            "schema_path": self.schema_path,
            "schema_version": VERIFIER_REPORT_SCHEMA_VERSION,
            "status": self.status,
            "violations": [violation.to_dict() for violation in self.violations],
        }
        if self.envelope_path is not None:
            payload["envelope_path"] = self.envelope_path
        if self.self_test_vectors is not None:
            payload["self_test_vectors"] = [vector.to_dict() for vector in self.self_test_vectors]
        return payload


def format_report_json(report: VerificationReport) -> str:
    """Serializa o relatório em JSON determinístico."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False)


def _reject_non_finite_constant(token: str) -> Any:
    raise EnvelopeVerifierError(
        "JSON_INVALID",
        f"constante numérica não finita proibida em JSON: {token!r}",
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise EnvelopeVerifierError(
                "JSON_INVALID",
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
        raise EnvelopeVerifierError("JSON_INVALID", f"JSON inválido: {exc}") from exc


def load_strict_json_object(path: Path, *, label: str) -> dict[str, Any]:
    """Lê arquivo JSON como objeto estrito sem BOM."""
    if not path.is_file():
        raise EnvelopeVerifierError(
            "FILE_NOT_FOUND",
            f"arquivo {label} obrigatório ausente: {path.as_posix()}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise EnvelopeVerifierError(
            "FILE_READ_ERROR",
            f"falha ao ler arquivo {label} ({path.as_posix()}): {exc}",
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise EnvelopeVerifierError(
            "JSON_INVALID",
            f"UTF-8 BOM proibido em arquivo {label}: {path.as_posix()}",
        )

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EnvelopeVerifierError(
            "JSON_INVALID",
            f"arquivo {label} não está em UTF-8 válido ({path.as_posix()}): {exc}",
        ) from exc

    parsed = loads_strict_json(text)
    if not isinstance(parsed, dict):
        raise EnvelopeVerifierError(
            "JSON_INVALID",
            f"raiz do arquivo {label} deve ser um objeto JSON: {path.as_posix()}",
        )
    return parsed


def _load_validator(schema_path: Path) -> Draft202012Validator:
    """Carrega e valida o JSON Schema Draft 2020-12 em modo fail-closed."""
    schema = load_strict_json_object(schema_path, label="de schema")
    declared_draft = schema.get("$schema")
    if declared_draft != JSON_SCHEMA_DRAFT_2020_12:
        raise EnvelopeVerifierError(
            "SCHEMA_DRAFT_MISMATCH",
            (f"esperado $schema={JSON_SCHEMA_DRAFT_2020_12!r}, encontrado={declared_draft!r}"),
        )
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise EnvelopeVerifierError(
            "SCHEMA_INVALID",
            f"schema Draft 2020-12 inválido ({schema_path.as_posix()}): {exc.message}",
        ) from exc
    return Draft202012Validator(schema)


def _format_json_path(path_parts: Sequence[Any]) -> str:
    rendered = "$"
    for part in path_parts:
        if isinstance(part, int):
            rendered += f"[{part}]"
        else:
            rendered += f".{part}"
    return rendered


def _collect_schema_violations(
    validator: Draft202012Validator,
    payload: Any,
) -> tuple[Violation, ...]:
    errors = sorted(
        validator.iter_errors(payload),
        key=lambda err: (
            _format_json_path(list(err.absolute_path)),
            str(err.validator),
            err.message,
        ),
    )
    return tuple(
        Violation(
            code="SCHEMA_VALIDATION_FAILED",
            path=_format_json_path(list(err.absolute_path)),
            message=err.message,
        )
        for err in errors
    )


def _canonical_valid_homologation_envelope() -> dict[str, Any]:
    """Constrói payload canônico válido conforme android17-homologation-envelope-v0.1.schema.json."""
    return {
        "envelope_version": ENVELOPE_VERSION,
        "protocol_id": PROTOCOL_ID,
        "aos_homologation_package_ref": {
            "schema_id": "https://arkhe.computer/schemas/aos/v1/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json",
            "schema_path": "docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json",
            "owner_loop_id": "dHi93Ie89Sc",
            "access_mode": "READ_ONLY",
            "mutation_policy": "READ_ONLY_NO_MUTATION",
            "target_package_id": "AOS-HOMOLOGATION-PACKAGE",
            "target_envelope_kind": "HOMOLOGATION-REPORT",
        },
        "epistemic_locks": {
            "device_target": "DEVICE_TARGET_NOT_SELECTED",
            "homologation": "HOMOLOGATION_NOT_ESTABLISHED",
            "gki_modification": "GKI_MODIFICATION_NOT_AUTHORIZED",
            "freeze": "FREEZE_NOT_AUTHORIZED",
        },
        "target_tuple": {
            "selection_state": "DEVICE_TARGET_NOT_SELECTED",
            "physical_collection_attested": False,
            "device_class_id": None,
            "hardware_revision_id": None,
            "variant_id": None,
            "firmware_build_id": None,
            "bootloader_version": None,
            "avb_key_fingerprint": None,
        },
        "manifest_lock": {
            "manifest_file": "android17-qpr2-locked.xml",
            "manifest_sha256": None,
            "blocker_ref": "AND-B04",
        },
        "gki_kmi_profile": {
            "gki_version": None,
            "kmi_symbol_list_sha256": None,
            "gki_unmodified": True,
            "blocker_ref": "AND-B06",
        },
        "recovery_preservation": {
            "invariant_ref": "AND-I07",
            "blocker_ref": "AND-B15",
            "kill_switch_p2_verified": False,
            "system_ext_failure_recovery_verified": False,
        },
        "domains": [
            {
                "domain_id": dom_id,
                "status": "NOT_RUN",
                "evidence_refs": [REQUIRED_EVIDENCE_IDS[idx]],
                "evidence_sha256": None,
                "independent_aaca_verified": False,
            }
            for idx, dom_id in enumerate(REQUIRED_DOMAINS)
        ],
        "evidence_manifest": [
            {
                "evidence_id": ev_id,
                "status": "NOT_RUN",
                "linked_domains": [REQUIRED_DOMAINS[idx % len(REQUIRED_DOMAINS)]],
                "artifact_sha256": None,
            }
            for idx, ev_id in enumerate(REQUIRED_EVIDENCE_IDS)
        ],
        "aaca_handoff": {
            "target_system": "AACA",
            "target_loop_id": "u9d5cRrs1Gw",
            "invariant_ref": "AND-I12",
            "blocker_ref": "AND-B16",
            "independent_evaluator_required": True,
            "self_certification_forbidden": True,
            "self_evaluation_equals_independent_validation": False,
            "evaluation_separation_rule": "SELF_EVALUATION != INDEPENDENT_VALIDATION",
            "verdict_status": "NOT_RUN",
            "aaca_verdict_sha256": None,
        },
    }


def _build_self_test_vectors() -> tuple[tuple[str, bool, dict[str, Any]], ...]:
    """Constrói os 4 vetores mínimos determinísticos para `--self-test`."""
    valid_envelope = _canonical_valid_homologation_envelope()

    promoted_homologation = copy.deepcopy(valid_envelope)
    promoted_homologation["epistemic_locks"]["homologation"] = "HOMOLOGATION_ESTABLISHED"

    promoted_device_target = copy.deepcopy(valid_envelope)
    promoted_device_target["epistemic_locks"]["device_target"] = "DEVICE_TARGET_SELECTED"
    promoted_device_target["target_tuple"]["selection_state"] = "DEVICE_TARGET_SELECTED"

    self_evaluation = copy.deepcopy(valid_envelope)
    self_evaluation["aaca_handoff"]["evaluation_separation_rule"] = (
        "SELF_EVALUATION == INDEPENDENT_VALIDATION"
    )
    self_evaluation["aaca_handoff"]["self_evaluation_equals_independent_validation"] = True

    return (
        ("valid_canonical_envelope", True, valid_envelope),
        ("illegal_promotion_homologation_established", False, promoted_homologation),
        ("illegal_promotion_device_target_selected", False, promoted_device_target),
        ("illegal_self_evaluation_promotion", False, self_evaluation),
    )


def verify_envelope_payload(
    payload: Any,
    schema_path: Path,
    *,
    envelope_path: Path | None = None,
) -> VerificationReport:
    """Valida um payload de envelope contra o JSON Schema Draft 2020-12."""
    validator = _load_validator(schema_path)
    violations = _collect_schema_violations(validator, payload)
    passed = len(violations) == 0
    return VerificationReport(
        mode="envelope",
        passed=passed,
        status="VALID" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=schema_path.as_posix(),
        envelope_path=envelope_path.as_posix() if envelope_path is not None else None,
        violations=violations,
    )


def verify_envelope_file(envelope_path: Path, schema_path: Path) -> VerificationReport:
    """Lê e valida um arquivo JSON de envelope de homologação Android 17."""
    payload = load_strict_json_object(envelope_path, label="de envelope")
    return verify_envelope_payload(payload, schema_path, envelope_path=envelope_path)


def run_self_test(schema_path: Path) -> VerificationReport:
    """Executa autoteste determinístico offline com os 4 vetores mínimos (sem `assert` nu)."""
    validator = _load_validator(schema_path)
    vector_results: list[SelfTestVectorResult] = []
    violations: list[Violation] = []

    for vector_id, expected_valid, payload in _build_self_test_vectors():
        vector_violations = _collect_schema_violations(validator, payload)
        actual_valid = len(vector_violations) == 0
        vector_passed = actual_valid is expected_valid
        vector_results.append(
            SelfTestVectorResult(
                vector_id=vector_id,
                expected_valid=expected_valid,
                actual_valid=actual_valid,
                passed=vector_passed,
                error_count=len(vector_violations),
            )
        )
        if not vector_passed:
            violations.append(
                Violation(
                    code="SELF_TEST_VECTOR_FAILED",
                    path=f"$.self_test_vectors.{vector_id}",
                    message=(
                        f"vetor {vector_id!r} divergente: expected_valid={expected_valid}, "
                        f"actual_valid={actual_valid}, error_count={len(vector_violations)}"
                    ),
                )
            )

    passed = len(violations) == 0
    return VerificationReport(
        mode="self_test",
        passed=passed,
        status="SELF_TEST_PASSED" if passed else "SELF_TEST_FAILED",
        schema_path=schema_path.as_posix(),
        violations=tuple(violations),
        self_test_vectors=tuple(vector_results),
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI offline fail-closed do envelope de homologação Android 17 "
            "(ARKHE-ANDROID17-HOMOLOGATION-ENVELOPE-v0.1, compatível com python3 -O)."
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
        help="Caminho opcional para android17-homologation-envelope-v0.1.schema.json.",
    )
    parser.add_argument(
        "--envelope",
        type=Path,
        default=None,
        help="Caminho para arquivo JSON de envelope de homologação Android 17 a validar.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa autoteste determinístico offline (fail-closed) com os 4 vetores "
            "mínimos sob python3 -O."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite relatório determinístico em JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI com contrato fail-closed de códigos de saída."""
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    schema_path = args.schema if args.schema is not None else (args.repo_root / DEFAULT_SCHEMA_REL)
    mode = "self_test" if args.self_test else "envelope"

    try:
        if args.self_test and args.envelope is not None:
            raise EnvelopeVerifierError(
                "CLI_ARGUMENT_CONFLICT",
                "--self-test não pode ser combinado com --envelope",
            )
        if not args.self_test and args.envelope is None:
            raise EnvelopeVerifierError(
                "CLI_ARGUMENT_REQUIRED",
                "informe exatamente um modo: --envelope <arquivo.json> ou --self-test",
            )
        if args.self_test:
            report = run_self_test(schema_path)
        else:
            report = verify_envelope_file(args.envelope, schema_path)
    except EnvelopeVerifierError as exc:
        error_report = VerificationReport(
            mode=mode,
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            schema_path=schema_path.as_posix(),
            envelope_path=args.envelope.as_posix() if args.envelope is not None else None,
            violations=(Violation(code=exc.code, path="$", message=str(exc)),),
        )
        if args.json:
            print(format_report_json(error_report))
        else:
            print(f"FAIL_CLOSED [{exc.code}]: {exc}", file=sys.stderr)
        return EXIT_FAIL_CLOSED

    if args.json:
        print(format_report_json(report))
    else:
        print(f"[{report.status}] {CONTRACT_ID} (mode={report.mode})")
        for violation in report.violations:
            print(f"  - [{violation.code}] {violation.path}: {violation.message}")

    return EXIT_OK if report.passed else EXIT_FAIL_CLOSED


if __name__ == "__main__":
    raise SystemExit(main())
