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
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CONTRACT_ID = "ARKHE-ANDROID17-HOMOLOGATION-ENVELOPE-v0.1"
ENVELOPE_VERSION = "arkhe.android17.homologation.envelope.v0.1"
PROTOCOL_ID = "ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1"
VERIFIER_REPORT_SCHEMA_VERSION = "arkhe.android17.homologation.envelope.verifier_report.v0.1"
DEFAULT_SCHEMA_REL = Path("docs/contracts/android17-homologation-envelope-v0.1.schema.json")
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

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


def verify_envelope_payload(payload: Any, schema_path: Path) -> VerificationReport:
    """Valida um payload de envelope contra o JSON Schema Draft 2020-12."""
    raise EnvelopeVerifierError(
        "NOT_IMPLEMENTED",
        f"validação Draft 2020-12 pendente de implementação (schema={schema_path.as_posix()})",
    )


def verify_envelope_file(envelope_path: Path, schema_path: Path) -> VerificationReport:
    """Lê e valida um arquivo JSON de envelope de homologação Android 17."""
    raise EnvelopeVerifierError(
        "NOT_IMPLEMENTED",
        (
            "leitura e validação de arquivo de envelope pendente de implementação "
            f"(envelope={envelope_path.as_posix()}, schema={schema_path.as_posix()})"
        ),
    )


def run_self_test(schema_path: Path) -> VerificationReport:
    """Executa autoteste determinístico offline com os 4 vetores mínimos."""
    raise EnvelopeVerifierError(
        "NOT_IMPLEMENTED",
        f"autoteste de 4 vetores pendente de implementação (schema={schema_path.as_posix()})",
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
