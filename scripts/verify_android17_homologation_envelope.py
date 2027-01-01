#!/usr/bin/env python3
"""Interface pública e contrato CLI do verificador offline fail-closed do envelope Android 17.

Valida envelopes de homologação individual Android 17 QPR2 contra:
- `docs/contracts/android17-homologation-envelope-v0.1.schema.json` (JSON Schema Draft 2020-12
  fechado com `additionalProperties: false`);
- `docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json` (referência estritamente somente
  leitura, propriedade do loop `dHi93Ie89Sc`, sob política `READ_ONLY_NO_MUTATION`).

Compatível com `python3 -O` (zero uso de `assert` nu em lógica de validação).
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[1]
DEFAULT_ENVELOPE_SCHEMA_REL = Path(
    "docs/contracts/android17-homologation-envelope-v0.1.schema.json"
)
DEFAULT_AOS_PACKAGE_SCHEMA_REL = Path("docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json")

JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
CONTRACT_ID = "ARKHE-ANDROID17-HOMOLOGATION-ENVELOPE-v0.1"
PROTOCOL_ID = "ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1"
ENVELOPE_VERSION = "arkhe.android17.homologation.envelope.v0.1"
VERIFIER_REPORT_SCHEMA_VERSION = "arkhe.android17.homologation.verifier_report.v0.1"

AOS_READ_ONLY_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json"
)
AOS_READ_ONLY_SCHEMA_PATH = "docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json"
AOS_READ_ONLY_OWNER_LOOP_ID = "dHi93Ie89Sc"
AOS_READ_ONLY_ACCESS_MODE = "READ_ONLY"
AOS_READ_ONLY_MUTATION_POLICY = "READ_ONLY_NO_MUTATION"
AOS_READ_ONLY_TARGET_PACKAGE_ID = "AOS-HOMOLOGATION-PACKAGE"
AOS_READ_ONLY_TARGET_ENVELOPE_KIND = "HOMOLOGATION-REPORT"

AACA_TARGET_SYSTEM = "AACA"
AACA_TARGET_LOOP_ID = "u9d5cRrs1Gw"
EVALUATION_SEPARATION_RULE = "SELF_EVALUATION != INDEPENDENT_VALIDATION"

REQUIRED_DOMAINS: tuple[str, ...] = tuple(f"DOM-{i:02d}" for i in range(1, 17))
REQUIRED_EVIDENCE_IDS: tuple[str, ...] = tuple(f"EV-{i:02d}" for i in range(1, 19))
VALID_VERIFICATION_STATES: tuple[str, ...] = (
    "NOT_RUN",
    "COLLECTED",
    "VERIFIED_WITHIN_SCOPE",
    "INDETERMINATE",
)

FORBIDDEN_DEVICE_SOC_NAMES: tuple[str, ...] = (
    "Pixel",
    "Tensor",
    "Snapdragon",
    "MediaTek",
)

# Catálogo fechado de códigos de erro fail-closed (`AND_HOM_*`).
AND_HOM_SCHEMA_ERROR = "AND_HOM_SCHEMA_ERROR"
AND_HOM_AOS_REF_MISMATCH = "AND_HOM_AOS_REF_MISMATCH"
AND_HOM_EPISTEMIC_LOCK_VIOLATION = "AND_HOM_EPISTEMIC_LOCK_VIOLATION"
AND_HOM_SELF_EVALUATION_DETECTED = "AND_HOM_SELF_EVALUATION_DETECTED"
AND_HOM_DOMAIN_COVERAGE_INVALID = "AND_HOM_DOMAIN_COVERAGE_INVALID"
AND_HOM_EVIDENCE_MANIFEST_INVALID = "AND_HOM_EVIDENCE_MANIFEST_INVALID"
AND_HOM_DIGEST_INVALID = "AND_HOM_DIGEST_INVALID"
AND_HOM_UNKNOWN_FIELD = "AND_HOM_UNKNOWN_FIELD"
AND_HOM_FORBIDDEN_HARDWARE_NAME = "AND_HOM_FORBIDDEN_HARDWARE_NAME"
AND_HOM_CLI_USAGE_ERROR = "AND_HOM_CLI_USAGE_ERROR"
AND_HOM_IO_ERROR = "AND_HOM_IO_ERROR"
AND_HOM_SELF_TEST_FAILED = "AND_HOM_SELF_TEST_FAILED"

CLOSED_ERROR_CODES: frozenset[str] = frozenset(
    {
        AND_HOM_SCHEMA_ERROR,
        AND_HOM_AOS_REF_MISMATCH,
        AND_HOM_EPISTEMIC_LOCK_VIOLATION,
        AND_HOM_SELF_EVALUATION_DETECTED,
        AND_HOM_DOMAIN_COVERAGE_INVALID,
        AND_HOM_EVIDENCE_MANIFEST_INVALID,
        AND_HOM_DIGEST_INVALID,
        AND_HOM_UNKNOWN_FIELD,
        AND_HOM_FORBIDDEN_HARDWARE_NAME,
        AND_HOM_CLI_USAGE_ERROR,
        AND_HOM_IO_ERROR,
        AND_HOM_SELF_TEST_FAILED,
    }
)


class HomologationEnvelopeVerifierError(ValueError):
    """Erro fail-closed com código fechado `AND_HOM_*`."""

    def __init__(self, code: str, message: str) -> None:
        normalized_code = code if code in CLOSED_ERROR_CODES else AND_HOM_SCHEMA_ERROR
        super().__init__(f"{normalized_code}: {message}")
        self.code = normalized_code
        self.message = message


@dataclass(frozen=True)
class EnvelopeViolation:
    """Violação fail-closed determinística emitida pelo verificador."""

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
    """Resultado individual de um vetor positivo ou negativo no modo `--self-test`."""

    name: str
    expected_valid: bool
    passed: bool
    expected_codes: tuple[str, ...]
    observed_codes: tuple[str, ...]
    details: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "expected_valid": self.expected_valid,
            "passed": self.passed,
            "expected_codes": list(self.expected_codes),
            "observed_codes": list(self.observed_codes),
            "details": self.details,
        }


@dataclass(frozen=True)
class EnvelopeVerificationResult:
    """Resultado JSON determinístico emitido pelo verificador do envelope Android 17."""

    mode: str
    passed: bool
    status: str
    contract_id: str
    envelope_version: str
    protocol_id: str
    envelope_schema_path: str
    envelope_schema_sha256: str
    aos_package_schema_path: str
    aos_package_schema_sha256: str
    aos_reference_policy: str
    jsonschema_draft202012_active: bool
    python_optimize: bool
    violations: tuple[EnvelopeViolation, ...]
    self_test_vectors: tuple[SelfTestVectorResult, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "aos_package_schema_path": self.aos_package_schema_path,
            "aos_package_schema_sha256": self.aos_package_schema_sha256,
            "aos_reference_policy": self.aos_reference_policy,
            "contract_id": self.contract_id,
            "envelope_schema_path": self.envelope_schema_path,
            "envelope_schema_sha256": self.envelope_schema_sha256,
            "envelope_version": self.envelope_version,
            "evaluation_separation_rule": EVALUATION_SEPARATION_RULE,
            "jsonschema_draft202012_active": self.jsonschema_draft202012_active,
            "mode": self.mode,
            "passed": self.passed,
            "protocol_id": self.protocol_id,
            "python_optimize": self.python_optimize,
            "schema_version": VERIFIER_REPORT_SCHEMA_VERSION,
            "status": self.status,
            "violations": [violation.to_dict() for violation in self.violations],
        }
        if self.self_test_vectors:
            negative_count = sum(1 for vec in self.self_test_vectors if not vec.expected_valid)
            positive_count = sum(1 for vec in self.self_test_vectors if vec.expected_valid)
            payload["self_test_summary"] = {
                "negative_vectors": negative_count,
                "passed_vectors": sum(1 for vec in self.self_test_vectors if vec.passed),
                "positive_vectors": positive_count,
                "total_vectors": len(self.self_test_vectors),
                "vectors": [vec.to_dict() for vec in self.self_test_vectors],
            }
        return payload


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI offline fail-closed para o envelope de homologação individual "
            "Android 17 (ARKHE-ANDROID17-HOMOLOGATION-ENVELOPE-v0.1, compatível com python3 -O)."
        )
    )
    parser.add_argument(
        "--envelope",
        type=Path,
        default=None,
        help="Caminho para o arquivo JSON do envelope de homologação Android 17 a validar.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa autoteste determinístico offline contra o schema Draft 2020-12, "
            "a referência somente leitura AOS-HOMOLOGATION-PACKAGE e vetores positivos/negativos."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emite o resultado estruturado em JSON determinístico na saída padrão.",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=None,
        help=(
            "Caminho opcional para android17-homologation-envelope-v0.1.schema.json "
            "(padrão: docs/contracts/android17-homologation-envelope-v0.1.schema.json)."
        ),
    )
    parser.add_argument(
        "--aos-schema",
        type=Path,
        default=None,
        help=(
            "Caminho opcional somente leitura para AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json "
            "(padrão: docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json)."
        ),
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT_DEFAULT,
        help="Raiz opcional do repositório arkhe-os.",
    )
    return parser


def verify_envelope_payload(
    payload: Any,
    *,
    schema_path: Path | None = None,
    aos_schema_path: Path | None = None,
    repo_root: Path | None = None,
) -> EnvelopeVerificationResult:
    """Valida em memória um payload de envelope Android 17 contra o schema e invariantes."""
    raise NotImplementedError("Implementação pendente no Commit 2.")


def verify_envelope_file(
    envelope_path: Path,
    *,
    schema_path: Path | None = None,
    aos_schema_path: Path | None = None,
    repo_root: Path | None = None,
) -> EnvelopeVerificationResult:
    """Lê e valida um arquivo JSON de envelope Android 17 em modo fail-closed."""
    raise NotImplementedError("Implementação pendente no Commit 2.")


def run_self_test(
    *,
    schema_path: Path | None = None,
    aos_schema_path: Path | None = None,
    repo_root: Path | None = None,
) -> EnvelopeVerificationResult:
    """Executa bateria offline determinística de autoteste fail-closed (`--self-test`)."""
    raise NotImplementedError("Implementação pendente no Commit 2.")


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do verificador offline fail-closed."""
    raise NotImplementedError("Implementação pendente no Commit 2.")


if __name__ == "__main__":
    raise SystemExit(main())
