#!/usr/bin/env python3
"""Verificador CLI offline fail-closed para SPT-Txn Android 17 e paridade com a ponte AOS.

Interface e contrato CLI de validação determinística (compatível com `python3 -O`, zero `assert`
nus) para:
- `docs/contracts/android17-spt-txn-issuance-v0.1.schema.json` (JSON Schema Draft 2020-12 fechado);
- `docs/contracts/android17-aos-bridge-mapping-v0.1.json` (paridade fail-closed Android 17 <-> AOS);
- Referências estritamente somente leitura aos schemas canônicos de `dHi93Ie89Sc`
  (`docs/contracts/AOS-AUTH-001.schema.json` e
  `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`), sem qualquer mutação.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import SchemaError, ValidationError

    _HAS_JSONSCHEMA = True
except ImportError:
    Draft202012Validator = None
    SchemaError = Exception
    ValidationError = Exception
    _HAS_JSONSCHEMA = False

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[1]

DEFAULT_SPT_SCHEMA_REL = Path("docs/contracts/android17-spt-txn-issuance-v0.1.schema.json")
DEFAULT_BRIDGE_MAPPING_REL = Path("docs/contracts/android17-aos-bridge-mapping-v0.1.json")
DEFAULT_AOS_AUTH_SCHEMA_REL = Path("docs/contracts/AOS-AUTH-001.schema.json")
DEFAULT_AOS_PQC_SCHEMA_REL = Path("docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json")

JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
CONTRACT_ID = "ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1"
SPT_SCHEMA_VERSION = "aos.android17.spt-txn.issuance.v0.1"
VERIFIER_REPORT_SCHEMA_VERSION = "arkhe.android17.spt_txn_bridge.verifier_report.v0.1"

AOS_AUTH_SCHEMA_ID = "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json"
AOS_PQC_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
)
AOS_PQC_POLICY_ID = "AOS-PQC-TRANSITION-POLICY-v0.1"
AOS_READ_ONLY_MUTATION_POLICY = "READ_ONLY_NO_MUTATION"
AOS_BRIDGE_MUTATION_POLICY = "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS"

PQC_CUTOFF_DATE = "2028-01-01"
PQC_ED25519_DEPRECATED_UNTIL = "2027-12-31"

EXPECTED_STATUS_LOCKS: dict[str, str] = {
    "SPT_TXN_BINDING": "PROPOSED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "DEVICE_TARGET": "NOT_SELECTED",
    "FREEZE": "NOT_AUTHORIZED",
}

# Catálogo fechado de códigos de violação fail-closed (`AND_SPT_*`).
AND_SPT_MONOTONIC_ARITHMETIC_INVALID = "AND_SPT_MONOTONIC_ARITHMETIC_INVALID"
AND_SPT_DELEGATION_DEPTH_EXCEEDED = "AND_SPT_DELEGATION_DEPTH_EXCEEDED"
AND_SPT_PQC_POST_CUTOFF_EDDSA_FORBIDDEN = "AND_SPT_PQC_POST_CUTOFF_EDDSA_FORBIDDEN"
AND_SPT_BRIDGE_PARITY_MISMATCH = "AND_SPT_BRIDGE_PARITY_MISMATCH"
AND_SPT_UNKNOWN_FIELD = "AND_SPT_UNKNOWN_FIELD"
AND_SPT_AOS_REF_TAMPER = "AND_SPT_AOS_REF_TAMPER"
AND_SPT_SCHEMA_ERROR = "AND_SPT_SCHEMA_ERROR"
AND_SPT_JSON_PARSE_ERROR = "AND_SPT_JSON_PARSE_ERROR"
AND_SPT_CLI_USAGE_ERROR = "AND_SPT_CLI_USAGE_ERROR"
AND_SPT_IO_ERROR = "AND_SPT_IO_ERROR"
AND_SPT_SELF_TEST_FAILED = "AND_SPT_SELF_TEST_FAILED"

CLOSED_VIOLATION_CODES: frozenset[str] = frozenset(
    {
        AND_SPT_MONOTONIC_ARITHMETIC_INVALID,
        AND_SPT_DELEGATION_DEPTH_EXCEEDED,
        AND_SPT_PQC_POST_CUTOFF_EDDSA_FORBIDDEN,
        AND_SPT_BRIDGE_PARITY_MISMATCH,
        AND_SPT_UNKNOWN_FIELD,
        AND_SPT_AOS_REF_TAMPER,
        AND_SPT_SCHEMA_ERROR,
        AND_SPT_JSON_PARSE_ERROR,
        AND_SPT_CLI_USAGE_ERROR,
        AND_SPT_IO_ERROR,
        AND_SPT_SELF_TEST_FAILED,
    }
)


class SptTxnVerifierError(ValueError):
    """Erro fail-closed com código fechado `AND_SPT_*`."""

    def __init__(self, code: str, message: str) -> None:
        normalized_code = code if code in CLOSED_VIOLATION_CODES else AND_SPT_SCHEMA_ERROR
        super().__init__(f"{normalized_code}: {message}")
        self.code = normalized_code
        self.message = message


@dataclass(frozen=True)
class SptTxnViolation:
    """Violação fail-closed determinística emitida pelo verificador."""

    code: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "message": self.message,
            "path": self.path,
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
            "details": self.details,
            "expected_codes": list(self.expected_codes),
            "expected_valid": self.expected_valid,
            "name": self.name,
            "observed_codes": list(self.observed_codes),
            "passed": self.passed,
        }


@dataclass(frozen=True)
class SptTxnVerificationResult:
    """Estrutura determinística do relatório JSON emitido pelo verificador CLI."""

    mode: str
    passed: bool
    status: str
    contract_id: str
    spt_schema_path: str
    spt_schema_sha256: str
    bridge_mapping_path: str
    bridge_mapping_sha256: str
    aos_auth_schema_path: str
    aos_auth_schema_sha256: str
    aos_pqc_schema_path: str
    aos_pqc_schema_sha256: str
    evaluation_date: str | None
    pqc_cutoff_date: str
    aos_reference_policy: str
    jsonschema_draft202012_active: bool
    python_optimize: bool
    status_locks: Mapping[str, str]
    violations: tuple[SptTxnViolation, ...]
    self_test_vectors: tuple[SelfTestVectorResult, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "aos_auth_schema_path": self.aos_auth_schema_path,
            "aos_auth_schema_sha256": self.aos_auth_schema_sha256,
            "aos_pqc_schema_path": self.aos_pqc_schema_path,
            "aos_pqc_schema_sha256": self.aos_pqc_schema_sha256,
            "aos_reference_policy": self.aos_reference_policy,
            "bridge_mapping_path": self.bridge_mapping_path,
            "bridge_mapping_sha256": self.bridge_mapping_sha256,
            "contract_id": self.contract_id,
            "evaluation_date": self.evaluation_date,
            "jsonschema_draft202012_active": self.jsonschema_draft202012_active,
            "mode": self.mode,
            "passed": self.passed,
            "pqc_cutoff_date": self.pqc_cutoff_date,
            "python_optimize": self.python_optimize,
            "schema_version": VERIFIER_REPORT_SCHEMA_VERSION,
            "spt_schema_path": self.spt_schema_path,
            "spt_schema_sha256": self.spt_schema_sha256,
            "status": self.status,
            "status_locks": dict(sorted(self.status_locks.items())),
            "violations": [violation.to_dict() for violation in self.violations],
        }
        if self.self_test_vectors:
            positive_count = sum(1 for vec in self.self_test_vectors if vec.expected_valid)
            negative_count = sum(1 for vec in self.self_test_vectors if not vec.expected_valid)
            payload["self_test_summary"] = {
                "negative_vectors": negative_count,
                "passed_vectors": sum(1 for vec in self.self_test_vectors if vec.passed),
                "positive_vectors": positive_count,
                "total_vectors": len(self.self_test_vectors),
                "vectors": [vec.to_dict() for vec in self.self_test_vectors],
            }
        return payload


def build_arg_parser() -> argparse.ArgumentParser:
    """Declara o contrato CLI fechado do verificador SPT-Txn e ponte AOS."""
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI offline fail-closed para android17-spt-txn-issuance-v0.1.schema.json "
            "e android17-aos-bridge-mapping-v0.1.json (compatível com python3 -O)."
        )
    )
    parser.add_argument(
        "--payload",
        type=Path,
        default=None,
        help="Caminho para o arquivo JSON de emissão SPT-Txn Android 17 a validar.",
    )
    parser.add_argument(
        "--evaluation-date",
        type=str,
        default=None,
        metavar="YYYY-MM-DD",
        help=(
            "Data UTC (YYYY-MM-DD) de avaliação frente ao corte PQC 2028-01-01 "
            "(rejeita EdDSA/Ed25519 isolado a partir de 2028-01-01)."
        ),
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa autoteste determinístico offline com >= 10 vetores (positivos pré/pós-corte "
            "e negativos cobrindo aritmética monotônica, delegação, corte PQC e paridade AOS)."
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
            "Caminho opcional para android17-spt-txn-issuance-v0.1.schema.json "
            "(padrão: docs/contracts/android17-spt-txn-issuance-v0.1.schema.json)."
        ),
    )
    parser.add_argument(
        "--bridge",
        type=Path,
        default=None,
        help=(
            "Caminho opcional para android17-aos-bridge-mapping-v0.1.json "
            "(padrão: docs/contracts/android17-aos-bridge-mapping-v0.1.json)."
        ),
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT_DEFAULT,
        help="Raiz opcional do repositório arkhe-os.",
    )
    return parser


def format_result_json(result: SptTxnVerificationResult) -> str:
    """Serializa o resultado de verificação em JSON determinístico com chaves ordenadas."""
    return json.dumps(result.to_dict(), ensure_ascii=False, indent=2, sort_keys=True)


def verify_payload_file(
    payload_path: Path,
    *,
    evaluation_date: str | None = None,
    schema_path: Path | None = None,
    bridge_path: Path | None = None,
    repo_root: Path = REPO_ROOT_DEFAULT,
) -> SptTxnVerificationResult:
    """Interface pública para validação fail-closed de arquivo JSON SPT-Txn."""
    raise SptTxnVerifierError(
        AND_SPT_CLI_USAGE_ERROR,
        "verificação de payload ainda não implementada nesta etapa de interface",
    )


def run_self_test(
    *,
    schema_path: Path | None = None,
    bridge_path: Path | None = None,
    repo_root: Path = REPO_ROOT_DEFAULT,
) -> SptTxnVerificationResult:
    """Interface pública para execução determinística dos vetores de `--self-test`."""
    raise SptTxnVerifierError(
        AND_SPT_SELF_TEST_FAILED,
        "autoteste ainda não implementado nesta etapa de interface",
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do verificador offline fail-closed."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    mode = "self_test" if args.self_test else "payload"

    try:
        if args.self_test and args.payload is not None:
            raise SptTxnVerifierError(
                AND_SPT_CLI_USAGE_ERROR,
                "--self-test não pode ser combinado com --payload",
            )
        if not args.self_test and args.payload is None:
            raise SptTxnVerifierError(
                AND_SPT_CLI_USAGE_ERROR,
                "informe --payload <caminho> ou utilize --self-test",
            )
        if args.self_test:
            result = run_self_test(
                schema_path=args.schema,
                bridge_path=args.bridge,
                repo_root=args.repo_root,
            )
        else:
            result = verify_payload_file(
                args.payload,
                evaluation_date=args.evaluation_date,
                schema_path=args.schema,
                bridge_path=args.bridge,
                repo_root=args.repo_root,
            )
    except SptTxnVerifierError as exc:
        error_result = SptTxnVerificationResult(
            mode=mode,
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            contract_id=CONTRACT_ID,
            spt_schema_path=(args.schema or (args.repo_root / DEFAULT_SPT_SCHEMA_REL)).as_posix(),
            spt_schema_sha256="",
            bridge_mapping_path=(
                args.bridge or (args.repo_root / DEFAULT_BRIDGE_MAPPING_REL)
            ).as_posix(),
            bridge_mapping_sha256="",
            aos_auth_schema_path=(args.repo_root / DEFAULT_AOS_AUTH_SCHEMA_REL).as_posix(),
            aos_auth_schema_sha256="",
            aos_pqc_schema_path=(args.repo_root / DEFAULT_AOS_PQC_SCHEMA_REL).as_posix(),
            aos_pqc_schema_sha256="",
            evaluation_date=args.evaluation_date,
            pqc_cutoff_date=PQC_CUTOFF_DATE,
            aos_reference_policy=AOS_READ_ONLY_MUTATION_POLICY,
            jsonschema_draft202012_active=_HAS_JSONSCHEMA,
            python_optimize=not __debug__,
            status_locks=EXPECTED_STATUS_LOCKS,
            violations=(SptTxnViolation(exc.code, "/", exc.message),),
        )
        if args.as_json:
            print(format_result_json(error_result))
        else:
            print(f"FAIL_CLOSED [{exc.code}]: {exc.message}", file=sys.stderr)
        return 1

    if args.as_json:
        print(format_result_json(result))
    else:
        print(f"[{result.status}] {result.contract_id} (mode={result.mode})")
    return 0 if result.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
