"""Suíte consumidora fail-closed para QG-2 (`ARKHE-QGEN-QUANTUM-EXPERIMENT-CONTRACT-v0.1`)
e `ARKHE-QGEN-BENCHMARK-PROTOCOL-v0.1` (gate `QNT-08`).

Valida diretamente do disco (em modo somente leitura):
- `docs/contracts/ARKHE-QGEN-QUANTUM-EXPERIMENT-CONTRACT-v0.1.md`
- `docs/contracts/ARKHE-QGEN-BENCHMARK-PROTOCOL-v0.1.md`
- `../arkhe-chain/schemas/quantum-execution-envelope.schema.json` (verificação read-only
  adicional quando o repositório irmão estiver presente no workspace)

Falha fechado diante de:
- omissão de qualquer parcela de `T_total` na fórmula do gate `QNT-08`;
- confusão entre `CLASSICAL_SIMULATOR` e `QUANTUM_HARDWARE` (`QG2-I02`);
- omissão de baseline clássico justo ou uso de contagem de qubits como proxy (`QG2-I04`);
- tentativa de promover `QUANTUM_ADVANTAGE` sem evidência experimental reproduzida;
- omissão de fallback clássico obrigatório (`QG2-I09`) ou dos 15 campos mínimos de `QUANTUM_JOB_RESULT`;
- violação das travas `QUANTUM_EXPERIMENTS=NOT_AUTHORIZED`, `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`
  e `FREEZE=NOT_AUTHORIZED`.
"""

from __future__ import annotations

import copy
import json
import math
import re
import sys
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
EXPERIMENT_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-QGEN-QUANTUM-EXPERIMENT-CONTRACT-v0.1.md")
BENCHMARK_PROTOCOL_REL_PATH = Path("docs/contracts/ARKHE-QGEN-BENCHMARK-PROTOCOL-v0.1.md")
SRQ_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md")
EXPECTED_JSON_SCHEMA_DRAFT = "https://json-schema.org/draft/2020-12/schema"
QUANTUM_JOB_REQUEST_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-QGEN-QUANTUM-JOB-REQUEST-001.schema.json"
)
QUANTUM_JOB_RESULT_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-QGEN-QUANTUM-JOB-RESULT-001.schema.json"
)
SIBLING_ENVELOPE_SCHEMA_PATH = (
    REPO_ROOT.parent / "arkhe-chain" / "schemas" / "quantum-execution-envelope.schema.json"
)

EXPECTED_QNT_REQUIREMENTS: tuple[str, ...] = tuple(f"QNT-{i:02d}" for i in range(1, 9))
EXPECTED_QG2_INVARIANTS: tuple[str, ...] = tuple(f"QG2-I{i:02d}" for i in range(1, 11))
COLLIDING_LEGACY_QG_INVARIANT_RE = re.compile(
    r"(?<![A-Za-z0-9])QG[-_]I(?:0[1-9]|10)(?![A-Za-z0-9])"
)

EXPECTED_BACKEND_STATES: tuple[str, ...] = (
    "CLASSICAL_SIMULATOR",
    "QUANTUM_INSPIRED_CLASSICAL",
    "QUANTUM_HARDWARE",
    "HYBRID_QUANTUM_CLASSICAL",
)

CANONICAL_ENVELOPE_SCHEMA_VERSIONS: frozenset[str] = frozenset({"1.0.0", "1.1.0"})
CANONICAL_ENVELOPE_COMPAT_LABEL = "1.0.0 | 1.1.0"
CANONICAL_ENVELOPE_EXECUTION_REGIMES: tuple[str, ...] = (
    "local_aer_ideal",
    "local_aer_noisy",
    "ibm_quantum_qpu",
    "azure_quantum_qpu",
)
CANONICAL_ENVELOPE_PROVIDERS: tuple[str, ...] = (
    "qiskit_statevector_sampler",
    "qiskit_aer_simulator",
    "ibm_quantum_runtime",
    "azure_quantum",
)
CANONICAL_ENVELOPE_IR_FORMATS: tuple[str, ...] = ("openqasm3", "qir")
CANONICAL_ENVELOPE_REQUIRED_FIELDS: tuple[str, ...] = (
    "schema_version",
    "execution_regime",
    "provider",
    "backend_name",
    "sdk_version",
    "circuit_ir_format",
    "circuit_hash",
    "seed",
    "shots",
    "calibration_timestamp",
    "noise_model_applied",
    "authority_eligible",
    "provenance_signature",
    "payload",
)

SIMULATOR_REGIMES: frozenset[str] = frozenset({"local_aer_ideal", "local_aer_noisy"})
HARDWARE_REGIMES: frozenset[str] = frozenset({"ibm_quantum_qpu", "azure_quantum_qpu"})
NOISY_OR_QPU_REGIMES: frozenset[str] = frozenset(
    {"local_aer_noisy", "ibm_quantum_qpu", "azure_quantum_qpu"}
)

REGIME_ALLOWED_PROVIDERS: dict[str, frozenset[str]] = {
    "local_aer_ideal": frozenset({"qiskit_statevector_sampler", "qiskit_aer_simulator"}),
    "local_aer_noisy": frozenset({"qiskit_aer_simulator"}),
    "ibm_quantum_qpu": frozenset({"ibm_quantum_runtime"}),
    "azure_quantum_qpu": frozenset({"azure_quantum"}),
}

EXPECTED_JOB_REQUEST_FIELDS: tuple[str, ...] = (
    "request_id",
    "problem_family",
    "hypothesis_ref",
    "backend_class",
    "target_execution_regime",
    "circuit_ir_format",
    "circuit_hash",
    "shots",
    "seed",
    "classical_fallback_ref",
    "classical_baseline_ref",
    "budget",
)

EXPECTED_JOB_RESULT_MIN_FIELDS: tuple[str, ...] = (
    "job_id",
    "request_hash",
    "backend_class",
    "execution_regime",
    "provider",
    "backend_name",
    "sdk_version",
    "circuit_ir_format",
    "circuit_hash",
    "shots",
    "noise_model_applied",
    "calibration_timestamp",
    "authority_eligible",
    "timing_breakdown",
    "provenance_signature",
)

QNT08_TIMING_COMPONENTS: tuple[str, ...] = (
    "T_preparação",
    "T_codificação",
    "T_execução",
    "T_mitigação",
    "T_pós-processamento",
)

QNT08_REQUIRED_FORMULA = (
    "T_total = T_preparação + T_codificação + T_execução + T_mitigação + T_pós-processamento"
)

EXPECTED_CLASSICAL_BASELINE_TOKENS: tuple[str, ...] = (
    "OR-Tools",
    "CP-SAT",
    "XGBoost",
    "CNNs",
    "DFT",
    "Coupled Cluster",
)

EXPECTED_NEGATIVE_OUTCOME_STATES: tuple[str, ...] = (
    "NO_ADVANTAGE_OBSERVED",
    "CLASSICAL_BASELINE_SUPERIOR",
    "INCONCLUSIVE_UNDER_NOISE",
    "OVERHEAD_DOMINATED",
    "INSUFFICIENT_STATISTICAL_POWER",
    "BACKEND_UNAVAILABLE_FALLBACK_USED",
    "PROTOCOL_VIOLATION_REJECTED",
)

EXPECTED_NEGATIVE_OUTCOME_TO_SRQ_MAPPING: dict[str, str] = {
    "NO_ADVANTAGE_OBSERVED": "NO_ADVANTAGE_DEMONSTRATED",
    "CLASSICAL_BASELINE_SUPERIOR": "CLASSICAL_METHOD_SUPERIOR",
    "INCONCLUSIVE_UNDER_NOISE": "INSUFFICIENT_EVIDENCE",
    "OVERHEAD_DOMINATED": "NO_ADVANTAGE_DEMONSTRATED",
    "INSUFFICIENT_STATISTICAL_POWER": "INSUFFICIENT_EVIDENCE",
    "BACKEND_UNAVAILABLE_FALLBACK_USED": "INSUFFICIENT_EVIDENCE",
    "PROTOCOL_VIOLATION_REJECTED": "FORMULATION_INVALID",
}

REQUIRED_MANDATORY_LOCKS: tuple[str, ...] = (
    "QUANTUM_EXPERIMENTS=NOT_AUTHORIZED",
    "QUANTUM_ADVANTAGE=NOT_DEMONSTRATED",
    "FREEZE=NOT_AUTHORIZED",
)

FORBIDDEN_PROMOTION_TOKENS: tuple[str, ...] = (
    "QUANTUM_EXPERIMENTS=AUTHORIZED",
    "QUANTUM_ADVANTAGE=DEMONSTRATED",
    "FREEZE=AUTHORIZED",
    "IMPLEMENTATION=AUTHORIZED",
    "HARDWARE_ACCESS=AUTHORIZED",
)

FORBIDDEN_PT_PT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pt-PT:fich" + "eiro", re.compile(r"\bfich" + r"eiros?\b", re.IGNORECASE)),
    ("pt-PT:reg" + "isto", re.compile(r"\breg" + r"istos?\b", re.IGNORECASE)),
    ("pt-PT:artef" + "acto", re.compile(r"\bartef" + r"actos?\b", re.IGNORECASE)),
    ("pt-PT:contr" + "olo", re.compile(r"\bcontr" + r"olos?\b", re.IGNORECASE)),
    ("pt-PT:utiliz" + "ador", re.compile(r"\butiliz" + r"adores?\b", re.IGNORECASE)),
    ("pt-PT:sec" + "ção", re.compile(r"\bsec" + r"ç(ão|ões)\b", re.IGNORECASE)),
    ("pt-PT:por_omis" + "são", re.compile(r"\bpor omis" + r"são\b", re.IGNORECASE)),
)

SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
RFC3339_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})\Z",
    re.ASCII,
)


def _load_text(rel_path: Path, repo_root: Path = REPO_ROOT) -> str:
    path = repo_root / rel_path
    if not path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: documento normativo ausente: {rel_path.as_posix()}")
    return path.read_text(encoding="utf-8")


def _extract_marked_block(content: str, block_name: str) -> str:
    begin_marker = f"<!-- BEGIN: {block_name} -->"
    end_marker = f"<!-- END: {block_name} -->"
    start = content.find(begin_marker)
    end = content.find(end_marker)
    if start == -1 or end == -1 or end <= start:
        raise ValueError(f"FAIL_CLOSED: marcadores ausentes ou inválidos para {block_name}")
    return content[start + len(begin_marker) : end]


def _extract_marked_table_rows(content: str, block_name: str) -> list[list[str]]:
    block = _extract_marked_block(content, block_name)
    rows: list[list[str]] = []
    header_seen = False
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        if all(set(cell) <= {"-", ":", " "} and "-" in cell for cell in cells):
            continue
        if not header_seen:
            header_seen = True
            continue
        rows.append(cells)
    if not rows:
        raise ValueError(f"FAIL_CLOSED: tabela marcada {block_name} vazia")
    return rows


def _extract_fenced_lines(block: str) -> list[str]:
    in_fence = False
    lines: list[str] = []
    for raw_line in block.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence and stripped:
            lines.append(stripped)
    if not lines:
        raise ValueError("FAIL_CLOSED: bloco de código marcado está vazio")
    return lines


def _strip_code(value: str) -> str:
    return value.strip().strip("`").strip()


def validate_contract_locks(content: str, doc_label: str) -> None:
    """Falha fechado se travas obrigatórias estiverem ausentes ou promovidas."""
    for lock in REQUIRED_MANDATORY_LOCKS:
        if lock not in content:
            raise ValueError(f"FAIL_CLOSED: trava obrigatória ausente em {doc_label}: {lock}")
    for forbidden in FORBIDDEN_PROMOTION_TOKENS:
        if forbidden in content:
            raise ValueError(
                f"FAIL_CLOSED: promoção prematura proibida em {doc_label}: {forbidden}"
            )


def _validate_backend_regime_coherence(backend_class: str, execution_regime: str) -> None:
    """Impõe separação estrita simulado != hardware (`QG2-I02`)."""
    if backend_class not in EXPECTED_BACKEND_STATES:
        raise ValueError(f"FAIL_CLOSED: backend_class inválido: {backend_class!r}")

    if backend_class == "CLASSICAL_SIMULATOR":
        if execution_regime not in SIMULATOR_REGIMES:
            raise ValueError(
                "FAIL_CLOSED (QG2-I02): CLASSICAL_SIMULATOR não pode declarar "
                f"execution_regime={execution_regime!r}"
            )
    elif backend_class == "QUANTUM_HARDWARE":
        if execution_regime not in HARDWARE_REGIMES:
            raise ValueError(
                "FAIL_CLOSED (QG2-I02): QUANTUM_HARDWARE não pode usar regime simulado/não-QPU "
                f"execution_regime={execution_regime!r}"
            )
    elif backend_class == "QUANTUM_INSPIRED_CLASSICAL":
        if execution_regime in HARDWARE_REGIMES or execution_regime in SIMULATOR_REGIMES:
            raise ValueError(
                "FAIL_CLOSED (QG2-I02): QUANTUM_INSPIRED_CLASSICAL não pode emitir "
                f"execution_regime={execution_regime!r} de QPU/simulador quântico"
            )
    elif backend_class == "HYBRID_QUANTUM_CLASSICAL":
        if execution_regime not in CANONICAL_ENVELOPE_EXECUTION_REGIMES:
            raise ValueError(
                "FAIL_CLOSED (QG2-I02): HYBRID_QUANTUM_CLASSICAL exige execution_regime "
                f"explícito no envelope canônico, recebido {execution_regime!r}"
            )


def validate_timing_breakdown(timing: dict[str, Any]) -> float:
    """Valida a fórmula obrigatória do gate `QNT-08` em modo fail-closed."""
    if not isinstance(timing, dict):
        raise ValueError("FAIL_CLOSED (QNT-08): timing_breakdown deve ser objeto")

    total_expected = 0.0
    for component in QNT08_TIMING_COMPONENTS:
        if component not in timing:
            raise ValueError(
                f"FAIL_CLOSED (QNT-08): parcela obrigatória omitida de T_total: {component}"
            )
        value = timing[component]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(
                f"FAIL_CLOSED (QNT-08): parcela {component} deve ser numérica: {value!r}"
            )
        if not math.isfinite(value) or value < 0.0:
            raise ValueError(
                f"FAIL_CLOSED (QNT-08): parcela {component} deve ser finita e >= 0: {value!r}"
            )
        total_expected += float(value)

    if "T_total" not in timing:
        raise ValueError("FAIL_CLOSED (QNT-08): campo T_total ausente")
    t_total = timing["T_total"]
    if isinstance(t_total, bool) or not isinstance(t_total, (int, float)):
        raise ValueError(f"FAIL_CLOSED (QNT-08): T_total inválido: {t_total!r}")
    if not math.isfinite(t_total) or t_total < 0.0:
        raise ValueError(f"FAIL_CLOSED (QNT-08): T_total deve ser finito e >= 0: {t_total!r}")
    if abs(float(t_total) - total_expected) > 1e-6:
        raise ValueError(
            "FAIL_CLOSED (QNT-08): T_total diverge da soma das 5 parcelas obrigatórias "
            f"({t_total} != {total_expected})"
        )
    return float(t_total)


def validate_quantum_job_request(request: dict[str, Any]) -> None:
    """Valida `QUANTUM_JOB_REQUEST` em modo fail-closed."""
    missing = [field for field in EXPECTED_JOB_REQUEST_FIELDS if field not in request]
    if missing:
        raise ValueError(f"FAIL_CLOSED: campos ausentes em QUANTUM_JOB_REQUEST: {missing}")

    _validate_backend_regime_coherence(
        str(request["backend_class"]), str(request["target_execution_regime"])
    )

    circuit_hash = request.get("circuit_hash")
    if not isinstance(circuit_hash, str) or not SHA256_HEX_RE.fullmatch(circuit_hash):
        raise ValueError("FAIL_CLOSED: circuit_hash deve ser SHA-256 hex minúsculo (64 chars)")

    if "created_at_utc" in request:
        created_at_utc = request["created_at_utc"]
        if not isinstance(created_at_utc, str) or not RFC3339_RE.fullmatch(created_at_utc):
            raise ValueError("FAIL_CLOSED: created_at_utc deve ser timestamp RFC 3339 válido")

    fallback = request.get("classical_fallback_ref")
    if not isinstance(fallback, str) or not fallback.strip():
        raise ValueError("FAIL_CLOSED (QG2-I09): classical_fallback_ref obrigatório ausente/vazio")

    baseline = request.get("classical_baseline_ref")
    if not isinstance(baseline, str) or not baseline.strip():
        raise ValueError("FAIL_CLOSED (QG2-I07): classical_baseline_ref obrigatório ausente/vazio")

    budget = request.get("budget")
    if not isinstance(budget, dict):
        raise ValueError("FAIL_CLOSED (QNT-07): budget obrigatório ausente")
    if (
        budget.get("max_shots", 0) <= 0
        or budget.get("max_wall_time_s", 0) <= 0
        or budget.get("max_cost_usd", -1) < 0
    ):
        raise ValueError("FAIL_CLOSED (QNT-07): tetos de orçamento inválidos")


def validate_quantum_job_result(result: dict[str, Any]) -> None:
    """Valida `QUANTUM_JOB_RESULT` (15 campos mínimos) e coerência de envelope."""
    missing = [field for field in EXPECTED_JOB_RESULT_MIN_FIELDS if field not in result]
    if missing:
        raise ValueError(
            f"FAIL_CLOSED: QUANTUM_JOB_RESULT omitiu campos mínimos obrigatórios: {missing}"
        )

    if result["authority_eligible"] is not False:
        raise ValueError("FAIL_CLOSED (QG2-I01): authority_eligible deve ser estritamente False")

    backend_class = str(result["backend_class"])
    execution_regime = str(result["execution_regime"])
    _validate_backend_regime_coherence(backend_class, execution_regime)

    if execution_regime in REGIME_ALLOWED_PROVIDERS:
        if result["provider"] not in REGIME_ALLOWED_PROVIDERS[execution_regime]:
            raise ValueError(
                f"FAIL_CLOSED: provider {result['provider']!r} incompatível com "
                f"execution_regime={execution_regime!r}"
            )

    if execution_regime == "local_aer_ideal" and result["noise_model_applied"] is not False:
        raise ValueError("FAIL_CLOSED: local_aer_ideal exige noise_model_applied=False")

    if execution_regime in NOISY_OR_QPU_REGIMES:
        if result["noise_model_applied"] is not True:
            raise ValueError(
                f"FAIL_CLOSED (QG2-I06): {execution_regime} exige noise_model_applied=True"
            )
        cal_ts = result["calibration_timestamp"]
        if not isinstance(cal_ts, str) or not RFC3339_RE.fullmatch(cal_ts):
            raise ValueError(
                f"FAIL_CLOSED (QG2-I06): {execution_regime} exige calibration_timestamp RFC 3339"
            )

    request_hash = result["request_hash"]
    if not isinstance(request_hash, str) or not SHA256_HEX_RE.fullmatch(request_hash):
        raise ValueError("FAIL_CLOSED: request_hash deve ser SHA-256 hex minúsculo (64 chars)")
    circuit_hash = result["circuit_hash"]
    if not isinstance(circuit_hash, str) or not SHA256_HEX_RE.fullmatch(circuit_hash):
        raise ValueError("FAIL_CLOSED: circuit_hash deve ser SHA-256 hex minúsculo (64 chars)")
    if result["circuit_ir_format"] not in CANONICAL_ENVELOPE_IR_FORMATS:
        raise ValueError(
            f"FAIL_CLOSED: circuit_ir_format inválido: {result['circuit_ir_format']!r}"
        )
    if (
        not isinstance(result["shots"], int)
        or isinstance(result["shots"], bool)
        or result["shots"] < 1
    ):
        raise ValueError("FAIL_CLOSED: shots deve ser inteiro >= 1")

    validate_timing_breakdown(result["timing_breakdown"])


def validate_negative_outcome_srq_mapping(bench_md: str, srq_md: str) -> dict[str, str]:
    """Valida em modo fail-closed o mapeamento dos 7 estados QNT-08 ao enum fechado SRQ-v0.1."""
    srq_rows = _extract_marked_table_rows(srq_md, "ARKHE-QGEN-NEGATIVE-CLOSURE-STATES")
    srq_closed_enum = tuple(_strip_code(row[0]) for row in srq_rows)
    if len(srq_closed_enum) != 7:
        raise ValueError(
            "FAIL_CLOSED (SRQ-v0.1): enum fechado de encerramento negativo deve conter "
            f"exatamente 7 estados, obtido {len(srq_closed_enum)}"
        )
    srq_allowed = frozenset(srq_closed_enum)

    neg_block = _extract_marked_block(bench_md, "QNT-08-NEGATIVE-OUTCOMES")
    if "Mapeamento Canônico SRQ-v0.1" not in neg_block:
        raise ValueError(
            "FAIL_CLOSED (QNT-08): coluna obrigatória 'Mapeamento Canônico SRQ-v0.1' "
            "ausente em QNT-08-NEGATIVE-OUTCOMES"
        )

    neg_rows = _extract_marked_table_rows(bench_md, "QNT-08-NEGATIVE-OUTCOMES")
    mapping: dict[str, str] = {}
    for row in neg_rows:
        if len(row) < 5:
            raise ValueError(
                "FAIL_CLOSED (QNT-08): linha incompleta na tabela QNT-08-NEGATIVE-OUTCOMES "
                f"(esperado >= 5 colunas com Mapeamento Canônico SRQ-v0.1): {row!r}"
            )
        protocol_state = _strip_code(row[1])
        srq_state = _strip_code(row[4])
        if not srq_state or srq_state not in srq_allowed:
            raise ValueError(
                "FAIL_CLOSED (QNT-08): estado negativo do protocolo "
                f"{protocol_state!r} mapeia para {srq_state!r}, fora do enum fechado "
                f"de 7 estados de SRQ-v0.1 ({sorted(srq_allowed)})"
            )
        mapping[protocol_state] = srq_state

    if tuple(mapping.keys()) != EXPECTED_NEGATIVE_OUTCOME_STATES:
        raise ValueError(
            "FAIL_CLOSED (QNT-08): conjunto de estados negativos divergente do catálogo de 7 estados"
        )
    return mapping


def validate_qnt08_benchmark_record(
    record: dict[str, Any],
    *,
    quantum_experiments_authorized: bool = False,
) -> None:
    """Valida um registro de benchmark sob o gate `QNT-08` em modo fail-closed."""
    if "job_result" not in record or not isinstance(record["job_result"], dict):
        raise ValueError("FAIL_CLOSED (QNT-08): job_result obrigatório ausente")
    validate_quantum_job_result(record["job_result"])

    if record.get("qubit_count_as_performance_proxy") is True:
        raise ValueError(
            "FAIL_CLOSED (QG2-I04): proibido usar número de qubits como substituto de desempenho"
        )

    baseline = record.get("classical_baseline")
    if not isinstance(baseline, dict):
        raise ValueError("FAIL_CLOSED (QG2-I07): classical_baseline obrigatório ausente")
    if not isinstance(baseline.get("name"), str) or not baseline["name"].strip():
        raise ValueError("FAIL_CLOSED (QG2-I07): nome do baseline clássico ausente")
    if baseline.get("fair_comparison") is not True:
        raise ValueError("FAIL_CLOSED (QG2-I07): baseline clássico deve ser justo (no strawman)")
    if not isinstance(baseline.get("t_total_s"), (int, float)) or baseline["t_total_s"] <= 0:
        raise ValueError("FAIL_CLOSED (QG2-I07): tempo total do baseline clássico ausente/inválido")

    claimed_advantage = record.get("claimed_quantum_advantage") is True
    outcome_status = record.get("outcome_status")

    if claimed_advantage:
        if not quantum_experiments_authorized:
            raise ValueError(
                "FAIL_CLOSED: promoção de QUANTUM_ADVANTAGE bloqueada enquanto "
                "QUANTUM_EXPERIMENTS=NOT_AUTHORIZED"
            )
        if record["job_result"]["backend_class"] != "QUANTUM_HARDWARE":
            raise ValueError(
                "FAIL_CLOSED (QG2-I02): QUANTUM_ADVANTAGE nunca pode ser promovido a partir de "
                f"backend_class={record['job_result']['backend_class']!r}"
            )
        if record.get("independent_reproduction_verified") is not True:
            raise ValueError(
                "FAIL_CLOSED (QNT-08): promoção de QUANTUM_ADVANTAGE exige evidência "
                "experimental reproduzida de forma independente"
            )
    else:
        if outcome_status not in EXPECTED_NEGATIVE_OUTCOME_STATES:
            raise ValueError(
                "FAIL_CLOSED (QNT-08): outcome_status negativo fora dos 7 estados válidos: "
                f"{outcome_status!r}"
            )


def _valid_job_request() -> dict[str, Any]:
    return {
        "request_id": "req-qg2-0001",
        "problem_family": "combinatorial_optimization",
        "hypothesis_ref": "hyp-qaoa-maxcut-v0.1",
        "backend_class": "CLASSICAL_SIMULATOR",
        "target_execution_regime": "local_aer_noisy",
        "circuit_ir_format": "openqasm3",
        "circuit_hash": "a" * 64,
        "shots": 1024,
        "seed": 42,
        "classical_fallback_ref": "ortools-cpsat-deterministic-v1",
        "classical_baseline_ref": "OR-Tools/CP-SAT",
        "budget": {"max_shots": 4096, "max_wall_time_s": 60.0, "max_cost_usd": 0.0},
    }


def _valid_job_result(
    *,
    backend_class: str = "CLASSICAL_SIMULATOR",
    execution_regime: str = "local_aer_noisy",
    provider: str = "qiskit_aer_simulator",
    noise_model_applied: bool = True,
    calibration_timestamp: str | None = "2026-12-30T10:00:00Z",
) -> dict[str, Any]:
    return {
        "job_id": "job-qg2-0001",
        "request_hash": "b" * 64,
        "backend_class": backend_class,
        "execution_regime": execution_regime,
        "provider": provider,
        "backend_name": "aer_simulator",
        "sdk_version": "qiskit==1.4.2;qiskit-aer==0.16.1",
        "circuit_ir_format": "openqasm3",
        "circuit_hash": "a" * 64,
        "shots": 1024,
        "noise_model_applied": noise_model_applied,
        "calibration_timestamp": calibration_timestamp,
        "authority_eligible": False,
        "timing_breakdown": {
            "T_preparação": 0.25,
            "T_codificação": 0.15,
            "T_execução": 1.10,
            "T_mitigação": 0.40,
            "T_pós-processamento": 0.10,
            "T_total": 2.00,
        },
        "provenance_signature": {
            "algorithm": "sha256-envelope-digest-v1",
            "payload_sha256": "c" * 64,
            "signature_hex": "d" * 64,
            "signer_id": "arkhe-qgen-harness-v0.1",
            "signed_at": "2026-12-30T10:00:05Z",
        },
    }


def _valid_benchmark_record(outcome_status: str = "NO_ADVANTAGE_OBSERVED") -> dict[str, Any]:
    return {
        "job_result": _valid_job_result(),
        "classical_baseline": {
            "name": "OR-Tools/CP-SAT",
            "version": "9.11",
            "fair_comparison": True,
            "t_total_s": 0.35,
        },
        "qubit_count_as_performance_proxy": False,
        "claimed_quantum_advantage": False,
        "independent_reproduction_verified": False,
        "outcome_status": outcome_status,
    }


def test_contracts_exist_and_preserve_ptbr_and_mandatory_locks() -> None:
    exp_md = _load_text(EXPERIMENT_CONTRACT_REL_PATH)
    bench_md = _load_text(BENCHMARK_PROTOCOL_REL_PATH)

    for label, text in (
        ("ARKHE-QGEN-QUANTUM-EXPERIMENT-CONTRACT-v0.1.md", exp_md),
        ("ARKHE-QGEN-BENCHMARK-PROTOCOL-v0.1.md", bench_md),
    ):
        validate_contract_locks(text, label)
        for pt_label, pattern in FORBIDDEN_PT_PT_PATTERNS:
            assert pattern.search(text) is None, (
                f"FAIL_CLOSED: termo proibido {pt_label} encontrado em {label}"
            )
        colliding = COLLIDING_LEGACY_QG_INVARIANT_RE.findall(text)
        assert not colliding, (
            f"FAIL_CLOSED: namespace colidente com SRQ-v0.1 encontrado em {label}: {colliding}"
        )

    exp_final_lines = _extract_fenced_lines(_extract_marked_block(exp_md, "QG-2-FINAL-STATE"))
    bench_final_lines = _extract_fenced_lines(_extract_marked_block(bench_md, "QNT-08-FINAL-STATE"))
    assert "CLASSICAL_FALLBACK=MANDATORY_QG2_I09" in exp_final_lines
    for lock in REQUIRED_MANDATORY_LOCKS:
        assert lock in exp_final_lines, f"FAIL_CLOSED: {lock} ausente em QG-2-FINAL-STATE"
        assert lock in bench_final_lines, f"FAIL_CLOSED: {lock} ausente em QNT-08-FINAL-STATE"


def test_experiment_contract_covers_qnt01_08_invariants_backends_and_15_result_fields() -> None:
    exp_md = _load_text(EXPERIMENT_CONTRACT_REL_PATH)

    qnt_rows = _extract_marked_table_rows(exp_md, "QG-2-QNT-REQUIREMENTS")
    qnt_ids = tuple(_strip_code(row[0]) for row in qnt_rows)
    assert qnt_ids == EXPECTED_QNT_REQUIREMENTS

    inv_rows = _extract_marked_table_rows(exp_md, "QG-2-INVARIANTS")
    inv_ids = tuple(_strip_code(row[0]) for row in inv_rows)
    assert inv_ids == EXPECTED_QG2_INVARIANTS

    backend_rows = _extract_marked_table_rows(exp_md, "QG-2-BACKEND-STATES")
    backend_states = tuple(_strip_code(row[1]) for row in backend_rows)
    assert backend_states == EXPECTED_BACKEND_STATES

    req_rows = _extract_marked_table_rows(exp_md, "QUANTUM-JOB-REQUEST-FIELDS")
    req_fields = tuple(_strip_code(row[1]) for row in req_rows)
    assert req_fields == EXPECTED_JOB_REQUEST_FIELDS

    res_rows = _extract_marked_table_rows(exp_md, "QUANTUM-JOB-RESULT-MIN-FIELDS")
    res_fields = tuple(_strip_code(row[1]) for row in res_rows)
    assert len(res_fields) == 15
    assert res_fields == EXPECTED_JOB_RESULT_MIN_FIELDS


def validate_canonical_envelope_schema_version(schema_version: object) -> str:
    """Valida em modo fail-closed o conjunto fechado {'1.0.0', '1.1.0'} na janela de transição."""
    if (
        not isinstance(schema_version, str)
        or schema_version not in CANONICAL_ENVELOPE_SCHEMA_VERSIONS
    ):
        raise ValueError(
            "FAIL_CLOSED: schema_version de quantum-execution-envelope fora do conjunto fechado "
            f"{sorted(CANONICAL_ENVELOPE_SCHEMA_VERSIONS)}: {schema_version!r}"
        )
    return schema_version


def test_readonly_mapping_against_quantum_execution_envelope_schema() -> None:
    exp_md = _load_text(EXPERIMENT_CONTRACT_REL_PATH)
    assert "schemas/quantum-execution-envelope.schema.json" in exp_md
    assert "iY9itmBSEs0" in exp_md
    assert "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS" in exp_md
    assert CANONICAL_ENVELOPE_COMPAT_LABEL in exp_md

    mapping_block = _extract_marked_block(exp_md, "QG-2-ENVELOPE-MAPPING")
    for regime in CANONICAL_ENVELOPE_EXECUTION_REGIMES:
        assert regime in mapping_block, f"FAIL_CLOSED: execution_regime {regime} ausente no mapa"
    for provider in CANONICAL_ENVELOPE_PROVIDERS:
        assert provider in mapping_block, f"FAIL_CLOSED: provider {provider} ausente no mapa"
    for field in CANONICAL_ENVELOPE_REQUIRED_FIELDS:
        assert field in exp_md, f"FAIL_CLOSED: campo required {field} do envelope ausente no doc"

    if "payload_canonical_sha256" not in exp_md:
        pytest.fail(
            "FAIL_CLOSED: vínculo criptográfico payload_canonical_sha256 ausente no contrato QG-2"
        )
    if CANONICAL_ENVELOPE_COMPAT_LABEL not in exp_md:
        pytest.fail(
            f"FAIL_CLOSED: compatibilidade {CANONICAL_ENVELOPE_COMPAT_LABEL} ausente no contrato QG-2"
        )

    if SIBLING_ENVELOPE_SCHEMA_PATH.is_file():
        schema = json.loads(SIBLING_ENVELOPE_SCHEMA_PATH.read_text(encoding="utf-8"))
        schema_version = validate_canonical_envelope_schema_version(
            schema["properties"]["schema_version"]["const"]
        )
        if schema_version not in CANONICAL_ENVELOPE_SCHEMA_VERSIONS:
            pytest.fail(
                "FAIL_CLOSED: schema_version fora do conjunto fechado do envelope canônico: "
                f"{schema_version!r} not in {sorted(CANONICAL_ENVELOPE_SCHEMA_VERSIONS)!r}"
            )
        assert (
            tuple(schema["properties"]["execution_regime"]["enum"])
            == CANONICAL_ENVELOPE_EXECUTION_REGIMES
        )
        assert tuple(schema["properties"]["provider"]["enum"]) == CANONICAL_ENVELOPE_PROVIDERS
        assert (
            tuple(schema["properties"]["circuit_ir_format"]["enum"])
            == CANONICAL_ENVELOPE_IR_FORMATS
        )
        if schema["properties"]["authority_eligible"]["const"] is not False:
            pytest.fail(
                "FAIL_CLOSED: authority_eligible.const deve permanecer estritamente False no envelope"
            )
        assert tuple(schema["required"]) == CANONICAL_ENVELOPE_REQUIRED_FIELDS


@pytest.mark.parametrize("accepted_version", sorted(CANONICAL_ENVELOPE_SCHEMA_VERSIONS))
def test_canonical_envelope_schema_version_accepts_closed_transition_set(
    accepted_version: str,
) -> None:
    if validate_canonical_envelope_schema_version(accepted_version) != accepted_version:
        pytest.fail(f"FAIL_CLOSED: versão aceita inesperadamente alterada: {accepted_version!r}")


@pytest.mark.parametrize("rejected_version", ["0.9.0", "1.0.1", "1.2.0", "2.0.0", "", None])
def test_fail_closed_rejects_canonical_envelope_schema_version_outside_closed_set(
    rejected_version: object,
) -> None:
    with pytest.raises(ValueError, match="conjunto fechado"):
        validate_canonical_envelope_schema_version(rejected_version)


def test_benchmark_protocol_covers_qnt08_formula_baselines_and_7_negative_states() -> None:
    bench_md = _load_text(BENCHMARK_PROTOCOL_REL_PATH)

    formula_lines = _extract_fenced_lines(_extract_marked_block(bench_md, "QNT-08-FORMULA"))
    assert formula_lines == [QNT08_REQUIRED_FORMULA]

    timing_rows = _extract_marked_table_rows(bench_md, "QNT-08-TIMING-COMPONENTS")
    timing_names = tuple(_strip_code(row[1]) for row in timing_rows)
    assert timing_names == QNT08_TIMING_COMPONENTS

    assert "QG2-I04" in bench_md
    assert "QUBIT_COUNT_AS_PERFORMANCE_PROXY=PROHIBITED_QG2_I04" in bench_md

    baselines_block = _extract_marked_block(bench_md, "QNT-08-CLASSICAL-BASELINES")
    for token in EXPECTED_CLASSICAL_BASELINE_TOKENS:
        assert token in baselines_block, (
            f"FAIL_CLOSED: baseline clássico obrigatório ausente: {token}"
        )

    neg_rows = _extract_marked_table_rows(bench_md, "QNT-08-NEGATIVE-OUTCOMES")
    neg_states = tuple(_strip_code(row[1]) for row in neg_rows)
    assert len(neg_states) == 7
    assert neg_states == EXPECTED_NEGATIVE_OUTCOME_STATES

    srq_md = _load_text(SRQ_CONTRACT_REL_PATH)
    srq_mapping = validate_negative_outcome_srq_mapping(bench_md, srq_md)
    assert srq_mapping == EXPECTED_NEGATIVE_OUTCOME_TO_SRQ_MAPPING


@pytest.mark.parametrize("omitted_component", QNT08_TIMING_COMPONENTS)
def test_fail_closed_rejects_benchmark_omitting_any_t_total_component(
    omitted_component: str,
) -> None:
    record = _valid_benchmark_record()
    del record["job_result"]["timing_breakdown"][omitted_component]
    with pytest.raises(ValueError, match="QNT-08"):
        validate_qnt08_benchmark_record(record)


def test_fail_closed_rejects_inconsistent_or_negative_t_total() -> None:
    record = _valid_benchmark_record()
    record["job_result"]["timing_breakdown"]["T_total"] = 1.50
    with pytest.raises(ValueError, match="diverge da soma"):
        validate_qnt08_benchmark_record(record)

    neg_record = _valid_benchmark_record()
    neg_record["job_result"]["timing_breakdown"]["T_mitigação"] = -0.1
    with pytest.raises(ValueError, match="finita e >= 0"):
        validate_qnt08_benchmark_record(neg_record)


@pytest.mark.parametrize(
    ("backend_class", "execution_regime", "provider"),
    [
        ("QUANTUM_HARDWARE", "local_aer_ideal", "qiskit_aer_simulator"),
        ("QUANTUM_HARDWARE", "local_aer_noisy", "qiskit_aer_simulator"),
        ("CLASSICAL_SIMULATOR", "ibm_quantum_qpu", "ibm_quantum_runtime"),
        ("CLASSICAL_SIMULATOR", "azure_quantum_qpu", "azure_quantum"),
        ("QUANTUM_INSPIRED_CLASSICAL", "ibm_quantum_qpu", "ibm_quantum_runtime"),
    ],
)
def test_fail_closed_rejects_simulator_vs_hardware_confusion_qg2_i02(
    backend_class: str,
    execution_regime: str,
    provider: str,
) -> None:
    record = _valid_benchmark_record()
    record["job_result"] = _valid_job_result(
        backend_class=backend_class,
        execution_regime=execution_regime,
        provider=provider,
    )
    with pytest.raises(ValueError, match="QG2-I02"):
        validate_qnt08_benchmark_record(record)


def test_fail_closed_rejects_missing_or_unfair_classical_baseline_and_qubit_proxy() -> None:
    no_baseline = _valid_benchmark_record()
    del no_baseline["classical_baseline"]
    with pytest.raises(ValueError, match="QG2-I07"):
        validate_qnt08_benchmark_record(no_baseline)

    unfair_baseline = _valid_benchmark_record()
    unfair_baseline["classical_baseline"]["fair_comparison"] = False
    with pytest.raises(ValueError, match="QG2-I07"):
        validate_qnt08_benchmark_record(unfair_baseline)

    qubit_proxy = _valid_benchmark_record()
    qubit_proxy["qubit_count_as_performance_proxy"] = True
    with pytest.raises(ValueError, match="QG2-I04"):
        validate_qnt08_benchmark_record(qubit_proxy)


def test_fail_closed_rejects_unverified_quantum_advantage_promotion() -> None:
    sim_claim = _valid_benchmark_record()
    sim_claim["claimed_quantum_advantage"] = True
    sim_claim["independent_reproduction_verified"] = True
    with pytest.raises(ValueError, match="QUANTUM_EXPERIMENTS=NOT_AUTHORIZED"):
        validate_qnt08_benchmark_record(sim_claim, quantum_experiments_authorized=False)

    with pytest.raises(ValueError, match="QG2-I02"):
        validate_qnt08_benchmark_record(sim_claim, quantum_experiments_authorized=True)

    unreproduced_hw = _valid_benchmark_record()
    unreproduced_hw["job_result"] = _valid_job_result(
        backend_class="QUANTUM_HARDWARE",
        execution_regime="ibm_quantum_qpu",
        provider="ibm_quantum_runtime",
        noise_model_applied=True,
        calibration_timestamp="2026-12-30T10:00:00Z",
    )
    unreproduced_hw["claimed_quantum_advantage"] = True
    unreproduced_hw["independent_reproduction_verified"] = False
    with pytest.raises(ValueError, match="reproduzida de forma independente"):
        validate_qnt08_benchmark_record(unreproduced_hw, quantum_experiments_authorized=True)


def test_fail_closed_enforces_classical_fallback_authority_barrier_and_15_fields() -> None:
    valid_req = _valid_job_request()
    validate_quantum_job_request(valid_req)

    no_fallback = copy.deepcopy(valid_req)
    no_fallback["classical_fallback_ref"] = "   "
    with pytest.raises(ValueError, match="QG2-I09"):
        validate_quantum_job_request(no_fallback)

    bad_authority = _valid_job_result()
    bad_authority["authority_eligible"] = True
    with pytest.raises(ValueError, match="QG2-I01"):
        validate_quantum_job_result(bad_authority)

    missing_field = _valid_job_result()
    del missing_field["provenance_signature"]
    with pytest.raises(ValueError, match="campos mínimos obrigatórios"):
        validate_quantum_job_result(missing_field)


@pytest.mark.parametrize("negative_state", EXPECTED_NEGATIVE_OUTCOME_STATES)
def test_all_7_negative_outcome_states_are_accepted_when_protocol_is_intact(
    negative_state: str,
) -> None:
    record = _valid_benchmark_record(outcome_status=negative_state)
    validate_qnt08_benchmark_record(record)
    bench_md = _load_text(BENCHMARK_PROTOCOL_REL_PATH)
    srq_md = _load_text(SRQ_CONTRACT_REL_PATH)
    mapping = validate_negative_outcome_srq_mapping(bench_md, srq_md)
    assert mapping[negative_state] == EXPECTED_NEGATIVE_OUTCOME_TO_SRQ_MAPPING[negative_state]


def test_fail_closed_rejects_unmapped_or_unknown_srq_negative_outcome() -> None:
    bench_md = _load_text(BENCHMARK_PROTOCOL_REL_PATH)
    srq_md = _load_text(SRQ_CONTRACT_REL_PATH)

    unknown_srq_md = bench_md.replace(
        "| `NO_ADVANTAGE_DEMONSTRATED` |",
        "| `UNKNOWN_SRQ_STATE` |",
        1,
    )
    with pytest.raises(ValueError, match="fora do enum fechado de 7 estados de SRQ-v0.1"):
        validate_negative_outcome_srq_mapping(unknown_srq_md, srq_md)

    missing_col_md = bench_md.replace("Mapeamento Canônico SRQ-v0.1", "Coluna Removida")
    with pytest.raises(ValueError, match="Mapeamento Canônico SRQ-v0.1"):
        validate_negative_outcome_srq_mapping(missing_col_md, srq_md)


@pytest.mark.parametrize("forbidden_lock", FORBIDDEN_PROMOTION_TOKENS)
def test_fail_closed_rejects_premature_lock_promotion_mutation(forbidden_lock: str) -> None:
    mutated = (
        "QUANTUM_EXPERIMENTS=NOT_AUTHORIZED\n"
        "QUANTUM_ADVANTAGE=NOT_DEMONSTRATED\n"
        "FREEZE=NOT_AUTHORIZED\n"
        f"{forbidden_lock}\n"
    )
    with pytest.raises(ValueError, match="promoção prematura proibida"):
        validate_contract_locks(mutated, "mutated-doc")


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    """Verifica recursivamente se todo objeto estrutural declara additionalProperties: false."""
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            errors.append(f"{path}: objeto estrutural sem additionalProperties: false")
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract"):
                continue
            _check_closed_objects(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", errors)


def _build_draft202012_validator(schema: dict[str, Any]) -> Any:
    """Instancia Draft202012Validator com FormatChecker RFC 3339; falha fechado sem jsonschema."""
    try:
        from jsonschema import Draft202012Validator, FormatChecker
    except ImportError as exc:
        raise ValueError(
            "FAIL_CLOSED: dependência obrigatória jsonschema==4.23.0 ausente — "
            "execute com `uv run --no-project --with pytest==9.2.0 --with jsonschema==4.23.0 "
            "python -O -m pytest tests/test_*qgen*.py -v`"
        ) from exc

    Draft202012Validator.check_schema(schema)
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_rfc3339(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not RFC3339_RE.fullmatch(value):
            raise ValueError("timestamp fora do padrão RFC 3339")
        normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
        datetime.fromisoformat(normalized)
        return True

    return Draft202012Validator(schema, format_checker=checker)


def _assert_schema_rejects(validator: Any, payload: Mapping[str, Any], label: str) -> None:
    """Falha fechado (inclusive sob python -O) se payload inválido for aceito pelo schema."""
    if not list(validator.iter_errors(dict(payload))):
        pytest.fail(f"FAIL_CLOSED: payload inválido '{label}' foi aceito pelo schema")


def validate_qg2_json_schema_contract(
    repo_root: Path,
    schema_rel_path: Path,
    *,
    expected_contract_id: str,
    expected_required_fields: tuple[str, ...],
    sample_payload: Mapping[str, Any],
) -> tuple[dict[str, Any], Any]:
    """Valida schema Draft 2020-12 de QG-2 no disco em modo estritamente fail-closed."""
    schema_path = repo_root / schema_rel_path
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema ausente: {schema_rel_path.as_posix()}")

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors: list[str] = []

    if schema.get("$schema") != EXPECTED_JSON_SCHEMA_DRAFT:
        errors.append(f"$schema inválido: {schema.get('$schema')!r}")
    expected_id = f"https://arkhe.computer/schemas/qgen/v1/{expected_contract_id}.schema.json"
    if schema.get("$id") != expected_id:
        errors.append(f"$id inválido: {schema.get('$id')!r} != {expected_id!r}")

    _check_closed_objects(schema, "$", errors)

    required_fields = tuple(schema.get("required", []))
    if required_fields != expected_required_fields:
        errors.append(
            f"campos obrigatórios divergentes em {expected_contract_id}: "
            f"obtido={required_fields}, esperado={expected_required_fields}"
        )

    backend_enum = tuple(schema.get("$defs", {}).get("BackendClass", {}).get("enum", []))
    if backend_enum != EXPECTED_BACKEND_STATES:
        errors.append(
            f"estados de backend divergentes em {expected_contract_id}: "
            f"obtido={backend_enum}, esperado={EXPECTED_BACKEND_STATES}"
        )

    contract = schema.get("x-arkhe-contract", {})
    if contract.get("contract_id") != expected_contract_id or contract.get("gate") != "QG-2":
        errors.append("metadados x-arkhe-contract inválidos para QG-2")
    prohibitions = contract.get("prohibitions", {})
    for lock_key, lock_val in (
        ("QUANTUM_EXPERIMENTS", "NOT_AUTHORIZED"),
        ("QUANTUM_ADVANTAGE", "NOT_DEMONSTRATED"),
        ("IMPLEMENTATION", "NOT_AUTHORIZED"),
        ("FREEZE", "NOT_AUTHORIZED"),
    ):
        if prohibitions.get(lock_key) != lock_val:
            errors.append(f"trava obrigatória {lock_key}={lock_val} ausente ou adulterada")

    validator = _build_draft202012_validator(schema)
    payload_errors = list(validator.iter_errors(dict(sample_payload)))
    if payload_errors:
        errors.append(f"payload positivo válido rejeitado pelo schema: {payload_errors[0].message}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de {expected_contract_id}:\n - {joined}")
    return schema, validator


def test_qg2_json_schemas_valid_draft202012_and_readonly_envelope_compat() -> None:
    """Valida schemas Draft 2020-12 de QUANTUM_JOB_REQUEST e QUANTUM_JOB_RESULT no disco."""
    req_schema, req_validator = validate_qg2_json_schema_contract(
        REPO_ROOT,
        QUANTUM_JOB_REQUEST_SCHEMA_REL_PATH,
        expected_contract_id="ARKHE-QGEN-QUANTUM-JOB-REQUEST-001",
        expected_required_fields=EXPECTED_JOB_REQUEST_FIELDS,
        sample_payload=_valid_job_request(),
    )
    res_schema, res_validator = validate_qg2_json_schema_contract(
        REPO_ROOT,
        QUANTUM_JOB_RESULT_SCHEMA_REL_PATH,
        expected_contract_id="ARKHE-QGEN-QUANTUM-JOB-RESULT-001",
        expected_required_fields=EXPECTED_JOB_RESULT_MIN_FIELDS,
        sample_payload=_valid_job_result(),
    )

    for schema_label, qg2_schema in (
        ("QUANTUM-JOB-REQUEST-001", req_schema),
        ("QUANTUM-JOB-RESULT-001", res_schema),
    ):
        env_ref = qg2_schema["x-arkhe-contract"].get("readonly_envelope_ref", {})
        if env_ref.get("schema_version") != CANONICAL_ENVELOPE_COMPAT_LABEL:
            pytest.fail(
                f"FAIL_CLOSED: {schema_label} deve documentar readonly_envelope_ref.schema_version="
                f"{CANONICAL_ENVELOPE_COMPAT_LABEL!r}, obtido {env_ref.get('schema_version')!r}"
            )
        if (
            frozenset(env_ref.get("supported_schema_versions", ()))
            != CANONICAL_ENVELOPE_SCHEMA_VERSIONS
        ):
            pytest.fail(
                f"FAIL_CLOSED: {schema_label} deve declarar supported_schema_versions fechado "
                f"{sorted(CANONICAL_ENVELOPE_SCHEMA_VERSIONS)}"
            )

    if res_schema["properties"]["authority_eligible"].get("const") is not False:
        pytest.fail("FAIL_CLOSED: authority_eligible deve fixar const: false")
    timing_req = tuple(res_schema["$defs"]["Qnt08TimingBreakdown"]["required"])
    if timing_req != (*QNT08_TIMING_COMPONENTS, "T_total"):
        pytest.fail(f"FAIL_CLOSED: parcelas QNT-08 divergentes em timing_breakdown: {timing_req}")

    if SIBLING_ENVELOPE_SCHEMA_PATH.is_file():
        env_schema = json.loads(SIBLING_ENVELOPE_SCHEMA_PATH.read_text(encoding="utf-8"))
        if tuple(req_schema["properties"]["circuit_ir_format"]["enum"]) != tuple(
            env_schema["properties"]["circuit_ir_format"]["enum"]
        ):
            pytest.fail("FAIL_CLOSED: divergência read-only em circuit_ir_format (request)")
        if tuple(res_schema["properties"]["circuit_ir_format"]["enum"]) != tuple(
            env_schema["properties"]["circuit_ir_format"]["enum"]
        ):
            pytest.fail("FAIL_CLOSED: divergência read-only em circuit_ir_format (result)")
        if tuple(res_schema["$defs"]["ProvenanceSignature"]["required"]) != tuple(
            env_schema["properties"]["provenance_signature"]["required"]
        ):
            pytest.fail("FAIL_CLOSED: divergência read-only em provenance_signature.required")

    extra_req = _valid_job_request()
    extra_req["unexpected_field"] = "forbidden"
    _assert_schema_rejects(req_validator, extra_req, "quantum_job_request_extra_field")

    sim_null_seed = _valid_job_request()
    sim_null_seed["seed"] = None
    _assert_schema_rejects(req_validator, sim_null_seed, "quantum_job_request_sim_null_seed")

    confused_req = _valid_job_request()
    confused_req["backend_class"] = "QUANTUM_HARDWARE"
    confused_req["target_execution_regime"] = "local_aer_noisy"
    _assert_schema_rejects(req_validator, confused_req, "quantum_job_request_qg2_i02_confusion")

    extra_res = _valid_job_result()
    extra_res["unexpected_field"] = "forbidden"
    _assert_schema_rejects(res_validator, extra_res, "quantum_job_result_extra_field")

    auth_true_res = _valid_job_result()
    auth_true_res["authority_eligible"] = True
    _assert_schema_rejects(res_validator, auth_true_res, "quantum_job_result_authority_true")

    confused_res = _valid_job_result(
        backend_class="QUANTUM_HARDWARE",
        execution_regime="local_aer_noisy",
        provider="qiskit_aer_simulator",
    )
    _assert_schema_rejects(res_validator, confused_res, "quantum_job_result_qg2_i02_confusion")

    missing_timing_res = _valid_job_result()
    del missing_timing_res["timing_breakdown"]["T_mitigação"]
    _assert_schema_rejects(res_validator, missing_timing_res, "quantum_job_result_missing_qnt08")

    bad_cal_ts_res = _valid_job_result()
    bad_cal_ts_res["calibration_timestamp"] = "2026-02-30T10:00:00Z"
    _assert_schema_rejects(res_validator, bad_cal_ts_res, "quantum_job_result_invalid_rfc3339")


def test_qg2_json_schemas_fail_closed_when_removed_or_jsonschema_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Remoção dos schemas QG-2 ou ausência de jsonschema falha fechado."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        validate_qg2_json_schema_contract(
            tmp_path,
            QUANTUM_JOB_REQUEST_SCHEMA_REL_PATH,
            expected_contract_id="ARKHE-QGEN-QUANTUM-JOB-REQUEST-001",
            expected_required_fields=EXPECTED_JOB_REQUEST_FIELDS,
            sample_payload=_valid_job_request(),
        )
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        validate_qg2_json_schema_contract(
            tmp_path,
            QUANTUM_JOB_RESULT_SCHEMA_REL_PATH,
            expected_contract_id="ARKHE-QGEN-QUANTUM-JOB-RESULT-001",
            expected_required_fields=EXPECTED_JOB_RESULT_MIN_FIELDS,
            sample_payload=_valid_job_result(),
        )

    monkeypatch.setitem(sys.modules, "jsonschema", None)
    with pytest.raises(ValueError, match="FAIL_CLOSED: dependência obrigatória jsonschema"):
        _build_draft202012_validator({"type": "object"})


@pytest.mark.parametrize("suffix", ["\n", "\r\n"])
def test_fail_closed_rejects_trailing_newlines_in_hashes_and_timestamps(suffix: str) -> None:
    """Falha fechado se houver \\n ou \\r\\n final em hashes SHA-256 ou timestamps RFC 3339."""
    bad_req_hash_res = _valid_job_result()
    bad_req_hash_res["request_hash"] = "b" * 64 + suffix
    with pytest.raises(ValueError, match="request_hash"):
        validate_quantum_job_result(bad_req_hash_res)

    bad_circ_hash_res = _valid_job_result()
    bad_circ_hash_res["circuit_hash"] = "a" * 64 + suffix
    with pytest.raises(ValueError, match="circuit_hash"):
        validate_quantum_job_result(bad_circ_hash_res)

    bad_circ_hash_req = _valid_job_request()
    bad_circ_hash_req["circuit_hash"] = "a" * 64 + suffix
    with pytest.raises(ValueError, match="circuit_hash"):
        validate_quantum_job_request(bad_circ_hash_req)

    bad_cal_ts_res = _valid_job_result(calibration_timestamp="2027-01-02T00:00:00Z" + suffix)
    with pytest.raises(ValueError, match="calibration_timestamp"):
        validate_quantum_job_result(bad_cal_ts_res)

    bad_created_req = _valid_job_request()
    bad_created_req["created_at_utc"] = "2027-01-02T00:00:00Z" + suffix
    with pytest.raises(ValueError, match="created_at_utc"):
        validate_quantum_job_request(bad_created_req)

    _, res_validator = validate_qg2_json_schema_contract(
        REPO_ROOT,
        QUANTUM_JOB_RESULT_SCHEMA_REL_PATH,
        expected_contract_id="ARKHE-QGEN-QUANTUM-JOB-RESULT-001",
        expected_required_fields=EXPECTED_JOB_RESULT_MIN_FIELDS,
        sample_payload=_valid_job_result(),
    )
    _assert_schema_rejects(
        res_validator, bad_cal_ts_res, f"calibration_timestamp_suffix_{suffix!r}"
    )

    created_at_validator = _build_draft202012_validator(
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["created_at_utc"],
            "properties": {"created_at_utc": {"type": "string", "format": "date-time"}},
        }
    )
    _assert_schema_rejects(
        created_at_validator,
        {"created_at_utc": "2027-01-02T00:00:00Z" + suffix},
        f"created_at_utc_suffix_{suffix!r}",
    )


def test_fail_closed_rejects_non_ascii_unicode_digits_in_rfc3339_timestamps() -> None:
    """Falha fechado para dígitos Unicode não-ASCII (ex.: arábicos-índicos) em timestamps RFC 3339."""
    arabic_indic_ts = "٢٠٢٧-٠١-٠٢T١٢:٠٠:٠٠Z"

    bad_cal_ts_res = _valid_job_result(calibration_timestamp=arabic_indic_ts)
    with pytest.raises(ValueError, match="calibration_timestamp"):
        validate_quantum_job_result(bad_cal_ts_res)

    bad_created_req = _valid_job_request()
    bad_created_req["created_at_utc"] = arabic_indic_ts
    with pytest.raises(ValueError, match="created_at_utc"):
        validate_quantum_job_request(bad_created_req)

    _, res_validator = validate_qg2_json_schema_contract(
        REPO_ROOT,
        QUANTUM_JOB_RESULT_SCHEMA_REL_PATH,
        expected_contract_id="ARKHE-QGEN-QUANTUM-JOB-RESULT-001",
        expected_required_fields=EXPECTED_JOB_RESULT_MIN_FIELDS,
        sample_payload=_valid_job_result(),
    )
    _assert_schema_rejects(
        res_validator, bad_cal_ts_res, "calibration_timestamp_arabic_indic_digits"
    )

    created_at_validator = _build_draft202012_validator(
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["created_at_utc"],
            "properties": {"created_at_utc": {"type": "string", "format": "date-time"}},
        }
    )
    _assert_schema_rejects(
        created_at_validator,
        {"created_at_utc": arabic_indic_ts},
        "created_at_utc_arabic_indic_digits",
    )


@pytest.mark.parametrize("suffix", ["\n", "\r\n"])
def test_qg2_json_schemas_reject_trailing_newlines_without_format_checker(suffix: str) -> None:
    """Rejeita \\n e \\r\\n finais diretamente em Draft202012Validator sem format_checker."""
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        pytest.fail("FAIL_CLOSED: dependência obrigatória jsonschema==4.23.0 ausente")

    req_schema = json.loads(
        (REPO_ROOT / QUANTUM_JOB_REQUEST_SCHEMA_REL_PATH).read_text(encoding="utf-8")
    )
    res_schema = json.loads(
        (REPO_ROOT / QUANTUM_JOB_RESULT_SCHEMA_REL_PATH).read_text(encoding="utf-8")
    )
    Draft202012Validator.check_schema(req_schema)
    Draft202012Validator.check_schema(res_schema)
    req_validator = Draft202012Validator(req_schema)
    res_validator = Draft202012Validator(res_schema)

    ideal_null_cal = _valid_job_result(
        execution_regime="local_aer_ideal",
        noise_model_applied=False,
        calibration_timestamp=None,
    )
    ideal_errors = list(res_validator.iter_errors(ideal_null_cal))
    if ideal_errors:
        pytest.fail(
            "FAIL_CLOSED: calibration_timestamp=null deveria permanecer aceito em "
            f"local_aer_ideal: {ideal_errors[0].message}"
        )

    bad_req = _valid_job_request()
    bad_req["circuit_hash"] = str(bad_req["circuit_hash"]) + suffix
    _assert_schema_rejects(req_validator, bad_req, f"request_circuit_hash_{suffix!r}")

    result_mutations: tuple[tuple[str, Any], ...] = (
        ("request_hash", lambda r: r.__setitem__("request_hash", str(r["request_hash"]) + suffix)),
        ("circuit_hash", lambda r: r.__setitem__("circuit_hash", str(r["circuit_hash"]) + suffix)),
        (
            "calibration_timestamp",
            lambda r: r.__setitem__(
                "calibration_timestamp", str(r["calibration_timestamp"]) + suffix
            ),
        ),
        (
            "provenance_signature.payload_sha256",
            lambda r: r["provenance_signature"].__setitem__(
                "payload_sha256", str(r["provenance_signature"]["payload_sha256"]) + suffix
            ),
        ),
        (
            "provenance_signature.signature_hex",
            lambda r: r["provenance_signature"].__setitem__(
                "signature_hex", str(r["provenance_signature"]["signature_hex"]) + suffix
            ),
        ),
        (
            "provenance_signature.signed_at",
            lambda r: r["provenance_signature"].__setitem__(
                "signed_at", str(r["provenance_signature"]["signed_at"]) + suffix
            ),
        ),
    )
    for label, mutator in result_mutations:
        bad_res = _valid_job_result()
        mutator(bad_res)
        _assert_schema_rejects(res_validator, bad_res, f"result_{label}_{suffix!r}")
