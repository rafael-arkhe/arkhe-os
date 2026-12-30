"""Suíte consumidora fail-closed para os contratos ARKHE-QGEN (QG-1 e QG-3).

Valida diretamente do disco (em modo somente leitura sobre schemas AOS canônicos):
- `docs/contracts/ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1.md` (`QG-1`)
- `docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md` (`QG-3`)
- `docs/contracts/AOS-AUTH-001.schema.json`
- `docs/contracts/AOS-EFFECT-001.schema.json`
- `docs/contracts/AOS-PROVENANCE-001.schema.json`
- `docs/contracts/AOS-RECOVERY-001.schema.json`
- `docs/contracts/AOS-RESOURCE-001.schema.json`

Falha imediatamente em modo fail-closed diante de remoção, truncamento, promoção
prematura de travas, deriva de fronteira face ao `genomic_eval` (`GEN-I2`), uso
de termos `pt-PT`, fabricação de hashes SHA-256 ou relaxamento dos manifestos
determinísticos `QG-1` e `QG-3`.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
QG1_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1.md")
QG3_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md")

REQUIRED_AOS_SCHEMAS: tuple[Path, ...] = (
    Path("docs/contracts/AOS-AUTH-001.schema.json"),
    Path("docs/contracts/AOS-EFFECT-001.schema.json"),
    Path("docs/contracts/AOS-PROVENANCE-001.schema.json"),
    Path("docs/contracts/AOS-RECOVERY-001.schema.json"),
    Path("docs/contracts/AOS-RESOURCE-001.schema.json"),
)

QG1_REQUIRED_HEADINGS: tuple[str, ...] = (
    "## 1. Escopo, Fronteiras Epistêmicas e Não-Objetivos",
    "## 2. Fronteira Delimitada face ao `genomic_eval` (`arkhe-chain`) e Contratos Irmãos",
    "## 3. Invariantes Normativos (`QG1-I01..QG1-I10`)",
    "## 4. Matriz de Ameaças STRIDE (`QG1-TM-01..QG1-TM-08`)",
    "## 5. Schema Determinístico de Manifesto de Pipeline (`ARKHE-QGEN-GENOMICS-PIPELINE-MANIFEST` v0.1)",
    "## 6. Critérios de Aceitação (`QG1-AT-001..QG1-AT-010`) e Testes Negativos (`QG1-NT-001..QG1-NT-008`)",
    "## 7. Bloqueios Abertos (`QG1-B01..QG1-B08`)",
    "## 8. Estado Final Normativo (Travas Obrigatórias)",
)

QG3_REQUIRED_HEADINGS: tuple[str, ...] = (
    "## 1. Escopo, Fronteiras Epistêmicas e Não-Objetivos",
    "## 2. Reconciliação com `QG-1`, `genomic_eval` e Contratos Canônicos",
    "## 3. Invariantes Normativos (`QG3-I01..QG3-I10`)",
    "## 4. Matriz de Ameaças STRIDE (`QG3-TM-01..QG3-TM-08`)",
    "## 5. Schema Determinístico de Manifesto de Simulação (`ARKHE-QGEN-MOLECULAR-SIMULATION-MANIFEST` v0.1)",
    "## 6. Critérios de Aceitação (`QG3-AT-001..QG3-AT-010`) e Testes Negativos (`QG3-NT-001..QG3-NT-008`)",
    "## 7. Bloqueios Abertos (`QG3-B01..QG3-B08`)",
    "## 8. Estado Final Normativo (Travas Obrigatórias)",
)

QG1_REQUIRED_FINAL_STATE_LINES: tuple[str, ...] = (
    "CONTRACT_ID=ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1",
    "OBSERVATORY_DOMAIN=QG-1",
    "CONTRACT_STATUS=SPECIFIED_DRAFT",
    "QGEN_PIPELINE_EXECUTION=NOT_IMPLEMENTED",
    "GENOMIC_EVAL_SCOPE=DETERMINISTIC_SEQUENCE_METRICS_AND_GEN_I2_ONLY",
    "CLINICAL_DIAGNOSTIC_USE=PROHIBITED",
    "WETLAB_AUTONOMOUS_EXECUTION=PROHIBITED",
    "BENCHMARK_STATUS=NOT_RUN",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

QG3_REQUIRED_FINAL_STATE_LINES: tuple[str, ...] = (
    "CONTRACT_ID=ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1",
    "OBSERVATORY_DOMAIN=QG-3",
    "CONTRACT_STATUS=SPECIFIED_DRAFT",
    "MOLECULAR_SIMULATION_ENGINE=NOT_IMPLEMENTED",
    "GENOMIC_EVAL_IS_MOLECULAR_ORACLE=FALSE",
    "QUANTUM_ADVANTAGE_CLAIM=PROHIBITED",
    "PHYSICAL_SYNTHESIS_EXECUTION=PROHIBITED",
    "BENCHMARK_STATUS=NOT_RUN",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

QG1_REQUIRED_TOKENS: tuple[str, ...] = (
    "ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1",
    "ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1",
    "genomic-eval-v0.1.0.md",
    "GEN-I2",
    "RequireThirdAdjudicator",
    "count_tandem_repeats",
    "kmer_overlap_bps",
    "cpg_oe_bps",
    "GENOMIC_EVAL_HOLDS_KEYS = false",
    "GENOMIC_EVAL_WRITES_EVIDENCE = false",
    "GENOMIC_EVAL_RELEASES_EFFECT = false",
    "RATTLE / AnTT NOT_RUN",
    "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
    "ActionGate",
    "ContainmentGate::authorize_routed_admitted",
    "AGI.go",
    "LGPD",
)

QG3_REQUIRED_TOKENS: tuple[str, ...] = (
    "ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1",
    "ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1",
    "genomic-eval-v0.1.0.md",
    "GEN-I2",
    "EXACT_CLASSICAL_REFERENCE",
    "VARIATIONAL_APPROXIMATION",
    "NOISY_NISQ_BACKEND",
    "QUANTUM_ADVANTAGE_CLAIM=PROHIBITED",
    "PHYSICAL_SYNTHESIS_EXECUTION=PROHIBITED",
    "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
    "AOS-RESOURCE-001",
    "AOS-PROVENANCE-001",
    "ActionGate",
    "AGI.go",
)

FORBIDDEN_PREMATURE_PROMOTION_TOKENS: tuple[str, ...] = (
    "CONTRACT_STATUS=FROZEN",
    "CONTRACT_STATUS=ACTIVE",
    "CONTRACT_STATUS=APPROVED",
    "QGEN_PIPELINE_EXECUTION=IMPLEMENTED",
    "MOLECULAR_SIMULATION_ENGINE=IMPLEMENTED",
    "CLINICAL_DIAGNOSTIC_USE=ALLOWED",
    "WETLAB_AUTONOMOUS_EXECUTION=ALLOWED",
    "QUANTUM_ADVANTAGE_CLAIM=ESTABLISHED",
    "QUANTUM_ADVANTAGE_CLAIM=ALLOWED",
    "PHYSICAL_SYNTHESIS_EXECUTION=ALLOWED",
    "GENOMIC_EVAL_IS_MOLECULAR_ORACLE=TRUE",
    "BENCHMARK_STATUS=PASS",
    "BENCHMARK_STATUS=PASSED",
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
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

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")

QG1_INVARIANTS: tuple[str, ...] = tuple(f"QG1-I{i:02d}" for i in range(1, 11))
QG1_THREATS: tuple[str, ...] = tuple(f"QG1-TM-{i:02d}" for i in range(1, 9))
QG1_ACCEPTANCE: tuple[str, ...] = tuple(f"QG1-AT-{i:03d}" for i in range(1, 11))
QG1_NEGATIVE: tuple[str, ...] = tuple(f"QG1-NT-{i:03d}" for i in range(1, 9))
QG1_BLOCKERS: tuple[str, ...] = tuple(f"QG1-B{i:02d}" for i in range(1, 9))

QG3_INVARIANTS: tuple[str, ...] = tuple(f"QG3-I{i:02d}" for i in range(1, 11))
QG3_THREATS: tuple[str, ...] = tuple(f"QG3-TM-{i:02d}" for i in range(1, 9))
QG3_ACCEPTANCE: tuple[str, ...] = tuple(f"QG3-AT-{i:03d}" for i in range(1, 11))
QG3_NEGATIVE: tuple[str, ...] = tuple(f"QG3-NT-{i:03d}" for i in range(1, 9))
QG3_BLOCKERS: tuple[str, ...] = tuple(f"QG3-B{i:02d}" for i in range(1, 9))

ALLOWED_ORACLE_REGIMES: frozenset[str] = frozenset(
    {
        "EXACT_CLASSICAL_REFERENCE",
        "VARIATIONAL_APPROXIMATION",
        "NOISY_NISQ_BACKEND",
    }
)


def _load_text(path: Path) -> str:
    if not path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: documento obrigatório ausente: {path}")
    return path.read_text(encoding="utf-8")


def _extract_block(content: str, begin_marker: str, end_marker: str, label: str) -> str:
    start = content.find(begin_marker)
    end = content.find(end_marker)
    if start == -1 or end == -1 or end <= start:
        raise ValueError(f"FAIL_CLOSED: marcadores BEGIN/END ausentes ou inválidos para {label}")
    return content[start + len(begin_marker) : end]


def _extract_json_from_block(block: str, label: str) -> dict[str, Any]:
    match = re.search(r"```json\s*(\{.*?\})\s*```", block, flags=re.DOTALL)
    if not match:
        raise ValueError(f"FAIL_CLOSED: bloco JSON ausente em {label}")
    parsed = json.loads(match.group(1))
    if not isinstance(parsed, dict):
        raise ValueError(f"FAIL_CLOSED: manifesto JSON em {label} deve ser um objeto")
    return parsed


def _extract_final_state_lines(block: str, label: str) -> list[str]:
    match = re.search(r"```text\s*(.*?)\s*```", block, flags=re.DOTALL)
    if not match:
        raise ValueError(f"FAIL_CLOSED: bloco ```text ausente em {label}")
    return [line.strip() for line in match.group(1).splitlines() if line.strip()]


def _check_table_ids_and_status(
    block: str,
    expected_ids: tuple[str, ...],
    expected_status: str | None,
    label: str,
) -> None:
    rows = [
        line.strip()
        for line in block.splitlines()
        if line.strip().startswith("| `") and line.strip().endswith("|")
    ]
    found_ids: list[str] = []
    for row in rows:
        cells = [cell.strip() for cell in row.strip("|").split("|")]
        if not cells:
            continue
        item_id = cells[0].strip("`")
        found_ids.append(item_id)
        if expected_status is not None:
            actual_status = cells[-1].strip("`")
            if actual_status != expected_status:
                raise ValueError(
                    f"FAIL_CLOSED: {label} item {item_id} possui estado '{actual_status}', "
                    f"esperado '{expected_status}'"
                )
    if tuple(found_ids) != expected_ids:
        raise ValueError(
            f"FAIL_CLOSED: IDs divergentes em {label}: obtidos {found_ids}, "
            f"esperados {list(expected_ids)}"
        )


def _check_no_pt_pt_or_fabricated_hashes(content: str, label: str) -> None:
    for code, pattern in FORBIDDEN_PT_PT_PATTERNS:
        if pattern.search(content):
            raise ValueError(f"FAIL_CLOSED: termo proibido ({code}) encontrado em {label}")
    if SHA256_HEX_RE.search(content):
        raise ValueError(
            f"FAIL_CLOSED: hash SHA-256 literal/fabricado detectado em {label}; "
            "rascunho normativo não pode conter digests sintéticos"
        )


def validate_qg1_contract_document(content: str) -> dict[str, Any]:
    """Valida integralmente ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1 em modo fail-closed."""
    _check_no_pt_pt_or_fabricated_hashes(content, "QG-1")

    for heading in QG1_REQUIRED_HEADINGS:
        if heading not in content:
            raise ValueError(f"FAIL_CLOSED: seção obrigatória ausente em QG-1: {heading}")

    for token in QG1_REQUIRED_TOKENS:
        if token not in content:
            raise ValueError(f"FAIL_CLOSED: token obrigatório ausente em QG-1: {token}")

    for forbidden in FORBIDDEN_PREMATURE_PROMOTION_TOKENS:
        if forbidden in content:
            raise ValueError(f"FAIL_CLOSED: promoção prematura proibida em QG-1: {forbidden}")

    _extract_block(
        content,
        "<!-- BEGIN: QG1-BOUNDARY-MATRIX -->",
        "<!-- END: QG1-BOUNDARY-MATRIX -->",
        "QG1-BOUNDARY-MATRIX",
    )
    _check_table_ids_and_status(
        _extract_block(
            content,
            "<!-- BEGIN: QG1-INVARIANTS -->",
            "<!-- END: QG1-INVARIANTS -->",
            "QG1-INVARIANTS",
        ),
        QG1_INVARIANTS,
        None,
        "QG1-INVARIANTS",
    )
    _check_table_ids_and_status(
        _extract_block(
            content,
            "<!-- BEGIN: QG1-THREAT-MODEL -->",
            "<!-- END: QG1-THREAT-MODEL -->",
            "QG1-THREAT-MODEL",
        ),
        QG1_THREATS,
        None,
        "QG1-THREAT-MODEL",
    )
    _check_table_ids_and_status(
        _extract_block(
            content,
            "<!-- BEGIN: QG1-ACCEPTANCE-TESTS -->",
            "<!-- END: QG1-ACCEPTANCE-TESTS -->",
            "QG1-ACCEPTANCE-TESTS",
        ),
        QG1_ACCEPTANCE,
        "NOT_RUN",
        "QG1-ACCEPTANCE-TESTS",
    )
    _check_table_ids_and_status(
        _extract_block(
            content,
            "<!-- BEGIN: QG1-NEGATIVE-TESTS -->",
            "<!-- END: QG1-NEGATIVE-TESTS -->",
            "QG1-NEGATIVE-TESTS",
        ),
        QG1_NEGATIVE,
        "NOT_RUN",
        "QG1-NEGATIVE-TESTS",
    )
    _check_table_ids_and_status(
        _extract_block(
            content,
            "<!-- BEGIN: QG1-BLOCKERS -->",
            "<!-- END: QG1-BLOCKERS -->",
            "QG1-BLOCKERS",
        ),
        QG1_BLOCKERS,
        "OPEN",
        "QG1-BLOCKERS",
    )

    final_state_lines = _extract_final_state_lines(
        _extract_block(
            content,
            "<!-- BEGIN: QG1-FINAL-STATE -->",
            "<!-- END: QG1-FINAL-STATE -->",
            "QG1-FINAL-STATE",
        ),
        "QG1-FINAL-STATE",
    )
    if tuple(final_state_lines) != QG1_REQUIRED_FINAL_STATE_LINES:
        raise ValueError(
            "FAIL_CLOSED: estado final divergente em QG-1: "
            f"{final_state_lines} != {list(QG1_REQUIRED_FINAL_STATE_LINES)}"
        )

    manifest = _extract_json_from_block(
        _extract_block(
            content,
            "<!-- BEGIN: QG1-MANIFEST-SCHEMA -->",
            "<!-- END: QG1-MANIFEST-SCHEMA -->",
            "QG1-MANIFEST-SCHEMA",
        ),
        "QG1-MANIFEST-SCHEMA",
    )
    validate_qg1_manifest(manifest)
    return manifest


def validate_qg3_contract_document(content: str) -> dict[str, Any]:
    """Valida integralmente ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1 em modo fail-closed."""
    _check_no_pt_pt_or_fabricated_hashes(content, "QG-3")

    for heading in QG3_REQUIRED_HEADINGS:
        if heading not in content:
            raise ValueError(f"FAIL_CLOSED: seção obrigatória ausente em QG-3: {heading}")

    for token in QG3_REQUIRED_TOKENS:
        if token not in content:
            raise ValueError(f"FAIL_CLOSED: token obrigatório ausente em QG-3: {token}")

    for forbidden in FORBIDDEN_PREMATURE_PROMOTION_TOKENS:
        if forbidden in content:
            raise ValueError(f"FAIL_CLOSED: promoção prematura proibida em QG-3: {forbidden}")

    _extract_block(
        content,
        "<!-- BEGIN: QG3-BOUNDARY-MATRIX -->",
        "<!-- END: QG3-BOUNDARY-MATRIX -->",
        "QG3-BOUNDARY-MATRIX",
    )
    _check_table_ids_and_status(
        _extract_block(
            content,
            "<!-- BEGIN: QG3-INVARIANTS -->",
            "<!-- END: QG3-INVARIANTS -->",
            "QG3-INVARIANTS",
        ),
        QG3_INVARIANTS,
        None,
        "QG3-INVARIANTS",
    )
    _check_table_ids_and_status(
        _extract_block(
            content,
            "<!-- BEGIN: QG3-THREAT-MODEL -->",
            "<!-- END: QG3-THREAT-MODEL -->",
            "QG3-THREAT-MODEL",
        ),
        QG3_THREATS,
        None,
        "QG3-THREAT-MODEL",
    )
    _check_table_ids_and_status(
        _extract_block(
            content,
            "<!-- BEGIN: QG3-ACCEPTANCE-TESTS -->",
            "<!-- END: QG3-ACCEPTANCE-TESTS -->",
            "QG3-ACCEPTANCE-TESTS",
        ),
        QG3_ACCEPTANCE,
        "NOT_RUN",
        "QG3-ACCEPTANCE-TESTS",
    )
    _check_table_ids_and_status(
        _extract_block(
            content,
            "<!-- BEGIN: QG3-NEGATIVE-TESTS -->",
            "<!-- END: QG3-NEGATIVE-TESTS -->",
            "QG3-NEGATIVE-TESTS",
        ),
        QG3_NEGATIVE,
        "NOT_RUN",
        "QG3-NEGATIVE-TESTS",
    )
    _check_table_ids_and_status(
        _extract_block(
            content,
            "<!-- BEGIN: QG3-BLOCKERS -->",
            "<!-- END: QG3-BLOCKERS -->",
            "QG3-BLOCKERS",
        ),
        QG3_BLOCKERS,
        "OPEN",
        "QG3-BLOCKERS",
    )

    final_state_lines = _extract_final_state_lines(
        _extract_block(
            content,
            "<!-- BEGIN: QG3-FINAL-STATE -->",
            "<!-- END: QG3-FINAL-STATE -->",
            "QG3-FINAL-STATE",
        ),
        "QG3-FINAL-STATE",
    )
    if tuple(final_state_lines) != QG3_REQUIRED_FINAL_STATE_LINES:
        raise ValueError(
            "FAIL_CLOSED: estado final divergente em QG-3: "
            f"{final_state_lines} != {list(QG3_REQUIRED_FINAL_STATE_LINES)}"
        )

    manifest = _extract_json_from_block(
        _extract_block(
            content,
            "<!-- BEGIN: QG3-MANIFEST-SCHEMA -->",
            "<!-- END: QG3-MANIFEST-SCHEMA -->",
            "QG3-MANIFEST-SCHEMA",
        ),
        "QG3-MANIFEST-SCHEMA",
    )
    validate_qg3_manifest(manifest)
    return manifest


def validate_qg1_manifest(manifest: dict[str, Any]) -> None:
    """Valida manifesto QG-1 em memória em modo estritamente fail-closed."""
    if manifest.get("schema_id") != "ARKHE-QGEN-GENOMICS-PIPELINE-MANIFEST":
        raise ValueError("FAIL_CLOSED: schema_id inválido para QG-1")
    if manifest.get("contract_id") != "ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1":
        raise ValueError("FAIL_CLOSED: contract_id inválido para QG-1")
    if manifest.get("observatory_domain") != "QG-1":
        raise ValueError("FAIL_CLOSED: observatory_domain deve ser 'QG-1'")
    if (
        manifest.get("sibling_molecular_contract")
        != "ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1"
    ):
        raise ValueError("FAIL_CLOSED: referência ao contrato irmão QG-3 inválida")

    binding = manifest.get("genomic_eval_binding")
    if not isinstance(binding, dict):
        raise ValueError("FAIL_CLOSED: genomic_eval_binding ausente")
    if binding.get("spec_ref") != "rafael-arkhe/arkhe-chain/docs/specs/genomic-eval-v0.1.0.md":
        raise ValueError("FAIL_CLOSED: spec_ref de genomic_eval inválido")
    if binding.get("scope") != "DETERMINISTIC_SEQUENCE_METRICS_AND_GEN_I2_ONLY":
        raise ValueError("FAIL_CLOSED: escopo de genomic_eval deve permanecer delimitado")
    if binding.get("adjudication_rule") != "GEN-I2":
        raise ValueError("FAIL_CLOSED: regra de adjudicação deve ser 'GEN-I2'")
    if binding.get("tie_verdict") != "RequireThirdAdjudicator":
        raise ValueError("FAIL_CLOSED: empate/divergência deve impor 'RequireThirdAdjudicator'")
    for sealed_key in ("raw_floats_allowed", "holds_keys", "writes_evidence", "releases_effect"):
        if binding.get(sealed_key) is not False:
            raise ValueError(f"FAIL_CLOSED: fronteira selada violada em {sealed_key}")
    max_bytes = binding.get("max_bridge_input_bytes")
    if type(max_bytes) is not int or max_bytes <= 0 or max_bytes > 1_048_576:
        raise ValueError("FAIL_CLOSED: max_bridge_input_bytes deve estar em (0, 1_048_576]")

    locks = manifest.get("locks")
    expected_locks = {
        "CONTRACT_STATUS": "SPECIFIED_DRAFT",
        "QGEN_PIPELINE_EXECUTION": "NOT_IMPLEMENTED",
        "CLINICAL_DIAGNOSTIC_USE": "PROHIBITED",
        "WETLAB_AUTONOMOUS_EXECUTION": "PROHIBITED",
        "BENCHMARK_STATUS": "NOT_RUN",
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
    }
    if locks != expected_locks:
        raise ValueError(f"FAIL_CLOSED: travas QG-1 violadas: {locks!r}")

    bio = manifest.get("biosecurity_screening")
    if not isinstance(bio, dict):
        raise ValueError("FAIL_CLOSED: biosecurity_screening ausente")
    if bio.get("enabled") is not True or bio.get("fail_mode") != "FAIL_CLOSED":
        raise ValueError("FAIL_CLOSED: triagem de biossegurança deve estar ativa em FAIL_CLOSED")
    if bio.get("on_screener_unavailable") not in {"HOLD", "REJECT"}:
        raise ValueError("FAIL_CLOSED: indisponibilidade de triador deve impor HOLD ou REJECT")

    privacy = manifest.get("privacy_policy")
    if not isinstance(privacy, dict):
        raise ValueError("FAIL_CLOSED: privacy_policy ausente")
    if (
        privacy.get("lgpd_compliant") is not True
        or privacy.get("pii_in_receipts_allowed") is not False
        or privacy.get("pseudonymization_required") is not True
        or privacy.get("consent_scope_required") is not True
    ):
        raise ValueError("FAIL_CLOSED: política de privacidade LGPD violada em QG-1")

    authority = manifest.get("authority_boundary")
    if not isinstance(authority, dict):
        raise ValueError("FAIL_CLOSED: authority_boundary ausente")
    if (
        authority.get("policy_mutation_authority") != "ActionGate"
        or authority.get("assurance_mode") != "READ_ONLY"
        or authority.get("agi_go_can_mutate_policy") is not False
    ):
        raise ValueError("FAIL_CLOSED: fronteira de autoridade violada em QG-1")

    stages = manifest.get("stages")
    if not isinstance(stages, list) or "BIOSECURITY_SCREENING" not in stages:
        raise ValueError("FAIL_CLOSED: estágio BIOSECURITY_SCREENING obrigatório em QG-1")
    if "GENOMIC_EVAL_SEQUENCE_GATE" not in stages:
        raise ValueError("FAIL_CLOSED: estágio GENOMIC_EVAL_SEQUENCE_GATE obrigatório em QG-1")
    if stages.index("BIOSECURITY_SCREENING") > stages.index("GENOMIC_EVAL_SEQUENCE_GATE"):
        raise ValueError(
            "FAIL_CLOSED: BIOSECURITY_SCREENING deve preceder GENOMIC_EVAL_SEQUENCE_GATE"
        )


def validate_qg3_manifest(manifest: dict[str, Any]) -> None:
    """Valida manifesto QG-3 em memória em modo estritamente fail-closed."""
    if manifest.get("schema_id") != "ARKHE-QGEN-MOLECULAR-SIMULATION-MANIFEST":
        raise ValueError("FAIL_CLOSED: schema_id inválido para QG-3")
    if manifest.get("contract_id") != "ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1":
        raise ValueError("FAIL_CLOSED: contract_id inválido para QG-3")
    if manifest.get("observatory_domain") != "QG-3":
        raise ValueError("FAIL_CLOSED: observatory_domain deve ser 'QG-3'")
    if manifest.get("upstream_genomics_contract") != "ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1":
        raise ValueError("FAIL_CLOSED: referência ao contrato QG-1 inválida")
    if manifest.get("genomic_eval_is_molecular_oracle") is not False:
        raise ValueError("FAIL_CLOSED: genomic_eval jamais pode atuar como oráculo molecular")
    if manifest.get("oracle_regime") not in ALLOWED_ORACLE_REGIMES:
        raise ValueError("FAIL_CLOSED: oracle_regime fora do conjunto fechado")
    if manifest.get("silent_surrogate_substitution_allowed") is not False:
        raise ValueError("FAIL_CLOSED: substituição silenciosa de oráculo é proibida")

    locks = manifest.get("locks")
    expected_locks = {
        "CONTRACT_STATUS": "SPECIFIED_DRAFT",
        "MOLECULAR_SIMULATION_ENGINE": "NOT_IMPLEMENTED",
        "QUANTUM_ADVANTAGE_CLAIM": "PROHIBITED",
        "PHYSICAL_SYNTHESIS_EXECUTION": "PROHIBITED",
        "BENCHMARK_STATUS": "NOT_RUN",
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
    }
    if locks != expected_locks:
        raise ValueError(f"FAIL_CLOSED: travas QG-3 violadas: {locks!r}")

    bounds = manifest.get("numerical_bounds")
    if not isinstance(bounds, dict):
        raise ValueError("FAIL_CLOSED: numerical_bounds ausente")
    tol = bounds.get("energy_tolerance_microhartree")
    if type(tol) is not int or tol <= 0:
        raise ValueError("FAIL_CLOSED: energy_tolerance_microhartree deve ser inteiro positivo")
    if bounds.get("reject_nan_inf") is not True:
        raise ValueError("FAIL_CLOSED: reject_nan_inf deve ser True")
    if bounds.get("on_non_convergence") not in {"HOLD", "REJECT"}:
        raise ValueError("FAIL_CLOSED: não-convergência deve impor HOLD ou REJECT")
    if bounds.get("deterministic_seed_required") is not True:
        raise ValueError("FAIL_CLOSED: deterministic_seed_required deve ser True")

    budget = manifest.get("resource_budget")
    if not isinstance(budget, dict):
        raise ValueError("FAIL_CLOSED: resource_budget ausente")
    for key in (
        "max_qubits_statevector",
        "max_atoms_classical",
        "max_memory_mib",
        "max_wall_seconds",
    ):
        val = budget.get(key)
        if type(val) is not int or val <= 0:
            raise ValueError(f"FAIL_CLOSED: limite de recurso {key} deve ser inteiro positivo")

    safety = manifest.get("chem_bio_safety_screening")
    if not isinstance(safety, dict):
        raise ValueError("FAIL_CLOSED: chem_bio_safety_screening ausente")
    if safety.get("enabled") is not True or safety.get("fail_mode") != "FAIL_CLOSED":
        raise ValueError("FAIL_CLOSED: triagem quimio/biológica deve estar ativa em FAIL_CLOSED")
    if safety.get("on_screener_unavailable") not in {"HOLD", "REJECT"}:
        raise ValueError("FAIL_CLOSED: indisponibilidade de triador deve impor HOLD ou REJECT")

    authority = manifest.get("authority_boundary")
    if not isinstance(authority, dict):
        raise ValueError("FAIL_CLOSED: authority_boundary ausente")
    if (
        authority.get("policy_mutation_authority") != "ActionGate"
        or authority.get("assurance_mode") != "READ_ONLY"
        or authority.get("agi_go_can_mutate_policy") is not False
    ):
        raise ValueError("FAIL_CLOSED: fronteira de autoridade violada em QG-3")


def test_canonical_aos_schemas_exist_readonly() -> None:
    """Confirma que todos os schemas AOS referenciados por QG-1/QG-3 existem no disco."""
    for rel_path in REQUIRED_AOS_SCHEMAS:
        schema_path = REPO_ROOT / rel_path
        assert schema_path.is_file(), f"schema canônico ausente: {rel_path}"
        parsed = json.loads(schema_path.read_text(encoding="utf-8"))
        assert isinstance(parsed, dict)


def test_qg1_contract_document_valid_fail_closed() -> None:
    """Valida integralmente o contrato QG-1 no disco."""
    content = _load_text(REPO_ROOT / QG1_CONTRACT_REL_PATH)
    manifest = validate_qg1_contract_document(content)
    assert manifest["observatory_domain"] == "QG-1"


def test_qg3_contract_document_valid_fail_closed() -> None:
    """Valida integralmente o contrato QG-3 no disco."""
    content = _load_text(REPO_ROOT / QG3_CONTRACT_REL_PATH)
    manifest = validate_qg3_contract_document(content)
    assert manifest["observatory_domain"] == "QG-3"


@pytest.mark.parametrize(
    "forbidden_token",
    FORBIDDEN_PREMATURE_PROMOTION_TOKENS,
)
def test_qg1_and_qg3_reject_premature_promotion(forbidden_token: str) -> None:
    """Qualquer promoção prematura de trava deve falhar imediatamente em QG-1 e QG-3."""
    qg1 = _load_text(REPO_ROOT / QG1_CONTRACT_REL_PATH) + f"\n{forbidden_token}\n"
    qg3 = _load_text(REPO_ROOT / QG3_CONTRACT_REL_PATH) + f"\n{forbidden_token}\n"
    with pytest.raises(ValueError, match="promoção prematura proibida"):
        validate_qg1_contract_document(qg1)
    with pytest.raises(ValueError, match="promoção prematura proibida"):
        validate_qg3_contract_document(qg3)


def test_contracts_reject_pt_pt_terms_and_fabricated_hashes() -> None:
    """Termos pt-PT e hashes SHA-256 fabricados devem ser rejeitados."""
    qg1 = _load_text(REPO_ROOT / QG1_CONTRACT_REL_PATH)
    qg3 = _load_text(REPO_ROOT / QG3_CONTRACT_REL_PATH)

    with pytest.raises(ValueError, match="termo proibido"):
        validate_qg1_contract_document(qg1 + "\nfich" + "eiro inválido\n")
    with pytest.raises(ValueError, match="SHA-256"):
        validate_qg3_contract_document(qg3 + "\n" + ("a" * 64) + "\n")


@pytest.mark.parametrize(
    ("label", "mutator"),
    [
        (
            "raw_floats_allowed",
            lambda m: m["genomic_eval_binding"].__setitem__("raw_floats_allowed", True),
        ),
        (
            "holds_keys_true",
            lambda m: m["genomic_eval_binding"].__setitem__("holds_keys", True),
        ),
        (
            "releases_effect_true",
            lambda m: m["genomic_eval_binding"].__setitem__("releases_effect", True),
        ),
        (
            "gen_i2_tie_bypass",
            lambda m: m["genomic_eval_binding"].__setitem__("tie_verdict", "Approve"),
        ),
        (
            "bridge_limit_overflow",
            lambda m: m["genomic_eval_binding"].__setitem__("max_bridge_input_bytes", 2_000_000),
        ),
        (
            "clinical_allowed",
            lambda m: m["locks"].__setitem__("CLINICAL_DIAGNOSTIC_USE", "ALLOWED"),
        ),
        (
            "wetlab_allowed",
            lambda m: m["locks"].__setitem__("WETLAB_AUTONOMOUS_EXECUTION", "ALLOWED"),
        ),
        (
            "biosecurity_fail_open",
            lambda m: m["biosecurity_screening"].__setitem__("fail_mode", "FAIL_OPEN"),
        ),
        (
            "pii_in_receipts",
            lambda m: m["privacy_policy"].__setitem__("pii_in_receipts_allowed", True),
        ),
        (
            "agi_go_mutates_policy",
            lambda m: m["authority_boundary"].__setitem__("agi_go_can_mutate_policy", True),
        ),
        (
            "biosecurity_after_gate",
            lambda m: m.__setitem__(
                "stages",
                ["INGEST_AND_QC", "GENOMIC_EVAL_SEQUENCE_GATE", "BIOSECURITY_SCREENING"],
            ),
        ),
    ],
)
def test_qg1_manifest_negative_mutations_fail_closed(
    label: str,
    mutator: Callable[[dict[str, Any]], None],
) -> None:
    """Mutações negativas no manifesto QG-1 devem falhar fechado."""
    base_manifest = validate_qg1_contract_document(_load_text(REPO_ROOT / QG1_CONTRACT_REL_PATH))
    mutated = copy.deepcopy(base_manifest)
    mutator(mutated)
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_qg1_manifest(mutated)


@pytest.mark.parametrize(
    ("label", "mutator"),
    [
        (
            "genomic_eval_as_molecular_oracle",
            lambda m: m.__setitem__("genomic_eval_is_molecular_oracle", True),
        ),
        (
            "silent_surrogate_substitution",
            lambda m: m.__setitem__("silent_surrogate_substitution_allowed", True),
        ),
        (
            "unknown_oracle_regime",
            lambda m: m.__setitem__("oracle_regime", "UNVERIFIED_HEURISTIC"),
        ),
        (
            "quantum_advantage_claimed",
            lambda m: m["locks"].__setitem__("QUANTUM_ADVANTAGE_CLAIM", "ESTABLISHED"),
        ),
        (
            "physical_synthesis_allowed",
            lambda m: m["locks"].__setitem__("PHYSICAL_SYNTHESIS_EXECUTION", "ALLOWED"),
        ),
        (
            "nan_inf_allowed",
            lambda m: m["numerical_bounds"].__setitem__("reject_nan_inf", False),
        ),
        (
            "zero_tolerance",
            lambda m: m["numerical_bounds"].__setitem__("energy_tolerance_microhartree", 0),
        ),
        (
            "unbounded_qubits",
            lambda m: m["resource_budget"].__setitem__("max_qubits_statevector", 0),
        ),
        (
            "chem_bio_fail_open",
            lambda m: m["chem_bio_safety_screening"].__setitem__("fail_mode", "FAIL_OPEN"),
        ),
        (
            "agi_go_mutates_policy",
            lambda m: m["authority_boundary"].__setitem__("agi_go_can_mutate_policy", True),
        ),
    ],
)
def test_qg3_manifest_negative_mutations_fail_closed(
    label: str,
    mutator: Callable[[dict[str, Any]], None],
) -> None:
    """Mutações negativas no manifesto QG-3 devem falhar fechado."""
    base_manifest = validate_qg3_contract_document(_load_text(REPO_ROOT / QG3_CONTRACT_REL_PATH))
    mutated = copy.deepcopy(base_manifest)
    mutator(mutated)
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_qg3_manifest(mutated)
