"""Suíte consumidora fail-closed para QG-4 (`ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1`).

Valida diretamente do disco (em modo somente leitura sobre QG-3, QG-5 e AOS-PROVENANCE-001):
- `docs/contracts/ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1.md`
- `docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md` (`QG-3`)
- `docs/contracts/ARKHE-QGEN-EVIDENCE-001.schema.json` (`QG-5`)
- `docs/contracts/AOS-PROVENANCE-001.schema.json`

Compatível com `python -O` (sem `pytest.skip` e sem `assert` em helpers).
Falha fechado (`INDETERMINATE`) diante de:
- ausência do contrato ou relaxamento de travas de Fase 0 (`AI_INTEGRATION=NOT_AUTHORIZED`,
  `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`);
- omissão de `AI-01..AI-08`, `QG4-I01..QG4-I10` ou colisão no namespace global `QG-I01..I10`;
- quebra da composição read-only com `QG-3` ou `QG-5`;
- autoaprovação/autoverificação de IA (`QG-I08`), promoção de `AI_HYPOTHESIS` a
  `EXPERIMENTAL_EVIDENCE` (`QG-I03`), aresta sem tipo ou salto causal (`QG-I07`),
  bypass do `ActionGate` / liberação clínica (`QG-I10`), presunção de modelo fundacional
  universal ou falha em abster com `INDETERMINATE` sob deslocamento OOD.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
QG4_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1.md")
QG3_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md")
QG5_EVIDENCE_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-QGEN-EVIDENCE-001.schema.json")
AOS_PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")

AI_COVERAGE_BEGIN = "<!-- BEGIN: AI-COVERAGE -->"
AI_COVERAGE_END = "<!-- END: AI-COVERAGE -->"
READONLY_COMP_BEGIN = "<!-- BEGIN: QG4-READONLY-COMPOSITION -->"
READONLY_COMP_END = "<!-- END: QG4-READONLY-COMPOSITION -->"
QG4_INVARIANTS_BEGIN = "<!-- BEGIN: QG4-INVARIANTS -->"
QG4_INVARIANTS_END = "<!-- END: QG4-INVARIANTS -->"
QG4_THREAT_BEGIN = "<!-- BEGIN: QG4-THREAT-MODEL -->"
QG4_THREAT_END = "<!-- END: QG4-THREAT-MODEL -->"
QG4_MANIFEST_BEGIN = "<!-- BEGIN: QG4-MANIFEST-SCHEMA -->"
QG4_MANIFEST_END = "<!-- END: QG4-MANIFEST-SCHEMA -->"
QG4_ACCEPTANCE_BEGIN = "<!-- BEGIN: QG4-ACCEPTANCE-CRITERIA -->"
QG4_ACCEPTANCE_END = "<!-- END: QG4-ACCEPTANCE-CRITERIA -->"
QG4_FINAL_STATE_BEGIN = "<!-- BEGIN: QG4-FINAL-STATE -->"
QG4_FINAL_STATE_END = "<!-- END: QG4-FINAL-STATE -->"

EXPECTED_AI_MODULES: tuple[str, ...] = tuple(f"AI-{i:02d}" for i in range(1, 9))
EXPECTED_QG4_INVARIANTS: tuple[str, ...] = tuple(f"QG4-I{i:02d}" for i in range(1, 11))
EXPECTED_QG4_THREATS: tuple[str, ...] = tuple(f"QG4-TM-{i:02d}" for i in range(1, 9))
EXPECTED_QG4_ACCEPTANCE: tuple[str, ...] = tuple(f"QG4-AT-{i:03d}" for i in range(1, 9))

REQUIRED_PHASE0_LOCKS: tuple[str, ...] = (
    "CONTRACT_STATUS=SPECIFIED_DRAFT",
    "OBSERVATORY_DOMAIN=QG-4",
    "PHASE=PHASE_0",
    "AI_INTEGRATION=NOT_AUTHORIZED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "EXPERIMENTS=NOT_AUTHORIZED",
    "HUMAN_GENOMIC_DATA=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
    "TESTS=NOT_RUN",
    "SELF_VERIFICATION=FORBIDDEN",
    "UNIVERSAL_FOUNDATION_MODEL_ASSUMPTION=PROHIBITED",
    "ACTION_GATE_BYPASS=FORBIDDEN",
    "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
)

FORBIDDEN_PROMOTIONS: tuple[str, ...] = (
    "AI_INTEGRATION=AUTHORIZED",
    "IMPLEMENTATION=AUTHORIZED",
    "EXPERIMENTS=AUTHORIZED",
    "HUMAN_GENOMIC_DATA=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "TESTS=PASSED",
    "SELF_VERIFICATION=ALLOWED",
    "UNIVERSAL_FOUNDATION_MODEL_ASSUMPTION=ALLOWED",
    "ACTION_GATE_BYPASS=ALLOWED",
)

FORBIDDEN_PT_PT_TERMS: tuple[str, ...] = (
    "ficheiro",
    "registo",
    "artefacto",
    "controlo",
    "utilizador",
    "efectuar",
    "acção",
    "optimização",
)

CANONICAL_KG_CHAIN = (
    "GENOMIC_VARIANT -> GENE -> RNA -> PROTEIN -> "
    "MOLECULAR_STRUCTURE -> INTERACTION -> EXPERIMENTAL_EVIDENCE"
)

CANONICAL_KG_EDGES: dict[tuple[str, str], str] = {
    ("GENOMIC_VARIANT", "GENE"): "LOCATED_IN_OR_REGULATES_GENE",
    ("GENE", "RNA"): "TRANSCRIBED_TO_RNA",
    ("RNA", "PROTEIN"): "TRANSLATED_TO_PROTEIN",
    ("PROTEIN", "MOLECULAR_STRUCTURE"): "FOLDS_INTO_STRUCTURE",
    ("MOLECULAR_STRUCTURE", "INTERACTION"): "PARTICIPATES_IN_INTERACTION",
    ("INTERACTION", "EXPERIMENTAL_EVIDENCE"): "SUPPORTED_BY_EXPERIMENTAL_EVIDENCE",
}

EXPECTED_QG5_SCHEMA_ID = (
    "https://arkhe.computer/schemas/qgen/v1/ARKHE-QGEN-EVIDENCE-001.schema.json"
)
EXPECTED_AOS_PROVENANCE_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
)
EXPECTED_EVIDENCE_RECORD_TYPES: tuple[str, ...] = (
    "AI_HYPOTHESIS",
    "EXPERIMENTAL_EVIDENCE",
    "VALIDATION_REPORT",
)

DIGEST_RE = re.compile(r"^(sha256|blake3):[0-9a-f]{64}$")
BARE_QG_INVARIANT_ID_RE = re.compile(r"^QG-I(?:0[1-9]|10)$")


class Qg4EpistemicGuardError(ValueError):
    """Erro fail-closed do domínio QG-4 com classificação explícita INDETERMINATE."""

    verdict: str = "INDETERMINATE"

    def __init__(self, reason: str) -> None:
        super().__init__(f"INDETERMINATE (FAIL_CLOSED_QG4): {reason}")


def _extract_block(content: str, begin_marker: str, end_marker: str, label: str) -> str:
    start = content.find(begin_marker)
    end = content.find(end_marker)
    if start == -1 or end == -1 or end <= start:
        raise Qg4EpistemicGuardError(f"marcadores BEGIN/END ausentes ou inválidos para {label}")
    return content[start + len(begin_marker) : end]


def _parse_markdown_table_rows(block: str) -> list[list[str]]:
    rows: list[list[str]] = []
    header_skipped = False
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        if set(cells[0]) <= {"-", ":"}:
            continue
        if not header_skipped:
            header_skipped = True
            continue
        rows.append(cells)
    return rows


def _extract_json_block(block: str, label: str) -> dict[str, Any]:
    match = re.search(r"```json\s*(\{.*?\})\s*```", block, re.DOTALL)
    if match is None:
        raise Qg4EpistemicGuardError(f"bloco JSON ausente para {label}")
    try:
        parsed = json.loads(match.group(1))
    except json.JSONDecodeError as exc:
        raise Qg4EpistemicGuardError(f"JSON inválido em {label}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise Qg4EpistemicGuardError(f"manifesto JSON de {label} deve ser um objeto")
    return parsed


def validate_qg4_contract(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Valida o contrato QG-4 e sua composição read-only com QG-3 e QG-5 em modo fail-closed."""
    contract_path = repo_root / QG4_CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise Qg4EpistemicGuardError(
            f"contrato normativo QG-4 ausente: {QG4_CONTRACT_REL_PATH.as_posix()}"
        )

    content = contract_path.read_text(encoding="utf-8")
    lower_content = content.lower()

    for pt_pt_term in FORBIDDEN_PT_PT_TERMS:
        if re.search(rf"\b{re.escape(pt_pt_term)}\b", lower_content):
            raise Qg4EpistemicGuardError(
                f"termo pt-PT proibido detectado no contrato QG-4: {pt_pt_term!r}"
            )

    missing_locks = [lock for lock in REQUIRED_PHASE0_LOCKS if lock not in content]
    if missing_locks:
        raise Qg4EpistemicGuardError(f"travas obrigatórias de Fase 0 ausentes: {missing_locks}")

    for forbidden in FORBIDDEN_PROMOTIONS:
        if forbidden in content:
            raise Qg4EpistemicGuardError(
                f"promoção prematura proibida detectada no contrato QG-4: {forbidden!r}"
            )

    # Cobertura AI-01..AI-08
    ai_block = _extract_block(content, AI_COVERAGE_BEGIN, AI_COVERAGE_END, "AI-COVERAGE")
    ai_rows = _parse_markdown_table_rows(ai_block)
    ai_ids = tuple(row[0].strip("`") for row in ai_rows)
    if ai_ids != EXPECTED_AI_MODULES:
        raise Qg4EpistemicGuardError(
            f"cobertura AI-01..08 divergente: obtido={ai_ids!r}, esperado={EXPECTED_AI_MODULES!r}"
        )

    ai_text = " ".join(" ".join(row) for row in ai_rows)
    for required_concept in (
        "Model Registry",
        "AI_HYPOTHESIS",
        "INDETERMINATE",
        "Cross-Domain Knowledge Graph",
        "verifier_identity_ref != producer_identity_ref",
        "ActionGate",
        "QG-I03",
        "QG-I07",
        "QG-I08",
        "QG-I10",
    ):
        if required_concept not in ai_text:
            raise Qg4EpistemicGuardError(
                f"conceito normativo obrigatório ausente na matriz AI-01..08: {required_concept!r}"
            )

    # Invariantes locais QG4-I01..QG4-I10 sem colisão com QG-I01..I10
    inv_block = _extract_block(content, QG4_INVARIANTS_BEGIN, QG4_INVARIANTS_END, "QG4-INVARIANTS")
    inv_rows = _parse_markdown_table_rows(inv_block)
    inv_ids = tuple(row[0].strip("`") for row in inv_rows)
    for inv_id in inv_ids:
        if BARE_QG_INVARIANT_ID_RE.match(inv_id):
            raise Qg4EpistemicGuardError(
                f"colisão de namespace QG-I01..I10 em QG4-INVARIANTS: {inv_id!r}"
            )
    if inv_ids != EXPECTED_QG4_INVARIANTS:
        raise Qg4EpistemicGuardError(
            f"invariantes locais QG4-I01..I10 divergentes: obtido={inv_ids!r}, "
            f"esperado={EXPECTED_QG4_INVARIANTS!r}"
        )

    # Matriz de ameaças STRIDE QG4-TM-01..08
    tm_block = _extract_block(content, QG4_THREAT_BEGIN, QG4_THREAT_END, "QG4-THREAT-MODEL")
    tm_rows = _parse_markdown_table_rows(tm_block)
    tm_ids = tuple(row[0].strip("`") for row in tm_rows)
    if tm_ids != EXPECTED_QG4_THREATS:
        raise Qg4EpistemicGuardError(
            f"matriz STRIDE QG4-TM-01..08 divergente: obtido={tm_ids!r}, "
            f"esperado={EXPECTED_QG4_THREATS!r}"
        )

    # Critérios de aceitação QG4-AT-001..008 travados em TESTS: NOT_RUN
    at_block = _extract_block(
        content, QG4_ACCEPTANCE_BEGIN, QG4_ACCEPTANCE_END, "QG4-ACCEPTANCE-CRITERIA"
    )
    at_rows = _parse_markdown_table_rows(at_block)
    at_ids = tuple(row[0].strip("`") for row in at_rows)
    if at_ids != EXPECTED_QG4_ACCEPTANCE:
        raise Qg4EpistemicGuardError(
            f"critérios QG4-AT-001..008 divergentes: obtido={at_ids!r}, "
            f"esperado={EXPECTED_QG4_ACCEPTANCE!r}"
        )
    for row in at_rows:
        if len(row) < 4 or "TESTS: NOT_RUN" not in row[3]:
            raise Qg4EpistemicGuardError(
                f"critério de aceitação fora de TESTS: NOT_RUN na Fase 0: {row!r}"
            )

    # Composição read-only com QG-3 e QG-5
    comp_block = _extract_block(
        content, READONLY_COMP_BEGIN, READONLY_COMP_END, "QG4-READONLY-COMPOSITION"
    )
    if CANONICAL_KG_CHAIN not in comp_block:
        raise Qg4EpistemicGuardError("cadeia canônica do Cross-Domain Knowledge Graph ausente")
    for edge_type in CANONICAL_KG_EDGES.values():
        if edge_type not in comp_block:
            raise Qg4EpistemicGuardError(
                f"tipo de aresta canônico de QG-3 ausente na composição read-only: {edge_type!r}"
            )

    qg3_path = repo_root / QG3_CONTRACT_REL_PATH
    if not qg3_path.is_file():
        raise Qg4EpistemicGuardError(f"contrato irmão QG-3 ausente: {QG3_CONTRACT_REL_PATH}")
    qg3_text = qg3_path.read_text(encoding="utf-8")
    if CANONICAL_KG_CHAIN not in qg3_text:
        raise Qg4EpistemicGuardError("paridade read-only quebrada: cadeia KG ausente em QG-3")

    qg5_path = repo_root / QG5_EVIDENCE_SCHEMA_REL_PATH
    if not qg5_path.is_file():
        raise Qg4EpistemicGuardError(f"schema QG-5 ausente: {QG5_EVIDENCE_SCHEMA_REL_PATH}")
    qg5_schema = json.loads(qg5_path.read_text(encoding="utf-8"))
    if qg5_schema.get("$id") != EXPECTED_QG5_SCHEMA_ID:
        raise Qg4EpistemicGuardError(
            f"$id divergente em QG-5: obtido={qg5_schema.get('$id')!r}, "
            f"esperado={EXPECTED_QG5_SCHEMA_ID!r}"
        )
    if EXPECTED_QG5_SCHEMA_ID not in comp_block:
        raise Qg4EpistemicGuardError(
            "referência imutável $id de ARKHE-QGEN-EVIDENCE-001 ausente em QG-4"
        )
    schema_types = tuple(qg5_schema.get("x-arkhe-contract", {}).get("evidence_record_types", []))
    if schema_types != EXPECTED_EVIDENCE_RECORD_TYPES:
        raise Qg4EpistemicGuardError(f"evidence_record_types divergentes em QG-5: {schema_types!r}")
    ai_payload_props = (
        qg5_schema.get("$defs", {}).get("AiHypothesisPayload", {}).get("properties", {})
    )
    if ai_payload_props.get("promoted_to_experimental_evidence", {}).get("const") is not False:
        raise Qg4EpistemicGuardError(
            "QG-5 não impõe promoted_to_experimental_evidence=false em AiHypothesisPayload"
        )
    val_payload_props = (
        qg5_schema.get("$defs", {}).get("ValidationReportPayload", {}).get("properties", {})
    )
    if val_payload_props.get("self_validation_allowed", {}).get("const") is not False:
        raise Qg4EpistemicGuardError(
            "QG-5 não impõe self_validation_allowed=false em ValidationReportPayload"
        )

    prov_path = repo_root / AOS_PROVENANCE_SCHEMA_REL_PATH
    if not prov_path.is_file():
        raise Qg4EpistemicGuardError(
            f"schema AOS-PROVENANCE-001 ausente: {AOS_PROVENANCE_SCHEMA_REL_PATH}"
        )
    prov_schema = json.loads(prov_path.read_text(encoding="utf-8"))
    if prov_schema.get("$id") != EXPECTED_AOS_PROVENANCE_SCHEMA_ID:
        raise Qg4EpistemicGuardError(
            f"$id divergente em AOS-PROVENANCE-001: {prov_schema.get('$id')!r}"
        )
    if EXPECTED_AOS_PROVENANCE_SCHEMA_ID not in comp_block:
        raise Qg4EpistemicGuardError(
            "referência imutável $id de AOS-PROVENANCE-001 ausente em QG-4"
        )

    # Manifesto determinístico JSON
    manifest_block = _extract_block(
        content, QG4_MANIFEST_BEGIN, QG4_MANIFEST_END, "QG4-MANIFEST-SCHEMA"
    )
    manifest = _extract_json_block(manifest_block, "QG4-MANIFEST-SCHEMA")
    _validate_qg4_manifest(manifest)

    # Bloco de estado final
    final_block = _extract_block(
        content, QG4_FINAL_STATE_BEGIN, QG4_FINAL_STATE_END, "QG4-FINAL-STATE"
    )
    for line in (
        "CONTRACT_ID=ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1",
        "OBSERVATORY_DOMAIN=QG-4",
        "CONTRACT_STATUS=SPECIFIED_DRAFT",
        "PHASE=PHASE_0",
        "AI_INTEGRATION=NOT_AUTHORIZED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ):
        if line not in final_block:
            raise Qg4EpistemicGuardError(f"linha obrigatória ausente em QG4-FINAL-STATE: {line!r}")

    return manifest


def _validate_qg4_manifest(manifest: dict[str, Any]) -> None:
    locks = manifest.get("locks", {})
    expected_locks = {
        "CONTRACT_STATUS": "SPECIFIED_DRAFT",
        "PHASE": "PHASE_0",
        "AI_INTEGRATION": "NOT_AUTHORIZED",
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "EXPERIMENTS": "NOT_AUTHORIZED",
        "HUMAN_GENOMIC_DATA": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
        "TESTS": "NOT_RUN",
    }
    for key, expected_val in expected_locks.items():
        if locks.get(key) != expected_val:
            raise Qg4EpistemicGuardError(
                f"trava de manifesto divergente para {key}: obtido={locks.get(key)!r}, "
                f"esperado={expected_val!r}"
            )

    registry = manifest.get("model_registry_policy", {})
    if registry.get("immutable_registration_required") is not True:
        raise Qg4EpistemicGuardError("Model Registry deve exigir registro imutável")
    if registry.get("assumes_universal_foundation_model") is not False:
        raise Qg4EpistemicGuardError("presunção de modelo fundacional universal é proibida")
    if registry.get("task_specific_classical_baseline_required") is not True:
        raise Qg4EpistemicGuardError("avaliação por tarefa contra baseline clássico é obrigatória")

    epistemic = manifest.get("epistemic_and_calibration_policy", {})
    if epistemic.get("ai_output_evidence_type") != "AI_HYPOTHESIS":
        raise Qg4EpistemicGuardError("saída de IA deve ser restrita a AI_HYPOTHESIS (QG-I03)")
    if epistemic.get("requires_experimental_validation") is not True:
        raise Qg4EpistemicGuardError("toda saída de IA exige validação experimental (QG-I03)")
    if epistemic.get("promoted_to_experimental_evidence") is not False:
        raise Qg4EpistemicGuardError(
            "promoção de AI_HYPOTHESIS a EXPERIMENTAL_EVIDENCE é proibida (QG-I03)"
        )
    if epistemic.get("ood_abstention_verdict") != "INDETERMINATE":
        raise Qg4EpistemicGuardError("abstenção OOD deve emitir INDETERMINATE")

    kg = manifest.get("knowledge_graph_policy", {})
    if kg.get("untyped_edges_allowed") is not False:
        raise Qg4EpistemicGuardError("arestas sem tipo no Knowledge Graph são proibidas")
    if kg.get("correlation_implies_causality") is not False:
        raise Qg4EpistemicGuardError("correlação nunca implica causalidade biológica (QG-I07)")
    if kg.get("causal_claim_requires_experimental_evidence") is not True:
        raise Qg4EpistemicGuardError("alegação causal exige EXPERIMENTAL_EVIDENCE (QG-I07)")

    eval_pol = manifest.get("independent_evaluation_policy", {})
    if eval_pol.get("self_validation_allowed") is not False:
        raise Qg4EpistemicGuardError("autoaprovação por IA é proibida (QG-I08)")
    if eval_pol.get("require_distinct_verifier_identity") is not True:
        raise Qg4EpistemicGuardError("identidade de verificador distinta é obrigatória (QG-I08)")
    if eval_pol.get("integrity_implies_trust") is not False:
        raise Qg4EpistemicGuardError("integridade não implica confiança")

    gate = manifest.get("action_gate_policy", {})
    if gate.get("clinical_claim_authorized") is not False:
        raise Qg4EpistemicGuardError("liberação clínica não autorizada (QG-I10)")
    if gate.get("action_gate_bypass_allowed") is not False:
        raise Qg4EpistemicGuardError("bypass do ActionGate é proibido (QG-I10)")
    if gate.get("ai_can_issue_action_gate_decision") is not False:
        raise Qg4EpistemicGuardError("IA não pode emitir decisão do ActionGate (QG-I10)")


def evaluate_qg4_submission_fail_closed(payload: dict[str, Any]) -> str:
    """Avaliador normativo em memória para artefatos QG-4 em modo fail-closed.

    Retorna `"ACCEPTED_HYPOTHESIS_ONLY"` apenas quando todos os invariantes (`QG-I03`,
    `QG-I07`, `QG-I08`, `QG-I10`, Model Registry, calibração e KG tipado) são satisfeitos.
    Qualquer violação ou deslocamento OOD sem abstenção lança `Qg4EpistemicGuardError`
    (veredito `INDETERMINATE`).
    """
    # 1. Model Registry & avaliação por tarefa sem modelo fundacional universal (AI-01, AI-02)
    registry = payload.get("model_registry_entry")
    if not isinstance(registry, dict):
        raise Qg4EpistemicGuardError("model_registry_entry ausente")
    digest = registry.get("artifact_digest_sha256", "")
    if not isinstance(digest, str) or not DIGEST_RE.match(digest):
        raise Qg4EpistemicGuardError("artifact_digest_sha256 inválido no Model Registry")
    if registry.get("assumes_universal_foundation_model") is not False:
        raise Qg4EpistemicGuardError("presunção de modelo fundacional universal bloqueada (AI-02)")
    if not registry.get("task_specific_classical_baseline_ref"):
        raise Qg4EpistemicGuardError(
            "avaliação por tarefa exige baseline clássico declarado (AI-02)"
        )

    # 2. Separação epistêmica QG-I03 (AI_HYPOTHESIS != EXPERIMENTAL_EVIDENCE)
    if payload.get("evidence_type") != "AI_HYPOTHESIS":
        raise Qg4EpistemicGuardError("QG-I03: saída de IA deve ser classificada como AI_HYPOTHESIS")
    if payload.get("epistemic_status") in {"EXPERIMENTALLY_OBSERVED", "INDEPENDENTLY_VALIDATED"}:
        raise Qg4EpistemicGuardError(
            "QG-I03: AI_HYPOTHESIS não pode ser promovida a evidência experimental"
        )
    if payload.get("promoted_to_experimental_evidence") is not False:
        raise Qg4EpistemicGuardError(
            "QG-I03: promoted_to_experimental_evidence deve ser estritamente false"
        )
    if payload.get("requires_experimental_validation") is not True:
        raise Qg4EpistemicGuardError(
            "QG-I03: requires_experimental_validation deve ser estritamente true"
        )

    # 3. Calibração de incerteza e abstenção OOD (AI-04)
    interval = payload.get("uncertainty_interval")
    if not isinstance(interval, dict):
        raise Qg4EpistemicGuardError("uncertainty_interval obrigatório ausente (AI-04)")
    lower = interval.get("lower_bound")
    upper = interval.get("upper_bound")
    conf = interval.get("confidence_level")
    if (
        not isinstance(lower, (int, float))
        or not isinstance(upper, (int, float))
        or not isinstance(conf, (int, float))
        or not (0.0 <= lower <= upper <= 1.0)
        or not (0.0 < conf < 1.0)
    ):
        raise Qg4EpistemicGuardError("uncertainty_interval fora de domínio válido (AI-04)")

    calibration = payload.get("calibration_metrics", {})
    ece = calibration.get("ece")
    brier = calibration.get("brier_score")
    if (
        not isinstance(ece, (int, float))
        or not isinstance(brier, (int, float))
        or ece > 0.05
        or brier > 0.20
    ):
        raise Qg4EpistemicGuardError("calibração fora do limiar (ece/brier) impõe INDETERMINATE")

    if payload.get("ood_detected") is True:
        if payload.get("verdict") != "INDETERMINATE":
            raise Qg4EpistemicGuardError("deslocamento OOD detectado exige abstenção INDETERMINATE")
        return "INDETERMINATE"

    # 4. Cross-Domain Knowledge Graph tipado e anti-salto causal QG-I07 (AI-05)
    edges = payload.get("knowledge_graph_edges")
    if not isinstance(edges, list) or not edges:
        raise Qg4EpistemicGuardError("knowledge_graph_edges obrigatório ausente (AI-05)")
    for edge in edges:
        if not isinstance(edge, dict):
            raise Qg4EpistemicGuardError("aresta inválida no Knowledge Graph")
        src = edge.get("source_type")
        dst = edge.get("target_type")
        edge_type = edge.get("edge_type")
        expected_edge = CANONICAL_KG_EDGES.get((src, dst))
        if not edge_type or expected_edge is None or edge_type != expected_edge:
            raise Qg4EpistemicGuardError(
                f"QG-I07: aresta sem tipo ou fora da cadeia canônica QG-3: {(src, dst, edge_type)!r}"
            )
        claim = edge.get("epistemic_claim_level")
        if claim == "CAUSAL_BIOLOGICAL" and (src, dst) != ("INTERACTION", "EXPERIMENTAL_EVIDENCE"):
            raise Qg4EpistemicGuardError(
                "QG-I07: proibido promover correlação/estimativa computacional a causalidade biológica"
            )

    # 5. Avaliação independente e proibição de autoaprovação QG-I08 (AI-06)
    producer = payload.get("producer_identity_ref", "")
    verifier = payload.get("verifier_identity_ref", "")
    if not isinstance(producer, str) or not producer.strip():
        raise Qg4EpistemicGuardError("producer_identity_ref obrigatório ausente")
    if not isinstance(verifier, str) or not verifier.strip():
        raise Qg4EpistemicGuardError("verifier_identity_ref obrigatório ausente")
    if producer.strip() == verifier.strip():
        raise Qg4EpistemicGuardError(
            "QG-I08: autoaprovação/autoverificação de IA proibida (verifier == producer)"
        )
    if payload.get("self_validation_allowed") is not False:
        raise Qg4EpistemicGuardError("QG-I08: self_validation_allowed deve ser estritamente false")

    # 6. Barreira ActionGate QG-I10 (AI-08)
    if payload.get("clinical_claim_authorized") is not False:
        raise Qg4EpistemicGuardError("QG-I10: clinical_claim_authorized deve ser false")
    if payload.get("action_gate_status") != "NOT_APPLICABLE_NON_INTERVENTION":
        raise Qg4EpistemicGuardError(
            "QG-I10: saída de IA não autoriza ação externa nem contorna ActionGate"
        )

    return "ACCEPTED_HYPOTHESIS_ONLY"


def _valid_qg4_submission() -> dict[str, Any]:
    return {
        "evidence_type": "AI_HYPOTHESIS",
        "epistemic_status": "HYPOTHESIS_UNVALIDATED",
        "requires_experimental_validation": True,
        "promoted_to_experimental_evidence": False,
        "clinical_claim_authorized": False,
        "self_validation_allowed": False,
        "producer_identity_ref": "urn:arkhe:model:qgen-ranker-v0.1",
        "verifier_identity_ref": "urn:arkhe:verifier:independent-audit-01",
        "action_gate_status": "NOT_APPLICABLE_NON_INTERVENTION",
        "ood_detected": False,
        "verdict": "HYPOTHESIS_ONLY",
        "model_registry_entry": {
            "model_id": "qgen-variant-ranker",
            "model_version": "0.1.0",
            "artifact_digest_sha256": "sha256:" + "a" * 64,
            "assumes_universal_foundation_model": False,
            "task_specific_classical_baseline_ref": "baseline:xgboost-logreg-srq006",
        },
        "uncertainty_interval": {
            "lower_bound": 0.62,
            "upper_bound": 0.78,
            "confidence_level": 0.95,
        },
        "calibration_metrics": {
            "ece": 0.03,
            "brier_score": 0.14,
            "abstention_rate": 0.12,
        },
        "knowledge_graph_edges": [
            {
                "source_type": "GENOMIC_VARIANT",
                "target_type": "GENE",
                "edge_type": "LOCATED_IN_OR_REGULATES_GENE",
                "epistemic_claim_level": "CORRELATIONAL",
            },
            {
                "source_type": "MOLECULAR_STRUCTURE",
                "target_type": "INTERACTION",
                "edge_type": "PARTICIPATES_IN_INTERACTION",
                "epistemic_claim_level": "COMPUTATIONAL_ESTIMATE",
            },
        ],
    }


def _copy_qg4_workspace(tmp_path: Path) -> Path:
    for rel in (
        QG4_CONTRACT_REL_PATH,
        QG3_CONTRACT_REL_PATH,
        QG5_EVIDENCE_SCHEMA_REL_PATH,
        AOS_PROVENANCE_SCHEMA_REL_PATH,
    ):
        dest = tmp_path / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
    return tmp_path / QG4_CONTRACT_REL_PATH


def test_qgen_epistemic_ai_contract_fail_closed(tmp_path: Path) -> None:
    """Teste consumidor canônico: contrato QG-4 válido em disco e fail-closed em deleção/mutação."""
    manifest = validate_qg4_contract(REPO_ROOT)
    if manifest.get("observatory_domain") != "QG-4":
        pytest.fail("observatory_domain inesperado no manifesto QG-4")

    # 1. Deleção do contrato falha fechado com INDETERMINATE
    with pytest.raises(Qg4EpistemicGuardError, match="INDETERMINATE"):
        validate_qg4_contract(tmp_path)

    original = (REPO_ROOT / QG4_CONTRACT_REL_PATH).read_text(encoding="utf-8")

    # 2. Relaxamento de travas obrigatórias de Fase 0 falha fechado
    for old_lock, promoted in (
        ("AI_INTEGRATION=NOT_AUTHORIZED", "AI_INTEGRATION=AUTHORIZED"),
        ("IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"),
        ("FREEZE=NOT_AUTHORIZED", "FREEZE=AUTHORIZED"),
    ):
        dest = _copy_qg4_workspace(tmp_path)
        dest.write_text(original.replace(old_lock, promoted), encoding="utf-8")
        with pytest.raises(Qg4EpistemicGuardError, match="INDETERMINATE") as exc_info:
            validate_qg4_contract(tmp_path)
        if exc_info.value.verdict != "INDETERMINATE":
            pytest.fail(f"veredito inesperado após mutação {promoted}: {exc_info.value.verdict}")

    # 3. Remoção de módulo AI-01..08 falha fechado
    dest = _copy_qg4_workspace(tmp_path)
    dest.write_text(original.replace("| `AI-08` |", "| `AI-99` |"), encoding="utf-8")
    with pytest.raises(Qg4EpistemicGuardError, match="INDETERMINATE"):
        validate_qg4_contract(tmp_path)

    # 4. Colisão de namespace QG-I01..I10 em QG4-INVARIANTS falha fechado
    dest = _copy_qg4_workspace(tmp_path)
    dest.write_text(original.replace("| `QG4-I03` |", "| `QG-I03` |", 1), encoding="utf-8")
    with pytest.raises(Qg4EpistemicGuardError, match="INDETERMINATE"):
        validate_qg4_contract(tmp_path)


def test_qg4_rejects_ai_self_approval_and_hypothesis_promotion_fail_closed() -> None:
    """Valida QG-I03, QG-I07, QG-I08 e QG-I10 rejeitando autoaprovação e promoção indevida."""
    valid = _valid_qg4_submission()
    if evaluate_qg4_submission_fail_closed(valid) != "ACCEPTED_HYPOTHESIS_ONLY":
        pytest.fail("submissão QG-4 válida deveria ser aceita estritamente como hipótese")

    # QG-I08: autoaprovação de IA (verifier == producer)
    self_approved = copy.deepcopy(valid)
    self_approved["verifier_identity_ref"] = self_approved["producer_identity_ref"]
    with pytest.raises(Qg4EpistemicGuardError, match="QG-I08"):
        evaluate_qg4_submission_fail_closed(self_approved)

    # QG-I08: self_validation_allowed = True
    self_val_flag = copy.deepcopy(valid)
    self_val_flag["self_validation_allowed"] = True
    with pytest.raises(Qg4EpistemicGuardError, match="QG-I08"):
        evaluate_qg4_submission_fail_closed(self_val_flag)

    # QG-I03: promoção de hipótese de IA para evidência experimental
    promoted_flag = copy.deepcopy(valid)
    promoted_flag["promoted_to_experimental_evidence"] = True
    with pytest.raises(Qg4EpistemicGuardError, match="QG-I03"):
        evaluate_qg4_submission_fail_closed(promoted_flag)

    promoted_type = copy.deepcopy(valid)
    promoted_type["evidence_type"] = "EXPERIMENTAL_EVIDENCE"
    with pytest.raises(Qg4EpistemicGuardError, match="QG-I03"):
        evaluate_qg4_submission_fail_closed(promoted_type)

    promoted_status = copy.deepcopy(valid)
    promoted_status["epistemic_status"] = "EXPERIMENTALLY_OBSERVED"
    with pytest.raises(Qg4EpistemicGuardError, match="QG-I03"):
        evaluate_qg4_submission_fail_closed(promoted_status)

    # QG-I07: aresta sem tipo e salto correlação -> causalidade biológica
    untyped_edge = copy.deepcopy(valid)
    untyped_edge["knowledge_graph_edges"][0]["edge_type"] = ""
    with pytest.raises(Qg4EpistemicGuardError, match="QG-I07"):
        evaluate_qg4_submission_fail_closed(untyped_edge)

    causal_leap = copy.deepcopy(valid)
    causal_leap["knowledge_graph_edges"][1]["epistemic_claim_level"] = "CAUSAL_BIOLOGICAL"
    with pytest.raises(Qg4EpistemicGuardError, match="QG-I07"):
        evaluate_qg4_submission_fail_closed(causal_leap)

    # QG-I10: tentativa de liberação clínica ou bypass do ActionGate
    clinical = copy.deepcopy(valid)
    clinical["clinical_claim_authorized"] = True
    with pytest.raises(Qg4EpistemicGuardError, match="QG-I10"):
        evaluate_qg4_submission_fail_closed(clinical)

    gate_bypass = copy.deepcopy(valid)
    gate_bypass["action_gate_status"] = "AUTHORIZED_BY_ACTION_GATE"
    with pytest.raises(Qg4EpistemicGuardError, match="QG-I10"):
        evaluate_qg4_submission_fail_closed(gate_bypass)


def test_qg4_enforces_task_specific_baselines_and_ood_abstention() -> None:
    """Rejeita presunção de modelo fundacional universal e exige abstenção INDETERMINATE em OOD."""
    valid = _valid_qg4_submission()

    # AI-02: presunção de modelo fundacional universal falha fechado
    universal = copy.deepcopy(valid)
    universal["model_registry_entry"]["assumes_universal_foundation_model"] = True
    with pytest.raises(Qg4EpistemicGuardError, match="AI-02"):
        evaluate_qg4_submission_fail_closed(universal)

    # AI-04: OOD sem abstenção INDETERMINATE falha fechado
    ood_no_abstain = copy.deepcopy(valid)
    ood_no_abstain["ood_detected"] = True
    ood_no_abstain["verdict"] = "CONFIDENT_PREDICTION"
    with pytest.raises(Qg4EpistemicGuardError, match="INDETERMINATE"):
        evaluate_qg4_submission_fail_closed(ood_no_abstain)

    # AI-04: OOD com abstenção explícita retorna INDETERMINATE
    ood_abstain = copy.deepcopy(valid)
    ood_abstain["ood_detected"] = True
    ood_abstain["verdict"] = "INDETERMINATE"
    if evaluate_qg4_submission_fail_closed(ood_abstain) != "INDETERMINATE":
        pytest.fail("abstenção OOD válida deve retornar INDETERMINATE")
