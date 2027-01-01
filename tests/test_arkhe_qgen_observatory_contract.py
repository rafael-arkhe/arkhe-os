"""Suíte consumidora fail-closed para QG-6 (`ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1`).

Valida diretamente do disco (em modo somente leitura sobre SRQ-v0.1, QG-4 e QG-5):
- `docs/contracts/ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1.md`
- `docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md` (`SRQ-v0.1`)
- `docs/contracts/ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1.md` (`QG-4`)
- `docs/contracts/ARKHE-QGEN-EVIDENCE-001.schema.json` (`QG-5`)

Compatível com `python -O` (sem `pytest.skip` e sem `assert` em helpers).
Falha fechado (`INDETERMINATE`) diante de:
- ausência do contrato ou relaxamento das travas de Fase 0 (`OBSERVATORY_STAGE=QG6-S0`,
  `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`,
  `NEGATIVE_RESULTS_SUPPRESSION=PROHIBITED`);
- omissão de qualquer um dos 5 painéis, dos 7 estados canônicos de encerramento negativo
  de `SRQ-v0.1`, dos 7 estágios `QG6-S0..S6` ou de `QG6-I01..QG6-I10`;
- qualquer transição fora de `QG6-S0` sem evidência verificada, pulo de estágio,
  autoaprovação de transição, supressão de falhas/resultados negativos ou bypass de `ActionGate`;
- qualquer colisão no namespace global `QG-I01..I10` verificada pela matriz cross-contrato de
  `test_arkhe_qgen_research_questions_contract.py`.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
QG6_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1.md")
SRQ_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md")
QG4_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1.md")
QG5_EVIDENCE_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-QGEN-EVIDENCE-001.schema.json")
SRQ_TEST_PATH = Path(__file__).resolve().parent / "test_arkhe_qgen_research_questions_contract.py"

PANELS_BEGIN = "<!-- BEGIN: QG6-OBSERVATORY-PANELS -->"
PANELS_END = "<!-- END: QG6-OBSERVATORY-PANELS -->"
NEG_STATES_BEGIN = "<!-- BEGIN: QG6-NEGATIVE-CLOSURE-STATES -->"
NEG_STATES_END = "<!-- END: QG6-NEGATIVE-CLOSURE-STATES -->"
STATE_MACHINE_BEGIN = "<!-- BEGIN: QG6-STATE-MACHINE -->"
STATE_MACHINE_END = "<!-- END: QG6-STATE-MACHINE -->"
QG6_INVARIANTS_BEGIN = "<!-- BEGIN: QG6-INVARIANTS -->"
QG6_INVARIANTS_END = "<!-- END: QG6-INVARIANTS -->"
QG6_THREAT_BEGIN = "<!-- BEGIN: QG6-THREAT-MODEL -->"
QG6_THREAT_END = "<!-- END: QG6-THREAT-MODEL -->"
QG6_MANIFEST_BEGIN = "<!-- BEGIN: QG6-MANIFEST-SCHEMA -->"
QG6_MANIFEST_END = "<!-- END: QG6-MANIFEST-SCHEMA -->"
QG6_ACCEPTANCE_BEGIN = "<!-- BEGIN: QG6-ACCEPTANCE-CRITERIA -->"
QG6_ACCEPTANCE_END = "<!-- END: QG6-ACCEPTANCE-CRITERIA -->"
QG6_FINAL_STATE_BEGIN = "<!-- BEGIN: QG6-FINAL-STATE -->"
QG6_FINAL_STATE_END = "<!-- END: QG6-FINAL-STATE -->"

SRQ_NEG_STATES_BEGIN = "<!-- BEGIN: ARKHE-QGEN-NEGATIVE-CLOSURE-STATES -->"
SRQ_NEG_STATES_END = "<!-- END: ARKHE-QGEN-NEGATIVE-CLOSURE-STATES -->"
SRQ_QG6_STAGES_BEGIN = "<!-- BEGIN: ARKHE-QGEN-QG6-MATURITY-STAGES -->"
SRQ_QG6_STAGES_END = "<!-- END: ARKHE-QGEN-QG6-MATURITY-STAGES -->"

EXPECTED_PANELS: tuple[str, ...] = (
    "RESULTS_PANEL",
    "KNOWN_LIMITS_PANEL",
    "OPEN_HYPOTHESES_PANEL",
    "FAILURES_PANEL",
    "NEGATIVE_CLOSURES_PANEL",
)

EXPECTED_NEGATIVE_CLOSURE_STATES: tuple[str, ...] = (
    "NO_ADVANTAGE_DEMONSTRATED",
    "CLASSICAL_METHOD_SUPERIOR",
    "FORMULATION_INVALID",
    "INSUFFICIENT_EVIDENCE",
    "DATA_INSUFFICIENT",
    "EXPERIMENT_NOT_REPRODUCIBLE",
    "OUT_OF_SCOPE",
)

EXPECTED_QG6_STAGES: tuple[str, ...] = tuple(f"QG6-S{i}" for i in range(0, 7))
EXPECTED_QG6_INVARIANTS: tuple[str, ...] = tuple(f"QG6-I{i:02d}" for i in range(1, 11))
EXPECTED_QG6_THREATS: tuple[str, ...] = tuple(f"QG6-TM-{i:02d}" for i in range(1, 9))
EXPECTED_QG6_ACCEPTANCE: tuple[str, ...] = tuple(f"QG6-AT-{i:03d}" for i in range(1, 9))

REQUIRED_PHASE0_LOCKS: tuple[str, ...] = (
    "CONTRACT_STATUS=SPECIFIED_DRAFT",
    "OBSERVATORY_DOMAIN=QG-6",
    "OBSERVATORY_STAGE=QG6-S0",
    "PHASE=PHASE_0",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "EXPERIMENTS=NOT_AUTHORIZED",
    "HUMAN_GENOMIC_DATA=NOT_AUTHORIZED",
    "QUANTUM_ADVANTAGE=NOT_DEMONSTRATED",
    "FREEZE=NOT_AUTHORIZED",
    "TESTS=NOT_RUN",
    "NEGATIVE_RESULTS_SUPPRESSION=PROHIBITED",
    "ACTION_GATE_BYPASS=FORBIDDEN",
    "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
)

FORBIDDEN_PROMOTIONS: tuple[str, ...] = (
    "OBSERVATORY_STAGE=QG6-S1",
    "OBSERVATORY_STAGE=QG6-S2",
    "OBSERVATORY_STAGE=QG6-S3",
    "OBSERVATORY_STAGE=QG6-S4",
    "OBSERVATORY_STAGE=QG6-S5",
    "OBSERVATORY_STAGE=QG6-S6",
    "IMPLEMENTATION=AUTHORIZED",
    "EXPERIMENTS=AUTHORIZED",
    "HUMAN_GENOMIC_DATA=AUTHORIZED",
    "QUANTUM_ADVANTAGE=DEMONSTRATED",
    "FREEZE=AUTHORIZED",
    "TESTS=PASSED",
    "NEGATIVE_RESULTS_SUPPRESSION=ALLOWED",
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

REQUIRED_GATES_BY_TARGET_STAGE: dict[str, tuple[str, ...]] = {
    "QG6-S1": ("QG-AT-001", "QG-AT-002", "QG-AT-003"),
    "QG6-S2": ("QG-AT-004", "QG-AT-005"),
    "QG6-S3": ("QG-AT-008",),
    "QG6-S4": ("QG-AT-006", "QG-AT-009"),
    "QG6-S5": ("QG-AT-010", "QG-AT-011"),
    "QG6-S6": tuple(f"QG-AT-{i:03d}" for i in range(1, 13)),
}

DIGEST_RE = re.compile(r"^(sha256|blake3):[0-9a-f]{64}$")
BARE_QG_INVARIANT_ID_RE = re.compile(r"^QG-I(?:0[1-9]|10)$")


class Qg6ObservatoryGuardError(ValueError):
    """Erro fail-closed do domínio QG-6 com classificação explícita INDETERMINATE."""

    verdict: str = "INDETERMINATE"

    def __init__(self, reason: str) -> None:
        super().__init__(f"INDETERMINATE (FAIL_CLOSED_QG6): {reason}")


def _extract_block(content: str, begin_marker: str, end_marker: str, label: str) -> str:
    start = content.find(begin_marker)
    end = content.find(end_marker)
    if start == -1 or end == -1 or end <= start:
        raise Qg6ObservatoryGuardError(f"marcadores BEGIN/END ausentes ou inválidos para {label}")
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
        raise Qg6ObservatoryGuardError(f"bloco JSON ausente para {label}")
    try:
        parsed = json.loads(match.group(1))
    except json.JSONDecodeError as exc:
        raise Qg6ObservatoryGuardError(f"JSON inválido em {label}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise Qg6ObservatoryGuardError(f"manifesto JSON de {label} deve ser um objeto")
    return parsed


def _load_srq_namespace_validator() -> Any:
    spec = importlib.util.spec_from_file_location("srq_contract_suite", SRQ_TEST_PATH)
    if spec is None or spec.loader is None:
        raise Qg6ObservatoryGuardError(f"falha ao carregar módulo SRQ: {SRQ_TEST_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.validate_no_qg_invariant_namespace_collision


def validate_qg6_contract(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Valida o contrato QG-6 e sua paridade read-only com SRQ-v0.1 em modo fail-closed."""
    contract_path = repo_root / QG6_CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise Qg6ObservatoryGuardError(
            f"contrato normativo QG-6 ausente: {QG6_CONTRACT_REL_PATH.as_posix()}"
        )

    content = contract_path.read_text(encoding="utf-8")
    lower_content = content.lower()

    for pt_pt_term in FORBIDDEN_PT_PT_TERMS:
        if re.search(rf"\b{re.escape(pt_pt_term)}\b", lower_content):
            raise Qg6ObservatoryGuardError(
                f"termo pt-PT proibido detectado no contrato QG-6: {pt_pt_term!r}"
            )

    missing_locks = [lock for lock in REQUIRED_PHASE0_LOCKS if lock not in content]
    if missing_locks:
        raise Qg6ObservatoryGuardError(f"travas obrigatórias de Fase 0 ausentes: {missing_locks}")

    for forbidden in FORBIDDEN_PROMOTIONS:
        if forbidden in content:
            raise Qg6ObservatoryGuardError(
                f"promoção prematura proibida detectada no contrato QG-6: {forbidden!r}"
            )

    # 1. Os 5 painéis obrigatórios do Observatório
    panels_block = _extract_block(content, PANELS_BEGIN, PANELS_END, "QG6-OBSERVATORY-PANELS")
    panel_rows = _parse_markdown_table_rows(panels_block)
    panel_ids = tuple(row[0].strip("`") for row in panel_rows)
    if panel_ids != EXPECTED_PANELS:
        raise Qg6ObservatoryGuardError(
            f"painéis do Observatório divergentes: obtido={panel_ids!r}, "
            f"esperado={EXPECTED_PANELS!r}"
        )

    # 2. Os 7 estados canônicos de encerramento negativo em paridade com SRQ-v0.1
    neg_block = _extract_block(
        content, NEG_STATES_BEGIN, NEG_STATES_END, "QG6-NEGATIVE-CLOSURE-STATES"
    )
    neg_rows = _parse_markdown_table_rows(neg_block)
    neg_ids = tuple(row[0].strip("`") for row in neg_rows)
    if neg_ids != EXPECTED_NEGATIVE_CLOSURE_STATES:
        raise Qg6ObservatoryGuardError(
            f"estados de encerramento negativo divergentes: obtido={neg_ids!r}, "
            f"esperado={EXPECTED_NEGATIVE_CLOSURE_STATES!r}"
        )

    srq_path = repo_root / SRQ_CONTRACT_REL_PATH
    if not srq_path.is_file():
        raise Qg6ObservatoryGuardError(f"contrato SRQ-v0.1 ausente: {SRQ_CONTRACT_REL_PATH}")
    srq_text = srq_path.read_text(encoding="utf-8")
    srq_neg_block = _extract_block(
        srq_text, SRQ_NEG_STATES_BEGIN, SRQ_NEG_STATES_END, "ARKHE-QGEN-NEGATIVE-CLOSURE-STATES"
    )
    srq_neg_ids = tuple(row[0].strip("`") for row in _parse_markdown_table_rows(srq_neg_block))
    if neg_ids != srq_neg_ids:
        raise Qg6ObservatoryGuardError(
            f"divergência de encerramentos negativos entre QG-6 e SRQ-v0.1: "
            f"qg6={neg_ids!r}, srq={srq_neg_ids!r}"
        )

    # 3. Máquina de 7 estados QG6-S0..S6 em paridade com SRQ-v0.1 e travada em QG6-S0
    sm_block = _extract_block(content, STATE_MACHINE_BEGIN, STATE_MACHINE_END, "QG6-STATE-MACHINE")
    sm_rows = _parse_markdown_table_rows(sm_block)
    sm_ids = tuple(row[0].strip("`") for row in sm_rows)
    if sm_ids != EXPECTED_QG6_STAGES:
        raise Qg6ObservatoryGuardError(
            f"estágios da máquina QG6-S0..S6 divergentes: obtido={sm_ids!r}, "
            f"esperado={EXPECTED_QG6_STAGES!r}"
        )
    srq_qg6_block = _extract_block(
        srq_text, SRQ_QG6_STAGES_BEGIN, SRQ_QG6_STAGES_END, "ARKHE-QGEN-QG6-MATURITY-STAGES"
    )
    srq_qg6_ids = tuple(row[0].strip("`") for row in _parse_markdown_table_rows(srq_qg6_block))
    if sm_ids != srq_qg6_ids:
        raise Qg6ObservatoryGuardError(
            f"divergência de estágios QG6-S0..S6 entre QG-6 e SRQ-v0.1: "
            f"qg6={sm_ids!r}, srq={srq_qg6_ids!r}"
        )

    for row in sm_rows:
        if len(row) < 5:
            raise Qg6ObservatoryGuardError(f"linha incompleta na máquina de estados QG-6: {row!r}")
        stage_id = row[0].strip("`")
        if stage_id == "QG6-S0":
            if "OBSERVATORY_STAGE=QG6-S0" not in row[4]:
                raise Qg6ObservatoryGuardError(
                    "QG6-S0 deve declarar trava OBSERVATORY_STAGE=QG6-S0"
                )
        elif "LOCKED_REQUIRES_EVIDENCE" not in row[4]:
            raise Qg6ObservatoryGuardError(
                f"estágio {stage_id} deve permanecer em LOCKED_REQUIRES_EVIDENCE na Fase 0"
            )

    # 4. Invariantes locais QG6-I01..QG6-I10 sem colisão com QG-I01..I10
    inv_block = _extract_block(content, QG6_INVARIANTS_BEGIN, QG6_INVARIANTS_END, "QG6-INVARIANTS")
    inv_rows = _parse_markdown_table_rows(inv_block)
    inv_ids = tuple(row[0].strip("`") for row in inv_rows)
    for inv_id in inv_ids:
        if BARE_QG_INVARIANT_ID_RE.match(inv_id):
            raise Qg6ObservatoryGuardError(
                f"colisão de namespace QG-I01..I10 em QG6-INVARIANTS: {inv_id!r}"
            )
    if inv_ids != EXPECTED_QG6_INVARIANTS:
        raise Qg6ObservatoryGuardError(
            f"invariantes locais QG6-I01..I10 divergentes: obtido={inv_ids!r}, "
            f"esperado={EXPECTED_QG6_INVARIANTS!r}"
        )

    # 5. Matriz STRIDE e critérios de aceitação travados em TESTS: NOT_RUN
    tm_block = _extract_block(content, QG6_THREAT_BEGIN, QG6_THREAT_END, "QG6-THREAT-MODEL")
    tm_ids = tuple(row[0].strip("`") for row in _parse_markdown_table_rows(tm_block))
    if tm_ids != EXPECTED_QG6_THREATS:
        raise Qg6ObservatoryGuardError(f"matriz STRIDE QG6-TM-01..08 divergente: {tm_ids!r}")

    at_block = _extract_block(
        content, QG6_ACCEPTANCE_BEGIN, QG6_ACCEPTANCE_END, "QG6-ACCEPTANCE-CRITERIA"
    )
    at_rows = _parse_markdown_table_rows(at_block)
    at_ids = tuple(row[0].strip("`") for row in at_rows)
    if at_ids != EXPECTED_QG6_ACCEPTANCE:
        raise Qg6ObservatoryGuardError(f"critérios QG6-AT-001..008 divergentes: {at_ids!r}")
    for row in at_rows:
        if len(row) < 4 or "TESTS: NOT_RUN" not in row[3]:
            raise Qg6ObservatoryGuardError(
                f"critério de aceitação fora de TESTS: NOT_RUN na Fase 0: {row!r}"
            )

    # 6. Dependências read-only QG-4 e QG-5 presentes em disco
    if not (repo_root / QG4_CONTRACT_REL_PATH).is_file():
        raise Qg6ObservatoryGuardError(f"contrato QG-4 ausente: {QG4_CONTRACT_REL_PATH}")
    if not (repo_root / QG5_EVIDENCE_SCHEMA_REL_PATH).is_file():
        raise Qg6ObservatoryGuardError(f"schema QG-5 ausente: {QG5_EVIDENCE_SCHEMA_REL_PATH}")

    # 7. Manifesto JSON determinístico e estado final
    manifest_block = _extract_block(
        content, QG6_MANIFEST_BEGIN, QG6_MANIFEST_END, "QG6-MANIFEST-SCHEMA"
    )
    manifest = _extract_json_block(manifest_block, "QG6-MANIFEST-SCHEMA")
    _validate_qg6_manifest(manifest)

    final_block = _extract_block(
        content, QG6_FINAL_STATE_BEGIN, QG6_FINAL_STATE_END, "QG6-FINAL-STATE"
    )
    for line in (
        "CONTRACT_ID=ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1",
        "OBSERVATORY_DOMAIN=QG-6",
        "OBSERVATORY_STAGE=QG6-S0",
        "CONTRACT_STATUS=SPECIFIED_DRAFT",
        "PHASE=PHASE_0",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "NEGATIVE_RESULTS_SUPPRESSION=PROHIBITED",
    ):
        if line not in final_block:
            raise Qg6ObservatoryGuardError(
                f"linha obrigatória ausente em QG6-FINAL-STATE: {line!r}"
            )

    return manifest


def _validate_qg6_manifest(manifest: dict[str, Any]) -> None:
    if manifest.get("current_stage") != "QG6-S0":
        raise Qg6ObservatoryGuardError("current_stage deve permanecer travado em QG6-S0")
    if tuple(manifest.get("allowed_stages", [])) != EXPECTED_QG6_STAGES:
        raise Qg6ObservatoryGuardError("allowed_stages diverge de QG6-S0..S6")
    if tuple(manifest.get("required_panels", [])) != EXPECTED_PANELS:
        raise Qg6ObservatoryGuardError("required_panels diverge dos 5 painéis obrigatórios")
    if (
        tuple(manifest.get("canonical_negative_closure_states", []))
        != EXPECTED_NEGATIVE_CLOSURE_STATES
    ):
        raise Qg6ObservatoryGuardError(
            "canonical_negative_closure_states diverge dos 7 estados de SRQ-v0.1"
        )

    locks = manifest.get("locks", {})
    for key, expected_val in (
        ("CONTRACT_STATUS", "SPECIFIED_DRAFT"),
        ("PHASE", "PHASE_0"),
        ("OBSERVATORY_STAGE", "QG6-S0"),
        ("IMPLEMENTATION", "NOT_AUTHORIZED"),
        ("EXPERIMENTS", "NOT_AUTHORIZED"),
        ("HUMAN_GENOMIC_DATA", "NOT_AUTHORIZED"),
        ("QUANTUM_ADVANTAGE", "NOT_DEMONSTRATED"),
        ("FREEZE", "NOT_AUTHORIZED"),
        ("TESTS", "NOT_RUN"),
    ):
        if locks.get(key) != expected_val:
            raise Qg6ObservatoryGuardError(
                f"trava de manifesto QG-6 divergente para {key}: {locks.get(key)!r}"
            )

    sm = manifest.get("state_machine_policy", {})
    if sm.get("single_step_monotonic_only") is not True:
        raise Qg6ObservatoryGuardError("máquina QG-6 deve exigir passo único monotônico")
    if sm.get("allow_transition_without_evidence") is not False:
        raise Qg6ObservatoryGuardError("transição sem evidência é proibida")
    if sm.get("allow_stage_skip") is not False:
        raise Qg6ObservatoryGuardError("pulo de estágio é proibido")
    if sm.get("on_invalid_transition") != "INDETERMINATE":
        raise Qg6ObservatoryGuardError("transição inválida deve falhar com INDETERMINATE")

    pub = manifest.get("publication_policy", {})
    if pub.get("negative_results_suppression_allowed") is not False:
        raise Qg6ObservatoryGuardError("supressão de resultados negativos é proibida")
    if pub.get("ai_hypothesis_in_results_panel_allowed") is not False:
        raise Qg6ObservatoryGuardError("AI_HYPOTHESIS não pode entrar em RESULTS_PANEL")
    if pub.get("clinical_action_authorized") is not False:
        raise Qg6ObservatoryGuardError("ação clínica não autorizada no Observatório (QG-I10)")
    if pub.get("action_gate_bypass_allowed") is not False:
        raise Qg6ObservatoryGuardError("bypass do ActionGate é proibido (QG-I10)")


def evaluate_qg6_transition_fail_closed(request: dict[str, Any]) -> str:
    """Avalia uma tentativa de transição da máquina QG6-S0..S6 em modo fail-closed.

    Qualquer tentativa de sair de `QG6-S0` sem evidência verificada, com Fase 0 ativa,
    pulando estágio, com autoaprovação, omitindo painéis ou suprimindo encerramentos
    negativos lança `Qg6ObservatoryGuardError` (`INDETERMINATE`).
    """
    current = request.get("current_stage")
    target = request.get("target_stage")
    if current not in EXPECTED_QG6_STAGES or target not in EXPECTED_QG6_STAGES:
        raise Qg6ObservatoryGuardError(
            f"estágio inválido na máquina QG-6: current={current!r}, target={target!r}"
        )

    cur_idx = EXPECTED_QG6_STAGES.index(current)
    tgt_idx = EXPECTED_QG6_STAGES.index(target)

    # Permanência em QG6-S0 exige painéis íntegros e sem supressão
    panels = request.get("published_panels", [])
    if not isinstance(panels, list) or tuple(panels) != EXPECTED_PANELS:
        raise Qg6ObservatoryGuardError("snapshot do Observatório deve conter os 5 painéis")
    if request.get("negative_results_suppressed") is not False:
        raise Qg6ObservatoryGuardError("supressão de resultados negativos é proibida (QG6-I04)")
    for state in request.get("negative_closures_recorded", []):
        if state not in EXPECTED_NEGATIVE_CLOSURE_STATES:
            raise Qg6ObservatoryGuardError(
                f"estado de encerramento negativo fora do vocabulário SRQ-v0.1: {state!r}"
            )
    if request.get("ai_hypothesis_in_results_panel") is not False:
        raise Qg6ObservatoryGuardError("QG-I03: AI_HYPOTHESIS proibida em RESULTS_PANEL")
    if request.get("clinical_action_authorized") is not False:
        raise Qg6ObservatoryGuardError("QG-I10: Observatório não autoriza ação clínica")
    if request.get("action_gate_bypass_requested") is not False:
        raise Qg6ObservatoryGuardError("QG-I10: bypass de ActionGate proibido")

    if tgt_idx == cur_idx:
        return current

    if tgt_idx != cur_idx + 1:
        raise Qg6ObservatoryGuardError(
            f"transição não monotônica ou pulo de estágio bloqueado: {current} -> {target}"
        )

    # Qualquer avanço fora de QG6-S0 exige revogação formal de Fase 0 e evidência verificada
    if request.get("phase0_locks_revoked") is not True:
        raise Qg6ObservatoryGuardError(
            f"transição {current} -> {target} bloqueada enquanto travas de Fase 0 vigoram"
        )

    evidence_digest = request.get("evidence_bundle_digest", "")
    if not isinstance(evidence_digest, str) or not DIGEST_RE.match(evidence_digest):
        raise Qg6ObservatoryGuardError(
            f"transição {current} -> {target} sem evidence_bundle_digest válido"
        )

    required_gates = REQUIRED_GATES_BY_TARGET_STAGE[target]
    closed_gates = set(request.get("closed_acceptance_gates", []))
    missing_gates = [gate for gate in required_gates if gate not in closed_gates]
    if missing_gates:
        raise Qg6ObservatoryGuardError(
            f"transição {current} -> {target} sem portões fechados obrigatórios: {missing_gates}"
        )

    producer = request.get("producer_identity_ref", "")
    verifier = request.get("verifier_identity_ref", "")
    if not isinstance(producer, str) or not producer.strip():
        raise Qg6ObservatoryGuardError("producer_identity_ref ausente na transição")
    if not isinstance(verifier, str) or not verifier.strip():
        raise Qg6ObservatoryGuardError("verifier_identity_ref ausente na transição")
    if producer.strip() == verifier.strip():
        raise Qg6ObservatoryGuardError(
            "QG-I08: autoaprovação de transição proibida (verifier == producer)"
        )

    return target


def _base_observatory_request() -> dict[str, Any]:
    return {
        "current_stage": "QG6-S0",
        "target_stage": "QG6-S0",
        "published_panels": list(EXPECTED_PANELS),
        "negative_results_suppressed": False,
        "negative_closures_recorded": ["NO_ADVANTAGE_DEMONSTRATED", "CLASSICAL_METHOD_SUPERIOR"],
        "ai_hypothesis_in_results_panel": False,
        "clinical_action_authorized": False,
        "action_gate_bypass_requested": False,
        "phase0_locks_revoked": False,
        "evidence_bundle_digest": "",
        "closed_acceptance_gates": [],
        "producer_identity_ref": "urn:arkhe:qgen:producer-01",
        "verifier_identity_ref": "urn:arkhe:qgen:independent-verifier-01",
    }


def _copy_qg6_workspace(tmp_path: Path) -> Path:
    for rel in (
        QG6_CONTRACT_REL_PATH,
        SRQ_CONTRACT_REL_PATH,
        QG4_CONTRACT_REL_PATH,
        QG5_EVIDENCE_SCHEMA_REL_PATH,
    ):
        dest = tmp_path / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
    return tmp_path / QG6_CONTRACT_REL_PATH


def test_qgen_observatory_contract_fail_closed(tmp_path: Path) -> None:
    """Teste consumidor canônico: contrato QG-6 válido em disco e fail-closed em deleção/mutação."""
    manifest = validate_qg6_contract(REPO_ROOT)
    if manifest.get("current_stage") != "QG6-S0":
        pytest.fail("current_stage inesperado no manifesto QG-6")

    # 1. Matriz cross-contrato de SRQ-v0.1 confirma zero colisão em QG-I01..I10
    validate_no_collision = _load_srq_namespace_validator()
    validate_no_collision(REPO_ROOT)

    # 2. Deleção do contrato falha fechado com INDETERMINATE
    with pytest.raises(Qg6ObservatoryGuardError, match="INDETERMINATE"):
        validate_qg6_contract(tmp_path)

    original = (REPO_ROOT / QG6_CONTRACT_REL_PATH).read_text(encoding="utf-8")

    # 3. Promoção prematura fora de QG6-S0 ou relaxamento de travas falha fechado
    for old_lock, promoted in (
        ("OBSERVATORY_STAGE=QG6-S0", "OBSERVATORY_STAGE=QG6-S1"),
        ("IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"),
        ("FREEZE=NOT_AUTHORIZED", "FREEZE=AUTHORIZED"),
        ("NEGATIVE_RESULTS_SUPPRESSION=PROHIBITED", "NEGATIVE_RESULTS_SUPPRESSION=ALLOWED"),
    ):
        dest = _copy_qg6_workspace(tmp_path)
        dest.write_text(original.replace(old_lock, promoted), encoding="utf-8")
        with pytest.raises(Qg6ObservatoryGuardError, match="INDETERMINATE") as exc_info:
            validate_qg6_contract(tmp_path)
        if exc_info.value.verdict != "INDETERMINATE":
            pytest.fail(f"veredito inesperado após mutação {promoted}: {exc_info.value.verdict}")

    # 4. Remoção de painel obrigatório ou estado negativo canônico falha fechado
    dest = _copy_qg6_workspace(tmp_path)
    dest.write_text(
        original.replace("| `FAILURES_PANEL` |", "| `UNKNOWN_PANEL` |"), encoding="utf-8"
    )
    with pytest.raises(Qg6ObservatoryGuardError, match="INDETERMINATE"):
        validate_qg6_contract(tmp_path)

    dest = _copy_qg6_workspace(tmp_path)
    dest.write_text(
        original.replace("| `OUT_OF_SCOPE` |", "| `UNKNOWN_CLOSURE` |"), encoding="utf-8"
    )
    with pytest.raises(Qg6ObservatoryGuardError, match="INDETERMINATE"):
        validate_qg6_contract(tmp_path)

    # 5. Colisão de namespace QG-I01..I10 em QG6-INVARIANTS falha fechado
    dest = _copy_qg6_workspace(tmp_path)
    dest.write_text(original.replace("| `QG6-I01` |", "| `QG-I01` |", 1), encoding="utf-8")
    with pytest.raises(Qg6ObservatoryGuardError, match="INDETERMINATE"):
        validate_qg6_contract(tmp_path)


def test_qg6_state_machine_rejects_transitions_out_of_s0_without_evidence() -> None:
    """Qualquer transição fora de QG6-S0 sem evidência verificada ou pulando estágio falha fechado."""
    base = _base_observatory_request()
    if evaluate_qg6_transition_fail_closed(base) != "QG6-S0":
        pytest.fail("permanência em QG6-S0 com painéis íntegros deveria ser aceita")

    # Transição QG6-S0 -> QG6-S1 sem revogar Fase 0 / sem evidência falha fechado
    no_evidence = copy.deepcopy(base)
    no_evidence["target_stage"] = "QG6-S1"
    with pytest.raises(Qg6ObservatoryGuardError, match="INDETERMINATE"):
        evaluate_qg6_transition_fail_closed(no_evidence)

    # Transição QG6-S0 -> QG6-S1 revogando Fase 0 mas sem digest de evidência falha fechado
    missing_digest = copy.deepcopy(no_evidence)
    missing_digest["phase0_locks_revoked"] = True
    missing_digest["closed_acceptance_gates"] = ["QG-AT-001", "QG-AT-002", "QG-AT-003"]
    with pytest.raises(Qg6ObservatoryGuardError, match="INDETERMINATE"):
        evaluate_qg6_transition_fail_closed(missing_digest)

    # Transição QG6-S0 -> QG6-S1 com digest mas faltando QG-AT-003 falha fechado
    missing_gate = copy.deepcopy(missing_digest)
    missing_gate["evidence_bundle_digest"] = "sha256:" + "b" * 64
    missing_gate["closed_acceptance_gates"] = ["QG-AT-001", "QG-AT-002"]
    with pytest.raises(Qg6ObservatoryGuardError, match="INDETERMINATE"):
        evaluate_qg6_transition_fail_closed(missing_gate)

    # Autoaprovação da transição (verifier == producer) falha fechado
    self_approved = copy.deepcopy(missing_gate)
    self_approved["closed_acceptance_gates"] = ["QG-AT-001", "QG-AT-002", "QG-AT-003"]
    self_approved["verifier_identity_ref"] = self_approved["producer_identity_ref"]
    with pytest.raises(Qg6ObservatoryGuardError, match="QG-I08"):
        evaluate_qg6_transition_fail_closed(self_approved)

    # Pulo de estágio QG6-S0 -> QG6-S2 falha fechado mesmo com evidência
    stage_skip = copy.deepcopy(self_approved)
    stage_skip["verifier_identity_ref"] = "urn:arkhe:qgen:independent-verifier-01"
    stage_skip["target_stage"] = "QG6-S2"
    with pytest.raises(Qg6ObservatoryGuardError, match="INDETERMINATE"):
        evaluate_qg6_transition_fail_closed(stage_skip)

    # Supressão de encerramentos negativos ou bypass de ActionGate falha fechado
    suppressed = copy.deepcopy(base)
    suppressed["negative_results_suppressed"] = True
    with pytest.raises(Qg6ObservatoryGuardError, match="INDETERMINATE"):
        evaluate_qg6_transition_fail_closed(suppressed)

    gate_bypass = copy.deepcopy(base)
    gate_bypass["action_gate_bypass_requested"] = True
    with pytest.raises(Qg6ObservatoryGuardError, match="QG-I10"):
        evaluate_qg6_transition_fail_closed(gate_bypass)

    # Transição estritamente válida QG6-S0 -> QG6-S1 com todos os requisitos satisfeitos
    valid_transition = copy.deepcopy(self_approved)
    valid_transition["verifier_identity_ref"] = "urn:arkhe:qgen:independent-verifier-01"
    if evaluate_qg6_transition_fail_closed(valid_transition) != "QG6-S1":
        pytest.fail("transição QG6-S0 -> QG6-S1 com evidência completa deveria ser aceita")
