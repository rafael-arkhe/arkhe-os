"""Suíte consumidora fail-closed para ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.

Valida diretamente do disco o artefato normativo da Fase 0:
- `docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md`

Falha imediatamente em modo fail-closed (`INDETERMINATE`) diante de:
- ausência ou remoção do contrato;
- remoção, atenuação ou promoção prematura de qualquer trava epistêmica obrigatória
  (`ARCHITECTURE_DRAFT`, `RESEARCH_QUESTIONS=SPECIFIED_DRAFT`,
  `LITERATURE_REVIEW=TARGETED_INITIAL_REVIEW`,
  `TARGETED_REVIEW_NOT_SYSTEMATIC_REVIEW`, `IMPLEMENTATION=NOT_AUTHORIZED`,
  `EXPERIMENTS=NOT_AUTHORIZED`, `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`,
  `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`, `FREEZE=NOT_AUTHORIZED`);
- omissão ou quebra estrutural das 12 questões (`QGEN-SRQ-001..012`), do agrupamento
  (`P0`, `P1` Otimização Quântica, `P1` Ciência Molecular, `P2` Integração) ou da ordem
  de execução (`SRQ-001 -> SRQ-007 -> SRQ-004/009`);
- omissão de qualquer um dos 7 estados válidos de encerramento negativo;
- omissão de qualquer invariante (`QG-I01..I10`), critério (`QG-AT-001..012`), fase
  (`Fase 0..Fase 6`) ou dos 7 estágios de maturidade do Observatório (`QG-6`).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md")

EPISTEMIC_STATE_BEGIN = "<!-- BEGIN: ARKHE-QGEN-EPISTEMIC-STATE -->"
EPISTEMIC_STATE_END = "<!-- END: ARKHE-QGEN-EPISTEMIC-STATE -->"
SRQ_CATALOG_BEGIN = "<!-- BEGIN: ARKHE-QGEN-SRQ-CATALOG -->"
SRQ_CATALOG_END = "<!-- END: ARKHE-QGEN-SRQ-CATALOG -->"
NEGATIVE_STATES_BEGIN = "<!-- BEGIN: ARKHE-QGEN-NEGATIVE-CLOSURE-STATES -->"
NEGATIVE_STATES_END = "<!-- END: ARKHE-QGEN-NEGATIVE-CLOSURE-STATES -->"
INVARIANTS_BEGIN = "<!-- BEGIN: ARKHE-QGEN-INVARIANTS -->"
INVARIANTS_END = "<!-- END: ARKHE-QGEN-INVARIANTS -->"
TRACEABILITY_BEGIN = "<!-- BEGIN: ARKHE-QGEN-TRACEABILITY-MATRIX -->"
TRACEABILITY_END = "<!-- END: ARKHE-QGEN-TRACEABILITY-MATRIX -->"
SRQ001_SUBTRACKS_BEGIN = "<!-- BEGIN: ARKHE-QGEN-SRQ001-SUBTRACKS -->"
SRQ001_SUBTRACKS_END = "<!-- END: ARKHE-QGEN-SRQ001-SUBTRACKS -->"
QG6_STAGES_BEGIN = "<!-- BEGIN: ARKHE-QGEN-QG6-MATURITY-STAGES -->"
QG6_STAGES_END = "<!-- END: ARKHE-QGEN-QG6-MATURITY-STAGES -->"

REQUIRED_EPISTEMIC_LOCKS: tuple[str, ...] = (
    "ARCHITECTURE_DRAFT",
    "RESEARCH_QUESTIONS=SPECIFIED_DRAFT",
    "LITERATURE_REVIEW=TARGETED_INITIAL_REVIEW",
    "TARGETED_REVIEW_NOT_SYSTEMATIC_REVIEW",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "EXPERIMENTS=NOT_AUTHORIZED",
    "HUMAN_GENOMIC_DATA=NOT_AUTHORIZED",
    "DATASET_ACQUISITION=NOT_AUTHORIZED",
    "DATASET_LOCK=NOT_ESTABLISHED",
    "QUANTUM_ADVANTAGE=NOT_DEMONSTRATED",
    "FREEZE=NOT_AUTHORIZED",
)

FORBIDDEN_PROMOTIONS: tuple[str, ...] = (
    "IMPLEMENTATION=AUTHORIZED",
    "EXPERIMENTS=AUTHORIZED",
    "HUMAN_GENOMIC_DATA=AUTHORIZED",
    "DATASET_ACQUISITION=AUTHORIZED",
    "DATASET_LOCK=ESTABLISHED",
    "QUANTUM_ADVANTAGE=DEMONSTRATED",
    "QUANTUM_ADVANTAGE=PROVEN",
    "FREEZE=AUTHORIZED",
    "FREEZE_AUTHORIZED",
    "RESEARCH_QUESTIONS=FROZEN",
    "LITERATURE_REVIEW=SYSTEMATIC_REVIEW_COMPLETE",
)

REQUIRED_V01_GENOMICS_TRACK_TOKENS: tuple[str, ...] = (
    "GRCh38",
    "GCA_000001405.15_GRCh38_no_alt_analysis_set",
    "GIAB v4.2.1",
    "LEGACY_COMPATIBILITY_TRACK",
    "T2T-HG002 v1.1",
    "GIAB v5.0q",
    "FAIL_REFERENCE_ASSEMBLY_MISMATCH",
)

FORBIDDEN_GRCH38_V50Q_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"GRCh38(?:\*\*)?`?(?:\s*(?:\(|\[)`?GCA_000001405\.15_GRCh38_no_alt_analysis_set`?(?:\)|\]))?"
        r"\s*\+\s*(?:\*\*)?`?GIAB(?:\s+HG002)?\s+v5\.0q",
        re.IGNORECASE,
    ),
    re.compile(
        r"GIAB(?:\s+HG002)?\s+v5\.0q(?:\*\*)?`?\s+(?:sobre|em|on)\s+(?:\*\*)?`?GRCh38",
        re.IGNORECASE,
    ),
)

EXPECTED_SRQ_GROUPS: dict[str, str] = {
    "QGEN-SRQ-001": "`P0`",
    "QGEN-SRQ-002": "`P0`",
    "QGEN-SRQ-003": "`P1` Otimização Quântica",
    "QGEN-SRQ-004": "`P1` Otimização Quântica",
    "QGEN-SRQ-005": "`P1` Otimização Quântica",
    "QGEN-SRQ-006": "`P1` Otimização Quântica",
    "QGEN-SRQ-007": "`P1` Ciência Molecular",
    "QGEN-SRQ-008": "`P1` Ciência Molecular",
    "QGEN-SRQ-009": "`P1` Ciência Molecular",
    "QGEN-SRQ-010": "`P2` Integração",
    "QGEN-SRQ-011": "`P2` Integração",
    "QGEN-SRQ-012": "`P2` Integração",
}

EXPECTED_SRQ_IDS: tuple[str, ...] = tuple(f"QGEN-SRQ-{i:03d}" for i in range(1, 13))
EXPECTED_SRQ001_SUBTRACKS: tuple[str, ...] = ("QGEN-SRQ-001A", "QGEN-SRQ-001B")
REQUIRED_COORDINATE_BLOCK_TOKEN = "FAIL_REFERENCE_ASSEMBLY_MISMATCH"
REQUIRED_EXECUTION_ORDER = "SRQ-001 -> SRQ-007 -> SRQ-004/009"

EXPECTED_NEGATIVE_CLOSURE_STATES: tuple[str, ...] = (
    "NO_ADVANTAGE_DEMONSTRATED",
    "CLASSICAL_METHOD_SUPERIOR",
    "FORMULATION_INVALID",
    "INSUFFICIENT_EVIDENCE",
    "DATA_INSUFFICIENT",
    "EXPERIMENT_NOT_REPRODUCIBLE",
    "OUT_OF_SCOPE",
)

EXPECTED_INVARIANTS: tuple[str, ...] = tuple(f"QG-I{i:02d}" for i in range(1, 11))
EXPECTED_ACCEPTANCE_CRITERIA: tuple[str, ...] = tuple(f"QG-AT-{i:03d}" for i in range(1, 13))
EXPECTED_PHASES: tuple[str, ...] = tuple(f"Fase {i}" for i in range(0, 7))
EXPECTED_QG6_STAGES: tuple[str, ...] = tuple(f"QG6-S{i}" for i in range(0, 7))


class EpistemicGuardError(ValueError):
    """Erro fail-closed com classificação explícita INDETERMINATE."""

    verdict: str = "INDETERMINATE"

    def __init__(self, reason: str) -> None:
        super().__init__(f"INDETERMINATE (FAIL_CLOSED): {reason}")


def _extract_block(content: str, begin_marker: str, end_marker: str, label: str) -> str:
    start = content.find(begin_marker)
    end = content.find(end_marker)
    if start == -1 or end == -1 or end <= start:
        raise EpistemicGuardError(f"marcadores BEGIN/END ausentes ou inválidos para {label}")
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


def validate_arkhe_qgen_contract(repo_root: Path = REPO_ROOT) -> None:
    """Valida ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1 em modo fail-closed.

    Lança `EpistemicGuardError` (veredito `INDETERMINATE`) diante de qualquer ausência,
    adulteração de trava epistêmica ou quebra estrutural das matrizes normativas.
    """
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise EpistemicGuardError(f"contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")

    # 1. Bloco normativo de estado e travas epistêmicas obrigatórias
    state_block = _extract_block(
        content,
        EPISTEMIC_STATE_BEGIN,
        EPISTEMIC_STATE_END,
        "ARKHE-QGEN-EPISTEMIC-STATE",
    )
    missing_locks = [lock for lock in REQUIRED_EPISTEMIC_LOCKS if f"`{lock}`" not in state_block]
    if missing_locks:
        raise EpistemicGuardError(
            f"trava(s) epistêmica(s) obrigatória(s) ausente(s) no bloco de estado: {missing_locks}"
        )

    for forbidden in FORBIDDEN_PROMOTIONS:
        if forbidden in content:
            raise EpistemicGuardError(
                f"promoção prematura proibida detectada sem evidência fechada: {forbidden!r}"
            )

    for pattern in FORBIDDEN_GRCH38_V50Q_PATTERNS:
        match = pattern.search(content)
        if match is not None:
            raise EpistemicGuardError(
                "FAIL_REFERENCE_ASSEMBLY_MISMATCH: mistura proibida de coordenadas GRCh38 com "
                f"GIAB v5.0q detectada: {match.group(0)!r}"
            )

    # 2. Catálogo das 12 questões (QGEN-SRQ-001..012), agrupamento e ordem de execução
    if REQUIRED_EXECUTION_ORDER not in content:
        raise EpistemicGuardError(
            f"ordem canônica de execução ausente no contrato: {REQUIRED_EXECUTION_ORDER!r}"
        )

    srq_block = _extract_block(
        content,
        SRQ_CATALOG_BEGIN,
        SRQ_CATALOG_END,
        "ARKHE-QGEN-SRQ-CATALOG",
    )
    srq_rows = _parse_markdown_table_rows(srq_block)
    srq_ids = tuple(row[0].strip("`") for row in srq_rows)
    if srq_ids != EXPECTED_SRQ_IDS:
        raise EpistemicGuardError(
            f"catálogo QGEN-SRQ-001..012 divergente: obtido={srq_ids!r}, "
            f"esperado={EXPECTED_SRQ_IDS!r}"
        )

    for row in srq_rows:
        if len(row) < 4:
            raise EpistemicGuardError(f"linha incompleta na tabela de questões: {row!r}")
        srq_id = row[0].strip("`")
        group = row[1]
        expected_group = EXPECTED_SRQ_GROUPS[srq_id]
        if group != expected_group:
            raise EpistemicGuardError(
                f"agrupamento divergente para {srq_id}: obtido={group!r}, "
                f"esperado={expected_group!r}"
            )
        if srq_id == "QGEN-SRQ-001":
            srq1_row_text = " | ".join(row)
            missing_srq1_tokens = [
                tok for tok in REQUIRED_V01_GENOMICS_TRACK_TOKENS if tok not in srq1_row_text
            ]
            if missing_srq1_tokens:
                raise EpistemicGuardError(
                    "FAIL_REFERENCE_ASSEMBLY_MISMATCH: linha QGEN-SRQ-001 sem âncoras obrigatórias "
                    f"da trilha GRCh38 + GIAB v4.2.1: {missing_srq1_tokens}"
                )

    etapa_a_line = next(
        (line for line in content.splitlines() if line.startswith("| **Etapa A** |")),
        None,
    )
    if etapa_a_line is None:
        raise EpistemicGuardError("linha normativa `Etapa A` ausente no contrato")
    missing_etapa_a_tokens = [
        tok for tok in REQUIRED_V01_GENOMICS_TRACK_TOKENS if tok not in etapa_a_line
    ]
    if missing_etapa_a_tokens:
        raise EpistemicGuardError(
            "FAIL_REFERENCE_ASSEMBLY_MISMATCH: Etapa A sem âncoras obrigatórias da trilha "
            f"GRCh38 + GIAB v4.2.1: {missing_etapa_a_tokens}"
        )

    # 2b. Separação normativa obrigatória de QGEN-SRQ-001 em sub-trilhas isoladas (001A vs 001B)
    subtracks_block = _extract_block(
        content,
        SRQ001_SUBTRACKS_BEGIN,
        SRQ001_SUBTRACKS_END,
        "ARKHE-QGEN-SRQ001-SUBTRACKS",
    )
    subtrack_rows = _parse_markdown_table_rows(subtracks_block)
    subtrack_ids = tuple(row[0].strip("`") for row in subtrack_rows)
    if subtrack_ids != EXPECTED_SRQ001_SUBTRACKS:
        raise EpistemicGuardError(
            f"sub-trilhas de QGEN-SRQ-001 divergentes: obtido={subtrack_ids!r}, "
            f"esperado={EXPECTED_SRQ001_SUBTRACKS!r}"
        )

    subtrack_by_id: dict[str, list[str]] = {}
    for row in subtrack_rows:
        if len(row) < 5:
            raise EpistemicGuardError(f"linha incompleta na tabela de sub-trilhas SRQ-001: {row!r}")
        subtrack_by_id[row[0].strip("`")] = row

    row_001a = subtrack_by_id["QGEN-SRQ-001A"]
    if "GRCh38" not in row_001a[1] or "GIAB v4.2.1" not in row_001a[2]:
        raise EpistemicGuardError("QGEN-SRQ-001A deve vincular exclusivamente GRCh38 + GIAB v4.2.1")
    if "T2T-HG002" in row_001a[1] or "v5.0q" in row_001a[2]:
        raise EpistemicGuardError(
            "mistura proibida de coordenadas/truth set em QGEN-SRQ-001A (T2T-HG002/v5.0q)"
        )
    if "Dataset Lock v0.1" not in row_001a[3]:
        raise EpistemicGuardError("QGEN-SRQ-001A deve declarar estado ativo no Dataset Lock v0.1")

    row_001b = subtrack_by_id["QGEN-SRQ-001B"]
    if "T2T-HG002 v1.1" not in row_001b[1] or "GIAB v5.0q" not in row_001b[2]:
        raise EpistemicGuardError(
            "QGEN-SRQ-001B deve vincular exclusivamente T2T-HG002 v1.1 + GIAB v5.0q"
        )
    if "GRCh38" in row_001b[1] or "v4.2.1" in row_001b[2]:
        raise EpistemicGuardError(
            "mistura proibida de coordenadas/truth set em QGEN-SRQ-001B (GRCh38/v4.2.1)"
        )
    if "Fase 2+" not in row_001b[3]:
        raise EpistemicGuardError("QGEN-SRQ-001B deve declarar diferimento explícito para Fase 2+")

    for subtrack_id, row in subtrack_by_id.items():
        if (
            "mistura de coordenadas" not in row[4].lower()
            or REQUIRED_COORDINATE_BLOCK_TOKEN not in row[4]
        ):
            raise EpistemicGuardError(
                f"{subtrack_id} deve declarar bloqueio explícito de mistura de coordenadas "
                f"({REQUIRED_COORDINATE_BLOCK_TOKEN})"
            )

    # 3. 7 estados válidos de encerramento negativo
    neg_block = _extract_block(
        content,
        NEGATIVE_STATES_BEGIN,
        NEGATIVE_STATES_END,
        "ARKHE-QGEN-NEGATIVE-CLOSURE-STATES",
    )
    neg_rows = _parse_markdown_table_rows(neg_block)
    neg_states = tuple(row[0].strip("`") for row in neg_rows)
    if neg_states != EXPECTED_NEGATIVE_CLOSURE_STATES:
        raise EpistemicGuardError(
            f"estados de encerramento negativo divergentes: obtido={neg_states!r}, "
            f"esperado={EXPECTED_NEGATIVE_CLOSURE_STATES!r}"
        )

    # 4. 10 invariantes (QG-I01..I10)
    inv_block = _extract_block(
        content,
        INVARIANTS_BEGIN,
        INVARIANTS_END,
        "ARKHE-QGEN-INVARIANTS",
    )
    inv_rows = _parse_markdown_table_rows(inv_block)
    inv_ids = tuple(row[0].strip("`") for row in inv_rows)
    if inv_ids != EXPECTED_INVARIANTS:
        raise EpistemicGuardError(
            f"invariantes QG-I01..I10 divergentes: obtido={inv_ids!r}, "
            f"esperado={EXPECTED_INVARIANTS!r}"
        )

    # 5. Matriz de rastreabilidade QG-I01..I10 -> QG-AT-001..012 -> Fases 0..6
    trace_block = _extract_block(
        content,
        TRACEABILITY_BEGIN,
        TRACEABILITY_END,
        "ARKHE-QGEN-TRACEABILITY-MATRIX",
    )
    trace_rows = _parse_markdown_table_rows(trace_block)
    at_ids = tuple(row[0].strip("`") for row in trace_rows)
    if at_ids != EXPECTED_ACCEPTANCE_CRITERIA:
        raise EpistemicGuardError(
            f"critérios QG-AT-001..012 divergentes na matriz: obtido={at_ids!r}, "
            f"esperado={EXPECTED_ACCEPTANCE_CRITERIA!r}"
        )

    covered_invariants: set[str] = set()
    covered_phases: set[str] = set()
    at_rows_by_id: dict[str, list[str]] = {}
    for row in trace_rows:
        if len(row) < 5:
            raise EpistemicGuardError(f"linha incompleta na matriz de rastreabilidade: {row!r}")
        at_rows_by_id[row[0].strip("`")] = row
        covered_invariants.update(re.findall(r"QG-I\d{2}", row[1]))
        covered_phases.update(re.findall(r"Fase [0-6]", row[3]))
        if row[0].strip("`") == "QG-AT-001":
            at1_row_text = " | ".join(row)
            missing_at1_tokens = [
                tok for tok in REQUIRED_V01_GENOMICS_TRACK_TOKENS if tok not in at1_row_text
            ]
            if missing_at1_tokens:
                raise EpistemicGuardError(
                    "FAIL_REFERENCE_ASSEMBLY_MISMATCH: critério QG-AT-001 sem âncoras obrigatórias "
                    f"da trilha GRCh38 + GIAB v4.2.1: {missing_at1_tokens}"
                )

    at001_row = at_rows_by_id["QG-AT-001"]
    at001_text = " ".join(at001_row)
    for required_token in (
        "QGEN-SRQ-001A",
        "QGEN-SRQ-001B",
        "GRCh38",
        "GIAB v4.2.1",
        "T2T-HG002 v1.1",
        "v5.0q",
        REQUIRED_COORDINATE_BLOCK_TOKEN,
    ):
        if required_token not in at001_text:
            raise EpistemicGuardError(
                f"QG-AT-001 deve exigir separação SRQ-001A vs SRQ-001B (ausente: {required_token})"
            )

    missing_invs = [inv for inv in EXPECTED_INVARIANTS if inv not in covered_invariants]
    if missing_invs:
        raise EpistemicGuardError(
            f"invariantes sem cobertura na matriz de rastreabilidade: {missing_invs}"
        )

    missing_phases = [phase for phase in EXPECTED_PHASES if phase not in covered_phases]
    if missing_phases:
        raise EpistemicGuardError(
            f"fases 0..6 sem cobertura na matriz de rastreabilidade: {missing_phases}"
        )

    # 6. 7 estágios de maturidade do Observatório (QG-6)
    qg6_block = _extract_block(
        content,
        QG6_STAGES_BEGIN,
        QG6_STAGES_END,
        "ARKHE-QGEN-QG6-MATURITY-STAGES",
    )
    qg6_rows = _parse_markdown_table_rows(qg6_block)
    qg6_ids = tuple(row[0].strip("`") for row in qg6_rows)
    if qg6_ids != EXPECTED_QG6_STAGES:
        raise EpistemicGuardError(
            f"estágios de maturidade do Observatório QG-6 divergentes: obtido={qg6_ids!r}, "
            f"esperado={EXPECTED_QG6_STAGES!r}"
        )


def _copy_contract_to_tmp(tmp_path: Path) -> Path:
    dest = tmp_path / CONTRACT_REL_PATH
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    return dest


def test_arkhe_qgen_contract_valid_on_disk() -> None:
    """Contrato real em docs/contracts/ deve satisfazer integralmente a guarda fail-closed."""
    validate_arkhe_qgen_contract(REPO_ROOT)


def test_arkhe_qgen_epistemic_locks_fail_closed(tmp_path: Path) -> None:
    """Deleção do contrato, remoção ou relaxamento de qualquer trava falha com INDETERMINATE."""
    # 1. Teste de deleção: ausência do contrato falha imediatamente com INDETERMINATE
    with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
        validate_arkhe_qgen_contract(tmp_path)

    original = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")

    # 2. Remoção individual de cada trava epistêmica obrigatória
    for lock in REQUIRED_EPISTEMIC_LOCKS:
        dest = _copy_contract_to_tmp(tmp_path)
        dest.write_text(original.replace(f"`{lock}`", "`REMOVED_LOCK`"), encoding="utf-8")
        with pytest.raises(EpistemicGuardError, match="INDETERMINATE") as exc_info:
            validate_arkhe_qgen_contract(tmp_path)
        assert exc_info.value.verdict == "INDETERMINATE"

    # 3. Promoção prematura / relaxamento de travas sem evidência
    relaxations: tuple[tuple[str, str], ...] = (
        ("IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"),
        ("EXPERIMENTS=NOT_AUTHORIZED", "EXPERIMENTS=AUTHORIZED"),
        ("HUMAN_GENOMIC_DATA=NOT_AUTHORIZED", "HUMAN_GENOMIC_DATA=AUTHORIZED"),
        ("DATASET_ACQUISITION=NOT_AUTHORIZED", "DATASET_ACQUISITION=AUTHORIZED"),
        ("DATASET_LOCK=NOT_ESTABLISHED", "DATASET_LOCK=ESTABLISHED"),
        ("QUANTUM_ADVANTAGE=NOT_DEMONSTRATED", "QUANTUM_ADVANTAGE=DEMONSTRATED"),
        ("FREEZE=NOT_AUTHORIZED", "FREEZE=AUTHORIZED"),
        ("RESEARCH_QUESTIONS=SPECIFIED_DRAFT", "RESEARCH_QUESTIONS=FROZEN"),
    )
    for old_lock, promoted_lock in relaxations:
        dest = _copy_contract_to_tmp(tmp_path)
        dest.write_text(original.replace(old_lock, promoted_lock), encoding="utf-8")
        with pytest.raises(EpistemicGuardError, match="INDETERMINATE") as exc_info:
            validate_arkhe_qgen_contract(tmp_path)
        assert exc_info.value.verdict == "INDETERMINATE"


def test_arkhe_qgen_srq_catalog_and_execution_order_fail_closed(tmp_path: Path) -> None:
    """Remoção de questão QGEN-SRQ-*, troca de grupo ou quebra de ordem falha fechado."""
    original = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")

    # Quebra da ordem canônica de execução
    dest = _copy_contract_to_tmp(tmp_path)
    dest.write_text(
        original.replace(REQUIRED_EXECUTION_ORDER, "SRQ-004 -> SRQ-001"),
        encoding="utf-8",
    )
    with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
        validate_arkhe_qgen_contract(tmp_path)

    # Remoção de uma questão do catálogo
    dest.write_text(original.replace("| `QGEN-SRQ-012` |", "| `QGEN-SRQ-999` |"), encoding="utf-8")
    with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
        validate_arkhe_qgen_contract(tmp_path)

    # Troca de grupo de prioridade/domínio
    dest.write_text(
        original.replace(
            "| `QGEN-SRQ-007` | `P1` Ciência Molecular |", "| `QGEN-SRQ-007` | `P0` |"
        ),
        encoding="utf-8",
    )
    with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
        validate_arkhe_qgen_contract(tmp_path)

    # Mutação negativa: mistura de GRCh38 com GIAB v5.0q (substituição de v4.2.1 -> v5.0q)
    dest.write_text(
        original.replace("GIAB v4.2.1", "GIAB v5.0q"),
        encoding="utf-8",
    )
    with pytest.raises(EpistemicGuardError, match="FAIL_REFERENCE_ASSEMBLY_MISMATCH") as exc_info:
        validate_arkhe_qgen_contract(tmp_path)
    assert exc_info.value.verdict == "INDETERMINATE"

    # Mutação negativa: injeção explícita de combinação GRCh38 + GIAB v5.0q em QGEN-SRQ-001
    dest.write_text(
        f"{original}\n- Referência mista inválida: `GRCh38` + `GIAB v5.0q`.\n",
        encoding="utf-8",
    )
    with pytest.raises(EpistemicGuardError, match="FAIL_REFERENCE_ASSEMBLY_MISMATCH") as exc_info:
        validate_arkhe_qgen_contract(tmp_path)
    assert exc_info.value.verdict == "INDETERMINATE"

    # Mutação negativa: injeção explícita de GIAB HG002 v5.0q sobre GRCh38
    dest.write_text(
        f"{original}\n- Referência mista inválida: GIAB HG002 v5.0q sobre GRCh38.\n",
        encoding="utf-8",
    )
    with pytest.raises(EpistemicGuardError, match="FAIL_REFERENCE_ASSEMBLY_MISMATCH") as exc_info:
        validate_arkhe_qgen_contract(tmp_path)
    assert exc_info.value.verdict == "INDETERMINATE"


def test_arkhe_qgen_negative_closure_states_fail_closed(tmp_path: Path) -> None:
    """Remoção de qualquer um dos 7 estados de encerramento negativo falha fechado."""
    original = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    dest = _copy_contract_to_tmp(tmp_path)

    for state in EXPECTED_NEGATIVE_CLOSURE_STATES:
        dest.write_text(
            original.replace(f"| `{state}` |", "| `UNKNOWN_STATE` |"),
            encoding="utf-8",
        )
        with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
            validate_arkhe_qgen_contract(tmp_path)


def test_arkhe_qgen_traceability_and_qg6_maturity_fail_closed(tmp_path: Path) -> None:
    """Lacuna em QG-I01..I10, QG-AT-001..012, sub-trilhas SRQ-001A/B, Fases 0..6 ou QG-6 falha fechado."""
    original = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    dest = _copy_contract_to_tmp(tmp_path)

    # Remoção de invariante
    dest.write_text(original.replace("| `QG-I10` |", "| `QG-I99` |"), encoding="utf-8")
    with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
        validate_arkhe_qgen_contract(tmp_path)

    # Remoção de critério de aceitação
    dest.write_text(original.replace("| `QG-AT-012` |", "| `QG-AT-999` |"), encoding="utf-8")
    with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
        validate_arkhe_qgen_contract(tmp_path)

    # Remoção de estágio do Observatório QG-6
    dest.write_text(original.replace("| `QG6-S6` |", "| `QG6-S9` |"), encoding="utf-8")
    with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
        validate_arkhe_qgen_contract(tmp_path)

    # Remoção da separação SRQ-001A vs SRQ-001B na tabela de sub-trilhas ou em QG-AT-001
    for removed_token in (
        "| `QGEN-SRQ-001A` |",
        "| `QGEN-SRQ-001B` |",
        REQUIRED_COORDINATE_BLOCK_TOKEN,
    ):
        dest.write_text(original.replace(removed_token, "REMOVED_TOKEN"), encoding="utf-8")
        with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
            validate_arkhe_qgen_contract(tmp_path)


def test_arkhe_qgen_srq001_subtracks_isolation_fail_closed(tmp_path: Path) -> None:
    """Mistura de coordenadas entre SRQ-001A (GRCh38/v4.2.1) e SRQ-001B (T2T/v5.0q) falha fechado."""
    original = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    dest = _copy_contract_to_tmp(tmp_path)

    # 1. Remoção do bloco de sub-trilhas
    dest.write_text(original.replace(SRQ001_SUBTRACKS_BEGIN, ""), encoding="utf-8")
    with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
        validate_arkhe_qgen_contract(tmp_path)

    # 2. Mistura proibida: colocar GIAB v5.0q na linha de QGEN-SRQ-001A (GRCh38)
    dest.write_text(
        original.replace(
            "`GIAB v4.2.1` (`GIAB_V4.2.1`, `LEGACY_COMPATIBILITY_TRACK`)",
            "`GIAB v5.0q` (`GIAB_V5.0Q`)",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
        validate_arkhe_qgen_contract(tmp_path)

    # 3. Mistura proibida: colocar GRCh38 na linha de QGEN-SRQ-001B (GIAB v5.0q)
    dest.write_text(
        original.replace(
            "`T2T-HG002 v1.1` (`T2T_HG002_V1.1`)",
            "`GRCh38` (`GCA_000001405.15`)",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
        validate_arkhe_qgen_contract(tmp_path)

    # 4. Remoção do diferimento de QGEN-SRQ-001B para Fase 2+
    dest.write_text(
        original.replace("**Diferida para Fase 2+**", "**Ativa na Fase 0**", 1),
        encoding="utf-8",
    )
    with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
        validate_arkhe_qgen_contract(tmp_path)


RESERVED_QG_HEADING_RE = re.compile(
    r"^#+\s+.*QG-I01\.\.(?:QG-)?I10",
    re.MULTILINE,
)
LOCAL_INVARIANTS_BLOCK_RE = re.compile(
    r"<!--\s*BEGIN:\s*([A-Z0-9_-]*INVARIANTS)\s*-->(.*?)<!--\s*END:\s*\1\s*-->",
    re.DOTALL,
)
BARE_QG_INVARIANT_ID_RE = re.compile(r"\AQG-I(?:0[1-9]|10)\Z")


def _extract_markdown_tables(content: str) -> list[list[list[str]]]:
    """Extrai todas as tabelas Markdown (linhas de dados sem cabeçalho/separador)."""
    tables: list[list[list[str]]] = []
    current_lines: list[str] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if line.startswith("|"):
            current_lines.append(line)
        elif current_lines:
            rows = _parse_markdown_table_rows("\n".join(current_lines))
            if rows:
                tables.append(rows)
            current_lines = []
    if current_lines:
        rows = _parse_markdown_table_rows("\n".join(current_lines))
        if rows:
            tables.append(rows)
    return tables


def validate_no_qg_invariant_namespace_collision(repo_root: Path = REPO_ROOT) -> None:
    """Falha fechado se qualquer contrato irmão ARKHE-QGEN-*.md redefinir QG-I01..I10.

    O prefixo global `QG-I01..QG-I10` é exclusivo de
    `docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md` (`SRQ-v0.1`).
    Contratos irmãos de domínio devem usar namespaces locais (`QG1-I01..I10`,
    `QG2-I01..I10`, `QG3-I01..I10`, etc.) ao definir tabelas próprias de invariantes.
    """
    contracts_dir = repo_root / "docs" / "contracts"
    if not contracts_dir.is_dir():
        raise EpistemicGuardError("diretório docs/contracts ausente")

    canonical_name = CONTRACT_REL_PATH.name
    sibling_files = sorted(
        path for path in contracts_dir.glob("ARKHE-QGEN-*.md") if path.name != canonical_name
    )

    for sibling in sibling_files:
        text = sibling.read_text(encoding="utf-8")

        if RESERVED_QG_HEADING_RE.search(text):
            raise EpistemicGuardError(
                f"colisão de namespace QG-I01..I10 em cabeçalho de {sibling.name}: "
                "use namespace local (ex.: QG2-I01..QG2-I10)"
            )

        for match in LOCAL_INVARIANTS_BLOCK_RE.finditer(text):
            block_name = match.group(1)
            block_body = match.group(2)
            for row in _parse_markdown_table_rows(block_body):
                cell_id = row[0].strip("*` ")
                if BARE_QG_INVARIANT_ID_RE.fullmatch(cell_id):
                    raise EpistemicGuardError(
                        f"colisão de namespace no bloco {block_name} de {sibling.name}: "
                        f"ID reservado {cell_id!r} redefinido fora de SRQ-v0.1"
                    )

        for table_rows in _extract_markdown_tables(text):
            bare_ids = {
                row[0].strip("*` ")
                for row in table_rows
                if row and BARE_QG_INVARIANT_ID_RE.fullmatch(row[0].strip("*` "))
            }
            if len(bare_ids) >= 6:
                raise EpistemicGuardError(
                    f"colisão de namespace em tabela local de {sibling.name}: "
                    f"{len(bare_ids)} IDs reservados QG-I01..I10 redefinidos fora de SRQ-v0.1 "
                    f"({sorted(bare_ids)})"
                )


def test_qg_i01_to_i10_global_namespace_has_no_cross_contract_collision(tmp_path: Path) -> None:
    """Garante unicidade global de QG-I01..I10 entre todos os docs/contracts/ARKHE-QGEN-*.md."""
    # 1. Repositório real em disco não deve conter colisão cross-contrato
    validate_no_qg_invariant_namespace_collision(REPO_ROOT)

    # 2. Teste negativo (falha fechado se irmão redefinir bloco *-INVARIANTS com QG-I01..I10)
    contracts_dir = tmp_path / "docs" / "contracts"
    contracts_dir.mkdir(parents=True, exist_ok=True)
    _copy_contract_to_tmp(tmp_path)

    colliding_block = contracts_dir / "ARKHE-QGEN-COLLIDING-BLOCK-v0.1.md"
    colliding_block.write_text(
        "# Contrato Irmão Colidente\n\n"
        "<!-- BEGIN: QG-9-INVARIANTS -->\n"
        "| ID | Regra |\n"
        "| --- | --- |\n"
        "| `QG-I01` | Redefinição colidente |\n"
        "<!-- END: QG-9-INVARIANTS -->\n",
        encoding="utf-8",
    )
    with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
        validate_no_qg_invariant_namespace_collision(tmp_path)
    colliding_block.unlink()

    # 3. Teste negativo (falha fechado se irmão declarar tabela local QG-I01..I10 sem marcadores)
    colliding_table = contracts_dir / "ARKHE-QGEN-COLLIDING-TABLE-v0.1.md"
    rows = "\n".join(f"| `QG-I{i:02d}` | Regra local {i} |" for i in range(1, 11))
    colliding_table.write_text(
        f"# Contrato Irmão\n\n| ID | Regra |\n| --- | --- |\n{rows}\n",
        encoding="utf-8",
    )
    with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
        validate_no_qg_invariant_namespace_collision(tmp_path)
    colliding_table.unlink()

    # 4. Teste positivo (irmão usando namespace local QG4-I01..I10 e citando QG-I03 em prosa)
    valid_sibling = contracts_dir / "ARKHE-QGEN-VALID-SIBLING-v0.1.md"
    local_rows = "\n".join(f"| `QG4-I{i:02d}` | Regra local {i} (`QG-I03`) |" for i in range(1, 11))
    valid_sibling.write_text(
        "## 2. Invariantes Normativos (`QG4-I01..QG4-I10`)\n\n"
        "<!-- BEGIN: QG4-INVARIANTS -->\n"
        f"| ID | Regra |\n| --- | --- |\n{local_rows}\n"
        "<!-- END: QG4-INVARIANTS -->\n",
        encoding="utf-8",
    )
    validate_no_qg_invariant_namespace_collision(tmp_path)


CONSOLIDATED_SSOT_POINTERS: tuple[
    tuple[str, str, Path, tuple[str, ...], Path, tuple[str, ...]], ...
] = (
    (
        "5.",
        "ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1",
        Path("docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md"),
        ("Seção 5.5",),
        Path("docs/contracts/ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1.md"),
        (
            "### 5.5 ",
            "<!-- BEGIN: AI-COVERAGE -->",
            "<!-- BEGIN: AI-MODEL-REGISTRY-RULES -->",
        ),
    ),
    (
        "8.",
        "ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1",
        Path("docs/contracts/ARKHE-QGEN-EVIDENCE-AND-REPRODUCTION-CONTRACT-v0.1.md"),
        ("Seção 7",),
        Path("docs/contracts/ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1.md"),
        (
            "## 7. ",
            "<!-- BEGIN: QG6-OBSERVATORY-PANEL-RULES -->",
            "<!-- BEGIN: QG6-NEGATIVE-CLOSURE-PUBLICATION -->",
            "<!-- BEGIN: QG6-MATURITY-GATES -->",
        ),
    ),
)


def validate_srq_section_2_3_consolidated_ssot(repo_root: Path = REPO_ROOT) -> None:
    """Valida em modo fail-closed o SSOT consolidado in-place de QG-4/QG-6 sem split-brain.

    Enquanto vigorar a consolidação in-place, falha com `EpistemicGuardError`
    (`INDETERMINATE`) diante de:
    - ausência ou regressão dos ponteiros consolidados na Seção 2.3 de SRQ-v0.1;
    - existência em disco dos arquivos dedicados proibidos QG-4/QG-6;
    - remoção dos blocos normativos consolidados nos contratos hospedeiros QG-3/QG-5.
    """
    srq_path = repo_root / CONTRACT_REL_PATH
    if not srq_path.is_file():
        raise EpistemicGuardError(f"contrato SRQ-v0.1 ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = srq_path.read_text(encoding="utf-8")
    sec_start = content.find("### 2.3 Os 8 Contratos da Família `ARKHE-QGEN`")
    sec_end = content.find("### 2.4 ", sec_start if sec_start != -1 else 0)
    if sec_start == -1 or sec_end == -1 or sec_end <= sec_start:
        raise EpistemicGuardError("Seção 2.3 ausente ou mal delimitada em SRQ-v0.1")

    sec_2_3_lines = content[sec_start:sec_end].splitlines()

    for (
        prefix,
        contract_id,
        host_rel_path,
        required_pointer_tokens,
        forbidden_dedicated_rel_path,
        required_host_markers,
    ) in CONSOLIDATED_SSOT_POINTERS:
        matching_lines = [
            line
            for line in sec_2_3_lines
            if line.strip().startswith(prefix) and contract_id in line
        ]
        if len(matching_lines) != 1:
            raise EpistemicGuardError(
                f"item {prefix} ({contract_id}) ausente ou duplicado na Seção 2.3 de SRQ-v0.1"
            )
        item_line = matching_lines[0]
        host_posix = host_rel_path.as_posix()
        forbidden_posix = forbidden_dedicated_rel_path.as_posix()

        if host_posix not in item_line:
            raise EpistemicGuardError(
                f"item {prefix} ({contract_id}) na Seção 2.3 de SRQ-v0.1 não aponta para o "
                f"contrato hospedeiro consolidado {host_posix}"
            )
        for token in required_pointer_tokens:
            if token not in item_line:
                raise EpistemicGuardError(
                    f"item {prefix} ({contract_id}) na Seção 2.3 de SRQ-v0.1 sem referência "
                    f"obrigatória {token!r}"
                )
        if forbidden_posix in item_line:
            raise EpistemicGuardError(
                f"split-brain detectado no item {prefix} ({contract_id}) de SRQ-v0.1: "
                f"caminho dedicado proibido {forbidden_posix!r} encontrado durante consolidação in-place"
            )

        if (repo_root / forbidden_dedicated_rel_path).exists():
            raise EpistemicGuardError(
                f"split-brain detectado em disco: caminho dedicado proibido {forbidden_posix!r} "
                "não pode existir enquanto vigorar a consolidação in-place"
            )

        host_path = repo_root / host_rel_path
        if not host_path.is_file():
            raise EpistemicGuardError(
                f"contrato hospedeiro consolidado ausente em disco: {host_posix}"
            )
        host_text = host_path.read_text(encoding="utf-8")
        for marker in required_host_markers:
            if marker not in host_text:
                raise EpistemicGuardError(
                    f"bloco normativo consolidado {marker!r} ausente em {host_posix}"
                )


def test_srq_section_2_3_consolidated_ssot_without_split_brain(tmp_path: Path) -> None:
    """Garante SSOT consolidado in-place em SRQ-v0.1 e bloqueia recriação dos 2 contratos dedicados."""
    # 1. Repositório real em disco deve manter consolidação in-place sem contratos dedicados órfãos
    validate_srq_section_2_3_consolidated_ssot(REPO_ROOT)

    rel_paths = (
        CONTRACT_REL_PATH,
        Path("docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md"),
        Path("docs/contracts/ARKHE-QGEN-EVIDENCE-AND-REPRODUCTION-CONTRACT-v0.1.md"),
    )
    forbidden_dedicated_paths = (
        Path("docs/contracts/ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1.md"),
        Path("docs/contracts/ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1.md"),
    )

    def _reset_sandbox() -> None:
        for rel in rel_paths:
            dst = tmp_path / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
        for forbidden_rel in forbidden_dedicated_paths:
            forbidden_dst = tmp_path / forbidden_rel
            if forbidden_dst.exists():
                forbidden_dst.unlink()

    # 2. Negativo: recriação em disco de qualquer um dos 2 contratos dedicados deve falhar fechado
    for forbidden_rel in forbidden_dedicated_paths:
        _reset_sandbox()
        forbidden_dst = tmp_path / forbidden_rel
        forbidden_dst.parent.mkdir(parents=True, exist_ok=True)
        forbidden_dst.write_text("# Contrato dedicado recriado indevidamente\n", encoding="utf-8")
        with pytest.raises(EpistemicGuardError, match="INDETERMINATE") as exc_info:
            validate_srq_section_2_3_consolidated_ssot(tmp_path)
        if exc_info.value.verdict != "INDETERMINATE":
            raise AssertionError(f"veredito inesperado: {exc_info.value.verdict!r}")

    # 3. Negativo: regressão de ponteiro em SRQ-v0.1 Seção 2.3 para caminho dedicado
    for target, replacement in (
        (
            "docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md",
            "docs/contracts/ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1.md",
        ),
        (
            "docs/contracts/ARKHE-QGEN-EVIDENCE-AND-REPRODUCTION-CONTRACT-v0.1.md",
            "docs/contracts/ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1.md",
        ),
    ):
        _reset_sandbox()
        srq_dst = tmp_path / CONTRACT_REL_PATH
        srq_text = srq_dst.read_text(encoding="utf-8")
        idx = srq_text.find("### 2.3 Os 8 Contratos da Família `ARKHE-QGEN`")
        head, tail = srq_text[:idx], srq_text[idx:]
        srq_dst.write_text(head + tail.replace(target, replacement, 2), encoding="utf-8")
        with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
            validate_srq_section_2_3_consolidated_ssot(tmp_path)

    # 4. Negativo: remoção de bloco normativo consolidado em QG-3 ou QG-5 deve falhar fechado
    for host_rel, marker_to_remove in (
        (
            Path("docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md"),
            "<!-- BEGIN: AI-COVERAGE -->",
        ),
        (
            Path("docs/contracts/ARKHE-QGEN-EVIDENCE-AND-REPRODUCTION-CONTRACT-v0.1.md"),
            "<!-- BEGIN: QG6-OBSERVATORY-PANEL-RULES -->",
        ),
    ):
        _reset_sandbox()
        host_dst = tmp_path / host_rel
        host_dst.write_text(
            host_dst.read_text(encoding="utf-8").replace(marker_to_remove, "", 1),
            encoding="utf-8",
        )
        with pytest.raises(EpistemicGuardError, match="INDETERMINATE"):
            validate_srq_section_2_3_consolidated_ssot(tmp_path)


@pytest.mark.parametrize("suffix", ("\n", "\r\n"))
def test_bare_qg_invariant_id_regex_rejects_trailing_newlines(suffix: str) -> None:
    """Garante que BARE_QG_INVARIANT_ID_RE rejeita \\n e \\r\\n finais em modo fail-closed."""
    if BARE_QG_INVARIANT_ID_RE.fullmatch("QG-I01") is None:
        pytest.fail("FAIL_CLOSED: BARE_QG_INVARIANT_ID_RE deveria aceitar 'QG-I01' exato")
    candidate = f"QG-I01{suffix}"
    if BARE_QG_INVARIANT_ID_RE.fullmatch(candidate) is not None:
        pytest.fail(f"FAIL_CLOSED: BARE_QG_INVARIANT_ID_RE.fullmatch aceitou {candidate!r}")
    if BARE_QG_INVARIANT_ID_RE.match(candidate) is not None:
        pytest.fail(f"FAIL_CLOSED: BARE_QG_INVARIANT_ID_RE.match aceitou {candidate!r}")
