"""Suíte consumidora fail-closed para os contratos ARKHE-QGEN (QG-1 e QG-3/QG-4).

Valida diretamente do disco (em modo somente leitura sobre schemas AOS canônicos):
- `docs/contracts/ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1.md` (`QG-1`)
- `docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md` (`QG-3`/`QG-4`)
- `docs/contracts/AOS-AUTH-001.schema.json`
- `docs/contracts/AOS-EFFECT-001.schema.json`
- `docs/contracts/AOS-PROVENANCE-001.schema.json`
- `docs/contracts/AOS-RECOVERY-001.schema.json`
- `docs/contracts/AOS-RESOURCE-001.schema.json`

Falha imediatamente em modo fail-closed diante de ausência, vacuidade, adulteração
de cobertura (`GEN-01..08`, `MOL-01..08`), remoção de qualquer um dos 15 campos
mínimos de `GENOMIC_DATASET`, `GENOMIC_VARIANT_SET` ou `MOLECULAR_MODEL`, quebra
da fronteira de não-duplicação com `genomic_eval` (`arkhe-chain`) / `GEN-I2`,
arestas sem tipo no *Cross-Domain Knowledge Graph*, promoção de correlação para
causalidade biológica (`QG-I07`), extrapolação fragmento -> cromossomo/célula/organismo,
uso de termos `pt-PT`, fabricação de hashes SHA-256, remoção/promoção prematura de
travas normativas ou relaxamento dos manifestos determinísticos `QG-1` e `QG-3`.
"""

from __future__ import annotations

import copy
import json
import re
import sys
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
GENOMICS_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1.md")
MOLECULAR_CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md"
)
SRQ_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md")
QG1_CONTRACT_REL_PATH = GENOMICS_CONTRACT_REL_PATH
QG3_CONTRACT_REL_PATH = MOLECULAR_CONTRACT_REL_PATH

EXPECTED_JSON_SCHEMA_DRAFT = "https://json-schema.org/draft/2020-12/schema"
GENOMIC_DATASET_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-QGEN-GENOMIC-DATASET-001.schema.json")
GENOMIC_VARIANT_SET_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-QGEN-GENOMIC-VARIANT-SET-001.schema.json"
)
MOLECULAR_MODEL_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-QGEN-MOLECULAR-MODEL-001.schema.json")

REQUIRED_AOS_SCHEMAS: tuple[Path, ...] = (
    Path("docs/contracts/AOS-AUTH-001.schema.json"),
    Path("docs/contracts/AOS-EFFECT-001.schema.json"),
    Path("docs/contracts/AOS-PROVENANCE-001.schema.json"),
    Path("docs/contracts/AOS-RECOVERY-001.schema.json"),
    Path("docs/contracts/AOS-RESOURCE-001.schema.json"),
)

REQUIRED_GEN_IDS: tuple[str, ...] = tuple(f"GEN-{i:02d}" for i in range(1, 9))
REQUIRED_MOL_IDS: tuple[str, ...] = tuple(f"MOL-{i:02d}" for i in range(1, 9))
REQUIRED_AI_IDS: tuple[str, ...] = tuple(f"AI-{i:02d}" for i in range(1, 9))
REQUIRED_AI_MR_IDS: tuple[str, ...] = tuple(f"AI-MR-{i:02d}" for i in range(1, 5))

REQUIRED_GENOMIC_FORMATS: tuple[str, ...] = (
    "FASTA",
    "FASTQ",
    "SAM/BAM",
    "CRAM",
    "VCF/BCF",
    "BED",
    "GA4GH VRS v2.0",
    "GA4GH Phenopackets",
    "GIAB HG002",
)

REQUIRED_METHODS: tuple[str, ...] = (
    "Hartree–Fock",
    "DFT",
    "Coupled Cluster",
    "Espaço Ativo",
    "VQE",
)

GENOMIC_DATASET_MIN_FIELDS: tuple[str, ...] = (
    "dataset_id",
    "schema_version",
    "sample_pseudonym_id",
    "organism_taxon_id",
    "reference_genome_build",
    "reference_genome_digest",
    "data_format",
    "sequencing_platform",
    "read_layout",
    "coordinate_system",
    "quality_metrics_summary",
    "content_digest_sha256",
    "provenance_record_uri",
    "consent_and_privacy_scope",
    "created_at_utc",
)

GENOMIC_VARIANT_SET_MIN_FIELDS: tuple[str, ...] = (
    "variant_set_id",
    "schema_version",
    "source_dataset_id",
    "reference_genome_build",
    "reference_genome_digest",
    "serialization_format",
    "ga4gh_vrs_version",
    "phenopacket_ref",
    "target_regions_bed_digest",
    "caller_pipeline_id",
    "caller_parameters_digest",
    "normalization_policy",
    "giab_benchmark_reference",
    "variant_set_digest_sha256",
    "genomic_eval_verdict_ref",
)

MOLECULAR_MODEL_MIN_FIELDS: tuple[str, ...] = (
    "model_id",
    "schema_version",
    "fragment_scope_declaration",
    "atomic_coordinates_xyz_digest",
    "net_charge",
    "spin_multiplicity",
    "basis_set",
    "method_family",
    "active_space_spec",
    "classical_baseline_ref",
    "hybrid_vqe_spec",
    "energy_uncertainty_bound",
    "knowledge_graph_node_ref",
    "experimental_evidence_status",
    "model_digest_sha256",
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

FORBIDDEN_EXTRAPOLATION_TARGETS: frozenset[str] = frozenset(
    {
        "CHROMOSOME",
        "CROMOSSOMO",
        "CELL",
        "CELULA",
        "CÉLULA",
        "ORGANISM",
        "ORGANISMO",
    }
)

REQUIRED_SHARED_STATUS_LOCKS: tuple[str, ...] = (
    "CLASSICAL_BASELINE=NOT_IMPLEMENTED",
    "MOLECULAR_SIMULATION=NOT_AUTHORIZED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "TESTS=NOT_RUN",
    "FREEZE=NOT_AUTHORIZED",
)

FORBIDDEN_PREMATURE_CLAIMS: tuple[str, ...] = (
    "CLASSICAL_BASELINE=IMPLEMENTED",
    "MOLECULAR_SIMULATION=AUTHORIZED",
    "AI_INTEGRATION=AUTHORIZED",
    "IMPLEMENTATION=AUTHORIZED",
    "QUANTUM_ADVANTAGE=ESTABLISHED",
    "QUANTUM_ADVANTAGE=DEMONSTRATED",
    "BENCHMARKS=PASSED",
    "TESTS=PASSED",
    "FREEZE=AUTHORIZED",
)

REQUIRED_GENOMICS_TOKENS: tuple[str, ...] = (
    "ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1",
    "QG-1",
    "GA4GH",
    "VRS v2.0",
    "Phenopackets",
    "GIAB HG002",
    "GENOMIC_DATASET",
    "GENOMIC_VARIANT_SET",
    "rafael-arkhe/arkhe-chain/cognition/arkhe-cognition-sdk/src/genomic_eval.rs",
    "genomic_eval",
    "GEN-I2",
    "RequireThirdAdjudicator",
    "GENOMIC_EVAL_HOLDS_KEYS = false",
    "GENOMIC_EVAL_WRITES_EVIDENCE = false",
    "GENOMIC_EVAL_RELEASES_EFFECT = false",
    "BENCHMARKS=NOT_RUN",
)

REQUIRED_MOLECULAR_TOKENS: tuple[str, ...] = (
    "ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1",
    "QG-3",
    "QG-4",
    "Hartree–Fock",
    "DFT",
    "Coupled Cluster",
    "VQE",
    "MOLECULAR_MODEL",
    "fragmento ≠ cromossomo/célula/organismo",
    "QG-I01",
    "QG-I07",
    "correlação ≠ causalidade biológica",
    "Cross-Domain Knowledge Graph",
    CANONICAL_KG_CHAIN,
    "QUANTUM_ADVANTAGE=NOT_DEMONSTRATED",
    "AI_INTEGRATION=NOT_AUTHORIZED",
    "Model Registry",
    "QG-I03",
    "QG-I08",
    "QG-I10",
    "rafael-arkhe/arkhe-chain/cognition/arkhe-cognition-sdk/src/genomic_eval.rs",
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
    "QUANTUM_ADVANTAGE=NOT_DEMONSTRATED",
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


def _extract_marked_table_rows(content: str, block_name: str) -> list[list[str]]:
    """Extrai linhas de dados de uma tabela Markdown delimitada por BEGIN/END."""
    begin_marker = f"<!-- BEGIN: {block_name} -->"
    end_marker = f"<!-- END: {block_name} -->"
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"marcadores BEGIN/END ausentes ou inválidos para {block_name}")

    block = content[begin_idx + len(begin_marker) : end_idx]
    rows: list[list[str]] = []
    header_seen = False
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        if all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
            continue
        if not header_seen:
            header_seen = True
            continue
        rows.append(cells)
    return rows


def _strip_ticks(value: str) -> str:
    return value.strip().strip("`").strip()


def _validate_15_field_table(
    content: str,
    block_name: str,
    expected_fields: tuple[str, ...],
    contract_label: str,
    errors: list[str],
) -> None:
    if len(expected_fields) != 15:
        errors.append(
            f"{contract_label} deve definir exatamente 15 campos mínimos esperados, "
            f"configurado: {len(expected_fields)}"
        )
        return

    try:
        rows = _extract_marked_table_rows(content, block_name)
    except ValueError as exc:
        errors.append(str(exc))
        return

    fields = tuple(_strip_ticks(row[1]) for row in rows if len(row) >= 5)
    if len(fields) != 15:
        errors.append(
            f"{contract_label} deve declarar exatamente 15 campos mínimos em {block_name}, "
            f"encontrado: {len(fields)}"
        )
    if fields != expected_fields:
        missing = [f for f in expected_fields if f not in fields]
        extra = [f for f in fields if f not in expected_fields]
        errors.append(
            f"divergência nos 15 campos mínimos de {contract_label} ({block_name}): "
            f"ausentes={missing}, inesperados={extra}"
        )


def validate_arkhe_qgen_genomics_pipeline_contract(repo_root: Path) -> None:
    """Valida em modo fail-closed o contrato ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1."""
    contract_path = repo_root / GENOMICS_CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato genômico ausente em {GENOMICS_CONTRACT_REL_PATH}")

    content = contract_path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato genômico vazio em {GENOMICS_CONTRACT_REL_PATH}")

    errors: list[str] = []

    for token in (*REQUIRED_GENOMICS_TOKENS, *REQUIRED_SHARED_STATUS_LOCKS):
        if token not in content:
            errors.append(f"token/trava obrigatório ausente em QG-1: {token}")

    for forbidden in FORBIDDEN_PREMATURE_CLAIMS:
        if forbidden in content:
            errors.append(f"alegação prematura proibida detectada em QG-1: {forbidden}")

    try:
        gen_rows = _extract_marked_table_rows(content, "GEN-COVERAGE")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        gen_ids = tuple(_strip_ticks(row[0]) for row in gen_rows if len(row) >= 5)
        if gen_ids != REQUIRED_GEN_IDS:
            errors.append(
                f"cobertura GEN deve conter exatamente {REQUIRED_GEN_IDS}, encontrado: {gen_ids}"
            )

    try:
        format_rows = _extract_marked_table_rows(content, "GENOMIC-FORMATS")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        formats = tuple(_strip_ticks(row[0]) for row in format_rows if len(row) >= 5)
        if formats != REQUIRED_GENOMIC_FORMATS:
            errors.append(
                f"catálogo de formatos deve conter exatamente {REQUIRED_GENOMIC_FORMATS}, "
                f"encontrado: {formats}"
            )

    _validate_15_field_table(
        content,
        "GENOMIC-DATASET-FIELDS",
        GENOMIC_DATASET_MIN_FIELDS,
        "GENOMIC_DATASET",
        errors,
    )
    _validate_15_field_table(
        content,
        "GENOMIC-VARIANT-SET-FIELDS",
        GENOMIC_VARIANT_SET_MIN_FIELDS,
        "GENOMIC_VARIANT_SET",
        errors,
    )

    try:
        subtrack_rows = _extract_marked_table_rows(content, "QG1-SRQ001-SUBTRACKS")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        subtrack_map = {_strip_ticks(row[0]): row for row in subtrack_rows if len(row) >= 5}
        expected_subtracks = ("QGEN-SRQ-001A", "QGEN-SRQ-001B")
        if tuple(subtrack_map.keys()) != expected_subtracks:
            errors.append(
                f"sub-trilhas QG-1 devem cobrir {expected_subtracks}, "
                f"encontrado: {tuple(subtrack_map.keys())}"
            )
        else:
            row_a = subtrack_map["QGEN-SRQ-001A"]
            if "GRCh38" not in row_a[1] or "GIAB v4.2.1" not in row_a[2]:
                errors.append("QGEN-SRQ-001A em QG-1 deve fixar GRCh38 + GIAB v4.2.1")
            if "T2T-HG002" in row_a[1] or "v5.0q" in row_a[2]:
                errors.append("mistura proibida de coordenadas/truth set em QGEN-SRQ-001A (QG-1)")
            if "Dataset Lock v0.1" not in row_a[3]:
                errors.append("QGEN-SRQ-001A em QG-1 deve referenciar Dataset Lock v0.1")

            row_b = subtrack_map["QGEN-SRQ-001B"]
            if "T2T-HG002 v1.1" not in row_b[1] or "GIAB v5.0q" not in row_b[2]:
                errors.append("QGEN-SRQ-001B em QG-1 deve fixar T2T-HG002 v1.1 + GIAB v5.0q")
            if "GRCh38" in row_b[1] or "v4.2.1" in row_b[2]:
                errors.append("mistura proibida de coordenadas/truth set em QGEN-SRQ-001B (QG-1)")
            if "Fase 2+" not in row_b[3]:
                errors.append("QGEN-SRQ-001B em QG-1 deve declarar diferimento para Fase 2+")

            for sub_id, row in subtrack_map.items():
                if (
                    "mistura de coordenadas" not in row[4].lower()
                    or "FAIL_REFERENCE_ASSEMBLY_MISMATCH" not in row[4]
                ):
                    errors.append(
                        f"{sub_id} em QG-1 deve exigir bloqueio explícito de mistura de coordenadas "
                        "(FAIL_REFERENCE_ASSEMBLY_MISMATCH)"
                    )

    try:
        crit_rows = _extract_marked_table_rows(content, "QG1-VERIFICATION-CRITERIA")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        expected_ids = tuple(f"QG1-T{i:03d}" for i in range(1, 9))
        crit_map = {_strip_ticks(row[0]): row for row in crit_rows if len(row) >= 5}
        if tuple(crit_map.keys()) != expected_ids:
            errors.append(
                f"critérios QG-1 devem cobrir {expected_ids}, encontrado: {tuple(crit_map.keys())}"
            )
        for crit_id, row in crit_map.items():
            status = _strip_ticks(row[4])
            if status != "NOT_RUN":
                errors.append(f"critério {crit_id} deve permanecer em NOT_RUN, obtido: {status}")

    if not re.search(r"(?i)n[ãa]o[- ]duplica[çc][ãa]o[^\n]*genomic_eval", content):
        errors.append("fronteira explícita de não-duplicação com genomic_eval ausente em QG-1")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1:\n - {joined}"
        )


def validate_arkhe_qgen_molecular_simulation_contract(repo_root: Path) -> None:
    """Valida em modo fail-closed o contrato ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1."""
    contract_path = repo_root / MOLECULAR_CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: contrato molecular ausente em {MOLECULAR_CONTRACT_REL_PATH}"
        )

    content = contract_path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato molecular vazio em {MOLECULAR_CONTRACT_REL_PATH}")

    errors: list[str] = []

    for token in (*REQUIRED_MOLECULAR_TOKENS, *REQUIRED_SHARED_STATUS_LOCKS):
        if token not in content:
            errors.append(f"token/trava obrigatório ausente em QG-3/QG-4: {token}")

    for forbidden in FORBIDDEN_PREMATURE_CLAIMS:
        if forbidden in content:
            errors.append(f"alegação prematura proibida detectada em QG-3/QG-4: {forbidden}")

    try:
        mol_rows = _extract_marked_table_rows(content, "MOL-COVERAGE")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        mol_ids = tuple(_strip_ticks(row[0]) for row in mol_rows if len(row) >= 5)
        if mol_ids != REQUIRED_MOL_IDS:
            errors.append(
                f"cobertura MOL deve conter exatamente {REQUIRED_MOL_IDS}, encontrado: {mol_ids}"
            )

    try:
        ai_rows = _extract_marked_table_rows(content, "AI-COVERAGE")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        ai_ids = tuple(_strip_ticks(row[0]) for row in ai_rows if len(row) >= 5)
        if ai_ids != REQUIRED_AI_IDS:
            errors.append(
                f"cobertura AI deve conter exatamente {REQUIRED_AI_IDS}, encontrado: {ai_ids}"
            )
        ai_text = "\n".join(" | ".join(row) for row in ai_rows)
        for ai_anchor in (
            "Model Registry",
            "AI_HYPOTHESIS",
            "QG-I03",
            "QG-I07",
            "QG-I08",
            "QG-I10",
            "INDETERMINATE",
            "AI_INTEGRATION=NOT_AUTHORIZED",
        ):
            if ai_anchor not in ai_text:
                errors.append(f"âncora normativa obrigatória ausente em AI-COVERAGE: {ai_anchor}")

    try:
        ai_mr_rows = _extract_marked_table_rows(content, "AI-MODEL-REGISTRY-RULES")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        ai_mr_ids = tuple(_strip_ticks(row[0]) for row in ai_mr_rows if len(row) >= 4)
        if ai_mr_ids != REQUIRED_AI_MR_IDS:
            errors.append(
                "regras do Model Registry devem conter exatamente "
                f"{REQUIRED_AI_MR_IDS}, encontrado: {ai_mr_ids}"
            )

    try:
        method_rows = _extract_marked_table_rows(content, "METHODS-MATRIX")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        methods = tuple(_strip_ticks(row[0]) for row in method_rows if len(row) >= 5)
        if methods != REQUIRED_METHODS:
            errors.append(
                f"matriz de métodos deve conter exatamente {REQUIRED_METHODS}, encontrado: {methods}"
            )

    _validate_15_field_table(
        content,
        "MOLECULAR-MODEL-FIELDS",
        MOLECULAR_MODEL_MIN_FIELDS,
        "MOLECULAR_MODEL",
        errors,
    )

    try:
        kg_rows = _extract_marked_table_rows(content, "KNOWLEDGE-GRAPH-EDGES")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        observed_edges: dict[tuple[str, str], str] = {}
        for row in kg_rows:
            if len(row) < 6:
                continue
            src = _strip_ticks(row[1])
            dst = _strip_ticks(row[2])
            edge_type = _strip_ticks(row[3])
            observed_edges[(src, dst)] = edge_type
        if observed_edges != CANONICAL_KG_EDGES:
            errors.append(
                "arestas tipadas do Cross-Domain Knowledge Graph divergem do catálogo canônico: "
                f"encontrado={observed_edges}"
            )

    try:
        crit_rows = _extract_marked_table_rows(content, "QG34-VERIFICATION-CRITERIA")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        expected_ids = tuple(f"QG34-T{i:03d}" for i in range(1, 9))
        crit_map = {_strip_ticks(row[0]): row for row in crit_rows if len(row) >= 5}
        if tuple(crit_map.keys()) != expected_ids:
            errors.append(
                f"critérios QG-3/QG-4 devem cobrir {expected_ids}, "
                f"encontrado: {tuple(crit_map.keys())}"
            )
        for crit_id, row in crit_map.items():
            status = _strip_ticks(row[4])
            if status != "NOT_RUN":
                errors.append(f"critério {crit_id} deve permanecer em NOT_RUN, obtido: {status}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1:\n - {joined}"
        )


def validate_contract_record(record_kind: str, payload: Mapping[str, Any]) -> None:
    """Valida em modo fail-closed os 15 campos mínimos de um registro QGEN."""
    schema_map = {
        "GENOMIC_DATASET": GENOMIC_DATASET_MIN_FIELDS,
        "GENOMIC_VARIANT_SET": GENOMIC_VARIANT_SET_MIN_FIELDS,
        "MOLECULAR_MODEL": MOLECULAR_MODEL_MIN_FIELDS,
    }
    if record_kind not in schema_map:
        raise ValueError(f"FAIL_CLOSED: tipo de contrato desconhecido: {record_kind}")

    required_fields = schema_map[record_kind]
    missing_or_empty: list[str] = []
    for field in required_fields:
        if field not in payload:
            missing_or_empty.append(field)
            continue
        value = payload[field]
        if value is None or (isinstance(value, str) and not value.strip()):
            missing_or_empty.append(field)

    if missing_or_empty:
        raise ValueError(
            f"FAIL_CLOSED: {record_kind} com campos mínimos ausentes ou vazios: {missing_or_empty}"
        )

    if record_kind == "MOLECULAR_MODEL":
        scope = str(payload["fragment_scope_declaration"]).upper()
        for forbidden_scope in FORBIDDEN_EXTRAPOLATION_TARGETS:
            if forbidden_scope in scope:
                raise ValueError(
                    "FAIL_CLOSED: extrapolação proibida fragmento -> "
                    f"{forbidden_scope} em MOLECULAR_MODEL"
                )


def validate_knowledge_graph_edge(edge: Mapping[str, Any]) -> None:
    """Valida em modo fail-closed uma aresta do Cross-Domain Knowledge Graph."""
    source_type = str(edge.get("source_type") or "").strip().upper()
    target_type = str(edge.get("target_type") or "").strip().upper()
    edge_type = str(edge.get("edge_type") or "").strip()
    claim_level = str(edge.get("epistemic_claim_level") or "").strip().upper()
    claimed_causality = str(edge.get("claimed_relation") or "").strip().upper()
    has_independent_experiment = bool(edge.get("independent_experimental_evidence", False))

    if not edge_type or edge_type.upper() == "UNTYPED":
        raise ValueError(
            "FAIL_CLOSED: aresta sem tipo (untyped edge) rejeitada no Cross-Domain Knowledge Graph"
        )

    if source_type in {"FRAGMENT", "FRAGMENTO", "MOLECULAR_STRUCTURE", "MOLECULAR_MODEL"} and (
        target_type in FORBIDDEN_EXTRAPOLATION_TARGETS
    ):
        raise ValueError(
            "FAIL_CLOSED: extrapolação proibida fragmento -> "
            f"{target_type} (fragmento ≠ cromossomo/célula/organismo)"
        )

    expected_edge_type = CANONICAL_KG_EDGES.get((source_type, target_type))
    if expected_edge_type is None or edge_type != expected_edge_type:
        raise ValueError(
            "FAIL_CLOSED: transição ou tipo de aresta inválido no Cross-Domain Knowledge Graph: "
            f"({source_type} -> {target_type}, edge_type={edge_type!r})"
        )

    if claimed_causality in {"CAUSAL_BIOLOGICAL", "BIOLOGICAL_CAUSALITY"} and (
        claim_level in {"CORRELATIONAL", "COMPUTATIONAL_ESTIMATE", "OBSERVED"}
        or not has_independent_experiment
        or target_type != "EXPERIMENTAL_EVIDENCE"
    ):
        raise ValueError(
            "FAIL_CLOSED: violação QG-I07 — promoção proibida de correlação para "
            "causalidade biológica sem EXPERIMENTAL_EVIDENCE independente"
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


def _valid_genomic_dataset_record() -> dict[str, Any]:
    return {
        "dataset_id": "urn:arkhe:qgen:ds:001",
        "schema_version": "0.1.0",
        "sample_pseudonym_id": "pseudo-hg002-001",
        "organism_taxon_id": "NCBITaxon:9606",
        "reference_genome_build": "GRCh38",
        "reference_genome_digest": "sha256:" + "a" * 64,
        "data_format": "FASTQ",
        "sequencing_platform": "ILLUMINA",
        "read_layout": "PAIRED_END",
        "coordinate_system": "UNALIGNED",
        "quality_metrics_summary": {"q30_bps": 9400, "gc_bps": 4100},
        "content_digest_sha256": "sha256:" + "b" * 64,
        "provenance_record_uri": "urn:arkhe:provenance:qg1:001",
        "consent_and_privacy_scope": "RESEARCH_PSEUDONYMIZED_NO_PII",
        "created_at_utc": "2026-12-30T10:00:00Z",
    }


def _valid_genomic_variant_set_record() -> dict[str, Any]:
    return {
        "variant_set_id": "urn:arkhe:qgen:vs:001",
        "schema_version": "0.1.0",
        "source_dataset_id": "urn:arkhe:qgen:ds:001",
        "reference_genome_build": "GRCh38",
        "reference_genome_digest": "sha256:" + "a" * 64,
        "serialization_format": "VCF",
        "ga4gh_vrs_version": "VRS v2.0",
        "phenopacket_ref": "urn:ga4gh:phenopacket:pseudo-001",
        "target_regions_bed_digest": "sha256:" + "c" * 64,
        "caller_pipeline_id": "classical-caller-v0.1.0-pinned",
        "caller_parameters_digest": "sha256:" + "d" * 64,
        "normalization_policy": "LEFT_ALIGN_PARSIMONIOUS_V1",
        "giab_benchmark_reference": "GIAB HG002 · BENCHMARKS=NOT_RUN",
        "variant_set_digest_sha256": "sha256:" + "e" * 64,
        "genomic_eval_verdict_ref": "PENDING_GENOMIC_EVAL",
    }


def _valid_molecular_model_record() -> dict[str, Any]:
    return {
        "model_id": "urn:arkhe:qgen:mol:001",
        "schema_version": "0.1.0",
        "fragment_scope_declaration": "FRAGMENT_ONLY:catalytic-pocket-18-atoms",
        "atomic_coordinates_xyz_digest": "sha256:" + "f" * 64,
        "net_charge": 0,
        "spin_multiplicity": 1,
        "basis_set": "cc-pVDZ",
        "method_family": "VQE",
        "active_space_spec": {"active_electrons": 4, "active_orbitals": 4},
        "classical_baseline_ref": "CLASSICAL_BASELINE=NOT_IMPLEMENTED",
        "hybrid_vqe_spec": {"ansatz": "UCCSD", "mapping": "Jordan-Wigner", "shots": 4096},
        "energy_uncertainty_bound": "±1.6 mHa",
        "knowledge_graph_node_ref": "urn:arkhe:kg:molecular_structure:001",
        "experimental_evidence_status": "CORRELATIONAL_ONLY",
        "model_digest_sha256": "sha256:" + "1" * 64,
    }


def _clone_contracts_to_tmp(tmp_path: Path) -> tuple[Path, Path]:
    gen_dst = tmp_path / GENOMICS_CONTRACT_REL_PATH
    mol_dst = tmp_path / MOLECULAR_CONTRACT_REL_PATH
    gen_dst.parent.mkdir(parents=True, exist_ok=True)
    gen_dst.write_text(
        (REPO_ROOT / GENOMICS_CONTRACT_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    mol_dst.write_text(
        (REPO_ROOT / MOLECULAR_CONTRACT_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    return gen_dst, mol_dst


def test_qgen_contracts_fail_closed_consumer() -> None:
    """Teste consumidor principal: valida ambos os contratos QG-1 e QG-3/QG-4 no repositório."""
    validate_arkhe_qgen_genomics_pipeline_contract(REPO_ROOT)
    validate_arkhe_qgen_molecular_simulation_contract(REPO_ROOT)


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


def test_valid_15_field_records_pass() -> None:
    """Registros completos com todos os 15 campos mínimos são aceitos."""
    validate_contract_record("GENOMIC_DATASET", _valid_genomic_dataset_record())
    validate_contract_record("GENOMIC_VARIANT_SET", _valid_genomic_variant_set_record())
    validate_contract_record("MOLECULAR_MODEL", _valid_molecular_model_record())


@pytest.mark.parametrize("missing_field", GENOMIC_DATASET_MIN_FIELDS)
def test_genomic_dataset_rejects_any_missing_min_field(missing_field: str) -> None:
    """Remover qualquer um dos 15 campos mínimos de GENOMIC_DATASET falha fechado."""
    record = _valid_genomic_dataset_record()
    del record[missing_field]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_contract_record("GENOMIC_DATASET", record)


@pytest.mark.parametrize("missing_field", GENOMIC_VARIANT_SET_MIN_FIELDS)
def test_genomic_variant_set_rejects_any_missing_min_field(missing_field: str) -> None:
    """Remover qualquer um dos 15 campos mínimos de GENOMIC_VARIANT_SET falha fechado."""
    record = _valid_genomic_variant_set_record()
    del record[missing_field]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_contract_record("GENOMIC_VARIANT_SET", record)


@pytest.mark.parametrize("missing_field", MOLECULAR_MODEL_MIN_FIELDS)
def test_molecular_model_rejects_any_missing_min_field(missing_field: str) -> None:
    """Remover qualquer um dos 15 campos mínimos de MOLECULAR_MODEL falha fechado."""
    record = _valid_molecular_model_record()
    del record[missing_field]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_contract_record("MOLECULAR_MODEL", record)


def test_knowledge_graph_accepts_canonical_typed_edges() -> None:
    """Todas as 6 arestas tipadas da cadeia canônica são aceitas sob disciplina epistêmica."""
    for (src, dst), edge_type in CANONICAL_KG_EDGES.items():
        validate_knowledge_graph_edge(
            {
                "source_type": src,
                "target_type": dst,
                "edge_type": edge_type,
                "epistemic_claim_level": "CORRELATIONAL",
                "claimed_relation": "ASSOCIATION",
                "independent_experimental_evidence": False,
            }
        )


@pytest.mark.parametrize("bad_edge_type", [None, "", "   ", "UNTYPED"])
def test_knowledge_graph_rejects_untyped_edge(bad_edge_type: str | None) -> None:
    """Arestas sem tipo no Cross-Domain Knowledge Graph devem ser rejeitadas fail-closed."""
    with pytest.raises(ValueError, match="aresta sem tipo"):
        validate_knowledge_graph_edge(
            {
                "source_type": "GENOMIC_VARIANT",
                "target_type": "GENE",
                "edge_type": bad_edge_type,
                "epistemic_claim_level": "OBSERVED",
            }
        )


def test_knowledge_graph_rejects_correlation_promoted_to_biological_causality() -> None:
    """Promoção de correlação para causalidade biológica viola QG-I07 e falha fechado."""
    with pytest.raises(ValueError, match="QG-I07"):
        validate_knowledge_graph_edge(
            {
                "source_type": "MOLECULAR_STRUCTURE",
                "target_type": "INTERACTION",
                "edge_type": "PARTICIPATES_IN_INTERACTION",
                "epistemic_claim_level": "CORRELATIONAL",
                "claimed_relation": "CAUSAL_BIOLOGICAL",
                "independent_experimental_evidence": False,
            }
        )


@pytest.mark.parametrize("forbidden_target", ["CHROMOSOME", "CELL", "ORGANISM", "ORGANISMO"])
def test_rejects_fragment_to_organism_extrapolation(forbidden_target: str) -> None:
    """Extrapolação fragmento -> cromossomo/célula/organismo deve falhar em modo fail-closed."""
    with pytest.raises(ValueError, match="extrapolação proibida"):
        validate_knowledge_graph_edge(
            {
                "source_type": "MOLECULAR_STRUCTURE",
                "target_type": forbidden_target,
                "edge_type": "PARTICIPATES_IN_INTERACTION",
                "epistemic_claim_level": "COMPUTATIONAL_ESTIMATE",
            }
        )

    bad_model = _valid_molecular_model_record()
    bad_model["fragment_scope_declaration"] = f"FULL_{forbidden_target}_PREDICTION"
    with pytest.raises(ValueError, match="extrapolação proibida"):
        validate_contract_record("MOLECULAR_MODEL", bad_model)


@pytest.mark.parametrize(
    "status_lock",
    [
        "CLASSICAL_BASELINE=NOT_IMPLEMENTED",
        "MOLECULAR_SIMULATION=NOT_AUTHORIZED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
    ],
)
def test_tampering_status_locks_fails_closed_in_both_contracts(
    tmp_path: Path,
    status_lock: str,
) -> None:
    """Remoção de qualquer trava obrigatória de status falha imediatamente nos dois contratos."""
    gen_copy, mol_copy = _clone_contracts_to_tmp(tmp_path)

    gen_orig = gen_copy.read_text(encoding="utf-8")
    gen_copy.write_text(gen_orig.replace(status_lock, "REMOVED_LOCK"), encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_arkhe_qgen_genomics_pipeline_contract(tmp_path)

    mol_orig = mol_copy.read_text(encoding="utf-8")
    mol_copy.write_text(mol_orig.replace(status_lock, "REMOVED_LOCK"), encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_arkhe_qgen_molecular_simulation_contract(tmp_path)


@pytest.mark.parametrize("forbidden_claim", FORBIDDEN_PREMATURE_CLAIMS)
def test_premature_claim_injection_fails_closed(
    tmp_path: Path,
    forbidden_claim: str,
) -> None:
    """Injeção de alegação prematura de autorização ou implementação falha em modo fail-closed."""
    gen_copy, mol_copy = _clone_contracts_to_tmp(tmp_path)

    gen_copy.write_text(
        f"{gen_copy.read_text(encoding='utf-8')}\n{forbidden_claim}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="alegação prematura proibida"):
        validate_arkhe_qgen_genomics_pipeline_contract(tmp_path)

    mol_copy.write_text(
        f"{mol_copy.read_text(encoding='utf-8')}\n{forbidden_claim}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="alegação prematura proibida"):
        validate_arkhe_qgen_molecular_simulation_contract(tmp_path)


def test_missing_contracts_fail_closed(tmp_path: Path) -> None:
    """Ausência dos arquivos normativos em docs/contracts/ falha fechado."""
    with pytest.raises(ValueError, match="contrato genômico ausente"):
        validate_arkhe_qgen_genomics_pipeline_contract(tmp_path)
    with pytest.raises(ValueError, match="contrato molecular ausente"):
        validate_arkhe_qgen_molecular_simulation_contract(tmp_path)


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


def test_qg1_srq001_subtracks_isolation_fail_closed(tmp_path: Path) -> None:
    """Remoção ou mistura de coordenadas entre SRQ-001A e SRQ-001B em QG-1 falha fechado."""
    gen_dst, _ = _clone_contracts_to_tmp(tmp_path)
    original = gen_dst.read_text(encoding="utf-8")

    for target, replacement in (
        ("<!-- BEGIN: QG1-SRQ001-SUBTRACKS -->", ""),
        ("| `QGEN-SRQ-001A` |", "| `QGEN-SRQ-001X` |"),
        ("| `QGEN-SRQ-001B` |", "| `QGEN-SRQ-001Y` |"),
        ("`GIAB v4.2.1` (`GIAB_V4.2.1`, `LEGACY_COMPATIBILITY_TRACK`)", "`GIAB v5.0q`"),
        ("FAIL_REFERENCE_ASSEMBLY_MISMATCH", "ALLOW_MIXED_COORDS"),
    ):
        gen_dst.write_text(original.replace(target, replacement), encoding="utf-8")
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_arkhe_qgen_genomics_pipeline_contract(tmp_path)


def validate_srq_section_2_3_ai_consolidation(repo_root: Path) -> None:
    """Valida em modo fail-closed o ponteiro da Seção 2.3 de SRQ-v0.1 para QG-3/QG-4 (AI-01..08)."""
    srq_path = repo_root / SRQ_CONTRACT_REL_PATH
    if not srq_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato SRQ-v0.1 ausente em {SRQ_CONTRACT_REL_PATH}")

    content = srq_path.read_text(encoding="utf-8")
    sec_start = content.find("### 2.3 Os 8 Contratos da Família `ARKHE-QGEN`")
    sec_end = content.find("### 2.4 ", sec_start if sec_start != -1 else 0)
    if sec_start == -1 or sec_end == -1 or sec_end <= sec_start:
        raise ValueError("FAIL_CLOSED: Seção 2.3 ausente ou mal delimitada em SRQ-v0.1")

    sec_2_3 = content[sec_start:sec_end]
    required_pointers = (
        "ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1",
        "docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md",
        "Seção 5.5",
        "AI-01..08",
        "Model Registry",
    )
    missing = [token for token in required_pointers if token not in sec_2_3]
    if missing:
        raise ValueError(
            f"FAIL_CLOSED: Seção 2.3 de SRQ-v0.1 sem ponteiros consolidados para QG-4/AI-01..08: "
            f"{missing}"
        )


def test_qg4_ai_coverage_and_srq_section_2_3_fail_closed(tmp_path: Path) -> None:
    """Valida cobertura consolidada AI-01..08 em QG-3/QG-4 e ponteiro da Seção 2.3 de SRQ-v0.1."""
    validate_arkhe_qgen_molecular_simulation_contract(REPO_ROOT)
    validate_srq_section_2_3_ai_consolidation(REPO_ROOT)

    # Negativos: remoção de qualquer AI-01..08, marcador ou regra Model Registry deve falhar fechado
    _, mol_copy = _clone_contracts_to_tmp(tmp_path)
    original_mol = mol_copy.read_text(encoding="utf-8")

    for target, replacement in (
        ("<!-- BEGIN: AI-COVERAGE -->", ""),
        ("| `AI-01` |", "| `AI-99` |"),
        ("| `AI-08` |", "| `AI-98` |"),
        ("<!-- BEGIN: AI-MODEL-REGISTRY-RULES -->", ""),
        ("| `AI-MR-04` |", "| `AI-MR-99` |"),
        ("AI_INTEGRATION=NOT_AUTHORIZED", "AI_INTEGRATION=AUTHORIZED"),
    ):
        mol_copy.write_text(original_mol.replace(target, replacement), encoding="utf-8")
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_arkhe_qgen_molecular_simulation_contract(tmp_path)

    # Negativo: remoção do ponteiro na Seção 2.3 de SRQ-v0.1 deve falhar fechado
    srq_dst = tmp_path / SRQ_CONTRACT_REL_PATH
    srq_dst.parent.mkdir(parents=True, exist_ok=True)
    original_srq = (REPO_ROOT / SRQ_CONTRACT_REL_PATH).read_text(encoding="utf-8")
    srq_dst.write_text(
        original_srq.replace("Seção 5.5 — Cobertura `AI-01..08`", "Seção removida"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_srq_section_2_3_ai_consolidation(tmp_path)


INTEROP_OBJECTS_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-QGEN-INTEROP-OBJECTS-001.schema.json")
EXPECTED_INTEROP_SCHEMA_DRAFT = EXPECTED_JSON_SCHEMA_DRAFT
EXPECTED_INTEROP_SCHEMA_ID = (
    "https://arkhe.computer/schemas/qgen/v1/ARKHE-QGEN-INTEROP-OBJECTS-001.schema.json"
)
EXPECTED_INTEROP_OBJECT_TYPES: tuple[str, ...] = (
    "GENOMIC_DATASET",
    "GENOMIC_VARIANT_SET",
    "MOLECULAR_MODEL",
    "QUANTUM_JOB_REQUEST",
    "QUANTUM_JOB_RESULT",
)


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
    def _check_strict_rfc3339(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not value.endswith("Z"):
            raise ValueError("timestamp UTC deve terminar com 'Z'")
        datetime.fromisoformat(value[:-1] + "+00:00")
        return True

    return Draft202012Validator(schema, format_checker=checker)


def _load_interop_objects_schema(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    schema_path = repo_root / INTEROP_OBJECTS_SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise FileNotFoundError(
            f"FAIL_CLOSED: schema unificado ausente: {INTEROP_OBJECTS_SCHEMA_REL_PATH.as_posix()}"
        )
    raw = schema_path.read_text(encoding="utf-8")
    _check_no_pt_pt_or_fabricated_hashes(raw, "ARKHE-QGEN-INTEROP-OBJECTS-001.schema.json")
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("FAIL_CLOSED: schema JSON unificado deve ser um objeto")
    return parsed


def _build_interop_objects_validator(schema: dict[str, Any]) -> Any:
    """Instancia Draft202012Validator com FormatChecker RFC 3339 estrito (fail-closed)."""
    return _build_draft202012_validator(schema)


def validate_qgen_json_schema_contract(
    repo_root: Path,
    schema_rel_path: Path,
    *,
    expected_contract_id: str,
    expected_gate: str,
    expected_required_fields: tuple[str, ...],
    expected_prohibitions: Mapping[str, str],
    sample_payload: Mapping[str, Any],
) -> Any:
    """Valida um schema JSON Draft 2020-12 QGEN no disco em modo estritamente fail-closed."""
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

    contract = schema.get("x-arkhe-contract", {})
    if contract.get("contract_id") != expected_contract_id:
        errors.append("x-arkhe-contract.contract_id divergente")
    if contract.get("gate") != expected_gate:
        errors.append(f"x-arkhe-contract.gate deve ser {expected_gate}")

    prohibitions = contract.get("prohibitions", {})
    for lock_key, lock_val in expected_prohibitions.items():
        if prohibitions.get(lock_key) != lock_val:
            errors.append(f"trava obrigatória {lock_key}={lock_val} ausente ou adulterada")

    validator = _build_draft202012_validator(schema)
    payload_errors = list(validator.iter_errors(dict(sample_payload)))
    if payload_errors:
        errors.append(f"payload positivo válido rejeitado pelo schema: {payload_errors[0].message}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de {expected_contract_id}:\n - {joined}")
    return validator


def _assert_schema_rejects(validator: Any, payload: Mapping[str, Any], label: str) -> None:
    """Falha fechado (inclusive sob python -O) se payload inválido for aceito pelo schema."""
    if not list(validator.iter_errors(dict(payload))):
        pytest.fail(f"FAIL_CLOSED: payload inválido '{label}' foi aceito pelo schema")


def test_qg1_json_schemas_valid_draft202012_fail_closed() -> None:
    """Valida schemas Draft 2020-12 de GENOMIC_DATASET e GENOMIC_VARIANT_SET no disco."""
    qg1_locks = {
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "HUMAN_GENOMIC_DATA": "NOT_AUTHORIZED",
        "CLINICAL_DIAGNOSTIC_USE": "PROHIBITED",
        "WETLAB_AUTONOMOUS_EXECUTION": "PROHIBITED",
        "FREEZE": "NOT_AUTHORIZED",
    }
    ds_validator = validate_qgen_json_schema_contract(
        REPO_ROOT,
        GENOMIC_DATASET_SCHEMA_REL_PATH,
        expected_contract_id="ARKHE-QGEN-GENOMIC-DATASET-001",
        expected_gate="QG-1",
        expected_required_fields=GENOMIC_DATASET_MIN_FIELDS,
        expected_prohibitions=qg1_locks,
        sample_payload=_valid_genomic_dataset_record(),
    )
    vs_validator = validate_qgen_json_schema_contract(
        REPO_ROOT,
        GENOMIC_VARIANT_SET_SCHEMA_REL_PATH,
        expected_contract_id="ARKHE-QGEN-GENOMIC-VARIANT-SET-001",
        expected_gate="QG-1",
        expected_required_fields=GENOMIC_VARIANT_SET_MIN_FIELDS,
        expected_prohibitions=qg1_locks,
        sample_payload=_valid_genomic_variant_set_record(),
    )

    extra_ds = _valid_genomic_dataset_record()
    extra_ds["unexpected_field"] = "forbidden"
    _assert_schema_rejects(ds_validator, extra_ds, "genomic_dataset_extra_field")

    float_qc_ds = _valid_genomic_dataset_record()
    float_qc_ds["quality_metrics_summary"] = {"q30_bps": 94.5}
    _assert_schema_rejects(ds_validator, float_qc_ds, "genomic_dataset_float_qc")

    bad_date_ds = _valid_genomic_dataset_record()
    bad_date_ds["created_at_utc"] = "2026-02-30T10:00:00Z"
    _assert_schema_rejects(ds_validator, bad_date_ds, "genomic_dataset_invalid_date")

    extra_vs = _valid_genomic_variant_set_record()
    extra_vs["unexpected_field"] = "forbidden"
    _assert_schema_rejects(vs_validator, extra_vs, "genomic_variant_set_extra_field")

    bad_vrs = _valid_genomic_variant_set_record()
    bad_vrs["ga4gh_vrs_version"] = "VRS v1.3"
    _assert_schema_rejects(vs_validator, bad_vrs, "genomic_variant_set_bad_vrs")

    floating_caller = _valid_genomic_variant_set_record()
    floating_caller["caller_pipeline_id"] = "classical-caller:latest"
    _assert_schema_rejects(vs_validator, floating_caller, "genomic_variant_set_latest_tag")


def test_qg1_json_schemas_fail_closed_when_removed_or_weakened(tmp_path: Path) -> None:
    """Remoção dos arquivos de schema QG-1 ou enfraquecimento de travas falha fechado."""
    qg1_locks = {
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "HUMAN_GENOMIC_DATA": "NOT_AUTHORIZED",
    }
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        validate_qgen_json_schema_contract(
            tmp_path,
            GENOMIC_DATASET_SCHEMA_REL_PATH,
            expected_contract_id="ARKHE-QGEN-GENOMIC-DATASET-001",
            expected_gate="QG-1",
            expected_required_fields=GENOMIC_DATASET_MIN_FIELDS,
            expected_prohibitions=qg1_locks,
            sample_payload=_valid_genomic_dataset_record(),
        )
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        validate_qgen_json_schema_contract(
            tmp_path,
            GENOMIC_VARIANT_SET_SCHEMA_REL_PATH,
            expected_contract_id="ARKHE-QGEN-GENOMIC-VARIANT-SET-001",
            expected_gate="QG-1",
            expected_required_fields=GENOMIC_VARIANT_SET_MIN_FIELDS,
            expected_prohibitions=qg1_locks,
            sample_payload=_valid_genomic_variant_set_record(),
        )

    weakened = tmp_path / GENOMIC_DATASET_SCHEMA_REL_PATH
    weakened.parent.mkdir(parents=True, exist_ok=True)
    schema = json.loads((REPO_ROOT / GENOMIC_DATASET_SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    schema["x-arkhe-contract"]["prohibitions"]["HUMAN_GENOMIC_DATA"] = "AUTHORIZED"
    weakened.write_text(json.dumps(schema, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="HUMAN_GENOMIC_DATA=NOT_AUTHORIZED"):
        validate_qgen_json_schema_contract(
            tmp_path,
            GENOMIC_DATASET_SCHEMA_REL_PATH,
            expected_contract_id="ARKHE-QGEN-GENOMIC-DATASET-001",
            expected_gate="QG-1",
            expected_required_fields=GENOMIC_DATASET_MIN_FIELDS,
            expected_prohibitions=qg1_locks,
            sample_payload=_valid_genomic_dataset_record(),
        )


def test_qg1_json_schemas_fail_closed_when_jsonschema_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ausência da dependência jsonschema falha fechado (sem pular silenciosamente)."""
    monkeypatch.setitem(sys.modules, "jsonschema", None)
    with pytest.raises(ValueError, match="FAIL_CLOSED: dependência obrigatória jsonschema"):
        _build_draft202012_validator({"type": "object"})


def test_qg3_molecular_model_json_schema_valid_draft202012_fail_closed() -> None:
    """Valida schema Draft 2020-12 de MOLECULAR_MODEL no disco em modo fail-closed."""
    qg3_locks = {
        "PHYSICAL_SYNTHESIS_EXECUTION": "PROHIBITED",
        "MOLECULAR_SIMULATION": "NOT_AUTHORIZED",
        "CLASSICAL_BASELINE": "NOT_IMPLEMENTED",
        "QUANTUM_ADVANTAGE_CLAIM": "PROHIBITED",
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
    }
    mol_validator = validate_qgen_json_schema_contract(
        REPO_ROOT,
        MOLECULAR_MODEL_SCHEMA_REL_PATH,
        expected_contract_id="ARKHE-QGEN-MOLECULAR-MODEL-001",
        expected_gate="QG-3",
        expected_required_fields=MOLECULAR_MODEL_MIN_FIELDS,
        expected_prohibitions=qg3_locks,
        sample_payload=_valid_molecular_model_record(),
    )

    extra_mol = _valid_molecular_model_record()
    extra_mol["unexpected_field"] = "forbidden"
    _assert_schema_rejects(mol_validator, extra_mol, "molecular_model_extra_field")

    for forbidden_target in ("CHROMOSOME", "CELL", "ORGANISM", "CROMOSSOMO", "ORGANISMO"):
        extrapolated = _valid_molecular_model_record()
        extrapolated["fragment_scope_declaration"] = f"FRAGMENT_ONLY:{forbidden_target}_SCALE"
        _assert_schema_rejects(
            mol_validator,
            extrapolated,
            f"molecular_model_extrapolation_{forbidden_target.lower()}",
        )

    vqe_missing_spec = _valid_molecular_model_record()
    vqe_missing_spec["hybrid_vqe_spec"] = "NOT_APPLICABLE"
    _assert_schema_rejects(mol_validator, vqe_missing_spec, "molecular_model_vqe_not_applicable")

    bad_spin = _valid_molecular_model_record()
    bad_spin["spin_multiplicity"] = 0
    _assert_schema_rejects(mol_validator, bad_spin, "molecular_model_invalid_spin")


def test_qg3_molecular_model_json_schema_fails_closed_when_removed_or_weakened(
    tmp_path: Path,
) -> None:
    """Remoção do schema MOLECULAR_MODEL ou enfraquecimento de travas falha fechado."""
    qg3_locks = {
        "PHYSICAL_SYNTHESIS_EXECUTION": "PROHIBITED",
        "IMPLEMENTATION": "NOT_AUTHORIZED",
    }
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        validate_qgen_json_schema_contract(
            tmp_path,
            MOLECULAR_MODEL_SCHEMA_REL_PATH,
            expected_contract_id="ARKHE-QGEN-MOLECULAR-MODEL-001",
            expected_gate="QG-3",
            expected_required_fields=MOLECULAR_MODEL_MIN_FIELDS,
            expected_prohibitions=qg3_locks,
            sample_payload=_valid_molecular_model_record(),
        )

    weakened = tmp_path / MOLECULAR_MODEL_SCHEMA_REL_PATH
    weakened.parent.mkdir(parents=True, exist_ok=True)
    schema = json.loads((REPO_ROOT / MOLECULAR_MODEL_SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    schema["x-arkhe-contract"]["prohibitions"]["PHYSICAL_SYNTHESIS_EXECUTION"] = "ALLOWED"
    weakened.write_text(json.dumps(schema, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="PHYSICAL_SYNTHESIS_EXECUTION=PROHIBITED"):
        validate_qgen_json_schema_contract(
            tmp_path,
            MOLECULAR_MODEL_SCHEMA_REL_PATH,
            expected_contract_id="ARKHE-QGEN-MOLECULAR-MODEL-001",
            expected_gate="QG-3",
            expected_required_fields=MOLECULAR_MODEL_MIN_FIELDS,
            expected_prohibitions=qg3_locks,
            sample_payload=_valid_molecular_model_record(),
        )


def test_interop_objects_schema_draft2020_12_closed_defs_and_discriminator() -> None:
    """Valida $schema, $id, $defs fechados e discriminador object_type do schema unificado."""
    schema = _load_interop_objects_schema()
    assert schema.get("$schema") == EXPECTED_INTEROP_SCHEMA_DRAFT
    assert schema.get("$id") == EXPECTED_INTEROP_SCHEMA_ID

    closed_errors: list[str] = []
    _check_closed_objects(schema, "$", closed_errors)
    assert not closed_errors, f"FAIL_CLOSED: objetos abertos detectados: {closed_errors}"

    defs = schema.get("$defs", {})
    for obj_type in EXPECTED_INTEROP_OBJECT_TYPES:
        assert obj_type in defs, f"FAIL_CLOSED: $defs.{obj_type} ausente"
        obj_def = defs[obj_type]
        assert obj_def.get("type") == "object"
        assert obj_def.get("additionalProperties") is False
        assert obj_def.get("properties", {}).get("object_type", {}).get("const") == obj_type
        assert "object_type" in obj_def.get("required", [])

    one_of_refs = tuple(branch.get("$ref") for branch in schema.get("oneOf", []))
    assert one_of_refs == tuple(f"#/$defs/{t}" for t in EXPECTED_INTEROP_OBJECT_TYPES)

    assert set(GENOMIC_DATASET_MIN_FIELDS).issubset(set(defs["GENOMIC_DATASET"]["required"]))
    assert set(GENOMIC_VARIANT_SET_MIN_FIELDS).issubset(
        set(defs["GENOMIC_VARIANT_SET"]["required"])
    )
    assert set(MOLECULAR_MODEL_MIN_FIELDS).issubset(set(defs["MOLECULAR_MODEL"]["required"]))

    _build_interop_objects_validator(schema)


def test_interop_objects_schema_accepts_valid_genomics_and_molecular_records() -> None:
    """Payloads canônicos válidos de QG-1 e QG-3 com object_type passam no schema unificado."""
    validator = _build_interop_objects_validator(_load_interop_objects_schema())

    ds = {"object_type": "GENOMIC_DATASET", **_valid_genomic_dataset_record()}
    vs = {"object_type": "GENOMIC_VARIANT_SET", **_valid_genomic_variant_set_record()}
    mol_vqe = {"object_type": "MOLECULAR_MODEL", **_valid_molecular_model_record()}
    mol_dft = {
        "object_type": "MOLECULAR_MODEL",
        **_valid_molecular_model_record(),
        "method_family": "DFT",
        "active_space_spec": "FULL_SPACE",
        "hybrid_vqe_spec": "NOT_APPLICABLE",
    }

    for payload in (ds, vs, mol_vqe, mol_dft):
        errors = list(validator.iter_errors(payload))
        assert not errors, (
            f"FAIL_CLOSED: payload válido {payload['object_type']} rejeitado: {errors}"
        )


def test_interop_objects_schema_rejects_missing_or_unknown_object_type_and_extra_fields() -> None:
    """Omissão/alteração do discriminador object_type e campos extras falham fechado."""
    validator = _build_interop_objects_validator(_load_interop_objects_schema())

    no_discriminator = _valid_genomic_dataset_record()
    _assert_schema_rejects(validator, no_discriminator, "interop_missing_object_type")

    unknown_discriminator = {"object_type": "UNKNOWN_OBJECT", **_valid_genomic_dataset_record()}
    _assert_schema_rejects(validator, unknown_discriminator, "interop_unknown_object_type")

    for obj_type, factory in (
        ("GENOMIC_DATASET", _valid_genomic_dataset_record),
        ("GENOMIC_VARIANT_SET", _valid_genomic_variant_set_record),
        ("MOLECULAR_MODEL", _valid_molecular_model_record),
    ):
        with_extra = {"object_type": obj_type, **factory(), "unexpected_extra_field": "forged"}
        _assert_schema_rejects(validator, with_extra, f"interop_{obj_type.lower()}_extra_field")


@pytest.mark.parametrize("missing_field", GENOMIC_DATASET_MIN_FIELDS)
def test_interop_objects_schema_genomic_dataset_rejects_missing_min_field(
    missing_field: str,
) -> None:
    """Remover qualquer um dos 15 campos mínimos de GENOMIC_DATASET falha no schema."""
    validator = _build_interop_objects_validator(_load_interop_objects_schema())
    payload = {"object_type": "GENOMIC_DATASET", **_valid_genomic_dataset_record()}
    del payload[missing_field]
    _assert_schema_rejects(validator, payload, f"interop_genomic_dataset_missing_{missing_field}")


@pytest.mark.parametrize("missing_field", GENOMIC_VARIANT_SET_MIN_FIELDS)
def test_interop_objects_schema_genomic_variant_set_rejects_missing_min_field(
    missing_field: str,
) -> None:
    """Remover qualquer um dos 15 campos mínimos de GENOMIC_VARIANT_SET falha no schema."""
    validator = _build_interop_objects_validator(_load_interop_objects_schema())
    payload = {"object_type": "GENOMIC_VARIANT_SET", **_valid_genomic_variant_set_record()}
    del payload[missing_field]
    _assert_schema_rejects(
        validator, payload, f"interop_genomic_variant_set_missing_{missing_field}"
    )


@pytest.mark.parametrize("missing_field", MOLECULAR_MODEL_MIN_FIELDS)
def test_interop_objects_schema_molecular_model_rejects_missing_min_field(
    missing_field: str,
) -> None:
    """Remover qualquer um dos 15 campos mínimos de MOLECULAR_MODEL falha no schema."""
    validator = _build_interop_objects_validator(_load_interop_objects_schema())
    payload = {"object_type": "MOLECULAR_MODEL", **_valid_molecular_model_record()}
    del payload[missing_field]
    _assert_schema_rejects(validator, payload, f"interop_molecular_model_missing_{missing_field}")


def test_interop_objects_schema_enforces_domain_invariants_qg1_and_qg3() -> None:
    """Schema rejeita floats brutos em QC, datas impossíveis, tag latest, mistura SRQ e extrapolação."""
    validator = _build_interop_objects_validator(_load_interop_objects_schema())

    float_qc = {"object_type": "GENOMIC_DATASET", **_valid_genomic_dataset_record()}
    float_qc["quality_metrics_summary"]["q30_bps"] = 94.5
    _assert_schema_rejects(validator, float_qc, "interop_genomic_dataset_float_qc")

    bad_calendar = {"object_type": "GENOMIC_DATASET", **_valid_genomic_dataset_record()}
    bad_calendar["created_at_utc"] = "2026-02-31T10:00:00Z"
    _assert_schema_rejects(validator, bad_calendar, "interop_genomic_dataset_bad_calendar")

    floating_latest = {"object_type": "GENOMIC_VARIANT_SET", **_valid_genomic_variant_set_record()}
    floating_latest["caller_pipeline_id"] = "deepvariant:latest"
    _assert_schema_rejects(validator, floating_latest, "interop_genomic_variant_set_latest")

    mixed_subtrack = {"object_type": "GENOMIC_VARIANT_SET", **_valid_genomic_variant_set_record()}
    mixed_subtrack["reference_genome_build"] = "GRCh38"
    mixed_subtrack["giab_benchmark_reference"] = "GIAB HG002 v5.0q · BENCHMARKS=NOT_RUN"
    _assert_schema_rejects(validator, mixed_subtrack, "interop_genomic_variant_set_mixed_subtrack")

    extrapolated = {"object_type": "MOLECULAR_MODEL", **_valid_molecular_model_record()}
    extrapolated["fragment_scope_declaration"] = "FRAGMENT_ONLY:FULL_ORGANISM_MODEL"
    _assert_schema_rejects(validator, extrapolated, "interop_molecular_model_extrapolated")

    vqe_missing_spec = {"object_type": "MOLECULAR_MODEL", **_valid_molecular_model_record()}
    vqe_missing_spec["hybrid_vqe_spec"] = "NOT_APPLICABLE"
    _assert_schema_rejects(validator, vqe_missing_spec, "interop_molecular_model_vqe_missing_spec")
