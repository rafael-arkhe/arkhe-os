"""Suíte consumidora fail-closed para os contratos ARKHE-QGEN (QG-1 e QG-3/QG-4).

Valida mecanicamente:
- `docs/contracts/ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1.md` (`QG-1`),
- `docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md` (`QG-3`/`QG-4`),

falhando imediatamente em modo *fail-closed* diante de ausência, vacuidade,
adulteração de cobertura (`GEN-01..08`, `MOL-01..08`), remoção de qualquer um dos
15 campos mínimos de `GENOMIC_DATASET`, `GENOMIC_VARIANT_SET` ou `MOLECULAR_MODEL`,
quebra da fronteira de não-duplicação com `genomic_eval` (`arkhe-chain`) / `GEN-I2`,
arestas sem tipo no *Cross-Domain Knowledge Graph*, promoção de correlação para
causalidade biológica (`QG-I07`), extrapolação fragmento -> cromossomo/célula/organismo
ou remoção/inversão das travas `CLASSICAL_BASELINE=NOT_IMPLEMENTED`,
`MOLECULAR_SIMULATION=NOT_AUTHORIZED` e `IMPLEMENTATION=NOT_AUTHORIZED`.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
GENOMICS_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1.md")
MOLECULAR_CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md"
)

REQUIRED_GEN_IDS: tuple[str, ...] = tuple(f"GEN-{i:02d}" for i in range(1, 9))
REQUIRED_MOL_IDS: tuple[str, ...] = tuple(f"MOL-{i:02d}" for i in range(1, 9))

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
    "IMPLEMENTATION=AUTHORIZED",
    "QUANTUM_ADVANTAGE=ESTABLISHED",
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
    "QUANTUM_ADVANTAGE=NOT_ESTABLISHED",
    "rafael-arkhe/arkhe-chain/cognition/arkhe-cognition-sdk/src/genomic_eval.rs",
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
