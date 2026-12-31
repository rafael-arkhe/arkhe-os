"""Suíte consumidora fail-closed para ARKHE-ANDROID17-P1-VERIFIER-AND-BOOT-ATTESTATION-CONTRACT-v0.1.

Valida mecanicamente o contrato pré-implementação de `AND-B10` (Verificador
Independente `P1` e handoff `AACA`) e `AND-B12` (Protocolo de Atestação e
Limites de `ro.boot.*`) em modo estritamente read-only contra:
- `docs/contracts/AOS-BOOT-001.schema.json`
- `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`

Inclui testes anti-mutação fail-closed que comprovam que qualquer remoção de
axioma epistêmico (`SELF_EVALUATION != INDEPENDENT_VALIDATION`,
`OBSERVED_STATE != VERIFIED_STATE`), trava obrigatória, classificação
observacional de `ro.boot.*`, paridade com `AOS-BOOT-001.schema.json` ou
injeção de claim prematuro/hardware específico falha imediatamente.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-P1-VERIFIER-AND-BOOT-ATTESTATION-CONTRACT-v0.1.md"
)
BOOT_SCHEMA_REL_PATH = Path("docs/contracts/AOS-BOOT-001.schema.json")
REGISTRY_REL_PATH = Path("docs/contracts/android17-id-registry-and-reconciliation-v0.1.json")

REQUIRED_METADATA_TOKENS: tuple[str, ...] = (
    "ARKHE-ANDROID17-P1-VERIFIER-AND-BOOT-ATTESTATION-CONTRACT-v0.1",
    "SPECIFIED_DRAFT",
    "rafael-arkhe/arkhe-os",
    "atgpc2aVieE",
    "AND-B10",
    "AND-B12",
    "AND-TR-B09",
    "AND-TR-B10",
    "A17-B08",
    "u9d5cRrs1Gw",
    "AACA",
    "docs/contracts/AOS-BOOT-001.schema.json",
    "docs/contracts/android17-id-registry-and-reconciliation-v0.1.json",
)

REQUIRED_EPISTEMIC_AXIOMS: tuple[str, ...] = (
    "SELF_EVALUATION != INDEPENDENT_VALIDATION",
    "OBSERVED_STATE != VERIFIED_STATE",
    "COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY",
    "AGI/ASI-GRADE_REQUIREMENTS != AGI/ASI_DEMONSTRATION",
)

REQUIRED_MANDATORY_LOCKS: tuple[str, ...] = (
    "DEVICE_TARGET_NOT_SELECTED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "GKI_MODIFICATION_NOT_AUTHORIZED",
    "BOOT_INTEGRATION_NOT_AUTHORIZED",
    "OTA_MODIFICATION_NOT_AUTHORIZED",
    "AIDL_COMPILATION_NOT_RUN",
    "SECURITY_TESTS_NOT_RUN",
    "HOMOLOGATION_NOT_ESTABLISHED",
    "FREEZE_NOT_AUTHORIZED",
    "AGI/ASI_VALIDATION = NOT_ESTABLISHED",
)

REQUIRED_CORE_TOKENS: tuple[str, ...] = (
    "producer_principal != verifier_principal",
    "producer_uid != verifier_uid",
    "producer_signing_key != verifier_trust_root",
    "allow_self_evaluation_verdict = false",
    "unscoped_verified_policy = FORB",
    "AOS-CBOR-C14N-1",
    "AOS-JSON-C14N-1",
    "COSE_Sign1",
    "EdDSA",
    "ML-DSA-65",
    "COLLECTED -> SEALED -> ATTESTATION_BOUND -> INDEPENDENTLY_CHECKED -> VERIFIED_WITHIN_SCOPE",
    "VERIFIED_WITHIN_SCOPE",
    "REJECTED_TAMPERED",
    "REJECTED_SELF_ATTESTED",
    "INDETERMINATE_EVIDENCE_GAP",
    "HOLD_VERIFIER_UNAVAILABLE",
    "KeyMint",
    "RootOfTrust",
    "attestation_challenge",
    "storage_encryption.proves_boot_integrity = false",
    "AND-I07",
)

REQUIRED_RO_BOOT_PROPERTIES: tuple[str, ...] = (
    "ro.boot.verifiedbootstate",
    "ro.boot.flash.locked",
    "ro.boot.vbmeta.device_state",
    "ro.boot.vbmeta.digest",
    "ro.boot.slot_suffix",
    "ro.boot.veritymode",
)

FORBIDDEN_PREMATURE_CLAIMS: tuple[str, ...] = (
    "IMPLEMENTATION_AUTHORIZED",
    "DEVICE_TARGET_SELECTED",
    "GKI_MODIFICATION_AUTHORIZED",
    "BOOT_INTEGRATION_AUTHORIZED",
    "OTA_MODIFICATION_AUTHORIZED",
    "AIDL_COMPILATION_PASSED",
    "SECURITY_TESTS_PASSED",
    "HOMOLOGATION_ESTABLISHED",
    "FREEZE_AUTHORIZED",
    "REQUIRE_HUMAN_APPROVAL",
)

FORBIDDEN_INVARIANT_VIOLATIONS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "allow_self_evaluation_verdict = true",
        re.compile(r"allow_self_evaluation_verdict\s*=\s*true", re.IGNORECASE),
    ),
    (
        "proves_boot_integrity = true",
        re.compile(r"proves_boot_integrity\s*=\s*true", re.IGNORECASE),
    ),
)

FORBIDDEN_HARDWARE_TOKENS: tuple[str, ...] = (
    "pixel",
    "tensor",
    "snapdragon",
    "mediatek",
    "dimensity",
    "exynos",
    "kirin",
    "qualcomm",
    "samsung",
    "xiaomi",
    "oneplus",
    "motorola",
    "cuttlefish_selected",
)

FORBIDDEN_PT_PT_TOKENS: tuple[str, ...] = (
    "ficheiro",
    "ficheiros",
    "registo",
    "registos",
    "artefacto",
    "artefactos",
    "controlo",
    "controlos",
    "utilizador",
    "utilizadores",
)

LOCKS_BEGIN = "<!-- BEGIN: MANDATORY-LOCKS-TABLE -->"
LOCKS_END = "<!-- END: MANDATORY-LOCKS-TABLE -->"
INVARIANTS_BEGIN = "<!-- BEGIN: INVARIANTS-TABLE -->"
INVARIANTS_END = "<!-- END: INVARIANTS-TABLE -->"
HANDOFF_BEGIN = "<!-- BEGIN: AACA-HANDOFF-CONTRACT-TABLE -->"
HANDOFF_END = "<!-- END: AACA-HANDOFF-CONTRACT-TABLE -->"
RO_BOOT_BEGIN = "<!-- BEGIN: RO-BOOT-CLASSIFICATION-TABLE -->"
RO_BOOT_END = "<!-- END: RO-BOOT-CLASSIFICATION-TABLE -->"
BOOT_MAP_BEGIN = "<!-- BEGIN: AOS-BOOT-001-READONLY-MAPPING-TABLE -->"
BOOT_MAP_END = "<!-- END: AOS-BOOT-001-READONLY-MAPPING-TABLE -->"
NEG_TESTS_BEGIN = "<!-- BEGIN: NEGATIVE-VERIFICATION-TABLE -->"
NEG_TESTS_END = "<!-- END: NEGATIVE-VERIFICATION-TABLE -->"
BLOCKERS_BEGIN = "<!-- BEGIN: BLOCKERS-TABLE -->"
BLOCKERS_END = "<!-- END: BLOCKERS-TABLE -->"


def _load_json_readonly(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: artefato JSON ausente: {path.as_posix()}")
    return json.loads(path.read_text(encoding="utf-8"))


def _extract_table_rows(
    content: str,
    begin_marker: str,
    end_marker: str,
    section_label: str,
) -> list[list[str]]:
    """Extrai linhas de dados de uma tabela Markdown delimitada por marcadores BEGIN/END."""
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"FAIL_CLOSED: marcadores BEGIN/END ausentes para {section_label}")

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
        if all(set(cell) <= {"-", ":", " "} for cell in cells):
            continue
        if not header_seen:
            header_seen = True
            continue
        rows.append(cells)

    if not rows:
        raise ValueError(f"FAIL_CLOSED: tabela vazia em {section_label}")
    return rows


def _strip_code_ticks(value: str) -> str:
    return value.strip().strip("`")


def validate_contract_text(
    content: str,
    boot_schema: dict[str, Any],
) -> None:
    """Valida integralmente o contrato AND-B10/AND-B12 em modo fail-closed."""
    for token in REQUIRED_METADATA_TOKENS:
        if token not in content:
            raise ValueError(f"FAIL_CLOSED: metadado obrigatório ausente: {token!r}")

    for axiom in REQUIRED_EPISTEMIC_AXIOMS:
        if axiom not in content:
            raise ValueError(f"FAIL_CLOSED: axioma epistêmico obrigatório ausente: {axiom!r}")

    for core_token in REQUIRED_CORE_TOKENS:
        if core_token not in content:
            raise ValueError(f"FAIL_CLOSED: token normativo obrigatório ausente: {core_token!r}")

    for claim in FORBIDDEN_PREMATURE_CLAIMS:
        if claim in content:
            raise ValueError(f"FAIL_CLOSED: claim prematuro proibido detectado: {claim!r}")

    for label, pattern in FORBIDDEN_INVARIANT_VIOLATIONS:
        if pattern.search(content):
            raise ValueError(f"FAIL_CLOSED: violação de invariante detectada: {label!r}")

    lower = content.lower()
    for hw in FORBIDDEN_HARDWARE_TOKENS:
        if re.search(rf"\b{re.escape(hw)}\b", lower):
            raise ValueError(f"FAIL_CLOSED: token de hardware/SoC proibido detectado: {hw!r}")

    for pt_pt in FORBIDDEN_PT_PT_TOKENS:
        if re.search(rf"\b{re.escape(pt_pt)}\b", lower):
            raise ValueError(f"FAIL_CLOSED: vocabulário pt-PT proibido (use pt-BR): {pt_pt!r}")

    # 1. Travas obrigatórias
    lock_rows = _extract_table_rows(content, LOCKS_BEGIN, LOCKS_END, "MANDATORY-LOCKS-TABLE")
    found_locks = [_strip_code_ticks(row[1]) for row in lock_rows]
    if found_locks != list(REQUIRED_MANDATORY_LOCKS):
        raise ValueError(
            f"FAIL_CLOSED: travas obrigatórias divergem: esperado={list(REQUIRED_MANDATORY_LOCKS)!r}, "
            f"encontrado={found_locks!r}"
        )

    # 2. Invariantes AND-VA-I01..AND-VA-I10
    inv_rows = _extract_table_rows(content, INVARIANTS_BEGIN, INVARIANTS_END, "INVARIANTS-TABLE")
    expected_invs = [f"AND-VA-I{i:02d}" for i in range(1, 11)]
    found_invs = [_strip_code_ticks(row[0]) for row in inv_rows]
    if found_invs != expected_invs:
        raise ValueError(
            f"FAIL_CLOSED: invariantes divergem: esperado={expected_invs!r}, encontrado={found_invs!r}"
        )

    # 3. Tabela de handoff AACA
    handoff_rows = _extract_table_rows(
        content, HANDOFF_BEGIN, HANDOFF_END, "AACA-HANDOFF-CONTRACT-TABLE"
    )
    if len(handoff_rows) < 7:
        raise ValueError(
            f"FAIL_CLOSED: tabela de handoff AACA incompleta ({len(handoff_rows)} linhas)"
        )

    # 4. Classificação estritamente observacional de ro.boot.*
    ro_rows = _extract_table_rows(
        content, RO_BOOT_BEGIN, RO_BOOT_END, "RO-BOOT-CLASSIFICATION-TABLE"
    )
    found_props = [_strip_code_ticks(row[0]) for row in ro_rows]
    if found_props != list(REQUIRED_RO_BOOT_PROPERTIES):
        raise ValueError(
            f"FAIL_CLOSED: propriedades ro.boot.* divergem: "
            f"esperado={list(REQUIRED_RO_BOOT_PROPERTIES)!r}, encontrado={found_props!r}"
        )
    for row in ro_rows:
        prop = _strip_code_ticks(row[0])
        epistemic_class = _strip_code_ticks(row[1])
        can_promote = row[2]
        if epistemic_class != "OBSERVED_STATE":
            raise ValueError(
                f"FAIL_CLOSED: {prop} deve ter classe OBSERVED_STATE, encontrado={epistemic_class!r}"
            )
        if "false" not in can_promote.lower() or "true" in can_promote.lower():
            raise ValueError(
                f"FAIL_CLOSED: {prop} não pode promover para VERIFIED_WITHIN_SCOPE: {can_promote!r}"
            )

    # 5. Paridade read-only com AOS-BOOT-001.schema.json
    boot_id = boot_schema.get("$id")
    if not isinstance(boot_id, str) or boot_id not in content:
        raise ValueError(
            f"FAIL_CLOSED: $id canônico de AOS-BOOT-001 ausente no contrato: {boot_id!r}"
        )

    boot_map_rows = _extract_table_rows(
        content, BOOT_MAP_BEGIN, BOOT_MAP_END, "AOS-BOOT-001-READONLY-MAPPING-TABLE"
    )
    boot_map_text = "\n".join(" | ".join(row) for row in boot_map_rows)

    for verdict in boot_schema["properties"]["verdict"]["enum"]:
        if verdict not in boot_map_text:
            raise ValueError(
                f"FAIL_CLOSED: veredito de AOS-BOOT-001 ausente no mapeamento: {verdict!r}"
            )

    for att_status in boot_schema["properties"]["measured_boot"]["properties"][
        "attestation_status"
    ]["enum"]:
        if att_status not in boot_map_text:
            raise ValueError(
                f"FAIL_CLOSED: attestation_status de AOS-BOOT-001 ausente no mapeamento: {att_status!r}"
            )

    for failure_code in boot_schema["properties"]["failure_codes"]["items"]["enum"]:
        if failure_code not in boot_map_text:
            raise ValueError(
                f"FAIL_CLOSED: failure_code de AOS-BOOT-001 ausente no mapeamento: {failure_code!r}"
            )

    proves_const = boot_schema["properties"]["storage_encryption"]["properties"][
        "proves_boot_integrity"
    ]["const"]
    if proves_const is not False:
        raise ValueError(
            "FAIL_CLOSED: AOS-BOOT-001.schema.json deve fixar proves_boot_integrity = false"
        )

    # 6. Catálogo de testes negativos AND-VA-NT-001..AND-VA-NT-012 (todos NOT_RUN)
    nt_rows = _extract_table_rows(
        content, NEG_TESTS_BEGIN, NEG_TESTS_END, "NEGATIVE-VERIFICATION-TABLE"
    )
    expected_nt = [f"AND-VA-NT-{i:03d}" for i in range(1, 13)]
    found_nt = [_strip_code_ticks(row[0]) for row in nt_rows]
    if found_nt != expected_nt:
        raise ValueError(
            f"FAIL_CLOSED: testes negativos divergem: esperado={expected_nt!r}, encontrado={found_nt!r}"
        )
    for row in nt_rows:
        status = _strip_code_ticks(row[4])
        if status != "NOT_RUN":
            raise ValueError(
                f"FAIL_CLOSED: teste negativo {row[0]} deve estar NOT_RUN, encontrado={status!r}"
            )

    # 7. Bloqueios locais AND-VA-B01..AND-VA-B08 (todos OPEN_BLOCKER)
    blocker_rows = _extract_table_rows(content, BLOCKERS_BEGIN, BLOCKERS_END, "BLOCKERS-TABLE")
    expected_blockers = [f"AND-VA-B{i:02d}" for i in range(1, 9)]
    found_blockers = [_strip_code_ticks(row[0]) for row in blocker_rows]
    if found_blockers != expected_blockers:
        raise ValueError(
            f"FAIL_CLOSED: bloqueios locais divergem: "
            f"esperado={expected_blockers!r}, encontrado={found_blockers!r}"
        )
    for row in blocker_rows:
        status = _strip_code_ticks(row[3])
        if status != "OPEN_BLOCKER":
            raise ValueError(
                f"FAIL_CLOSED: bloqueio local {row[0]} deve permanecer OPEN_BLOCKER, "
                f"encontrado={status!r}"
            )


def test_p1_verifier_and_boot_attestation_contract_is_valid_and_synced_with_aos_boot_001() -> None:
    """Valida o contrato normativo AND-B10/AND-B12 e sua paridade read-only com AOS-BOOT-001."""
    contract_path = REPO_ROOT / CONTRACT_REL_PATH
    assert contract_path.is_file(), f"FAIL_CLOSED: contrato ausente: {CONTRACT_REL_PATH.as_posix()}"

    content = contract_path.read_text(encoding="utf-8")
    boot_schema = _load_json_readonly(REPO_ROOT / BOOT_SCHEMA_REL_PATH)
    validate_contract_text(content, boot_schema)


def test_id_registry_reconciles_and_b10_and_b12_with_readonly_aos_boot_boundary() -> None:
    """Garante que o registro canônico reconcilia AND-B10/AND-B12 e protege AOS-BOOT-001."""
    registry = _load_json_readonly(REPO_ROOT / REGISTRY_REL_PATH)

    untouched = registry["mutation_boundaries"]["untouched_paths"]
    assert "docs/contracts/AOS-BOOT-001.schema.json" in untouched

    doc_entry = registry["documents"]["p1_verifier_and_boot_attestation"]
    assert doc_entry["doc_id"] == "ARKHE-ANDROID17-P1-VERIFIER-AND-BOOT-ATTESTATION-CONTRACT-v0.1"
    assert doc_entry["path"] == CONTRACT_REL_PATH.as_posix()

    reconciliation = {
        entry["id"]: entry for entry in registry["blocker_namespaces"]["and_b_reconciliation"]
    }
    for blocker_id in ("AND-B10", "AND-B12"):
        entry = reconciliation[blocker_id]
        assert entry["architecture_status"] == "OPEN_BLOCKER"
        matching = [
            reuse
            for reuse in entry["scoped_reuses"]
            if reuse["doc"] == "p1_verifier_and_boot_attestation"
        ]
        assert len(matching) == 1
        assert matching[0]["status"] == "CLOSED_NORMATIVE_DRAFT_ONLY"
        assert matching[0]["canonical_architecture_equivalent"] == blocker_id


def test_anti_mutation_rejects_removed_self_evaluation_or_observed_state_axioms() -> None:
    """Teste anti-mutação: remover axiomas epistêmicos fundamentais deve falhar fechado."""
    content = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    boot_schema = _load_json_readonly(REPO_ROOT / BOOT_SCHEMA_REL_PATH)

    without_self_eval = content.replace("SELF_EVALUATION != INDEPENDENT_VALIDATION", "SELF_OK")
    with pytest.raises(ValueError, match="SELF_EVALUATION != INDEPENDENT_VALIDATION"):
        validate_contract_text(without_self_eval, boot_schema)

    without_observed = content.replace("OBSERVED_STATE != VERIFIED_STATE", "OBSERVED_OK")
    with pytest.raises(ValueError, match="OBSERVED_STATE != VERIFIED_STATE"):
        validate_contract_text(without_observed, boot_schema)


def test_anti_mutation_rejects_ro_boot_elevation_and_proves_boot_integrity_tampering() -> None:
    """Teste anti-mutação: elevar ro.boot.* para VERIFIED_STATE ou adulterar proves_boot_integrity falha."""
    content = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    boot_schema = _load_json_readonly(REPO_ROOT / BOOT_SCHEMA_REL_PATH)

    tampered_ro_boot = content.replace(
        "| `ro.boot.verifiedbootstate` | `OBSERVED_STATE` |",
        "| `ro.boot.verifiedbootstate` | `VERIFIED_STATE` |",
        1,
    )
    with pytest.raises(ValueError, match="OBSERVED_STATE"):
        validate_contract_text(tampered_ro_boot, boot_schema)

    tampered_boot_integrity = content.replace(
        "proves_boot_integrity = false",
        "proves_boot_integrity = true",
        1,
    )
    with pytest.raises(ValueError, match="proves_boot_integrity = true"):
        validate_contract_text(tampered_boot_integrity, boot_schema)


def test_anti_mutation_rejects_premature_claims_and_vendor_hardware_coupling() -> None:
    """Teste anti-mutação: claims prematuros ou nomes de hardware/SoC devem falhar fechado."""
    content = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    boot_schema = _load_json_readonly(REPO_ROOT / BOOT_SCHEMA_REL_PATH)

    with pytest.raises(ValueError, match="IMPLEMENTATION_AUTHORIZED"):
        validate_contract_text(content + "\nIMPLEMENTATION_AUTHORIZED\n", boot_schema)

    with pytest.raises(ValueError, match="snapdragon"):
        validate_contract_text(content + "\nAlvo de teste: Snapdragon\n", boot_schema)


def test_anti_mutation_rejects_aos_boot_001_enum_drift() -> None:
    """Teste anti-mutação: omissão de veredito ou failure_code de AOS-BOOT-001 deve falhar."""
    content = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    boot_schema = _load_json_readonly(REPO_ROOT / BOOT_SCHEMA_REL_PATH)

    drifted = content.replace("TPM_MEASUREMENT_DIVERGENT", "TPM_REMOVED")
    with pytest.raises(ValueError, match="TPM_MEASUREMENT_DIVERGENT"):
        validate_contract_text(drifted, boot_schema)
