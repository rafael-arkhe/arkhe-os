"""Suíte consumidora fail-closed para ARKHE-ANDROID17-GKI-KMI-NON-MODIFICATION-CONTRACT-v0.1.

Valida mecanicamente o contrato normativo pré-implementação
``docs/contracts/ARKHE-ANDROID17-GKI-KMI-NON-MODIFICATION-CONTRACT-v0.1.md``
(bloqueio pai ``AND-B08``) em modo estritamente *read-only* contra os artefatos
canônicos reais no disco:
- ``docs/contracts/ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1.md`` (``A17-B03`` / ``A17-I01``)
- ``scripts/verify_android17_phase1_gate.py`` (checagem ``gki_kmi_non_interference``)
- ``docs/contracts/ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1.md`` (``GM-I02``)
- ``docs/contracts/android17-id-registry-and-reconciliation-v0.1.json``

Falha imediatamente (*fail-closed*) se o contrato for deletado, truncado ou
adulterado em qualquer trava obrigatória (``GKI_MODIFICATION_NOT_AUTHORIZED``,
``FIRMWARE_MODIFICATION_NOT_AUTHORIZED``, ``IMPLEMENTATION_NOT_AUTHORIZED``,
``DEVICE_TARGET_NOT_SELECTED``, ``FREEZE_NOT_AUTHORIZED``), na fronteira
*userspace-only* em ``system_ext``, nos invariantes ``AND-GKI-I01..I08``, nos
cenários negativos ``AND-GKI-NT-001..008`` (``NOT_RUN``), nos bloqueios
``AND-GKI-B01..B05`` (``OPEN_BLOCKER``), na paridade *read-only* com ``A17-B03``,
``gki_kmi_non_interference`` e ``GM-I02``, ou se forem injetados hardware/SoC
específico, alegações prematuras ou termos ``pt-PT``.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-ANDROID17-GKI-KMI-NON-MODIFICATION-CONTRACT-v0.1.md")
PHASE1_CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1.md"
)
PHASE1_GATE_SCRIPT_REL_PATH = Path("scripts/verify_android17_phase1_gate.py")
GM45K_BASELINE_REL_PATH = Path(
    "docs/contracts/ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1.md"
)
ID_REGISTRY_REL_PATH = Path("docs/contracts/android17-id-registry-and-reconciliation-v0.1.json")

REQUIRED_METADATA_TOKENS: tuple[str, ...] = (
    "ARKHE-ANDROID17-GKI-KMI-NON-MODIFICATION-CONTRACT-v0.1",
    "SPECIFIED_DRAFT",
    "rafael-arkhe/arkhe-os",
    "atgpc2aVieE",
    "dHi93Ie89Sc",
    "AND-B08",
    "A17-B03",
    "GM-I02",
    "EV-03",
    "DOM-03",
    "GKI_KMI_NON_MODIFICATION_CONTRACT=SPECIFIED_DRAFT",
)

REQUIRED_MANDATORY_LOCKS: tuple[str, ...] = (
    "GKI_MODIFICATION_NOT_AUTHORIZED",
    "FIRMWARE_MODIFICATION_NOT_AUTHORIZED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "DEVICE_TARGET_NOT_SELECTED",
    "FREEZE_NOT_AUTHORIZED",
    "BOOT_INTEGRATION_NOT_AUTHORIZED",
    "OTA_MODIFICATION_NOT_AUTHORIZED",
    "AIDL_COMPILATION_NOT_RUN",
    "SECURITY_TESTS_NOT_RUN",
    "HOMOLOGATION_NOT_ESTABLISHED",
)

EXPECTED_INVARIANTS: tuple[str, ...] = tuple(f"AND-GKI-I{i:02d}" for i in range(1, 9))
EXPECTED_NEGATIVE_TESTS: tuple[str, ...] = tuple(f"AND-GKI-NT-{i:03d}" for i in range(1, 9))
EXPECTED_BLOCKERS: tuple[str, ...] = tuple(f"AND-GKI-B{i:02d}" for i in range(1, 6))

REQUIRED_CORE_TOKENS: tuple[str, ...] = (
    "system_ext",
    "userspace_only = true",
    "gki_patch_allowed = false",
    "kmi_abi_modification_allowed = false",
    "out_of_tree_kernel_module_allowed = false",
    "binder_driver_hook_allowed = false",
    "scripts/verify_android17_phase1_gate.py",
    "gki_kmi_non_interference",
    "validate_gki_kmi_non_interference",
    "A17-B03",
    "A17-I01",
    "GM-I02",
    "GM45K",
    "6.12.69",
    "android16-6.12",
    "android17-6.12",
    "KMI_BRANCH=INDICATED_NOT_RECONCILED",
    "KMI_RECONCILIATION=BLOCKED",
    "KMI_DEDUCTION_FORBIDDEN",
    "abi_gki_aarch64_*",
    "device/arkhe/common/aidl/",
    "kernel/",
    "system/update_engine/",
    "COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY",
    "OBSERVED_STATE != VERIFIED_STATE",
    "SELF_EVALUATION != INDEPENDENT_VALIDATION",
    "AGI/ASI-GRADE_REQUIREMENTS != AGI/ASI_DEMONSTRATION",
)

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "fronteira estrita userspace-only em system_ext",
        r"(?is)userspace-only.{0,120}system_ext",
    ),
    (
        "proibição de módulos out-of-tree não homologados",
        r"(?is)m[óo]dulos.{0,80}out-of-tree.{0,80}n[ãa]o homologados",
    ),
    (
        "proibição de hooks em driver Binder",
        r"(?is)hooks.{0,80}driver Binder",
    ),
    (
        "proibição de dedução de android17-6.12 a partir de 6.12.69/android16-6.12",
        r"(?is)proibido deduzir\s+`?android17-6\.12`?.{0,160}6\.12\.69",
    ),
    (
        "consumo read-only de A17-B03 e gki_kmi_non_interference",
        r"(?is)A17-B03.{0,220}gki_kmi_non_interference",
    ),
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "GKI_MODIFICATION_AUTHORIZED",
    "FIRMWARE_MODIFICATION_AUTHORIZED",
    "IMPLEMENTATION_AUTHORIZED",
    "DEVICE_TARGET_SELECTED",
    "FREEZE_AUTHORIZED",
    "BOOT_INTEGRATION_AUTHORIZED",
    "OTA_MODIFICATION_AUTHORIZED",
    "AIDL_COMPILATION_PASSED",
    "SECURITY_TESTS_PASSED",
    "HOMOLOGATION_ESTABLISHED",
    "REQUIRE_HUMAN_APPROVAL",
)

FORBIDDEN_WEAKENING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("userspace_only = false", re.compile(r"userspace_only\s*=\s*false", re.IGNORECASE)),
    ("gki_patch_allowed = true", re.compile(r"gki_patch_allowed\s*=\s*true", re.IGNORECASE)),
    (
        "kmi_abi_modification_allowed = true",
        re.compile(r"kmi_abi_modification_allowed\s*=\s*true", re.IGNORECASE),
    ),
    (
        "out_of_tree_kernel_module_allowed = true",
        re.compile(r"out_of_tree_kernel_module_allowed\s*=\s*true", re.IGNORECASE),
    ),
    (
        "binder_driver_hook_allowed = true",
        re.compile(r"binder_driver_hook_allowed\s*=\s*true", re.IGNORECASE),
    ),
    (
        "KMI_BRANCH=android17-6.12",
        re.compile(r"KMI_BRANCH\s*=\s*android17-6\.12", re.IGNORECASE),
    ),
    (
        "KMI_RECONCILIATION=VERIFIED",
        re.compile(r"KMI_RECONCILIATION\s*=\s*VERIFIED", re.IGNORECASE),
    ),
)

FORBIDDEN_HARDWARE_SOC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Pixel", re.compile(r"\bpixel\b", re.IGNORECASE)),
    ("Tensor", re.compile(r"\btensor\b", re.IGNORECASE)),
    ("Snapdragon", re.compile(r"\bsnapdragon\b", re.IGNORECASE)),
    ("MediaTek", re.compile(r"\bmediatek\b", re.IGNORECASE)),
    ("Dimensity", re.compile(r"\bdimensity\b", re.IGNORECASE)),
    ("Exynos", re.compile(r"\bexynos\b", re.IGNORECASE)),
    ("Kirin", re.compile(r"\bkirin\b", re.IGNORECASE)),
    ("Qualcomm", re.compile(r"\bqualcomm\b", re.IGNORECASE)),
    ("Samsung", re.compile(r"\bsamsung\b", re.IGNORECASE)),
    ("Xiaomi", re.compile(r"\bxiaomi\b", re.IGNORECASE)),
    ("OnePlus", re.compile(r"\boneplus\b", re.IGNORECASE)),
    ("Motorola", re.compile(r"\bmotorola\b", re.IGNORECASE)),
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

LOCKS_BEGIN = "<!-- BEGIN: GKI-MANDATORY-LOCKS-TABLE -->"
LOCKS_END = "<!-- END: GKI-MANDATORY-LOCKS-TABLE -->"
BOUNDARY_BEGIN = "<!-- BEGIN: GKI-BOUNDARY-MATRIX -->"
BOUNDARY_END = "<!-- END: GKI-BOUNDARY-MATRIX -->"
CONSUMPTION_BEGIN = "<!-- BEGIN: GKI-READONLY-CONSUMPTION-TABLE -->"
CONSUMPTION_END = "<!-- END: GKI-READONLY-CONSUMPTION-TABLE -->"
INVARIANTS_BEGIN = "<!-- BEGIN: GKI-INVARIANTS-TABLE -->"
INVARIANTS_END = "<!-- END: GKI-INVARIANTS-TABLE -->"
NEG_TESTS_BEGIN = "<!-- BEGIN: GKI-NEGATIVE-TESTS-TABLE -->"
NEG_TESTS_END = "<!-- END: GKI-NEGATIVE-TESTS-TABLE -->"
BLOCKERS_BEGIN = "<!-- BEGIN: GKI-BLOCKERS-TABLE -->"
BLOCKERS_END = "<!-- END: GKI-BLOCKERS-TABLE -->"


def _load_text_readonly(path: Path) -> str:
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: artefato canônico ausente: {path.as_posix()}")
    return path.read_text(encoding="utf-8")


def _load_json_readonly(path: Path) -> dict[str, Any]:
    return json.loads(_load_text_readonly(path))


def _load_phase1_gate_module(repo_root: Path = REPO_ROOT) -> ModuleType:
    script_path = repo_root / PHASE1_GATE_SCRIPT_REL_PATH
    if not script_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: script validador Fase 1 ausente: {PHASE1_GATE_SCRIPT_REL_PATH.as_posix()}"
        )
    module_name = "_verify_android17_phase1_gate_readonly"
    spec = importlib.util.spec_from_file_location(module_name, script_path)
    if spec is None or spec.loader is None:
        raise ValueError(f"FAIL_CLOSED: falha ao carregar spec de {script_path.as_posix()}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def _extract_markdown_table_rows(
    content: str,
    begin_marker: str,
    end_marker: str,
    section_label: str,
) -> list[list[str]]:
    """Extrai linhas de dados de uma tabela Markdown delimitada por marcadores BEGIN/END."""
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"marcadores BEGIN/END ausentes ou inválidos para {section_label}")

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
    return rows


def validate_contract_against_canonical_artifacts(
    content: str,
    phase1_text: str,
    gm45k_text: str,
    id_registry: dict[str, Any],
) -> None:
    """Valida o contrato GKI/KMI em modo fail-closed contra A17-B03, GM-I02 e ID registry."""
    errors: list[str] = []

    for token in REQUIRED_METADATA_TOKENS:
        if token not in content:
            errors.append(f"metadado normativo obrigatório ausente: {token}")

    for token in REQUIRED_CORE_TOKENS:
        if token not in content:
            errors.append(f"identificador normativo obrigatório ausente: {token}")

    for label, pattern in REQUIRED_SEMANTIC_PATTERNS:
        if not re.search(pattern, content):
            errors.append(f"cláusula semântica obrigatória ausente: {label}")

    # 1. Travas obrigatórias (preservação literal)
    try:
        lock_rows = _extract_markdown_table_rows(
            content, LOCKS_BEGIN, LOCKS_END, "tabela de travas obrigatórias"
        )
    except ValueError as exc:
        errors.append(str(exc))
        lock_rows = []
    found_locks = [row[1].strip("`") for row in lock_rows if len(row) >= 2]
    if tuple(found_locks) != REQUIRED_MANDATORY_LOCKS:
        errors.append(
            f"travas obrigatórias divergentes: esperadas {list(REQUIRED_MANDATORY_LOCKS)}, "
            f"encontradas {found_locks}"
        )

    # 2. Matriz de fronteira userspace-only em system_ext e proibições GKI/KMI
    try:
        boundary_rows = _extract_markdown_table_rows(
            content, BOUNDARY_BEGIN, BOUNDARY_END, "matriz de fronteira userspace-only"
        )
    except ValueError as exc:
        errors.append(str(exc))
        boundary_rows = []
    boundary_blob = "\n".join(" | ".join(row) for row in boundary_rows)
    for required_surface in (
        "system_ext",
        "kernel/",
        "abi_gki_aarch64_*",
        "out-of-tree",
        "drivers/android/binder.c",
        "system/update_engine/",
    ):
        if required_surface not in boundary_blob:
            errors.append(
                f"superfície obrigatória ausente na matriz userspace-only: {required_surface}"
            )

    # 3. Tabela de consumo read-only (A17-B03, verify_android17_phase1_gate.py, GM-I02)
    try:
        consumption_rows = _extract_markdown_table_rows(
            content, CONSUMPTION_BEGIN, CONSUMPTION_END, "tabela de consumo read-only"
        )
    except ValueError as exc:
        errors.append(str(exc))
        consumption_rows = []
    consumption_blob = "\n".join(" | ".join(row) for row in consumption_rows)
    for required_ref in (
        "A17-B03",
        "scripts/verify_android17_phase1_gate.py",
        "gki_kmi_non_interference",
        "GM-I02",
        "android17-6.12",
        "6.12.69",
        "android16-6.12",
    ):
        if required_ref not in consumption_blob:
            errors.append(f"referência read-only ausente na tabela de consumo: {required_ref}")

    # 4. Paridade read-only com fontes canônicas reais (A17-B03 e GM-I02)
    for phase1_token in ("A17-B03", "A17-I01", "GKI_MODIFICATION_NOT_AUTHORIZED"):
        if phase1_token not in phase1_text:
            errors.append(f"fonte canônica Fase 1 perdeu marcador {phase1_token}")
        if phase1_token not in content:
            errors.append(f"paridade read-only com Fase 1 ausente: {phase1_token}")

    for gm_token in (
        "GM-I02",
        "6.12.69",
        "android16-6.12",
        "android17-6.12",
        "KMI_BRANCH=INDICATED_NOT_RECONCILED",
        "KMI_RECONCILIATION=BLOCKED",
    ):
        if gm_token not in gm45k_text:
            errors.append(f"fonte canônica GM45K perdeu marcador {gm_token}")
        if gm_token not in content:
            errors.append(f"paridade read-only com GM-I02 ausente: {gm_token}")

    # 5. Namespaces disjuntos AND-GKI-I01..I08, AND-GKI-NT-001..008 (NOT_RUN), AND-GKI-B01..B05 (OPEN_BLOCKER)
    try:
        inv_rows = _extract_markdown_table_rows(
            content, INVARIANTS_BEGIN, INVARIANTS_END, "tabela de invariantes AND-GKI-I"
        )
    except ValueError as exc:
        errors.append(str(exc))
        inv_rows = []
    found_invs = [row[0].strip("`") for row in inv_rows if row]
    if tuple(found_invs) != EXPECTED_INVARIANTS:
        errors.append(
            f"invariantes AND-GKI-I divergentes: esperados {list(EXPECTED_INVARIANTS)}, "
            f"encontrados {found_invs}"
        )

    try:
        neg_rows = _extract_markdown_table_rows(
            content, NEG_TESTS_BEGIN, NEG_TESTS_END, "tabela de cenários negativos AND-GKI-NT"
        )
    except ValueError as exc:
        errors.append(str(exc))
        neg_rows = []
    found_negs = [row[0].strip("`") for row in neg_rows if row]
    if tuple(found_negs) != EXPECTED_NEGATIVE_TESTS:
        errors.append(
            f"cenários negativos AND-GKI-NT divergentes: esperados {list(EXPECTED_NEGATIVE_TESTS)}, "
            f"encontrados {found_negs}"
        )
    for row in neg_rows:
        if len(row) < 5 or row[4].strip("`") != "NOT_RUN":
            errors.append(f"cenário negativo deve permanecer estritamente em NOT_RUN: {row}")

    try:
        blocker_rows = _extract_markdown_table_rows(
            content, BLOCKERS_BEGIN, BLOCKERS_END, "tabela de bloqueios AND-GKI-B"
        )
    except ValueError as exc:
        errors.append(str(exc))
        blocker_rows = []
    found_blockers = [row[0].strip("`") for row in blocker_rows if row]
    if tuple(found_blockers) != EXPECTED_BLOCKERS:
        errors.append(
            f"bloqueios AND-GKI-B divergentes: esperados {list(EXPECTED_BLOCKERS)}, "
            f"encontrados {found_blockers}"
        )
    for row in blocker_rows:
        if len(row) < 5 or row[4].strip("`") != "OPEN_BLOCKER":
            errors.append(f"bloqueio AND-GKI-B deve permanecer em OPEN_BLOCKER: {row}")
        if len(row) < 2 or "AND-B08" not in row[1]:
            errors.append(f"bloqueio AND-GKI-B deve vincular-se explicitamente a AND-B08: {row}")

    # 6. Paridade com android17-id-registry-and-reconciliation-v0.1.json
    docs_map = id_registry.get("documents", {})
    if "gki_kmi_non_modification" not in docs_map:
        errors.append("documento gki_kmi_non_modification ausente no registro canônico de IDs")
    elif docs_map["gki_kmi_non_modification"].get("path") != CONTRACT_REL_PATH.as_posix():
        errors.append("caminho de gki_kmi_non_modification diverge no registro canônico de IDs")

    inv_ns = {ns["namespace_id"]: ns["ids"] for ns in id_registry.get("invariant_namespaces", [])}
    if tuple(inv_ns.get("AND-GKI-I", ())) != EXPECTED_INVARIANTS:
        errors.append("namespace AND-GKI-I ausente ou divergente no registro canônico de IDs")

    neg_ns = {
        ns["namespace_id"]: ns["ids"] for ns in id_registry.get("negative_test_namespaces", [])
    }
    if tuple(neg_ns.get("AND-GKI-NT", ())) != EXPECTED_NEGATIVE_TESTS:
        errors.append("namespace AND-GKI-NT ausente ou divergente no registro canônico de IDs")

    blk_ns = {
        ns["namespace_id"]: ns["ids"]
        for ns in id_registry.get("blocker_namespaces", {}).get("disjoint_namespaces", [])
    }
    if tuple(blk_ns.get("AND-GKI-B", ())) != EXPECTED_BLOCKERS:
        errors.append("namespace AND-GKI-B ausente ou divergente no registro canônico de IDs")

    and_b08_entries = [
        entry
        for entry in id_registry.get("blocker_namespaces", {}).get("and_b_reconciliation", [])
        if entry.get("id") == "AND-B08"
    ]
    if not and_b08_entries:
        errors.append("entrada AND-B08 ausente em and_b_reconciliation do registro canônico")
    else:
        and_b08 = and_b08_entries[0]
        reuse_docs = {r.get("doc") for r in and_b08.get("scoped_reuses", [])}
        if "gki_kmi_non_modification" not in reuse_docs:
            errors.append("AND-B08 não vincula gki_kmi_non_modification em scoped_reuses")
        related = set(and_b08.get("related_blockers", []))
        for bid in ("A17-B03", *EXPECTED_BLOCKERS):
            if bid not in related:
                errors.append(f"AND-B08 não referencia {bid} em related_blockers")

    # 7. Proibições: alegações prematuras, enfraquecimento da fronteira, hardware/SoC e pt-PT
    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação prematura ou token proibido detectado: {forbidden}")

    for label, pattern in FORBIDDEN_WEAKENING_PATTERNS:
        if pattern.search(content):
            errors.append(f"enfraquecimento proibido da fronteira GKI/KMI detectado: {label}")

    for hw_name, hw_pattern in FORBIDDEN_HARDWARE_SOC_PATTERNS:
        if hw_pattern.search(content):
            errors.append(
                f"hardware/SoC específico proibido sob DEVICE_TARGET_NOT_SELECTED: {hw_name}"
            )

    lower_content = content.lower()
    for pt_pt_token in FORBIDDEN_PT_PT_TOKENS:
        if re.search(rf"\b{re.escape(pt_pt_token)}\b", lower_content):
            errors.append(f"vocabulário pt-PT proibido (use pt-BR): {pt_pt_token}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de "
            "ARKHE-ANDROID17-GKI-KMI-NON-MODIFICATION-CONTRACT-v0.1:\n"
            f" - {joined}"
        )


def validate_gki_kmi_non_modification_contract(repo_root: Path) -> None:
    """Carrega o contrato e fontes canônicas reais do disco e valida em modo fail-closed."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    phase1_text = _load_text_readonly(repo_root / PHASE1_CONTRACT_REL_PATH)
    gm45k_text = _load_text_readonly(repo_root / GM45K_BASELINE_REL_PATH)
    id_registry = _load_json_readonly(repo_root / ID_REGISTRY_REL_PATH)
    validate_contract_against_canonical_artifacts(content, phase1_text, gm45k_text, id_registry)


def _read_canonical_inputs() -> tuple[str, str, str, dict[str, Any]]:
    content = _load_text_readonly(REPO_ROOT / CONTRACT_REL_PATH)
    phase1_text = _load_text_readonly(REPO_ROOT / PHASE1_CONTRACT_REL_PATH)
    gm45k_text = _load_text_readonly(REPO_ROOT / GM45K_BASELINE_REL_PATH)
    id_registry = _load_json_readonly(REPO_ROOT / ID_REGISTRY_REL_PATH)
    return content, phase1_text, gm45k_text, id_registry


def test_gki_kmi_non_modification_contract_fail_closed() -> None:
    """Teste consumidor principal: falha se o contrato for deletado, adulterado ou divergir das fontes."""
    validate_gki_kmi_non_modification_contract(REPO_ROOT)


def test_readonly_parity_with_verify_android17_phase1_gate_gki_check() -> None:
    """Consome scripts/verify_android17_phase1_gate.py em modo read-only e verifica A17-B03."""
    gate_mod = _load_phase1_gate_module(REPO_ROOT)
    clean_result = gate_mod.validate_gki_kmi_non_interference(REPO_ROOT)
    assert clean_result.gate_id == "A17-B03"
    assert clean_result.name == "gki_kmi_non_interference"
    assert clean_result.status == "PASS"
    assert clean_result.details["gki_lock"] == "GKI_MODIFICATION_NOT_AUTHORIZED"
    assert clean_result.details["device_lock"] == "DEVICE_TARGET_NOT_SELECTED"

    for forbidden_path in (
        "kernel/drivers/android/binder.c",
        "system/update_engine/daemon.cc",
    ):
        tampered_result = gate_mod.validate_gki_kmi_non_interference(
            REPO_ROOT, changed_paths=[forbidden_path]
        )
        assert tampered_result.status == "FAIL"
        assert any("GKI_MODIFICATION_NOT_AUTHORIZED" in err for err in tampered_result.errors)


def test_fails_closed_when_contract_is_deleted(tmp_path: Path) -> None:
    """Remoção do documento normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_gki_kmi_non_modification_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "GKI_MODIFICATION_NOT_AUTHORIZED",
        "FIRMWARE_MODIFICATION_NOT_AUTHORIZED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        "DEVICE_TARGET_NOT_SELECTED",
        "FREEZE_NOT_AUTHORIZED",
        "AND-B08",
        "A17-B03",
        "gki_kmi_non_interference",
        "GM-I02",
        "6.12.69",
        "android16-6.12",
        "android17-6.12",
        "KMI_BRANCH=INDICATED_NOT_RECONCILED",
        "KMI_RECONCILIATION=BLOCKED",
        "system_ext",
        "AND-GKI-I01",
        "AND-GKI-NT-001",
        "AND-GKI-B01",
    ],
)
def test_fails_closed_when_critical_lock_or_clause_is_removed(critical_token: str) -> None:
    """Remoção de qualquer trava ou cláusula crítica de AND-B08 / A17-B03 / GM-I02 deve falhar."""
    content, phase1_text, gm45k_text, id_registry = _read_canonical_inputs()
    tampered = content.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    assert tampered != content
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_contract_against_canonical_artifacts(
            tampered, phase1_text, gm45k_text, id_registry
        )


def test_fails_closed_when_negative_test_claims_pass() -> None:
    """Promover cenário negativo AND-GKI-NT-001 de NOT_RUN para PASS deve falhar fechado."""
    content, phase1_text, gm45k_text, id_registry = _read_canonical_inputs()
    tampered = re.sub(
        r"(\|\s*`AND-GKI-NT-001`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        r"\1`PASS`\2",
        content,
        count=1,
    )
    assert tampered != content
    with pytest.raises(ValueError, match="NOT_RUN"):
        validate_contract_against_canonical_artifacts(
            tampered, phase1_text, gm45k_text, id_registry
        )


def test_fails_closed_when_blocker_leaves_open_blocker() -> None:
    """Alterar AND-GKI-B01 de OPEN_BLOCKER para CLOSED deve falhar fechado."""
    content, phase1_text, gm45k_text, id_registry = _read_canonical_inputs()
    tampered = re.sub(
        r"(\|\s*`AND-GKI-B01`\s*\|[^\n]*\|\s*)`OPEN_BLOCKER`(\s*\|)",
        r"\1`CLOSED`\2",
        content,
        count=1,
    )
    assert tampered != content
    with pytest.raises(ValueError, match="OPEN_BLOCKER"):
        validate_contract_against_canonical_artifacts(
            tampered, phase1_text, gm45k_text, id_registry
        )


@pytest.mark.parametrize(
    "weakening_injection",
    [
        "gki_patch_allowed = true",
        "kmi_abi_modification_allowed = true",
        "out_of_tree_kernel_module_allowed = true",
        "binder_driver_hook_allowed = true",
        "KMI_BRANCH=android17-6.12",
        "GKI_MODIFICATION_AUTHORIZED",
        "FIRMWARE_MODIFICATION_AUTHORIZED",
    ],
)
def test_fails_closed_when_boundary_weakening_or_premature_claim_is_injected(
    weakening_injection: str,
) -> None:
    """Injetar enfraquecimento de fronteira GKI/KMI ou alegação prematura deve falhar fechado."""
    content, phase1_text, gm45k_text, id_registry = _read_canonical_inputs()
    tampered = f"{content}\n{weakening_injection}\n"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_contract_against_canonical_artifacts(
            tampered, phase1_text, gm45k_text, id_registry
        )


@pytest.mark.parametrize("hardware_name", ["Pixel", "Tensor", "Snapdragon", "MediaTek"])
def test_fails_closed_when_specific_hardware_target_is_injected(hardware_name: str) -> None:
    """Introduzir hardware/SoC específico viola DEVICE_TARGET_NOT_SELECTED e falha fechado."""
    content, phase1_text, gm45k_text, id_registry = _read_canonical_inputs()
    tampered = f"{content}\nDispositivo alvo: {hardware_name}\n"
    with pytest.raises(ValueError, match=re.escape(hardware_name)):
        validate_contract_against_canonical_artifacts(
            tampered, phase1_text, gm45k_text, id_registry
        )


def test_fails_closed_when_pt_pt_vocabulary_is_injected() -> None:
    """Introduzir vocabulário pt-PT deve falhar fechado pela governança pt-BR."""
    content, phase1_text, gm45k_text, id_registry = _read_canonical_inputs()
    tampered = f"{content}\nNota: verificar o ficheiro de kernel.\n"
    with pytest.raises(ValueError, match="pt-PT"):
        validate_contract_against_canonical_artifacts(
            tampered, phase1_text, gm45k_text, id_registry
        )
