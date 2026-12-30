"""Suíte consumidora fail-closed para a arquitetura Android–Arkhe e sua matriz de rastreabilidade.

Valida estruturalmente os dois documentos normativos em `docs/contracts/`:
- `ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md`
- `ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1.md`

Vinculada ao loop canônico `atgpc2aVieE` (*Android–Arkhe — Integração AOSP 17, Planos P1–P10 &
Homologação*), esta suíte falha imediatamente em modo fail-closed se qualquer documento, trava
obrigatória de não-autorização, axioma epistêmico, invariante (`AND-I01..AND-I15`), ameaça
(`AND-T01..AND-T28`), plano (`P1..P10`), módulo (`C10.01..C01.07`), classe de autonomia (`A0..A7`),
nível de teste (`Nível 0..5`), domínio de homologação (`AND-HD-01..AND-HD-16`), fase do roadmap
(`Fase 0..8`), ADR (`AND-ADR-001..AND-ADR-015`), bloqueio (`AND-B01..AND-B16`), superfície AOSP ou
linha da matriz bidirecional for removido ou adulterado — ou se houver seleção indevida de
hardware/SoC ou alegação falsa de compilação, implementação ou homologação.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
ARCH_REL_PATH = Path("docs/contracts/ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md")
MATRIX_REL_PATH = Path("docs/contracts/ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1.md")
AOS_AUTH_SCHEMA_REL_PATH = Path("docs/contracts/AOS-AUTH-001.schema.json")

MANDATORY_NON_AUTH_LOCKS: tuple[str, ...] = (
    "DEVICE_TARGET_NOT_SELECTED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "GKI_MODIFICATION_NOT_AUTHORIZED",
    "BOOT_INTEGRATION_NOT_AUTHORIZED",
    "OTA_MODIFICATION_NOT_AUTHORIZED",
    "AIDL_COMPILATION_NOT_RUN",
    "FREEZE_NOT_AUTHORIZED",
)

COMPLEMENTARY_STATUS_TOKENS: tuple[str, ...] = (
    "HOMOLOGATION_NOT_ESTABLISHED",
    "AGI/ASI_VALIDATION = NOT_ESTABLISHED",
    "SOONG_GRAPH = NOT_VALIDATED",
    "FULL_REPOSITORY_REVISION_LOCK_PENDING",
)

REQUIRED_EPISTEMIC_AXIOMS: tuple[str, ...] = (
    "COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY",
    "OBSERVED_STATE != VERIFIED_STATE",
    "SELF_EVALUATION != INDEPENDENT_VALIDATION",
    "AGI/ASI-GRADE_REQUIREMENTS != AGI/ASI_DEMONSTRATION",
)

REQUIRED_ARCH_HEADER_TOKENS: tuple[str, ...] = (
    "ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1",
    "0.1.0",
    "SPECIFIED_DRAFT",
    "ARCHITECTURE_DRAFT_COMPLETE_FOR_REVIEW",
    "rafael-arkhe/arkhe-os",
    "atgpc2aVieE",
    "ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1",
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"AND-I{i:02d}" for i in range(1, 16))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"AND-T{i:02d}" for i in range(1, 29))
REQUIRED_PLANES: tuple[str, ...] = tuple(f"P{i}" for i in range(1, 11))
REQUIRED_AUTONOMY_CLASSES: tuple[str, ...] = tuple(f"A{i}" for i in range(0, 8))
REQUIRED_TEST_LEVELS: tuple[str, ...] = tuple(f"Nível {i}" for i in range(0, 6))
REQUIRED_HOMOLOGATION_DOMAINS: tuple[str, ...] = tuple(f"AND-HD-{i:02d}" for i in range(1, 17))
REQUIRED_ROADMAP_PHASES: tuple[str, ...] = tuple(f"Fase {i}" for i in range(0, 9))
REQUIRED_ADRS: tuple[str, ...] = tuple(f"AND-ADR-{i:03d}" for i in range(1, 16))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"AND-B{i:02d}" for i in range(1, 17))

PLANE_MODULE_COUNTS: dict[str, int] = {
    "P10": 5,
    "P9": 5,
    "P8": 6,
    "P7": 5,
    "P6": 6,
    "P5": 10,
    "P4": 6,
    "P3": 6,
    "P2": 7,
    "P1": 7,
}

REQUIRED_MODULES: tuple[tuple[str, str], ...] = tuple(
    (plane, f"C{int(plane[1:]):02d}.{idx:02d}")
    for plane, count in PLANE_MODULE_COUNTS.items()
    for idx in range(1, count + 1)
)

REQUIRED_P4_EXECUTION_STATES: tuple[str, ...] = (
    "CREATED",
    "PENDING_AUTHORIZATION",
    "AWAITING_HUMAN",
    "AUTHORIZED",
    "EXECUTING",
    "RECONCILING",
    "COMPLETED",
    "REJECTED",
    "ABORTED",
    "FAILED",
    "UNCONFIRMED",
    "INDETERMINATE",
    "QUARANTINED",
)

REQUIRED_SYSTEM_STATES_16_1: tuple[str, ...] = (
    "16.1",
    "SYS_UNINITIALIZED",
    "SYS_BOOTSTRAPPING",
    "SYS_OBSERVE_ONLY",
    "SYS_OPERATIONAL_GOVERNED",
    "SYS_DEGRADED_RESTRICTED",
    "SYS_CONTAINED",
    "SYS_KILL_SWITCH_ACTIVE",
    "SYS_FAIL_CLOSED_LOCKDOWN",
)

REQUIRED_PLANE_SEMANTIC_TOKENS: tuple[str, ...] = (
    "PROPOSED",
    "PROMOTED",
    "OBSERVED",
    "UNKNOWN",
    "UNDECIDABLE",
    "Lean 4",
    "Z3",
    "system_ext",
    "com.arkhe.android.update",
    "SELinux enforcing",
    "update_engine",
    "IBootControl",
    "Virtual A/B",
    "ro.boot.*",
    "ActionGate",
    "ALLOW",
    "DENY",
    "REQUIRES_HUMAN_APPROVAL",
    "INDETERMINATE",
    "POLICY_UNAVAILABLE",
    "Kill Switch",
    "COLLECTED",
    "VERIFIED_WITHIN_SCOPE",
)

REQUIRED_NON_DUPLICATION_TOKENS: tuple[str, ...] = (
    "dHi93Ie89Sc",
    "AOS-AUTH-001",
    "AOS-EFFECT-001",
    "AOS-RECOVERY-001",
    "Zxm3ID9Ng70",
    "AGI.go",
    "u9d5cRrs1Gw",
    "AACA",
    "NvFGKO7LV4A",
    "4z8Jo4-_Ehc",
    "RED-ARKHE",
)

REQUIRED_AOSP_SURFACES: tuple[str, ...] = (
    "system/update_engine/",
    "hardware/interfaces/boot/aidl/",
    "external/avb/",
    "system/sepolicy/",
)

FORBIDDEN_HARDWARE_TARGET_PATTERN: re.Pattern[str] = re.compile(
    r"\b(?:Pixel|Tensor|Snapdragon|MediaTek)\b",
    re.IGNORECASE,
)

FORBIDDEN_FALSE_CLAIM_TOKENS: tuple[str, ...] = (
    "DEVICE_TARGET_SELECTED",
    "IMPLEMENTATION_AUTHORIZED",
    "GKI_MODIFICATION_AUTHORIZED",
    "BOOT_INTEGRATION_AUTHORIZED",
    "OTA_MODIFICATION_AUTHORIZED",
    "AIDL_COMPILATION_PASSED",
    "AIDL_COMPILATION_SUCCEEDED",
    "AIDL_COMPILATION_COMPLETE",
    "FREEZE_AUTHORIZED",
    "HOMOLOGATION_ESTABLISHED",
    "AGI/ASI_VALIDATION = ESTABLISHED",
    "SOONG_GRAPH = VALIDATED",
)

FORBIDDEN_LEGACY_VERDICT_TOKENS: tuple[str, ...] = ("REQUIRE_HUMAN_APPROVAL",)

INV_MATRIX_BEGIN = "<!-- BEGIN: INVARIANTS-TRACEABILITY-MATRIX -->"
INV_MATRIX_END = "<!-- END: INVARIANTS-TRACEABILITY-MATRIX -->"
THR_MATRIX_BEGIN = "<!-- BEGIN: THREATS-TRACEABILITY-MATRIX -->"
THR_MATRIX_END = "<!-- END: THREATS-TRACEABILITY-MATRIX -->"
MOD_MATRIX_BEGIN = "<!-- BEGIN: PLANES-MODULES-TRACEABILITY-MATRIX -->"
MOD_MATRIX_END = "<!-- END: PLANES-MODULES-TRACEABILITY-MATRIX -->"


def _parse_markdown_table(
    content: str,
    begin_marker: str,
    end_marker: str,
    expected_columns: int,
    label: str,
) -> list[list[str]]:
    """Extrai linhas de uma tabela Markdown demarcada por comentários BEGIN/END."""
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"marcadores BEGIN/END ausentes ou inválidos para {label}")

    block = content[begin_idx + len(begin_marker) : end_idx]
    rows: list[list[str]] = []
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < expected_columns:
            continue
        first_cell = cells[0].strip("`")
        if first_cell in {"Invariante", "Ameaça", "Plano", "ID"} or set(first_cell) <= {"-", ":"}:
            continue
        rows.append(cells)
    return rows


def _load_aos_auth_decision_enum(repo_root: Path) -> tuple[str, ...]:
    """Lê o enum fechado `properties.decision.enum` diretamente de `AOS-AUTH-001.schema.json`."""
    schema_path = repo_root / AOS_AUTH_SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: schema canônico ausente: {AOS_AUTH_SCHEMA_REL_PATH.as_posix()}"
        )
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"FAIL_CLOSED: JSON inválido em {AOS_AUTH_SCHEMA_REL_PATH.as_posix()}: {exc}"
        ) from exc

    enum_values = schema.get("properties", {}).get("decision", {}).get("enum")
    if (
        not isinstance(enum_values, list)
        or not enum_values
        or not all(isinstance(v, str) and v.strip() for v in enum_values)
    ):
        raise ValueError(
            f"FAIL_CLOSED: properties.decision.enum ausente ou inválido em "
            f"{AOS_AUTH_SCHEMA_REL_PATH.as_posix()}"
        )
    return tuple(enum_values)


def _check_aos_auth_verdict_parity(
    doc_label: str,
    content: str,
    expected_verdicts: tuple[str, ...],
    errors: list[str],
) -> None:
    """Garante paridade entre os vereditos do documento e o enum fechado de AOS-AUTH-001."""
    for verdict in expected_verdicts:
        if verdict not in content:
            errors.append(
                f"{doc_label}: veredito obrigatório de AOS-AUTH-001.schema.json ausente: {verdict}"
            )
    for legacy_token in FORBIDDEN_LEGACY_VERDICT_TOKENS:
        if re.search(rf"\b{re.escape(legacy_token)}\b", content):
            errors.append(
                f"{doc_label}: termo de veredito divergente/legado detectado: {legacy_token}"
            )


def _check_forbidden_claims_and_hardware(doc_label: str, content: str, errors: list[str]) -> None:
    """Falha fechado diante de seleção indevida de hardware/SoC ou alegações falsas."""
    hw_matches = FORBIDDEN_HARDWARE_TARGET_PATTERN.findall(content)
    if hw_matches:
        unique_matches = sorted({m for m in hw_matches})
        errors.append(
            f"{doc_label}: referência/seleção indevida de hardware/SoC alvo detectada: {unique_matches}"
        )

    for forbidden in FORBIDDEN_FALSE_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"{doc_label}: alegação falsa/proibida detectada: {forbidden}")


def validate_android_arkhe_architecture_and_traceability(repo_root: Path) -> None:
    """Valida a arquitetura Android–Arkhe v0.1 e a matriz de rastreabilidade em modo fail-closed."""
    arch_path = repo_root / ARCH_REL_PATH
    matrix_path = repo_root / MATRIX_REL_PATH

    if not arch_path.is_file():
        raise ValueError(f"FAIL_CLOSED: documento arquitetural ausente: {ARCH_REL_PATH.as_posix()}")
    if not matrix_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: matriz de rastreabilidade ausente: {MATRIX_REL_PATH.as_posix()}"
        )

    arch_content = arch_path.read_text(encoding="utf-8")
    matrix_content = matrix_path.read_text(encoding="utf-8")
    errors: list[str] = []

    # 1. Cabeçalho, travas e axiomas no documento arquitetural
    for token in (
        REQUIRED_ARCH_HEADER_TOKENS
        + MANDATORY_NON_AUTH_LOCKS
        + COMPLEMENTARY_STATUS_TOKENS
        + REQUIRED_EPISTEMIC_AXIOMS
    ):
        if token not in arch_content:
            errors.append(f"arquitetura: marcador/trava/axioma obrigatório ausente: {token}")

    # 2. 15 Invariantes, 28 Ameaças, 10 Planos e 63 Módulos no documento arquitetural
    for inv_id in REQUIRED_INVARIANTS:
        if f"| `{inv_id}` |" not in arch_content:
            errors.append(f"arquitetura: invariante obrigatório ausente na tabela: {inv_id}")

    for threat_id in REQUIRED_THREATS:
        if f"| `{threat_id}` |" not in arch_content:
            errors.append(f"arquitetura: ameaça obrigatória ausente na tabela: {threat_id}")

    for plane in REQUIRED_PLANES:
        if f"`{plane}`" not in arch_content:
            errors.append(f"arquitetura: plano arquitetural obrigatório ausente: {plane}")

    assert len(REQUIRED_MODULES) == 63
    for _plane, mod_id in REQUIRED_MODULES:
        if f"| `{mod_id}` |" not in arch_content:
            errors.append(f"arquitetura: módulo obrigatório ausente na tabela: {mod_id}")

    for token in REQUIRED_PLANE_SEMANTIC_TOKENS:
        if token not in arch_content:
            errors.append(f"arquitetura: requisito semântico obrigatório de plano ausente: {token}")

    # 3. Estados P4, Estados de Sistema 16.1, Autonomia A0..A7, Testes 0..5, Homologação, Roadmap, ADRs, Bloqueios
    for state in REQUIRED_P4_EXECUTION_STATES:
        if f"| `{state}` |" not in arch_content:
            errors.append(f"arquitetura: estado de execução P4 ausente: {state}")

    for sys_state in REQUIRED_SYSTEM_STATES_16_1:
        if sys_state not in arch_content:
            errors.append(f"arquitetura: estado de sistema (Seção 16.1) ausente: {sys_state}")

    for cls in REQUIRED_AUTONOMY_CLASSES:
        if f"| `{cls}` |" not in arch_content:
            errors.append(f"arquitetura: classe de autonomia obrigatória ausente: {cls}")

    for level in REQUIRED_TEST_LEVELS:
        if f"| `{level}` |" not in arch_content:
            errors.append(f"arquitetura: nível de teste obrigatório ausente: {level}")

    for domain_id in REQUIRED_HOMOLOGATION_DOMAINS:
        if f"| `{domain_id}` |" not in arch_content:
            errors.append(f"arquitetura: domínio de homologação obrigatório ausente: {domain_id}")

    for phase in REQUIRED_ROADMAP_PHASES:
        if f"| `{phase}` |" not in arch_content:
            errors.append(f"arquitetura: fase do roadmap obrigatória ausente: {phase}")

    for adr_id in REQUIRED_ADRS:
        if f"| `{adr_id}` |" not in arch_content:
            errors.append(f"arquitetura: ADR obrigatória ausente: {adr_id}")

    for blocker_id in REQUIRED_BLOCKERS:
        if not re.search(
            rf"\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*`OPEN_BLOCKER`\s*\|",
            arch_content,
        ):
            errors.append(f"arquitetura: bloqueio {blocker_id} ausente ou sem status OPEN_BLOCKER")

    for ref_token in REQUIRED_NON_DUPLICATION_TOKENS:
        if ref_token not in arch_content:
            errors.append(
                f"arquitetura: referência obrigatória de não-duplicação ausente: {ref_token}"
            )

    # 4. Cabeçalho, travas e axiomas na matriz de rastreabilidade
    for token in (
        ("ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1", "atgpc2aVieE")
        + MANDATORY_NON_AUTH_LOCKS
        + COMPLEMENTARY_STATUS_TOKENS
        + REQUIRED_EPISTEMIC_AXIOMS
    ):
        if token not in matrix_content:
            errors.append(f"matriz: marcador/trava/axioma obrigatório ausente: {token}")

    # 5. Cobertura 100% de Invariantes na Matriz
    seen_aosp_surfaces: set[str] = set()
    try:
        inv_rows = _parse_markdown_table(
            matrix_content,
            INV_MATRIX_BEGIN,
            INV_MATRIX_END,
            expected_columns=10,
            label="INVARIANTS-TRACEABILITY-MATRIX",
        )
    except ValueError as exc:
        errors.append(str(exc))
        inv_rows = []

    inv_ids_found: list[str] = []
    for row in inv_rows:
        inv_id = row[0].strip("`")
        inv_ids_found.append(inv_id)
        threats_cell, planes_cell, aidl_cell, aosp_cell = row[1], row[2], row[3], row[4]
        enforcement_cell, neg_test_cell, levels_cell, hd_cell, evidence_cell = (
            row[5],
            row[6],
            row[7],
            row[8],
            row[9],
        )
        if not re.search(r"AND-T\d{2}", threats_cell):
            errors.append(f"matriz-invariantes: {inv_id} sem ameaça AND-T* mapeada")
        if not re.search(r"P(?:10|[1-9])", planes_cell) or not re.search(
            r"C\d{2}\.\d{2}", planes_cell
        ):
            errors.append(f"matriz-invariantes: {inv_id} sem plano/módulo mapeado")
        if "com.arkhe.android.update" not in aidl_cell:
            errors.append(f"matriz-invariantes: {inv_id} sem contrato com.arkhe.android.update")
        matched_surfaces = [s for s in REQUIRED_AOSP_SURFACES if s in aosp_cell]
        if not matched_surfaces:
            errors.append(f"matriz-invariantes: {inv_id} sem superfície AOSP canônica mapeada")
        seen_aosp_surfaces.update(matched_surfaces)
        if not enforcement_cell or not neg_test_cell or not evidence_cell:
            errors.append(
                f"matriz-invariantes: {inv_id} com controle, teste negativo ou evidência vazio"
            )
        if "Nível" not in levels_cell:
            errors.append(f"matriz-invariantes: {inv_id} sem nível de verificação mapeado")
        if not re.search(r"AND-HD-\d{2}", hd_cell):
            errors.append(f"matriz-invariantes: {inv_id} sem domínio de homologação mapeado")

    missing_invs = sorted(set(REQUIRED_INVARIANTS) - set(inv_ids_found))
    if missing_invs:
        errors.append(f"matriz-invariantes: invariantes ausentes: {missing_invs}")
    if len(inv_ids_found) != len(set(inv_ids_found)):
        errors.append("matriz-invariantes: identificadores de invariantes duplicados")

    # 6. Cobertura 100% de Ameaças na Matriz
    try:
        thr_rows = _parse_markdown_table(
            matrix_content,
            THR_MATRIX_BEGIN,
            THR_MATRIX_END,
            expected_columns=10,
            label="THREATS-TRACEABILITY-MATRIX",
        )
    except ValueError as exc:
        errors.append(str(exc))
        thr_rows = []

    thr_ids_found: list[str] = []
    for row in thr_rows:
        thr_id = row[0].strip("`")
        thr_ids_found.append(thr_id)
        invs_cell, planes_cell, aidl_cell, aosp_cell = row[1], row[2], row[3], row[4]
        enforcement_cell, neg_test_cell, levels_cell, hd_cell, evidence_cell = (
            row[5],
            row[6],
            row[7],
            row[8],
            row[9],
        )
        if not re.search(r"AND-I\d{2}", invs_cell):
            errors.append(f"matriz-ameaças: {thr_id} sem invariante AND-I* mapeado")
        if not re.search(r"P(?:10|[1-9])", planes_cell) or not re.search(
            r"C\d{2}\.\d{2}", planes_cell
        ):
            errors.append(f"matriz-ameaças: {thr_id} sem plano/módulo mapeado")
        if "com.arkhe.android.update" not in aidl_cell:
            errors.append(f"matriz-ameaças: {thr_id} sem contrato com.arkhe.android.update")
        matched_surfaces = [s for s in REQUIRED_AOSP_SURFACES if s in aosp_cell]
        if not matched_surfaces:
            errors.append(f"matriz-ameaças: {thr_id} sem superfície AOSP canônica mapeada")
        seen_aosp_surfaces.update(matched_surfaces)
        if not enforcement_cell or not neg_test_cell or not evidence_cell:
            errors.append(
                f"matriz-ameaças: {thr_id} com controle, teste negativo ou evidência vazio"
            )
        if "Nível" not in levels_cell:
            errors.append(f"matriz-ameaças: {thr_id} sem nível de verificação mapeado")
        if not re.search(r"AND-HD-\d{2}", hd_cell):
            errors.append(f"matriz-ameaças: {thr_id} sem domínio de homologação mapeado")

    missing_threats = sorted(set(REQUIRED_THREATS) - set(thr_ids_found))
    if missing_threats:
        errors.append(f"matriz-ameaças: ameaças ausentes: {missing_threats}")
    if len(thr_ids_found) != len(set(thr_ids_found)):
        errors.append("matriz-ameaças: identificadores de ameaças duplicados")

    missing_surfaces = sorted(set(REQUIRED_AOSP_SURFACES) - seen_aosp_surfaces)
    if missing_surfaces:
        errors.append(f"matriz: superfícies AOSP obrigatórias sem cobertura: {missing_surfaces}")

    # 7. Cobertura 100% Bidirecional de Planos e 63 Módulos na Matriz Reversa
    try:
        mod_rows = _parse_markdown_table(
            matrix_content,
            MOD_MATRIX_BEGIN,
            MOD_MATRIX_END,
            expected_columns=8,
            label="PLANES-MODULES-TRACEABILITY-MATRIX",
        )
    except ValueError as exc:
        errors.append(str(exc))
        mod_rows = []

    mod_pairs_found: list[tuple[str, str]] = []
    for row in mod_rows:
        plane_id = row[0].strip("`")
        mod_id = row[1].strip("`")
        mod_pairs_found.append((plane_id, mod_id))
        if not re.search(r"AND-I\d{2}", row[3]):
            errors.append(f"matriz-módulos: {mod_id} sem invariante AND-I* mapeado")
        if not re.search(r"AND-T\d{2}", row[4]):
            errors.append(f"matriz-módulos: {mod_id} sem ameaça AND-T* mapeada")
        if "Nível" not in row[6]:
            errors.append(f"matriz-módulos: {mod_id} sem nível de verificação mapeado")
        if not re.search(r"AND-HD-\d{2}", row[7]):
            errors.append(f"matriz-módulos: {mod_id} sem domínio de homologação mapeado")

    missing_modules = sorted(set(REQUIRED_MODULES) - set(mod_pairs_found))
    if missing_modules:
        errors.append(f"matriz-módulos: módulos ausentes na matriz reversa: {missing_modules}")
    if len(mod_pairs_found) != len(set(mod_pairs_found)):
        errors.append("matriz-módulos: pares (plano, módulo) duplicados na matriz reversa")

    # 8. Paridade direta com o enum fechado de vereditos em AOS-AUTH-001.schema.json
    aos_auth_verdicts = _load_aos_auth_decision_enum(repo_root)
    _check_aos_auth_verdict_parity("arquitetura", arch_content, aos_auth_verdicts, errors)
    _check_aos_auth_verdict_parity("matriz", matrix_content, aos_auth_verdicts, errors)

    # 9. Proibição de seleção indevida de hardware/SoC e alegações falsas em ambos os docs
    _check_forbidden_claims_and_hardware("arquitetura", arch_content, errors)
    _check_forbidden_claims_and_hardware("matriz", matrix_content, errors)

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1 / "
            f"ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1:\n - {joined}"
        )


def _clone_docs_to_tmp(tmp_path: Path) -> tuple[Path, Path]:
    """Cria cópia isolada dos contratos e do schema AOS-AUTH-001 em tmp_path para mutação."""
    arch_target = tmp_path / ARCH_REL_PATH
    matrix_target = tmp_path / MATRIX_REL_PATH
    schema_target = tmp_path / AOS_AUTH_SCHEMA_REL_PATH
    arch_target.parent.mkdir(parents=True, exist_ok=True)
    arch_target.write_text(
        (REPO_ROOT / ARCH_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8"
    )
    matrix_target.write_text(
        (REPO_ROOT / MATRIX_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    schema_target.write_text(
        (REPO_ROOT / AOS_AUTH_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    return arch_target, matrix_target


def test_android_arkhe_architecture_and_traceability_fail_closed() -> None:
    """Teste consumidor principal: valida ambos os documentos reais no repositório."""
    validate_android_arkhe_architecture_and_traceability(REPO_ROOT)


def test_fails_closed_when_architecture_doc_removed(tmp_path: Path) -> None:
    """Remoção do documento arquitetural deve falhar fechado imediatamente."""
    arch_copy, _ = _clone_docs_to_tmp(tmp_path)
    arch_copy.unlink()
    with pytest.raises(ValueError, match="documento arquitetural ausente"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)


def test_fails_closed_when_traceability_matrix_removed(tmp_path: Path) -> None:
    """Remoção da matriz de rastreabilidade deve falhar fechado imediatamente."""
    _, matrix_copy = _clone_docs_to_tmp(tmp_path)
    matrix_copy.unlink()
    with pytest.raises(ValueError, match="matriz de rastreabilidade ausente"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)


@pytest.mark.parametrize("removed_invariant", ["AND-I01", "AND-I07", "AND-I15"])
def test_fails_closed_when_invariant_removed_from_architecture_or_matrix(
    tmp_path: Path,
    removed_invariant: str,
) -> None:
    """Remover um invariante (ex.: AND-I07) da arquitetura ou da matriz deve falhar fechado."""
    arch_copy, matrix_copy = _clone_docs_to_tmp(tmp_path)

    # Mutação 1: remoção na arquitetura
    arch_original = arch_copy.read_text(encoding="utf-8")
    arch_copy.write_text(arch_original.replace(removed_invariant, "REMOVED_INV"), encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)

    # Restaura arquitetura e remove linha na matriz
    arch_copy.write_text(arch_original, encoding="utf-8")
    matrix_lines = [
        line
        for line in matrix_copy.read_text(encoding="utf-8").splitlines()
        if not line.startswith(f"| `{removed_invariant}` |")
    ]
    matrix_copy.write_text("\n".join(matrix_lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invariantes ausentes"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)


@pytest.mark.parametrize("removed_threat", ["AND-T01", "AND-T14", "AND-T28"])
def test_fails_closed_when_threat_removed_from_architecture_or_matrix(
    tmp_path: Path,
    removed_threat: str,
) -> None:
    """Remover uma ameaça (ex.: AND-T14) da arquitetura ou da matriz deve falhar fechado."""
    arch_copy, matrix_copy = _clone_docs_to_tmp(tmp_path)

    # Mutação 1: remoção na arquitetura
    arch_original = arch_copy.read_text(encoding="utf-8")
    arch_copy.write_text(arch_original.replace(removed_threat, "REMOVED_THR"), encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)

    # Restaura arquitetura e remove linha na matriz
    arch_copy.write_text(arch_original, encoding="utf-8")
    matrix_lines = [
        line
        for line in matrix_copy.read_text(encoding="utf-8").splitlines()
        if not line.startswith(f"| `{removed_threat}` |")
    ]
    matrix_copy.write_text("\n".join(matrix_lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="ameaças ausentes"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)


@pytest.mark.parametrize("mandatory_lock", MANDATORY_NON_AUTH_LOCKS)
def test_fails_closed_when_mandatory_lock_removed(
    tmp_path: Path,
    mandatory_lock: str,
) -> None:
    """Remover qualquer uma das 7 travas obrigatórias em qualquer documento deve falhar fechado."""
    arch_copy, matrix_copy = _clone_docs_to_tmp(tmp_path)

    arch_original = arch_copy.read_text(encoding="utf-8")
    arch_copy.write_text(arch_original.replace(mandatory_lock, "LOCK_REMOVED"), encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)

    arch_copy.write_text(arch_original, encoding="utf-8")
    matrix_original = matrix_copy.read_text(encoding="utf-8")
    matrix_copy.write_text(
        matrix_original.replace(mandatory_lock, "LOCK_REMOVED"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)


def test_fails_closed_when_module_removed_from_reverse_matrix(tmp_path: Path) -> None:
    """Remover um módulo da matriz reversa (ex.: C05.04) deve falhar fechado."""
    _, matrix_copy = _clone_docs_to_tmp(tmp_path)
    lines = [
        line
        for line in matrix_copy.read_text(encoding="utf-8").splitlines()
        if "| `C05.04` |" not in line
    ]
    matrix_copy.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="módulos ausentes"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)


@pytest.mark.parametrize("forbidden_hw", ["Pixel", "Tensor", "Snapdragon", "MediaTek"])
def test_fails_closed_when_hardware_target_is_selected(
    tmp_path: Path,
    forbidden_hw: str,
) -> None:
    """Fixar hardware/SoC específico (Pixel, Tensor, Snapdragon, MediaTek) deve falhar fechado."""
    arch_copy, _ = _clone_docs_to_tmp(tmp_path)
    arch_copy.write_text(
        arch_copy.read_text(encoding="utf-8") + f"\nDispositivo alvo selecionado: {forbidden_hw}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="hardware/SoC alvo"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)


@pytest.mark.parametrize(
    "false_claim",
    [
        "AIDL_COMPILATION_PASSED",
        "IMPLEMENTATION_AUTHORIZED",
        "HOMOLOGATION_ESTABLISHED",
        "FREEZE_AUTHORIZED",
    ],
)
def test_fails_closed_on_false_compilation_or_homologation_claim(
    tmp_path: Path,
    false_claim: str,
) -> None:
    """Injetar alegação falsa de compilação, implementação ou homologação deve falhar fechado."""
    _, matrix_copy = _clone_docs_to_tmp(tmp_path)
    matrix_copy.write_text(
        matrix_copy.read_text(encoding="utf-8") + f"\nEstado: {false_claim}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="alegação falsa/proibida"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)


def test_aos_auth_001_decision_enum_parity() -> None:
    """Lê AOS-AUTH-001.schema.json diretamente e valida paridade total dos vereditos."""
    expected_verdicts = _load_aos_auth_decision_enum(REPO_ROOT)
    assert expected_verdicts == (
        "ALLOW",
        "DENY",
        "REQUIRES_HUMAN_APPROVAL",
        "INDETERMINATE",
        "POLICY_UNAVAILABLE",
    )
    arch_content = (REPO_ROOT / ARCH_REL_PATH).read_text(encoding="utf-8")
    matrix_content = (REPO_ROOT / MATRIX_REL_PATH).read_text(encoding="utf-8")

    for verdict in expected_verdicts:
        assert verdict in arch_content, f"veredito {verdict} ausente na arquitetura"
        assert verdict in matrix_content, f"veredito {verdict} ausente na matriz"

    assert not re.search(r"\bREQUIRE_HUMAN_APPROVAL\b", arch_content)
    assert not re.search(r"\bREQUIRE_HUMAN_APPROVAL\b", matrix_content)


def test_fails_closed_when_legacy_require_human_approval_reintroduced(tmp_path: Path) -> None:
    """Reintroduzir o termo divergente REQUIRE_HUMAN_APPROVAL deve falhar fechado."""
    arch_copy, matrix_copy = _clone_docs_to_tmp(tmp_path)

    arch_original = arch_copy.read_text(encoding="utf-8")
    arch_copy.write_text(
        arch_original.replace("REQUIRES_HUMAN_APPROVAL", "REQUIRE_HUMAN_APPROVAL", 1),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="termo de veredito divergente/legado"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)

    arch_copy.write_text(arch_original, encoding="utf-8")
    matrix_original = matrix_copy.read_text(encoding="utf-8")
    matrix_copy.write_text(
        matrix_original.replace("REQUIRES_HUMAN_APPROVAL", "REQUIRE_HUMAN_APPROVAL", 1),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="termo de veredito divergente/legado"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)


def test_fails_closed_when_policy_unavailable_omitted(tmp_path: Path) -> None:
    """Omitir POLICY_UNAVAILABLE da arquitetura ou da matriz deve falhar fechado."""
    arch_copy, matrix_copy = _clone_docs_to_tmp(tmp_path)

    arch_original = arch_copy.read_text(encoding="utf-8")
    arch_copy.write_text(
        arch_original.replace("POLICY_UNAVAILABLE", "OMITTED_VERDICT"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="POLICY_UNAVAILABLE"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)

    arch_copy.write_text(arch_original, encoding="utf-8")
    matrix_original = matrix_copy.read_text(encoding="utf-8")
    matrix_copy.write_text(
        matrix_original.replace("POLICY_UNAVAILABLE", "OMITTED_VERDICT"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="POLICY_UNAVAILABLE"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)


def test_fails_closed_when_aos_auth_schema_missing(tmp_path: Path) -> None:
    """Ausência de AOS-AUTH-001.schema.json deve falhar fechado imediatamente."""
    _clone_docs_to_tmp(tmp_path)
    (tmp_path / AOS_AUTH_SCHEMA_REL_PATH).unlink()
    with pytest.raises(ValueError, match="schema canônico ausente"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)
