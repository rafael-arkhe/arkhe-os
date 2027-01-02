"""Suíte consumidora fail-closed para a arquitetura Android–Arkhe e sua matriz de rastreabilidade.

Valida estruturalmente os dois documentos normativos em `docs/contracts/`:
- `ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md`
- `ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1.md`

Vinculada ao loop canônico `atgpc2aVieE` (*Android–Arkhe — Integração AOSP 17, Planos P1–P10 &
Homologação*), esta suíte falha imediatamente em modo fail-closed se qualquer documento, trava
obrigatória de não-autorização, axioma epistêmico, dimensão de estado, estado de rastreabilidade,
invariante (`AND-I01..AND-I15`), ameaça (`AND-T01..AND-T28`), teste negativo
(`AND-NT-001..AND-NT-028`), plano (`P1..P10`), módulo (`C10.01..C01.07`), contrato AIDL
(`com.arkhe.android.update`), restrição (`AIDL-R01..AIDL-R10`), ausência deliberada
(`AIDL-ABS-01..AIDL-ABS-08`), superfície AOSP (`AOSP-S01..AOSP-S15`), classe de evidência
(`EV-01..EV-18`), estado de recuperação (`UNINITIALIZED..QUARANTINED`), regra de cobertura
(`COV-01..COV-12`), bloqueio (`AND-B01..AND-B16`, `AND-TR-B01..AND-TR-B15`), Gate (`Gate A..D`)
ou próximo artefato recomendado (`ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1`) for
removido ou adulterado — ou se houver seleção indevida de hardware/SoC ou alegação falsa de
compilação, implementação, autorização de Gate C/D ou homologação.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
ARCH_REL_PATH = Path("docs/contracts/ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md")
MATRIX_REL_PATH = Path("docs/contracts/ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1.md")
IDENTITY_CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1.md"
)
DELEGATION_CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1.md"
)
HOMOLOGATION_CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1.md"
)
AOS_AUTH_SCHEMA_REL_PATH = Path("docs/contracts/AOS-AUTH-001.schema.json")
ID_REGISTRY_REL_PATH = Path("docs/contracts/android17-id-registry-and-reconciliation-v0.1.json")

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

REQUIRED_BINDER_TRUST_AXIOMS: tuple[str, ...] = (
    "IDENTITY != AUTHORITY",
    "TRANSPORT != AUTHORIZATION",
)

REQUIRED_NEXT_ARTIFACT = "ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1"
REQUIRED_MATRIX_VERDICT = "TRACEABILITY_MATRIX_DRAFT_COMPLETE_FOR_REVIEW"

REQUIRED_STATUS_DIMENSIONS: tuple[str, ...] = (
    "Invariantes = 15/15_MAPPED",
    "Ameaças = 28/28_MAPPED",
    "Planos = 10/10_MAPPED",
    "Módulos = MAPPED_TO_INVARIANTS",
    "Contratos AIDL = PARTIALLY_MAPPED",
    "Superfícies AOSP = 15_MAPPED",
    "Enforcement = SPECIFIED_ONLY",
    "Testes negativos = 28_DEFINED_NOT_RUN",
    "Evidências = 18_CLASSES_SPECIFIED",
    "Cobertura de código = NOT_APPLICABLE_NOT_IMPLEMENTED",
    "Compilação = NOT_RUN",
    "Homologação = NOT_ESTABLISHED",
    "Freeze = NOT_AUTHORIZED",
)

REQUIRED_TRACEABILITY_STATES: tuple[str, ...] = (
    "UNMAPPED",
    "MAPPED",
    "SPECIFIED",
    "IMPLEMENTED",
    "TESTED",
    "VERIFIED_IN_SCOPE",
    "BLOCKED",
    "NOT_APPLICABLE",
)

REQUIRED_NEGATIVE_TEST_OUTCOMES: tuple[str, ...] = (
    "PASS",
    "FAIL",
    "BLOCKED",
    "INDETERMINATE",
    "NOT_RUN",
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
REQUIRED_NEGATIVE_TESTS: tuple[str, ...] = tuple(f"AND-NT-{i:03d}" for i in range(1, 29))
REQUIRED_DELEGATION_NEGATIVE_TESTS: tuple[str, ...] = tuple(
    f"AND-DR-NT-{i:03d}" for i in range(1, 21)
)
REQUIRED_PLANES: tuple[str, ...] = tuple(f"P{i}" for i in range(1, 11))
REQUIRED_AUTONOMY_CLASSES: tuple[str, ...] = tuple(f"A{i}" for i in range(0, 8))
REQUIRED_TEST_LEVELS: tuple[str, ...] = tuple(f"Nível {i}" for i in range(0, 6))
REQUIRED_HOMOLOGATION_DOMAINS: tuple[str, ...] = tuple(f"AND-HD-{i:02d}" for i in range(1, 17))
REQUIRED_HOMOLOGATION_PROTOCOL_DOMAINS: tuple[str, ...] = tuple(
    f"DOM-{i:02d}" for i in range(1, 17)
)
REQUIRED_RECONCILED_HOMOLOGATION_BLOCKERS: tuple[str, ...] = (
    "AND-B04",
    "AND-B05",
    "AND-B06",
    "AND-B07",
    "AND-B08",
    "AND-B09",
    "AND-B15",
    "AND-B16",
)
REQUIRED_ROADMAP_PHASES: tuple[str, ...] = tuple(f"Fase {i}" for i in range(0, 9))
REQUIRED_ADRS: tuple[str, ...] = tuple(f"AND-ADR-{i:03d}" for i in range(1, 16))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"AND-B{i:02d}" for i in range(1, 17))
REQUIRED_AND_GKI_INVARIANTS: tuple[str, ...] = tuple(f"AND-GKI-I{i:02d}" for i in range(1, 9))
REQUIRED_AND_GKI_NEGATIVE_TESTS: tuple[str, ...] = tuple(f"AND-GKI-NT-{i:03d}" for i in range(1, 9))
REQUIRED_AND_B08_TOKENS: tuple[str, ...] = (
    "### 11.1 Especificação Normativa de Não-Modificação GKI/KMI (`AND-B08`)",
    "CLOSED_NORMATIVE_DRAFT_ONLY",
    "userspace-only",
    "system_ext",
    "A17-B03",
    "GM-I02",
    "ARKHE-ANDROID17-GKI-KMI-NON-MODIFICATION-CONTRACT-v0.1.md",
    "ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1.md",
    "ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1.md",
    "docs/contracts/android17-id-registry-and-reconciliation-v0.1.json",
    "KMI_BRANCH=INDICATED_NOT_RECONCILED",
    "abi_gki_aarch64_*",
)

REQUIRED_AIDL_CONTRACTS: tuple[str, ...] = (
    "IUpdateObserver",
    "IUpdateManager",
    "IArkheUpdateCallback",
    "UpdateEvent",
    "UpdateSnapshot",
    "ArkheError",
    "ArkheUpdateState",
    "ArkheUpdateEventType",
    "ArkheServiceHealth",
)

REQUIRED_AIDL_CONSTRAINTS: tuple[str, ...] = tuple(f"AIDL-R{i:02d}" for i in range(1, 11))

REQUIRED_AIDL_DELIBERATE_ABSENCES: tuple[str, ...] = (
    "markBootSuccessful",
    "setActiveBootSlot",
    "setSlotAsUnbootable",
    "applyPayload",
    "escrita direta de snapshot",
    "alteração de rollback metadata",
    "controle de firmware",
    "modificação de GKI",
)

REQUIRED_AOSP_SURFACE_IDS: tuple[str, ...] = tuple(f"AOSP-S{i:02d}" for i in range(1, 16))
REQUIRED_EVIDENCE_CLASSES: tuple[str, ...] = tuple(f"EV-{i:02d}" for i in range(1, 19))
REQUIRED_COVERAGE_RULES: tuple[str, ...] = tuple(f"COV-{i:02d}" for i in range(1, 13))
REQUIRED_TRACEABILITY_BLOCKERS: tuple[str, ...] = tuple(f"AND-TR-B{i:02d}" for i in range(1, 16))

REQUIRED_RECOVERY_STATES: tuple[str, ...] = (
    "UNINITIALIZED",
    "BOOTSTRAPPING",
    "HEALTHY_OBSERVING",
    "UPDATE_DETECTED",
    "SLOT_VERIFICATION_PENDING",
    "RECONCILING",
    "DEGRADED_RESTRICTED",
    "FAIL_CLOSED_LOCKDOWN",
    "KILL_SWITCH_ACTIVE",
    "NATIVE_RECOVERY_DELEGATED",
    "ROLLBACK_OBSERVED",
    "RECOVERED_PENDING_AUDIT",
    "QUARANTINED",
)

REQUIRED_GATES: tuple[str, ...] = ("Gate A", "Gate B", "Gate C", "Gate D")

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

REQUIRED_AOSP_EXTENDED_TOKENS: tuple[str, ...] = (
    "system/update_engine/",
    "hardware/interfaces/boot/aidl/",
    "external/avb/",
    "system/sepolicy/",
    "system_ext",
    "Binder",
    "AIDL",
    "Virtual A/B",
    "ro.boot.*",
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
    "GATE_C_AUTHORIZED",
    "GATE_D_AUTHORIZED",
)

FORBIDDEN_LEGACY_VERDICT_TOKENS: tuple[str, ...] = ("REQUIRE_HUMAN_APPROVAL",)

STATUS_DIM_BEGIN = "<!-- BEGIN: STATUS-DIMENSIONS-MATRIX -->"
STATUS_DIM_END = "<!-- END: STATUS-DIMENSIONS-MATRIX -->"
TR_STATES_BEGIN = "<!-- BEGIN: TRACEABILITY-STATES -->"
TR_STATES_END = "<!-- END: TRACEABILITY-STATES -->"
INV_MATRIX_BEGIN = "<!-- BEGIN: INVARIANTS-TRACEABILITY-MATRIX -->"
INV_MATRIX_END = "<!-- END: INVARIANTS-TRACEABILITY-MATRIX -->"
THR_MATRIX_BEGIN = "<!-- BEGIN: THREATS-TRACEABILITY-MATRIX -->"
THR_MATRIX_END = "<!-- END: THREATS-TRACEABILITY-MATRIX -->"
NEG_TESTS_BEGIN = "<!-- BEGIN: NEGATIVE-TESTS-CATALOG -->"
NEG_TESTS_END = "<!-- END: NEGATIVE-TESTS-CATALOG -->"
MOD_MATRIX_BEGIN = "<!-- BEGIN: PLANES-MODULES-TRACEABILITY-MATRIX -->"
MOD_MATRIX_END = "<!-- END: PLANES-MODULES-TRACEABILITY-MATRIX -->"
AIDL_CONTRACTS_BEGIN = "<!-- BEGIN: AIDL-CONTRACTS-MATRIX -->"
AIDL_CONTRACTS_END = "<!-- END: AIDL-CONTRACTS-MATRIX -->"
AIDL_CONSTRAINTS_BEGIN = "<!-- BEGIN: AIDL-CONTRACT-CONSTRAINTS -->"
AIDL_CONSTRAINTS_END = "<!-- END: AIDL-CONTRACT-CONSTRAINTS -->"
AIDL_ABSENCES_BEGIN = "<!-- BEGIN: AIDL-DELIBERATE-ABSENCES -->"
AIDL_ABSENCES_END = "<!-- END: AIDL-DELIBERATE-ABSENCES -->"
AOSP_SURFACES_BEGIN = "<!-- BEGIN: AOSP-SURFACES-MATRIX -->"
AOSP_SURFACES_END = "<!-- END: AOSP-SURFACES-MATRIX -->"
EVIDENCE_BEGIN = "<!-- BEGIN: EVIDENCE-CLASSES-MATRIX -->"
EVIDENCE_END = "<!-- END: EVIDENCE-CLASSES-MATRIX -->"
RECOVERY_BEGIN = "<!-- BEGIN: RECOVERY-STATES-MATRIX -->"
RECOVERY_END = "<!-- END: RECOVERY-STATES-MATRIX -->"
COVERAGE_BEGIN = "<!-- BEGIN: COVERAGE-RULES-MATRIX -->"
COVERAGE_END = "<!-- END: COVERAGE-RULES-MATRIX -->"
TR_BLOCKERS_BEGIN = "<!-- BEGIN: TRACEABILITY-BLOCKERS-MATRIX -->"
TR_BLOCKERS_END = "<!-- END: TRACEABILITY-BLOCKERS-MATRIX -->"
GATES_BEGIN = "<!-- BEGIN: TRACEABILITY-GATES-MATRIX -->"
GATES_END = "<!-- END: TRACEABILITY-GATES-MATRIX -->"
DELEGATION_SEC_TESTS_BEGIN = "<!-- BEGIN: SECURITY-TESTS-TABLE -->"
DELEGATION_SEC_TESTS_END = "<!-- END: SECURITY-TESTS-TABLE -->"
DOMAIN_EQUIV_BEGIN = "<!-- BEGIN: DOMAIN-EQUIVALENCE-TABLE -->"
DOMAIN_EQUIV_END = "<!-- END: DOMAIN-EQUIVALENCE-TABLE -->"
BLOCKER_EQUIV_BEGIN = "<!-- BEGIN: BLOCKER-EQUIVALENCE-TABLE -->"
BLOCKER_EQUIV_END = "<!-- END: BLOCKER-EQUIVALENCE-TABLE -->"
AND_B08_GKI_INV_BEGIN = "<!-- BEGIN: AND-B08-GKI-INVARIANTS -->"
AND_B08_GKI_INV_END = "<!-- END: AND-B08-GKI-INVARIANTS -->"
AND_B08_GKI_NT_BEGIN = "<!-- BEGIN: AND-B08-GKI-NEGATIVE-TESTS -->"
AND_B08_GKI_NT_END = "<!-- END: AND-B08-GKI-NEGATIVE-TESTS -->"
REGISTERED_CONTRACTS_BEGIN = "<!-- BEGIN: ANDROID17-REGISTERED-CONTRACTS -->"
REGISTERED_CONTRACTS_END = "<!-- END: ANDROID17-REGISTERED-CONTRACTS -->"

STALE_TR_B02_PHRASES: tuple[str, ...] = (
    "Contrato de identidade e confiança Binder pendente",
    "Publicação e revisão de `ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1`",
)
STALE_SECTION_8_4_PHRASES: tuple[str, ...] = (
    "- **Artefato Recomendado:** **`ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1`**",
    "- **Axiomas Obrigatórios do Próximo Artefato:**",
)


def _parse_markdown_table(
    content: str,
    begin_marker: str,
    end_marker: str,
    expected_columns: int,
    label: str,
) -> list[list[str]]:
    """Extrai linhas de dados de uma tabela Markdown demarcada por BEGIN/END."""
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"marcadores BEGIN/END ausentes ou inválidos para {label}")

    block = content[begin_idx + len(begin_marker) : end_idx]
    rows: list[list[str]] = []
    header_seen = False
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < expected_columns:
            continue
        if not header_seen:
            header_seen = True
            continue
        if all(set(cell) <= {"-", ":", " "} and cell for cell in cells):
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

    # 3.1 Subseção normativa in-place de AND-B08 (GKI/KMI: AND-GKI-I01..I08 e AND-GKI-NT-001..008)
    for token in REQUIRED_AND_B08_TOKENS:
        if token not in arch_content:
            errors.append(
                f"arquitetura-AND-B08: requisito normativo GKI/KMI obrigatório ausente: {token}"
            )

    try:
        gki_inv_rows = _parse_markdown_table(
            arch_content,
            AND_B08_GKI_INV_BEGIN,
            AND_B08_GKI_INV_END,
            expected_columns=4,
            label="AND-B08-GKI-INVARIANTS",
        )
    except ValueError as exc:
        errors.append(str(exc))
        gki_inv_rows = []

    gki_inv_ids_found = [row[0].strip("`") for row in gki_inv_rows]
    missing_gki_invs = sorted(set(REQUIRED_AND_GKI_INVARIANTS) - set(gki_inv_ids_found))
    if missing_gki_invs:
        errors.append(f"arquitetura-AND-B08: invariantes AND-GKI-I* ausentes: {missing_gki_invs}")
    if len(gki_inv_ids_found) != len(set(gki_inv_ids_found)):
        errors.append("arquitetura-AND-B08: invariantes AND-GKI-I* duplicados")

    try:
        gki_nt_rows = _parse_markdown_table(
            arch_content,
            AND_B08_GKI_NT_BEGIN,
            AND_B08_GKI_NT_END,
            expected_columns=5,
            label="AND-B08-GKI-NEGATIVE-TESTS",
        )
    except ValueError as exc:
        errors.append(str(exc))
        gki_nt_rows = []

    gki_nt_ids_found: list[str] = []
    gki_nt_covered_invs: set[str] = set()
    for row in gki_nt_rows:
        gki_nt_inv = row[0].strip("`")
        gki_nt_id = row[1].strip("`")
        gki_nt_scenario = row[2]
        gki_nt_expected = row[3]
        gki_nt_status = row[4].strip("`")
        gki_nt_ids_found.append(gki_nt_id)
        if not re.fullmatch(r"AND-GKI-I0[1-8]", gki_nt_inv):
            errors.append(
                f"arquitetura-AND-B08: teste negativo {gki_nt_id} sem invariante AND-GKI-I* válido"
            )
        else:
            gki_nt_covered_invs.add(gki_nt_inv)
        if not gki_nt_scenario or not gki_nt_expected:
            errors.append(
                f"arquitetura-AND-B08: teste negativo {gki_nt_id} sem cenário ou resultado esperado"
            )
        if gki_nt_status != "NOT_RUN":
            errors.append(
                f"arquitetura-AND-B08: teste negativo {gki_nt_id} com status inválido "
                f"{gki_nt_status!r} (esperado NOT_RUN)"
            )

    missing_gki_nts = sorted(set(REQUIRED_AND_GKI_NEGATIVE_TESTS) - set(gki_nt_ids_found))
    if missing_gki_nts:
        errors.append(
            f"arquitetura-AND-B08: testes negativos AND-GKI-NT-* ausentes: {missing_gki_nts}"
        )
    if len(gki_nt_ids_found) != len(set(gki_nt_ids_found)):
        errors.append("arquitetura-AND-B08: testes negativos AND-GKI-NT-* duplicados")
    uncovered_gki_invs = sorted(set(REQUIRED_AND_GKI_INVARIANTS) - gki_nt_covered_invs)
    if uncovered_gki_invs:
        errors.append(
            f"arquitetura-AND-B08: invariantes AND-GKI-I* sem teste negativo vinculado: {uncovered_gki_invs}"
        )

    # 4. Cabeçalho, veredito, travas, axiomas e próximo artefato na matriz de rastreabilidade
    for token in (
        (
            "ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1",
            "atgpc2aVieE",
            REQUIRED_MATRIX_VERDICT,
            REQUIRED_NEXT_ARTIFACT,
        )
        + MANDATORY_NON_AUTH_LOCKS
        + COMPLEMENTARY_STATUS_TOKENS
        + REQUIRED_EPISTEMIC_AXIOMS
        + REQUIRED_BINDER_TRUST_AXIOMS
    ):
        if token not in matrix_content:
            errors.append(f"matriz: marcador/veredito/trava/axioma obrigatório ausente: {token}")

    # 4.1 Dimensões de estado explícitas (13/13)
    try:
        dim_rows = _parse_markdown_table(
            matrix_content,
            STATUS_DIM_BEGIN,
            STATUS_DIM_END,
            expected_columns=3,
            label="STATUS-DIMENSIONS-MATRIX",
        )
    except ValueError as exc:
        errors.append(str(exc))
        dim_rows = []

    dim_values_found = {row[1].strip("`") for row in dim_rows}
    missing_dims = [dim for dim in REQUIRED_STATUS_DIMENSIONS if dim not in dim_values_found]
    if missing_dims:
        errors.append(f"matriz-dimensões: dimensões explícitas ausentes: {missing_dims}")

    # 4.2 Os 8 estados de rastreabilidade e regra epistêmica de cobertura documental
    try:
        tr_state_rows = _parse_markdown_table(
            matrix_content,
            TR_STATES_BEGIN,
            TR_STATES_END,
            expected_columns=4,
            label="TRACEABILITY-STATES",
        )
    except ValueError as exc:
        errors.append(str(exc))
        tr_state_rows = []

    tr_states_found = [row[0].strip("`") for row in tr_state_rows]
    missing_tr_states = sorted(set(REQUIRED_TRACEABILITY_STATES) - set(tr_states_found))
    if missing_tr_states:
        errors.append(f"matriz-estados: estados de rastreabilidade ausentes: {missing_tr_states}")
    if len(tr_states_found) != len(set(tr_states_found)):
        errors.append("matriz-estados: estados de rastreabilidade duplicados")
    if (
        "cobertura documental não implica cobertura de código nem garantia de segurança"
        not in matrix_content.lower()
    ):
        errors.append(
            "matriz-estados: aviso explícito de que cobertura documental não implica cobertura de código nem garantia de segurança ausente"
        )

    # 5. Cobertura 100% dos 15 Invariantes (12 colunas completas + SPECIFIED_ONLY)
    seen_aosp_surfaces: set[str] = set()
    try:
        inv_rows = _parse_markdown_table(
            matrix_content,
            INV_MATRIX_BEGIN,
            INV_MATRIX_END,
            expected_columns=12,
            label="INVARIANTS-TRACEABILITY-MATRIX",
        )
    except ValueError as exc:
        errors.append(str(exc))
        inv_rows = []

    inv_ids_found: list[str] = []
    for row in inv_rows:
        inv_id = row[0].strip("`")
        status_cell = row[1].strip("`")
        planes_cell, modules_cell, threats_cell = row[2], row[3], row[4]
        enforcement_cell, contract_cell, android_surface_cell = row[5], row[6], row[7]
        neg_test_cell, expected_res_cell, evidence_cell, acceptance_cell = (
            row[8],
            row[9],
            row[10],
            row[11],
        )
        inv_ids_found.append(inv_id)
        if status_cell != "SPECIFIED_ONLY":
            errors.append(
                f"matriz-invariantes: {inv_id} com status inválido {status_cell!r} (esperado SPECIFIED_ONLY)"
            )
        if not re.search(r"P(?:10|[1-9])", planes_cell):
            errors.append(f"matriz-invariantes: {inv_id} sem plano mapeado")
        if not re.search(r"C\d{2}\.\d{2}", modules_cell):
            errors.append(f"matriz-invariantes: {inv_id} sem módulo C01..C10 mapeado")
        if not re.search(r"AND-T\d{2}", threats_cell):
            errors.append(f"matriz-invariantes: {inv_id} sem ameaça AND-T* mapeada")
        if not enforcement_cell:
            errors.append(f"matriz-invariantes: {inv_id} sem enforcement definido")
        if "com.arkhe.android.update" not in contract_cell:
            errors.append(f"matriz-invariantes: {inv_id} sem contrato com.arkhe.android.update")
        if not re.search(r"AOSP-S\d{2}", android_surface_cell):
            errors.append(f"matriz-invariantes: {inv_id} sem superfície AOSP-S* mapeada")
        matched_surfaces = [s for s in REQUIRED_AOSP_SURFACES if s in android_surface_cell]
        if not matched_surfaces:
            errors.append(f"matriz-invariantes: {inv_id} sem superfície AOSP canônica mapeada")
        seen_aosp_surfaces.update(matched_surfaces)
        if not re.search(r"AND-NT-\d{3}", neg_test_cell):
            errors.append(f"matriz-invariantes: {inv_id} sem teste negativo AND-NT-* mapeado")
        if not expected_res_cell:
            errors.append(f"matriz-invariantes: {inv_id} sem resultado esperado definido")
        if not re.search(r"EV-\d{2}", evidence_cell):
            errors.append(f"matriz-invariantes: {inv_id} sem classe de evidência EV-* mapeada")
        if "Nível" not in acceptance_cell or not re.search(r"AND-HD-\d{2}", acceptance_cell):
            errors.append(
                f"matriz-invariantes: {inv_id} sem critério de aceitação com Nível e AND-HD-*"
            )

    missing_invs = sorted(set(REQUIRED_INVARIANTS) - set(inv_ids_found))
    if missing_invs:
        errors.append(f"matriz-invariantes: invariantes ausentes: {missing_invs}")
    if len(inv_ids_found) != len(set(inv_ids_found)):
        errors.append("matriz-invariantes: identificadores de invariantes duplicados")

    # 6. Cobertura 100% das 28 Ameaças ligadas a AND-NT-001..AND-NT-028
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
    threat_linked_nt_ids: set[str] = set()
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
        if not matched_surfaces or not re.search(r"AOSP-S\d{2}", aosp_cell):
            errors.append(f"matriz-ameaças: {thr_id} sem superfície AOSP canônica/AOSP-S* mapeada")
        seen_aosp_surfaces.update(matched_surfaces)
        if not enforcement_cell:
            errors.append(f"matriz-ameaças: {thr_id} sem enforcement principal definido")
        nt_matches = re.findall(r"AND-NT-\d{3}", neg_test_cell)
        if not nt_matches:
            errors.append(f"matriz-ameaças: {thr_id} sem teste negativo AND-NT-* vinculado")
        threat_linked_nt_ids.update(nt_matches)
        if "Nível" not in levels_cell:
            errors.append(f"matriz-ameaças: {thr_id} sem nível de verificação mapeado")
        if not re.search(r"AND-HD-\d{2}", hd_cell):
            errors.append(f"matriz-ameaças: {thr_id} sem domínio de homologação mapeado")
        if not re.search(r"EV-\d{2}", evidence_cell):
            errors.append(f"matriz-ameaças: {thr_id} sem classe de evidência EV-* mapeada")

    missing_threats = sorted(set(REQUIRED_THREATS) - set(thr_ids_found))
    if missing_threats:
        errors.append(f"matriz-ameaças: ameaças ausentes: {missing_threats}")
    if len(thr_ids_found) != len(set(thr_ids_found)):
        errors.append("matriz-ameaças: identificadores de ameaças duplicados")

    missing_linked_nt = sorted(set(REQUIRED_NEGATIVE_TESTS) - threat_linked_nt_ids)
    if missing_linked_nt:
        errors.append(
            f"matriz-ameaças: testes negativos não vinculados na tabela de ameaças: {missing_linked_nt}"
        )

    missing_surfaces = sorted(set(REQUIRED_AOSP_SURFACES) - seen_aosp_surfaces)
    if missing_surfaces:
        errors.append(f"matriz: superfícies AOSP obrigatórias sem cobertura: {missing_surfaces}")

    # 6.1 Resultados permitidos e Catálogo completo dos 28 Testes Negativos (AND-NT-001..AND-NT-028)
    for outcome in REQUIRED_NEGATIVE_TEST_OUTCOMES:
        if f"`{outcome}`" not in matrix_content:
            errors.append(f"matriz-testes-negativos: resultado permitido ausente: {outcome}")

    try:
        nt_rows = _parse_markdown_table(
            matrix_content,
            NEG_TESTS_BEGIN,
            NEG_TESTS_END,
            expected_columns=8,
            label="NEGATIVE-TESTS-CATALOG",
        )
    except ValueError as exc:
        errors.append(str(exc))
        nt_rows = []

    nt_ids_found: list[str] = []
    nt_threats_covered: set[str] = set()
    for row in nt_rows:
        nt_id = row[0].strip("`")
        nt_thr = row[1].strip("`")
        nt_inv = row[2].strip("`")
        precond, adv_input, expected_out, ev_cls = row[3], row[4], row[5], row[6]
        cur_state = row[7].strip("`")
        nt_ids_found.append(nt_id)
        if not re.fullmatch(r"AND-T\d{2}", nt_thr):
            errors.append(f"catálogo-testes-negativos: {nt_id} sem ameaça AND-T* válida")
        else:
            nt_threats_covered.add(nt_thr)
        if not re.fullmatch(r"AND-I\d{2}", nt_inv):
            errors.append(f"catálogo-testes-negativos: {nt_id} sem invariante AND-I* válido")
        if not precond or not adv_input or not expected_out:
            errors.append(
                f"catálogo-testes-negativos: {nt_id} com pré-condição, entrada adversarial ou resultado esperado vazio"
            )
        if not re.search(r"EV-\d{2}", ev_cls):
            errors.append(f"catálogo-testes-negativos: {nt_id} sem classe de evidência EV-*")
        if cur_state != "NOT_RUN":
            errors.append(
                f"catálogo-testes-negativos: {nt_id} com estado atual inválido {cur_state!r} (esperado NOT_RUN)"
            )

    missing_nt = sorted(set(REQUIRED_NEGATIVE_TESTS) - set(nt_ids_found))
    if missing_nt:
        errors.append(f"catálogo-testes-negativos: testes negativos ausentes: {missing_nt}")
    if len(nt_ids_found) != len(set(nt_ids_found)):
        errors.append("catálogo-testes-negativos: identificadores AND-NT-* duplicados")
    missing_nt_threats = sorted(set(REQUIRED_THREATS) - nt_threats_covered)
    if missing_nt_threats:
        errors.append(
            f"catálogo-testes-negativos: ameaças sem cobertura no catálogo: {missing_nt_threats}"
        )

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

    # 8. Contratos AIDL (9 contratos, 10 restrições, 8 ausências deliberadas)
    try:
        aidl_rows = _parse_markdown_table(
            matrix_content,
            AIDL_CONTRACTS_BEGIN,
            AIDL_CONTRACTS_END,
            expected_columns=7,
            label="AIDL-CONTRACTS-MATRIX",
        )
    except ValueError as exc:
        errors.append(str(exc))
        aidl_rows = []

    aidl_names_found = [row[0].strip("`") for row in aidl_rows]
    missing_aidl = sorted(set(REQUIRED_AIDL_CONTRACTS) - set(aidl_names_found))
    if missing_aidl:
        errors.append(f"matriz-aidl: contratos AIDL obrigatórios ausentes: {missing_aidl}")
    if len(aidl_names_found) != len(set(aidl_names_found)):
        errors.append("matriz-aidl: contratos AIDL duplicados")
    for row in aidl_rows:
        if row[6].strip("`") != "SPECIFIED_ONLY":
            errors.append(f"matriz-aidl: contrato {row[0]} sem status SPECIFIED_ONLY ({row[6]!r})")

    try:
        constraint_rows = _parse_markdown_table(
            matrix_content,
            AIDL_CONSTRAINTS_BEGIN,
            AIDL_CONSTRAINTS_END,
            expected_columns=3,
            label="AIDL-CONTRACT-CONSTRAINTS",
        )
    except ValueError as exc:
        errors.append(str(exc))
        constraint_rows = []

    constraint_ids = [row[0].strip("`") for row in constraint_rows]
    missing_constraints = sorted(set(REQUIRED_AIDL_CONSTRAINTS) - set(constraint_ids))
    if missing_constraints:
        errors.append(f"matriz-aidl-restrições: restrições ausentes: {missing_constraints}")

    try:
        absence_rows = _parse_markdown_table(
            matrix_content,
            AIDL_ABSENCES_BEGIN,
            AIDL_ABSENCES_END,
            expected_columns=4,
            label="AIDL-DELIBERATE-ABSENCES",
        )
    except ValueError as exc:
        errors.append(str(exc))
        absence_rows = []

    absences_found = {row[1].strip("`") for row in absence_rows}
    missing_absences = [
        item for item in REQUIRED_AIDL_DELIBERATE_ABSENCES if item not in absences_found
    ]
    if missing_absences:
        errors.append(f"matriz-aidl-ausências: ausências deliberadas ausentes: {missing_absences}")
    if len(absence_rows) != 8:
        errors.append(
            f"matriz-aidl-ausências: esperado exatamente 8 ausências deliberadas, encontrado {len(absence_rows)}"
        )

    # 9. 15 Superfícies AOSP (AOSP-S01..AOSP-S15)
    try:
        aosp_rows = _parse_markdown_table(
            matrix_content,
            AOSP_SURFACES_BEGIN,
            AOSP_SURFACES_END,
            expected_columns=6,
            label="AOSP-SURFACES-MATRIX",
        )
    except ValueError as exc:
        errors.append(str(exc))
        aosp_rows = []

    aosp_ids_found = [row[0].strip("`") for row in aosp_rows]
    missing_aosp_ids = sorted(set(REQUIRED_AOSP_SURFACE_IDS) - set(aosp_ids_found))
    if missing_aosp_ids:
        errors.append(f"matriz-aosp: superfícies AOSP-S* ausentes: {missing_aosp_ids}")
    if len(aosp_ids_found) != len(set(aosp_ids_found)):
        errors.append("matriz-aosp: superfícies AOSP-S* duplicadas")
    aosp_block_text = "\n".join(" | ".join(row) for row in aosp_rows)
    for token in REQUIRED_AOSP_EXTENDED_TOKENS:
        if token not in aosp_block_text:
            errors.append(f"matriz-aosp: superfície/conceito AOSP obrigatório ausente: {token}")

    # 10. 18 Classes de Evidência (EV-01..EV-18) e critérios para VERIFIED_IN_SCOPE
    try:
        ev_rows = _parse_markdown_table(
            matrix_content,
            EVIDENCE_BEGIN,
            EVIDENCE_END,
            expected_columns=5,
            label="EVIDENCE-CLASSES-MATRIX",
        )
    except ValueError as exc:
        errors.append(str(exc))
        ev_rows = []

    ev_ids_found = [row[0].strip("`") for row in ev_rows]
    missing_ev = sorted(set(REQUIRED_EVIDENCE_CLASSES) - set(ev_ids_found))
    if missing_ev:
        errors.append(f"matriz-evidências: classes EV-* ausentes: {missing_ev}")
    if len(ev_ids_found) != len(set(ev_ids_found)):
        errors.append("matriz-evidências: classes EV-* duplicadas")
    if "Critérios Explícitos para Promoção a `VERIFIED_IN_SCOPE`" not in matrix_content:
        errors.append(
            "matriz-evidências: seção de critérios explícitos para promoção a VERIFIED_IN_SCOPE ausente"
        )

    # 11. 13 Estados de Recuperação (UNINITIALIZED..QUARANTINED)
    try:
        rec_rows = _parse_markdown_table(
            matrix_content,
            RECOVERY_BEGIN,
            RECOVERY_END,
            expected_columns=9,
            label="RECOVERY-STATES-MATRIX",
        )
    except ValueError as exc:
        errors.append(str(exc))
        rec_rows = []

    rec_states_found = [row[0].strip("`") for row in rec_rows]
    missing_rec = sorted(set(REQUIRED_RECOVERY_STATES) - set(rec_states_found))
    if missing_rec:
        errors.append(f"matriz-recuperação: estados de recuperação ausentes: {missing_rec}")
    if len(rec_states_found) != 13 or len(rec_states_found) != len(set(rec_states_found)):
        errors.append(
            f"matriz-recuperação: esperado exatamente 13 estados únicos, encontrado {len(rec_states_found)}"
        )
    for row in rec_rows:
        st_name = row[0].strip("`")
        if (
            not re.search(r"AND-I\d{2}", row[2])
            or not re.search(r"AND-T\d{2}", row[3])
            or not re.search(r"C\d{2}\.\d{2}", row[4])
            or not re.search(r"AOSP-S\d{2}", row[5])
            or not re.search(r"AND-NT-\d{3}", row[6])
            or not re.search(r"EV-\d{2}", row[7])
        ):
            errors.append(f"matriz-recuperação: estado {st_name} com rastreabilidade incompleta")

    # 12. 12 Regras de Cobertura (COV-01..COV-12)
    try:
        cov_rows = _parse_markdown_table(
            matrix_content,
            COVERAGE_BEGIN,
            COVERAGE_END,
            expected_columns=3,
            label="COVERAGE-RULES-MATRIX",
        )
    except ValueError as exc:
        errors.append(str(exc))
        cov_rows = []

    cov_ids_found = [row[0].strip("`") for row in cov_rows]
    missing_cov = sorted(set(REQUIRED_COVERAGE_RULES) - set(cov_ids_found))
    if missing_cov:
        errors.append(f"matriz-cobertura: regras COV-* ausentes: {missing_cov}")

    # 13. 15 Bloqueios de Rastreabilidade (AND-TR-B01..AND-TR-B15)
    try:
        tr_blk_rows = _parse_markdown_table(
            matrix_content,
            TR_BLOCKERS_BEGIN,
            TR_BLOCKERS_END,
            expected_columns=4,
            label="TRACEABILITY-BLOCKERS-MATRIX",
        )
    except ValueError as exc:
        errors.append(str(exc))
        tr_blk_rows = []

    tr_blk_ids = [row[0].strip("`") for row in tr_blk_rows]
    missing_tr_blk = sorted(set(REQUIRED_TRACEABILITY_BLOCKERS) - set(tr_blk_ids))
    if missing_tr_blk:
        errors.append(f"matriz-bloqueios: bloqueios AND-TR-B* ausentes: {missing_tr_blk}")
    for row in tr_blk_rows:
        if row[3].strip("`") != "OPEN_BLOCKER":
            errors.append(
                f"matriz-bloqueios: bloqueio {row[0]} sem status OPEN_BLOCKER ({row[3]!r})"
            )

    # 14. Gates A-D (Gate C e Gate D explicitamente NOT_AUTHORIZED)
    try:
        gate_rows = _parse_markdown_table(
            matrix_content,
            GATES_BEGIN,
            GATES_END,
            expected_columns=5,
            label="TRACEABILITY-GATES-MATRIX",
        )
    except ValueError as exc:
        errors.append(str(exc))
        gate_rows = []

    gate_states = {row[0].strip("`"): row[4].strip("`") for row in gate_rows}
    missing_gates = [g for g in REQUIRED_GATES if g not in gate_states]
    if missing_gates:
        errors.append(f"matriz-gates: gates obrigatórios ausentes: {missing_gates}")
    for blocked_gate in ("Gate C", "Gate D"):
        if gate_states.get(blocked_gate) != "NOT_AUTHORIZED":
            errors.append(
                f"matriz-gates: {blocked_gate} deve permanecer NOT_AUTHORIZED (encontrado {gate_states.get(blocked_gate)!r})"
            )

    # 15. Seções obrigatórias de auditoria, limitações conhecidas, regras de mudança e próximo artefato
    for section_heading in (
        "### 8.1 Auditoria",
        "### 8.2 Limitações Conhecidas",
        "### 8.3 Regras de Mudança",
        "### 8.4 Próximo Artefato Recomendado",
    ):
        if section_heading not in matrix_content:
            errors.append(f"matriz-governança: seção obrigatória ausente: {section_heading}")

    # 15.1 Paridade de AND-TR-B02 e Seção 8.4 com o contrato de identidade já especificado
    try:
        validate_matrix_tr_b02_identity_contract_status(matrix_content)
    except ValueError as exc:
        errors.append(str(exc))

    # 16. Paridade direta com o enum fechado de vereditos em AOS-AUTH-001.schema.json
    aos_auth_verdicts = _load_aos_auth_decision_enum(repo_root)
    _check_aos_auth_verdict_parity("arquitetura", arch_content, aos_auth_verdicts, errors)
    _check_aos_auth_verdict_parity("matriz", matrix_content, aos_auth_verdicts, errors)

    # 17. Proibição de seleção indevida de hardware/SoC e alegações falsas em ambos os docs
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

    arch_original = arch_copy.read_text(encoding="utf-8")
    arch_copy.write_text(arch_original.replace(removed_invariant, "REMOVED_INV"), encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)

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

    arch_original = arch_copy.read_text(encoding="utf-8")
    arch_copy.write_text(arch_original.replace(removed_threat, "REMOVED_THR"), encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)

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
        "GATE_C_AUTHORIZED",
        "GATE_D_AUTHORIZED",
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


@pytest.mark.parametrize(
    ("token_to_remove", "expected_error"),
    [
        (REQUIRED_MATRIX_VERDICT, "marcador/veredito/trava/axioma"),
        ("Testes negativos = 28_DEFINED_NOT_RUN", "dimensões explícitas ausentes"),
        ("Cobertura de código = NOT_APPLICABLE_NOT_IMPLEMENTED", "dimensões explícitas ausentes"),
        ("VERIFIED_IN_SCOPE", "estados de rastreabilidade ausentes"),
        (REQUIRED_NEXT_ARTIFACT, "marcador/veredito/trava/axioma"),
        ("IDENTITY != AUTHORITY", "marcador/veredito/trava/axioma"),
        ("TRANSPORT != AUTHORIZATION", "marcador/veredito/trava/axioma"),
        ("IArkheUpdateCallback", "contratos AIDL obrigatórios ausentes"),
        ("applyPayload", "ausências deliberadas ausentes"),
        ("modificação de GKI", "ausências deliberadas ausentes"),
        ("AOSP-S07", "superfícies AOSP-S\\* ausentes"),
        ("EV-18", "classes EV-\\* ausentes"),
        ("QUARANTINED", "estados de recuperação ausentes"),
        ("COV-12", "regras COV-\\* ausentes"),
        ("AND-TR-B15", "bloqueios AND-TR-B\\* ausentes"),
    ],
)
def test_fails_closed_when_addendum_normative_element_removed(
    tmp_path: Path,
    token_to_remove: str,
    expected_error: str,
) -> None:
    """Remover qualquer elemento normativo do adendo deve falhar fechado imediatamente."""
    _, matrix_copy = _clone_docs_to_tmp(tmp_path)
    mutated = matrix_copy.read_text(encoding="utf-8").replace(token_to_remove, "REMOVED_TOKEN")
    matrix_copy.write_text(mutated, encoding="utf-8")
    with pytest.raises(ValueError, match=expected_error):
        validate_android_arkhe_architecture_and_traceability(tmp_path)


def test_fails_closed_when_negative_test_removed_or_marked_passed(tmp_path: Path) -> None:
    """Remover AND-NT-014 ou marcá-lo falsamente como PASS deve falhar fechado."""
    _, matrix_copy = _clone_docs_to_tmp(tmp_path)
    original = matrix_copy.read_text(encoding="utf-8")

    # Mutação 1: remover linha do catálogo de testes negativos
    lines_without_nt = [
        line for line in original.splitlines() if not line.startswith("| `AND-NT-014` |")
    ]
    matrix_copy.write_text("\n".join(lines_without_nt) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="testes negativos ausentes"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)

    # Mutação 2: adulterar estado atual de NOT_RUN para PASS
    mutated_pass = original.replace(
        "| `EV-05`, `EV-10` | `NOT_RUN` |",
        "| `EV-05`, `EV-10` | `PASS` |",
        1,
    )
    matrix_copy.write_text(mutated_pass, encoding="utf-8")
    with pytest.raises(ValueError, match="estado atual inválido"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)


@pytest.mark.parametrize("gate_name", ["Gate C", "Gate D"])
def test_fails_closed_when_gate_c_or_d_is_authorized(
    tmp_path: Path,
    gate_name: str,
) -> None:
    """Alterar Gate C ou Gate D de NOT_AUTHORIZED para READY_FOR_REVIEW deve falhar fechado."""
    _, matrix_copy = _clone_docs_to_tmp(tmp_path)
    lines = matrix_copy.read_text(encoding="utf-8").splitlines()
    mutated_lines = [
        line.replace("| `NOT_AUTHORIZED` |", "| `READY_FOR_REVIEW` |")
        if line.startswith(f"| `{gate_name}` |")
        else line
        for line in lines
    ]
    matrix_copy.write_text("\n".join(mutated_lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match=f"{gate_name} deve permanecer NOT_AUTHORIZED"):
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


def validate_cross_contract_id_disjointness_and_equivalence(repo_root: Path) -> None:
    """Valida disjunção de IDs entre matriz, contrato de delegação e protocolo de homologação."""
    matrix_path = repo_root / MATRIX_REL_PATH
    delegation_path = repo_root / DELEGATION_CONTRACT_REL_PATH
    homologation_path = repo_root / HOMOLOGATION_CONTRACT_REL_PATH

    for label, path in (
        ("matriz de rastreabilidade", matrix_path),
        ("contrato de delegação/revogação", delegation_path),
        ("protocolo de homologação", homologation_path),
    ):
        if not path.is_file():
            raise ValueError(f"FAIL_CLOSED: {label} ausente: {path.as_posix()}")

    matrix_content = matrix_path.read_text(encoding="utf-8")
    delegation_content = delegation_path.read_text(encoding="utf-8")
    homologation_content = homologation_path.read_text(encoding="utf-8")
    errors: list[str] = []

    # 1. Disjunção estrita entre AND-NT-001..028 (matriz) e AND-DR-NT-001..020 (delegação)
    try:
        matrix_nt_rows = _parse_markdown_table(
            matrix_content,
            NEG_TESTS_BEGIN,
            NEG_TESTS_END,
            expected_columns=8,
            label="NEGATIVE-TESTS-CATALOG",
        )
    except ValueError as exc:
        errors.append(str(exc))
        matrix_nt_rows = []

    try:
        delegation_nt_rows = _parse_markdown_table(
            delegation_content,
            DELEGATION_SEC_TESTS_BEGIN,
            DELEGATION_SEC_TESTS_END,
            expected_columns=4,
            label="SECURITY-TESTS-TABLE",
        )
    except ValueError as exc:
        errors.append(str(exc))
        delegation_nt_rows = []

    matrix_nt_ids = [row[0].strip("`") for row in matrix_nt_rows]
    delegation_nt_ids = [row[0].strip("`") for row in delegation_nt_rows]

    collisions = sorted(set(matrix_nt_ids) & set(delegation_nt_ids))
    if collisions:
        errors.append(
            f"colisão de IDs de testes negativos entre matriz e contrato de delegação: {collisions}"
        )
    if tuple(delegation_nt_ids) != REQUIRED_DELEGATION_NEGATIVE_TESTS:
        errors.append(
            "contrato de delegação deve usar estritamente o namespace disjunto "
            f"AND-DR-NT-001..AND-DR-NT-020 (encontrado {delegation_nt_ids})"
        )

    # 2. Equivalência completa AND-HD-01..16 <-> DOM-01..16 no protocolo de homologação
    try:
        domain_equiv_rows = _parse_markdown_table(
            homologation_content,
            DOMAIN_EQUIV_BEGIN,
            DOMAIN_EQUIV_END,
            expected_columns=4,
            label="DOMAIN-EQUIVALENCE-TABLE",
        )
    except ValueError as exc:
        errors.append(str(exc))
        domain_equiv_rows = []

    equiv_hd_ids = [row[0].strip("`") for row in domain_equiv_rows]
    equiv_dom_ids: set[str] = set()
    for row in domain_equiv_rows:
        equiv_dom_ids.update(re.findall(r"DOM-\d{2}", row[2]))

    missing_hd = sorted(set(REQUIRED_HOMOLOGATION_DOMAINS) - set(equiv_hd_ids))
    if missing_hd:
        errors.append(f"equivalência de domínios: AND-HD-* ausentes na homologação: {missing_hd}")
    if len(equiv_hd_ids) != len(set(equiv_hd_ids)):
        errors.append("equivalência de domínios: AND-HD-* duplicados na tabela de equivalência")

    missing_dom = sorted(set(REQUIRED_HOMOLOGATION_PROTOCOL_DOMAINS) - equiv_dom_ids)
    if missing_dom:
        errors.append(f"equivalência de domínios: DOM-* ausentes na homologação: {missing_dom}")
    if not set(equiv_hd_ids).isdisjoint(equiv_dom_ids):
        errors.append("equivalência de domínios: namespaces AND-HD-* e DOM-* devem ser disjuntos")

    # 3. Reconciliação explícita de bloqueios AND-B04..B07/B15 (e B08/B09/B16) na homologação
    try:
        blocker_equiv_rows = _parse_markdown_table(
            homologation_content,
            BLOCKER_EQUIV_BEGIN,
            BLOCKER_EQUIV_END,
            expected_columns=4,
            label="BLOCKER-EQUIVALENCE-TABLE",
        )
    except ValueError as exc:
        errors.append(str(exc))
        blocker_equiv_rows = []

    equiv_blocker_ids = [row[0].strip("`") for row in blocker_equiv_rows]
    missing_blockers = sorted(
        set(REQUIRED_RECONCILED_HOMOLOGATION_BLOCKERS) - set(equiv_blocker_ids)
    )
    if missing_blockers:
        errors.append(
            f"equivalência de bloqueios: IDs AND-B* ausentes na homologação: {missing_blockers}"
        )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: colisão de IDs ou quebra de equivalência entre contratos Android 17:\n"
            f" - {joined}"
        )


def test_no_id_collision_with_delegation_and_homologation_contracts() -> None:
    """Teste consumidor fail-closed: garante disjunção de IDs e equivalência entre contratos."""
    validate_cross_contract_id_disjointness_and_equivalence(REPO_ROOT)


def test_fails_closed_when_delegation_id_collides_or_homologation_equivalence_removed(
    tmp_path: Path,
) -> None:
    """Reintroduzir colisão AND-NT-001 ou remover equivalência AND-HD/AND-B deve falhar fechado."""
    for rel_path in (
        MATRIX_REL_PATH,
        DELEGATION_CONTRACT_REL_PATH,
        HOMOLOGATION_CONTRACT_REL_PATH,
    ):
        target = tmp_path / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text((REPO_ROOT / rel_path).read_text(encoding="utf-8"), encoding="utf-8")

    # Mutação 1: colisão de ID AND-NT-001 no contrato de delegação
    delegation_copy = tmp_path / DELEGATION_CONTRACT_REL_PATH
    delegation_original = delegation_copy.read_text(encoding="utf-8")
    delegation_copy.write_text(
        delegation_original.replace("| `AND-DR-NT-001` |", "| `AND-NT-001` |", 1),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="colisão de IDs"):
        validate_cross_contract_id_disjointness_and_equivalence(tmp_path)
    delegation_copy.write_text(delegation_original, encoding="utf-8")

    # Mutação 2: remover equivalência de AND-HD-01 na homologação
    homologation_copy = tmp_path / HOMOLOGATION_CONTRACT_REL_PATH
    homologation_original = homologation_copy.read_text(encoding="utf-8")
    homologation_copy.write_text(
        homologation_original.replace("| `AND-HD-01` |", "| `REMOVED_HD` |", 1),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="AND-HD-01"):
        validate_cross_contract_id_disjointness_and_equivalence(tmp_path)

    # Mutação 3: remover equivalência de AND-B07 na homologação
    homologation_copy.write_text(
        homologation_original.replace("| `AND-B07` |", "| `REMOVED_BLK` |", 1),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="AND-B07"):
        validate_cross_contract_id_disjointness_and_equivalence(tmp_path)


@pytest.mark.parametrize("removed_gki_inv", ["AND-GKI-I01", "AND-GKI-I06", "AND-GKI-I08"])
def test_fails_closed_when_and_b08_gki_invariant_removed(
    tmp_path: Path,
    removed_gki_inv: str,
) -> None:
    """Remover qualquer invariante AND-GKI-I* da subseção AND-B08 deve falhar fechado."""
    arch_copy, _ = _clone_docs_to_tmp(tmp_path)
    lines = [
        line
        for line in arch_copy.read_text(encoding="utf-8").splitlines()
        if not line.startswith(f"| `{removed_gki_inv}` |")
    ]
    arch_copy.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invariantes AND-GKI-I\\* ausentes"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)


def test_fails_closed_when_and_b08_gki_negative_test_removed_or_marked_passed(
    tmp_path: Path,
) -> None:
    """Remover AND-GKI-NT-004 ou marcá-lo falsamente como PASS deve falhar fechado."""
    arch_copy, _ = _clone_docs_to_tmp(tmp_path)
    original = arch_copy.read_text(encoding="utf-8")

    lines_without_nt = [line for line in original.splitlines() if "`AND-GKI-NT-004`" not in line]
    arch_copy.write_text("\n".join(lines_without_nt) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="testes negativos AND-GKI-NT-\\* ausentes"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)

    mutated_pass = "\n".join(
        line.replace("| `NOT_RUN` |", "| `PASS` |") if "`AND-GKI-NT-004`" in line else line
        for line in original.splitlines()
    )
    arch_copy.write_text(mutated_pass + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="status inválido 'PASS'"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)


@pytest.mark.parametrize("removed_bridge", ["A17-B03", "GM-I02", "userspace-only"])
def test_fails_closed_when_and_b08_readonly_bridge_or_userspace_rule_removed(
    tmp_path: Path,
    removed_bridge: str,
) -> None:
    """Remover a ponte read-only (A17-B03/GM-I02) ou regra userspace-only falha fechado."""
    arch_copy, _ = _clone_docs_to_tmp(tmp_path)
    arch_copy.write_text(
        arch_copy.read_text(encoding="utf-8").replace(removed_bridge, "REMOVED_TOKEN"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="arquitetura-AND-B08"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)


def validate_matrix_tr_b02_identity_contract_status(matrix_content: str) -> None:
    """Valida que AND-TR-B02 e Seção 8.4 refletem o contrato de identidade já especificado."""
    errors: list[str] = []

    tr_blk_rows = _parse_markdown_table(
        matrix_content,
        TR_BLOCKERS_BEGIN,
        TR_BLOCKERS_END,
        expected_columns=4,
        label="TRACEABILITY-BLOCKERS-MATRIX",
    )
    tr_b02_rows = [row for row in tr_blk_rows if row[0].strip("`") == "AND-TR-B02"]
    if len(tr_b02_rows) != 1:
        errors.append(
            "AND-TR-B02: entrada única obrigatória ausente em TRACEABILITY-BLOCKERS-MATRIX"
        )
    else:
        tr_b02_row = tr_b02_rows[0]
        tr_b02_text = " | ".join(tr_b02_row)
        if tr_b02_row[3].strip("`") != "OPEN_BLOCKER":
            errors.append(
                f"AND-TR-B02: status deve permanecer OPEN_BLOCKER (encontrado {tr_b02_row[3]!r})"
            )
        for obsolete_phrase in (
            "Contrato de identidade e confiança Binder pendente",
            "Publicação e revisão de",
        ):
            if obsolete_phrase in tr_b02_text:
                errors.append(
                    f"AND-TR-B02: texto obsoleto de pendência de publicação detectado: {obsolete_phrase!r}"
                )
        for required_token in (
            REQUIRED_NEXT_ARTIFACT,
            IDENTITY_CONTRACT_REL_PATH.as_posix(),
            "IDENTITY_CONTRACT=SPECIFIED_DRAFT",
            "AND-ID-B01..AND-ID-B15",
        ):
            if required_token not in tr_b02_text:
                errors.append(
                    f"AND-TR-B02: referência obrigatória ao contrato já especificado ausente: {required_token}"
                )

    sec_84_marker = "### 8.4 Próximo Artefato Recomendado"
    sec_84_idx = matrix_content.find(sec_84_marker)
    if sec_84_idx == -1:
        errors.append("Seção 8.4: cabeçalho obrigatório ausente na matriz de rastreabilidade")
    else:
        next_sec_idx = matrix_content.find("\n## 9.", sec_84_idx)
        sec_84_block = (
            matrix_content[sec_84_idx:next_sec_idx]
            if next_sec_idx != -1
            else matrix_content[sec_84_idx:]
        )
        for required_token in (
            "já foi publicado",
            "rascunho normativo",
            REQUIRED_NEXT_ARTIFACT,
            IDENTITY_CONTRACT_REL_PATH.as_posix(),
            "IDENTITY_CONTRACT=SPECIFIED_DRAFT",
            "AND-TR-B02",
            "OPEN_BLOCKER",
            "AND-ID-B01..AND-ID-B15",
        ):
            if required_token not in sec_84_block:
                errors.append(
                    f"Seção 8.4: referência obrigatória ao contrato já especificado ausente: {required_token}"
                )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: AND-TR-B02 / Seção 8.4 desatualizados na matriz de rastreabilidade:\n"
            f" - {joined}"
        )


def test_matrix_tr_b02_reflects_specified_identity_contract(tmp_path: Path) -> None:
    """Garante que AND-TR-B02 e Seção 8.4 refletem o contrato de identidade já publicado e falham fechado se revertidos."""
    identity_doc = REPO_ROOT / IDENTITY_CONTRACT_REL_PATH
    assert identity_doc.is_file(), f"Contrato esperado ausente: {IDENTITY_CONTRACT_REL_PATH}"
    assert "IDENTITY_CONTRACT=SPECIFIED_DRAFT" in identity_doc.read_text(encoding="utf-8")

    matrix_content = (REPO_ROOT / MATRIX_REL_PATH).read_text(encoding="utf-8")
    validate_matrix_tr_b02_identity_contract_status(matrix_content)

    # Mutação 1: reverter AND-TR-B02 para texto obsoleto deve falhar fechado
    _, matrix_copy = _clone_docs_to_tmp(tmp_path)
    obsolete_tr_b02_line = (
        "| `AND-TR-B02` | Contrato de identidade e confiança Binder pendente | "
        "Publicação e revisão de `ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1`. | "
        "`OPEN_BLOCKER` |"
    )
    reverted_tr_b02 = "\n".join(
        obsolete_tr_b02_line if line.startswith("| `AND-TR-B02` |") else line
        for line in matrix_content.splitlines()
    )
    with pytest.raises(ValueError, match="AND-TR-B02"):
        validate_matrix_tr_b02_identity_contract_status(reverted_tr_b02)

    matrix_copy.write_text(reverted_tr_b02 + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="AND-TR-B02"):
        validate_android_arkhe_architecture_and_traceability(tmp_path)

    # Mutação 2: remover estado publicado da Seção 8.4 deve falhar fechado
    reverted_sec_84 = matrix_content.replace(
        "já foi publicado",
        "pendente de publicação",
    )
    with pytest.raises(ValueError, match="Seção 8.4"):
        validate_matrix_tr_b02_identity_contract_status(reverted_sec_84)


def _load_registered_android17_contracts(repo_root: Path) -> dict[str, tuple[str, str]]:
    """Carrega o mapa fechado de 17 contratos registrados em android17-id-registry-and-reconciliation-v0.1.json."""
    registry_path = repo_root / ID_REGISTRY_REL_PATH
    if not registry_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: registro canônico de IDs ausente: {ID_REGISTRY_REL_PATH.as_posix()}"
        )
    try:
        registry = json.loads(registry_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"FAIL_CLOSED: JSON inválido em {ID_REGISTRY_REL_PATH.as_posix()}: {exc}"
        ) from exc

    documents = registry.get("documents")
    if not isinstance(documents, dict) or len(documents) != 17:
        raise ValueError(
            "FAIL_CLOSED: registro canônico deve conter exatamente 17 documentos em 'documents' "
            f"(encontrado {len(documents) if isinstance(documents, dict) else type(documents).__name__})"
        )

    expected: dict[str, tuple[str, str]] = {}
    for key, entry in documents.items():
        if not isinstance(entry, dict):
            raise ValueError(f"FAIL_CLOSED: entrada inválida para contrato registrado {key!r}")
        doc_id = entry.get("doc_id")
        doc_path = entry.get("path")
        if not isinstance(doc_id, str) or not doc_id.strip():
            raise ValueError(f"FAIL_CLOSED: doc_id ausente ou inválido para {key!r}")
        if not isinstance(doc_path, str) or not doc_path.strip():
            raise ValueError(f"FAIL_CLOSED: path ausente ou inválido para {key!r}")
        expected[key] = (doc_id.strip(), doc_path.strip())
    return expected


def validate_root_docs_registered_contracts_and_tr_b02_parity(repo_root: Path) -> None:
    """Valida paridade dos dois docs-raiz com os 17 contratos registrados e ausência de AND-TR-B02/Seção 8.4 defasados."""
    expected_contracts = _load_registered_android17_contracts(repo_root)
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

    for doc_label, content in (("arquitetura", arch_content), ("matriz", matrix_content)):
        if ID_REGISTRY_REL_PATH.as_posix() not in content:
            errors.append(
                f"{doc_label}: referência obrigatória ao registro {ID_REGISTRY_REL_PATH.as_posix()} ausente"
            )
        try:
            rows = _parse_markdown_table(
                content,
                REGISTERED_CONTRACTS_BEGIN,
                REGISTERED_CONTRACTS_END,
                expected_columns=4,
                label=f"{doc_label}-ANDROID17-REGISTERED-CONTRACTS",
            )
        except ValueError as exc:
            errors.append(str(exc))
            continue

        seen_keys: list[str] = []
        found_map: dict[str, tuple[str, str]] = {}
        for row in rows:
            key = row[0].strip("`")
            doc_id = row[1].strip("`")
            doc_path = row[2].strip("`")
            seen_keys.append(key)
            found_map[key] = (doc_id, doc_path)

        if len(seen_keys) != len(set(seen_keys)):
            errors.append(
                f"{doc_label}: chaves duplicadas na tabela ANDROID17-REGISTERED-CONTRACTS"
            )

        missing_keys = sorted(set(expected_contracts) - set(found_map))
        extra_keys = sorted(set(found_map) - set(expected_contracts))
        if missing_keys:
            errors.append(
                f"{doc_label}: contratos registrados ausentes na tabela de referências: {missing_keys}"
            )
        if extra_keys:
            errors.append(
                f"{doc_label}: chaves não registradas presentes na tabela de referências: {extra_keys}"
            )

        for key, (exp_doc_id, exp_path) in expected_contracts.items():
            if key not in found_map:
                continue
            got_doc_id, got_path = found_map[key]
            if got_doc_id != exp_doc_id or got_path != exp_path:
                errors.append(
                    f"{doc_label}: divergência para contrato {key!r}: "
                    f"esperado ({exp_doc_id!r}, {exp_path!r}), encontrado ({got_doc_id!r}, {got_path!r})"
                )

    # Validar AND-TR-B02 sem descrição defasada e preservando OPEN_BLOCKER
    try:
        tr_blk_rows = _parse_markdown_table(
            matrix_content,
            TR_BLOCKERS_BEGIN,
            TR_BLOCKERS_END,
            expected_columns=4,
            label="TRACEABILITY-BLOCKERS-MATRIX",
        )
    except ValueError as exc:
        errors.append(str(exc))
        tr_blk_rows = []

    tr_b02_rows = [row for row in tr_blk_rows if row[0].strip("`") == "AND-TR-B02"]
    if len(tr_b02_rows) != 1:
        errors.append("matriz-AND-TR-B02: linha única de AND-TR-B02 ausente na tabela de bloqueios")
    else:
        tr_b02_row = tr_b02_rows[0]
        tr_b02_text = " | ".join(tr_b02_row)
        if tr_b02_row[3].strip("`") != "OPEN_BLOCKER":
            errors.append(
                f"matriz-AND-TR-B02: status inválido {tr_b02_row[3]!r} (esperado OPEN_BLOCKER)"
            )
        for stale in STALE_TR_B02_PHRASES:
            if stale in tr_b02_text:
                errors.append(f"matriz-AND-TR-B02: descrição defasada detectada: {stale!r}")
        if "SPECIFIED_DRAFT" not in tr_b02_text or "publicado" not in tr_b02_text.lower():
            errors.append(
                "matriz-AND-TR-B02: deve refletir que ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1 já foi publicado em SPECIFIED_DRAFT"
            )

    # Validar alinhamento do cabeçalho (linha 12 — Próximo Artefato Recomendado)
    expected_count = len(expected_contracts)
    header_next_lines = [
        line
        for line in matrix_content.splitlines()
        if line.startswith("> - **Próximo Artefato Recomendado:**")
    ]
    if len(header_next_lines) != 1:
        errors.append(
            "matriz-cabeçalho: linha única '> - **Próximo Artefato Recomendado:**' ausente"
        )
    else:
        header_next_line = header_next_lines[0].strip()
        if header_next_line == f"> - **Próximo Artefato Recomendado:** `{REQUIRED_NEXT_ARTIFACT}`":
            errors.append(
                "matriz-cabeçalho: linha 'Próximo Artefato Recomendado' obsoleta "
                "(aponta isoladamente para contrato já publicado)"
            )
        for header_token in ("Gate A", "Gate B", "GM45K", "SPECIFIED_DRAFT"):
            if header_token not in header_next_line:
                errors.append(
                    f"matriz-cabeçalho: marco operacional obrigatório ausente na linha 12: {header_token}"
                )
        if "revisão independente" not in header_next_line.lower():
            errors.append(
                "matriz-cabeçalho: 'revisão independente' ausente na linha 'Próximo Artefato Recomendado'"
            )

    # Validar Seção 8.4 atualizada e sem texto defasado
    sec_8_4_marker = "### 8.4 Próximo Artefato Recomendado"
    sec_9_marker = "## 9. Preservação de Travas e Veredito Consolidado"
    sec_8_4_idx = matrix_content.find(sec_8_4_marker)
    sec_9_idx = matrix_content.find(sec_9_marker)
    if sec_8_4_idx == -1 or sec_9_idx == -1 or sec_9_idx <= sec_8_4_idx:
        errors.append("matriz-seção-8.4: delimitação da Seção 8.4 ausente ou inválida")
    else:
        sec_8_4_block = matrix_content[sec_8_4_idx:sec_9_idx]
        for stale in STALE_SECTION_8_4_PHRASES:
            if stale in sec_8_4_block:
                errors.append(f"matriz-seção-8.4: texto defasado detectado na Seção 8.4: {stale!r}")
        expected_count_phrase = f"**{expected_count} contratos registrados**"
        if expected_count_phrase not in sec_8_4_block:
            errors.append(
                "matriz-seção-8.4: contagem exata de contratos registrados divergente do registro "
                f"(esperado {expected_count_phrase!r})"
            )
        expected_heading_count = f"({expected_count} Artefatos Registrados)"
        if expected_heading_count not in sec_8_4_block:
            errors.append(
                "matriz-seção-8.4: subtítulo da tabela ANDROID17-REGISTERED-CONTRACTS diverge da "
                f"contagem do registro (esperado {expected_heading_count!r})"
            )
        for required_token in (
            REQUIRED_NEXT_ARTIFACT,
            "já foi publicado",
            "SPECIFIED_DRAFT",
            "Gate A",
            "Gate B",
            "GM45K",
            ID_REGISTRY_REL_PATH.as_posix(),
            "IDENTITY != AUTHORITY",
            "TRANSPORT != AUTHORIZATION",
            "OPEN_BLOCKER",
            "DEVICE_TARGET_NOT_SELECTED",
            "IMPLEMENTATION_NOT_AUTHORIZED",
            "FREEZE_NOT_AUTHORIZED",
        ):
            if required_token not in sec_8_4_block:
                errors.append(
                    f"matriz-seção-8.4: requisito obrigatório ausente na Seção 8.4: {required_token}"
                )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: divergência de paridade dos docs-raiz com os 17 contratos registrados "
            f"ou regressão em AND-TR-B02/Seção 8.4:\n - {joined}"
        )


def _clone_root_docs_and_registry_to_tmp(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Cria cópia isolada dos docs-raiz e do registro JSON em tmp_path para mutação negativa."""
    arch_target, matrix_target = _clone_docs_to_tmp(tmp_path)
    registry_target = tmp_path / ID_REGISTRY_REL_PATH
    registry_target.write_text(
        (REPO_ROOT / ID_REGISTRY_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    return arch_target, matrix_target, registry_target


def test_root_docs_reference_registered_contracts_and_no_stale_tr_b02() -> None:
    """Teste consumidor fail-closed: garante paridade dos 2 docs-raiz com os 17 contratos registrados e AND-TR-B02/Seção 8.4 atualizados."""
    validate_root_docs_registered_contracts_and_tr_b02_parity(REPO_ROOT)


@pytest.mark.parametrize(
    ("target_doc", "removed_contract_key"),
    [
        ("architecture", "gki_kmi_non_modification"),
        ("architecture", "gm45k_readonly_inventory_schema"),
        ("matrix", "identity_binder_trust"),
        ("matrix", "aos_bridge_mapping"),
    ],
)
def test_fails_closed_when_registered_contract_removed_from_root_docs(
    tmp_path: Path,
    target_doc: str,
    removed_contract_key: str,
) -> None:
    """Remover qualquer um dos 17 contratos registrados da tabela de referências falha fechado."""
    arch_copy, matrix_copy, _ = _clone_root_docs_and_registry_to_tmp(tmp_path)
    target = arch_copy if target_doc == "architecture" else matrix_copy
    lines = [
        line
        for line in target.read_text(encoding="utf-8").splitlines()
        if not line.startswith(f"| `{removed_contract_key}` |")
    ]
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="contratos registrados ausentes"):
        validate_root_docs_registered_contracts_and_tr_b02_parity(tmp_path)


def test_fails_closed_when_stale_tr_b02_or_section_8_4_reintroduced(tmp_path: Path) -> None:
    """Reintroduzir descrição defasada em AND-TR-B02 ou Seção 8.4 deve falhar fechado."""
    _, matrix_copy, _ = _clone_root_docs_and_registry_to_tmp(tmp_path)
    original = matrix_copy.read_text(encoding="utf-8")

    # Mutação 1: reintroduzir AND-TR-B02 defasado
    stale_tr_b02_lines = [
        "| `AND-TR-B02` | Contrato de identidade e confiança Binder pendente | Publicação e revisão de `ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1`. | `OPEN_BLOCKER` |"
        if line.startswith("| `AND-TR-B02` |")
        else line
        for line in original.splitlines()
    ]
    matrix_copy.write_text("\n".join(stale_tr_b02_lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="matriz-AND-TR-B02: descrição defasada detectada"):
        validate_root_docs_registered_contracts_and_tr_b02_parity(tmp_path)

    # Mutação 2: reintroduzir texto defasado na Seção 8.4
    stale_sec_8_4 = original.replace(
        "- **Estado de Publicação do Artefato Anteriormente Recomendado:**",
        "- **Artefato Recomendado:** **`ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1`**\n- **Estado:**",
        1,
    )
    matrix_copy.write_text(stale_sec_8_4, encoding="utf-8")
    with pytest.raises(ValueError, match="matriz-seção-8.4: texto defasado detectado"):
        validate_root_docs_registered_contracts_and_tr_b02_parity(tmp_path)

    # Mutação 3: reverter cabeçalho (linha 12) para texto obsoleto isolado
    stale_header_lines = [
        f"> - **Próximo Artefato Recomendado:** `{REQUIRED_NEXT_ARTIFACT}`"
        if line.startswith("> - **Próximo Artefato Recomendado:**")
        else line
        for line in original.splitlines()
    ]
    matrix_copy.write_text("\n".join(stale_header_lines) + "\n", encoding="utf-8")
    with pytest.raises(
        ValueError, match="matriz-cabeçalho: linha 'Próximo Artefato Recomendado' obsoleta"
    ):
        validate_root_docs_registered_contracts_and_tr_b02_parity(tmp_path)

    # Mutação 4: regredir contagem da Seção 8.4 para 16 contratos registrados
    stale_count_sec_8_4 = original.replace(
        "**17 contratos registrados**",
        "**16 contratos registrados**",
        1,
    )
    matrix_copy.write_text(stale_count_sec_8_4, encoding="utf-8")
    with pytest.raises(ValueError, match="contagem exata de contratos registrados divergente"):
        validate_root_docs_registered_contracts_and_tr_b02_parity(tmp_path)


def test_architecture_and_matrix_reference_homologation_envelope_cli_verifier() -> None:
    """Teste consumidor: garante referência canônica ao verificador CLI offline em AND-B15/AND-B16, AND-TR-B15/Seção 8.4 e registro JSON."""
    verifier_rel = "scripts/verify_android17_homologation_envelope.py"
    expected_self_test_cmd = f"python3 -O {verifier_rel} --self-test --json"
    assert (REPO_ROOT / verifier_rel).is_file()

    # 1. Arquitetura: tabela de bloqueios AND-B15 e AND-B16 preservando OPEN_BLOCKER e travas
    arch_text = (REPO_ROOT / ARCH_REL_PATH).read_text(encoding="utf-8")
    b15_lines = [line for line in arch_text.splitlines() if line.startswith("| `AND-B15` |")]
    b16_lines = [line for line in arch_text.splitlines() if line.startswith("| `AND-B16` |")]
    assert len(b15_lines) == 1, "FAIL_CLOSED: linha única de AND-B15 ausente na arquitetura"
    assert len(b16_lines) == 1, "FAIL_CLOSED: linha única de AND-B16 ausente na arquitetura"

    assert "`OPEN_BLOCKER`" in b15_lines[0]
    assert verifier_rel in b15_lines[0]
    assert expected_self_test_cmd in b15_lines[0]

    assert "`OPEN_BLOCKER`" in b16_lines[0]
    assert verifier_rel in b16_lines[0]
    assert expected_self_test_cmd in b16_lines[0]
    assert f"python3 -O {verifier_rel} --envelope" in b16_lines[0]
    assert "--json" in b16_lines[0]

    # 2. Matriz de rastreabilidade: AND-TR-B15 e Seção 8.4 preservando OPEN_BLOCKER e travas
    matrix_text = (REPO_ROOT / MATRIX_REL_PATH).read_text(encoding="utf-8")
    tr_b15_lines = [
        line for line in matrix_text.splitlines() if line.startswith("| `AND-TR-B15` |")
    ]
    assert len(tr_b15_lines) == 1, "FAIL_CLOSED: linha única de AND-TR-B15 ausente na matriz"
    assert "`OPEN_BLOCKER`" in tr_b15_lines[0]
    assert verifier_rel in tr_b15_lines[0]
    assert expected_self_test_cmd in tr_b15_lines[0]
    assert f"python3 -O {verifier_rel} --envelope" in tr_b15_lines[0]
    assert "--json" in tr_b15_lines[0]

    sec_8_4_marker = "### 8.4 Próximo Artefato Recomendado"
    sec_9_marker = "## 9. Preservação de Travas e Veredito Consolidado"
    sec_8_4_idx = matrix_text.find(sec_8_4_marker)
    sec_9_idx = matrix_text.find(sec_9_marker)
    assert sec_8_4_idx != -1 and sec_9_idx > sec_8_4_idx
    sec_8_4_block = matrix_text[sec_8_4_idx:sec_9_idx]
    assert verifier_rel in sec_8_4_block
    assert expected_self_test_cmd in sec_8_4_block
    assert f"python3 -O {verifier_rel} --envelope" in sec_8_4_block
    assert "--json" in sec_8_4_block

    # 3. Registro JSON: metadado verifier_cli em documents.homologation_envelope_schema
    registry = json.loads((REPO_ROOT / ID_REGISTRY_REL_PATH).read_text(encoding="utf-8"))
    hom_entry = registry["documents"]["homologation_envelope_schema"]
    verifier_cli = hom_entry.get("verifier_cli")
    assert isinstance(verifier_cli, dict), (
        "FAIL_CLOSED: metadado `verifier_cli` ausente em documents.homologation_envelope_schema"
    )
    assert verifier_cli.get("path") == verifier_rel
    assert verifier_cli.get("self_test_command") == expected_self_test_cmd
    envelope_cmd = verifier_cli.get("envelope_command", "")
    assert "python3 -O" in envelope_cmd
    assert verifier_rel in envelope_cmd
    assert "--envelope" in envelope_cmd
    assert "--json" in envelope_cmd

    # 4. Preservação explícita das 4 travas centrais nos artefatos-raiz
    for lock in (
        "HOMOLOGATION_NOT_ESTABLISHED",
        "DEVICE_TARGET_NOT_SELECTED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        "FREEZE_NOT_AUTHORIZED",
    ):
        assert lock in arch_text
        assert lock in matrix_text
    assert registry["epistemic_locks"]["homologation"] == "HOMOLOGATION_NOT_ESTABLISHED"
    assert registry["epistemic_locks"]["device_target"] == "DEVICE_TARGET_NOT_SELECTED"
    assert registry["epistemic_locks"]["implementation"] == "IMPLEMENTATION_NOT_AUTHORIZED"
    assert registry["epistemic_locks"]["freeze"] == "FREEZE_NOT_AUTHORIZED"


def test_spt_txn_bridge_verifier_referenced_across_root_android17_artifacts() -> None:
    """Teste consumidor: garante referência canônica a verify_android17_spt_txn_and_bridge.py nos 5 artefatos-raiz."""
    verifier_rel = "scripts/verify_android17_spt_txn_and_bridge.py"
    expected_self_test_cmd = f"python3 -O {verifier_rel} --self-test --json"
    expected_payload_cmd = f"python3 -O {verifier_rel} --payload <arquivo> --json"
    assert (REPO_ROOT / verifier_rel).is_file()

    # 1. Contrato de Emissão de Autoridade e Capacidades (SPT-Txn)
    authority_path = (
        REPO_ROOT
        / "docs/contracts/ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1.md"
    )
    authority_text = authority_path.read_text(encoding="utf-8")
    assert verifier_rel in authority_text
    assert expected_self_test_cmd in authority_text
    assert expected_payload_cmd in authority_text

    # 2. Mapeamento da Ponte AOS (android17-aos-bridge-mapping-v0.1.json)
    bridge_path = REPO_ROOT / "docs/contracts/android17-aos-bridge-mapping-v0.1.json"
    bridge = json.loads(bridge_path.read_text(encoding="utf-8"))
    bridge_cli = bridge.get("verifier_cli")
    assert isinstance(bridge_cli, dict), (
        "FAIL_CLOSED: metadado `verifier_cli` ausente em android17-aos-bridge-mapping-v0.1.json"
    )
    assert bridge_cli.get("path") == verifier_rel
    assert bridge_cli.get("self_test_command") == expected_self_test_cmd
    assert bridge_cli.get("payload_command") == expected_payload_cmd
    for lock in (
        "DEVICE_TARGET_NOT_SELECTED",
        "HOMOLOGATION_NOT_ESTABLISHED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        "FREEZE_NOT_AUTHORIZED",
    ):
        assert lock in bridge_cli.get("preserved_locks", [])

    # 3. Arquitetura Android-Arkhe v0.1
    arch_text = (REPO_ROOT / ARCH_REL_PATH).read_text(encoding="utf-8")
    assert verifier_rel in arch_text
    assert expected_self_test_cmd in arch_text
    assert expected_payload_cmd in arch_text

    # 4. Matriz de Rastreabilidade Arquitetural (Seção 8.4)
    matrix_text = (REPO_ROOT / MATRIX_REL_PATH).read_text(encoding="utf-8")
    sec_8_4_marker = "### 8.4 Próximo Artefato Recomendado"
    sec_9_marker = "## 9. Preservação de Travas e Veredito Consolidado"
    sec_8_4_idx = matrix_text.find(sec_8_4_marker)
    sec_9_idx = matrix_text.find(sec_9_marker)
    assert sec_8_4_idx != -1 and sec_9_idx > sec_8_4_idx
    sec_8_4_block = matrix_text[sec_8_4_idx:sec_9_idx]
    assert verifier_rel in sec_8_4_block
    assert expected_self_test_cmd in sec_8_4_block
    assert expected_payload_cmd in sec_8_4_block

    # 5. Registro Canônico de IDs (android17-id-registry-and-reconciliation-v0.1.json)
    registry = json.loads((REPO_ROOT / ID_REGISTRY_REL_PATH).read_text(encoding="utf-8"))
    for doc_key in (
        "authority_capability_issuance",
        "aos_bridge_mapping",
        "spt_txn_issuance_schema",
    ):
        entry = registry["documents"][doc_key]
        verifier_cli = entry.get("verifier_cli")
        assert isinstance(verifier_cli, dict), (
            f"FAIL_CLOSED: metadado `verifier_cli` ausente em documents.{doc_key}"
        )
        assert verifier_cli.get("path") == verifier_rel
        assert verifier_cli.get("self_test_command") == expected_self_test_cmd
        assert verifier_cli.get("payload_command") == expected_payload_cmd

    # 6. Preservação explícita das 4 travas centrais
    for lock in (
        "DEVICE_TARGET_NOT_SELECTED",
        "HOMOLOGATION_NOT_ESTABLISHED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        "FREEZE_NOT_AUTHORIZED",
    ):
        assert lock in authority_text
        assert lock in arch_text
        assert lock in matrix_text
    assert registry["epistemic_locks"]["device_target"] == "DEVICE_TARGET_NOT_SELECTED"
    assert registry["epistemic_locks"]["homologation"] == "HOMOLOGATION_NOT_ESTABLISHED"
    assert registry["epistemic_locks"]["implementation"] == "IMPLEMENTATION_NOT_AUTHORIZED"
    assert registry["epistemic_locks"]["freeze"] == "FREEZE_NOT_AUTHORIZED"
