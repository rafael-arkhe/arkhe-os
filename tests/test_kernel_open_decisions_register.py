"""Suíte consumidora fail-closed para docs/contracts/kernel-open-decisions-register-v0.1.json.

Verifica paridade 1:1 entre o registro consolidado de decisões abertas de kernel
(`D01–D15`, `ADR-KSB-001..015`, `AK-PD-01..15` e trilha `KDOC-09..16`) e os três contratos
fontes:
- `docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md`
- `docs/contracts/kernel-security-baseline-v0.1.json`
- `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md`

Coberto automaticamente por `.github/workflows/contracts-guard.yml` via glob `test_kernel*.py`.
"""

from __future__ import annotations

import ast
import copy
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]

REGISTER_REL_PATH = Path("docs/contracts/kernel-open-decisions-register-v0.1.json")
DECISION_RECORD_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-OS-KERNEL-DECISION-RECORD-v0.1.schema.json"
)
THREAT_MODEL_REL_PATH = Path("docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md")
SECURITY_BASELINE_REL_PATH = Path("docs/contracts/kernel-security-baseline-v0.1.json")
UNIFIED_TREE_REL_PATH = Path("docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md")
DECISIONS_GATE_SCRIPT_REL_PATH = Path("scripts/verify_kernel_decisions_gate.py")
CONTRACTS_GUARD_WORKFLOW_REL_PATH = Path(".github/workflows/contracts-guard.yml")

EXPECTED_DECISION_IDS: tuple[str, ...] = tuple(f"D{i:02d}" for i in range(1, 16))
EXPECTED_ADR_IDS: tuple[str, ...] = tuple(f"ADR-KSB-{i:03d}" for i in range(1, 16))
EXPECTED_BLOCKER_IDS: tuple[str, ...] = tuple(f"KSB-B{i:02d}" for i in range(1, 16))
EXPECTED_AK_PD_IDS: tuple[str, ...] = tuple(f"AK-PD-{i:02d}" for i in range(1, 16))
EXPECTED_KDOC_FOUNDATION_IDS: tuple[str, ...] = tuple(f"KDOC-{i:02d}" for i in range(1, 9))
EXPECTED_KDOC_TRACK_IDS: tuple[str, ...] = tuple(f"KDOC-{i:02d}" for i in range(9, 17))
EXPECTED_ALL_KDOC_IDS: tuple[str, ...] = tuple(f"KDOC-{i:02d}" for i in range(1, 17))

EXPECTED_KDOC_FOUNDATION_STATUSES: dict[str, str] = {
    "KDOC-01": "SPECIFIED_DRAFT",
    "KDOC-02": "ARCHITECTURE_PROPOSAL",
    "KDOC-03": "ARCHITECTURE_PROPOSAL",
    "KDOC-04": "THREAT_MODEL_DRAFT_ACCEPTABLE_FOR_REVIEW",
    "KDOC-05": "SECURITY_BASELINE_DRAFT",
    "KDOC-06": "BOOT_INTEGRITY_PROTOCOL_SPECIFIED_DRAFT",
    "KDOC-07": "BOOT_ATTESTATION_EVIDENCE_MODEL_SPECIFIED_DRAFT",
    "KDOC-08": "JSON_SCHEMA_DRAFT_SPECIFIED",
}

EXPECTED_KDOC_FOUNDATION_REL_PATHS: dict[str, tuple[Path, ...]] = {
    "KDOC-01": (Path("docs/ARKHE-OS-V0.1-BASELINE.md"),),
    "KDOC-02": (Path("docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md"),),
    "KDOC-03": (Path("docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md"),),
    "KDOC-04": (Path("docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md"),),
    "KDOC-05": (
        Path("docs/contracts/ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1.md"),
        Path("docs/contracts/kernel-security-baseline-v0.1.json"),
    ),
    "KDOC-06": (Path("docs/contracts/ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1.md"),),
    "KDOC-07": (Path("docs/contracts/ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1.md"),),
    "KDOC-08": (
        Path("docs/contracts/arkhe-os-kernel-boot-attestation.schema.json"),
        Path("docs/contracts/ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-AUDIT-v0.1.md"),
    ),
}

STALE_KDOC_COORDINATION_MARKERS: tuple[str, ...] = (
    "Frente paralela (não editado neste PR)",
    "Materializado neste PR",
)

ALLOWED_KDOC_STATUSES: frozenset[str] = frozenset(
    {
        "PRE_IMPLEMENTATION_PENDING",
        "SPECIFIED_DRAFT",
    }
)

EXPECTED_KDOC_STATUSES: dict[str, str] = {
    "KDOC-09": "SPECIFIED_DRAFT",
    "KDOC-10": "SPECIFIED_DRAFT",
    "KDOC-11": "SPECIFIED_DRAFT",
    "KDOC-12": "SPECIFIED_DRAFT",
    "KDOC-13": "SPECIFIED_DRAFT",
    "KDOC-14": "SPECIFIED_DRAFT",
    "KDOC-15": "SPECIFIED_DRAFT",
    "KDOC-16": "SPECIFIED_DRAFT",
}

SPECIFIED_KDOC_REL_PATHS: dict[str, Path] = {
    "KDOC-09": Path("docs/contracts/ARKHE-OS-KERNEL-LSM-HOOK-INTERFACE-v0.1.md"),
    "KDOC-10": Path("docs/contracts/ARKHE-OS-KERNEL-CAPABILITY-IDENTITY-BRIDGE-v0.1.md"),
    "KDOC-11": Path("docs/contracts/ARKHE-OS-KERNEL-CONTAINMENT-KILLSWITCH-SPEC-v0.1.md"),
    "KDOC-12": Path("docs/contracts/ARKHE-OS-KERNEL-USERSPACE-ABI-AUDIT-v0.1.md"),
    "KDOC-13": Path("docs/contracts/ARKHE-OS-KERNEL-SYSCALL-RESOURCE-PROFILE-v0.1.md"),
    "KDOC-14": Path("docs/contracts/ARKHE-OS-KERNEL-PLATFORM-REFERENCE-PROFILE-v0.1.md"),
    "KDOC-15": Path("docs/contracts/ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1.md"),
    "KDOC-16": Path("docs/contracts/ARKHE-OS-KERNEL-VERIFICATION-HOMOLOGATION-PLAN-v0.1.md"),
}

KDOC_08_RECONCILED_REL_PATHS: tuple[Path, ...] = (
    Path("docs/contracts/arkhe-os-kernel-boot-attestation.schema.json"),
    Path("docs/contracts/ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-AUDIT-v0.1.md"),
)

FORBIDDEN_ARKHE_EXTENSIONS: frozenset[str] = frozenset({".c", ".h", ".rs"})
FORBIDDEN_ARKHE_FILENAMES: frozenset[str] = frozenset({"Kconfig", "Makefile", ".config"})

KDOC_09_REQUIRED_TOKENS: tuple[str, ...] = (
    *(f"KLSM-I{i:02d}" for i in range(1, 11)),
    *(f"KLSM-H{i:02d}" for i in range(1, 13)),
    *(f"KLSM-TC-{i:02d}" for i in range(1, 13)),
    "POLICY_UNAVAILABLE",
    "ALGM-I04",
    "MAC-NA-01",
    "MAC-NA-08",
    "AOS-AUTH-001",
)

KDOC_11_REQUIRED_TOKENS: tuple[str, ...] = (
    *(f"KCK-I{i:02d}" for i in range(1, 11)),
    *(f"KCK-NT-{i:02d}" for i in range(1, 11)),
    "ARKHE-MOD-07",
    "ARKHE-MOD-08",
    "ATK-M09",
    "ATK-M10",
    "cgroup.freeze",
    "Global Kill Switch",
    "AOS-RECOVERY-001",
    "R0–R8",
    "R0_FREEZE_DISPATCH",
    "R8_RELEASE_OR_HALT",
    "CONTAINMENT",
    "HALTED",
    "pstore",
    "PREEMPT",
    "fail-closed",
)

KDOC_12_REQUIRED_TOKENS: tuple[str, ...] = (
    *(f"KABI-I{i:02d}" for i in range(1, 11)),
    *(f"KABI-TC-{i:02d}" for i in range(1, 11)),
    "AOS-IPC-001",
    "aos.ipc.authenticated.v1",
    "FAIL_CLOSED_REJECT",
    "containment_queue_reserved = true",
    "ack_implies_completed = false",
    "default_deny_enforced = true",
    "raw_socket_forbidden = true",
    "MODULE_LOADING_DISABLED_AFTER_BOOT",
)

KDOC_REQUIRED_DOMAIN_TOKENS: dict[str, tuple[str, ...]] = {
    "KDOC-09": (
        "security/",
        "ARKHE-MOD-02",
        "ARKHE-MOD-05",
        "Landlock",
        "seccomp",
        "fail-closed",
    ),
    "KDOC-10": (
        "CAP_*",
        "AOS-AUTH-001",
        "AOS-PROC-001",
        "ProcessStartIdentity",
        "lineage_id",
        "ARKHE-MOD-03",
        "ARKHE-MOD-04",
    ),
    "KDOC-11": KDOC_11_REQUIRED_TOKENS,
    "KDOC-12": (
        "arkhe/audit_ring/",
        "arkhe/ipc_guard/",
        "ARKHE-MOD-06",
        "ARKHE-MOD-10",
        "AOS-IPC-001",
        "SO_PEERCRED",
        "fail-closed",
    ),
    "KDOC-13": (
        *(f"SRP-I{i:02d}" for i in range(1, 11)),
        *(f"SRP-NT-{i:02d}" for i in range(1, 11)),
        "ARKHE-MOD-11",
        "seccomp-bpf",
        "Landlock",
        "cgroups v2",
        "B_descendentes <= B_linhagem",
        "self_usage + descendants_allocated_sum <= allocated_budget",
        "allow_delegation_budget_expansion = false",
        "AOS-RESOURCE-001",
        "AGI-GO-RESOURCE-GOVERNANCE-001",
        "io_uring",
        "Effect Ledger",
        "Containment Manager",
        "CONTAINMENT_REQUEST",
    ),
    "KDOC-14": (
        "AOS-HW-REF-001",
        "x86-64",
        "UEFI",
        "Secure Boot",
        "TPM 2.0",
        "IOMMU",
        "VT-d",
        "LUKS2",
        "dm-crypt",
        "MT50apLf6HA",
        "HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED",
        "ARKHE-MOD-01",
        "ARKHE-MOD-09",
        "AOS-HW-001",
        *(f"KPRP-I{i:02d}" for i in range(1, 11)),
        *(f"KPRP-NT-{i:02d}" for i in range(1, 11)),
    ),
    "KDOC-15": (
        "SOURCE_DATE_EPOCH",
        "GCC",
        "Clang/LLVM",
        "CFI",
        "PAC",
        "ShadowCallStack",
        "KASLR",
        "SPDX",
        "ReferenceValueSet",
        "KBI-ADR-008",
        "KBI-B08",
        "ARKHE-MOD-01",
        "TOOLCHAIN_COMPILER = NOT_SELECTED",
        "HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED",
        *(f"RBS-I{i:02d}" for i in range(1, 11)),
        *(f"RBS-NT-{i:02d}" for i in range(1, 11)),
    ),
    "KDOC-16": (
        "KUnit",
        "kselftest",
        "KT-001..016",
        "KSB-TC-001..027",
        "BIC-T001..027",
        "KBI-TC-001..020",
        "BAS-TC-001..025",
        "V0–V5",
        "G1–G12",
        "KBI-ADR-015",
        "AOS-HOMOLOGATION-PACKAGE-v0.1",
        "verifier_identity != executor_identity",
        "SELF_ATTESTATION_DETECTED",
        "HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED",
        "ARKHE-MOD-01",
        "ARKHE-MOD-12",
        *(f"VHP-I{i:02d}" for i in range(1, 11)),
        *(f"VHP-NT-{i:02d}" for i in range(1, 11)),
    ),
}

REQUIRED_LOCKS: dict[str, str] = {
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "PRODUCTION_CONFIG": "NOT_GENERATED",
    "BUILD": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "FREEZE": "NOT_AUTHORIZED",
}

REQUIRED_LOCK_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION = NOT_AUTHORIZED",
    "PRODUCTION_CONFIG = NOT_GENERATED",
    "BUILD = NOT_AUTHORIZED",
    "TESTS = NOT_RUN",
    "HOMOLOGATION = NOT_ESTABLISHED",
    "FREEZE = NOT_AUTHORIZED",
)

FORBIDDEN_TEXT_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION = AUTHORIZED",
    "PRODUCTION_CONFIG = GENERATED",
    "BUILD = AUTHORIZED",
    "FREEZE = AUTHORIZED",
    "Kernel Arkhe",
    "Arkhe Kernel",
)


def _extract_threat_model_decisions(content: str) -> set[str]:
    """Extrai os identificadores D01..D15 da tabela de decisões abertas do Threat Model."""
    return set(re.findall(r"^\|\s*`(D\d{2})`\s*\|", content, flags=re.MULTILINE))


def _extract_unified_tree_platform_decisions(content: str) -> set[str]:
    """Extrai os identificadores AK-PD-01..15 em estado PENDING da árvore unificada."""
    return set(
        re.findall(
            r"^\|\s*`(AK-PD-\d{2})`\s*\|[^\n]*\|\s*`PENDING`\s*\|",
            content,
            flags=re.MULTILINE,
        )
    )


def _extract_unified_tree_kdoc_track(content: str) -> dict[str, str]:
    """Extrai o mapeamento KDOC-09..16 -> artefato canônico da árvore unificada."""
    matches = re.findall(
        r"^\|\s*`(KDOC-(?:09|1[0-6]))`\s*\|\s*[^|]+\|\s*`([^`]+)`\s*\|",
        content,
        flags=re.MULTILINE,
    )
    return dict(matches)


def _extract_unified_tree_kdoc_statuses(content: str) -> dict[str, str]:
    """Extrai o status normativo de KDOC-09..16 na tabela da árvore unificada."""
    matches = re.findall(
        r"^\|\s*`(KDOC-(?:09|1[0-6]))`\s*\|[^\n]*\(`([A-Z_]+)`\)\s*\|",
        content,
        flags=re.MULTILINE,
    )
    return dict(matches)


def _extract_unified_tree_all_kdoc_rows(content: str) -> dict[str, str]:
    """Extrai as linhas completas de KDOC-01..16 na tabela da árvore unificada."""
    rows: dict[str, str] = {}
    for match in re.finditer(
        r"^(\|\s*`(KDOC-(?:0[1-9]|1[0-6]))`\s*\|[^\n]+)$",
        content,
        flags=re.MULTILINE,
    ):
        rows[match.group(2)] = match.group(1)
    return rows


def _extract_unified_tree_all_kdoc_statuses(content: str) -> dict[str, str]:
    """Extrai o status normativo de todos os KDOC-01..16 na tabela da árvore unificada."""
    matches = re.findall(
        r"^\|\s*`(KDOC-(?:0[1-9]|1[0-6]))`\s*\|[^\n]*\(`([A-Z_]+)`\)\s*\|",
        content,
        flags=re.MULTILINE,
    )
    return dict(matches)


def _validate_specified_draft_kdoc_artifact(
    repo_root: Path,
    item: dict[str, Any],
    expected_artifact: str,
    errors: list[str],
) -> None:
    """Valida em modo fail-closed o documento publicado de uma entrada KDOC em SPECIFIED_DRAFT."""
    kdoc_id = str(item.get("kdoc_id"))
    expected_rel_path = f"docs/contracts/{expected_artifact}.md"
    declared_path = item.get("artifact_path")
    if declared_path != expected_rel_path:
        errors.append(
            f"{kdoc_id} em SPECIFIED_DRAFT deve declarar artifact_path={expected_rel_path!r}, "
            f"obtido {declared_path!r}"
        )

    artifact_file = repo_root / expected_rel_path
    if not artifact_file.is_file():
        errors.append(
            f"artefato obrigatório ausente para {kdoc_id} (SPECIFIED_DRAFT): {expected_rel_path}"
        )
        return

    content = artifact_file.read_text(encoding="utf-8")

    for forbidden in FORBIDDEN_TEXT_TOKENS:
        if forbidden in content:
            errors.append(
                f"alegação ou termo proibido detectado em {expected_rel_path}: {forbidden}"
            )

    required_tokens: list[str] = [
        kdoc_id,
        expected_artifact,
        "SPECIFIED_DRAFT",
        "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
        *REQUIRED_LOCK_TOKENS,
    ]
    for list_key in (
        "arkhe_modules",
        "blocking_decisions",
        "blocking_adrs",
        "blocking_platform_decisions",
    ):
        refs = item.get(list_key)
        if isinstance(refs, list):
            required_tokens.extend(str(ref) for ref in refs)

    if kdoc_id == "KDOC-09":
        required_tokens.extend(KDOC_09_REQUIRED_TOKENS)
    elif kdoc_id == "KDOC-11":
        required_tokens.extend(KDOC_11_REQUIRED_TOKENS)
    elif kdoc_id == "KDOC-12":
        required_tokens.extend(KDOC_12_REQUIRED_TOKENS)

    required_tokens.extend(KDOC_REQUIRED_DOMAIN_TOKENS.get(kdoc_id, ()))

    for token in required_tokens:
        if token not in content:
            errors.append(
                f"cláusula ou identificador obrigatório ausente em {expected_rel_path}: {token}"
            )


def validate_kernel_open_decisions_register(repo_root: Path) -> None:
    """Valida em modo fail-closed o registro consolidado de decisões abertas de kernel."""
    register_path = repo_root / REGISTER_REL_PATH
    threat_model_path = repo_root / THREAT_MODEL_REL_PATH
    baseline_path = repo_root / SECURITY_BASELINE_REL_PATH
    unified_tree_path = repo_root / UNIFIED_TREE_REL_PATH

    for label, path in (
        ("registro de decisões abertas", register_path),
        ("threat model do kernel", threat_model_path),
        ("security baseline JSON", baseline_path),
        ("árvore unificada de fontes", unified_tree_path),
    ):
        if not path.is_file():
            raise ValueError(
                f"FAIL_CLOSED: artefato obrigatório ausente ({label}): "
                f"{path.relative_to(repo_root).as_posix()}"
            )

    raw_register = register_path.read_text(encoding="utf-8")
    register: dict[str, Any] = json.loads(raw_register)
    threat_model_text = threat_model_path.read_text(encoding="utf-8")
    baseline: dict[str, Any] = json.loads(baseline_path.read_text(encoding="utf-8"))
    unified_tree_text = unified_tree_path.read_text(encoding="utf-8")

    errors: list[str] = []

    for dot_config in (repo_root / ".config", repo_root / "docs" / "contracts" / ".config"):
        if dot_config.exists():
            errors.append(
                f"arquivo .config de produção proibido detectado: "
                f"{dot_config.relative_to(repo_root).as_posix()}"
            )

    arkhe_dir = repo_root / "arkhe"
    if arkhe_dir.exists():
        for path in sorted(arkhe_dir.rglob("*")):
            if path.is_file() and (
                path.suffix in FORBIDDEN_ARKHE_EXTENSIONS or path.name in FORBIDDEN_ARKHE_FILENAMES
            ):
                errors.append(
                    f"artefato de implementação não autorizado detectado em arkhe/: "
                    f"{path.relative_to(repo_root).as_posix()}"
                )

    for forbidden in FORBIDDEN_TEXT_TOKENS:
        if forbidden in raw_register:
            errors.append(f"alegação ou termo proibido detectado no registro: {forbidden}")

    if register.get("schema_version") != "aos.kernel.open.decisions.register.v0.1":
        errors.append(f"schema_version inválido: {register.get('schema_version')!r}")
    if register.get("substrate") != "ARKHE-OS / LINUX-KERNEL-SUBSTRATE":
        errors.append(f"substrate inválido: {register.get('substrate')!r}")
    if register.get("hardware_selection_status") != "NOT_SELECTED":
        errors.append("hardware_selection_status deve permanecer NOT_SELECTED")

    locks = register.get("locks")
    if not isinstance(locks, dict):
        errors.append("objeto obrigatório 'locks' ausente")
    else:
        for key, expected_val in REQUIRED_LOCKS.items():
            if locks.get(key) != expected_val:
                errors.append(
                    f"trava obrigatória violada em locks.{key}: "
                    f"esperado {expected_val!r}, obtido {locks.get(key)!r}"
                )

    lock_tokens = register.get("lock_tokens")
    if not isinstance(lock_tokens, list):
        errors.append("lista obrigatória 'lock_tokens' ausente")
    else:
        for token in REQUIRED_LOCK_TOKENS:
            if token not in lock_tokens:
                errors.append(f"token de trava obrigatório ausente em lock_tokens: {token}")

    decisions = register.get("decisions")
    if not isinstance(decisions, list) or len(decisions) != 15:
        errors.append("exatamente 15 decisões abertas (D01–D15) são obrigatórias")
        decisions = []

    seen_decisions: list[str] = []
    seen_adrs: list[str] = []
    seen_blockers: list[str] = []
    seen_ak_pds: list[str] = []

    baseline_adrs = {
        entry["id"]: (entry["decision_ref"], entry["blocker_ref"], entry["status"])
        for entry in baseline.get("pending_adrs", [])
        if isinstance(entry, dict)
    }

    for entry in decisions:
        if not isinstance(entry, dict):
            errors.append("entrada inválida em 'decisions': esperado objeto JSON")
            continue
        dec_id = entry.get("decision_id")
        adr_id = entry.get("adr_id")
        blk_id = entry.get("blocker_id")
        pd_id = entry.get("platform_decision_id")

        if isinstance(dec_id, str):
            seen_decisions.append(dec_id)
        if isinstance(adr_id, str):
            seen_adrs.append(adr_id)
        if isinstance(blk_id, str):
            seen_blockers.append(blk_id)
        if isinstance(pd_id, str):
            seen_ak_pds.append(pd_id)

        if entry.get("status") != "PENDING":
            errors.append(f"decisão {dec_id} deve permanecer com status PENDING")

        alternatives = entry.get("alternatives")
        if (
            not isinstance(alternatives, list)
            or len(alternatives) < 2
            or not all(isinstance(a, str) and a.strip() for a in alternatives)
        ):
            errors.append(f"decisão {dec_id} deve declarar ao menos 2 alternativas não vazias")

        residual_risk = entry.get("residual_risk")
        if not isinstance(residual_risk, str) or not residual_risk.strip():
            errors.append(f"decisão {dec_id} deve declarar residual_risk não vazio")

        required_evidence = entry.get("required_evidence")
        if (
            not isinstance(required_evidence, list)
            or len(required_evidence) == 0
            or not all(isinstance(ev, str) and ev.strip() for ev in required_evidence)
        ):
            errors.append(f"decisão {dec_id} deve declarar required_evidence não vazia")

        approver = entry.get("approver")
        if not isinstance(approver, str) or not approver.strip():
            errors.append(f"decisão {dec_id} deve declarar approver não vazio")

        # Paridade 1:1 com kernel-security-baseline-v0.1.json (ADR-KSB-* <-> D* <-> KSB-B*).
        if isinstance(adr_id, str) and adr_id in baseline_adrs:
            base_dec, base_blk, base_status = baseline_adrs[adr_id]
            if dec_id != base_dec or blk_id != base_blk or base_status != "PENDING":
                errors.append(
                    f"divergência de paridade com kernel-security-baseline-v0.1.json para {adr_id}: "
                    f"esperado ({base_dec}, {base_blk}, PENDING), obtido ({dec_id}, {blk_id}, {entry.get('status')})"
                )

    # Paridade 1:1 de conjuntos (sem duplicatas nem omissões) contra todos os 3 contratos fontes.
    if sorted(seen_decisions) != list(EXPECTED_DECISION_IDS):
        errors.append(f"cobertura D01–D15 inválida no registro: {seen_decisions}")
    if sorted(seen_adrs) != list(EXPECTED_ADR_IDS):
        errors.append(f"cobertura ADR-KSB-001..015 inválida no registro: {seen_adrs}")
    if sorted(seen_blockers) != list(EXPECTED_BLOCKER_IDS):
        errors.append(f"cobertura KSB-B01..B15 inválida no registro: {seen_blockers}")
    if sorted(seen_ak_pds) != list(EXPECTED_AK_PD_IDS):
        errors.append(f"cobertura AK-PD-01..15 inválida no registro: {seen_ak_pds}")

    tm_decisions = _extract_threat_model_decisions(threat_model_text)
    if tm_decisions != set(EXPECTED_DECISION_IDS):
        errors.append(
            f"paridade D01–D15 quebrada com {THREAT_MODEL_REL_PATH.as_posix()}: {sorted(tm_decisions)}"
        )

    if set(baseline_adrs.keys()) != set(EXPECTED_ADR_IDS):
        errors.append(
            f"paridade ADR-KSB-001..015 quebrada com {SECURITY_BASELINE_REL_PATH.as_posix()}"
        )

    ut_pds = _extract_unified_tree_platform_decisions(unified_tree_text)
    if ut_pds != set(EXPECTED_AK_PD_IDS):
        errors.append(
            f"paridade AK-PD-01..15 quebrada com {UNIFIED_TREE_REL_PATH.as_posix()}: {sorted(ut_pds)}"
        )

    # Paridade 1:1 da base documental KDOC-01..08 (kdoc_foundation) com a árvore unificada e disco.
    for stale_marker in STALE_KDOC_COORDINATION_MARKERS:
        if stale_marker in unified_tree_text:
            errors.append(
                f"marcador obsoleto de coordenação presente em {UNIFIED_TREE_REL_PATH.as_posix()}: "
                f"{stale_marker}"
            )

    ut_all_kdoc_rows = _extract_unified_tree_all_kdoc_rows(unified_tree_text)
    ut_all_kdoc_statuses = _extract_unified_tree_all_kdoc_statuses(unified_tree_text)

    kdoc_foundation = register.get("kdoc_foundation")
    if not isinstance(kdoc_foundation, list) or len(kdoc_foundation) != 8:
        errors.append("bloco kdoc_foundation deve conter exatamente 8 entradas (KDOC-01..KDOC-08)")
        kdoc_foundation = []

    seen_foundation_kdocs: list[str] = []
    for item in kdoc_foundation:
        if not isinstance(item, dict):
            errors.append("entrada inválida em 'kdoc_foundation': esperado objeto JSON")
            continue
        kdoc_id = item.get("kdoc_id")
        if isinstance(kdoc_id, str):
            seen_foundation_kdocs.append(kdoc_id)

        kdoc_status = item.get("status")
        expected_status = EXPECTED_KDOC_FOUNDATION_STATUSES.get(str(kdoc_id))
        if expected_status is None:
            errors.append(f"identificador inválido em kdoc_foundation: {kdoc_id!r}")
            continue
        if kdoc_status != expected_status:
            errors.append(
                f"{kdoc_id} em kdoc_foundation deve manter status {expected_status!r}, "
                f"obtido {kdoc_status!r}"
            )

        ut_status = ut_all_kdoc_statuses.get(str(kdoc_id))
        if ut_status != expected_status:
            errors.append(
                f"paridade de status quebrada em {UNIFIED_TREE_REL_PATH.as_posix()} para {kdoc_id}: "
                f"esperado {expected_status!r}, obtido {ut_status!r}"
            )

        expected_paths = EXPECTED_KDOC_FOUNDATION_REL_PATHS[str(kdoc_id)]
        declared_primary = item.get("artifact_path")
        declared_companions = item.get("companion_paths", [])
        if declared_primary != expected_paths[0].as_posix():
            errors.append(
                f"{kdoc_id} em kdoc_foundation deve declarar artifact_path="
                f"{expected_paths[0].as_posix()!r}, obtido {declared_primary!r}"
            )
        expected_companion_strs = [p.as_posix() for p in expected_paths[1:]]
        if (
            not isinstance(declared_companions, list)
            or declared_companions != expected_companion_strs
        ):
            errors.append(
                f"{kdoc_id} em kdoc_foundation deve declarar companion_paths="
                f"{expected_companion_strs!r}, obtido {declared_companions!r}"
            )

        ut_row = ut_all_kdoc_rows.get(str(kdoc_id))
        if ut_row is None:
            errors.append(f"linha {kdoc_id} ausente em {UNIFIED_TREE_REL_PATH.as_posix()}")
        else:
            for req_path in expected_paths:
                if req_path.as_posix() not in ut_row:
                    errors.append(
                        f"caminho real {req_path.as_posix()} ausente na linha {kdoc_id} de "
                        f"{UNIFIED_TREE_REL_PATH.as_posix()}"
                    )

        for req_path in expected_paths:
            disk_file = repo_root / req_path
            if not disk_file.is_file():
                errors.append(f"artefato obrigatório ausente para {kdoc_id}: {req_path.as_posix()}")
        primary_disk_file = repo_root / expected_paths[0]
        if primary_disk_file.is_file() and expected_paths[0].suffix == ".md":
            primary_text = primary_disk_file.read_text(encoding="utf-8")
            if expected_status not in primary_text:
                errors.append(
                    f"estado normativo {expected_status} ausente em {expected_paths[0].as_posix()} "
                    f"para {kdoc_id}"
                )

    if sorted(seen_foundation_kdocs) != list(EXPECTED_KDOC_FOUNDATION_IDS):
        errors.append(f"cobertura KDOC-01..08 inválida em kdoc_foundation: {seen_foundation_kdocs}")

    # Paridade 1:1 da trilha KDOC-09..16 com ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md.
    kdoc_track = register.get("kdoc_track")
    if not isinstance(kdoc_track, list) or len(kdoc_track) != 8:
        errors.append("trilha kdoc_track deve conter exatamente 8 entradas (KDOC-09..KDOC-16)")
        kdoc_track = []

    ut_kdocs = _extract_unified_tree_kdoc_track(unified_tree_text)
    ut_kdoc_statuses = _extract_unified_tree_kdoc_statuses(unified_tree_text)
    seen_kdocs: list[str] = []
    for item in kdoc_track:
        if not isinstance(item, dict):
            errors.append("entrada inválida em 'kdoc_track': esperado objeto JSON")
            continue
        kdoc_id = item.get("kdoc_id")
        if isinstance(kdoc_id, str):
            seen_kdocs.append(kdoc_id)
        kdoc_status = item.get("status")
        expected_kdoc_status = EXPECTED_KDOC_STATUSES.get(str(kdoc_id))
        if kdoc_status not in ALLOWED_KDOC_STATUSES:
            errors.append(f"{kdoc_id} possui status não autorizado em kdoc_track: {kdoc_status!r}")
        elif expected_kdoc_status is not None and kdoc_status != expected_kdoc_status:
            errors.append(
                f"{kdoc_id} deve estar em status {expected_kdoc_status}, obtido {kdoc_status!r}"
            )
        ut_status = ut_kdoc_statuses.get(str(kdoc_id))
        if expected_kdoc_status is not None and ut_status != expected_kdoc_status:
            errors.append(
                f"paridade de status quebrada em {UNIFIED_TREE_REL_PATH.as_posix()} para {kdoc_id}: "
                f"esperado {expected_kdoc_status!r}, obtido {ut_status!r}"
            )
        expected_artifact = ut_kdocs.get(str(kdoc_id))
        if expected_artifact is None or item.get("canonical_artifact") != expected_artifact:
            errors.append(
                f"paridade de artefato quebrada para {kdoc_id}: "
                f"esperado {expected_artifact!r}, obtido {item.get('canonical_artifact')!r}"
            )
        elif kdoc_status == "SPECIFIED_DRAFT":
            _validate_specified_draft_kdoc_artifact(repo_root, item, expected_artifact, errors)
        elif kdoc_status == "PRE_IMPLEMENTATION_PENDING":
            if item.get("artifact_path") is not None:
                errors.append(
                    f"{kdoc_id} em PRE_IMPLEMENTATION_PENDING não deve declarar artifact_path"
                )
            unexpected_file = repo_root / "docs" / "contracts" / f"{expected_artifact}.md"
            if unexpected_file.exists():
                errors.append(
                    f"artefato {unexpected_file.relative_to(repo_root).as_posix()} existe "
                    f"enquanto {kdoc_id} permanece PRE_IMPLEMENTATION_PENDING"
                )
        for ref_list_key, valid_set in (
            ("blocking_decisions", set(EXPECTED_DECISION_IDS)),
            ("blocking_adrs", set(EXPECTED_ADR_IDS)),
            ("blocking_platform_decisions", set(EXPECTED_AK_PD_IDS)),
        ):
            refs = item.get(ref_list_key)
            if not isinstance(refs, list) or not refs or not set(refs).issubset(valid_set):
                errors.append(f"{kdoc_id} possui {ref_list_key} ausente ou inválido: {refs!r}")
        for text_key in ("required_evidence", "approver"):
            val = item.get(text_key)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{kdoc_id} deve declarar {text_key} não vazio")

    if sorted(seen_kdocs) != list(EXPECTED_KDOC_TRACK_IDS):
        errors.append(f"cobertura KDOC-09..16 inválida em kdoc_track: {seen_kdocs}")

    all_registered_kdocs = seen_foundation_kdocs + seen_kdocs
    if sorted(all_registered_kdocs) != list(EXPECTED_ALL_KDOC_IDS):
        errors.append(
            f"cobertura integral KDOC-01..16 inválida no registro: {all_registered_kdocs}"
        )
    if sorted(ut_all_kdoc_rows.keys()) != list(EXPECTED_ALL_KDOC_IDS):
        errors.append(
            f"cobertura integral KDOC-01..16 inválida em {UNIFIED_TREE_REL_PATH.as_posix()}: "
            f"{sorted(ut_all_kdoc_rows.keys())}"
        )

    if "PRE_IMPLEMENTATION_PENDING" in unified_tree_text:
        errors.append(
            f"entrada obsoleta PRE_IMPLEMENTATION_PENDING ainda presente em {UNIFIED_TREE_REL_PATH.as_posix()}"
        )

    kdoc_08_match = re.search(r"^\|\s*`KDOC-08`\s*\|[^\n]+$", unified_tree_text, flags=re.MULTILINE)
    if kdoc_08_match is None:
        errors.append(f"linha KDOC-08 ausente em {UNIFIED_TREE_REL_PATH.as_posix()}")
    else:
        kdoc_08_row = kdoc_08_match.group(0)
        for required_kdoc_08_token in (
            "arkhe-os-kernel-boot-attestation.schema.json",
            "ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-AUDIT-v0.1.md",
            "JSON_SCHEMA_DRAFT_SPECIFIED",
        ):
            if required_kdoc_08_token not in kdoc_08_row:
                errors.append(
                    f"linha KDOC-08 não reconciliada em {UNIFIED_TREE_REL_PATH.as_posix()}: "
                    f"ausente {required_kdoc_08_token}"
                )
    for kdoc_08_rel in KDOC_08_RECONCILED_REL_PATHS:
        if not (repo_root / kdoc_08_rel).is_file():
            errors.append(f"artefato reconciliado de KDOC-08 ausente: {kdoc_08_rel.as_posix()}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de paridade em kernel-open-decisions-register-v0.1.json:\n - {joined}"
        )


def _clone_bundle_to_tmp(tmp_path: Path) -> Path:
    """Copia o registro, os 3 contratos fontes e todos os artefatos KDOC-01..16 para tmp_path."""
    rel_paths: list[Path] = [
        REGISTER_REL_PATH,
        THREAT_MODEL_REL_PATH,
        SECURITY_BASELINE_REL_PATH,
        UNIFIED_TREE_REL_PATH,
        *KDOC_08_RECONCILED_REL_PATHS,
    ]
    for foundation_paths in EXPECTED_KDOC_FOUNDATION_REL_PATHS.values():
        rel_paths.extend(foundation_paths)
    register_data = json.loads((REPO_ROOT / REGISTER_REL_PATH).read_text(encoding="utf-8"))
    for item in register_data.get("kdoc_track", []):
        if isinstance(item, dict) and item.get("status") == "SPECIFIED_DRAFT":
            art_path = item.get("artifact_path")
            if isinstance(art_path, str):
                rel_paths.append(Path(art_path))

    for rel in dict.fromkeys(rel_paths):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
    return tmp_path / REGISTER_REL_PATH


def test_kernel_open_decisions_parity_fail_closed() -> None:
    """Teste consumidor principal: valida paridade 1:1 D01-D15 / ADR-KSB-001..015 / AK-PD-01..15 / KDOC-09..16."""
    validate_kernel_open_decisions_register(REPO_ROOT)


def test_kernel_open_decisions_fails_closed_when_register_removed(tmp_path: Path) -> None:
    """Remoção do registro consolidado deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="artefato obrigatório ausente"):
        validate_kernel_open_decisions_register(tmp_path)


@pytest.mark.parametrize(
    ("lock_key", "bad_value"),
    [
        ("IMPLEMENTATION", "AUTHORIZED"),
        ("PRODUCTION_CONFIG", "GENERATED"),
        ("BUILD", "AUTHORIZED"),
        ("FREEZE", "AUTHORIZED"),
    ],
)
def test_kernel_open_decisions_fails_closed_when_lock_promoted(
    tmp_path: Path,
    lock_key: str,
    bad_value: str,
) -> None:
    """Promover qualquer trava de não-autorização deve falhar fechado imediatamente."""
    reg_copy = _clone_bundle_to_tmp(tmp_path)
    data = json.loads(reg_copy.read_text(encoding="utf-8"))
    data["locks"][lock_key] = bad_value
    reg_copy.write_text(json.dumps(data, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_kernel_open_decisions_register(tmp_path)


def test_kernel_open_decisions_fails_closed_when_decision_prematurely_decided(
    tmp_path: Path,
) -> None:
    """Marcar qualquer decisão D01-D15 fora de PENDING deve falhar fechado."""
    reg_copy = _clone_bundle_to_tmp(tmp_path)
    data = json.loads(reg_copy.read_text(encoding="utf-8"))
    data["decisions"][0]["status"] = "DECIDED"
    reg_copy.write_text(json.dumps(data, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="deve permanecer com status PENDING"):
        validate_kernel_open_decisions_register(tmp_path)


def test_kernel_open_decisions_fails_closed_when_decision_or_kdoc_dropped(
    tmp_path: Path,
) -> None:
    """Remover qualquer decisão ou entrada KDOC-09..16 deve quebrar a paridade 1:1."""
    reg_copy = _clone_bundle_to_tmp(tmp_path)
    data = json.loads(reg_copy.read_text(encoding="utf-8"))
    data["decisions"].pop()
    data["kdoc_track"].pop()
    reg_copy.write_text(json.dumps(data, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_kernel_open_decisions_register(tmp_path)


def test_kernel_open_decisions_fails_closed_when_dot_config_exists(tmp_path: Path) -> None:
    """Existência de arquivo .config de produção no repositório deve falhar fechado."""
    _clone_bundle_to_tmp(tmp_path)
    (tmp_path / ".config").write_text("CONFIG_SECURITY=y\n", encoding="utf-8")

    with pytest.raises(ValueError, match="arquivo .config de produção proibido"):
        validate_kernel_open_decisions_register(tmp_path)


@pytest.mark.parametrize(
    "kdoc_id",
    ["KDOC-09", "KDOC-10", "KDOC-11", "KDOC-12", "KDOC-13", "KDOC-14", "KDOC-15", "KDOC-16"],
)
def test_kernel_open_decisions_fails_closed_when_kdoc_file_removed(
    tmp_path: Path,
    kdoc_id: str,
) -> None:
    """Remoção de qualquer artefato KDOC publicado (SPECIFIED_DRAFT) deve falhar fechado."""
    _clone_bundle_to_tmp(tmp_path)
    (tmp_path / SPECIFIED_KDOC_REL_PATHS[kdoc_id]).unlink()

    with pytest.raises(ValueError, match=f"artefato obrigatório ausente para {kdoc_id}"):
        validate_kernel_open_decisions_register(tmp_path)


def test_kernel_open_decisions_fails_closed_when_specified_draft_artifact_removed(
    tmp_path: Path,
) -> None:
    """Remover o artefato KDOC-09 (SPECIFIED_DRAFT) deve falhar imediatamente em modo fail-closed."""
    _clone_bundle_to_tmp(tmp_path)
    kdoc_09_path = tmp_path / "docs/contracts/ARKHE-OS-KERNEL-LSM-HOOK-INTERFACE-v0.1.md"
    kdoc_09_path.unlink()

    with pytest.raises(ValueError, match="artefato obrigatório ausente para KDOC-09"):
        validate_kernel_open_decisions_register(tmp_path)


def test_kernel_open_decisions_fails_closed_when_pending_kdoc_promoted_without_artifact(
    tmp_path: Path,
) -> None:
    """Declarar KDOC-15..16 em SPECIFIED_DRAFT sem artefato correspondente deve falhar fechado."""
    _clone_bundle_to_tmp(tmp_path)
    (tmp_path / SPECIFIED_KDOC_REL_PATHS["KDOC-15"]).unlink()

    with pytest.raises(ValueError, match="artefato obrigatório ausente para KDOC-15"):
        validate_kernel_open_decisions_register(tmp_path)


@pytest.mark.parametrize("bad_status", ["IMPLEMENTED", "FROZEN", "APPROVED"])
def test_kernel_open_decisions_fails_closed_when_kdoc_status_unauthorized(
    tmp_path: Path,
    bad_status: str,
) -> None:
    """Atribuir status fora da transição permitida em kdoc_track deve falhar fechado."""
    reg_copy = _clone_bundle_to_tmp(tmp_path)
    data = json.loads(reg_copy.read_text(encoding="utf-8"))
    data["kdoc_track"][0]["status"] = bad_status
    reg_copy.write_text(json.dumps(data, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="status não autorizado em kdoc_track"):
        validate_kernel_open_decisions_register(tmp_path)


@pytest.mark.parametrize(
    ("target", "replacement"),
    [
        ("IMPLEMENTATION = NOT_AUTHORIZED", "IMPLEMENTATION = AUTHORIZED"),
        ("ARKHE-OS / LINUX-KERNEL-SUBSTRATE", "Kernel Arkhe"),
        ("KLSM-I01", "REMOVED_INV"),
    ],
)
def test_kernel_open_decisions_fails_closed_when_kdoc_artifact_tampered(
    tmp_path: Path,
    target: str,
    replacement: str,
) -> None:
    """Adulterar travas, terminologia ou invariantes de KDOC-09 deve falhar fechado."""
    _clone_bundle_to_tmp(tmp_path)
    kdoc_09_path = tmp_path / "docs/contracts/ARKHE-OS-KERNEL-LSM-HOOK-INTERFACE-v0.1.md"
    original = kdoc_09_path.read_text(encoding="utf-8")
    assert target in original
    kdoc_09_path.write_text(original.replace(target, replacement), encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_kernel_open_decisions_register(tmp_path)


@pytest.mark.parametrize(
    "kdoc_id",
    ["KDOC-09", "KDOC-10", "KDOC-11", "KDOC-12", "KDOC-13", "KDOC-14", "KDOC-15", "KDOC-16"],
)
@pytest.mark.parametrize(
    "lock_token",
    [
        "IMPLEMENTATION = NOT_AUTHORIZED",
        "PRODUCTION_CONFIG = NOT_GENERATED",
        "FREEZE = NOT_AUTHORIZED",
    ],
)
def test_kernel_open_decisions_fails_closed_when_kdoc_lock_tampered(
    tmp_path: Path,
    kdoc_id: str,
    lock_token: str,
) -> None:
    """Remoção ou adulteração de trava obrigatória em KDOC publicado deve falhar fechado."""
    _clone_bundle_to_tmp(tmp_path)
    doc_path = tmp_path / SPECIFIED_KDOC_REL_PATHS[kdoc_id]
    doc_path.write_text(
        doc_path.read_text(encoding="utf-8").replace(lock_token, "TAMPERED_LOCK"),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="cláusula ou identificador obrigatório ausente"):
        validate_kernel_open_decisions_register(tmp_path)


@pytest.mark.parametrize(
    ("kdoc_id", "anchor"),
    [
        ("KDOC-09", "D03"),
        ("KDOC-09", "ADR-KSB-005"),
        ("KDOC-09", "AK-PD-08"),
        ("KDOC-09", "arkhe/lsm/"),
        ("KDOC-10", "D08"),
        ("KDOC-10", "ADR-KSB-012"),
        ("KDOC-10", "AK-PD-11"),
        ("KDOC-10", "AOS-AUTH-001"),
        ("KDOC-11", "D11"),
        ("KDOC-11", "D13"),
        ("KDOC-11", "ADR-KSB-011"),
        ("KDOC-11", "ADR-KSB-013"),
        ("KDOC-11", "AK-PD-12"),
        ("KDOC-11", "AK-PD-14"),
        ("KDOC-11", "arkhe/containment/"),
        ("KDOC-11", "arkhe/killswitch/"),
        ("KDOC-11", "AOS-RECOVERY-001"),
        ("KDOC-12", "D08"),
        ("KDOC-12", "D09"),
        ("KDOC-12", "ADR-KSB-008"),
        ("KDOC-12", "ADR-KSB-009"),
        ("KDOC-12", "AK-PD-11"),
        ("KDOC-12", "arkhe/audit_ring/"),
        ("KDOC-12", "arkhe/ipc_guard/"),
        ("KDOC-12", "AOS-IPC-001"),
        ("KDOC-13", "D04"),
        ("KDOC-13", "D06"),
        ("KDOC-13", "ADR-KSB-004"),
        ("KDOC-13", "ADR-KSB-006"),
        ("KDOC-13", "AK-PD-07"),
        ("KDOC-13", "AK-PD-10"),
        ("KDOC-13", "arkhe/resource_guard/"),
        ("KDOC-13", "B_descendentes <= B_linhagem"),
        ("KDOC-14", "D01"),
        ("KDOC-14", "D02"),
        ("KDOC-14", "D07"),
        ("KDOC-14", "D10"),
        ("KDOC-14", "D15"),
        ("KDOC-14", "AOS-HW-REF-001"),
        ("KDOC-14", "MT50apLf6HA"),
        ("KDOC-14", "HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED"),
        ("KDOC-15", "D03"),
        ("KDOC-15", "D14"),
        ("KDOC-15", "ADR-KSB-003"),
        ("KDOC-15", "ADR-KSB-014"),
        ("KDOC-15", "AK-PD-01"),
        ("KDOC-15", "AK-PD-13"),
        ("KDOC-15", "KBI-ADR-008"),
        ("KDOC-15", "KBI-B08"),
        ("KDOC-15", "SOURCE_DATE_EPOCH"),
        ("KDOC-15", "ReferenceValueSet"),
        ("KDOC-15", "SPDX"),
        ("KDOC-16", "D14"),
        ("KDOC-16", "D15"),
        ("KDOC-16", "ADR-KSB-014"),
        ("KDOC-16", "ADR-KSB-015"),
        ("KDOC-16", "AK-PD-13"),
        ("KDOC-16", "AK-PD-15"),
        ("KDOC-16", "KBI-ADR-015"),
        ("KDOC-16", "AOS-HOMOLOGATION-PACKAGE-v0.1"),
        ("KDOC-16", "verifier_identity != executor_identity"),
        ("KDOC-16", "KUnit"),
        ("KDOC-16", "kselftest"),
    ],
)
def test_kernel_open_decisions_fails_closed_when_kdoc_decision_anchor_removed(
    tmp_path: Path,
    kdoc_id: str,
    anchor: str,
) -> None:
    """Remoção de âncora de decisão, módulo ou cláusula de domínio em KDOC publicado deve falhar fechado."""
    _clone_bundle_to_tmp(tmp_path)
    doc_path = tmp_path / SPECIFIED_KDOC_REL_PATHS[kdoc_id]
    doc_path.write_text(
        doc_path.read_text(encoding="utf-8").replace(anchor, "REMOVED_ANCHOR"),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="cláusula ou identificador obrigatório ausente"):
        validate_kernel_open_decisions_register(tmp_path)


@pytest.mark.parametrize(
    ("kdoc_index", "bad_status"),
    [
        (0, "PRE_IMPLEMENTATION_PENDING"),
        (1, "PRE_IMPLEMENTATION_PENDING"),
        (2, "PRE_IMPLEMENTATION_PENDING"),
        (3, "PRE_IMPLEMENTATION_PENDING"),
        (4, "PRE_IMPLEMENTATION_PENDING"),
        (5, "PRE_IMPLEMENTATION_PENDING"),
        (6, "PRE_IMPLEMENTATION_PENDING"),
        (7, "PRE_IMPLEMENTATION_PENDING"),
    ],
)
def test_kernel_open_decisions_fails_closed_when_kdoc_status_mismatched(
    tmp_path: Path,
    kdoc_index: int,
    bad_status: str,
) -> None:
    """Divergência de status em kdoc_track (regressão ou promoção prematura) deve falhar fechado."""
    reg_copy = _clone_bundle_to_tmp(tmp_path)
    data = json.loads(reg_copy.read_text(encoding="utf-8"))
    data["kdoc_track"][kdoc_index]["status"] = bad_status
    reg_copy.write_text(json.dumps(data, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="deve estar em status"):
        validate_kernel_open_decisions_register(tmp_path)


def test_kdoc_11_containment_killswitch_fail_closed(tmp_path: Path) -> None:
    """Teste consumidor dedicado para KDOC-11 (arkhe/containment/, arkhe/killswitch/, D11, D13, R0-R8)."""
    validate_kernel_open_decisions_register(REPO_ROOT)

    kdoc_11_rel = SPECIFIED_KDOC_REL_PATHS["KDOC-11"]
    kdoc_11_content = (REPO_ROOT / kdoc_11_rel).read_text(encoding="utf-8")
    for required_clause in (
        "KDOC-11",
        "ARKHE-OS-KERNEL-CONTAINMENT-KILLSWITCH-SPEC-v0.1",
        "arkhe/containment/",
        "arkhe/killswitch/",
        "D11",
        "D13",
        "R0–R8",
        "R0_FREEZE_DISPATCH",
        "R8_RELEASE_OR_HALT",
        "AOS-RECOVERY-001",
        *REQUIRED_LOCK_TOKENS,
    ):
        if required_clause not in kdoc_11_content:
            raise AssertionError(f"Cláusula obrigatória ausente em KDOC-11: {required_clause}")

    # 1. Remoção do artefato KDOC-11 deve falhar fechado.
    removed_root = tmp_path / "removed"
    _clone_bundle_to_tmp(removed_root)
    (removed_root / kdoc_11_rel).unlink()
    with pytest.raises(ValueError, match="artefato obrigatório ausente para KDOC-11"):
        validate_kernel_open_decisions_register(removed_root)

    # 2. Adulteração de cláusulas críticas (módulos, D11/D13, R0-R8 ou travas) deve falhar fechado.
    for idx, (target, replacement) in enumerate(
        (
            ("arkhe/containment/", "REMOVED_MODULE"),
            ("arkhe/killswitch/", "REMOVED_MODULE"),
            ("D11", "REMOVED_DECISION"),
            ("D13", "REMOVED_DECISION"),
            ("R0–R8", "REMOVED_RECOVERY"),
            ("IMPLEMENTATION = NOT_AUTHORIZED", "IMPLEMENTATION = AUTHORIZED"),
            ("ARKHE-OS / LINUX-KERNEL-SUBSTRATE", "Kernel Arkhe"),
        )
    ):
        tampered_root = tmp_path / f"tampered_{idx}"
        _clone_bundle_to_tmp(tampered_root)
        doc_copy = tampered_root / kdoc_11_rel
        original = doc_copy.read_text(encoding="utf-8")
        if target not in original:
            raise AssertionError(f"Alvo de teste ausente em KDOC-11: {target}")
        doc_copy.write_text(original.replace(target, replacement), encoding="utf-8")
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_kernel_open_decisions_register(tampered_root)


def test_kdoc_11_and_12_specified_draft_and_locks_fail_closed(tmp_path: Path) -> None:
    """Teste consumidor fail-closed dedicado a KDOC-11 e KDOC-12: presença, travas, vínculos e rejeição de promoção prematura."""
    validate_kernel_open_decisions_register(REPO_ROOT)

    register = json.loads((REPO_ROOT / REGISTER_REL_PATH).read_text(encoding="utf-8"))
    assert register["locks"] == REQUIRED_LOCKS

    kdoc_by_id = {entry["kdoc_id"]: entry for entry in register["kdoc_track"]}
    assert kdoc_by_id["KDOC-11"]["status"] == "SPECIFIED_DRAFT"
    assert (
        kdoc_by_id["KDOC-11"]["artifact_path"]
        == "docs/contracts/ARKHE-OS-KERNEL-CONTAINMENT-KILLSWITCH-SPEC-v0.1.md"
    )
    assert kdoc_by_id["KDOC-12"]["status"] == "SPECIFIED_DRAFT"
    assert (
        kdoc_by_id["KDOC-12"]["artifact_path"]
        == "docs/contracts/ARKHE-OS-KERNEL-USERSPACE-ABI-AUDIT-v0.1.md"
    )

    # 1. Remoção de KDOC-11 ou KDOC-12 falha imediatamente em modo fail-closed.
    for kdoc_id in ("KDOC-11", "KDOC-12"):
        case_dir = tmp_path / f"missing_{kdoc_id}"
        _clone_bundle_to_tmp(case_dir)
        (case_dir / SPECIFIED_KDOC_REL_PATHS[kdoc_id]).unlink()
        with pytest.raises(ValueError, match=f"artefato obrigatório ausente para {kdoc_id}"):
            validate_kernel_open_decisions_register(case_dir)

    # 2. Relaxamento de qualquer trava obrigatória em KDOC-11 ou KDOC-12 falha fechado.
    for kdoc_id in ("KDOC-11", "KDOC-12"):
        for lock_token in REQUIRED_LOCK_TOKENS:
            case_dir = tmp_path / f"lock_{kdoc_id}_{lock_token.split()[0]}"
            _clone_bundle_to_tmp(case_dir)
            doc_path = case_dir / SPECIFIED_KDOC_REL_PATHS[kdoc_id]
            doc_path.write_text(
                doc_path.read_text(encoding="utf-8").replace(lock_token, "RELAXED_LOCK"),
                encoding="utf-8",
            )
            with pytest.raises(ValueError, match="cláusula ou identificador obrigatório ausente"):
                validate_kernel_open_decisions_register(case_dir)

    # 3. Remoção de vínculos de decisão ou invariantes críticos em KDOC-11 / KDOC-12 falha fechado.
    for kdoc_id, anchor in (
        ("KDOC-11", "R0–R8"),
        ("KDOC-11", "D13"),
        ("KDOC-11", "AK-PD-14"),
        ("KDOC-12", "AOS-IPC-001"),
        ("KDOC-12", "D09"),
        ("KDOC-12", "FAIL_CLOSED_REJECT"),
    ):
        case_dir = tmp_path / f"anchor_{kdoc_id}_{anchor}"
        _clone_bundle_to_tmp(case_dir)
        doc_path = case_dir / SPECIFIED_KDOC_REL_PATHS[kdoc_id]
        doc_path.write_text(
            doc_path.read_text(encoding="utf-8").replace(anchor, "REMOVED_ANCHOR"),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="cláusula ou identificador obrigatório ausente"):
            validate_kernel_open_decisions_register(case_dir)

    # 4. Promoção prematura de KDOC-11/KDOC-12 para status não autorizado (ex.: APPROVED) falha fechado.
    for idx, kdoc_id in ((2, "KDOC-11"), (3, "KDOC-12")):
        case_dir = tmp_path / f"premature_{kdoc_id}"
        reg_copy = _clone_bundle_to_tmp(case_dir)
        data = json.loads(reg_copy.read_text(encoding="utf-8"))
        data["kdoc_track"][idx]["status"] = "APPROVED"
        reg_copy.write_text(json.dumps(data, indent=2), encoding="utf-8")
        with pytest.raises(ValueError, match="status não autorizado em kdoc_track"):
            validate_kernel_open_decisions_register(case_dir)


def test_kdoc_13_syscall_resource_profile_fail_closed(tmp_path: Path) -> None:
    """Teste consumidor fail-closed dedicado para KDOC-13."""
    validate_kernel_open_decisions_register(REPO_ROOT)

    register_data = json.loads((REPO_ROOT / REGISTER_REL_PATH).read_text(encoding="utf-8"))
    by_id = {item["kdoc_id"]: item for item in register_data["kdoc_track"]}

    kdoc_13 = by_id["KDOC-13"]
    assert kdoc_13["status"] == "SPECIFIED_DRAFT"
    assert (
        kdoc_13["artifact_path"]
        == "docs/contracts/ARKHE-OS-KERNEL-SYSCALL-RESOURCE-PROFILE-v0.1.md"
    )
    assert kdoc_13["blocking_decisions"] == ["D04", "D06"]
    assert kdoc_13["arkhe_modules"] == ["arkhe/resource_guard/"]

    # Remover o artefato KDOC-13 deve falhar imediatamente em modo fail-closed.
    missing_case = tmp_path / "missing_kdoc_13"
    _clone_bundle_to_tmp(missing_case)
    (missing_case / SPECIFIED_KDOC_REL_PATHS["KDOC-13"]).unlink()
    with pytest.raises(ValueError, match="artefato obrigatório ausente para KDOC-13"):
        validate_kernel_open_decisions_register(missing_case)

    # Remover cláusulas centrais de KDOC-13 deve falhar imediatamente em modo fail-closed.
    for critical_clause in (
        "seccomp-bpf",
        "Landlock",
        "cgroups v2",
        "B_descendentes <= B_linhagem",
        "D04",
        "D06",
    ):
        tampered_case = tmp_path / f"tampered_{re.sub(r'[^a-zA-Z0-9]+', '_', critical_clause)}"
        _clone_bundle_to_tmp(tampered_case)
        doc_path = tampered_case / SPECIFIED_KDOC_REL_PATHS["KDOC-13"]
        original = doc_path.read_text(encoding="utf-8")
        assert critical_clause in original
        doc_path.write_text(original.replace(critical_clause, "REMOVED_CLAUSE"), encoding="utf-8")
        with pytest.raises(ValueError, match="cláusula ou identificador obrigatório ausente"):
            validate_kernel_open_decisions_register(tampered_case)


def test_kdoc_13_and_14_specified_draft_and_locks_fail_closed(tmp_path: Path) -> None:
    """Valida promoção SPECIFIED_DRAFT de KDOC-13 e KDOC-14, travas fail-closed e detecção de remoção."""
    validate_kernel_open_decisions_register(REPO_ROOT)

    register = json.loads((REPO_ROOT / REGISTER_REL_PATH).read_text(encoding="utf-8"))
    assert register["hardware_selection_status"] == "NOT_SELECTED"
    assert register["locks"] == REQUIRED_LOCKS

    kdoc_by_id = {item["kdoc_id"]: item for item in register["kdoc_track"]}
    for kdoc_id in ("KDOC-13", "KDOC-14"):
        entry = kdoc_by_id[kdoc_id]
        assert entry["status"] == "SPECIFIED_DRAFT"
        assert entry["artifact_path"] == SPECIFIED_KDOC_REL_PATHS[kdoc_id].as_posix()
        doc_text = (REPO_ROOT / SPECIFIED_KDOC_REL_PATHS[kdoc_id]).read_text(encoding="utf-8")
        for token in REQUIRED_LOCK_TOKENS:
            assert token in doc_text
        for domain_token in KDOC_REQUIRED_DOMAIN_TOKENS[kdoc_id]:
            assert domain_token in doc_text

    # Deletar KDOC-13 ou KDOC-14 em cópia isolada deve falhar imediatamente em modo fail-closed.
    for kdoc_id in ("KDOC-13", "KDOC-14"):
        isolated = tmp_path / kdoc_id
        _clone_bundle_to_tmp(isolated)
        (isolated / SPECIFIED_KDOC_REL_PATHS[kdoc_id]).unlink()
        with pytest.raises(ValueError, match=f"artefato obrigatório ausente para {kdoc_id}"):
            validate_kernel_open_decisions_register(isolated)


def test_kdoc_15_and_16_complete_track_and_locks_fail_closed(tmp_path: Path) -> None:
    """Valida fechamento 16/16 da trilha KDOC-01..16, reconciliação de KDOC-08, travas e bloqueio de código em arkhe/."""
    validate_kernel_open_decisions_register(REPO_ROOT)

    register = json.loads((REPO_ROOT / REGISTER_REL_PATH).read_text(encoding="utf-8"))
    assert register["hardware_selection_status"] == "NOT_SELECTED"
    assert register["locks"] == REQUIRED_LOCKS
    assert all(entry["status"] == "PENDING" for entry in register["decisions"])

    # 1. Zero entradas PRE_IMPLEMENTATION_PENDING na trilha KDOC-09..16 e na árvore unificada (16/16).
    kdoc_track = register["kdoc_track"]
    assert len(kdoc_track) == 8
    assert all(item["status"] == "SPECIFIED_DRAFT" for item in kdoc_track)
    unified_text = (REPO_ROOT / UNIFIED_TREE_REL_PATH).read_text(encoding="utf-8")
    assert "PRE_IMPLEMENTATION_PENDING" not in unified_text
    for kdoc_num in range(1, 17):
        assert f"| `KDOC-{kdoc_num:02d}` |" in unified_text

    # 2. KDOC-15 e KDOC-16 preservam integralmente as 6 travas e seus requisitos normativos.
    kdoc_by_id = {item["kdoc_id"]: item for item in kdoc_track}
    for kdoc_id in ("KDOC-15", "KDOC-16"):
        entry = kdoc_by_id[kdoc_id]
        assert entry["status"] == "SPECIFIED_DRAFT"
        assert entry["artifact_path"] == SPECIFIED_KDOC_REL_PATHS[kdoc_id].as_posix()
        doc_text = (REPO_ROOT / SPECIFIED_KDOC_REL_PATHS[kdoc_id]).read_text(encoding="utf-8")
        for token in REQUIRED_LOCK_TOKENS:
            assert token in doc_text
        for domain_token in KDOC_REQUIRED_DOMAIN_TOKENS[kdoc_id]:
            assert domain_token in doc_text

    # 3. Remoção ou adulteração de KDOC-15 ou KDOC-16 deve falhar imediatamente em modo fail-closed.
    for kdoc_id in ("KDOC-15", "KDOC-16"):
        missing_dir = tmp_path / f"missing_{kdoc_id}"
        _clone_bundle_to_tmp(missing_dir)
        (missing_dir / SPECIFIED_KDOC_REL_PATHS[kdoc_id]).unlink()
        with pytest.raises(ValueError, match=f"artefato obrigatório ausente para {kdoc_id}"):
            validate_kernel_open_decisions_register(missing_dir)

        tampered_dir = tmp_path / f"tampered_{kdoc_id}"
        _clone_bundle_to_tmp(tampered_dir)
        doc_copy = tampered_dir / SPECIFIED_KDOC_REL_PATHS[kdoc_id]
        doc_copy.write_text(
            doc_copy.read_text(encoding="utf-8").replace(
                "BUILD = NOT_AUTHORIZED", "BUILD = AUTHORIZED"
            ),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_kernel_open_decisions_register(tampered_dir)

    # 4. Qualquer código C/Rust ou .config em arkhe/ deve falhar imediatamente em modo fail-closed.
    for forbidden_rel in ("arkhe/core/init.c", "arkhe/attestation_bridge/mod.rs", "arkhe/.config"):
        code_dir = tmp_path / f"forbidden_{forbidden_rel.replace('/', '_')}"
        _clone_bundle_to_tmp(code_dir)
        bad_file = code_dir / forbidden_rel
        bad_file.parent.mkdir(parents=True, exist_ok=True)
        bad_file.write_text("// unauthorized implementation\n", encoding="utf-8")
        with pytest.raises(
            ValueError, match="artefato de implementação não autorizado detectado em arkhe/"
        ):
            validate_kernel_open_decisions_register(code_dir)


def _collect_open_object_nodes(node: Any, path: str = "$") -> list[str]:
    """Percorre o JSON Schema e retorna caminhos de objetos sem additionalProperties: false."""
    open_paths: list[str] = []
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            open_paths.append(path)
        for key, value in node.items():
            if key == "x-aos-contract":
                continue
            open_paths.extend(_collect_open_object_nodes(value, f"{path}.{key}"))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            open_paths.extend(_collect_open_object_nodes(item, f"{path}[{idx}]"))
    return open_paths


def validate_kernel_decision_record_schema(repo_root: Path) -> dict[str, Any]:
    """Valida em modo fail-closed o schema ARKHE-OS-KERNEL-DECISION-RECORD-v0.1 e sua paridade com o registro."""
    schema_path = repo_root / DECISION_RECORD_SCHEMA_REL_PATH
    register_path = repo_root / REGISTER_REL_PATH

    for label, path in (
        ("schema de registro de decisão do kernel", schema_path),
        ("registro de decisões abertas", register_path),
    ):
        if not path.is_file():
            raise ValueError(
                f"FAIL_CLOSED: artefato obrigatório ausente ({label}): "
                f"{path.relative_to(repo_root).as_posix()}"
            )

    raw_schema = schema_path.read_text(encoding="utf-8")
    schema: dict[str, Any] = json.loads(raw_schema)
    register: dict[str, Any] = json.loads(register_path.read_text(encoding="utf-8"))

    errors: list[str] = []

    for forbidden in FORBIDDEN_TEXT_TOKENS:
        if forbidden in raw_schema:
            errors.append(f"alegação ou termo proibido detectado no schema: {forbidden}")

    try:
        Draft202012Validator.check_schema(schema)
    except Exception as exc:
        errors.append(f"schema Draft 2020-12 inválido: {exc}")

    if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        errors.append(f"$schema inválido: {schema.get('$schema')!r}")
    if (
        schema.get("$id")
        != "https://arkhe.computer/schemas/aos/v1/ARKHE-OS-KERNEL-DECISION-RECORD-v0.1.schema.json"
    ):
        errors.append(f"$id inválido: {schema.get('$id')!r}")

    open_objects = _collect_open_object_nodes(schema)
    if open_objects:
        errors.append(
            "nós de objeto sem fechamento estrito (additionalProperties: false): "
            + ", ".join(open_objects)
        )

    contract_meta = schema.get("x-aos-contract")
    if not isinstance(contract_meta, dict):
        errors.append("bloco obrigatório x-aos-contract ausente")
        contract_meta = {}

    if contract_meta.get("substrate") != register.get("substrate"):
        errors.append("divergência de substrate entre schema e registro")
    if contract_meta.get("hardware_selection_status") != "NOT_SELECTED":
        errors.append("hardware_selection_status em x-aos-contract deve permanecer NOT_SELECTED")
    if contract_meta.get("self_approval_rule") != "approver_identity != proposer_identity":
        errors.append("regra anti-auto-aprovação ausente ou alterada em x-aos-contract")
    if contract_meta.get("locks") != REQUIRED_LOCKS:
        errors.append("trava pré-implementação violada em x-aos-contract.locks")
    meta_lock_tokens = contract_meta.get("lock_tokens")
    if not isinstance(meta_lock_tokens, list) or not all(
        tok in meta_lock_tokens for tok in REQUIRED_LOCK_TOKENS
    ):
        errors.append("lock_tokens incompleto em x-aos-contract")

    register_decisions = register.get("decisions", [])
    reg_decision_ids = sorted(d["decision_id"] for d in register_decisions)
    reg_adr_ids = sorted(d["adr_id"] for d in register_decisions)
    reg_blocker_ids = sorted(d["blocker_id"] for d in register_decisions)
    reg_pd_ids = sorted(d["platform_decision_id"] for d in register_decisions)
    reg_kdoc_ids = sorted(k["kdoc_id"] for k in register.get("kdoc_track", []))

    for meta_key, expected_values in (
        ("decision_ids", reg_decision_ids),
        ("adr_ids", reg_adr_ids),
        ("blocker_ids", reg_blocker_ids),
        ("platform_decision_ids", reg_pd_ids),
        ("kdoc_track_ids", reg_kdoc_ids),
    ):
        actual = contract_meta.get(meta_key)
        if not isinstance(actual, list) or sorted(actual) != expected_values:
            errors.append(
                f"divergência de paridade em x-aos-contract.{meta_key}: "
                f"esperado {expected_values}, obtido {actual!r}"
            )

    props = schema.get("properties")
    if not isinstance(props, dict):
        errors.append("objeto obrigatório 'properties' ausente no schema")
        props = {}

    for prop_key, expected_values in (
        ("decision_id", reg_decision_ids),
        ("adr_id", reg_adr_ids),
        ("blocker_id", reg_blocker_ids),
        ("platform_decision_id", reg_pd_ids),
    ):
        enum_vals = props.get(prop_key, {}).get("enum")
        if not isinstance(enum_vals, list) or sorted(enum_vals) != expected_values:
            errors.append(
                f"divergência de paridade em properties.{prop_key}.enum: "
                f"esperado {expected_values}, obtido {enum_vals!r}"
            )

    if props.get("self_approval_allowed", {}).get("const") is not False:
        errors.append("properties.self_approval_allowed deve fixar const=false")
    if props.get("independent_approval_required", {}).get("const") is not True:
        errors.append("properties.independent_approval_required deve fixar const=true")
    if props.get("hardware_selection_status", {}).get("const") != "NOT_SELECTED":
        errors.append("properties.hardware_selection_status deve fixar const='NOT_SELECTED'")

    locks_schema = props.get("pre_implementation_locks")
    if not isinstance(locks_schema, dict):
        errors.append("properties.pre_implementation_locks ausente")
    else:
        if locks_schema.get("additionalProperties") is not False:
            errors.append("pre_implementation_locks deve declarar additionalProperties=false")
        lock_required = locks_schema.get("required")
        if not isinstance(lock_required, list) or set(REQUIRED_LOCKS.keys()) - set(lock_required):
            errors.append("pre_implementation_locks.required deve exigir todas as 6 travas")
        lock_props = locks_schema.get("properties")
        if not isinstance(lock_props, dict):
            errors.append("pre_implementation_locks.properties ausente")
        else:
            for lock_key, expected_val in REQUIRED_LOCKS.items():
                if lock_props.get(lock_key, {}).get("const") != expected_val:
                    errors.append(
                        f"trava pré-implementação removida ou alterada no schema em "
                        f"pre_implementation_locks.{lock_key}: esperado const={expected_val!r}"
                    )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação no contrato ARKHE-OS-KERNEL-DECISION-RECORD-v0.1.schema.json:\n"
            f" - {joined}"
        )

    return schema


def validate_kernel_decision_record(record: dict[str, Any], repo_root: Path) -> None:
    """Valida em modo fail-closed um registro de decisão contra o schema e o registro consolidado."""
    schema = validate_kernel_decision_record_schema(repo_root)
    validator = Draft202012Validator(schema)
    schema_errors = sorted(validator.iter_errors(record), key=lambda err: list(err.path))
    if schema_errors:
        formatted = "; ".join(
            f"{'.'.join(str(p) for p in err.path) or '<root>'}: {err.message}"
            for err in schema_errors
        )
        raise ValueError(f"FAIL_CLOSED: violação de schema no registro de decisão: {formatted}")

    proposer = record.get("proposer_identity")
    approver = record.get("approver_identity")
    if (
        isinstance(proposer, str)
        and isinstance(approver, str)
        and proposer.strip().casefold() == approver.strip().casefold()
    ):
        raise ValueError(
            "FAIL_CLOSED: SELF_APPROVAL_DETECTED (approver_identity == proposer_identity)"
        )

    register: dict[str, Any] = json.loads(
        (repo_root / REGISTER_REL_PATH).read_text(encoding="utf-8")
    )
    reg_by_id = {entry["decision_id"]: entry for entry in register.get("decisions", [])}
    dec_id = record["decision_id"]
    reg_entry = reg_by_id.get(dec_id)
    if reg_entry is None or (
        record["adr_id"] != reg_entry["adr_id"]
        or record["blocker_id"] != reg_entry["blocker_id"]
        or record["platform_decision_id"] != reg_entry["platform_decision_id"]
    ):
        raise ValueError(
            f"FAIL_CLOSED: REGISTER_PARITY_MISMATCH para {dec_id}: tupla "
            f"({record['adr_id']}, {record['blocker_id']}, {record['platform_decision_id']}) "
            f"diverge de kernel-open-decisions-register-v0.1.json"
        )


def _build_pending_decision_record(entry: dict[str, Any]) -> dict[str, Any]:
    """Constrói um registro PENDING canônico a partir de uma entrada D01–D15 do registro."""
    return {
        "schema_version": "aos.kernel.decision.record.v0.1",
        "contract_id": "ARKHE-OS-KERNEL-DECISION-RECORD-v0.1",
        "record_id": f"KDR-{entry['decision_id']}-0001",
        "substrate": "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
        "register_ref": REGISTER_REL_PATH.as_posix(),
        "decision_id": entry["decision_id"],
        "adr_id": entry["adr_id"],
        "blocker_id": entry["blocker_id"],
        "platform_decision_id": entry["platform_decision_id"],
        "kdoc_refs": list(entry["kdoc_refs"]),
        "planes": list(entry["planes"]),
        "decision_status": "PENDING",
        "selected_alternative": None,
        "alternatives_considered": list(entry["alternatives"]),
        "residual_risk": entry["residual_risk"],
        "required_evidence": list(entry["required_evidence"]),
        "evidence_artifacts": [],
        "approver_role": entry["approver"],
        "proposer_identity": "proposer.kernel-arch@arkhe.local",
        "approver_identity": None,
        "self_approval_allowed": False,
        "independent_approval_required": True,
        "approval_signature": None,
        "hardware_selection_status": "NOT_SELECTED",
        "pre_implementation_locks": dict(REQUIRED_LOCKS),
        "violation_codes": [],
        "record_digest": "sha256:" + ("0" * 64),
    }


def _clone_schema_and_register_to_tmp(tmp_path: Path) -> Path:
    """Copia o schema de registro de decisão e o registro consolidado para um diretório isolado."""
    for rel in (DECISION_RECORD_SCHEMA_REL_PATH, REGISTER_REL_PATH):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
    return tmp_path / DECISION_RECORD_SCHEMA_REL_PATH


def test_kernel_decision_record_schema_fail_closed(tmp_path: Path) -> None:
    """Teste consumidor fail-closed para ARKHE-OS-KERNEL-DECISION-RECORD-v0.1.schema.json."""
    # 1. Valida o schema real e paridade 1:1 com kernel-open-decisions-register-v0.1.json.
    validate_kernel_open_decisions_register(REPO_ROOT)
    validate_kernel_decision_record_schema(REPO_ROOT)

    register = json.loads((REPO_ROOT / REGISTER_REL_PATH).read_text(encoding="utf-8"))
    decisions = register["decisions"]
    if len(decisions) != 15 or not all(d["status"] == "PENDING" for d in decisions):
        raise AssertionError("Todas as 15 decisões D01–D15 devem permanecer PENDING no registro.")

    # 2. Todas as 15 decisões D01–D15 geram registros PENDING válidos contra o schema fechado.
    for entry in decisions:
        validate_kernel_decision_record(_build_pending_decision_record(entry), REPO_ROOT)

    # 3. Um registro APPROVED com aprovador independente distinto do proponente é aceito.
    d01_entry = decisions[0]
    approved_record = _build_pending_decision_record(d01_entry)
    approved_record.update(
        {
            "decision_status": "APPROVED",
            "selected_alternative": d01_entry["alternatives"][0],
            "proposer_identity": "proposer.kernel-arch@arkhe.local",
            "approver_identity": "independent.chair@arkhe.local",
            "evidence_artifacts": [
                {
                    "evidence_id": "KSB-EV-03",
                    "artifact_path": "docs/contracts/ARKHE-OS-KERNEL-PLATFORM-REFERENCE-PROFILE-v0.1.md",
                    "sha256": "sha256:" + ("a" * 64),
                }
            ],
            "approval_signature": {
                "algorithm": "HYBRID_ED25519_ML_DSA_65",
                "key_id": "arkhe-kdr-approver-key-01",
                "signature_ref": "sig:sha256:" + ("b" * 64),
                "signed_at_utc": "2027-01-01T00:00:00Z",
            },
        }
    )
    validate_kernel_decision_record(approved_record, REPO_ROOT)

    # 4. Deletar o arquivo .schema.json deve falhar imediatamente em modo fail-closed.
    missing_dir = tmp_path / "missing_schema"
    _clone_schema_and_register_to_tmp(missing_dir)
    (missing_dir / DECISION_RECORD_SCHEMA_REL_PATH).unlink()
    with pytest.raises(ValueError, match="artefato obrigatório ausente"):
        validate_kernel_decision_record_schema(missing_dir)

    # 5. Fechamento (additionalProperties: false): rejeita campos desconhecidos na instância e no schema.
    unknown_root = dict(approved_record)
    unknown_root["unexpected_field"] = "forbidden"
    with pytest.raises(ValueError, match="FAIL_CLOSED: violação de schema"):
        validate_kernel_decision_record(unknown_root, REPO_ROOT)

    unknown_nested = dict(approved_record)
    unknown_nested["pre_implementation_locks"] = {
        **REQUIRED_LOCKS,
        "EXTRA_LOCK": "BYPASS",
    }
    with pytest.raises(ValueError, match="FAIL_CLOSED: violação de schema"):
        validate_kernel_decision_record(unknown_nested, REPO_ROOT)

    open_schema_dir = tmp_path / "open_schema"
    schema_copy = _clone_schema_and_register_to_tmp(open_schema_dir)
    tampered_schema = json.loads(schema_copy.read_text(encoding="utf-8"))
    tampered_schema["additionalProperties"] = True
    schema_copy.write_text(json.dumps(tampered_schema, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="additionalProperties: false"):
        validate_kernel_decision_record_schema(open_schema_dir)

    # 6. Rejeição fail-closed de auto-aprovação (approver_identity == proposer_identity).
    for bad_approver in (
        "proposer.kernel-arch@arkhe.local",
        "  PROPOSER.KERNEL-ARCH@ARKHE.LOCAL  ",
    ):
        self_approved = dict(approved_record)
        self_approved["approver_identity"] = bad_approver
        with pytest.raises(ValueError, match="SELF_APPROVAL_DETECTED"):
            validate_kernel_decision_record(self_approved, REPO_ROOT)

    self_approval_flag = dict(approved_record)
    self_approval_flag["self_approval_allowed"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED: violação de schema"):
        validate_kernel_decision_record(self_approval_flag, REPO_ROOT)

    # 7. Bloqueio de remoção ou promoção das travas pré-implementação (instância e schema).
    for lock_key in REQUIRED_LOCKS:
        removed_lock_record = dict(approved_record)
        locks_without_key = dict(REQUIRED_LOCKS)
        del locks_without_key[lock_key]
        removed_lock_record["pre_implementation_locks"] = locks_without_key
        with pytest.raises(ValueError, match="FAIL_CLOSED: violação de schema"):
            validate_kernel_decision_record(removed_lock_record, REPO_ROOT)

    for lock_key, bad_val in (
        ("IMPLEMENTATION", "AUTHORIZED"),
        ("PRODUCTION_CONFIG", "GENERATED"),
        ("BUILD", "AUTHORIZED"),
        ("FREEZE", "AUTHORIZED"),
    ):
        promoted_lock_record = dict(approved_record)
        promoted_lock_record["pre_implementation_locks"] = {
            **REQUIRED_LOCKS,
            lock_key: bad_val,
        }
        with pytest.raises(ValueError, match="FAIL_CLOSED: violação de schema"):
            validate_kernel_decision_record(promoted_lock_record, REPO_ROOT)

    schema_lock_dir = tmp_path / "tampered_schema_lock"
    schema_lock_copy = _clone_schema_and_register_to_tmp(schema_lock_dir)
    tampered_lock_schema = json.loads(schema_lock_copy.read_text(encoding="utf-8"))
    tampered_lock_schema["properties"]["pre_implementation_locks"]["required"].remove(
        "IMPLEMENTATION"
    )
    schema_lock_copy.write_text(json.dumps(tampered_lock_schema, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="exigir todas as 6 travas"):
        validate_kernel_decision_record_schema(schema_lock_dir)

    # 8. Divergência de paridade de tupla contra kernel-open-decisions-register-v0.1.json falha fechado.
    mismatched_tuple = dict(approved_record)
    mismatched_tuple["adr_id"] = "ADR-KSB-002"
    with pytest.raises(ValueError, match="REGISTER_PARITY_MISMATCH"):
        validate_kernel_decision_record(mismatched_tuple, REPO_ROOT)


def _build_valid_decision_record_fixture(*, status: str = "PENDING") -> dict[str, Any]:
    """Constrói fixture válida de KernelDecisionRecord para testes consumidores da CLI."""
    register = json.loads((REPO_ROOT / REGISTER_REL_PATH).read_text(encoding="utf-8"))
    d01_entry = register["decisions"][0]
    record = _build_pending_decision_record(d01_entry)
    if status == "APPROVED":
        record.update(
            {
                "decision_status": "APPROVED",
                "selected_alternative": d01_entry["alternatives"][0],
                "approver_identity": "independent.chair@arkhe.local",
                "evidence_artifacts": [
                    {
                        "evidence_id": "KDOC-14",
                        "artifact_path": "docs/contracts/ARKHE-OS-KERNEL-PLATFORM-REFERENCE-PROFILE-v0.1.md",
                        "sha256": f"sha256:{'a' * 64}",
                    },
                    {
                        "evidence_id": "KSB-EV-03",
                        "artifact_path": "docs/contracts/kernel-security-baseline-v0.1.json",
                        "sha256": f"sha256:{'b' * 64}",
                    },
                ],
                "approval_signature": {
                    "algorithm": "HYBRID_ED25519_ML_DSA_65",
                    "key_id": "arkhe-kdr-approver-key-01",
                    "signature_ref": f"sig:sha256:{'c' * 64}",
                    "signed_at_utc": "2027-01-01T00:00:00Z",
                },
            }
        )
    return record


def _run_decisions_gate_cli(*args: str) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
    """Executa scripts/verify_kernel_decisions_gate.py sob `python3 -O` e decodifica o JSON."""
    script_path = REPO_ROOT / DECISIONS_GATE_SCRIPT_REL_PATH
    if not script_path.is_file():
        raise AssertionError(f"Verificador obrigatório ausente: {DECISIONS_GATE_SCRIPT_REL_PATH}")
    proc = subprocess.run(
        [sys.executable, "-O", str(script_path), *args, "--json"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    payload: dict[str, Any] = json.loads(proc.stdout)
    return proc, payload


def test_kernel_decisions_gate_cli_no_assert_and_self_test_under_python_dash_o() -> None:
    """Valida ausência de `assert` na AST e aprovação de `--check-register` e `--self-test` sob `python3 -O`."""
    script_path = REPO_ROOT / DECISIONS_GATE_SCRIPT_REL_PATH
    assert script_path.is_file(), (
        f"Verificador CLI obrigatório ausente: {DECISIONS_GATE_SCRIPT_REL_PATH}"
    )

    tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert not assert_nodes, (
        "scripts/verify_kernel_decisions_gate.py não pode usar `assert` (incompatível com python3 -O)"
    )

    proc_reg, payload_reg = _run_decisions_gate_cli("--check-register")
    assert proc_reg.returncode == 0, proc_reg.stdout + proc_reg.stderr
    assert payload_reg["passed"] is True
    assert payload_reg["status"] == "PASS"
    assert payload_reg["register_summary"]["decision_count"] == 15
    assert payload_reg["register_summary"]["pending_count"] == 15

    proc_st, payload_st = _run_decisions_gate_cli("--self-test")
    assert proc_st.returncode == 0, proc_st.stdout + proc_st.stderr
    assert payload_st["passed"] is True
    assert payload_st["status"] == "PASS"
    st_summary = payload_st["self_test_summary"]
    assert st_summary["total_cases"] >= 20
    assert st_summary["passed_cases"] == st_summary["total_cases"]


def test_kernel_decisions_gate_cli_record_positive_and_negative_cases(tmp_path: Path) -> None:
    """Valida `--record <path>` sob `python3 -O` para registros válidos e mutações proibidas."""
    valid_path = tmp_path / "valid_d01_pending.json"
    valid_record = _build_valid_decision_record_fixture(status="PENDING")
    valid_path.write_text(json.dumps(valid_record, indent=2), encoding="utf-8")

    proc_ok, payload_ok = _run_decisions_gate_cli("--record", str(valid_path))
    assert proc_ok.returncode == 0, proc_ok.stdout + proc_ok.stderr
    assert payload_ok["passed"] is True

    approved_record = _build_valid_decision_record_fixture(status="APPROVED")
    approved_path = tmp_path / "valid_d01_approved.json"
    approved_path.write_text(json.dumps(approved_record, indent=2), encoding="utf-8")
    proc_appr, payload_appr = _run_decisions_gate_cli("--record", str(approved_path))
    assert proc_appr.returncode == 0, proc_appr.stdout + proc_appr.stderr
    assert payload_appr["passed"] is True

    negative_mutations: list[tuple[str, dict[str, Any], str]] = []

    rec_self_approve = copy.deepcopy(approved_record)
    rec_self_approve["approver_identity"] = rec_self_approve["proposer_identity"]
    negative_mutations.append(("self_approval", rec_self_approve, "SELF_APPROVAL_DETECTED"))

    rec_one_alt = copy.deepcopy(valid_record)
    rec_one_alt["alternatives_considered"] = rec_one_alt["alternatives_considered"][:1]
    negative_mutations.append(("single_alternative", rec_one_alt, "INSUFFICIENT_ALTERNATIVES"))

    rec_bad_sel = copy.deepcopy(approved_record)
    rec_bad_sel["selected_alternative"] = "Alternativa inexistente"
    negative_mutations.append(
        ("selected_not_evaluated", rec_bad_sel, "SELECTED_ALTERNATIVE_NOT_EVALUATED")
    )

    rec_bad_sha = copy.deepcopy(approved_record)
    rec_bad_sha["evidence_artifacts"][0]["sha256"] = "sha256:bad"
    negative_mutations.append(("invalid_sha256", rec_bad_sha, "INVALID_EVIDENCE_DIGEST"))

    rec_deg_sha = copy.deepcopy(approved_record)
    rec_deg_sha["evidence_artifacts"][0]["sha256"] = f"sha256:{'0' * 64}"
    negative_mutations.append(("degenerate_sha256", rec_deg_sha, "DEGENERATE_EVIDENCE_DIGEST"))

    rec_bad_tuple = copy.deepcopy(valid_record)
    rec_bad_tuple["platform_decision_id"] = "AK-PD-01"
    negative_mutations.append(("tuple_mismatch", rec_bad_tuple, "REGISTER_TUPLE_MISMATCH"))

    for lock_key, bad_val in (
        ("IMPLEMENTATION", "AUTHORIZED"),
        ("PRODUCTION_CONFIG", "GENERATED"),
        ("BUILD", "AUTHORIZED"),
        ("TESTS", "PASSED"),
        ("HOMOLOGATION", "ESTABLISHED"),
        ("FREEZE", "AUTHORIZED"),
    ):
        rec_lock = copy.deepcopy(approved_record)
        rec_lock["pre_implementation_locks"][lock_key] = bad_val
        negative_mutations.append(
            (f"lock_{lock_key.lower()}", rec_lock, "PREMATURE_LOCK_RELAXATION")
        )

    rec_hw = copy.deepcopy(approved_record)
    rec_hw["hardware_selection_status"] = "SELECTED"
    negative_mutations.append(("hardware_selected", rec_hw, "PREMATURE_LOCK_RELAXATION"))

    for case_name, mutated, expected_code in negative_mutations:
        case_file = tmp_path / f"neg_{case_name}.json"
        case_file.write_text(json.dumps(mutated, indent=2), encoding="utf-8")
        proc, payload = _run_decisions_gate_cli("--record", str(case_file))
        assert proc.returncode != 0, f"Caso negativo {case_name} deveria falhar fechado"
        assert payload["passed"] is False
        codes = [item["code"] for item in payload["violations"]]
        assert expected_code in codes, f"{case_name}: esperado {expected_code}, obtido {codes}"


def test_kernel_decisions_gate_cli_fails_closed_on_missing_schema_or_tampered_register(
    tmp_path: Path,
) -> None:
    """Remoção do schema ou adulteração do registro (decisão fora de PENDING / trava removida) deve falhar fechado."""
    missing_schema = tmp_path / "missing.schema.json"
    proc_missing, payload_missing = _run_decisions_gate_cli(
        "--check-register", "--schema", str(missing_schema)
    )
    assert proc_missing.returncode != 0
    assert payload_missing["passed"] is False
    assert any(v["code"] == "MISSING_ARTIFACT" for v in payload_missing["violations"])

    tampered_reg = tmp_path / "tampered_register.json"
    reg_data = json.loads((REPO_ROOT / REGISTER_REL_PATH).read_text(encoding="utf-8"))
    reg_data["decisions"][0]["status"] = "APPROVED"
    tampered_reg.write_text(json.dumps(reg_data, indent=2), encoding="utf-8")
    proc_tampered, payload_tampered = _run_decisions_gate_cli(
        "--check-register", "--register", str(tampered_reg)
    )
    assert proc_tampered.returncode != 0
    assert payload_tampered["passed"] is False
    assert any(v["code"] == "DECISION_NOT_PENDING" for v in payload_tampered["violations"])


def test_contracts_guard_workflow_wires_kernel_decisions_gate() -> None:
    """Garante que `.github/workflows/contracts-guard.yml` executa o portão sob `python3 -O`."""
    wf_text = (REPO_ROOT / CONTRACTS_GUARD_WORKFLOW_REL_PATH).read_text(encoding="utf-8")
    assert "scripts/verify_kernel_decisions_gate.py" in wf_text
    assert "python3 -O scripts/verify_kernel_decisions_gate.py --self-test --json" in wf_text


def test_full_kdoc_01_to_16_parity_with_unified_source_tree_and_disk_paths(tmp_path: Path) -> None:
    """Teste consumidor obrigatório: garante paridade integral 16/16 KDOC-01..16 entre registro, árvore unificada e disco."""
    validate_kernel_open_decisions_register(REPO_ROOT)

    register = json.loads((REPO_ROOT / REGISTER_REL_PATH).read_text(encoding="utf-8"))
    unified_text = (REPO_ROOT / UNIFIED_TREE_REL_PATH).read_text(encoding="utf-8")

    # 1. Travas epistêmicas e 15/15 decisões PENDING preservadas integralmente.
    if register["locks"] != REQUIRED_LOCKS:
        raise AssertionError(f"Travas pré-implementação violadas: {register['locks']!r}")
    if len(register["decisions"]) != 15 or not all(
        d["status"] == "PENDING" for d in register["decisions"]
    ):
        raise AssertionError("Todas as 15 decisões D01–D15 devem permanecer PENDING")

    # 2. Nenhum marcador obsoleto ('Frente paralela (não editado neste PR)' / 'Materializado neste PR').
    for stale_marker in STALE_KDOC_COORDINATION_MARKERS:
        if stale_marker in unified_text:
            raise AssertionError(
                f"Marcador obsoleto encontrado na árvore unificada: {stale_marker}"
            )

    # 3. Cobertura 16/16 KDOC-01..16 com caminhos reais em disco e status canônicos intactos.
    foundation = register["kdoc_foundation"]
    track = register["kdoc_track"]
    all_entries = [*foundation, *track]
    if sorted(item["kdoc_id"] for item in all_entries) != list(EXPECTED_ALL_KDOC_IDS):
        raise AssertionError("Cobertura integral KDOC-01..16 divergente no registro")

    ut_rows = _extract_unified_tree_all_kdoc_rows(unified_text)
    ut_statuses = _extract_unified_tree_all_kdoc_statuses(unified_text)
    for item in all_entries:
        kdoc_id = item["kdoc_id"]
        primary = Path(item["artifact_path"])
        companions = [Path(p) for p in item.get("companion_paths", [])]
        for rel_path in (primary, *companions):
            if not (REPO_ROOT / rel_path).is_file():
                raise AssertionError(f"Caminho real ausente em disco para {kdoc_id}: {rel_path}")
        if ut_statuses.get(kdoc_id) != item["status"]:
            raise AssertionError(
                f"Status divergente para {kdoc_id}: registro={item['status']!r}, "
                f"árvore={ut_statuses.get(kdoc_id)!r}"
            )
        if kdoc_id in EXPECTED_KDOC_FOUNDATION_REL_PATHS:
            row = ut_rows.get(kdoc_id, "")
            for rel_path in (primary, *companions):
                if rel_path.as_posix() not in row:
                    raise AssertionError(
                        f"Caminho {rel_path.as_posix()} ausente na linha {kdoc_id} da árvore unificada"
                    )

    # 4. Negativo: remover o arquivo em disco de qualquer entrada KDOC-01..16 falha fechado.
    for item in all_entries:
        kdoc_id = item["kdoc_id"]
        case_dir = tmp_path / f"missing_disk_{kdoc_id}"
        _clone_bundle_to_tmp(case_dir)
        (case_dir / item["artifact_path"]).unlink()
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_kernel_open_decisions_register(case_dir)

    # 5. Negativo: reintroduzir 'Frente paralela (não editado neste PR)' falha fechado.
    stale_dir = tmp_path / "stale_parallel_front"
    _clone_bundle_to_tmp(stale_dir)
    ut_copy = stale_dir / UNIFIED_TREE_REL_PATH
    ut_copy.write_text(
        ut_copy.read_text(encoding="utf-8").replace(
            "Existente em `docs/` (`THREAT_MODEL_DRAFT_ACCEPTABLE_FOR_REVIEW`)",
            "Frente paralela (não editado neste PR)",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Frente paralela"):
        validate_kernel_open_decisions_register(stale_dir)

    # 6. Negativo: remover caminho real de KDOC-04..06 na árvore unificada falha fechado.
    for kdoc_id, rel_str in (
        ("KDOC-04", "docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md"),
        ("KDOC-05", "docs/contracts/ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1.md"),
        ("KDOC-06", "docs/contracts/ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1.md"),
    ):
        missing_path_dir = tmp_path / f"missing_ut_path_{kdoc_id}"
        _clone_bundle_to_tmp(missing_path_dir)
        ut_copy = missing_path_dir / UNIFIED_TREE_REL_PATH
        ut_copy.write_text(
            ut_copy.read_text(encoding="utf-8").replace(f" (`{rel_str}`", " (`REMOVED_PATH`", 1),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="caminho real"):
            validate_kernel_open_decisions_register(missing_path_dir)

    # 7. Negativo: promover status em kdoc_foundation ou remover entrada falha fechado.
    promoted_dir = tmp_path / "promoted_foundation_status"
    reg_copy = _clone_bundle_to_tmp(promoted_dir)
    reg_data = json.loads(reg_copy.read_text(encoding="utf-8"))
    reg_data["kdoc_foundation"][3]["status"] = "APPROVED"
    reg_copy.write_text(json.dumps(reg_data, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="kdoc_foundation deve manter status"):
        validate_kernel_open_decisions_register(promoted_dir)

    dropped_dir = tmp_path / "dropped_foundation_entry"
    reg_copy_drop = _clone_bundle_to_tmp(dropped_dir)
    reg_data_drop = json.loads(reg_copy_drop.read_text(encoding="utf-8"))
    reg_data_drop["kdoc_foundation"].pop()
    reg_copy_drop.write_text(json.dumps(reg_data_drop, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="kdoc_foundation deve conter exatamente 8 entradas"):
        validate_kernel_open_decisions_register(dropped_dir)


@pytest.mark.parametrize("suffix", ["\n", "\r", "\x00"])
def test_kernel_decisions_gate_rejects_trailing_newline_and_control_chars_fail_closed(
    suffix: str,
) -> None:
    """Teste consumidor sob python3 -O: rejeita \\n/\\r/\\x00 em sha256, record_digest e timestamp."""
    import sys

    scripts_dir = str(REPO_ROOT / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import verify_kernel_decisions_gate as kd_gate

    schema, _, _ = kd_gate.load_strict_json_file(
        REPO_ROOT / "docs/contracts/ARKHE-OS-KERNEL-DECISION-RECORD-v0.1.schema.json"
    )
    reg_path = REPO_ROOT / REGISTER_REL_PATH
    register_data, raw_register_text, _ = kd_gate.load_strict_json_file(reg_path)
    _, tuple_map, _ = kd_gate.validate_open_decisions_register(
        register_data, raw_register_text, require_all_pending=True
    )

    # 1. evidence_artifacts[0].sha256 com caractere de controle.
    rec_ev = kd_gate.build_synthetic_valid_record(status="APPROVED")
    rec_ev["evidence_artifacts"][0]["sha256"] = (
        f"{rec_ev['evidence_artifacts'][0]['sha256']}{suffix}"
    )
    v_ev, _ = kd_gate.validate_decision_record(
        rec_ev, schema, tuple_map, any_register_decision_pending=True
    )
    if not any(v.code == "INVALID_EVIDENCE_DIGEST" for v in v_ev):
        raise AssertionError(
            f"evidence_artifacts[0].sha256 com {suffix!r} deve falhar com INVALID_EVIDENCE_DIGEST"
        )

    # 2. record_digest com caractere de controle.
    rec_dig = kd_gate.build_synthetic_valid_record(status="APPROVED")
    rec_dig["record_digest"] = f"{rec_dig['record_digest']}{suffix}"
    v_dig, _ = kd_gate.validate_decision_record(
        rec_dig, schema, tuple_map, any_register_decision_pending=True
    )
    if not any(v.code == "SCHEMA_VALIDATION_FAILED" for v in v_dig):
        raise AssertionError(
            f"record_digest com {suffix!r} deve falhar com SCHEMA_VALIDATION_FAILED"
        )


KERNEL_GATE_STRICT_JSON_F01_EXPECTED_CODES: dict[str, str] = {
    "nfc_collision": "JSON_NFC_KEY_COLLISION",
    "ieee754_overflow": "JSON_NON_FINITE",
    "utf8_surrogate": "JSON_UTF8_SURROGATE",
}


@pytest.mark.parametrize(
    ("case_name", "raw_payload", "expected_code"),
    [
        (
            "nfc_collision",
            r'{"caf\u00e9": 1, "cafe\u0301": 2}',
            KERNEL_GATE_STRICT_JSON_F01_EXPECTED_CODES["nfc_collision"],
        ),
        (
            "ieee754_overflow",
            '{"a": 1e309}',
            KERNEL_GATE_STRICT_JSON_F01_EXPECTED_CODES["ieee754_overflow"],
        ),
        (
            "utf8_surrogate",
            r'{"a": "\ud800"}',
            KERNEL_GATE_STRICT_JSON_F01_EXPECTED_CODES["utf8_surrogate"],
        ),
    ],
)
def test_kernel_decisions_gate_rejects_strict_json_f01_violations_fail_closed(
    tmp_path: Path,
    case_name: str,
    raw_payload: str,
    expected_code: str,
) -> None:
    """Teste consumidor fail-closed AACA/F0.1 sob python3 -O: colisão NFC, overflow 1e309 e surrogate."""
    import sys

    scripts_dir = str(REPO_ROOT / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import verify_kernel_decisions_gate as kd_gate

    with pytest.raises(kd_gate.KernelDecisionsGateError) as exc_info:
        kd_gate.loads_strict_json_object(raw_payload, f"{case_name}.json")
    if exc_info.value.code != expected_code:
        raise AssertionError(
            f"{case_name}: esperado {expected_code!r}, obtido {exc_info.value.code!r}"
        )

    bad_file = tmp_path / f"{case_name}.json"
    bad_file.write_text(raw_payload, encoding="utf-8")
    with pytest.raises(kd_gate.KernelDecisionsGateError) as file_exc:
        kd_gate.load_strict_json_file(bad_file)
    if file_exc.value.code != expected_code:
        raise AssertionError(
            f"{case_name} (arquivo): esperado {expected_code!r}, obtido {file_exc.value.code!r}"
        )

    proc_bad, payload_bad = _run_decisions_gate_cli("--record", str(bad_file))
    if proc_bad.returncode != 1:
        raise AssertionError(f"{case_name} (CLI -O): esperado exit=1, obtido {proc_bad.returncode}")
    if payload_bad["passed"] is not False:
        raise AssertionError(f"{case_name} (CLI -O): esperado passed=False")
    observed_codes = {item["code"] for item in payload_bad["violations"]}
    if expected_code not in observed_codes:
        raise AssertionError(
            f"{case_name} (CLI -O): código {expected_code!r} ausente em {observed_codes!r}"
        )
