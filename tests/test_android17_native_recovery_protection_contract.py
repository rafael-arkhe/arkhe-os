"""Suíte consumidora fail-closed para ARKHE-ANDROID17-NATIVE-RECOVERY-PROTECTION-CONTRACT-v0.1 (AND-B09 / AND-I07).

Valida o contrato normativo pré-implementação
`docs/contracts/ARKHE-ANDROID17-NATIVE-RECOVERY-PROTECTION-CONTRACT-v0.1.md`, sua
reconciliação em `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json` e
sua paridade estritamente read-only com `docs/contracts/AOS-RECOVERY-001.schema.json`
e `docs/contracts/android17-aos-bridge-mapping-v0.1.json`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-NATIVE-RECOVERY-PROTECTION-CONTRACT-v0.1.md"
)
REGISTRY_REL_PATH = Path("docs/contracts/android17-id-registry-and-reconciliation-v0.1.json")
AOS_RECOVERY_SCHEMA_REL_PATH = Path("docs/contracts/AOS-RECOVERY-001.schema.json")
BRIDGE_MAPPING_REL_PATH = Path("docs/contracts/android17-aos-bridge-mapping-v0.1.json")

REQUIRED_METADATA_TOKENS: tuple[str, ...] = (
    "ARKHE-ANDROID17-NATIVE-RECOVERY-PROTECTION-CONTRACT-v0.1",
    "atgpc2aVieE",
    "SPECIFIED_DRAFT",
    "NATIVE_RECOVERY_PROTECTION_CONTRACT=SPECIFIED_DRAFT",
    "AND-B09",
    "AND-I07",
    "docs/contracts/AOS-RECOVERY-001.schema.json",
    "docs/contracts/android17-id-registry-and-reconciliation-v0.1.json",
)

REQUIRED_NON_AUTH_LOCKS: tuple[str, ...] = (
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "DEVICE_TARGET_NOT_SELECTED",
    "GKI_MODIFICATION_NOT_AUTHORIZED",
    "BOOT_INTEGRATION_NOT_AUTHORIZED",
    "OTA_MODIFICATION_NOT_AUTHORIZED",
    "SELINUX_POLICY_NOT_IMPLEMENTED",
    "AIDL_COMPILATION_NOT_RUN",
    "HOMOLOGATION_NOT_ESTABLISHED",
    "FREEZE_NOT_AUTHORIZED",
)

REQUIRED_EPISTEMIC_AXIOMS: tuple[str, ...] = (
    "COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY",
    "OBSERVED_STATE != VERIFIED_STATE",
    "SELF_EVALUATION != INDEPENDENT_VALIDATION",
    "IDENTITY != AUTHORITY",
    "TRANSPORT != AUTHORIZATION",
)

REQUIRED_SURFACE_IDS: tuple[str, ...] = tuple(f"REC-SURF-{i:02d}" for i in range(1, 8))
REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"REC-I{i:02d}" for i in range(1, 11))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"REC-T{i:02d}" for i in range(1, 13))
REQUIRED_NEGATIVE_TESTS: tuple[str, ...] = tuple(f"REC-N{i:03d}" for i in range(1, 13))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"REC-B{i:02d}" for i in range(1, 9))

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "Kill Switch P2 (C02.04 / C05.08) não bloqueia recuperação nativa Android",
        r"(?is)Kill Switch.*P2.*C02\.04.*(?:recovery|recuperação nativa)",
    ),
    (
        "update_engine observado exclusivamente por callback único não-bloqueante",
        r"(?is)update_engine.*callback único",
    ),
    (
        "IBootControl estritamente read-only sem setActiveBootSlot/markBootSuccessful",
        r"(?is)IBootControl.*read-only.*setActiveBootSlot.*markBootSuccessful",
    ),
    (
        "Virtual A/B estritamente passivo sem escrita em snapshotctl",
        r"(?is)Virtual A/B.*passiv.*snapshotctl",
    ),
    (
        "preservação de Safe Mode",
        r"(?i)Safe Mode",
    ),
    (
        "preservação de Rescue Party",
        r"(?i)Rescue Party",
    ),
    (
        "proibição de retry cego e preservação de PARTIAL != FAILED",
        r"(?is)blind_retry_attempted\s*=\s*false.*PARTIAL\s*!=\s*FAILED|PARTIAL\s*!=\s*FAILED.*blind_retry_attempted\s*=\s*false",
    ),
)

FORBIDDEN_HARDWARE_SOC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Pixel", re.compile(r"\bpixel\b", re.IGNORECASE)),
    ("Tensor", re.compile(r"\btensor\b", re.IGNORECASE)),
    ("Snapdragon", re.compile(r"\bsnapdragon\b", re.IGNORECASE)),
    ("MediaTek", re.compile(r"\bmediatek\b", re.IGNORECASE)),
    ("Exynos", re.compile(r"\bexynos\b", re.IGNORECASE)),
    ("Qualcomm", re.compile(r"\bqualcomm\b", re.IGNORECASE)),
)

FORBIDDEN_PREMATURE_CLAIM_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION_AUTHORIZED",
    "DEVICE_TARGET_SELECTED",
    "GKI_MODIFICATION_AUTHORIZED",
    "BOOT_INTEGRATION_AUTHORIZED",
    "OTA_MODIFICATION_AUTHORIZED",
    "SELINUX_POLICY_IMPLEMENTED",
    "HOMOLOGATION_ESTABLISHED",
    "FREEZE_AUTHORIZED",
)

FORBIDDEN_PT_PT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (term, re.compile(rf"\b{re.escape(term)}\b", re.IGNORECASE))
    for term in (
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
)


def validate_native_recovery_contract_content(
    content: str,
    aos_recovery_schema: dict[str, Any],
) -> None:
    """Valida o contrato AND-B09 / AND-I07 e sua paridade read-only com AOS-RECOVERY-001."""
    errors: list[str] = []

    for token in REQUIRED_METADATA_TOKENS:
        if token not in content:
            errors.append(f"metadado obrigatório ausente: {token}")

    for lock in REQUIRED_NON_AUTH_LOCKS:
        if lock not in content:
            errors.append(f"trava obrigatória de não-autorização ausente: {lock}")

    for axiom in REQUIRED_EPISTEMIC_AXIOMS:
        if axiom not in content:
            errors.append(f"axioma epistêmico obrigatório ausente: {axiom}")

    for surf_id in REQUIRED_SURFACE_IDS:
        if not re.search(rf"\|\s*`{re.escape(surf_id)}`\s*\|", content):
            errors.append(f"superfície nativa protegida ausente: {surf_id}")

    for inv_id in REQUIRED_INVARIANTS:
        if not re.search(rf"\|\s*`{re.escape(inv_id)}`\s*\|", content):
            errors.append(f"invariante obrigatório ausente na tabela: {inv_id}")

    for idx, threat_id in enumerate(REQUIRED_THREATS, start=1):
        expected_neg_id = f"REC-N{idx:03d}"
        if not re.search(
            rf"\|\s*`{re.escape(threat_id)}`\s*\|[^\n]*`{re.escape(expected_neg_id)}`",
            content,
        ):
            errors.append(
                f"ameaça obrigatória {threat_id} ausente ou sem mapeamento para {expected_neg_id}"
            )

    for test_id in REQUIRED_NEGATIVE_TESTS:
        if re.search(
            rf"\|\s*`{re.escape(test_id)}`\s*\|[^\n]*\|\s*`?(?:PASS|PASSED)`?\s*\|",
            content,
            re.IGNORECASE,
        ):
            errors.append(f"alegação proibida de aprovação (PASS/PASSED) em {test_id}")
        if not re.search(
            rf"\|\s*`{re.escape(test_id)}`\s*\|[^\n]*\|\s*`NOT_RUN`\s*\|",
            content,
        ):
            errors.append(f"teste negativo {test_id} ausente ou sem status explícito NOT_RUN")

    for blocker_id in REQUIRED_BLOCKERS:
        if not re.search(
            rf"\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*`BLOCKED`\s*\|",
            content,
        ):
            errors.append(f"bloqueio obrigatório {blocker_id} ausente ou sem status BLOCKED")

    for label, pattern in REQUIRED_SEMANTIC_PATTERNS:
        if not re.search(pattern, content):
            errors.append(f"cláusula normativa obrigatória ausente: {label}")

    # Paridade read-only ao vivo contra AOS-RECOVERY-001.schema.json
    defs = aos_recovery_schema["$defs"]
    for payload_name in (
        "RecoveryRequest",
        "ReconciliationEntry",
        "RecoveryReport",
        "SystemTransitionReceipt",
    ):
        if payload_name not in defs:
            errors.append(f"payload ausente em AOS-RECOVERY-001.schema.json: {payload_name}")
        if defs[payload_name].get("additionalProperties") is not False:
            errors.append(
                f"{payload_name} em AOS-RECOVERY-001 deve manter additionalProperties=false"
            )
        if payload_name not in content:
            errors.append(f"paridade read-only: payload {payload_name} ausente no contrato")

    if defs["ReconciliationEntry"]["properties"]["blind_retry_attempted"].get("const") is not False:
        errors.append("AOS-RECOVERY-001 deve manter blind_retry_attempted const=false")

    for enum_name in (
        "RecoveryStage",
        "IdempotencyMode",
        "PendingEffectState",
        "ResolvedEffectState",
        "ReconciliationDecision",
        "CompletionCriterion",
        "FailureCriterion",
    ):
        for enum_val in defs[enum_name]["enum"]:
            if enum_val not in content:
                errors.append(
                    f"paridade read-only com AOS-RECOVERY-001: valor {enum_name}.{enum_val} ausente no contrato"
                )

    for hw_name, hw_pattern in FORBIDDEN_HARDWARE_SOC_PATTERNS:
        if hw_pattern.search(content):
            errors.append(
                f"hardware/SoC específico proibido sob DEVICE_TARGET_NOT_SELECTED: {hw_name}"
            )

    for claim in FORBIDDEN_PREMATURE_CLAIM_TOKENS:
        if claim in content:
            errors.append(f"alegação prematura proibida detectada: {claim}")

    for term, rx in FORBIDDEN_PT_PT_PATTERNS:
        if rx.search(content):
            errors.append(f"vocabulário pt-PT proibido detectado (use pt-BR): {term}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de ARKHE-ANDROID17-NATIVE-RECOVERY-PROTECTION-CONTRACT-v0.1:\n"
            f" - {joined}"
        )


def test_android17_native_recovery_contract_is_complete_and_in_parity() -> None:
    """Valida o contrato AND-B09 / AND-I07 e sua paridade read-only com AOS-RECOVERY-001."""
    contract_path = REPO_ROOT / CONTRACT_REL_PATH
    schema_path = REPO_ROOT / AOS_RECOVERY_SCHEMA_REL_PATH
    assert contract_path.is_file(), f"FAIL_CLOSED: contrato ausente em {CONTRACT_REL_PATH}"
    assert schema_path.is_file(), f"FAIL_CLOSED: schema ausente em {AOS_RECOVERY_SCHEMA_REL_PATH}"

    content = contract_path.read_text(encoding="utf-8")
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validate_native_recovery_contract_content(content, schema)

    # Verifica também que todos os 13 estados de recuperação na ponte Android-Arkhe
    # preservam android_native_recovery_interference == False (AND-I07).
    bridge = json.loads((REPO_ROOT / BRIDGE_MAPPING_REL_PATH).read_text(encoding="utf-8"))
    recovery_states = bridge["android_arkhe_recovery_to_aos_recovery"]["recovery_states"]
    assert len(recovery_states) == 13
    for state in recovery_states:
        assert state["android_native_recovery_interference"] is False, (
            f"FAIL_CLOSED: estado {state['android_arkhe_state']} viola AND-I07."
        )


def test_android17_native_recovery_contract_is_registered_and_reconciled() -> None:
    """Garante registro de native_recovery_protection_contract e reconciliação de AND-B09."""
    registry = json.loads((REPO_ROOT / REGISTRY_REL_PATH).read_text(encoding="utf-8"))

    docs = registry["documents"]
    assert "native_recovery_protection_contract" in docs, (
        "FAIL_CLOSED: native_recovery_protection_contract ausente no registro canônico de IDs."
    )
    assert docs["native_recovery_protection_contract"]["path"] == CONTRACT_REL_PATH.as_posix()

    and_b09 = next(
        (
            entry
            for entry in registry["blocker_namespaces"]["and_b_reconciliation"]
            if entry["id"] == "AND-B09"
        ),
        None,
    )
    assert and_b09 is not None
    reuses = [
        r for r in and_b09["scoped_reuses"] if r["doc"] == "native_recovery_protection_contract"
    ]
    assert len(reuses) == 1, (
        "FAIL_CLOSED: AND-B09 deve reconciliar native_recovery_protection_contract."
    )
    assert reuses[0]["canonical_architecture_equivalent"] == "AND-B09"


@pytest.mark.parametrize(
    ("target", "replacement", "expected_error"),
    [
        (
            "BOOT_INTEGRATION_NOT_AUTHORIZED",
            "BOOT_INTEGRATION_AUTHORIZED",
            "BOOT_INTEGRATION_NOT_AUTHORIZED",
        ),
        (
            "R8_RELEASE_OR_HALT",
            "R8_REMOVED",
            "R8_RELEASE_OR_HALT",
        ),
        (
            "Rescue Party",
            "Native Mitigator",
            "Rescue Party",
        ),
        (
            "| `REC-N001` | `REC-T01` | Acionar Kill Switch `P2` (`SYS_KILL_SWITCH_ACTIVE`) e `SYS_FAIL_CLOSED_LOCKDOWN` simultaneamente a `recovery` e *rollback* A/B. | Recuperação nativa Android conclui integralmente sem bloqueio ou atraso induzido por Arkhe (`AND-I07`). | `NOT_RUN` |",
            "| `REC-N001` | `REC-T01` | Acionar Kill Switch `P2` (`SYS_KILL_SWITCH_ACTIVE`) e `SYS_FAIL_CLOSED_LOCKDOWN` simultaneamente a `recovery` e *rollback* A/B. | Recuperação nativa Android conclui integralmente sem bloqueio ou atraso induzido por Arkhe (`AND-I07`). | `PASS` |",
            "PASS/PASSED",
        ),
        (
            "DEVICE_TARGET_NOT_SELECTED",
            "DEVICE_TARGET_NOT_SELECTED (Snapdragon)",
            "Snapdragon",
        ),
        (
            "registro",
            "registo",
            "registo",
        ),
    ],
)
def test_android17_native_recovery_contract_fails_closed_on_tampering(
    target: str,
    replacement: str,
    expected_error: str,
) -> None:
    """Testes negativos anti-vacuidade: mutações no contrato AND-B09 devem falhar fechado."""
    content = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    schema = json.loads((REPO_ROOT / AOS_RECOVERY_SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    assert target in content, f"Pré-condição ausente no contrato para mutação: {target!r}"
    tampered = content.replace(target, replacement)
    with pytest.raises(ValueError, match=re.escape(expected_error)):
        validate_native_recovery_contract_content(tampered, schema)
