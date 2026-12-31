"""Suíte consumidora fail-closed para ARKHE-ANDROID17-SELINUX-POLICY-CONTRACT-v0.1 (AND-B07).

Valida o contrato normativo pré-implementação
`docs/contracts/ARKHE-ANDROID17-SELINUX-POLICY-CONTRACT-v0.1.md` (loop `atgpc2aVieE`)
e sua reconciliação em `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`,
falhando imediatamente se qualquer trava de não-autorização (incluindo
`SELINUX_POLICY_NOT_IMPLEMENTED`), domínio candidato `system_ext`, regra `neverallow`
P10–P6, invariante (`SEL-I01..I10`), ameaça (`SEL-T01..T12`), teste negativo
(`SEL-N001..N012` em `NOT_RUN`) ou bloqueio (`SEL-B01..B08` em `BLOCKED`) for removido
ou adulterado — ou se hardware/SoC específico, vocabulário pt-PT ou alegação prematura
de implementação/validação for introduzido.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-ANDROID17-SELINUX-POLICY-CONTRACT-v0.1.md")
REGISTRY_REL_PATH = Path("docs/contracts/android17-id-registry-and-reconciliation-v0.1.json")

REQUIRED_METADATA_TOKENS: tuple[str, ...] = (
    "ARKHE-ANDROID17-SELINUX-POLICY-CONTRACT-v0.1",
    "atgpc2aVieE",
    "SPECIFIED_DRAFT",
    "SELINUX_POLICY_CONTRACT=SPECIFIED_DRAFT",
    "AND-B07",
    "docs/contracts/android17-id-registry-and-reconciliation-v0.1.json",
)

REQUIRED_NON_AUTH_LOCKS: tuple[str, ...] = (
    "SELINUX_POLICY_NOT_IMPLEMENTED",
    "SELINUX_VALIDATION=NOT_RUN",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "DEVICE_TARGET_NOT_SELECTED",
    "GKI_MODIFICATION_NOT_AUTHORIZED",
    "BOOT_INTEGRATION_NOT_AUTHORIZED",
    "OTA_MODIFICATION_NOT_AUTHORIZED",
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

REQUIRED_SYSTEM_EXT_DOMAINS: tuple[str, ...] = (
    "arkhe_evidence_d",
    "arkhe_authority_d",
    "arkhe_resource_gov_d",
    "arkhe_exec_runtime_d",
    "arkhe_update",
    "arkhe_cognition_d",
    "arkhe_learning_sandbox_d",
    "arkhe_agent_society_d",
)

REQUIRED_NEVERALLOW_IDS: tuple[str, ...] = tuple(f"SEL-NA-{i:02d}" for i in range(1, 11))
REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"SEL-I{i:02d}" for i in range(1, 11))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"SEL-T{i:02d}" for i in range(1, 13))
REQUIRED_NEGATIVE_TESTS: tuple[str, ...] = tuple(f"SEL-N{i:03d}" for i in range(1, 13))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"SEL-B{i:02d}" for i in range(1, 9))

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "confinamento exclusivo em system/sepolicy/system_ext/",
        r"system/sepolicy/system_ext/",
    ),
    (
        "modo SELinux enforcing obrigatório sem permissive ou unconfined",
        r"(?is)SELinux enforcing.*permissive.*unconfined",
    ),
    (
        "regras neverallow para planos cognitivos P10–P6 bloqueando acesso direto a P4/P5",
        r"(?is)neverallow[^\n]*P10.*P6|SEL-NA-01[^\n]*P10.*P6[^\n]*neverallow",
    ),
    (
        "proibição de escrita em boot_block_device, misc_block_device e super_block_device",
        r"(?is)boot_block_device.*misc_block_device.*super_block_device",
    ),
    (
        "proibição de escrita em system_prop, vendor_default_prop e ctl_*_prop",
        r"(?is)system_prop.*vendor_default_prop.*ctl_\*_prop",
    ),
    (
        "proteção de IBootControl read-only e update_engine callback único",
        r"(?is)update_engine.*IBootControl.*Virtual A/B",
    ),
    (
        "preservação da recuperação nativa Android (AND-I07)",
        r"(?is)AND-I07[^\n]*(?:recovery|recuperação nativa)",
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
    "SELINUX_POLICY_IMPLEMENTED",
    "SELINUX_VALIDATION=PASS",
    "SELINUX_VALIDATION=PASSED",
    "IMPLEMENTATION_AUTHORIZED",
    "DEVICE_TARGET_SELECTED",
    "GKI_MODIFICATION_AUTHORIZED",
    "BOOT_INTEGRATION_AUTHORIZED",
    "OTA_MODIFICATION_AUTHORIZED",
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


def validate_selinux_policy_contract_content(content: str) -> None:
    """Valida o contrato SELinux AND-B07 em modo fail-closed."""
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

    for domain in REQUIRED_SYSTEM_EXT_DOMAINS:
        if not re.search(rf"`{re.escape(domain)}`", content):
            errors.append(f"domínio candidato system_ext ausente: {domain}")

    for na_id in REQUIRED_NEVERALLOW_IDS:
        if not re.search(rf"\|\s*`{re.escape(na_id)}`\s*\|[^\n]*neverallow", content):
            errors.append(f"regra neverallow obrigatória ausente ou incompleta: {na_id}")

    for inv_id in REQUIRED_INVARIANTS:
        if not re.search(rf"\|\s*`{re.escape(inv_id)}`\s*\|", content):
            errors.append(f"invariante obrigatório ausente na tabela: {inv_id}")

    for idx, threat_id in enumerate(REQUIRED_THREATS, start=1):
        expected_neg_id = f"SEL-N{idx:03d}"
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
            f"FAIL_CLOSED: violação de ARKHE-ANDROID17-SELINUX-POLICY-CONTRACT-v0.1:\n - {joined}"
        )


def test_android17_selinux_policy_contract_is_complete_and_fail_closed() -> None:
    """Valida integralmente o contrato SELinux system_ext (AND-B07) em disco."""
    contract_path = REPO_ROOT / CONTRACT_REL_PATH
    assert contract_path.is_file(), f"FAIL_CLOSED: contrato ausente em {CONTRACT_REL_PATH}"
    content = contract_path.read_text(encoding="utf-8")
    validate_selinux_policy_contract_content(content)


def test_android17_selinux_policy_contract_is_registered_and_reconciled() -> None:
    """Garante registro de selinux_policy_contract e reconciliação de AND-B07 no registry."""
    registry_path = REPO_ROOT / REGISTRY_REL_PATH
    registry = json.loads(registry_path.read_text(encoding="utf-8"))

    docs = registry["documents"]
    assert "selinux_policy_contract" in docs, (
        "FAIL_CLOSED: selinux_policy_contract ausente no registro canônico de IDs."
    )
    assert docs["selinux_policy_contract"]["path"] == CONTRACT_REL_PATH.as_posix()

    and_b07 = next(
        (
            entry
            for entry in registry["blocker_namespaces"]["and_b_reconciliation"]
            if entry["id"] == "AND-B07"
        ),
        None,
    )
    assert and_b07 is not None
    reuses = [r for r in and_b07["scoped_reuses"] if r["doc"] == "selinux_policy_contract"]
    assert len(reuses) == 1, "FAIL_CLOSED: AND-B07 deve reconciliar selinux_policy_contract."
    assert reuses[0]["canonical_architecture_equivalent"] == "AND-B07"


@pytest.mark.parametrize(
    ("target", "replacement", "expected_error"),
    [
        (
            "SELINUX_POLICY_NOT_IMPLEMENTED",
            "SELINUX_POLICY_IMPLEMENTED",
            "SELINUX_POLICY_NOT_IMPLEMENTED",
        ),
        (
            "| `SEL-NA-01` |",
            "| `SEL-NA-REMOVED` |",
            "SEL-NA-01",
        ),
        (
            "| `SEL-N001` | `SEL-T01` | Tentar invocar `binder call` de `arkhe_cognition_d` (`P6–P10`) diretamente para `arkhe_exec_runtime_d` (`P4`) ou `arkhe_update` (`P5`). | Rejeição em build `neverallow` (`SEL-NA-01`) e negação AVC em runtime. | `NOT_RUN` |",
            "| `SEL-N001` | `SEL-T01` | Tentar invocar `binder call` de `arkhe_cognition_d` (`P6–P10`) diretamente para `arkhe_exec_runtime_d` (`P4`) ou `arkhe_update` (`P5`). | Rejeição em build `neverallow` (`SEL-NA-01`) e negação AVC em runtime. | `PASS` |",
            "PASS/PASSED",
        ),
        (
            "DEVICE_TARGET_NOT_SELECTED",
            "DEVICE_TARGET_NOT_SELECTED (Pixel)",
            "Pixel",
        ),
        (
            "arquivo",
            "ficheiro",
            "ficheiro",
        ),
    ],
)
def test_android17_selinux_policy_contract_fails_closed_on_tampering(
    target: str,
    replacement: str,
    expected_error: str,
) -> None:
    """Testes negativos anti-vacuidade: mutações no contrato SELinux devem falhar fechado."""
    content = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    assert target in content, f"Pré-condição ausente no contrato para mutação: {target!r}"
    tampered = content.replace(target, replacement)
    with pytest.raises(ValueError, match=re.escape(expected_error)):
        validate_selinux_policy_contract_content(tampered)
