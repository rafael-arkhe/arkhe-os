"""Suíte consumidora fail-closed para ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1.

Valida o protocolo normativo
`docs/contracts/ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1.md` e falha
imediatamente se o documento, qualquer um dos 16 domínios (`DOM-01..DOM-16`), qualquer classe de
evidência (`EV-01..EV-18`), qualquer bloqueio/critério (`AND-B04..B06`, `AND-B15..B16`,
`AND-I07`, `AND-I12`), qualquer trava obrigatória (`DEVICE_TARGET_NOT_SELECTED`,
`HOMOLOGATION_NOT_ESTABLISHED`, `GKI_MODIFICATION_NOT_AUTHORIZED`, `FREEZE_NOT_AUTHORIZED`) ou
o handoff independente `AACA` (`u9d5cRrs1Gw`) for removido ou adulterado — ou se qualquer nome
comercial de dispositivo/SoC proibido (`Pixel`, `Tensor`, `Snapdragon`, `MediaTek`) aparecer no
protocolo.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1.md"
)

REQUIRED_LOCKS: tuple[str, ...] = (
    "DEVICE_TARGET_NOT_SELECTED",
    "HOMOLOGATION_NOT_ESTABLISHED",
    "GKI_MODIFICATION_NOT_AUTHORIZED",
    "FREEZE_NOT_AUTHORIZED",
)

REQUIRED_PROTOCOL_TOKENS: tuple[str, ...] = (
    "ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1",
    "HOMOLOGATION_PROTOCOL_SPECIFIED_DRAFT",
    "android17-qpr2-locked.xml",
    "SHA-256",
    "repo manifest -r",
    "AND-B04",
    "AND-B05",
    "AND-B06",
    "AND-I07",
    "AND-B15",
    "AND-I12",
    "AND-B16",
    "P2",
    "system_ext",
    "GKI",
    "KMI",
    "AACA",
    "u9d5cRrs1Gw",
)

REQUIRED_BLOCKERS: tuple[str, ...] = (
    "AND-B04",
    "AND-B05",
    "AND-B06",
    "AND-B15",
    "AND-B16",
)

REQUIRED_DOMAINS: tuple[str, ...] = tuple(f"DOM-{i:02d}" for i in range(1, 17))
REQUIRED_EVIDENCE_IDS: tuple[str, ...] = tuple(f"EV-{i:02d}" for i in range(1, 19))

FORBIDDEN_DEVICE_SOC_NAMES: tuple[str, ...] = (
    "Pixel",
    "Tensor",
    "Snapdragon",
    "MediaTek",
)

FORBIDDEN_PREMATURE_CLAIMS: tuple[str, ...] = (
    "DEVICE_TARGET_SELECTED",
    "HOMOLOGATION_ESTABLISHED",
    "GKI_MODIFICATION_AUTHORIZED",
    "FREEZE_AUTHORIZED",
)


def validate_android17_homologation_protocol(repo_root: Path) -> None:
    """Valida o protocolo normativo Android 17 QPR2 em modo fail-closed.

    Lança ValueError detalhado se o documento não existir, se qualquer trava, critério,
    domínio (`DOM-01..DOM-16`), evidência (`EV-01..EV-18`) ou referência `AACA` (`u9d5cRrs1Gw`)
    for omitido/adulterado, ou se qualquer nome proibido de dispositivo/SoC for detectado.
    """
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: protocolo normativo ausente: {CONTRACT_REL_PATH.as_posix()}"
        )

    content = contract_path.read_text(encoding="utf-8")
    errors: list[str] = []

    for lock in REQUIRED_LOCKS:
        if lock not in content:
            errors.append(f"trava obrigatória ausente: {lock}")

    for token in REQUIRED_PROTOCOL_TOKENS:
        if token not in content:
            errors.append(f"marcador normativo obrigatório ausente: {token}")

    if not re.search(r"android17-qpr2-locked\.xml\.sha256", content):
        errors.append("procedimento de digest android17-qpr2-locked.xml.sha256 ausente")

    if not re.search(r"(?i)Kill Switch[^\n]*P2", content):
        errors.append("critério de Kill Switch (P2) ausente")

    if not re.search(r"(?i)recupera[çc][ãa]o nativa[^\n]*AND-I07", content):
        errors.append("critério de preservação de recuperação nativa (AND-I07) ausente")

    if len(REQUIRED_DOMAINS) != 16:
        errors.append(
            f"catálogo interno inválido: esperados 16 domínios, encontrados {len(REQUIRED_DOMAINS)}"
        )
    for dom_id in REQUIRED_DOMAINS:
        if not re.search(
            rf"\|\s*`{re.escape(dom_id)}`\s*\|[^\n]*\|\s*`NOT_ESTABLISHED`\s*\|",
            content,
        ):
            errors.append(
                f"domínio obrigatório {dom_id} ausente ou sem status explícito NOT_ESTABLISHED"
            )

    if len(REQUIRED_EVIDENCE_IDS) != 18:
        errors.append(
            f"catálogo interno inválido: esperadas 18 evidências, encontradas {len(REQUIRED_EVIDENCE_IDS)}"
        )
    for ev_id in REQUIRED_EVIDENCE_IDS:
        if not re.search(rf"\|\s*`{re.escape(ev_id)}`\s*\|", content):
            errors.append(f"classe de evidência obrigatória ausente na matriz AACA: {ev_id}")

    for blocker_id in REQUIRED_BLOCKERS:
        if not re.search(
            rf"\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*`BLOCKED`\s*\|",
            content,
        ):
            errors.append(f"bloqueio obrigatório {blocker_id} ausente ou sem status BLOCKED")

    for forbidden_name in FORBIDDEN_DEVICE_SOC_NAMES:
        if re.search(rf"\b{re.escape(forbidden_name)}\b", content, flags=re.IGNORECASE):
            errors.append(
                f"nome proibido de dispositivo/SoC detectado no protocolo agnóstico: {forbidden_name}"
            )

    for forbidden_claim in FORBIDDEN_PREMATURE_CLAIMS:
        if forbidden_claim in content:
            errors.append(f"alegação prematura de autorização detectada: {forbidden_claim}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1:\n - {joined}"
        )


def _clone_contract_to_tmp(tmp_path: Path) -> Path:
    """Cria cópia isolada do protocolo em tmp_path para testes negativos de adulteração."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    return target


def test_android17_homologation_protocol_fail_closed() -> None:
    """Teste consumidor principal: falha imediatamente se o protocolo real for removido ou adulterado."""
    validate_android17_homologation_protocol(REPO_ROOT)


def test_android17_protocol_fails_closed_when_document_removed(tmp_path: Path) -> None:
    """Remoção do protocolo normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="protocolo normativo ausente"):
        validate_android17_homologation_protocol(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "DEVICE_TARGET_NOT_SELECTED",
        "HOMOLOGATION_NOT_ESTABLISHED",
        "GKI_MODIFICATION_NOT_AUTHORIZED",
        "FREEZE_NOT_AUTHORIZED",
        "android17-qpr2-locked.xml",
        "SHA-256",
        "AND-B04",
        "AND-B05",
        "AND-B06",
        "AND-I07",
        "AND-B15",
        "AND-I12",
        "AND-B16",
        "P2",
        "system_ext",
        "AACA",
        "u9d5cRrs1Gw",
    ],
)
def test_android17_protocol_fails_closed_when_critical_token_removed(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção de qualquer trava, critério ou referência crítica deve falhar imediatamente."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_android17_homologation_protocol(tmp_path)


@pytest.mark.parametrize("domain_id", REQUIRED_DOMAINS)
def test_android17_protocol_fails_closed_when_any_domain_removed(
    tmp_path: Path,
    domain_id: str,
) -> None:
    """Remoção de qualquer um dos 16 domínios deve falhar imediatamente em modo fail-closed."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(f"| `{domain_id}` |", "| `REMOVED_DOMAIN` |")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match=domain_id):
        validate_android17_homologation_protocol(tmp_path)


@pytest.mark.parametrize("ev_id", REQUIRED_EVIDENCE_IDS)
def test_android17_protocol_fails_closed_when_any_ev_removed(
    tmp_path: Path,
    ev_id: str,
) -> None:
    """Remoção de qualquer classe EV-01..EV-18 deve falhar imediatamente em modo fail-closed."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(f"| `{ev_id}` |", "| `REMOVED_EV` |")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match=ev_id):
        validate_android17_homologation_protocol(tmp_path)


@pytest.mark.parametrize(
    "forbidden_name",
    [
        "Pixel",
        "pixel",
        "Tensor",
        "tensor",
        "Snapdragon",
        "snapdragon",
        "MediaTek",
        "mediatek",
    ],
)
def test_android17_protocol_fails_closed_when_forbidden_device_or_soc_mentioned(
    tmp_path: Path,
    forbidden_name: str,
) -> None:
    """Menção a nomes de dispositivos ou SoCs específicos viola neutralidade e falha fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = f"{original}\nCandidato sugerido: {forbidden_name}.\n"
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="nome proibido de dispositivo/SoC"):
        validate_android17_homologation_protocol(tmp_path)


@pytest.mark.parametrize("blocker_id", REQUIRED_BLOCKERS)
def test_android17_protocol_fails_closed_when_blocker_prematurely_closed(
    tmp_path: Path,
    blocker_id: str,
) -> None:
    """Alterar qualquer bloqueio AND-B* de BLOCKED para CLOSED deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        rf"(\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*)`BLOCKED`(\s*\|)",
        r"\1`CLOSED`\2",
        original,
        count=1,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match=blocker_id):
        validate_android17_homologation_protocol(tmp_path)


@pytest.mark.parametrize("premature_claim", FORBIDDEN_PREMATURE_CLAIMS)
def test_android17_protocol_fails_closed_when_premature_authorization_claim_added(
    tmp_path: Path,
    premature_claim: str,
) -> None:
    """Inserção de alegação prematura de autorização ou homologação deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = f"{original}\nEstado promovido: {premature_claim}\n"
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="alegação prematura de autorização"):
        validate_android17_homologation_protocol(tmp_path)
