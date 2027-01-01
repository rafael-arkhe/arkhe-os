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

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, ValidationError

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1.md"
)
ENVELOPE_SCHEMA_REL_PATH = Path("docs/contracts/android17-homologation-envelope-v0.1.schema.json")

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


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada no schema: {key!r}")
        obj[key] = value
    return obj


def _load_homologation_envelope_schema(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    schema_path = repo_root / ENVELOPE_SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise FileNotFoundError(
            f"FAIL_CLOSED: schema normativo ausente: {ENVELOPE_SCHEMA_REL_PATH.as_posix()}"
        )
    raw = schema_path.read_text(encoding="utf-8")
    data = json.loads(raw, object_pairs_hook=_reject_duplicate_json_keys)
    if not isinstance(data, dict):
        raise ValueError("FAIL_CLOSED: raiz do schema JSON deve ser um objeto.")
    return data


def _check_all_object_nodes_forbid_additional_properties(
    node: Any,
    path: str = "$",
) -> None:
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            raise ValueError(f"FAIL_CLOSED: nó de objeto sem additionalProperties: false em {path}")
        for key, value in node.items():
            if key == "x-arkhe-contract":
                continue
            _check_all_object_nodes_forbid_additional_properties(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_all_object_nodes_forbid_additional_properties(item, f"{path}[{idx}]")


def _build_valid_homologation_envelope() -> dict[str, Any]:
    sample_sha256 = "a" * 64
    return {
        "envelope_version": "arkhe.android17.homologation.envelope.v0.1",
        "protocol_id": "ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1",
        "epistemic_locks": {
            "device_target": "DEVICE_TARGET_NOT_SELECTED",
            "homologation": "HOMOLOGATION_NOT_ESTABLISHED",
            "gki_modification": "GKI_MODIFICATION_NOT_AUTHORIZED",
            "freeze": "FREEZE_NOT_AUTHORIZED",
        },
        "target_tuple": {
            "device_class_id": "arm64-agnostic-class-01",
            "hardware_revision_id": "rev-a",
            "variant_id": "variant-01",
            "firmware_build_id": "android17-qpr2-build-001",
            "bootloader_version": "bl-1.0.0",
            "avb_key_fingerprint": sample_sha256,
        },
        "manifest_lock": {
            "manifest_file": "android17-qpr2-locked.xml",
            "manifest_sha256": sample_sha256,
            "blocker_ref": "AND-B04",
        },
        "gki_kmi_profile": {
            "gki_version": "android17-6.12-gki",
            "kmi_symbol_list_sha256": sample_sha256,
            "gki_unmodified": True,
            "blocker_ref": "AND-B06",
        },
        "recovery_preservation": {
            "invariant_ref": "AND-I07",
            "blocker_ref": "AND-B15",
            "kill_switch_p2_verified": False,
            "system_ext_failure_recovery_verified": False,
        },
        "domains": {
            dom_id: {
                "status": "NOT_ESTABLISHED",
                "evidence_refs": ["EV-01"],
                "evidence_sha256": None,
            }
            for dom_id in REQUIRED_DOMAINS
        },
        "evidence_manifest": {
            ev_id: {
                "status": "NOT_COLLECTED",
                "linked_domains": ["DOM-01"],
                "artifact_sha256": None,
            }
            for ev_id in REQUIRED_EVIDENCE_IDS
        },
        "aaca_handoff": {
            "target_system": "AACA",
            "target_loop_id": "u9d5cRrs1Gw",
            "invariant_ref": "AND-I12",
            "blocker_ref": "AND-B16",
            "independent_evaluator_required": True,
            "self_certification_forbidden": True,
        },
    }


def test_homologation_envelope_schema_draft202012_validates_domains() -> None:
    """Valida o schema Draft 2020-12 do envelope cobrindo DOM-01..DOM-16 e EV-01..EV-18."""
    schema = _load_homologation_envelope_schema(REPO_ROOT)
    raw_text = (REPO_ROOT / ENVELOPE_SCHEMA_REL_PATH).read_text(encoding="utf-8")

    assert schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema"
    Draft202012Validator.check_schema(schema)
    _check_all_object_nodes_forbid_additional_properties(schema)

    meta = schema["x-arkhe-contract"]
    assert tuple(meta["domains"]) == REQUIRED_DOMAINS
    assert tuple(meta["evidence_classes"]) == REQUIRED_EVIDENCE_IDS

    domains_map = schema["$defs"]["DomainsMap"]
    assert tuple(domains_map["required"]) == REQUIRED_DOMAINS
    assert tuple(domains_map["properties"].keys()) == REQUIRED_DOMAINS

    evidence_map = schema["$defs"]["EvidenceManifestMap"]
    assert tuple(evidence_map["required"]) == REQUIRED_EVIDENCE_IDS
    assert tuple(evidence_map["properties"].keys()) == REQUIRED_EVIDENCE_IDS

    assert "AOS-HOMOLOGATION-PACKAGE" not in raw_text
    for forbidden_name in FORBIDDEN_DEVICE_SOC_NAMES:
        assert not re.search(rf"\b{re.escape(forbidden_name)}\b", raw_text, flags=re.IGNORECASE)
    for forbidden_claim in FORBIDDEN_PREMATURE_CLAIMS:
        assert forbidden_claim not in raw_text

    validator = Draft202012Validator(schema)
    validator.validate(_build_valid_homologation_envelope())


@pytest.mark.parametrize("missing_domain", REQUIRED_DOMAINS)
def test_homologation_envelope_schema_rejects_missing_domain(missing_domain: str) -> None:
    """Omissão de qualquer domínio DOM-01..DOM-16 deve falhar na validação jsonschema."""
    schema = _load_homologation_envelope_schema(REPO_ROOT)
    validator = Draft202012Validator(schema)
    envelope = _build_valid_homologation_envelope()
    del envelope["domains"][missing_domain]

    with pytest.raises(ValidationError):
        validator.validate(envelope)


@pytest.mark.parametrize("missing_ev", REQUIRED_EVIDENCE_IDS)
def test_homologation_envelope_schema_rejects_missing_evidence(missing_ev: str) -> None:
    """Omissão de qualquer classe EV-01..EV-18 deve falhar na validação jsonschema."""
    schema = _load_homologation_envelope_schema(REPO_ROOT)
    validator = Draft202012Validator(schema)
    envelope = _build_valid_homologation_envelope()
    del envelope["evidence_manifest"][missing_ev]

    with pytest.raises(ValidationError):
        validator.validate(envelope)


def test_homologation_envelope_schema_rejects_unknown_fields_and_lock_bypass() -> None:
    """Campos extras, bypass de travas epistêmicas ou promoção sem SHA-256 devem falhar fechado."""
    schema = _load_homologation_envelope_schema(REPO_ROOT)
    validator = Draft202012Validator(schema)
    base = _build_valid_homologation_envelope()

    extra_root = copy.deepcopy(base)
    extra_root["unexpected_field"] = True
    with pytest.raises(ValidationError):
        validator.validate(extra_root)

    extra_domain = copy.deepcopy(base)
    extra_domain["domains"]["DOM-17"] = {
        "status": "NOT_ESTABLISHED",
        "evidence_refs": ["EV-01"],
        "evidence_sha256": None,
    }
    with pytest.raises(ValidationError):
        validator.validate(extra_domain)

    extra_evidence = copy.deepcopy(base)
    extra_evidence["evidence_manifest"]["EV-19"] = {
        "status": "NOT_COLLECTED",
        "linked_domains": ["DOM-01"],
        "artifact_sha256": None,
    }
    with pytest.raises(ValidationError):
        validator.validate(extra_evidence)

    lock_bypass = copy.deepcopy(base)
    lock_bypass["epistemic_locks"]["homologation"] = "HOMOLOGATION_ESTABLISHED"
    with pytest.raises(ValidationError):
        validator.validate(lock_bypass)

    gki_modified = copy.deepcopy(base)
    gki_modified["gki_kmi_profile"]["gki_unmodified"] = False
    with pytest.raises(ValidationError):
        validator.validate(gki_modified)

    self_cert = copy.deepcopy(base)
    self_cert["aaca_handoff"]["self_certification_forbidden"] = False
    with pytest.raises(ValidationError):
        validator.validate(self_cert)

    unverified_domain_promotion = copy.deepcopy(base)
    unverified_domain_promotion["domains"]["DOM-01"]["status"] = "VERIFIED_IN_SCOPE"
    unverified_domain_promotion["domains"]["DOM-01"]["evidence_sha256"] = None
    with pytest.raises(ValidationError):
        validator.validate(unverified_domain_promotion)

    unverified_ev_promotion = copy.deepcopy(base)
    unverified_ev_promotion["evidence_manifest"]["EV-01"]["status"] = "VERIFIED_OFFLINE"
    unverified_ev_promotion["evidence_manifest"]["EV-01"]["artifact_sha256"] = None
    with pytest.raises(ValidationError):
        validator.validate(unverified_ev_promotion)

    bad_sha = copy.deepcopy(base)
    bad_sha["manifest_lock"]["manifest_sha256"] = "not-a-valid-sha256"
    with pytest.raises(ValidationError):
        validator.validate(bad_sha)
