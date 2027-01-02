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
CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1.md"
)
ENVELOPE_SCHEMA_REL_PATH = Path("docs/contracts/android17-homologation-envelope-v0.1.schema.json")
AOS_HOMOLOGATION_SCHEMA_REL_PATH = Path("docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json")
QPR2_LOCK_GATE_REL_PATH = Path("docs/contracts/android17-qpr2-lock-and-device-gate-v0.1.json")
ENVELOPE_VERIFIER_REL_PATH = Path("scripts/verify_android17_homologation_envelope.py")

EXPECTED_VERIFICATION_STATES: tuple[str, ...] = (
    "NOT_RUN",
    "COLLECTED",
    "VERIFIED_WITHIN_SCOPE",
    "INDETERMINATE",
)
VALID_SHA256_SAMPLE = "a3f5c8e1d9b204765123456789abcdef0123456789abcdef0123456789abcdef"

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


def _load_envelope_schema(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Carrega o JSON Schema fechado do envelope de homologação Android 17 em modo fail-closed."""
    schema_path = repo_root / ENVELOPE_SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise FileNotFoundError(
            f"FAIL_CLOSED: schema do envelope ausente: {ENVELOPE_SCHEMA_REL_PATH.as_posix()}"
        )
    return json.loads(schema_path.read_text(encoding="utf-8"))


def _assert_all_object_nodes_closed(node: Any, path: str = "$") -> None:
    """Garante recursivamente que todo nó `type: object` do schema impõe `additionalProperties: false`."""
    if isinstance(node, dict):
        if node.get("type") == "object":
            assert node.get("additionalProperties") is False, (
                f"FAIL_CLOSED: nó de objeto sem additionalProperties=false em {path}"
            )
        for key, value in node.items():
            if key == "x-arkhe-contract":
                continue
            _assert_all_object_nodes_closed(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_all_object_nodes_closed(item, f"{path}[{idx}]")


def _canonical_valid_homologation_envelope() -> dict[str, Any]:
    """Constrói um payload canônico válido conforme android17-homologation-envelope-v0.1.schema.json."""
    return {
        "envelope_version": "arkhe.android17.homologation.envelope.v0.1",
        "protocol_id": "ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1",
        "aos_homologation_package_ref": {
            "schema_id": "https://arkhe.computer/schemas/aos/v1/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json",
            "schema_path": "docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json",
            "owner_loop_id": "dHi93Ie89Sc",
            "access_mode": "READ_ONLY",
            "mutation_policy": "READ_ONLY_NO_MUTATION",
            "target_package_id": "AOS-HOMOLOGATION-PACKAGE",
            "target_envelope_kind": "HOMOLOGATION-REPORT",
        },
        "epistemic_locks": {
            "device_target": "DEVICE_TARGET_NOT_SELECTED",
            "homologation": "HOMOLOGATION_NOT_ESTABLISHED",
            "gki_modification": "GKI_MODIFICATION_NOT_AUTHORIZED",
            "freeze": "FREEZE_NOT_AUTHORIZED",
        },
        "target_tuple": {
            "selection_state": "DEVICE_TARGET_NOT_SELECTED",
            "physical_collection_attested": False,
            "device_class_id": None,
            "hardware_revision_id": None,
            "variant_id": None,
            "firmware_build_id": None,
            "bootloader_version": None,
            "avb_key_fingerprint": None,
        },
        "manifest_lock": {
            "manifest_file": "android17-qpr2-locked.xml",
            "manifest_sha256": None,
            "blocker_ref": "AND-B04",
        },
        "gki_kmi_profile": {
            "gki_version": None,
            "kmi_symbol_list_sha256": None,
            "gki_unmodified": True,
            "blocker_ref": "AND-B06",
        },
        "recovery_preservation": {
            "invariant_ref": "AND-I07",
            "blocker_ref": "AND-B15",
            "kill_switch_p2_verified": False,
            "system_ext_failure_recovery_verified": False,
        },
        "domains": [
            {
                "domain_id": dom_id,
                "status": "NOT_RUN",
                "evidence_refs": [REQUIRED_EVIDENCE_IDS[idx]],
                "evidence_sha256": None,
                "independent_aaca_verified": False,
            }
            for idx, dom_id in enumerate(REQUIRED_DOMAINS)
        ],
        "evidence_manifest": [
            {
                "evidence_id": ev_id,
                "status": "NOT_RUN",
                "linked_domains": [REQUIRED_DOMAINS[idx % len(REQUIRED_DOMAINS)]],
                "artifact_sha256": None,
            }
            for idx, ev_id in enumerate(REQUIRED_EVIDENCE_IDS)
        ],
        "aaca_handoff": {
            "target_system": "AACA",
            "target_loop_id": "u9d5cRrs1Gw",
            "invariant_ref": "AND-I12",
            "blocker_ref": "AND-B16",
            "independent_evaluator_required": True,
            "self_certification_forbidden": True,
            "self_evaluation_equals_independent_validation": False,
            "evaluation_separation_rule": "SELF_EVALUATION != INDEPENDENT_VALIDATION",
            "verdict_status": "NOT_RUN",
            "aaca_verdict_sha256": None,
        },
    }


def test_homologation_envelope_schema_accepts_valid_and_rejects_unverified_promotion() -> None:
    """Guarda consumidor principal do JSON Schema Draft 2020-12 (PR2 AND-B15/AND-B16).

    Falha imediatamente se o schema for removido, inválido, aberto (`additionalProperties != false`),
    se perder o vínculo read-only com `AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json` (`dHi93Ie89Sc`),
    ou se aceitar qualquer promoção não verificada (`HOMOLOGATION_ESTABLISHED`,
    `DEVICE_TARGET_SELECTED` sem coleta física ou `SELF_EVALUATION == INDEPENDENT_VALIDATION`).
    """
    schema = _load_envelope_schema(REPO_ROOT)
    Draft202012Validator.check_schema(schema)
    _assert_all_object_nodes_closed(schema)

    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert tuple(schema["$defs"]["DomainId"]["enum"]) == REQUIRED_DOMAINS
    assert tuple(schema["$defs"]["EvidenceId"]["enum"]) == REQUIRED_EVIDENCE_IDS
    assert tuple(schema["$defs"]["VerificationState"]["enum"]) == EXPECTED_VERIFICATION_STATES

    # Verifica vínculo somente leitura com AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json (dHi93Ie89Sc)
    aos_schema_path = REPO_ROOT / AOS_HOMOLOGATION_SCHEMA_REL_PATH
    assert aos_schema_path.is_file()
    aos_schema = json.loads(aos_schema_path.read_text(encoding="utf-8"))
    aos_ref_props = schema["$defs"]["AosHomologationPackageReadOnlyRef"]["properties"]
    assert aos_ref_props["schema_id"]["const"] == aos_schema["$id"]
    assert aos_ref_props["schema_path"]["const"] == AOS_HOMOLOGATION_SCHEMA_REL_PATH.as_posix()
    assert aos_ref_props["owner_loop_id"]["const"] == "dHi93Ie89Sc"
    assert aos_ref_props["mutation_policy"]["const"] == "READ_ONLY_NO_MUTATION"

    # Verifica referências no documento normativo e na seção pr2_deferred_scope do contrato QPR2
    protocol_text = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    assert ENVELOPE_SCHEMA_REL_PATH.as_posix() in protocol_text
    assert AOS_HOMOLOGATION_SCHEMA_REL_PATH.as_posix() in protocol_text

    qpr2_contract = json.loads((REPO_ROOT / QPR2_LOCK_GATE_REL_PATH).read_text(encoding="utf-8"))
    pr2_scope = qpr2_contract["x-deferred-scope"]["pr2_deferred_scope"]
    assert pr2_scope["homologation_envelope_schema_path"] == ENVELOPE_SCHEMA_REL_PATH.as_posix()
    assert pr2_scope["homologation_envelope_schema_id"] == schema["$id"]

    validator = Draft202012Validator(schema)

    # Caso positivo: payload canônico completo com travas fail-closed intactas
    valid_payload = _canonical_valid_homologation_envelope()
    assert list(validator.iter_errors(valid_payload)) == []

    # Caso positivo: evidência coletada com SHA-256 válido e domínio verificado por AACA
    collected_payload = copy.deepcopy(valid_payload)
    collected_payload["domains"][0]["status"] = "VERIFIED_WITHIN_SCOPE"
    collected_payload["domains"][0]["evidence_sha256"] = VALID_SHA256_SAMPLE
    collected_payload["domains"][0]["independent_aaca_verified"] = True
    collected_payload["evidence_manifest"][0]["status"] = "COLLECTED"
    collected_payload["evidence_manifest"][0]["artifact_sha256"] = VALID_SHA256_SAMPLE
    assert list(validator.iter_errors(collected_payload)) == []

    # Negativo 1: tentativa de promover HOMOLOGATION_ESTABLISHED
    promoted_homologation = copy.deepcopy(valid_payload)
    promoted_homologation["epistemic_locks"]["homologation"] = "HOMOLOGATION_ESTABLISHED"
    assert list(validator.iter_errors(promoted_homologation)), (
        "Schema deve rejeitar promoção para HOMOLOGATION_ESTABLISHED"
    )

    # Negativo 2: tentativa de promover DEVICE_TARGET_SELECTED sem coleta física
    promoted_device_lock = copy.deepcopy(valid_payload)
    promoted_device_lock["epistemic_locks"]["device_target"] = "DEVICE_TARGET_SELECTED"
    assert list(validator.iter_errors(promoted_device_lock)), (
        "Schema deve rejeitar promoção para DEVICE_TARGET_SELECTED em epistemic_locks"
    )

    promoted_device_tuple = copy.deepcopy(valid_payload)
    promoted_device_tuple["target_tuple"]["selection_state"] = "DEVICE_TARGET_SELECTED"
    promoted_device_tuple["target_tuple"]["physical_collection_attested"] = False
    assert list(validator.iter_errors(promoted_device_tuple)), (
        "Schema deve rejeitar DEVICE_TARGET_SELECTED sem coleta física"
    )

    # Negativo 3: tentativa de equiparar SELF_EVALUATION == INDEPENDENT_VALIDATION
    self_eval_rule = copy.deepcopy(valid_payload)
    self_eval_rule["aaca_handoff"]["evaluation_separation_rule"] = (
        "SELF_EVALUATION == INDEPENDENT_VALIDATION"
    )
    assert list(validator.iter_errors(self_eval_rule)), (
        "Schema deve rejeitar SELF_EVALUATION == INDEPENDENT_VALIDATION"
    )

    self_eval_bool = copy.deepcopy(valid_payload)
    self_eval_bool["aaca_handoff"]["self_evaluation_equals_independent_validation"] = True
    assert list(validator.iter_errors(self_eval_bool)), (
        "Schema deve rejeitar self_evaluation_equals_independent_validation=True"
    )

    self_cert_allowed = copy.deepcopy(valid_payload)
    self_cert_allowed["aaca_handoff"]["self_certification_forbidden"] = False
    assert list(validator.iter_errors(self_cert_allowed)), (
        "Schema deve rejeitar self_certification_forbidden=False"
    )


def test_homologation_envelope_schema_rejects_structural_and_epistemic_bypasses() -> None:
    """Rejeita campos extras, SHA-256 ausente/zerado, auto-verificação e enum/contagem inválidos."""
    schema = _load_envelope_schema(REPO_ROOT)
    validator = Draft202012Validator(schema)
    base = _canonical_valid_homologation_envelope()

    # Campo extra desconhecido na raiz (additionalProperties: false)
    extra_root = copy.deepcopy(base)
    extra_root["undeclared_field"] = True
    assert list(validator.iter_errors(extra_root))

    # Domínio promovido a VERIFIED_WITHIN_SCOPE sem SHA-256 ou sem verificação independente AACA
    unverified_domain = copy.deepcopy(base)
    unverified_domain["domains"][0]["status"] = "VERIFIED_WITHIN_SCOPE"
    unverified_domain["domains"][0]["evidence_sha256"] = VALID_SHA256_SAMPLE
    unverified_domain["domains"][0]["independent_aaca_verified"] = False
    assert list(validator.iter_errors(unverified_domain))

    missing_digest_domain = copy.deepcopy(base)
    missing_digest_domain["domains"][0]["status"] = "COLLECTED"
    missing_digest_domain["domains"][0]["evidence_sha256"] = None
    assert list(validator.iter_errors(missing_digest_domain))

    zero_digest_evidence = copy.deepcopy(base)
    zero_digest_evidence["evidence_manifest"][0]["status"] = "COLLECTED"
    zero_digest_evidence["evidence_manifest"][0]["artifact_sha256"] = "0" * 64
    assert list(validator.iter_errors(zero_digest_evidence))

    # Contagem incompleta de domínios (< 16) e duplicata omitindo DOM-16
    missing_domain = copy.deepcopy(base)
    missing_domain["domains"].pop()
    assert list(validator.iter_errors(missing_domain))

    duplicate_domain = copy.deepcopy(base)
    duplicate_domain["domains"][-1]["domain_id"] = "DOM-01"
    duplicate_domain["domains"][-1]["status"] = "INDETERMINATE"
    assert list(validator.iter_errors(duplicate_domain))

    # Contagem incompleta de evidências (< 18) e enum fora do conjunto fechado
    missing_ev = copy.deepcopy(base)
    missing_ev["evidence_manifest"].pop()
    assert list(validator.iter_errors(missing_ev))

    invalid_state = copy.deepcopy(base)
    invalid_state["domains"][0]["status"] = "PASSED"
    assert list(validator.iter_errors(invalid_state))

    # Verificação de higiene: nenhum nome proibido de hardware/SoC ou alegação prematura no schema
    raw_schema = (REPO_ROOT / ENVELOPE_SCHEMA_REL_PATH).read_text(encoding="utf-8")
    for forbidden_name in FORBIDDEN_DEVICE_SOC_NAMES:
        assert not re.search(rf"\b{re.escape(forbidden_name)}\b", raw_schema, flags=re.IGNORECASE)
    for forbidden_claim in FORBIDDEN_PREMATURE_CLAIMS:
        assert forbidden_claim not in raw_schema


def _run_envelope_verifier_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    """Executa `scripts/verify_android17_homologation_envelope.py` via `python3 -O`."""
    script_path = REPO_ROOT / ENVELOPE_VERIFIER_REL_PATH
    if not script_path.is_file():
        raise FileNotFoundError(
            f"FAIL_CLOSED: verificador CLI ausente: {ENVELOPE_VERIFIER_REL_PATH.as_posix()}"
        )
    return subprocess.run(
        [sys.executable, "-O", str(script_path), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_envelope_verifier_has_no_bare_asserts_ast() -> None:
    """Garante por AST que `verify_android17_homologation_envelope.py` não contém `assert` nu."""
    script_path = REPO_ROOT / ENVELOPE_VERIFIER_REL_PATH
    tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
    bare_asserts = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert bare_asserts == [], (
        f"FAIL_CLOSED: `assert` nu detectado em {ENVELOPE_VERIFIER_REL_PATH.as_posix()} "
        f"nas linhas {bare_asserts}"
    )


def test_envelope_verifier_cli_self_test_optimized_json() -> None:
    """Teste consumidor CLI: `--self-test --json` sob `python3 -O` deve passar com >= 8 vetores negativos."""
    proc = _run_envelope_verifier_cli(["--self-test", "--json"])
    assert proc.returncode == 0, (
        f"FAIL_CLOSED: `--self-test --json` falhou (rc={proc.returncode}): "
        f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )

    payload = json.loads(proc.stdout)
    assert payload["passed"] is True
    assert payload["status"] == "SELF_TEST_PASSED"
    assert payload["python_optimize"] is True
    assert payload["aos_reference_policy"] == "READ_ONLY_NO_MUTATION"
    assert payload["evaluation_separation_rule"] == "SELF_EVALUATION != INDEPENDENT_VALIDATION"
    assert payload["violations"] == []

    summary = payload["self_test_summary"]
    assert summary["negative_vectors"] >= 8
    assert summary["passed_vectors"] == summary["total_vectors"]
    vectors_by_name = {vec["name"]: vec for vec in summary["vectors"]}
    assert vectors_by_name["negative_self_evaluation_separation_rule_violation"]["passed"] is True
    assert vectors_by_name["negative_self_evaluation_evaluator_equals_subject"]["passed"] is True
    assert vectors_by_name["negative_missing_domain_dom01_dom16"]["passed"] is True
    assert vectors_by_name["negative_duplicate_domain_dom01_dom16"]["passed"] is True
    assert vectors_by_name["negative_forbidden_gm45k_codenames"]["passed"] is True


def test_envelope_verifier_cli_accepts_valid_candidate_envelope(tmp_path: Path) -> None:
    """Teste consumidor CLI: envelope candidato válido via `--envelope <path> --json` retorna exit 0."""
    envelope_file = tmp_path / "valid_envelope.json"
    envelope_file.write_text(
        json.dumps(_canonical_valid_homologation_envelope(), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    proc = _run_envelope_verifier_cli(["--envelope", str(envelope_file), "--json"])
    assert proc.returncode == 0, (
        f"FAIL_CLOSED: envelope válido rejeitado (rc={proc.returncode}): "
        f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )
    payload = json.loads(proc.stdout)
    assert payload["passed"] is True
    assert payload["status"] == "VERIFIED_ENVELOPE_IN_SCOPE"
    assert payload["python_optimize"] is True
    assert payload["violations"] == []


@pytest.mark.parametrize(
    ("vector_name", "mutator", "expected_code"),
    [
        (
            "promote_homologation_established",
            lambda env: env["epistemic_locks"].__setitem__(
                "homologation", "HOMOLOGATION_ESTABLISHED"
            ),
            "AND_HOM_EPISTEMIC_LOCK_VIOLATION",
        ),
        (
            "promote_device_target_selected",
            lambda env: (
                env["epistemic_locks"].__setitem__("device_target", "DEVICE_TARGET_SELECTED"),
                env["target_tuple"].__setitem__("selection_state", "DEVICE_TARGET_SELECTED"),
            ),
            "AND_HOM_EPISTEMIC_LOCK_VIOLATION",
        ),
        (
            "self_evaluation_evaluator_equals_subject",
            lambda env: (
                env["aaca_handoff"].__setitem__("evaluator_id", "arkhe-build-author"),
                env["aaca_handoff"].__setitem__("subject_id", "arkhe-build-author"),
            ),
            "AND_HOM_SELF_EVALUATION_DETECTED",
        ),
        (
            "self_evaluation_separation_rule_tamper",
            lambda env: env["aaca_handoff"].__setitem__(
                "evaluation_separation_rule", "SELF_EVALUATION == INDEPENDENT_VALIDATION"
            ),
            "AND_HOM_SELF_EVALUATION_DETECTED",
        ),
        (
            "missing_domain_in_dom01_dom16",
            lambda env: env["domains"].pop(),
            "AND_HOM_DOMAIN_COVERAGE_INVALID",
        ),
        (
            "invalid_evidence_id_outside_ev01_ev18",
            lambda env: env["evidence_manifest"][0].__setitem__("evidence_id", "EV-99"),
            "AND_HOM_EVIDENCE_MANIFEST_INVALID",
        ),
        (
            "unknown_extra_key_outside_schema",
            lambda env: env.__setitem__("extra_undeclared_key", "bypass"),
            "AND_HOM_UNKNOWN_FIELD",
        ),
    ],
)
def test_envelope_verifier_cli_rejects_adversarial_envelopes(
    tmp_path: Path,
    vector_name: str,
    mutator: Any,
    expected_code: str,
) -> None:
    """Teste consumidor CLI: vetores adversariais devem falhar em modo fail-closed (exit != 0)."""
    envelope = _canonical_valid_homologation_envelope()
    mutator(envelope)
    envelope_file = tmp_path / f"{vector_name}.json"
    envelope_file.write_text(
        json.dumps(envelope, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    proc = _run_envelope_verifier_cli(["--envelope", str(envelope_file), "--json"])
    assert proc.returncode != 0, (
        f"FAIL_CLOSED: vetor adversarial `{vector_name}` deveria retornar exit != 0: "
        f"stdout={proc.stdout!r}"
    )
    payload = json.loads(proc.stdout)
    assert payload["passed"] is False
    assert payload["status"] == "REJECTED_FAIL_CLOSED"
    observed_codes = {item["code"] for item in payload["violations"]}
    assert expected_code in observed_codes, (
        f"FAIL_CLOSED: vetor `{vector_name}` esperado código {expected_code!r}, "
        f"observados={sorted(observed_codes)!r}"
    )


def test_homologation_protocol_references_offline_cli_verifier() -> None:
    """Teste consumidor: garante referência canônica ao verificador CLI offline na Seção 6.2 e no registro JSON."""
    verifier_rel = ENVELOPE_VERIFIER_REL_PATH.as_posix()
    assert (REPO_ROOT / ENVELOPE_VERIFIER_REL_PATH).is_file()

    protocol_text = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    sec_6_2_marker = "### 6.2 Estrutura Normativa do Envelope do Pacote de Homologação"
    sec_6_3_marker = "### 6.3 Matriz de Vinculação de Evidências"
    sec_6_2_idx = protocol_text.find(sec_6_2_marker)
    sec_6_3_idx = protocol_text.find(sec_6_3_marker)
    assert sec_6_2_idx != -1 and sec_6_3_idx > sec_6_2_idx, (
        "FAIL_CLOSED: Seção 6.2 ausente ou mal delimitada no protocolo de homologação"
    )
    sec_6_2_block = protocol_text[sec_6_2_idx:sec_6_3_idx]

    assert verifier_rel in sec_6_2_block
    assert f"python3 -O {verifier_rel} --self-test --json" in sec_6_2_block
    assert f"python3 -O {verifier_rel} --envelope" in sec_6_2_block
    assert "--json" in sec_6_2_block
    assert "AACA" in sec_6_2_block
    for lock in REQUIRED_LOCKS:
        assert lock in protocol_text

    registry_path = REPO_ROOT / "docs/contracts/android17-id-registry-and-reconciliation-v0.1.json"
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    hom_entry = registry["documents"]["homologation_envelope_schema"]
    verifier_cli = hom_entry.get("verifier_cli")
    assert isinstance(verifier_cli, dict), (
        "FAIL_CLOSED: metadado `verifier_cli` ausente em documents.homologation_envelope_schema"
    )
    assert verifier_cli.get("path") == verifier_rel
    self_test_cmd = verifier_cli.get("self_test_command", "")
    envelope_cmd = verifier_cli.get("envelope_command", "")
    assert self_test_cmd == f"python3 -O {verifier_rel} --self-test --json"
    assert "python3 -O" in envelope_cmd
    assert verifier_rel in envelope_cmd
    assert "--envelope" in envelope_cmd
    assert "--json" in envelope_cmd


@pytest.mark.parametrize(
    "codename",
    [
        "class-GM45K",
        "class-gm45k",
        "class-grizzly",
        "class-GRIZZLY",
        "class-malibu",
        "class-MALIBU",
        "GM45K",
        "grizzly",
        "malibu",
    ],
)
def test_homologation_envelope_cli_rejects_gm45k_codenames_while_device_not_selected(
    tmp_path: Path,
    codename: str,
) -> None:
    """Teste consumidor CLI: codinomes GM45K/grizzly/malibu devem falhar fechado sob DEVICE_TARGET_NOT_SELECTED."""
    envelope = _canonical_valid_homologation_envelope()
    assert envelope["epistemic_locks"]["device_target"] == "DEVICE_TARGET_NOT_SELECTED"
    assert envelope["target_tuple"]["selection_state"] == "DEVICE_TARGET_NOT_SELECTED"
    envelope["target_tuple"]["device_class_id"] = codename

    envelope_file = tmp_path / f"forbidden_codename_{codename.lower()}.json"
    envelope_file.write_text(
        json.dumps(envelope, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    proc = _run_envelope_verifier_cli(["--envelope", str(envelope_file), "--json"])
    assert proc.returncode != 0, (
        f"FAIL_CLOSED: codinome proibido {codename!r} deveria ser rejeitado sob "
        f"DEVICE_TARGET_NOT_SELECTED (rc={proc.returncode}, stdout={proc.stdout!r})"
    )
    payload = json.loads(proc.stdout)
    assert payload["passed"] is False
    assert payload["status"] == "REJECTED_FAIL_CLOSED"
    observed_codes = {item["code"] for item in payload["violations"]}
    assert "AND_HOM_FORBIDDEN_HARDWARE_NAME" in observed_codes, (
        f"FAIL_CLOSED: esperado AND_HOM_FORBIDDEN_HARDWARE_NAME para {codename!r}, "
        f"observados={sorted(observed_codes)!r}"
    )


@pytest.mark.parametrize("suffix", ["\n", "\r"])
@pytest.mark.parametrize("digest_base", [VALID_SHA256_SAMPLE, "0" * 64])
def test_homologation_envelope_schema_direct_validator_rejects_trailing_newline_sha256(
    suffix: str,
    digest_base: str,
) -> None:
    """Teste consumidor direto Draft202012Validator: rejeita trailing \\n/\\r em $defs.Sha256Hex."""
    schema = _load_envelope_schema(REPO_ROOT)
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)

    base = _canonical_valid_homologation_envelope()
    base_errors = list(validator.iter_errors(base))
    if base_errors:
        raise AssertionError(f"Payload canônico válido falhou no schema: {base_errors!r}")

    bad_digest = f"{digest_base}{suffix}"

    domain_payload = copy.deepcopy(base)
    domain_payload["domains"][0]["status"] = "COLLECTED"
    domain_payload["domains"][0]["evidence_sha256"] = bad_digest
    if not list(validator.iter_errors(domain_payload)):
        raise AssertionError(
            f"FAIL_CLOSED: Draft202012Validator aceitou domains[0].evidence_sha256={bad_digest!r}"
        )

    evidence_payload = copy.deepcopy(base)
    evidence_payload["evidence_manifest"][0]["status"] = "COLLECTED"
    evidence_payload["evidence_manifest"][0]["artifact_sha256"] = bad_digest
    if not list(validator.iter_errors(evidence_payload)):
        raise AssertionError(
            f"FAIL_CLOSED: Draft202012Validator aceitou evidence_manifest[0].artifact_sha256={bad_digest!r}"
        )

    manifest_payload = copy.deepcopy(base)
    manifest_payload["manifest_lock"]["manifest_sha256"] = bad_digest
    if not list(validator.iter_errors(manifest_payload)):
        raise AssertionError(
            f"FAIL_CLOSED: Draft202012Validator aceitou manifest_lock.manifest_sha256={bad_digest!r}"
        )


@pytest.mark.parametrize(
    ("vector_name", "raw_payload", "expected_message_fragment"),
    [
        ("nfc_key_collision", r'{"caf\u00e9": 1, "cafe\u0301": 2}', "NFC"),
        ("ieee754_overflow", '{"value": 1e309}', "não finito"),
        ("utf8_surrogate", r'{"value": "\ud800"}', "surrogate"),
    ],
)
def test_homologation_cli_rejects_f01_nfc_overflow_surrogate(
    tmp_path: Path,
    vector_name: str,
    raw_payload: str,
    expected_message_fragment: str,
) -> None:
    """Teste consumidor fail-closed F0.1: rejeita colisão NFC, overflow 1e309 e surrogate \\ud800."""
    envelope_file = tmp_path / f"f01_{vector_name}.json"
    envelope_file.write_text(raw_payload, encoding="utf-8")

    proc = _run_envelope_verifier_cli(["--envelope", str(envelope_file), "--json"])
    assert proc.returncode == 1, (
        f"FAIL_CLOSED: vetor F0.1 `{vector_name}` deveria retornar exit 1: "
        f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )
    payload = json.loads(proc.stdout)
    assert payload["passed"] is False
    assert payload["status"] == "REJECTED_FAIL_CLOSED"
    assert payload["python_optimize"] is True
    assert any(
        item["code"] == "AND_HOM_IO_ERROR" and expected_message_fragment in item["message"]
        for item in payload["violations"]
    ), f"violação F0.1 esperada ausente para `{vector_name}`: {payload['violations']!r}"

    self_test_proc = _run_envelope_verifier_cli(["--self-test", "--json"])
    assert self_test_proc.returncode == 0, self_test_proc.stdout + self_test_proc.stderr
    self_test_payload = json.loads(self_test_proc.stdout)
    vectors_by_name = {
        vec["name"]: vec for vec in self_test_payload["self_test_summary"]["vectors"]
    }
    for expected_vector in (
        "negative_f01_nfc_key_collision",
        "negative_f01_ieee754_overflow",
        "negative_f01_utf8_surrogate",
    ):
        assert vectors_by_name[expected_vector]["passed"] is True
