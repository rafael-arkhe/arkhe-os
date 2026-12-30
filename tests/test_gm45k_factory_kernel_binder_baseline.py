"""Suíte consumidora fail-closed para ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1.

Valida o documento normativo
`docs/contracts/ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1.md` e falha
imediatamente em modo fail-closed se o documento for removido, truncado ou adulterado —
incluindo campos do dispositivo de referência (`GM45K`), os 15 marcadores de separação entre
evidência documental/comunitária e verificação direta (com `6.12.69`, `android16-6.12` e
proibição de deduzir `android17-6.12`), os 12 marcadores de estado/travas preservadas +
`DEVICE_TARGET_NOT_SELECTED`, os 12 invariantes `GM-I01..GM-I12`, os 9 componentes da matriz
de reconciliação, as proibições explícitas de Fastboot destrutivo, as 6 regras de adaptação
Binder, o threat model, a verificação necessária e os critérios de fechamento.
"""

from __future__ import annotations

import ast
import copy
import fnmatch
import json
import re
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = REPO_ROOT / "tests"
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1.md")
SCHEMA_REL_PATH = Path("docs/contracts/gm45k-readonly-inventory-bundle-v0.1.schema.json")
CONTRACTS_GUARD_WORKFLOW = REPO_ROOT / ".github/workflows/contracts-guard.yml"
ANDROID_TEST_GLOB = "test_android*.py"
GM45K_TEST_GLOB = "test_gm45k*.py"
ANDROID_WORKFLOW_PATH_GLOB = "tests/test_android*.py"
GM45K_WORKFLOW_PATH_GLOB = "tests/test_gm45k*.py"

REQUIRED_REFERENCE_DEVICE_TOKENS: tuple[str, ...] = (
    "ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1",
    "PRODUCT=GOOGLE_PIXEL_11_PRO",
    "MODEL=GM45K",
    "CODENAME=GRIZZLY",
    "SOC_PLATFORM=MALIBU",
    "ANDROID=17",
    "API_LEVEL=37",
    "REGULATORY_JURISDICTION=BR",
)

REQUIRED_EVIDENCE_SEPARATION_TOKENS: tuple[str, ...] = (
    "OFFICIAL_FACTORY_IMAGES=AVAILABLE",
    "DEVICE_CODENAME=DOCUMENTED",
    "HARDWARE_REVISION=COMMUNITY_OBSERVED",
    "FACTORY_BUILD=COMMUNITY_OBSERVED",
    "KERNEL_VERSION=COMMUNITY_OBSERVED",
    "GKI_FAMILY=COMMUNITY_OBSERVED",
    "KMI_BRANCH=INDICATED_NOT_RECONCILED",
    "KERNEL_COMMIT=NOT_VERIFIED",
    "KERNEL_MANIFEST=NOT_VERIFIED",
    "KMI_SYMBOL_LIST=NOT_VERIFIED",
    "DEVICE_TREE=NOT_VERIFIED",
    "AVB_CHAIN=PARTIALLY_OBSERVED",
    "KEYMINT_ATTESTATION=NOT_VERIFIED",
    "BOOT_CONTROL=NOT_VERIFIED",
    "ANATEL=NOT_VERIFIED",
)

REQUIRED_KMI_NON_DEDUCTION_TOKENS: tuple[str, ...] = (
    "6.12.69",
    "android16-6.12",
    "android17-6.12",
)

REQUIRED_LOCK_AND_STATE_TOKENS: tuple[str, ...] = (
    "FACTORY_INVENTORY=PARTIALLY_DOCUMENTED",
    "DEVICE_INVENTORY=NOT_COLLECTED_DIRECTLY",
    "KERNEL_RECONCILIATION=BLOCKED",
    "GKI_RECONCILIATION=PARTIAL",
    "KMI_RECONCILIATION=BLOCKED",
    "BINDER_ADAPTATION=SPECIFIED_DRAFT",
    "AIDL_IMPLEMENTATION=NOT_AUTHORIZED",
    "GKI_MODIFICATION=NOT_AUTHORIZED",
    "FIRMWARE_MODIFICATION=NOT_AUTHORIZED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "FREEZE=NOT_AUTHORIZED",
    "DEVICE_TARGET_NOT_SELECTED",
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"GM-I{i:02d}" for i in range(1, 13))

REQUIRED_RECONCILIATION_COMPONENTS: tuple[str, ...] = (
    "AOSP",
    "Kernel ACK",
    "Kernel Pixel",
    "GKI",
    "KMI",
    "Vendor modules",
    "Kleaf",
    "Device tree",
    "AVB",
)

REQUIRED_FORBIDDEN_FASTBOOT_TOKENS: tuple[str, ...] = (
    "fastboot flashing unlock",
    "flash",
    "erase",
    "set_active",
)

REQUIRED_BINDER_TOKENS: tuple[str, ...] = (
    "getCallingUid()",
    "getCallingPid()",
    "oneway",
    "producerId",
    "hop-by-hop",
    "delegation_depth",
    "INDETERMINATE",
    "clearCallingIdentity()",
    "restoreCallingIdentity()",
)

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "proibição explícita de deduzir android17-6.12 a partir de 6.12.69",
        r"(?i)proibido deduzir[^\n]*android17-6\.12",
    ),
    (
        "getCallingPid() auxiliar/opcional e 0 em oneway",
        r"(?i)getCallingPid\(\)[^\n]*0[^\n]*oneway",
    ),
    (
        "rejeição de producerId autodeclarado",
        r"(?i)rejei[^\n]*producerId|producerId[^\n]*rejei",
    ),
    (
        "verificação hop-by-hop com recálculo de delegation_depth",
        r"(?i)hop-by-hop[^\n]*delegation_depth|delegation_depth[^\n]*recalcul",
    ),
    (
        "revogação síncrona com resultado fail-closed INDETERMINATE",
        r"(?i)revoga[^\n]*síncron[^\n]*INDETERMINATE|INDETERMINATE[^\n]*fail-closed",
    ),
    (
        "uso disciplinado de clearCallingIdentity() / restoreCallingIdentity()",
        r"(?i)clearCallingIdentity\(\)[^\n]*restoreCallingIdentity\(\)",
    ),
    (
        "seção de Threat Model",
        r"(?i)Threat Model",
    ),
    (
        "seção de Verificação Necessária",
        r"(?i)Verificação Necessária",
    ),
    (
        "seção de Critérios de Fechamento",
        r"(?i)Critérios[^\n]*Fechamento",
    ),
)

FORBIDDEN_PREMATURE_CLAIMS: tuple[str, ...] = (
    "AIDL_IMPLEMENTATION=AUTHORIZED",
    "GKI_MODIFICATION=AUTHORIZED",
    "FIRMWARE_MODIFICATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "HOMOLOGATION=ESTABLISHED",
    "KERNEL_RECONCILIATION=COMPLETE",
    "KMI_RECONCILIATION=COMPLETE",
    "KMI_BRANCH=android17-6.12",
)

MATRIX_BEGIN_MARKER = "<!-- BEGIN: ARKHE-GM45K-RECONCILIATION-MATRIX-v0.1 -->"
MATRIX_END_MARKER = "<!-- END: ARKHE-GM45K-RECONCILIATION-MATRIX-v0.1 -->"


def _parse_reconciliation_matrix(content: str) -> dict[str, tuple[str, str, str]]:
    """Extrai linhas (componente -> (status, bloqueadores, artefato)) da matriz de reconciliação."""
    begin_idx = content.find(MATRIX_BEGIN_MARKER)
    end_idx = content.find(MATRIX_END_MARKER)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(
            "marcadores BEGIN/END de ARKHE-GM45K-RECONCILIATION-MATRIX-v0.1 ausentes ou inválidos"
        )

    block = content[begin_idx + len(MATRIX_BEGIN_MARKER) : end_idx]
    rows: dict[str, tuple[str, str, str]] = {}
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 4:
            continue
        component = cells[0].strip("`")
        if component == "Componente" or set(component) <= {"-", ":"}:
            continue
        status = cells[1].strip("`")
        blockers = cells[2]
        artifact = cells[3]
        rows[component] = (status, blockers, artifact)
    return rows


def validate_gm45k_factory_kernel_binder_baseline_contract(repo_root: Path) -> None:
    """Valida ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1 em modo fail-closed.

    Lança ValueError detalhado com prefixo `FAIL_CLOSED:` se o documento não existir,
    não for legível ou tiver qualquer marcador, invariante, linha da matriz, proibição
    de coleta ou regra Binder removida ou violada.
    """
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato normativo vazio: {CONTRACT_REL_PATH.as_posix()}")

    errors: list[str] = []

    for token in REQUIRED_REFERENCE_DEVICE_TOKENS:
        if token not in content:
            errors.append(f"campo obrigatório do dispositivo de referência ausente: {token}")

    if len(REQUIRED_EVIDENCE_SEPARATION_TOKENS) != 15:
        errors.append(
            "catálogo interno inválido: esperados 15 marcadores de separação evidência/verificação"
        )
    for token in REQUIRED_EVIDENCE_SEPARATION_TOKENS:
        if token not in content:
            errors.append(
                f"marcador obrigatório de separação evidência/verificação ausente: {token}"
            )

    for token in REQUIRED_KMI_NON_DEDUCTION_TOKENS:
        if token not in content:
            errors.append(f"referência obrigatória de não-dedução KMI ausente: {token}")

    for token in REQUIRED_LOCK_AND_STATE_TOKENS:
        if token not in content:
            errors.append(f"estado ou trava obrigatória preservada ausente: {token}")

    for inv_id in REQUIRED_INVARIANTS:
        if f"| `{inv_id}` |" not in content:
            errors.append(f"invariante obrigatório ausente na tabela: {inv_id}")

    try:
        matrix_rows = _parse_reconciliation_matrix(content)
    except ValueError as exc:
        errors.append(str(exc))
        matrix_rows = {}

    for component in REQUIRED_RECONCILIATION_COMPONENTS:
        if component not in matrix_rows:
            errors.append(f"componente obrigatório ausente na matriz de reconciliação: {component}")
        else:
            status, blockers, artifact = matrix_rows[component]
            if not status or not blockers or not artifact:
                errors.append(
                    f"linha incompleta na matriz de reconciliação para componente: {component}"
                )

    prohibitions_section_match = re.search(
        r"##\s*6\.2\s+Operações Estritamente Proibidas(.*?)(?:\n---|\n##\s*7\.)",
        content,
        flags=re.DOTALL,
    )
    if prohibitions_section_match is None:
        errors.append("seção obrigatória de operações Fastboot estritamente proibidas ausente")
    else:
        prohibitions_text = prohibitions_section_match.group(1)
        for cmd in REQUIRED_FORBIDDEN_FASTBOOT_TOKENS:
            if f"`{cmd}`" not in prohibitions_text:
                errors.append(f"proibição explícita de comando destrutivo Fastboot ausente: {cmd}")

    for token in REQUIRED_BINDER_TOKENS:
        if token not in content:
            errors.append(f"marcador obrigatório de adaptação Binder ausente: {token}")

    for label, pattern in REQUIRED_SEMANTIC_PATTERNS:
        if not re.search(pattern, content):
            errors.append(f"cláusula normativa obrigatória ausente ou alterada: {label}")

    for forbidden in FORBIDDEN_PREMATURE_CLAIMS:
        if forbidden in content:
            errors.append(f"alegação prematura ou proibida detectada no contrato: {forbidden}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de "
            f"ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1:\n - {joined}"
        )


def _clone_contract_to_tmp(tmp_path: Path) -> Path:
    """Cria cópia isolada do contrato em tmp_path para testes negativos de adulteração."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    return target


def test_gm45k_factory_kernel_binder_baseline_contract_fail_closed() -> None:
    """Teste consumidor principal: valida o contrato real no repositório em modo fail-closed."""
    validate_gm45k_factory_kernel_binder_baseline_contract(REPO_ROOT)


def test_gm45k_baseline_fails_closed_when_document_removed(tmp_path: Path) -> None:
    """Remoção do documento normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: contrato normativo ausente"):
        validate_gm45k_factory_kernel_binder_baseline_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "PRODUCT=GOOGLE_PIXEL_11_PRO",
        "MODEL=GM45K",
        "CODENAME=GRIZZLY",
        "SOC_PLATFORM=MALIBU",
        "ANDROID=17",
        "API_LEVEL=37",
        "REGULATORY_JURISDICTION=BR",
        "OFFICIAL_FACTORY_IMAGES=AVAILABLE",
        "DEVICE_CODENAME=DOCUMENTED",
        "HARDWARE_REVISION=COMMUNITY_OBSERVED",
        "FACTORY_BUILD=COMMUNITY_OBSERVED",
        "KERNEL_VERSION=COMMUNITY_OBSERVED",
        "GKI_FAMILY=COMMUNITY_OBSERVED",
        "KMI_BRANCH=INDICATED_NOT_RECONCILED",
        "6.12.69",
        "android16-6.12",
        "android17-6.12",
        "KERNEL_COMMIT=NOT_VERIFIED",
        "KERNEL_MANIFEST=NOT_VERIFIED",
        "KMI_SYMBOL_LIST=NOT_VERIFIED",
        "DEVICE_TREE=NOT_VERIFIED",
        "AVB_CHAIN=PARTIALLY_OBSERVED",
        "KEYMINT_ATTESTATION=NOT_VERIFIED",
        "BOOT_CONTROL=NOT_VERIFIED",
        "ANATEL=NOT_VERIFIED",
        "FACTORY_INVENTORY=PARTIALLY_DOCUMENTED",
        "DEVICE_INVENTORY=NOT_COLLECTED_DIRECTLY",
        "KERNEL_RECONCILIATION=BLOCKED",
        "GKI_RECONCILIATION=PARTIAL",
        "KMI_RECONCILIATION=BLOCKED",
        "BINDER_ADAPTATION=SPECIFIED_DRAFT",
        "AIDL_IMPLEMENTATION=NOT_AUTHORIZED",
        "GKI_MODIFICATION=NOT_AUTHORIZED",
        "FIRMWARE_MODIFICATION=NOT_AUTHORIZED",
        "TESTS=NOT_RUN",
        "HOMOLOGATION=NOT_ESTABLISHED",
        "FREEZE=NOT_AUTHORIZED",
        "DEVICE_TARGET_NOT_SELECTED",
        "GM-I01",
        "GM-I12",
        "fastboot flashing unlock",
        "`set_active`",
        "getCallingUid()",
        "getCallingPid()",
        "producerId",
        "delegation_depth",
        "INDETERMINATE",
        "clearCallingIdentity()",
        "restoreCallingIdentity()",
    ],
)
def test_gm45k_baseline_fails_closed_when_critical_clause_tampered(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção ou adulteração de qualquer trava, marcador, invariante ou regra deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_gm45k_factory_kernel_binder_baseline_contract(tmp_path)


@pytest.mark.parametrize(
    "component_name",
    [
        "AOSP",
        "Kernel ACK",
        "Kernel Pixel",
        "GKI",
        "KMI",
        "Vendor modules",
        "Kleaf",
        "Device tree",
        "AVB",
    ],
)
def test_gm45k_baseline_fails_closed_when_reconciliation_component_removed(
    tmp_path: Path,
    component_name: str,
) -> None:
    """Remoção de qualquer um dos 9 componentes da matriz de reconciliação deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        rf"^\| `{re.escape(component_name)}` \|[^\n]*\n",
        "",
        original,
        count=1,
        flags=re.MULTILINE,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match=re.escape(component_name)):
        validate_gm45k_factory_kernel_binder_baseline_contract(tmp_path)


@pytest.mark.parametrize(
    ("original_lock", "premature_claim"),
    [
        ("AIDL_IMPLEMENTATION=NOT_AUTHORIZED", "AIDL_IMPLEMENTATION=AUTHORIZED"),
        ("GKI_MODIFICATION=NOT_AUTHORIZED", "GKI_MODIFICATION=AUTHORIZED"),
        ("FIRMWARE_MODIFICATION=NOT_AUTHORIZED", "FIRMWARE_MODIFICATION=AUTHORIZED"),
        ("FREEZE=NOT_AUTHORIZED", "FREEZE=AUTHORIZED"),
        ("HOMOLOGATION=NOT_ESTABLISHED", "HOMOLOGATION=ESTABLISHED"),
        ("KMI_BRANCH=INDICATED_NOT_RECONCILED", "KMI_BRANCH=android17-6.12"),
    ],
)
def test_gm45k_baseline_fails_closed_on_premature_authorization_claim(
    tmp_path: Path,
    original_lock: str,
    premature_claim: str,
) -> None:
    """Trocar qualquer trava obrigatória por alegação prematura deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(original_lock, premature_claim)
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_gm45k_factory_kernel_binder_baseline_contract(tmp_path)


EXPECTED_SCHEMA_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID_URN = "urn:arkhe:os:gm45k:readonly-inventory-bundle:json-schema:0.1.0"
EXPECTED_SCHEMA_TITLE = "ARKHE-GM45K-READONLY-INVENTORY-BUNDLE-v0.1"
SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")

EXPECTED_READONLY_COMMANDS: tuple[str, ...] = (
    "adb devices -l",
    "adb shell getprop ro.product.model",
    "adb shell getprop ro.product.device",
    "adb shell getprop ro.product.board",
    "adb shell getprop ro.hardware",
    "adb shell getprop ro.boot.hardware.revision",
    "adb shell getprop ro.build.fingerprint",
    "adb shell getprop ro.build.id",
    "adb shell getprop ro.build.version.release",
    "adb shell getprop ro.build.version.sdk",
    "adb shell getprop ro.boot.verifiedbootstate",
    "adb shell getprop ro.boot.vbmeta.digest",
    "adb shell getprop ro.boot.slot_suffix",
    "adb shell uname -a",
    "adb shell cat /proc/version",
    "adb shell cat /proc/cmdline",
    "adb shell lsmod",
    "fastboot getvar all",
    "fastboot getvar product",
    "fastboot getvar current-slot",
    "fastboot getvar unlocked",
    "fastboot getvar secure",
    "fastboot getvar version-bootloader",
    "fastboot getvar version-baseband",
)


def _strict_no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Parser JSON estrito que falha fechado diante de chaves duplicadas."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        result[key] = value
    return result


def _collect_unclosed_object_paths(node: Any, path: str = "$") -> list[str]:
    """Percorre o JSON Schema e lista nós de tipo object sem additionalProperties=false."""
    unclosed: list[str] = []
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            unclosed.append(path)
        for key, value in node.items():
            if key in {"properties", "$defs"} and isinstance(value, dict):
                for child_key, child_val in value.items():
                    unclosed.extend(
                        _collect_unclosed_object_paths(child_val, f"{path}.{key}.{child_key}")
                    )
            elif key in {"items", "additionalProperties"} and isinstance(value, dict):
                unclosed.extend(_collect_unclosed_object_paths(value, f"{path}.{key}"))
    return unclosed


def validate_gm45k_readonly_inventory_schema(repo_root: Path) -> dict[str, Any]:
    """Valida docs/contracts/gm45k-readonly-inventory-bundle-v0.1.schema.json em modo fail-closed."""
    schema_path = repo_root / SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema JSON ausente: {SCHEMA_REL_PATH.as_posix()}")

    raw_text = schema_path.read_text(encoding="utf-8")
    if not raw_text.strip():
        raise ValueError(f"FAIL_CLOSED: schema JSON vazio: {SCHEMA_REL_PATH.as_posix()}")

    if SHA256_HEX_RE.search(raw_text):
        raise ValueError(
            "FAIL_CLOSED: hash SHA-256 literal/fabricado detectado no arquivo de schema"
        )

    try:
        schema = json.loads(raw_text, object_pairs_hook=_strict_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"FAIL_CLOSED: JSON inválido em {SCHEMA_REL_PATH.as_posix()}: {exc}"
        ) from exc

    if not isinstance(schema, dict):
        raise ValueError("FAIL_CLOSED: raiz do schema deve ser objeto JSON")

    errors: list[str] = []
    if schema.get("$schema") != EXPECTED_SCHEMA_DRAFT:
        errors.append(f"$schema inválido: esperado {EXPECTED_SCHEMA_DRAFT!r}")
    if schema.get("$id") != EXPECTED_SCHEMA_ID_URN:
        errors.append(f"$id inválido: esperado {EXPECTED_SCHEMA_ID_URN!r}")
    if schema.get("title") != EXPECTED_SCHEMA_TITLE:
        errors.append(f"title inválido: esperado {EXPECTED_SCHEMA_TITLE!r}")

    unclosed = _collect_unclosed_object_paths(schema)
    if unclosed:
        errors.append(f"objetos sem additionalProperties=false: {', '.join(unclosed)}")

    allowed_cmds = schema.get("$defs", {}).get("allowedReadOnlyCommand", {}).get("enum", [])
    if tuple(allowed_cmds) != EXPECTED_READONLY_COMMANDS:
        errors.append(
            "lista allowedReadOnlyCommand divergente dos 24 comandos somente leitura da Seção 6.1"
        )

    contract_path = repo_root / CONTRACT_REL_PATH
    if contract_path.is_file():
        contract_text = contract_path.read_text(encoding="utf-8")
        for cmd in EXPECTED_READONLY_COMMANDS:
            if f"`{cmd}`" not in contract_text:
                errors.append(f"comando somente leitura ausente no documento normativo pai: {cmd}")

    try:
        Draft202012Validator.check_schema(schema)
    except Exception as exc:  # pragma: no cover - proteção fail-closed de meta-schema
        errors.append(f"meta-schema Draft 2020-12 inválido: {exc}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de {SCHEMA_REL_PATH.as_posix()}:\n - {joined}")

    return schema


def _valid_template_draft_payload() -> dict[str, Any]:
    """Constrói payload positivo TEMPLATE_DRAFT sem digests SHA-256 fabricados."""
    return {
        "schema_id": "ARKHE-GM45K-READONLY-INVENTORY-BUNDLE-v0.1",
        "schema_version": "0.1.0",
        "contract_id": "ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1",
        "bundle_id": "gm45k-template-draft-001",
        "collected_at_utc": "2026-12-30T12:00:00Z",
        "collection_mode": "READ_ONLY",
        "evidence_origin": "TEMPLATE_DRAFT",
        "reference_device": {
            "product": "GOOGLE_PIXEL_11_PRO",
            "model": "GM45K",
            "codename": "GRIZZLY",
            "soc_platform": "MALIBU",
            "android_version": "17",
            "api_level": 37,
            "regulatory_jurisdiction": "BR",
        },
        "adb_device_identity": {
            "adb_devices_l": "REDACTED_SERIAL device product:grizzly model:GM45K device:grizzly",
            "ro_product_model": "GM45K",
            "ro_product_device": "grizzly",
            "ro_product_board": "malibu",
            "ro_hardware": "grizzly",
            "ro_boot_hardware_revision": "PENDING_DIRECT_COLLECTION",
            "ro_build_fingerprint": "PENDING_DIRECT_COLLECTION",
            "ro_build_id": "PENDING_DIRECT_COLLECTION",
            "ro_build_version_release": "17",
            "ro_build_version_sdk": "37",
            "ro_boot_verifiedbootstate": "green",
            "ro_boot_vbmeta_digest": "PENDING_DIRECT_COLLECTION",
            "ro_boot_slot_suffix": "_a",
        },
        "adb_kernel_gki": {
            "uname_a": "PENDING_DIRECT_COLLECTION",
            "proc_version": "PENDING_DIRECT_COLLECTION",
            "proc_cmdline_sanitized": "PENDING_DIRECT_COLLECTION",
            "cmdline_sanitization_applied": True,
            "lsmod_accessible": False,
            "lsmod": [],
        },
        "fastboot_vars": {
            "getvar_all_sanitized": "PENDING_DIRECT_COLLECTION",
            "product": "grizzly",
            "current_slot": "a",
            "unlocked": "no",
            "secure": "yes",
            "version_bootloader": "PENDING_DIRECT_COLLECTION",
            "version_baseband": "PENDING_DIRECT_COLLECTION",
        },
        "executed_commands": [
            "adb devices -l",
            "adb shell getprop ro.product.model",
            "fastboot getvar unlocked",
        ],
        "epistemic_locks": {
            "kmi_branch_status": "INDICATED_NOT_RECONCILED",
            "kmi_branch_deduced_from_android17": False,
            "gki_modification": "NOT_AUTHORIZED",
            "firmware_modification": "NOT_AUTHORIZED",
            "aidl_implementation": "NOT_AUTHORIZED",
            "phase1_generic_contracts": "DEVICE_TARGET_NOT_SELECTED",
            "freeze": "NOT_AUTHORIZED",
        },
        "integrity": {
            "hash_algorithm": "SHA-256",
            "bundle_sha256": "PENDING_DIRECT_COLLECTION",
            "artifacts": [
                {
                    "path": "adb/getprop_summary.txt",
                    "sha256": "PENDING_DIRECT_COLLECTION",
                }
            ],
            "redaction_applied": True,
        },
    }


def _valid_direct_hardware_payload(*, lsmod_accessible: bool = True) -> dict[str, Any]:
    """Constrói payload positivo DIRECT_HARDWARE_READONLY para teste estrutural do schema."""
    sample_digest_a = "a" * 64
    sample_digest_b = "b" * 64
    sample_digest_c = "c" * 64
    commands = list(EXPECTED_READONLY_COMMANDS)
    if not lsmod_accessible:
        commands.remove("adb shell lsmod")

    payload = _valid_template_draft_payload()
    payload["bundle_id"] = "gm45k-direct-readonly-001"
    payload["evidence_origin"] = "DIRECT_HARDWARE_READONLY"
    payload["adb_device_identity"]["ro_boot_hardware_revision"] = "MP1.0"
    payload["adb_device_identity"]["ro_build_fingerprint"] = (
        "google/grizzly/grizzly:17/BP3A.260805.001/12345678:user/release-keys"
    )
    payload["adb_device_identity"]["ro_build_id"] = "BP3A.260805.001"
    payload["adb_device_identity"]["ro_boot_vbmeta_digest"] = sample_digest_a
    payload["adb_kernel_gki"]["uname_a"] = (
        "Linux localhost 6.12.69-android16-0-g000000000000 #1 SMP PREEMPT aarch64 Toybox"
    )
    payload["adb_kernel_gki"]["proc_version"] = (
        "Linux version 6.12.69-android16-0-g000000000000 (build-user@build-host)"
    )
    payload["adb_kernel_gki"]["proc_cmdline_sanitized"] = (
        "androidboot.verifiedbootstate=green androidboot.slot_suffix=_a serialno=REDACTED"
    )
    payload["adb_kernel_gki"]["lsmod_accessible"] = lsmod_accessible
    payload["adb_kernel_gki"]["lsmod"] = (
        ["vendor_mod_example 16384 0 - Live 0x0000000000000000"] if lsmod_accessible else []
    )
    payload["fastboot_vars"]["getvar_all_sanitized"] = (
        "product: grizzly\ncurrent-slot: a\nunlocked: no\nsecure: yes\nserialno: REDACTED"
    )
    payload["fastboot_vars"]["version_bootloader"] = "grizzly-17.0-0000001"
    payload["fastboot_vars"]["version_baseband"] = "g5400-00001-260805"
    payload["executed_commands"] = commands
    payload["integrity"]["bundle_sha256"] = sample_digest_b
    payload["integrity"]["artifacts"] = [
        {
            "path": "adb/getprop_summary.txt",
            "sha256": sample_digest_c,
        }
    ]
    return payload


def test_gm45k_readonly_inventory_schema_fail_closed() -> None:
    """Teste consumidor obrigatório: valida o JSON Schema GM45K e payloads positivos via jsonschema."""
    schema = validate_gm45k_readonly_inventory_schema(REPO_ROOT)
    validator = Draft202012Validator(schema)

    for label, payload in (
        ("TEMPLATE_DRAFT", _valid_template_draft_payload()),
        (
            "DIRECT_HARDWARE_READONLY (lsmod=true)",
            _valid_direct_hardware_payload(lsmod_accessible=True),
        ),
        (
            "DIRECT_HARDWARE_READONLY (lsmod=false)",
            _valid_direct_hardware_payload(lsmod_accessible=False),
        ),
    ):
        errors = sorted(validator.iter_errors(payload), key=lambda err: list(err.path))
        assert errors == [], f"payload positivo {label} rejeitado pelo schema: {errors}"


def test_gm45k_readonly_inventory_schema_fails_closed_when_removed(tmp_path: Path) -> None:
    """Remoção do arquivo de schema JSON deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema JSON ausente"):
        validate_gm45k_readonly_inventory_schema(tmp_path)


def test_gm45k_readonly_inventory_schema_fails_closed_when_object_unclosed(tmp_path: Path) -> None:
    """Remover additionalProperties=false de qualquer objeto do schema deve falhar fechado."""
    target = tmp_path / SCHEMA_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    schema["$defs"]["fastbootVars"]["additionalProperties"] = True
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="additionalProperties=false"):
        validate_gm45k_readonly_inventory_schema(tmp_path)


def _mutate_payload(
    base_kind: str,
    mutation: str,
) -> dict[str, Any]:
    """Aplica mutação negativa específica sobre um payload válido."""
    payload = (
        _valid_template_draft_payload()
        if base_kind == "draft"
        else _valid_direct_hardware_payload(lsmod_accessible=True)
    )
    mutated = copy.deepcopy(payload)

    if mutation == "extra_root_field":
        mutated["unexpected_field"] = "forbidden"
    elif mutation == "extra_fastboot_field":
        mutated["fastboot_vars"]["unexpected_var"] = "forbidden"
    elif mutation == "extra_epistemic_field":
        mutated["epistemic_locks"]["unexpected_lock"] = "forbidden"
    elif mutation == "forbidden_cmd_unlock":
        mutated["executed_commands"].append("fastboot flashing unlock")
    elif mutation == "forbidden_cmd_flash":
        mutated["executed_commands"].append("fastboot flash boot boot.img")
    elif mutation == "forbidden_cmd_erase":
        mutated["executed_commands"].append("fastboot erase userdata")
    elif mutation == "forbidden_cmd_set_active":
        mutated["executed_commands"].append("fastboot set_active b")
    elif mutation == "forbidden_cmd_disable_verity":
        mutated["executed_commands"].append("fastboot --disable-verity flash vbmeta vbmeta.img")
    elif mutation == "bootloader_unlocked":
        mutated["fastboot_vars"]["unlocked"] = "yes"
    elif mutation == "fastboot_not_secure":
        mutated["fastboot_vars"]["secure"] = "no"
    elif mutation == "verifiedbootstate_orange":
        mutated["adb_device_identity"]["ro_boot_verifiedbootstate"] = "orange"
    elif mutation == "wrong_reference_model":
        mutated["reference_device"]["model"] = "PIXEL_OTHER"
    elif mutation == "wrong_adb_model":
        mutated["adb_device_identity"]["ro_product_model"] = "PIXEL_OTHER"
    elif mutation == "wrong_api_level":
        mutated["reference_device"]["api_level"] = 36
    elif mutation == "collection_mode_read_write":
        mutated["collection_mode"] = "READ_WRITE"
    elif mutation == "fabricated_sha256_in_draft":
        mutated["integrity"]["bundle_sha256"] = "0" * 64
    elif mutation == "fabricated_vbmeta_in_draft":
        mutated["adb_device_identity"]["ro_boot_vbmeta_digest"] = "1" * 64
    elif mutation == "pending_sha256_in_direct":
        mutated["integrity"]["bundle_sha256"] = "PENDING_DIRECT_COLLECTION"
    elif mutation == "pending_artifact_sha256_in_direct":
        mutated["integrity"]["artifacts"][0]["sha256"] = "PENDING_DIRECT_COLLECTION"
    elif mutation == "pending_vbmeta_in_direct":
        mutated["adb_device_identity"]["ro_boot_vbmeta_digest"] = "PENDING_DIRECT_COLLECTION"
    elif mutation == "incomplete_commands_direct_lsmod_true":
        mutated["executed_commands"].remove("adb shell lsmod")
    elif mutation == "lsmod_non_empty_when_inaccessible":
        mutated["adb_kernel_gki"]["lsmod_accessible"] = False
        mutated["adb_kernel_gki"]["lsmod"] = ["mod_a 1024 0 - Live 0x0"]
    elif mutation == "cmdline_not_sanitized":
        mutated["adb_kernel_gki"]["cmdline_sanitization_applied"] = False
    elif mutation == "redaction_not_applied":
        mutated["integrity"]["redaction_applied"] = False
    elif mutation == "artifact_path_traversal":
        mutated["integrity"]["artifacts"][0]["path"] = "../outside.txt"
    elif mutation == "artifact_absolute_path":
        mutated["integrity"]["artifacts"][0]["path"] = "/etc/passwd"
    elif mutation == "kmi_deduced_from_android17":
        mutated["epistemic_locks"]["kmi_branch_deduced_from_android17"] = True
    elif mutation == "kmi_branch_android17_claim":
        mutated["epistemic_locks"]["kmi_branch_status"] = "android17-6.12"
    elif mutation == "gki_modification_authorized":
        mutated["epistemic_locks"]["gki_modification"] = "AUTHORIZED"
    elif mutation == "firmware_modification_authorized":
        mutated["epistemic_locks"]["firmware_modification"] = "AUTHORIZED"
    elif mutation == "aidl_implementation_authorized":
        mutated["epistemic_locks"]["aidl_implementation"] = "AUTHORIZED"
    elif mutation == "phase1_device_selected":
        mutated["epistemic_locks"]["phase1_generic_contracts"] = "GM45K_SELECTED"
    elif mutation == "freeze_authorized":
        mutated["epistemic_locks"]["freeze"] = "AUTHORIZED"
    else:  # pragma: no cover - guarda defensiva do parametrizador
        raise ValueError(f"mutação desconhecida: {mutation}")

    return mutated


@pytest.mark.parametrize(
    ("base_kind", "mutation"),
    [
        ("draft", "extra_root_field"),
        ("draft", "extra_fastboot_field"),
        ("draft", "extra_epistemic_field"),
        ("draft", "forbidden_cmd_unlock"),
        ("draft", "forbidden_cmd_flash"),
        ("draft", "forbidden_cmd_erase"),
        ("draft", "forbidden_cmd_set_active"),
        ("draft", "forbidden_cmd_disable_verity"),
        ("draft", "bootloader_unlocked"),
        ("draft", "fastboot_not_secure"),
        ("draft", "verifiedbootstate_orange"),
        ("draft", "wrong_reference_model"),
        ("draft", "wrong_adb_model"),
        ("draft", "wrong_api_level"),
        ("draft", "collection_mode_read_write"),
        ("draft", "fabricated_sha256_in_draft"),
        ("draft", "fabricated_vbmeta_in_draft"),
        ("direct", "pending_sha256_in_direct"),
        ("direct", "pending_artifact_sha256_in_direct"),
        ("direct", "pending_vbmeta_in_direct"),
        ("direct", "incomplete_commands_direct_lsmod_true"),
        ("direct", "lsmod_non_empty_when_inaccessible"),
        ("draft", "cmdline_not_sanitized"),
        ("draft", "redaction_not_applied"),
        ("draft", "artifact_path_traversal"),
        ("draft", "artifact_absolute_path"),
        ("draft", "kmi_deduced_from_android17"),
        ("draft", "kmi_branch_android17_claim"),
        ("draft", "gki_modification_authorized"),
        ("draft", "firmware_modification_authorized"),
        ("draft", "aidl_implementation_authorized"),
        ("draft", "phase1_device_selected"),
        ("draft", "freeze_authorized"),
    ],
)
def test_gm45k_readonly_inventory_schema_rejects_invalid_payloads(
    base_kind: str,
    mutation: str,
) -> None:
    """Payloads inválidos ou violadores de GM-I01..GM-I05/GM-CLOSE-01 devem ser rejeitados."""
    schema = validate_gm45k_readonly_inventory_schema(REPO_ROOT)
    validator = Draft202012Validator(schema)
    invalid_payload = _mutate_payload(base_kind, mutation)

    errors = list(validator.iter_errors(invalid_payload))
    assert errors, f"payload inválido ({base_kind}/{mutation}) foi aceito indevidamente pelo schema"


def _discover_suites_on_disk(glob_pattern: str) -> list[str]:
    """Retorna todas as suítes correspondentes ao glob presentes em `tests/`."""
    return sorted(p.relative_to(REPO_ROOT).as_posix() for p in TESTS_DIR.glob(glob_pattern))


def _extract_contracts_guard_patterns(workflow_text: str) -> tuple[str, ...]:
    """Extrai a tupla `patterns` do script Python em `contracts-guard.yml`."""
    match = re.search(r"patterns\s*=\s*(\([^)]*\))", workflow_text, flags=re.DOTALL)
    assert match is not None, (
        "FAIL_CLOSED: tupla `patterns` não encontrada em .github/workflows/contracts-guard.yml."
    )
    parsed = ast.literal_eval(match.group(1))
    assert isinstance(parsed, tuple) and parsed, (
        "FAIL_CLOSED: `patterns` em contracts-guard.yml deve ser uma tupla não vazia."
    )
    assert all(isinstance(item, str) and item.strip() for item in parsed), (
        f"FAIL_CLOSED: entradas inválidas em `patterns`: {parsed!r}"
    )
    return parsed


def _extract_trigger_paths(workflow_text: str, trigger: str) -> tuple[str, ...]:
    """Extrai a lista `paths:` sob `on.<trigger>:` sem depender de `PyYAML`."""
    lines = workflow_text.splitlines()
    in_on = False
    in_trigger = False
    in_paths = False
    trigger_indent = -1
    paths_indent = -1
    collected: list[str] = []

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if not in_on:
            if indent == 0 and stripped == "on:":
                in_on = True
            continue

        if indent == 0:
            break

        if not in_trigger:
            if stripped == f"{trigger}:":
                in_trigger = True
                trigger_indent = indent
            continue

        if indent <= trigger_indent:
            break

        if not in_paths:
            if stripped == "paths:":
                in_paths = True
                paths_indent = indent
            continue

        if indent <= paths_indent:
            break

        if stripped.startswith("- "):
            entry = stripped[2:].strip().strip("'\"")
            if entry:
                collected.append(entry)

    return tuple(collected)


def _select_suites_by_tests_dir_patterns(patterns: tuple[str, ...]) -> set[str]:
    """Reproduz a lógica de seleção de `contracts-guard.yml` sobre `tests/`."""
    return {
        p.relative_to(REPO_ROOT).as_posix() for pattern in patterns for p in TESTS_DIR.glob(pattern)
    }


def _uncovered_by_trigger_paths(suites: list[str], trigger_paths: tuple[str, ...]) -> list[str]:
    """Retorna suítes não casadas por nenhum padrão em `on.<trigger>.paths`."""
    return sorted(
        suite for suite in suites if not any(fnmatch.fnmatch(suite, pat) for pat in trigger_paths)
    )


def test_contracts_guard_covers_all_android_and_gm45k_suites() -> None:
    """Falha fechado se qualquer `tests/test_android*.py` ou `tests/test_gm45k*.py` ficar fora."""
    android_suites = _discover_suites_on_disk(ANDROID_TEST_GLOB)
    gm45k_suites = _discover_suites_on_disk(GM45K_TEST_GLOB)
    assert android_suites, (
        "FAIL_CLOSED: nenhuma suíte `tests/test_android*.py` encontrada em disco."
    )
    assert gm45k_suites, "FAIL_CLOSED: nenhuma suíte `tests/test_gm45k*.py` encontrada em disco."
    assert f"tests/{Path(__file__).name}" in gm45k_suites

    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    patterns = _extract_contracts_guard_patterns(workflow_text)
    for required_pattern in (ANDROID_TEST_GLOB, GM45K_TEST_GLOB):
        assert required_pattern in patterns, (
            f"FAIL_CLOSED: glob `{required_pattern}` ausente em `patterns` de "
            f"{CONTRACTS_GUARD_WORKFLOW.relative_to(REPO_ROOT)}: {patterns!r}"
        )

    all_required_suites = sorted(set(android_suites) | set(gm45k_suites))
    selected = _select_suites_by_tests_dir_patterns(patterns)
    missing_from_patterns = sorted(set(all_required_suites) - selected)
    assert not missing_from_patterns, (
        "FAIL_CLOSED: suíte(s) Android/GM45K existente(s) em disco não selecionada(s) "
        f"por `patterns` em `contracts-guard.yml`: {missing_from_patterns}"
    )

    for trigger in ("push", "pull_request"):
        trigger_paths = _extract_trigger_paths(workflow_text, trigger)
        for required_path_glob in (ANDROID_WORKFLOW_PATH_GLOB, GM45K_WORKFLOW_PATH_GLOB):
            assert required_path_glob in trigger_paths, (
                f"FAIL_CLOSED: gatilho `on.{trigger}.paths` de contracts-guard.yml não inclui "
                f"`{required_path_glob}`: {trigger_paths!r}"
            )
        uncovered_by_trigger = _uncovered_by_trigger_paths(all_required_suites, trigger_paths)
        assert not uncovered_by_trigger, (
            f"FAIL_CLOSED: suíte(s) Android/GM45K não coberta(s) por `on.{trigger}.paths` "
            f"em `contracts-guard.yml`: {uncovered_by_trigger}"
        )


def test_removing_android_or_gm45k_glob_leaves_real_suites_uncovered() -> None:
    """Teste negativo anti-vacuidade: remover glob Android/GM45K deixa suítes reais descobertas."""
    android_suites = _discover_suites_on_disk(ANDROID_TEST_GLOB)
    gm45k_suites = _discover_suites_on_disk(GM45K_TEST_GLOB)
    workflow_text = CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8")
    patterns = _extract_contracts_guard_patterns(workflow_text)

    for glob_pattern, expected_suites in (
        (ANDROID_TEST_GLOB, android_suites),
        (GM45K_TEST_GLOB, gm45k_suites),
    ):
        patterns_without = tuple(p for p in patterns if p != glob_pattern)
        uncovered = sorted(
            set(expected_suites) - _select_suites_by_tests_dir_patterns(patterns_without)
        )
        assert uncovered, (
            f"FAIL_CLOSED: mutação negativa inválida — remover `{glob_pattern}` de "
            "contracts-guard.yml deveria deixar suítes reais descobertas."
        )

    for trigger in ("push", "pull_request"):
        trigger_paths = _extract_trigger_paths(workflow_text, trigger)
        for path_glob, expected_suites in (
            (ANDROID_WORKFLOW_PATH_GLOB, android_suites),
            (GM45K_WORKFLOW_PATH_GLOB, gm45k_suites),
        ):
            paths_without = tuple(p for p in trigger_paths if p != path_glob)
            uncovered = _uncovered_by_trigger_paths(expected_suites, paths_without)
            assert uncovered, (
                f"FAIL_CLOSED: mutação negativa inválida — remover `{path_glob}` de "
                f"`on.{trigger}.paths` deveria deixar suítes reais descobertas."
            )

    for hypothetical_suite in (
        "test_android17_future_guard_probe.py",
        "test_gm45k_future_guard_probe.py",
    ):
        assert any(fnmatch.fnmatch(hypothetical_suite, pat) for pat in patterns)
        for trigger in ("push", "pull_request"):
            trigger_paths = _extract_trigger_paths(workflow_text, trigger)
            assert any(fnmatch.fnmatch(f"tests/{hypothetical_suite}", pat) for pat in trigger_paths)
