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
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = REPO_ROOT / "tests"
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1.md")
BUNDLE_SCHEMA_REL_PATH = Path("docs/contracts/gm45k-readonly-inventory-bundle-v0.1.schema.json")
VALIDATOR_SCRIPT_REL_PATH = Path("scripts/verify_gm45k_readonly_inventory.py")
PHASE1_LOCK_CONTRACT_REL_PATH = Path("docs/contracts/android17-qpr2-lock-and-device-gate-v0.1.json")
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


def _make_valid_gm45k_readonly_bundle(*, full_closure: bool = False) -> dict[str, Any]:
    """Constrói payload sintético válido de coleta somente leitura GM45K para testes em tmp_path."""
    bundle: dict[str, Any] = {
        "schema_version": "gm45k.readonly-inventory-bundle.v0.1",
        "contract_id": "ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1",
        "collected_at_utc": "2026-12-30T12:00:00Z",
        "collection_mode": "READ_ONLY_ADB_FASTBOOT",
        "phase1_generic_contracts_lock": "DEVICE_TARGET_NOT_SELECTED",
        "device_identity": {
            "ro.product.model": "GM45K",
            "ro.product.device": "grizzly",
            "ro.boot.hardware.revision": "MP1.0",
            "ro.build.fingerprint": "google/grizzly/grizzly:17/BP1A.260305.001/12345678:user/release-keys",
            "ro.build.version.release": "17",
            "ro.build.version.sdk": "37",
        },
        "bootloader_state": {
            "unlocked": "no",
            "secure": "yes",
            "ro.boot.verifiedbootstate": "green",
            "current-slot": "a",
        },
        "kernel_evidence": {
            "uname_a": "Linux localhost 6.12.69-android16-6.12-g111122223333 #1 SMP PREEMPT aarch64",
            "proc_version": "Linux version 6.12.69-android16-6.12-g111122223333 (build-user@build-host)",
            "kmi_branch_observed": "android16-6.12" if full_closure else "INDICATED_NOT_RECONCILED",
            "kernel_commit": "a" * 40 if full_closure else None,
            "kernel_manifest_sha256": "1" * 64 if full_closure else None,
            "kmi_symbol_list_sha256": "2" * 64 if full_closure else None,
        },
        "commands_executed": [
            "adb devices -l",
            "adb shell getprop ro.product.model",
            "adb shell getprop ro.product.device",
            "adb shell getprop ro.boot.hardware.revision",
            "adb shell getprop ro.build.fingerprint",
            "adb shell getprop ro.boot.verifiedbootstate",
            "adb shell uname -a",
            "adb shell cat /proc/version",
            "fastboot getvar unlocked",
            "fastboot getvar secure",
        ],
        "digests_sha256": {
            "adb_getprop_summary.txt": "3" * 64,
            "proc_version.txt": "4" * 64,
            "fastboot_getvar.txt": "5" * 64,
        },
    }
    if full_closure:
        bundle["verification_evidence"] = {
            "dtb_dtbo_sha256": "6" * 64,
            "vendor_modules_inventory_sha256": "7" * 64,
            "avb_vbmeta_info_sha256": "8" * 64,
            "keymint_attestation_sha256": "9" * 64,
            "boot_control_state_sha256": "a" * 64,
        }
        bundle["regulatory_evidence"] = {
            "jurisdiction": "BR",
            "anatel_certificate_id": "ANATEL-GM45K-2026-0001",
            "anatel_certificate_sha256": "b" * 64,
        }
    return bundle


def _run_gm45k_validator_cli(
    bundle_path: Path,
    *,
    repo_root: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    """Executa scripts/verify_gm45k_readonly_inventory.py sob python3 -O em modo JSON."""
    cmd = [
        sys.executable,
        "-O",
        str(REPO_ROOT / VALIDATOR_SCRIPT_REL_PATH),
        str(bundle_path),
        "--schema",
        str(REPO_ROOT / BUNDLE_SCHEMA_REL_PATH),
        "--json",
    ]
    if repo_root is not None:
        cmd.extend(["--repo-root", str(repo_root)])
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def test_gm45k_readonly_inventory_schema_is_closed_draft_2020_12() -> None:
    """Valida que o JSON Schema Draft 2020-12 existe, é fechado e declara todos os blocos exigidos."""
    schema_path = REPO_ROOT / BUNDLE_SCHEMA_REL_PATH
    assert schema_path.is_file()
    schema = json.loads(schema_path.read_text(encoding="utf-8"))

    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["additionalProperties"] is False
    for required_field in (
        "device_identity",
        "bootloader_state",
        "kernel_evidence",
        "commands_executed",
        "digests_sha256",
        "phase1_generic_contracts_lock",
    ):
        assert required_field in schema["required"]
        assert required_field in schema["properties"]

    defs = schema["$defs"]
    for def_name, def_schema in defs.items():
        if def_schema.get("type") == "object":
            assert def_schema.get("additionalProperties") is False, (
                f"$defs.{def_name} deve manter additionalProperties: false"
            )

    assert defs["DeviceIdentity"]["properties"]["ro.product.model"]["const"] == "GM45K"
    assert defs["BootloaderState"]["properties"]["unlocked"]["const"] == "no"
    assert defs["BootloaderState"]["properties"]["secure"]["const"] == "yes"
    assert schema["properties"]["phase1_generic_contracts_lock"]["const"] == (
        "DEVICE_TARGET_NOT_SELECTED"
    )


def test_gm45k_readonly_validator_accepts_valid_gm_close_01_bundle_and_preserves_phase1_lock(
    tmp_path: Path,
) -> None:
    """Pacote somente leitura válido fecha GM-CLOSE-01, mantém GM-CLOSE-02..04 BLOCKED e preserva GM-I05."""
    phase1_before = (REPO_ROOT / PHASE1_LOCK_CONTRACT_REL_PATH).read_text(encoding="utf-8")

    bundle_path = tmp_path / "gm45k_close01_bundle.json"
    bundle_path.write_text(
        json.dumps(_make_valid_gm45k_readonly_bundle(full_closure=False), indent=2),
        encoding="utf-8",
    )

    proc = _run_gm45k_validator_cli(bundle_path, repo_root=REPO_ROOT)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = json.loads(proc.stdout)

    assert report["valid"] is True
    assert report["errors"] == []
    assert report["phase1_generic_contracts_lock"] == "DEVICE_TARGET_NOT_SELECTED"
    assert report["gm_close_status"]["GM-CLOSE-01"]["status"] == "SATISFIED"
    assert report["gm_close_status"]["GM-CLOSE-02"]["status"] == "BLOCKED"
    assert report["gm_close_status"]["GM-CLOSE-03"]["status"] == "BLOCKED"
    assert report["gm_close_status"]["GM-CLOSE-04"]["status"] == "BLOCKED"
    assert report["gm_close_05_lock"] == "NOT_AUTHORIZED"

    phase1_after = (REPO_ROOT / PHASE1_LOCK_CONTRACT_REL_PATH).read_text(encoding="utf-8")
    assert phase1_after == phase1_before
    assert "DEVICE_TARGET_NOT_SELECTED" in phase1_after


def test_gm45k_readonly_validator_computes_all_gm_close_01_to_04_deterministically(
    tmp_path: Path,
) -> None:
    """Pacote completo reconciliado satisfaz GM-CLOSE-01..04 deterministicamente sem alterar Fase 1."""
    bundle_path = tmp_path / "gm45k_full_bundle.json"
    bundle_path.write_text(
        json.dumps(_make_valid_gm45k_readonly_bundle(full_closure=True), indent=2),
        encoding="utf-8",
    )

    proc_first = _run_gm45k_validator_cli(bundle_path, repo_root=REPO_ROOT)
    proc_second = _run_gm45k_validator_cli(bundle_path, repo_root=REPO_ROOT)
    assert proc_first.returncode == 0, proc_first.stdout + proc_first.stderr
    assert proc_first.stdout == proc_second.stdout

    report = json.loads(proc_first.stdout)
    assert report["valid"] is True
    for criterion_id in ("GM-CLOSE-01", "GM-CLOSE-02", "GM-CLOSE-03", "GM-CLOSE-04"):
        assert report["gm_close_status"][criterion_id]["status"] == "SATISFIED"
        assert report["gm_close_status"][criterion_id]["missing_requirements"] == []
    assert report["phase1_generic_contracts_lock"] == "DEVICE_TARGET_NOT_SELECTED"


def test_gm45k_readonly_validator_rejects_mutative_commands_and_kmi_deduction(
    tmp_path: Path,
) -> None:
    """Teste guardrail consumidor: rejeita comandos mutativos, bootloader desbloqueado e dedução KMI (GM-I02/I03/I04)."""
    forbidden_commands = (
        "fastboot flashing unlock",
        "fastboot flash boot boot.img",
        "fastboot erase userdata",
        "fastboot set_active b",
        "fastboot --disable-verity flash vbmeta vbmeta.img",
        "fastboot --disable-verification flash vbmeta vbmeta.img",
        "adb shell uname -a; fastboot erase misc",
    )
    for idx, forbidden_cmd in enumerate(forbidden_commands):
        payload = _make_valid_gm45k_readonly_bundle(full_closure=False)
        payload["commands_executed"].append(forbidden_cmd)
        bundle_path = tmp_path / f"forbidden_cmd_{idx}.json"
        bundle_path.write_text(json.dumps(payload), encoding="utf-8")

        proc = _run_gm45k_validator_cli(bundle_path, repo_root=REPO_ROOT)
        assert proc.returncode == 1, f"esperada rejeição fail-closed para {forbidden_cmd!r}"
        report = json.loads(proc.stdout)
        assert report["valid"] is False
        assert any("GM-I03/GM-I04" in err or "GM-I04" in err for err in report["errors"])
        assert all(
            report["gm_close_status"][f"GM-CLOSE-0{i}"]["status"] == "BLOCKED" for i in range(1, 5)
        )

    # Bootloader desbloqueado (unlocked != "no") deve ser rejeitado imediatamente
    unlocked_payload = _make_valid_gm45k_readonly_bundle(full_closure=False)
    unlocked_payload["bootloader_state"]["unlocked"] = "yes"
    unlocked_path = tmp_path / "unlocked_bootloader.json"
    unlocked_path.write_text(json.dumps(unlocked_payload), encoding="utf-8")

    proc_unlocked = _run_gm45k_validator_cli(unlocked_path, repo_root=REPO_ROOT)
    assert proc_unlocked.returncode == 1
    report_unlocked = json.loads(proc_unlocked.stdout)
    assert report_unlocked["valid"] is False
    assert any("unlocked" in err for err in report_unlocked["errors"])

    # Dedução proibida de KMI_BRANCH=android17-6.12 a partir de 6.12.69 sem manifesto/símbolos (GM-I02)
    kmi_deduced_payload = _make_valid_gm45k_readonly_bundle(full_closure=False)
    kmi_deduced_payload["kernel_evidence"]["proc_version"] = (
        "Linux version 6.12.69-g111122223333 (build-user@build-host)"
    )
    kmi_deduced_payload["kernel_evidence"]["kmi_branch_observed"] = "android17-6.12"
    kmi_deduced_path = tmp_path / "kmi_deduced_without_manifest.json"
    kmi_deduced_path.write_text(json.dumps(kmi_deduced_payload), encoding="utf-8")

    proc_kmi = _run_gm45k_validator_cli(kmi_deduced_path, repo_root=REPO_ROOT)
    assert proc_kmi.returncode == 1
    report_kmi = json.loads(proc_kmi.stdout)
    assert report_kmi["valid"] is False
    assert any("GM-I02" in err and "android17-6.12" in err for err in report_kmi["errors"])

    # Contradição direta: proc_version indica android16-6.12 mas tenta promover android17-6.12 (mesmo com hashes)
    kmi_contradiction_payload = _make_valid_gm45k_readonly_bundle(full_closure=True)
    kmi_contradiction_payload["kernel_evidence"]["kmi_branch_observed"] = "android17-6.12"
    kmi_contradiction_path = tmp_path / "kmi_contradiction_android16.json"
    kmi_contradiction_path.write_text(json.dumps(kmi_contradiction_payload), encoding="utf-8")

    proc_contradiction = _run_gm45k_validator_cli(kmi_contradiction_path, repo_root=REPO_ROOT)
    assert proc_contradiction.returncode == 1
    report_contradiction = json.loads(proc_contradiction.stdout)
    assert report_contradiction["valid"] is False
    assert any(
        "GM-I02" in err and "android16-6.12" in err for err in report_contradiction["errors"]
    )


def test_gm45k_readonly_validator_rejects_schema_tampering_and_phase1_lock_drift(
    tmp_path: Path,
) -> None:
    """Rejeita propriedades extras, digests placeholder, modelo divergente e drift em GM-I05."""
    base = _make_valid_gm45k_readonly_bundle(full_closure=False)

    # Propriedade extra (additionalProperties: false)
    extra_prop = copy.deepcopy(base)
    extra_prop["unexpected_field"] = "forbidden"
    extra_path = tmp_path / "extra_prop.json"
    extra_path.write_text(json.dumps(extra_prop), encoding="utf-8")
    proc_extra = _run_gm45k_validator_cli(extra_path, repo_root=REPO_ROOT)
    assert proc_extra.returncode == 1
    assert any("additionalProperties" in err for err in json.loads(proc_extra.stdout)["errors"])

    # Digest SHA-256 placeholder (64 zeros)
    zero_digest = copy.deepcopy(base)
    zero_digest["digests_sha256"]["proc_version.txt"] = "0" * 64
    zero_path = tmp_path / "zero_digest.json"
    zero_path.write_text(json.dumps(zero_digest), encoding="utf-8")
    proc_zero = _run_gm45k_validator_cli(zero_path, repo_root=REPO_ROOT)
    assert proc_zero.returncode == 1
    assert any("placeholder" in err for err in json.loads(proc_zero.stdout)["errors"])

    # Modelo físico diferente de GM45K
    wrong_model = copy.deepcopy(base)
    wrong_model["device_identity"]["ro.product.model"] = "PIXEL_OTHER"
    wrong_model_path = tmp_path / "wrong_model.json"
    wrong_model_path.write_text(json.dumps(wrong_model), encoding="utf-8")
    proc_model = _run_gm45k_validator_cli(wrong_model_path, repo_root=REPO_ROOT)
    assert proc_model.returncode == 1
    assert any("ro.product.model" in err for err in json.loads(proc_model.stdout)["errors"])

    # Tentativa de alterar DEVICE_TARGET_NOT_SELECTED no pacote (GM-I05)
    lock_drift = copy.deepcopy(base)
    lock_drift["phase1_generic_contracts_lock"] = "GM45K_SELECTED"
    lock_drift_path = tmp_path / "lock_drift.json"
    lock_drift_path.write_text(json.dumps(lock_drift), encoding="utf-8")
    proc_lock = _run_gm45k_validator_cli(lock_drift_path, repo_root=REPO_ROOT)
    assert proc_lock.returncode == 1
    assert any("GM-I05" in err for err in json.loads(proc_lock.stdout)["errors"])


def test_gm45k_readonly_validator_rejects_duplicate_json_keys_and_non_ascii_control_commands(
    tmp_path: Path,
) -> None:
    """Teste consumidor fail-closed: rejeita chaves JSON duplicadas, NaN/Infinity/-Infinity, controle/não-ASCII e quebra de linha final."""
    base = _make_valid_gm45k_readonly_bundle(full_closure=False)

    # 1. Chaves JSON duplicadas (ex.: bootloader_state.unlocked duplicada) devem falhar fechado
    raw_valid = json.dumps(base)
    raw_dup_key = raw_valid.replace(
        '"unlocked": "no"',
        '"unlocked": "yes", "unlocked": "no"',
        1,
    )
    assert raw_dup_key != raw_valid
    dup_key_path = tmp_path / "duplicate_json_keys.json"
    dup_key_path.write_text(raw_dup_key, encoding="utf-8")

    proc_dup = _run_gm45k_validator_cli(dup_key_path, repo_root=REPO_ROOT)
    assert proc_dup.returncode == 1, proc_dup.stdout + proc_dup.stderr
    report_dup = json.loads(proc_dup.stdout)
    assert report_dup["valid"] is False
    assert any("duplicada" in err for err in report_dup["errors"])
    assert all(
        report_dup["gm_close_status"][f"GM-CLOSE-0{i}"]["status"] == "BLOCKED" for i in range(1, 5)
    )

    # 2. Constantes numéricas não finitas (NaN / Infinity / -Infinity) devem falhar fechado
    for idx, non_finite_token in enumerate(("NaN", "Infinity", "-Infinity")):
        raw_non_finite = raw_valid.replace('"37"', non_finite_token, 1)
        assert raw_non_finite != raw_valid
        nf_path = tmp_path / f"non_finite_{idx}.json"
        nf_path.write_text(raw_non_finite, encoding="utf-8")

        proc_nf = _run_gm45k_validator_cli(nf_path, repo_root=REPO_ROOT)
        assert proc_nf.returncode == 1, (
            f"esperada rejeição fail-closed para constante JSON {non_finite_token}"
        )
        report_nf = json.loads(proc_nf.stdout)
        assert report_nf["valid"] is False
        assert any("não finita" in err for err in report_nf["errors"])
        assert all(
            report_nf["gm_close_status"][f"GM-CLOSE-0{i}"]["status"] == "BLOCKED"
            for i in range(1, 5)
        )

    # 3. Caracteres de controle (VTAB/FF/TAB/NUL/DEL) e Unicode não-ASCII (NBSP/U+2000/ZWSP) em commands_executed
    obfuscated_commands = (
        "adb\u00a0devices -l",  # NBSP (U+00A0)
        "adb\x0bshell uname -a",  # VTAB (0x0B)
        "adb\x0cshell uname -a",  # FF (0x0C)
        "adb\u2000shell uname -a",  # EN QUAD (U+2000)
        "adb\tshell uname -a",  # TAB (0x09)
        "adb\x00shell uname -a",  # NUL (0x00)
        "adb\x7fshell uname -a",  # DEL (0x7F)
        "adb shell uname -a\u200b",  # ZERO WIDTH SPACE (U+200B)
    )
    for idx, bad_cmd in enumerate(obfuscated_commands):
        bad_payload = copy.deepcopy(base)
        bad_payload["commands_executed"].append(bad_cmd)
        bad_path = tmp_path / f"control_or_non_ascii_cmd_{idx}.json"
        bad_path.write_text(json.dumps(bad_payload, ensure_ascii=False), encoding="utf-8")

        proc_bad = _run_gm45k_validator_cli(bad_path, repo_root=REPO_ROOT)
        assert proc_bad.returncode == 1, f"esperada rejeição fail-closed para comando {bad_cmd!r}"
        report_bad = json.loads(proc_bad.stdout)
        assert report_bad["valid"] is False
        assert any(
            "GM-I04" in err and "controle ou Unicode não-ASCII" in err
            for err in report_bad["errors"]
        )
        assert all(
            report_bad["gm_close_status"][f"GM-CLOSE-0{i}"]["status"] == "BLOCKED"
            for i in range(1, 5)
        )

    # 4. Quebra de linha final em digest/commit bloqueada por âncora \A...\Z com re.ASCII
    trailing_nl_payload = copy.deepcopy(base)
    trailing_nl_payload["digests_sha256"]["proc_version.txt"] = ("4" * 64) + "\n"
    trailing_nl_path = tmp_path / "trailing_nl_digest.json"
    trailing_nl_path.write_text(json.dumps(trailing_nl_payload), encoding="utf-8")

    proc_nl = _run_gm45k_validator_cli(trailing_nl_path, repo_root=REPO_ROOT)
    assert proc_nl.returncode == 1, proc_nl.stdout + proc_nl.stderr
    assert json.loads(proc_nl.stdout)["valid"] is False


def test_gm45k_readonly_validator_rejects_trailing_newlines_in_physical_fields(
    tmp_path: Path,
) -> None:
    """Teste consumidor fail-closed: rejeita \\n e \\r finais em ro.product.device, uname_a e demais campos físicos."""
    base = _make_valid_gm45k_readonly_bundle(full_closure=False)
    physical_fields: tuple[tuple[str, str], ...] = (
        ("device_identity", "ro.product.device"),
        ("device_identity", "ro.boot.hardware.revision"),
        ("device_identity", "ro.build.fingerprint"),
        ("device_identity", "ro.build.version.release"),
        ("device_identity", "ro.build.version.sdk"),
        ("kernel_evidence", "uname_a"),
        ("kernel_evidence", "proc_version"),
        ("kernel_evidence", "kmi_branch_observed"),
    )

    for section_name, field_name in physical_fields:
        for suffix_label, suffix in (("lf", "\n"), ("cr", "\r")):
            mutated = copy.deepcopy(base)
            mutated[section_name][field_name] = f"{mutated[section_name][field_name]}{suffix}"
            bundle_path = tmp_path / f"gm45k_{section_name}_{field_name}_{suffix_label}.json"
            bundle_path.write_text(json.dumps(mutated), encoding="utf-8")

            proc = _run_gm45k_validator_cli(bundle_path, repo_root=REPO_ROOT)
            assert proc.returncode == 1, (
                f"FAIL_CLOSED: {section_name}.{field_name} com {suffix!r} final deveria ser rejeitado "
                f"(rc={proc.returncode}): stdout={proc.stdout!r} stderr={proc.stderr!r}"
            )
            report = json.loads(proc.stdout)
            assert report["valid"] is False
            assert any(
                f"{section_name}.{field_name}" in err and "quebras de linha" in err
                for err in report["errors"]
            ), f"erro esperado ausente para {section_name}.{field_name}: {report['errors']!r}"
            assert all(
                report["gm_close_status"][f"GM-CLOSE-0{i}"]["status"] == "BLOCKED"
                for i in range(1, 5)
            )


def test_gm45k_rejects_nul_and_c0_control_bytes(tmp_path: Path) -> None:
    """Teste consumidor fail-closed (compatível com python3 -O): rejeita \\x00, \\x1b, \\t e \\x7f nos 8 campos físicos."""
    base = _make_valid_gm45k_readonly_bundle(full_closure=False)
    physical_fields: tuple[tuple[str, str], ...] = (
        ("device_identity", "ro.product.device"),
        ("device_identity", "ro.boot.hardware.revision"),
        ("device_identity", "ro.build.fingerprint"),
        ("device_identity", "ro.build.version.release"),
        ("device_identity", "ro.build.version.sdk"),
        ("kernel_evidence", "uname_a"),
        ("kernel_evidence", "proc_version"),
        ("kernel_evidence", "kmi_branch_observed"),
    )

    for section_name, field_name in physical_fields:
        for suffix_label, suffix in (
            ("nul", "\x00"),
            ("esc", "\x1b"),
            ("tab", "\t"),
            ("del", "\x7f"),
        ):
            mutated = copy.deepcopy(base)
            mutated[section_name][field_name] = f"{mutated[section_name][field_name]}{suffix}"
            bundle_path = tmp_path / f"gm45k_c0_{section_name}_{field_name}_{suffix_label}.json"
            bundle_path.write_text(json.dumps(mutated), encoding="utf-8")

            proc = _run_gm45k_validator_cli(bundle_path, repo_root=REPO_ROOT)
            if proc.returncode != 1:
                raise AssertionError(
                    f"FAIL_CLOSED: {section_name}.{field_name} com {suffix!r} deveria ser rejeitado "
                    f"(rc={proc.returncode}): stdout={proc.stdout!r} stderr={proc.stderr!r}"
                )
            report = json.loads(proc.stdout)
            if report.get("valid") is not False:
                raise AssertionError(
                    f"FAIL_CLOSED: {section_name}.{field_name} com {suffix!r} deveria emitir valid=False: {report!r}"
                )
            if not any(
                f"{section_name}.{field_name}" in err and "controle C0" in err
                for err in report.get("errors", [])
            ):
                raise AssertionError(
                    f"erro de controle C0 esperado ausente para {section_name}.{field_name}: "
                    f"{report.get('errors')!r}"
                )
            if not all(
                report["gm_close_status"][f"GM-CLOSE-0{i}"]["status"] == "BLOCKED"
                for i in range(1, 5)
            ):
                raise AssertionError(
                    f"todos os GM-CLOSE-01..04 devem ficar BLOCKED para {section_name}.{field_name}: "
                    f"{report['gm_close_status']!r}"
                )

    # Verifica que --self-test --json sob python3 -O inclui e aprova o vetor negativo C0
    self_test_proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(REPO_ROOT / VALIDATOR_SCRIPT_REL_PATH),
            "--self-test",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if self_test_proc.returncode != 0:
        raise AssertionError(self_test_proc.stdout + self_test_proc.stderr)
    self_test_report = json.loads(self_test_proc.stdout)
    if self_test_report.get("passed") is not True:
        raise AssertionError(f"FAIL_CLOSED: --self-test deveria passar: {self_test_report!r}")
    checks_by_name = {entry["name"]: entry for entry in self_test_report.get("checks", [])}
    c0_vector = "reject_c0_control_chars_in_device_and_kernel_fields"
    if c0_vector not in checks_by_name:
        raise AssertionError(f"vetor obrigatório ausente em --self-test: {c0_vector}")
    if checks_by_name[c0_vector].get("passed") is not True:
        raise AssertionError(
            f"vetor {c0_vector} falhou em --self-test: {checks_by_name[c0_vector]!r}"
        )


def test_gm45k_readonly_validator_cli_self_test_under_python_optimized(tmp_path: Path) -> None:
    """Executa `python3 -O scripts/verify_gm45k_readonly_inventory.py --self-test --json` via subprocess."""
    cmd = [
        sys.executable,
        "-O",
        str(REPO_ROOT / VALIDATOR_SCRIPT_REL_PATH),
        "--self-test",
        "--json",
    ]
    proc_first = subprocess.run(cmd, capture_output=True, text=True, check=False)
    proc_second = subprocess.run(cmd, capture_output=True, text=True, check=False)

    assert proc_first.returncode == 0, proc_first.stdout + proc_first.stderr
    assert proc_second.returncode == 0, proc_second.stdout + proc_second.stderr
    assert proc_first.stdout == proc_second.stdout

    report = json.loads(proc_first.stdout)
    assert report["mode"] == "self_test"
    assert report["passed"] is True
    assert report["errors"] == []
    assert report["schema_draft"] == EXPECTED_SCHEMA_DRAFT
    assert report["phase1_generic_contracts_lock"] == "DEVICE_TARGET_NOT_SELECTED"

    checks_by_name = {entry["name"]: entry for entry in report["checks"]}
    expected_vectors = (
        "schema_draft_2020_12",
        "valid_readonly_bundle",
        "reject_forbidden_fastboot_flashing_unlock",
        "reject_forbidden_fastboot_flash",
        "reject_undue_kmi_android17_deduction_gm_i02",
        "reject_duplicate_json_key_and_non_finite_constant",
        "reject_control_and_non_ascii_whitespace_commands",
        "reject_trailing_newline_in_device_and_kernel_fields",
    )
    for vector_name in expected_vectors:
        assert vector_name in checks_by_name, (
            f"vetor obrigatório ausente em --self-test: {vector_name}"
        )
        assert checks_by_name[vector_name]["passed"] is True, (
            f"vetor {vector_name} falhou em --self-test: {checks_by_name[vector_name]!r}"
        )

    # Negativo fail-closed: --self-test contra schema ausente deve retornar código 1
    missing_schema = tmp_path / "missing-schema.json"
    proc_missing = subprocess.run(
        [*cmd, "--schema", str(missing_schema)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_missing.returncode == 1
    missing_report = json.loads(proc_missing.stdout)
    assert missing_report["passed"] is False
    assert missing_report["errors"]

    # Negativo CLI: invocar sem bundle e sem --self-test deve falhar fechado
    proc_no_args = subprocess.run(
        [sys.executable, "-O", str(REPO_ROOT / VALIDATOR_SCRIPT_REL_PATH)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_no_args.returncode != 0


EXPECTED_SCHEMA_DRAFT = "https://json-schema.org/draft/2020-12/schema"
SHA256_LITERAL_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")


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
    schema_path = repo_root / BUNDLE_SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema JSON ausente: {BUNDLE_SCHEMA_REL_PATH.as_posix()}")

    raw_text = schema_path.read_text(encoding="utf-8")
    if not raw_text.strip():
        raise ValueError(f"FAIL_CLOSED: schema JSON vazio: {BUNDLE_SCHEMA_REL_PATH.as_posix()}")

    if SHA256_LITERAL_RE.search(raw_text):
        raise ValueError(
            "FAIL_CLOSED: hash SHA-256 literal/fabricado detectado no arquivo de schema"
        )

    try:
        schema = json.loads(raw_text, object_pairs_hook=_strict_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"FAIL_CLOSED: JSON inválido em {BUNDLE_SCHEMA_REL_PATH.as_posix()}: {exc}"
        ) from exc

    if not isinstance(schema, dict):
        raise ValueError("FAIL_CLOSED: raiz do schema deve ser objeto JSON")

    errors: list[str] = []
    if schema.get("$schema") != EXPECTED_SCHEMA_DRAFT:
        errors.append(f"$schema inválido: esperado {EXPECTED_SCHEMA_DRAFT!r}")

    unclosed = _collect_unclosed_object_paths(schema)
    if unclosed:
        errors.append(f"objetos sem additionalProperties=false: {', '.join(unclosed)}")

    if errors:
        raise ValueError("FAIL_CLOSED: schema GM45K inválido:\n- " + "\n- ".join(errors))

    Draft202012Validator.check_schema(schema)
    return schema


def test_gm45k_readonly_inventory_schema_fail_closed() -> None:
    """Valida o meta-schema Draft 2020-12 fechado e aceita payloads válidos de GM-CLOSE-01..04."""
    schema = validate_gm45k_readonly_inventory_schema(REPO_ROOT)
    validator = Draft202012Validator(schema)

    for full_closure in (False, True):
        payload = _make_valid_gm45k_readonly_bundle(full_closure=full_closure)
        errors = list(validator.iter_errors(payload))
        assert not errors, (
            f"payload válido (full_closure={full_closure}) falhou no schema: "
            + "; ".join(err.message for err in errors)
        )


def test_gm45k_readonly_inventory_schema_fails_closed_when_removed(tmp_path: Path) -> None:
    """A ausência do schema deve falhar fechado imediatamente."""
    with pytest.raises(ValueError, match="schema JSON ausente"):
        validate_gm45k_readonly_inventory_schema(tmp_path)


def test_gm45k_readonly_inventory_schema_fails_closed_when_object_unclosed(
    tmp_path: Path,
) -> None:
    """Qualquer objeto com additionalProperties diferente de false deve falhar fechado."""
    schema = json.loads((REPO_ROOT / BUNDLE_SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    schema["$defs"]["BootloaderState"]["additionalProperties"] = True

    schema_copy = tmp_path / BUNDLE_SCHEMA_REL_PATH
    schema_copy.parent.mkdir(parents=True, exist_ok=True)
    schema_copy.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="additionalProperties=false"):
        validate_gm45k_readonly_inventory_schema(tmp_path)


@pytest.mark.parametrize(
    ("full_closure", "mutation"),
    [
        (False, "extra_root_property"),
        (False, "extra_device_identity_property"),
        (False, "extra_bootloader_property"),
        (False, "extra_kernel_evidence_property"),
        (True, "extra_verification_property"),
        (True, "extra_regulatory_property"),
        (False, "wrong_schema_version"),
        (False, "wrong_contract_id"),
        (False, "invalid_utc_timestamp"),
        (False, "wrong_collection_mode"),
        (False, "phase1_lock_drift"),
        (False, "wrong_model"),
        (False, "bootloader_unlocked"),
        (False, "bootloader_insecure"),
        (False, "invalid_verified_boot_state"),
        (False, "invalid_current_slot"),
        (False, "invalid_slot_suffix"),
        (False, "empty_commands_executed"),
        (False, "empty_digests_sha256"),
        (True, "invalid_kernel_commit"),
        (True, "invalid_manifest_sha256"),
        (True, "wrong_regulatory_jurisdiction"),
    ],
)
def test_gm45k_readonly_inventory_schema_rejects_invalid_payloads(
    full_closure: bool,
    mutation: str,
) -> None:
    """Payloads inválidos ou violadores de fechamento estrutural devem ser rejeitados pelo schema."""
    schema = validate_gm45k_readonly_inventory_schema(REPO_ROOT)
    validator = Draft202012Validator(schema)
    payload = _make_valid_gm45k_readonly_bundle(full_closure=full_closure)

    if mutation == "extra_root_property":
        payload["unexpected_root_field"] = "forbidden"
    elif mutation == "extra_device_identity_property":
        payload["device_identity"]["unexpected"] = "forbidden"
    elif mutation == "extra_bootloader_property":
        payload["bootloader_state"]["unexpected"] = "forbidden"
    elif mutation == "extra_kernel_evidence_property":
        payload["kernel_evidence"]["unexpected"] = "forbidden"
    elif mutation == "extra_verification_property":
        payload["verification_evidence"]["unexpected"] = "forbidden"
    elif mutation == "extra_regulatory_property":
        payload["regulatory_evidence"]["unexpected"] = "forbidden"
    elif mutation == "wrong_schema_version":
        payload["schema_version"] = "gm45k.readonly-inventory-bundle.v9.9"
    elif mutation == "wrong_contract_id":
        payload["contract_id"] = "UNKNOWN-CONTRACT"
    elif mutation == "invalid_utc_timestamp":
        payload["collected_at_utc"] = "2026-12-30 12:00:00"
    elif mutation == "wrong_collection_mode":
        payload["collection_mode"] = "READ_WRITE_FLASH"
    elif mutation == "phase1_lock_drift":
        payload["phase1_generic_contracts_lock"] = "GM45K_SELECTED"
    elif mutation == "wrong_model":
        payload["device_identity"]["ro.product.model"] = "PIXEL_OTHER"
    elif mutation == "bootloader_unlocked":
        payload["bootloader_state"]["unlocked"] = "yes"
    elif mutation == "bootloader_insecure":
        payload["bootloader_state"]["secure"] = "no"
    elif mutation == "invalid_verified_boot_state":
        payload["bootloader_state"]["ro.boot.verifiedbootstate"] = "purple"
    elif mutation == "invalid_current_slot":
        payload["bootloader_state"]["current-slot"] = "c"
    elif mutation == "invalid_slot_suffix":
        payload["device_identity"]["ro.boot.slot_suffix"] = "_c"
    elif mutation == "empty_commands_executed":
        payload["commands_executed"] = []
    elif mutation == "empty_digests_sha256":
        payload["digests_sha256"] = {}
    elif mutation == "invalid_kernel_commit":
        payload["kernel_evidence"]["kernel_commit"] = "not-a-sha1"
    elif mutation == "invalid_manifest_sha256":
        payload["kernel_evidence"]["kernel_manifest_sha256"] = "not-a-sha256"
    elif mutation == "wrong_regulatory_jurisdiction":
        payload["regulatory_evidence"]["jurisdiction"] = "US"
    else:
        raise AssertionError(f"mutação não mapeada: {mutation}")

    errors = list(validator.iter_errors(payload))
    assert errors, f"payload inválido ({mutation}) foi aceito indevidamente pelo schema"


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


@pytest.mark.parametrize("suffix", ["\n", "\r"])
def test_gm45k_readonly_inventory_schema_direct_validator_rejects_trailing_newlines(
    suffix: str,
) -> None:
    """Teste consumidor direto Draft202012Validator: rejeita trailing \\n/\\r em UtcTimestamp, GitCommitSha40 e Sha256Hex."""
    schema = validate_gm45k_readonly_inventory_schema(REPO_ROOT)
    validator = Draft202012Validator(schema)

    base = _make_valid_gm45k_readonly_bundle(full_closure=True)
    base_errors = list(validator.iter_errors(base))
    if base_errors:
        raise AssertionError(f"Payload canônico válido falhou no schema GM45K: {base_errors!r}")

    cases: list[tuple[str, dict[str, Any]]] = []

    bad_utc = copy.deepcopy(base)
    bad_utc["collected_at_utc"] += suffix
    cases.append(("collected_at_utc", bad_utc))

    bad_commit = copy.deepcopy(base)
    bad_commit["kernel_evidence"]["kernel_commit"] += suffix
    cases.append(("kernel_evidence.kernel_commit", bad_commit))

    bad_manifest_sha = copy.deepcopy(base)
    bad_manifest_sha["kernel_evidence"]["kernel_manifest_sha256"] += suffix
    cases.append(("kernel_evidence.kernel_manifest_sha256", bad_manifest_sha))

    bad_digest_map = copy.deepcopy(base)
    bad_digest_map["digests_sha256"]["proc_version.txt"] += suffix
    cases.append(("digests_sha256[proc_version.txt]", bad_digest_map))

    for field_path, mutated in cases:
        if not list(validator.iter_errors(mutated)):
            raise AssertionError(
                f"FAIL_CLOSED: Draft202012Validator aceitou {field_path} com sufixo {suffix!r}"
            )


@pytest.mark.parametrize(
    ("vector_name", "raw_payload", "expected_code_fragment"),
    [
        ("nfc_key_collision", r'{"caf\u00e9": 1, "cafe\u0301": 2}', "JSON_NFC_KEY_COLLISION"),
        ("ieee754_overflow", '{"metric": 1e309}', "JSON_NON_FINITE"),
        ("utf8_surrogate", r'{"field": "\ud800"}', "JSON_UTF8_SURROGATE"),
    ],
)
def test_gm45k_cli_rejects_f01_nfc_overflow_surrogate(
    tmp_path: Path,
    vector_name: str,
    raw_payload: str,
    expected_code_fragment: str,
) -> None:
    """Teste consumidor fail-closed F0.1: rejeita colisão NFC, overflow 1e309 e surrogate \\ud800."""
    bundle_path = tmp_path / f"f01_{vector_name}.json"
    bundle_path.write_text(raw_payload, encoding="utf-8")

    proc = _run_gm45k_validator_cli(bundle_path, repo_root=REPO_ROOT)
    assert proc.returncode == 1, (
        f"FAIL_CLOSED: vetor F0.1 `{vector_name}` deveria retornar exit 1: "
        f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )
    report = json.loads(proc.stdout)
    assert report["valid"] is False
    assert any(expected_code_fragment in err for err in report["errors"]), (
        f"erro F0.1 esperado ({expected_code_fragment}) ausente para `{vector_name}`: "
        f"{report['errors']!r}"
    )
    assert all(
        report["gm_close_status"][f"GM-CLOSE-0{idx}"]["status"] == "BLOCKED" for idx in range(1, 5)
    )

    self_test_proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(REPO_ROOT / VALIDATOR_SCRIPT_REL_PATH),
            "--self-test",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert self_test_proc.returncode == 0, self_test_proc.stdout + self_test_proc.stderr
    self_test_report = json.loads(self_test_proc.stdout)
    assert self_test_report["passed"] is True
    checks_by_name = {item["name"]: item for item in self_test_report["checks"]}
    for expected_check in (
        "reject_f01_nfc_key_collision",
        "reject_f01_ieee754_overflow",
        "reject_f01_utf8_surrogate",
    ):
        assert checks_by_name[expected_check]["passed"] is True
