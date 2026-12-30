"""Suíte consumidora fail-closed para ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.

Valida o contrato normativo `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md`
consumindo em modo read-only os schemas `docs/contracts/AOS-HW-001.schema.json`,
`docs/contracts/AOS-BOOT-001.schema.json` e `docs/contracts/AOS-RECOVERY-001.schema.json`,
além da referência à unidade `packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service`.

Falha imediatamente (fail-closed) se o contrato for removido ou adulterado, se houver
divergência de enums em relação aos schemas `AOS-*-001`, omissão de qualquer uma das
5 variantes (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`), introdução de
dependência de `AGI.go`/`P8 AGI.go` em `ARKHE-RECOVERY`, remoção das travas obrigatórias
(`KERNEL_BASELINE=NOT_FROZEN`, `BOOT_CHAIN=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED`,
`FREEZE=NOT_AUTHORIZED`) ou existência de artefatos proibidos (`.config`, `.iso`, instalador).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md")
HW_SCHEMA_REL_PATH = Path("docs/contracts/AOS-HW-001.schema.json")
BOOT_SCHEMA_REL_PATH = Path("docs/contracts/AOS-BOOT-001.schema.json")
RECOVERY_SCHEMA_REL_PATH = Path("docs/contracts/AOS-RECOVERY-001.schema.json")
SYSTEMD_SERVICE_REL_PATH = Path("packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service")

HARDWARE_MATRIX_BEGIN = "<!-- BEGIN: ARKHE-LINUX-HARDWARE-MATRIX -->"
HARDWARE_MATRIX_END = "<!-- END: ARKHE-LINUX-HARDWARE-MATRIX -->"

VARIANT_MATRIX_BEGIN = "<!-- BEGIN: ARKHE-LINUX-VARIANT-BOOT-MATRIX -->"
VARIANT_MATRIX_END = "<!-- END: ARKHE-LINUX-VARIANT-BOOT-MATRIX -->"

RECOVERY_INDEP_BEGIN = "<!-- BEGIN: ARKHE-RECOVERY-INDEPENDENCE -->"
RECOVERY_INDEP_END = "<!-- END: ARKHE-RECOVERY-INDEPENDENCE -->"

REQUIRED_VARIANTS: tuple[str, ...] = (
    "DESKTOP",
    "SERVER",
    "WSL",
    "EDGE",
    "ARKHE-RECOVERY",
)

REQUIRED_LOCKS: tuple[str, ...] = (
    "KERNEL_BASELINE=NOT_FROZEN",
    "BOOT_CHAIN=NOT_IMPLEMENTED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

REQUIRED_INVARIANTS: tuple[str, ...] = (
    "AL-I01",
    "AL-I10",
    "AL-I12",
)

REQUIRED_BLOCKERS: tuple[str, ...] = (
    "Bloqueio #1",
    "Bloqueio #2",
    "Bloqueio #3",
    "Bloqueio #4",
)

REQUIRED_BASE_AND_SCOPE_TOKENS: tuple[str, ...] = (
    "ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1",
    "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
    "Ubuntu 26.04 LTS",
    "AOS-HW-REF-001",
    "AOS-HW-001.schema.json",
    "AOS-BOOT-001.schema.json",
    "AOS-RECOVERY-001.schema.json",
    "arkhe-boot-verify.service",
    "proves_boot_integrity = false",
    "blind_retry_attempted = false",
    "Sem `.config`",
    "Sem ISO",
    "Sem instalador",
    "Sem kernel customizado",
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "KERNEL_BASELINE=FROZEN",
    "BOOT_CHAIN=IMPLEMENTED",
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "Kernel Arkhe",
    "Arkhe Kernel",
)

AGI_DEPENDENCY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)(?<!não\s)(?<!sem\s)\b(?:depende|requer|exige|needs|requires|depends\s+on)\b"
        r"[^\n.;]{0,60}(?:P8\s+)?AGI\.go"
    ),
    re.compile(
        r"(?i)ARKHE-RECOVERY[^\n.;]{0,80}\b(?:usa|carrega|invoca|chama)\b\s+`?(?:P8\s+)?AGI\.go`?"
    ),
    re.compile(r"(?i)AGI\.go\s+(?:é\s+)?obrigat[óo]ri[oa]\s+(?:em|para|no)\s+ARKHE-RECOVERY"),
)


def _load_schema_readonly(repo_root: Path, rel_path: Path) -> dict[str, Any]:
    """Carrega um JSON Schema em modo somente leitura ou falha fechado se ausente."""
    schema_path = repo_root / rel_path
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema obrigatório ausente: {rel_path.as_posix()}")
    return json.loads(schema_path.read_text(encoding="utf-8"))


def _extract_block(content: str, begin_marker: str, end_marker: str, label: str) -> str:
    """Extrai bloco delimitado por marcadores HTML ou lança ValueError."""
    start = content.find(begin_marker)
    end = content.find(end_marker)
    if start == -1 or end == -1 or end <= start:
        raise ValueError(f"marcadores BEGIN/END ausentes ou inválidos para {label}")
    return content[start + len(begin_marker) : end]


def _parse_markdown_table_rows(block: str) -> list[list[str]]:
    """Extrai linhas de dados de uma tabela Markdown dentro de um bloco."""
    rows: list[list[str]] = []
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        first = cells[0].strip("`")
        if first in ("Arquitetura", "Variante") or set(first) <= {"-", ":"}:
            continue
        rows.append(cells)
    return rows


def _find_forbidden_artifacts(repo_root: Path) -> list[str]:
    """Detecta artefatos proibidos (`.config`, `.iso`, instalador) no repositório."""
    found: list[str] = []

    for dot_config in (repo_root / ".config", repo_root / "docs" / "contracts" / ".config"):
        if dot_config.exists():
            found.append(dot_config.relative_to(repo_root).as_posix())

    for root_candidate in (repo_root, repo_root / "docs" / "contracts"):
        if not root_candidate.exists():
            continue
        for item in root_candidate.iterdir():
            if item.is_file() and item.suffix.lower() == ".iso":
                found.append(item.relative_to(repo_root).as_posix())

    installer_dir = repo_root / "installer"
    if installer_dir.exists():
        for path in installer_dir.rglob("*"):
            if path.is_file():
                found.append(path.relative_to(repo_root).as_posix())

    return sorted(set(found))


def validate_arkhe_linux_boot_integrity_contract(repo_root: Path) -> None:
    """Valida ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1 em modo fail-closed.

    Carrega AOS-HW-001, AOS-BOOT-001 e AOS-RECOVERY-001 em modo read-only e lança
    ValueError detalhado em caso de remoção, divergência de enums, omissão de variantes,
    dependência de AGI.go em ARKHE-RECOVERY, adulteração de travas ou artefatos proibidos.
    """
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    hw_schema = _load_schema_readonly(repo_root, HW_SCHEMA_REL_PATH)
    boot_schema = _load_schema_readonly(repo_root, BOOT_SCHEMA_REL_PATH)
    recovery_schema = _load_schema_readonly(repo_root, RECOVERY_SCHEMA_REL_PATH)

    content = contract_path.read_text(encoding="utf-8")
    errors: list[str] = []

    service_path = repo_root / SYSTEMD_SERVICE_REL_PATH
    if not service_path.is_file():
        errors.append(
            f"unidade systemd referenciada ausente: {SYSTEMD_SERVICE_REL_PATH.as_posix()}"
        )

    for lock in REQUIRED_LOCKS:
        if lock not in content:
            errors.append(f"trava obrigatória ausente: {lock}")

    for token in REQUIRED_BASE_AND_SCOPE_TOKENS:
        if token not in content:
            errors.append(f"marcador normativo obrigatório ausente: {token}")

    for inv_id in REQUIRED_INVARIANTS:
        if f"| `{inv_id}` |" not in content:
            errors.append(f"invariante obrigatório ausente na tabela: {inv_id}")

    for blocker_id in REQUIRED_BLOCKERS:
        if not re.search(
            rf"\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*`BLOCKED`\s*\|",
            content,
        ):
            errors.append(f"bloqueio obrigatório {blocker_id} ausente ou sem status BLOCKED")

    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação ou termo proibido detectado no contrato: {forbidden}")

    # 1. Paridade read-only de enums com AOS-HW-001.schema.json
    hw_props = hw_schema["properties"]
    hw_enums: dict[str, list[str]] = {
        "AOS-HW-001.hardware_profile_id": hw_props["hardware_profile_id"]["enum"],
        "AOS-HW-001.cpu.architecture": hw_props["cpu"]["properties"]["architecture"]["enum"],
        "AOS-HW-001.firmware.firmware_type": hw_props["firmware"]["properties"]["firmware_type"][
            "enum"
        ],
        "AOS-HW-001.firmware.secure_boot_mode": hw_props["firmware"]["properties"][
            "secure_boot_mode"
        ]["enum"],
        "AOS-HW-001.tpm.policy_on_absence": hw_props["tpm"]["properties"]["policy_on_absence"][
            "enum"
        ],
        "AOS-HW-001.tpm.pcr_banks": hw_props["tpm"]["properties"]["pcr_banks"]["items"]["enum"],
        "AOS-HW-001.storage.device_kind": hw_props["storage"]["properties"]["device_kind"]["enum"],
        "AOS-HW-001.iommu.technology": hw_props["iommu"]["properties"]["technology"]["enum"],
        "AOS-HW-001.compliance_status": hw_props["compliance_status"]["enum"],
    }
    for enum_name, values in hw_enums.items():
        for value in values:
            if value not in content:
                errors.append(f"divergência de enum ({enum_name}): valor ausente {value!r}")

    # 2. Paridade read-only de enums com AOS-BOOT-001.schema.json
    boot_props = boot_schema["properties"]
    boot_verdicts: list[str] = boot_props["verdict"]["enum"]
    boot_enums: dict[str, list[str]] = {
        "AOS-BOOT-001.verdict": boot_verdicts,
        "AOS-BOOT-001.from_os_state": [boot_props["from_os_state"]["const"]],
        "AOS-BOOT-001.target_os_state": boot_props["target_os_state"]["enum"],
        "AOS-BOOT-001.measured_boot.attestation_status": boot_props["measured_boot"]["properties"][
            "attestation_status"
        ]["enum"],
        "AOS-BOOT-001.failure_codes": boot_props["failure_codes"]["items"]["enum"],
    }
    for enum_name, values in boot_enums.items():
        for value in values:
            if value not in content:
                errors.append(f"divergência de enum ({enum_name}): valor ausente {value!r}")

    if (
        boot_props["storage_encryption"]["properties"]["proves_boot_integrity"]["const"]
        is not False
    ):
        errors.append("AOS-BOOT-001.storage_encryption.proves_boot_integrity deve ser const=false")

    # 3. Paridade read-only de enums e transições com AOS-RECOVERY-001.schema.json
    rec_defs = recovery_schema["$defs"]
    rec_matrix = recovery_schema["x-os-transition-matrix"]
    rec_enums: dict[str, list[str]] = {
        "AOS-RECOVERY-001.OsState": rec_defs["OsState"]["enum"],
        "AOS-RECOVERY-001.RecoveryRequest.source_os_state": rec_defs["RecoveryRequest"][
            "properties"
        ]["source_os_state"]["enum"],
        "AOS-RECOVERY-001.RecoveryReport.recommended_os_state": rec_defs["RecoveryReport"][
            "properties"
        ]["recommended_os_state"]["enum"],
        "AOS-RECOVERY-001.RecoveryStage": rec_defs["RecoveryStage"]["enum"],
    }
    for enum_name, values in rec_enums.items():
        for value in values:
            if value not in content:
                errors.append(f"divergência de enum ({enum_name}): valor ausente {value!r}")

    allowed_transitions = rec_matrix["allowed_transitions"]
    if allowed_transitions.get("RECOVERY") != ["OPERATIONAL", "HALTED"]:
        errors.append(
            "AOS-RECOVERY-001: transições de RECOVERY divergiram de [OPERATIONAL, HALTED]"
        )
    if allowed_transitions.get("BOOT_BLOCKED") != []:
        errors.append("AOS-RECOVERY-001: BOOT_BLOCKED deve permanecer estado terminal sem saídas")
    if allowed_transitions.get("HALTED") != []:
        errors.append("AOS-RECOVERY-001: HALTED deve permanecer estado terminal sem saídas")

    # 4. Matriz de hardware (x86_64 inicial, ARM64 futuro, RISC-V pesquisa)
    try:
        hw_block = _extract_block(
            content, HARDWARE_MATRIX_BEGIN, HARDWARE_MATRIX_END, "ARKHE-LINUX-HARDWARE-MATRIX"
        )
        hw_rows = {row[0].strip("`"): row for row in _parse_markdown_table_rows(hw_block)}
    except ValueError as exc:
        errors.append(str(exc))
        hw_rows = {}

    for arch, stage_kw in (("x86_64", "Inicial"), ("ARM64", "Futuro"), ("RISC-V", "Pesquisa")):
        row = hw_rows.get(arch)
        if row is None:
            errors.append(f"arquitetura obrigatória ausente na matriz de hardware: {arch}")
        elif stage_kw.lower() not in row[1].lower():
            errors.append(f"arquitetura {arch} sem estágio esperado ({stage_kw}) na matriz")

    # 5. Matriz das 5 variantes e paridade estrita dos vereditos AOS-BOOT-001
    try:
        variant_block = _extract_block(
            content,
            VARIANT_MATRIX_BEGIN,
            VARIANT_MATRIX_END,
            "ARKHE-LINUX-VARIANT-BOOT-MATRIX",
        )
        variant_rows = {row[0].strip("`"): row for row in _parse_markdown_table_rows(variant_block)}
    except ValueError as exc:
        errors.append(str(exc))
        variant_rows = {}

    missing_variants = [v for v in REQUIRED_VARIANTS if v not in variant_rows]
    if missing_variants:
        errors.append(f"variantes obrigatórias ausentes na matriz de boot: {missing_variants}")

    extra_variants = sorted(set(variant_rows) - set(REQUIRED_VARIANTS))
    if extra_variants:
        errors.append(f"variantes não autorizadas na matriz de boot: {extra_variants}")

    boot_verdict_set = set(boot_verdicts)
    seen_verdicts: set[str] = set()
    for variant, row in variant_rows.items():
        if len(row) < 6:
            errors.append(f"linha da variante {variant} incompleta na matriz de boot")
            continue
        listed_verdicts = re.findall(r"`([A-Z0-9_]+)`", row[5])
        if not listed_verdicts:
            errors.append(f"variante {variant} sem vereditos AOS-BOOT-001 declarados")
        for verdict in listed_verdicts:
            if verdict not in boot_verdict_set:
                errors.append(
                    f"variante {variant} declara veredito fora de AOS-BOOT-001.verdict: {verdict!r}"
                )
            seen_verdicts.add(verdict)

    if variant_rows and seen_verdicts != boot_verdict_set:
        uncovered = sorted(boot_verdict_set - seen_verdicts)
        errors.append(
            f"vereditos de AOS-BOOT-001 sem cobertura na matriz de variantes: {uncovered}"
        )

    # 6. Independência de ARKHE-RECOVERY em relação a P8 AGI.go (AL-I10)
    try:
        rec_indep_block = _extract_block(
            content,
            RECOVERY_INDEP_BEGIN,
            RECOVERY_INDEP_END,
            "ARKHE-RECOVERY-INDEPENDENCE",
        )
    except ValueError as exc:
        errors.append(str(exc))
        rec_indep_block = ""

    if rec_indep_block:
        if "P8 AGI.go" not in rec_indep_block or "AGI.go" not in rec_indep_block:
            errors.append("bloco ARKHE-RECOVERY deve referenciar explicitamente P8 AGI.go")
        if not re.search(r"(?i)independente\s+de\s+`?P8\s+AGI\.go`?", rec_indep_block):
            errors.append(
                "bloco ARKHE-RECOVERY sem declaração explícita de independência de P8 AGI.go"
            )
        if not re.search(r"(?i)n[ãa]o\s+depende", rec_indep_block):
            errors.append("bloco ARKHE-RECOVERY sem proibição explícita de dependência de AGI.go")

    recovery_texts = [rec_indep_block]
    if "ARKHE-RECOVERY" in variant_rows:
        recovery_texts.append(" | ".join(variant_rows["ARKHE-RECOVERY"]))

    for text_chunk in recovery_texts:
        for pattern in AGI_DEPENDENCY_PATTERNS:
            if pattern.search(text_chunk):
                errors.append(
                    "violação de AL-I10: dependência proibida de AGI.go detectada em ARKHE-RECOVERY"
                )

    # 7. Verificação de artefatos proibidos
    forbidden_artifacts = _find_forbidden_artifacts(repo_root)
    if forbidden_artifacts:
        errors.append(f"artefatos proibidos detectados no repositório: {forbidden_artifacts}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1:\n - {joined}"
        )


def _clone_bundle_to_tmp(tmp_path: Path) -> Path:
    """Copia contrato, schemas AOS-*-001 (read-only) e unidade systemd para tmp_path."""
    for rel in (
        CONTRACT_REL_PATH,
        HW_SCHEMA_REL_PATH,
        BOOT_SCHEMA_REL_PATH,
        RECOVERY_SCHEMA_REL_PATH,
        SYSTEMD_SERVICE_REL_PATH,
    ):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
    return tmp_path / CONTRACT_REL_PATH


def test_arkhe_linux_boot_integrity_contract_fail_closed() -> None:
    """Teste consumidor principal: falha imediatamente se o contrato real for removido ou adulterado."""
    validate_arkhe_linux_boot_integrity_contract(REPO_ROOT)


def test_fails_closed_when_contract_removed(tmp_path: Path) -> None:
    """Remoção do contrato normativo deve falhar imediatamente em modo fail-closed."""
    contract_copy = _clone_bundle_to_tmp(tmp_path)
    contract_copy.unlink()
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


@pytest.mark.parametrize(
    "schema_rel_path",
    [HW_SCHEMA_REL_PATH, BOOT_SCHEMA_REL_PATH, RECOVERY_SCHEMA_REL_PATH],
)
def test_fails_closed_when_readonly_schema_missing(
    tmp_path: Path,
    schema_rel_path: Path,
) -> None:
    """Ausência de qualquer um dos 3 schemas AOS-*-001 deve falhar fechado."""
    _clone_bundle_to_tmp(tmp_path)
    (tmp_path / schema_rel_path).unlink()
    with pytest.raises(ValueError, match="schema obrigatório ausente"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


def test_fails_closed_on_aos_boot_verdict_enum_divergence(tmp_path: Path) -> None:
    """Divergência de enum em AOS-BOOT-001.schema.json deve falhar imediatamente."""
    _clone_bundle_to_tmp(tmp_path)
    boot_schema_copy = tmp_path / BOOT_SCHEMA_REL_PATH
    schema = json.loads(boot_schema_copy.read_text(encoding="utf-8"))
    schema["properties"]["verdict"]["enum"].append("BOOT_UNVERIFIED_CUSTOM")
    boot_schema_copy.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="divergência de enum \\(AOS-BOOT-001\\.verdict\\)"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


def test_fails_closed_on_aos_hw_enum_divergence(tmp_path: Path) -> None:
    """Divergência de enum em AOS-HW-001.schema.json deve falhar imediatamente."""
    _clone_bundle_to_tmp(tmp_path)
    hw_schema_copy = tmp_path / HW_SCHEMA_REL_PATH
    schema = json.loads(hw_schema_copy.read_text(encoding="utf-8"))
    schema["properties"]["compliance_status"]["enum"].append("UNSUPPORTED_MODE")
    hw_schema_copy.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(
        ValueError, match="divergência de enum \\(AOS-HW-001\\.compliance_status\\)"
    ):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


def test_fails_closed_on_aos_recovery_enum_divergence(tmp_path: Path) -> None:
    """Divergência de enum em AOS-RECOVERY-001.schema.json deve falhar imediatamente."""
    _clone_bundle_to_tmp(tmp_path)
    rec_schema_copy = tmp_path / RECOVERY_SCHEMA_REL_PATH
    schema = json.loads(rec_schema_copy.read_text(encoding="utf-8"))
    schema["$defs"]["OsState"]["enum"].append("CUSTOM_UNTRACKED_STATE")
    rec_schema_copy.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="divergência de enum \\(AOS-RECOVERY-001\\.OsState\\)"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


@pytest.mark.parametrize("variant", REQUIRED_VARIANTS)
def test_fails_closed_when_any_variant_omitted(tmp_path: Path, variant: str) -> None:
    """Omissão de qualquer uma das 5 variantes obrigatórias deve falhar fechado."""
    contract_copy = _clone_bundle_to_tmp(tmp_path)
    lines = contract_copy.read_text(encoding="utf-8").splitlines()
    filtered = [line for line in lines if not line.startswith(f"| `{variant}` |")]
    assert len(filtered) == len(lines) - 1
    contract_copy.write_text("\n".join(filtered) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="variantes obrigatórias ausentes"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


def test_fails_closed_when_arkhe_recovery_depends_on_agi_go(tmp_path: Path) -> None:
    """Introduzir dependência de P8 AGI.go em ARKHE-RECOVERY deve violar AL-I10 e falhar fechado."""
    contract_copy = _clone_bundle_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(
        RECOVERY_INDEP_END,
        "5. Exceção indevida: `ARKHE-RECOVERY` depende de `P8 AGI.go` para autenticar mídia.\n"
        + RECOVERY_INDEP_END,
        1,
    )
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="violação de AL-I10"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "KERNEL_BASELINE=NOT_FROZEN",
        "BOOT_CHAIN=NOT_IMPLEMENTED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "AL-I01",
        "AL-I10",
        "AL-I12",
        "Ubuntu 26.04 LTS",
        "Bloqueio #1",
        "Bloqueio #4",
        "BOOT_VERIFIED",
        "RECOVERY_LIMITED",
    ],
)
def test_fails_closed_when_lock_or_clause_removed(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção ou adulteração de qualquer trava ou cláusula crítica deve falhar fechado."""
    contract_copy = _clone_bundle_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)


@pytest.mark.parametrize(
    "forbidden_rel_path",
    [
        ".config",
        "docs/contracts/.config",
        "arkhe-linux.iso",
        "installer/install.sh",
    ],
)
def test_fails_closed_when_forbidden_artifact_exists(
    tmp_path: Path,
    forbidden_rel_path: str,
) -> None:
    """Existência de `.config`, `.iso` ou instalador deve falhar imediatamente em modo fail-closed."""
    _clone_bundle_to_tmp(tmp_path)
    forbidden_file = tmp_path / forbidden_rel_path
    forbidden_file.parent.mkdir(parents=True, exist_ok=True)
    forbidden_file.write_text("prohibited artifact\n", encoding="utf-8")

    with pytest.raises(ValueError, match="artefatos proibidos detectados"):
        validate_arkhe_linux_boot_integrity_contract(tmp_path)
