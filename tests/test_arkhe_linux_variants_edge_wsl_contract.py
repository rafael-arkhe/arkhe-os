"""Suíte consumidora fail-closed para ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1.

Valida mecanicamente o contrato normativo
`docs/contracts/ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1.md` e falha
imediatamente em modo fail-closed (inclusive sob `python3 -O`) se o documento
estiver ausente, vazio ou adulterado — cobrindo:
- critério global `ACCEPT_VARIANT_PROFILE`, travas obrigatórias e proibição de
  alegações prematuras;
- variante `ARKHE-LINUX EDGE` exclusiva em `Yocto/OpenEmbedded`, imagem imutável
  `dm-verity`, `SELinux enforcing` (sem AppArmor), SBOM (`SPDX`/`CycloneDX`) e
  os 4 perfis IoT/Edge (`AL-EDGE-UC01..AL-EDGE-UC04`) sob `telemetria ≠ autoridade`;
- variante `ARKHE-LINUX WSL` (`Ubuntu 26.04 LTS`) estritamente separada da baseline
  fechada `Ubuntu 24.04.5 LTS` (`ARKHE-WIN11-WSL2-E1-001` / `NXocXGO8Ww4`),
  declaração explícita de que `WSL2` não é sandbox adversarial, `interop.enabled=false`,
  `automount.enabled=false` e proibição de reivindicar `BOOT_VERIFIED` bare-metal;
- paridade cruzada obrigatória com `ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md`
  (mitigando o risco de divergência entre a política A/B/recuperação e os requisitos
  de imagem imutável `EDGE` via `Yocto/OpenEmbedded`);
- paridade taxonômica F0 (zero `AL-I13+` e zero rótulos legados de `P7`/`P8`/`P9`);
- critérios `AL-EW-T001..AL-EW-T012` em `NOT_RUN` e bloqueios `AL-B06..AL-B10` em `BLOCKED`.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1.md")
UPDATE_RECOVERY_REL_PATH = Path("docs/contracts/ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md")
WIN11_CATALOG_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md")

READONLY_BOUND_CONTRACTS: tuple[Path, ...] = (
    Path("docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md"),
    UPDATE_RECOVERY_REL_PATH,
    Path("docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md"),
    Path("docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md"),
    WIN11_CATALOG_REL_PATH,
    Path("docs/contracts/AOS-RECOVERY-001.schema.json"),
)

GLOBAL_ACCEPT_VARIANT_CRITERION = (
    "ACCEPT_VARIANT_PROFILE = VariantBoundaryValid ∧ ImmutableOrHostBoundaryDeclared ∧ "
    "UpdateRecoveryAligned ∧ SupplyChainSbomValid ∧ TelemetryNotAuthorityEnforced ∧ "
    "NoBaselineContamination"
)

MANDATORY_EXECUTION_PATH = (
    "Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt"
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"AL-EW-I{i:02d}" for i in range(1, 6))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"AL-EW-TM-{i:02d}" for i in range(1, 7))
REQUIRED_EDGE_USE_CASE_IDS: tuple[str, ...] = tuple(f"AL-EDGE-UC{i:02d}" for i in range(1, 5))
REQUIRED_EDGE_USE_CASES: tuple[str, ...] = (
    "Wi-Fi home automation",
    "IoT weather station",
    "Smart energy monitoring",
    "Real-time industrial monitoring",
)
REQUIRED_VERIFICATION_CRITERIA: tuple[str, ...] = tuple(f"AL-EW-T{i:03d}" for i in range(1, 13))
REQUIRED_BLOCKERS: tuple[str, ...] = ("AL-B06", "AL-B07", "AL-B08", "AL-B09", "AL-B10")

ORPHAN_AL_INVARIANT_RE = re.compile(r"\bAL-I(?:1[3-9]|[2-9]\d|\d{3,})\b")

FORBIDDEN_LEGACY_PLANE_LABELS: tuple[str, ...] = (
    "P7 Evidência",
    "P8 Atualização",
    "P9 Execução cognitiva",
    "P9 AGI.go",
)

REQUIRED_STATUS_LOCKS: tuple[str, ...] = (
    "CONTRACT=SPECIFIED_DRAFT",
    "EDGE_YOCTO_LAYERS=NOT_IMPLEMENTED",
    "WSL_VARIANT_IMAGE=NOT_IMPLEMENTED",
    "BUILD_PIPELINE=NOT_IMPLEMENTED",
    "IMAGE_BUILD=NOT_AUTHORIZED",
    "REPRODUCIBLE_BUILD=NOT_VERIFIED",
    "SBOM=NOT_GENERATED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "SECURITY_HOMOLOGATION=NOT_ESTABLISHED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "EDGE_YOCTO_LAYERS=IMPLEMENTED",
    "WSL_VARIANT_IMAGE=IMPLEMENTED",
    "BUILD_PIPELINE=IMPLEMENTED",
    "IMAGE_BUILD=AUTHORIZED",
    "REPRODUCIBLE_BUILD=VERIFIED",
    "SBOM=GENERATED",
    "TESTS=PASSED",
    "TESTS=PASS",
    "HOMOLOGATION=ESTABLISHED",
    "SECURITY_HOMOLOGATION=ESTABLISHED",
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
)

REQUIRED_CORE_TOKENS: tuple[str, ...] = (
    "ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1",
    "ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1",
    "rafael-arkhe/arkhe-os",
    "DESKTOP",
    "SERVER",
    "WSL",
    "EDGE",
    "ARKHE-RECOVERY",
    "Android permanece como projeto de integração separado",
    "fora das 5 variantes desta distribuição",
    "Capacidade ≠ autoridade",
    "Identidade ≠ privilégio",
    "Execução ≠ autorização",
    "telemetria ≠ autoridade",
    MANDATORY_EXECUTION_PATH,
    "Yocto/OpenEmbedded",
    "dm-verity",
    "SELinux enforcing",
    "SLOT_A",
    "SLOT_B",
    "max_boot_attempts <= 3",
    "SOURCE_DATE_EPOCH",
    "SPDX",
    "CycloneDX",
    "packages.arkhe.computer",
    "Ubuntu 26.04 LTS",
    "Ubuntu 24.04.5 LTS",
    "NXocXGO8Ww4",
    "ARKHE-WIN11-WSL2-E1-001",
    "interop.enabled=false",
    "automount.enabled=false",
    "AOS-RECOVERY-001",
    "P8 AGI.go",
)

SHARED_UPDATE_EDGE_PARITY_TOKENS: tuple[str, ...] = (
    "SLOT_A",
    "SLOT_B",
    "max_boot_attempts <= 3",
    "dm-verity",
    "Yocto/OpenEmbedded",
    "ARKHE-RECOVERY",
    "AOS-RECOVERY-001",
    "Valid-Until",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
    "IMAGE_BUILD=NOT_AUTHORIZED",
)


def _extract_marked_table_rows(content: str, block_name: str) -> list[list[str]]:
    """Extrai linhas de dados de uma tabela Markdown delimitada por BEGIN/END."""
    begin_marker = f"<!-- BEGIN: {block_name} -->"
    end_marker = f"<!-- END: {block_name} -->"
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"marcadores BEGIN/END ausentes ou inválidos para {block_name}")

    block = content[begin_idx + len(begin_marker) : end_idx]
    rows: list[list[str]] = []
    header_seen = False
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        if all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
            continue
        if not header_seen:
            header_seen = True
            continue
        rows.append(cells)
    return rows


def _strip_code_ticks(value: str) -> str:
    return value.strip().strip("`").strip()


def validate_arkhe_linux_variants_edge_wsl_contract(repo_root: Path) -> None:
    """Valida em modo fail-closed o contrato ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente em {CONTRACT_REL_PATH}")

    content = contract_path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato normativo vazio em {CONTRACT_REL_PATH}")

    errors: list[str] = []

    if GLOBAL_ACCEPT_VARIANT_CRITERION not in content:
        errors.append(f"critério global ausente: {GLOBAL_ACCEPT_VARIANT_CRITERION}")

    for token in REQUIRED_CORE_TOKENS:
        if token not in content:
            errors.append(f"token obrigatório ausente no contrato: {token}")

    for lock in REQUIRED_STATUS_LOCKS:
        if lock not in content:
            errors.append(f"trava obrigatória de status ausente: {lock}")

    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação proibida detectada no contrato: {forbidden}")

    if not re.search(r"(?i)WSL2[^\n]*não[^\n]*sandbox", content):
        errors.append("declaração explícita de que WSL2 não é sandbox adversarial ausente")

    orphan_ids = sorted(set(ORPHAN_AL_INVARIANT_RE.findall(content)))
    if orphan_ids:
        errors.append(
            f"identificador(es) órfão(s) fora do conjunto fechado AL-I01..AL-I12: {orphan_ids}"
        )

    for legacy_label in FORBIDDEN_LEGACY_PLANE_LABELS:
        if legacy_label in content:
            errors.append(f"rótulo legado de plano proibido detectado: {legacy_label!r}")

    # Tabela de invariantes locais AL-EW-I01..05
    try:
        inv_rows = _extract_marked_table_rows(content, "AL-EW-INVARIANTS")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        inv_ids = tuple(_strip_code_ticks(row[0]) for row in inv_rows if row)
        if inv_ids != REQUIRED_INVARIANTS:
            errors.append(
                f"tabela AL-EW-INVARIANTS deve conter exatamente {REQUIRED_INVARIANTS}, "
                f"encontrado: {inv_ids}"
            )

    # Tabela de ameaças STRIDE
    try:
        threat_rows = _extract_marked_table_rows(content, "AL-EW-THREATS")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        threat_ids = tuple(_strip_code_ticks(row[0]) for row in threat_rows if row)
        if threat_ids != REQUIRED_THREATS:
            errors.append(
                f"tabela AL-EW-THREATS deve conter exatamente {REQUIRED_THREATS}, "
                f"encontrado: {threat_ids}"
            )

    # Tabela dos 4 perfis IoT/Edge (AL-EDGE-UC01..04 + telemetria != autoridade)
    try:
        edge_rows = _extract_marked_table_rows(content, "AL-EW-EDGE-PROFILES")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        edge_ids = tuple(_strip_code_ticks(row[0]) for row in edge_rows if row)
        if edge_ids != REQUIRED_EDGE_USE_CASE_IDS:
            errors.append(
                f"perfis IoT/Edge devem cobrir exatamente {REQUIRED_EDGE_USE_CASE_IDS}, "
                f"encontrado: {edge_ids}"
            )
        edge_text = "\n".join(" | ".join(row) for row in edge_rows)
        for uc_name in REQUIRED_EDGE_USE_CASES:
            if uc_name not in edge_text:
                errors.append(
                    f"caso de uso IoT/Edge obrigatório ausente em AL-EW-EDGE-PROFILES: {uc_name}"
                )
        for row in edge_rows:
            if len(row) >= 6:
                if "telemetria ≠ autoridade" not in row[3]:
                    errors.append(
                        f"perfil {row[0]} deve declarar explicitamente telemetria ≠ autoridade"
                    )
                if _strip_code_ticks(row[5]) != "IMAGE_BUILD=NOT_AUTHORIZED":
                    errors.append(
                        f"perfil {row[0]} deve preservar status IMAGE_BUILD=NOT_AUTHORIZED"
                    )

    # Tabela de fronteiras WSL
    try:
        wsl_rows = _extract_marked_table_rows(content, "AL-EW-WSL-BOUNDARIES")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        if len(wsl_rows) < 6:
            errors.append(
                f"tabela AL-EW-WSL-BOUNDARIES deve declarar ao menos 6 fronteiras, encontrado {len(wsl_rows)}"
            )
        wsl_text = "\n".join(" | ".join(row) for row in wsl_rows)
        for req_wsl in (
            "Ubuntu 24.04.5 LTS",
            "NXocXGO8Ww4",
            "ARKHE-WIN11-WSL2-E1-001",
            "interop.enabled=false",
            "automount.enabled=false",
            "BOOT_BLOCKED",
            "BOOT_DEGRADED",
            "RECOVERY_LIMITED",
        ):
            if req_wsl not in wsl_text:
                errors.append(
                    f"fronteira WSL obrigatória ausente em AL-EW-WSL-BOUNDARIES: {req_wsl}"
                )

    # Critérios de verificação (todos obrigatoriamente NOT_RUN)
    try:
        crit_rows = _extract_marked_table_rows(content, "AL-EW-VERIFICATION-CRITERIA")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        crit_map = {_strip_code_ticks(row[0]): row for row in crit_rows if len(row) >= 5}
        if tuple(crit_map.keys()) != REQUIRED_VERIFICATION_CRITERIA:
            errors.append(
                f"critérios de verificação devem cobrir exatamente "
                f"{REQUIRED_VERIFICATION_CRITERIA}, encontrado: {tuple(crit_map.keys())}"
            )
        for crit_id, row in crit_map.items():
            status = _strip_code_ticks(row[4])
            if status != "NOT_RUN":
                errors.append(
                    f"critério {crit_id} deve permanecer em NOT_RUN, encontrado: {status}"
                )

    # Bloqueios (todos obrigatoriamente BLOCKED)
    try:
        blocker_rows = _extract_marked_table_rows(content, "AL-EW-BLOCKERS")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        blocker_map = {_strip_code_ticks(row[0]): row for row in blocker_rows if len(row) >= 5}
        if tuple(blocker_map.keys()) != REQUIRED_BLOCKERS:
            errors.append(
                f"tabela AL-EW-BLOCKERS deve cobrir exatamente {REQUIRED_BLOCKERS}, "
                f"encontrado: {tuple(blocker_map.keys())}"
            )
        for blocker_id, row in blocker_map.items():
            status = _strip_code_ticks(row[4])
            if status != "BLOCKED":
                errors.append(f"{blocker_id} deve permanecer em BLOCKED, encontrado: {status}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1:\n - {joined}"
        )


def validate_edge_update_recovery_cross_contract_parity(repo_root: Path) -> None:
    """Mitiga o risco de divergência entre UPDATE-AND-RECOVERY e VARIANTS-EDGE-WSL."""
    ew_path = repo_root / CONTRACT_REL_PATH
    upd_path = repo_root / UPDATE_RECOVERY_REL_PATH
    if not ew_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato ausente em {CONTRACT_REL_PATH}")
    if not upd_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato irmão ausente em {UPDATE_RECOVERY_REL_PATH}")

    ew_text = ew_path.read_text(encoding="utf-8")
    upd_text = upd_path.read_text(encoding="utf-8")
    errors: list[str] = []

    if UPDATE_RECOVERY_REL_PATH.as_posix() not in ew_text:
        errors.append(
            f"contrato EDGE/WSL não referencia o contrato irmão {UPDATE_RECOVERY_REL_PATH.as_posix()}"
        )
    if CONTRACT_REL_PATH.as_posix() not in upd_text:
        errors.append(
            f"contrato UPDATE-AND-RECOVERY não referencia o contrato irmão {CONTRACT_REL_PATH.as_posix()}"
        )

    for shared_token in SHARED_UPDATE_EDGE_PARITY_TOKENS:
        if shared_token not in ew_text:
            errors.append(
                f"divergência de paridade EDGE/UPDATE: token {shared_token!r} ausente em EDGE/WSL"
            )
        if shared_token not in upd_text:
            errors.append(
                f"divergência de paridade EDGE/UPDATE: token {shared_token!r} ausente em UPDATE-AND-RECOVERY"
            )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: divergência entre ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1 "
            f"e ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1:\n - {joined}"
        )


def validate_variants_readonly_bindings(repo_root: Path) -> None:
    """Valida existência em disco e citação das referências normativas read-only."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente em {CONTRACT_REL_PATH}")

    content = contract_path.read_text(encoding="utf-8")
    errors: list[str] = []
    for ref_rel in READONLY_BOUND_CONTRACTS:
        ref_path = repo_root / ref_rel
        if not ref_path.is_file():
            errors.append(f"referência read-only ausente em disco: {ref_rel.as_posix()}")
        elif not ref_path.read_text(encoding="utf-8").strip():
            errors.append(f"referência read-only vazia em disco: {ref_rel.as_posix()}")
        if ref_rel.as_posix() not in content:
            errors.append(f"referência read-only não citada no contrato: {ref_rel.as_posix()}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de vínculos read-only em "
            f"ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1:\n - {joined}"
        )


def _clone_contracts_to_tmp(tmp_path: Path) -> tuple[Path, Path]:
    ew_dst = tmp_path / CONTRACT_REL_PATH
    upd_dst = tmp_path / UPDATE_RECOVERY_REL_PATH
    for src_rel, dst in ((CONTRACT_REL_PATH, ew_dst), (UPDATE_RECOVERY_REL_PATH, upd_dst)):
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / src_rel).read_text(encoding="utf-8"), encoding="utf-8")
    return ew_dst, upd_dst


def _load_f0_taxonomy_validator():
    module_path = Path(__file__).with_name("test_arkhe_linux_distribution_architecture.py")
    spec = importlib.util.spec_from_file_location("arkhe_linux_f0_taxonomy_ew", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"FAIL_CLOSED: não foi possível carregar {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.validate_f0_planes_and_invariants_taxonomy_parity


def test_arkhe_linux_variants_edge_wsl_contract_fail_closed() -> None:
    """Teste consumidor principal: valida EDGE/WSL, paridade cruzada com UPDATE-AND-RECOVERY e vínculos read-only."""
    validate_arkhe_linux_variants_edge_wsl_contract(REPO_ROOT)
    validate_edge_update_recovery_cross_contract_parity(REPO_ROOT)
    validate_variants_readonly_bindings(REPO_ROOT)


def test_f0_planes_and_invariants_taxonomy_parity() -> None:
    """Guarda consumidora F0: valida paridade de P1–P10, AL-I01..AL-I12 e zero AL-I13+."""
    validator = _load_f0_taxonomy_validator()
    validator(REPO_ROOT)


def test_fails_closed_when_document_missing(tmp_path: Path) -> None:
    """Remoção do contrato deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_arkhe_linux_variants_edge_wsl_contract(tmp_path)


def test_fails_closed_when_document_empty(tmp_path: Path) -> None:
    """Documento vazio deve falhar imediatamente em modo fail-closed."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("   \n\t\n", encoding="utf-8")

    with pytest.raises(ValueError, match="contrato normativo vazio"):
        validate_arkhe_linux_variants_edge_wsl_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        GLOBAL_ACCEPT_VARIANT_CRITERION,
        "Yocto/OpenEmbedded",
        "dm-verity",
        "SELinux enforcing",
        "telemetria ≠ autoridade",
        "Wi-Fi home automation",
        "IoT weather station",
        "Smart energy monitoring",
        "Real-time industrial monitoring",
        "Ubuntu 26.04 LTS",
        "Ubuntu 24.04.5 LTS",
        "NXocXGO8Ww4",
        "ARKHE-WIN11-WSL2-E1-001",
        "interop.enabled=false",
        "automount.enabled=false",
        "Android permanece como projeto de integração separado",
        "EDGE_YOCTO_LAYERS=NOT_IMPLEMENTED",
        "WSL_VARIANT_IMAGE=NOT_IMPLEMENTED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ],
)
def test_fails_closed_when_critical_token_removed(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção de qualquer token, trava, perfil EDGE ou fronteira WSL deve falhar fechado."""
    ew_copy, _ = _clone_contracts_to_tmp(tmp_path)
    original = ew_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    if tampered == original:
        raise AssertionError(f"Mutação inválida: token {critical_token!r} não encontrado.")
    ew_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_arkhe_linux_variants_edge_wsl_contract(tmp_path)


@pytest.mark.parametrize("forbidden_claim", FORBIDDEN_CLAIM_TOKENS)
def test_fails_closed_when_premature_claim_injected(
    tmp_path: Path,
    forbidden_claim: str,
) -> None:
    """Injeção de qualquer alegação prematura deve falhar em modo fail-closed."""
    ew_copy, _ = _clone_contracts_to_tmp(tmp_path)
    original = ew_copy.read_text(encoding="utf-8")
    ew_copy.write_text(f"{original}\n{forbidden_claim}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="alegação proibida detectada"):
        validate_arkhe_linux_variants_edge_wsl_contract(tmp_path)


@pytest.mark.parametrize("orphan_id", ("AL-I13", "AL-I14"))
def test_fails_closed_when_orphan_al_invariant_injected(tmp_path: Path, orphan_id: str) -> None:
    """Reintroduzir AL-I13 ou AL-I14 no contrato deve falhar fechado."""
    ew_copy, _ = _clone_contracts_to_tmp(tmp_path)
    original = ew_copy.read_text(encoding="utf-8")
    ew_copy.write_text(f"{original}\n- Órfão proibido: `{orphan_id}`\n", encoding="utf-8")

    with pytest.raises(ValueError, match=re.escape(orphan_id)):
        validate_arkhe_linux_variants_edge_wsl_contract(tmp_path)


def test_fails_closed_when_verification_criterion_claims_pass(tmp_path: Path) -> None:
    """Promover AL-EW-T001 de NOT_RUN para PASS deve falhar em modo fail-closed."""
    ew_copy, _ = _clone_contracts_to_tmp(tmp_path)
    original = ew_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`AL-EW-T001`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        r"\1`PASS`\2",
        original,
        count=1,
    )
    if tampered == original:
        raise AssertionError("Mutação inválida: AL-EW-T001 NOT_RUN não substituído.")
    ew_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="AL-EW-T001"):
        validate_arkhe_linux_variants_edge_wsl_contract(tmp_path)


@pytest.mark.parametrize("shared_token", ("dm-verity", "max_boot_attempts <= 3", "SLOT_A"))
def test_fails_closed_on_edge_update_recovery_divergence(
    tmp_path: Path,
    shared_token: str,
) -> None:
    """Qualquer divergência de política A/B ou dm-verity entre EDGE e UPDATE-AND-RECOVERY deve falhar fechado."""
    ew_copy, _ = _clone_contracts_to_tmp(tmp_path)
    original = ew_copy.read_text(encoding="utf-8")
    tampered = original.replace(shared_token, "DIVERGED_FROM_UPDATE_CONTRACT")
    if tampered == original:
        raise AssertionError(f"Mutação inválida: {shared_token!r} não encontrado.")
    ew_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="divergência de paridade EDGE/UPDATE"):
        validate_edge_update_recovery_cross_contract_parity(tmp_path)
