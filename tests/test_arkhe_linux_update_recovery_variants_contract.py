"""Suíte consumidora fail-closed para ARKHE-LINUX-UPDATE-RECOVERY-AND-VARIANTS-CONTRACT-v0.1.

Valida mecanicamente o contrato normativo consolidado
`docs/contracts/ARKHE-LINUX-UPDATE-RECOVERY-AND-VARIANTS-CONTRACT-v0.1.md` e falha
imediatamente se o documento estiver ausente, vazio ou adulterado — cobrindo:
- `Arkhe Update` & máquina de estados A/B (`AL-I08`, `AL-I12`): transições atômicas A/B,
  verificação de assinatura/proveniência antes da comutação, anti-downgrade monotônico
  (`SVN`), fallback automático para slot íntegro em falha de boot e travas
  `RECOVERY=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`;
- `ARKHE-RECOVERY` independente de `P8 AGI.go` e de rede (`AL-I10`), assinatura exclusiva
  por `ARKHE-RECOVERY-SIGNING-KEY` e paridade estritamente read-only com
  `docs/contracts/AOS-RECOVERY-001.schema.json` (estágios `R0–R8`,
  `blind_retry_attempted = false`, `PARTIAL != FAILED`, `C1–C11`, `F1–F7`, transições);
- Variante `ARKHE-LINUX EDGE` (`Yocto/OpenEmbedded`) com os 4 perfis IoT/Edge
  (*Wi-Fi home automation system*, *IoT weather station*,
  *Smart energy monitoring system*, *Real-time industrial monitoring system*) sob
  `telemetria ≠ autoridade` e atuação física exclusivamente via `ActionGate`;
- Variante `ARKHE-LINUX WSL` com independência estrita frente à baseline
  `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4` / `ARKHE-WIN11-WSL2-E1-001`), proibindo acoplamento
  ou migração silenciosa;
- Integração no CLI (`ARKHE_LINUX_LOCK_CONTRACTS` em `tools/scripts/verify_arkhe_linux_contracts.py`)
  e no índice `§12` (`AL-CHILD-CONTRACTS`) de `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md`.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_ID = "ARKHE-LINUX-UPDATE-RECOVERY-AND-VARIANTS-CONTRACT-v0.1"
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-UPDATE-RECOVERY-AND-VARIANTS-CONTRACT-v0.1.md")
AOS_RECOVERY_SCHEMA_REL_PATH = Path("docs/contracts/AOS-RECOVERY-001.schema.json")
DIST_ARCH_REL_PATH = Path("docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md")
CLI_VERIFIER_REL_PATH = Path("tools/scripts/verify_arkhe_linux_contracts.py")

ALLOW_AB_SWITCH_CRITERION = (
    "ALLOW_AB_SWITCH = SignatureValid ∧ ProvenanceVerified ∧ SbomValid ∧ "
    "DigestMatchesManifest ∧ FreshnessValid ∧ MonotonicSvnValid ∧ "
    "InactiveSlotWrittenAndVerified"
)

MANDATORY_EXECUTION_PATH = (
    "Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt"
)

REQUIRED_AB_STATE_IDS: tuple[str, ...] = tuple(f"AL-AB-S{i}" for i in range(0, 9))
REQUIRED_AB_STATE_NAMES: tuple[str, ...] = (
    "IDLE",
    "STAGING",
    "VERIFYING_SIGNATURE_AND_PROVENANCE",
    "ANTI_DOWNGRADE_CHECK",
    "APPLYING_INACTIVE_SLOT",
    "PENDING_REBOOT",
    "TRIAL_BOOT",
    "COMMITTED",
    "ROLLBACK_FALLBACK",
)

REQUIRED_EDGE_PROFILE_IDS: tuple[str, ...] = (
    "AL-EDGE-UC01",
    "AL-EDGE-UC02",
    "AL-EDGE-UC03",
    "AL-EDGE-UC04",
)

REQUIRED_EDGE_PROFILE_NAMES: tuple[str, ...] = (
    "Wi-Fi home automation system",
    "IoT weather station",
    "Smart energy monitoring system",
    "Real-time industrial monitoring system",
)

REQUIRED_INVARIANTS: tuple[str, ...] = (
    "AL-I06",
    "AL-I08",
    "AL-I10",
    "AL-I11",
    "AL-I12",
    "AL-URV-I01",
    "AL-URV-I02",
    "AL-URV-I03",
    "AL-URV-I04",
)

REQUIRED_VERIFICATION_CRITERIA: tuple[str, ...] = tuple(f"AL-URV-T{i:02d}" for i in range(1, 9))
REQUIRED_BLOCKERS: tuple[str, ...] = ("AL-B08", "AL-B09")

REQUIRED_STATUS_LOCKS: tuple[str, ...] = (
    "CONTRACT=SPECIFIED_DRAFT",
    "UPDATE_ENGINE=NOT_IMPLEMENTED",
    "RECOVERY=NOT_IMPLEMENTED",
    "IMAGE_BUILD=NOT_AUTHORIZED",
    "AGI_RUNTIME=NOT_INTEGRATED",
    "TESTS=NOT_RUN",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

FORBIDDEN_PROMOTION_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "RECOVERY=IMPLEMENTED",
    "UPDATE_ENGINE=IMPLEMENTED",
    "IMAGE_BUILD=AUTHORIZED",
    "AGI_RUNTIME=INTEGRATED",
    "TESTS=PASS",
    "TESTS=PASSED",
    "HOMOLOGATION=ESTABLISHED",
)

REQUIRED_CORE_TOKENS: tuple[str, ...] = (
    CONTRACT_ID,
    "SPECIFIED_DRAFT",
    "rafael-arkhe/arkhe-os",
    "AL-B08",
    "AL-B09",
    "AL-I08",
    "AL-I10",
    "AL-I12",
    "Arkhe Update",
    "SLOT_A",
    "SLOT_B",
    "SVN",
    "security_version_number",
    "LAST_KNOWN_GOOD",
    "ARKHE-RECOVERY",
    "ARKHE-RECOVERY-SIGNING-KEY",
    "RECOVERY_BOOTED",
    "VERIFIED_WITHIN_SCOPE",
    "docs/contracts/AOS-RECOVERY-001.schema.json",
    "AOS-RECOVERY-001",
    "blind_retry_attempted = false",
    "PARTIAL != FAILED",
    "C1–C11",
    "F1–F7",
    "P8 AGI.go",
    "AGI.go Runtime",
    "ARKHE-LINUX EDGE",
    "Yocto/OpenEmbedded",
    "telemetria ≠ autoridade",
    "ActionGate",
    "Effect Receipt",
    "ARKHE-LINUX WSL",
    "Ubuntu 24.04.5 LTS",
    "NXocXGO8Ww4",
    "ARKHE-WIN11-WSL2-E1-001",
    "Ubuntu 26.04 LTS",
    "docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md",
)

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "verificação de assinatura e proveniência antes da comutação A/B",
        r"(?i)assinatura[^\n]*proveni[êe]ncia[^\n]*antes[^\n]*comuta[çc][ãa]o",
    ),
    (
        "política anti-downgrade monotônica SVN",
        r"(?i)anti-downgrade[^\n]*monot[ôo]nic[ao][^\n]*SVN",
    ),
    (
        "fallback automático para o slot íntegro em falha de boot",
        r"(?i)fallback[^\n]*autom[áa]tico[^\n]*slot [íi]ntegro",
    ),
    (
        "consumo estritamente read-only de AOS-RECOVERY-001.schema.json",
        r"(?i)read-only[^\n]*AOS-RECOVERY-001\.schema\.json|AOS-RECOVERY-001\.schema\.json[^\n]*read-only",
    ),
    (
        "independência de ARKHE-RECOVERY frente a P8 AGI.go e rede",
        r"(?i)ARKHE-RECOVERY[^\n]*independente[^\n]*P8 AGI\.go|independente[s]? de `P8 AGI\.go`",
    ),
    (
        "assinatura exclusiva por ARKHE-RECOVERY-SIGNING-KEY",
        r"(?i)exclusiv[ao][^\n]*ARKHE-RECOVERY-SIGNING-KEY|ARKHE-RECOVERY-SIGNING-KEY[^\n]*exclusiv",
    ),
    (
        "atuação física exclusivamente via ActionGate",
        r"(?i)atua[çc][ãa]o f[íi]sica[^\n]*exclusivamente via[^\n]*ActionGate",
    ),
    (
        "proibição de acoplamento ou migração silenciosa da baseline WSL 24.04.5 LTS",
        r"(?i)migra[çc][ãa]o silenciosa[^\n]*Ubuntu 24\.04\.5 LTS|Ubuntu 24\.04\.5 LTS[^\n]*migra[çc][ãa]o silenciosa",
    ),
    (
        "declaração explícita de que WSL2 não é sandbox adversarial",
        r"(?i)WSL2[^\n]*não é sandbox adversarial",
    ),
)

ORPHAN_AL_INVARIANT_RE = re.compile(r"\bAL-I(?:1[3-9]|[2-9]\d|\d{3,})\b")


def _extract_marked_table_rows(content: str, block_name: str) -> list[list[str]]:
    """Extrai linhas de dados de uma tabela Markdown delimitada por marcadores BEGIN/END."""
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


def _strip_ticks(value: str) -> str:
    return value.strip().strip("`").strip()


def _load_aos_recovery_schema(repo_root: Path) -> dict[str, Any]:
    """Carrega docs/contracts/AOS-RECOVERY-001.schema.json em modo estritamente read-only."""
    schema_path = repo_root / AOS_RECOVERY_SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: schema read-only ausente em disco: {AOS_RECOVERY_SCHEMA_REL_PATH.as_posix()}"
        )
    raw = schema_path.read_text(encoding="utf-8")
    if not raw.strip():
        raise ValueError(
            f"FAIL_CLOSED: schema read-only vazio em disco: {AOS_RECOVERY_SCHEMA_REL_PATH.as_posix()}"
        )
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError(f"FAIL_CLOSED: raiz inválida em {AOS_RECOVERY_SCHEMA_REL_PATH.as_posix()}")
    return parsed


def validate_arkhe_linux_update_recovery_variants_contract(repo_root: Path) -> None:
    """Valida em modo fail-closed o contrato de atualização A/B, recuperação e variantes."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: contrato normativo ausente em {CONTRACT_REL_PATH.as_posix()}"
        )

    content = contract_path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato normativo vazio em {CONTRACT_REL_PATH.as_posix()}")

    schema = _load_aos_recovery_schema(repo_root)
    errors: list[str] = []

    if ALLOW_AB_SWITCH_CRITERION not in content:
        errors.append(f"critério global A/B ausente: {ALLOW_AB_SWITCH_CRITERION}")

    if MANDATORY_EXECUTION_PATH not in content:
        errors.append(
            f"caminho obrigatório de atuação via ActionGate ausente: {MANDATORY_EXECUTION_PATH}"
        )

    for token in REQUIRED_CORE_TOKENS:
        if token not in content:
            errors.append(f"token normativo obrigatório ausente: {token}")

    for lock in REQUIRED_STATUS_LOCKS:
        if lock not in content:
            errors.append(f"trava obrigatória de status ausente: {lock}")

    for forbidden in FORBIDDEN_PROMOTION_TOKENS:
        if forbidden in content:
            errors.append(f"alegação prematura proibida detectada: {forbidden}")

    for label, pattern in REQUIRED_SEMANTIC_PATTERNS:
        if not re.search(pattern, content):
            errors.append(f"regra semântica obrigatória ausente: {label}")

    orphan_ids = sorted(set(ORPHAN_AL_INVARIANT_RE.findall(content)))
    if orphan_ids:
        errors.append(
            f"identificador(es) órfão(s) fora do conjunto fechado AL-I01..AL-I12: {orphan_ids}"
        )

    # 1. Máquina de estados A/B (AL-AB-S0..AL-AB-S8)
    try:
        ab_rows = _extract_marked_table_rows(content, "AL-AB-STATE-MACHINE")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        ab_ids = tuple(_strip_ticks(row[0]) for row in ab_rows if len(row) >= 5)
        ab_names = tuple(_strip_ticks(row[1]) for row in ab_rows if len(row) >= 5)
        if ab_ids != REQUIRED_AB_STATE_IDS:
            errors.append(f"estados A/B esperados {REQUIRED_AB_STATE_IDS}, encontrados {ab_ids}")
        if ab_names != REQUIRED_AB_STATE_NAMES:
            errors.append(
                f"nomes de estados A/B esperados {REQUIRED_AB_STATE_NAMES}, encontrados {ab_names}"
            )

    # 2. Paridade read-only com docs/contracts/AOS-RECOVERY-001.schema.json
    defs = schema.get("$defs", {})
    schema_stages = tuple(defs.get("RecoveryStage", {}).get("enum", ()))
    if len(schema_stages) != 9:
        errors.append(
            f"schema AOS-RECOVERY-001 deve declarar exatamente 9 estágios R0-R8, obtido {schema_stages}"
        )
    else:
        try:
            stage_rows = _extract_marked_table_rows(content, "AL-RECOVERY-STAGES")
        except ValueError as exc:
            errors.append(str(exc))
        else:
            contract_stages = tuple(_strip_ticks(row[1]) for row in stage_rows if len(row) >= 3)
            if contract_stages != schema_stages:
                errors.append(
                    f"paridade R0-R8 divergente de AOS-RECOVERY-001.schema.json: "
                    f"esperado {schema_stages}, encontrado {contract_stages}"
                )

    blind_retry_const = (
        defs.get("ReconciliationEntry", {})
        .get("properties", {})
        .get("blind_retry_attempted", {})
        .get("const")
    )
    if blind_retry_const is not False:
        errors.append("AOS-RECOVERY-001.schema.json deve fixar blind_retry_attempted const=false")

    resolved_states = set(defs.get("ResolvedEffectState", {}).get("enum", ()))
    if not {"PARTIAL", "FAILED", "COMPLETED", "UNCONFIRMED"} <= resolved_states:
        errors.append(
            f"ResolvedEffectState em AOS-RECOVERY-001.schema.json incompleto: {sorted(resolved_states)}"
        )

    for payload_name in (
        "RecoveryRequest",
        "ReconciliationEntry",
        "RecoveryReport",
        "SystemTransitionReceipt",
        "RecoveryExitChecklist",
    ):
        if payload_name not in defs:
            errors.append(
                f"definição esperada ausente em AOS-RECOVERY-001.schema.json: {payload_name}"
            )
        if payload_name not in content:
            errors.append(
                f"payload canônico de AOS-RECOVERY-001 ausente no contrato: {payload_name}"
            )

    allowed_os_transitions = schema.get("x-os-transition-matrix", {}).get("allowed_transitions", {})
    if sorted(allowed_os_transitions.get("RECOVERY", ())) != ["HALTED", "OPERATIONAL"]:
        errors.append("transições de saída de RECOVERY no schema divergem de OPERATIONAL/HALTED")
    for state_name in (
        "ROOT_VALIDATING",
        "DEGRADED",
        "CONTAINMENT",
        "RECOVERY",
        "OPERATIONAL",
        "HALTED",
    ):
        if state_name not in content:
            errors.append(f"estado OS de AOS-RECOVERY-001 ausente no contrato: {state_name}")

    # 3. Os 4 perfis IoT/Edge de ARKHE-LINUX EDGE (Yocto/OpenEmbedded)
    try:
        edge_rows = _extract_marked_table_rows(content, "AL-EDGE-PROFILES")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        edge_ids = tuple(_strip_ticks(row[0]) for row in edge_rows if len(row) >= 6)
        if edge_ids != REQUIRED_EDGE_PROFILE_IDS:
            errors.append(
                f"perfis IoT/Edge esperados {REQUIRED_EDGE_PROFILE_IDS}, encontrados {edge_ids}"
            )
        for idx, profile_name in enumerate(REQUIRED_EDGE_PROFILE_NAMES):
            if idx >= len(edge_rows):
                break
            row_text = " | ".join(edge_rows[idx])
            if profile_name not in row_text:
                errors.append(
                    f"perfil IoT/Edge {REQUIRED_EDGE_PROFILE_IDS[idx]} deve declarar '{profile_name}'"
                )
            for required_edge_rule in (
                "Yocto/OpenEmbedded",
                "telemetria ≠ autoridade",
                "ActionGate",
                "Effect Receipt",
                "IMAGE_BUILD=NOT_AUTHORIZED",
            ):
                if required_edge_rule not in row_text:
                    errors.append(
                        f"perfil IoT/Edge {REQUIRED_EDGE_PROFILE_IDS[idx]} deve declarar '{required_edge_rule}'"
                    )

    # 4. Tabela de invariantes
    try:
        inv_rows = _extract_marked_table_rows(content, "AL-URV-INVARIANTS")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        inv_ids = tuple(_strip_ticks(row[0]) for row in inv_rows if len(row) >= 3)
        if inv_ids != REQUIRED_INVARIANTS:
            errors.append(f"invariantes esperados {REQUIRED_INVARIANTS}, encontrados {inv_ids}")

    # 5. Critérios de verificação (todos obrigatoriamente NOT_RUN)
    try:
        crit_rows = _extract_marked_table_rows(content, "AL-URV-VERIFICATION-CRITERIA")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        crit_map = {_strip_ticks(row[0]): row for row in crit_rows if len(row) >= 4}
        if tuple(crit_map.keys()) != REQUIRED_VERIFICATION_CRITERIA:
            errors.append(
                f"critérios esperados {REQUIRED_VERIFICATION_CRITERIA}, encontrados {tuple(crit_map.keys())}"
            )
        for crit_id, row in crit_map.items():
            status = _strip_ticks(row[3])
            if status != "NOT_RUN":
                errors.append(
                    f"critério {crit_id} deve permanecer em NOT_RUN, encontrado {status!r}"
                )

    # 6. Bloqueios AL-B08 e AL-B09 (ambos obrigatoriamente BLOCKED)
    try:
        blocker_rows = _extract_marked_table_rows(content, "AL-URV-BLOCKERS")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        blocker_map = {_strip_ticks(row[0]): row for row in blocker_rows if len(row) >= 5}
        if tuple(blocker_map.keys()) != REQUIRED_BLOCKERS:
            errors.append(
                f"bloqueios esperados {REQUIRED_BLOCKERS}, encontrados {tuple(blocker_map.keys())}"
            )
        for blocker_id, row in blocker_map.items():
            status = _strip_ticks(row[4])
            if status != "BLOCKED":
                errors.append(
                    f"bloqueio {blocker_id} deve permanecer em BLOCKED, encontrado {status!r}"
                )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de {CONTRACT_ID}:\n - {joined}")


def _clone_contract_and_schema_to_tmp(tmp_path: Path) -> Path:
    """Clona contrato e schema AOS-RECOVERY-001 (read-only) em tmp_path para testes negativos."""
    for rel in (CONTRACT_REL_PATH, AOS_RECOVERY_SCHEMA_REL_PATH):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
    return tmp_path / CONTRACT_REL_PATH


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"FAIL_CLOSED: não foi possível carregar {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def test_arkhe_linux_update_recovery_variants_contract_fail_closed() -> None:
    """Teste consumidor principal: falha se o contrato real estiver ausente ou adulterado."""
    validate_arkhe_linux_update_recovery_variants_contract(REPO_ROOT)


def test_contract_registered_in_cli_verifier_and_architecture_index() -> None:
    """Garante registro em ARKHE_LINUX_LOCK_CONTRACTS (CLI) e em §12 (AL-CHILD-CONTRACTS)."""
    verifier = _load_module("verify_arkhe_linux_contracts_urv", REPO_ROOT / CLI_VERIFIER_REL_PATH)
    assert CONTRACT_REL_PATH in verifier.ARKHE_LINUX_LOCK_CONTRACTS, (
        f"FAIL_CLOSED: {CONTRACT_REL_PATH.as_posix()} não registrado em ARKHE_LINUX_LOCK_CONTRACTS."
    )
    registered_locks = set(verifier.ARKHE_LINUX_LOCK_CONTRACTS[CONTRACT_REL_PATH])
    for expected_lock in (
        "RECOVERY=NOT_IMPLEMENTED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ):
        assert expected_lock in registered_locks, (
            f"FAIL_CLOSED: trava {expected_lock} ausente em ARKHE_LINUX_LOCK_CONTRACTS para {CONTRACT_ID}."
        )

    arch_text = (REPO_ROOT / DIST_ARCH_REL_PATH).read_text(encoding="utf-8")
    child_rows = _extract_marked_table_rows(arch_text, "AL-CHILD-CONTRACTS")
    child_pairs = [
        (_strip_ticks(row[1]), _strip_ticks(row[2])) for row in child_rows if len(row) >= 3
    ]
    assert (CONTRACT_ID, CONTRACT_REL_PATH.as_posix()) in child_pairs, (
        f"FAIL_CLOSED: {CONTRACT_ID} não indexado em §12 (AL-CHILD-CONTRACTS) de "
        f"{DIST_ARCH_REL_PATH.as_posix()}."
    )


def test_f0_planes_and_invariants_taxonomy_parity() -> None:
    """Guarda consumidora F0: valida paridade de P1–P10, AL-I01..AL-I12 e zero AL-I13+."""
    arch_suite = _load_module(
        "arkhe_linux_f0_taxonomy_urv",
        Path(__file__).with_name("test_arkhe_linux_distribution_architecture.py"),
    )
    arch_suite.validate_f0_planes_and_invariants_taxonomy_parity(REPO_ROOT)


def test_fails_closed_when_contract_deleted(tmp_path: Path) -> None:
    """Remoção do documento normativo deve falhar imediatamente em modo fail-closed."""
    contract_copy = _clone_contract_and_schema_to_tmp(tmp_path)
    contract_copy.unlink()

    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_arkhe_linux_update_recovery_variants_contract(tmp_path)


def test_fails_closed_when_contract_empty(tmp_path: Path) -> None:
    """Documento vazio deve falhar imediatamente em modo fail-closed."""
    contract_copy = _clone_contract_and_schema_to_tmp(tmp_path)
    contract_copy.write_text("   \n\t\n", encoding="utf-8")

    with pytest.raises(ValueError, match="contrato normativo vazio"):
        validate_arkhe_linux_update_recovery_variants_contract(tmp_path)


def test_fails_closed_when_aos_recovery_schema_missing(tmp_path: Path) -> None:
    """Ausência do schema read-only AOS-RECOVERY-001.schema.json deve falhar fechado."""
    _clone_contract_and_schema_to_tmp(tmp_path)
    (tmp_path / AOS_RECOVERY_SCHEMA_REL_PATH).unlink()

    with pytest.raises(ValueError, match="schema read-only ausente"):
        validate_arkhe_linux_update_recovery_variants_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        ALLOW_AB_SWITCH_CRITERION,
        MANDATORY_EXECUTION_PATH,
        "AL-B08",
        "AL-B09",
        "AL-I08",
        "AL-I10",
        "AL-I12",
        "SVN",
        "ARKHE-RECOVERY-SIGNING-KEY",
        "R0_FREEZE_DISPATCH",
        "R8_RELEASE_OR_HALT",
        "blind_retry_attempted = false",
        "PARTIAL != FAILED",
        "Yocto/OpenEmbedded",
        "Wi-Fi home automation system",
        "IoT weather station",
        "Smart energy monitoring system",
        "Real-time industrial monitoring system",
        "telemetria ≠ autoridade",
        "ActionGate",
        "Ubuntu 24.04.5 LTS",
        "NXocXGO8Ww4",
        "ARKHE-WIN11-WSL2-E1-001",
        "RECOVERY=NOT_IMPLEMENTED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ],
)
def test_fails_closed_when_critical_token_removed(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção de qualquer invariante, estágio R0–R8, perfil Edge, regra WSL ou trava falha fechado."""
    contract_copy = _clone_contract_and_schema_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_arkhe_linux_update_recovery_variants_contract(tmp_path)


@pytest.mark.parametrize("forbidden_token", FORBIDDEN_PROMOTION_TOKENS)
def test_fails_closed_when_premature_promotion_injected(
    tmp_path: Path,
    forbidden_token: str,
) -> None:
    """Injeção de qualquer alegação prematura de implementação/recuperação/freeze deve falhar."""
    contract_copy = _clone_contract_and_schema_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    contract_copy.write_text(f"{original}\n{forbidden_token}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="alegação prematura proibida"):
        validate_arkhe_linux_update_recovery_variants_contract(tmp_path)


def test_fails_closed_when_blocker_status_changed_from_blocked(tmp_path: Path) -> None:
    """Alterar status de AL-B08 de BLOCKED para RESOLVED deve falhar fechado."""
    contract_copy = _clone_contract_and_schema_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`AL-B08`\s*\|[^\n]*\|\s*)`BLOCKED`(\s*\|)",
        r"\1`RESOLVED`\2",
        original,
        count=1,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="AL-B08"):
        validate_arkhe_linux_update_recovery_variants_contract(tmp_path)


def test_fails_closed_when_verification_criterion_claims_pass(tmp_path: Path) -> None:
    """Alterar status de AL-URV-T01 de NOT_RUN para PASS deve falhar fechado."""
    contract_copy = _clone_contract_and_schema_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`AL-URV-T01`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        r"\1`PASS`\2",
        original,
        count=1,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="AL-URV-T01"):
        validate_arkhe_linux_update_recovery_variants_contract(tmp_path)


def test_fails_closed_when_orphan_al_invariant_injected(tmp_path: Path) -> None:
    """Injetar identificador órfão AL-I13 fora do conjunto fechado AL-I01..AL-I12 deve falhar."""
    contract_copy = _clone_contract_and_schema_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    contract_copy.write_text(f"{original}\n- Invariante órfão: `AL-I13`\n", encoding="utf-8")

    with pytest.raises(ValueError, match="AL-I13"):
        validate_arkhe_linux_update_recovery_variants_contract(tmp_path)
