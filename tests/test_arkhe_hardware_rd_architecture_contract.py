"""Suíte consumidora fail-closed para ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.

Valida diretamente do disco o contrato normativo de Fase 0 em Markdown com bloco
YAML frontmatter:
- `docs/contracts/ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.md`

Implementa um parser determinístico *fail-closed* de YAML frontmatter utilizando
apenas a biblioteca padrão do Python (sem dependência de `PyYAML`), compatível com
o ambiente enxuto de `.github/workflows/contracts-guard.yml` (`pytest` + `jsonschema`).

Falha imediatamente com veredito `INDETERMINATE` diante de:
- ausência ou deleção do contrato normativo;
- remoção, má-formação, chaves duplicadas, tabs ou chaves desconhecidas no frontmatter YAML;
- remoção, atenuação ou promoção prematura de qualquer trava epistêmica de Fase 0;
- divergência entre o frontmatter YAML e as tabelas do corpo Markdown para os
  4 contratos da família, 5 domínios (`H01..H05`), 12 invariantes (`HW-I01..I12`),
  15 ameaças (`HW-T01..T15`), fases (`F0..F6`) e 10 bloqueios (`HW-B01..B10`).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.md")
WORKFLOW_REL_PATH = Path(".github/workflows/contracts-guard.yml")

EXPECTED_FRONTMATTER_SCALARS: dict[str, str] = {
    "document_id": "ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1",
    "program": "ARKHE-HARDWARE-R&D",
    "version": "0.1.0-draft",
    "language": "pt-BR",
    "phase": "PHASE_0",
    "artifact_status": "ARCHITECTURE_DRAFT",
    "epistemic_status": "SPECIFIED_DRAFT",
    "fail_closed_verdict": "INDETERMINATE",
}

EXPECTED_PHASE0_LOCKS: dict[str, str] = {
    "architecture": "SPECIFIED_DRAFT",
    "implementation": "NOT_AUTHORIZED",
    "fabrication": "NOT_AUTHORIZED",
    "procurement": "NOT_AUTHORIZED",
    "lab_energization": "NOT_AUTHORIZED",
    "hse_clearance": "NOT_ESTABLISHED",
    "metrology_calibration": "NOT_VERIFIED",
    "supply_chain_qualification": "NOT_ESTABLISHED",
    "hardware_homologation": "NOT_ESTABLISHED",
    "field_deployment": "NOT_AUTHORIZED",
    "tests": "NOT_RUN",
    "freeze": "NOT_AUTHORIZED",
}

EXPECTED_FRONTMATTER_KEYS: frozenset[str] = frozenset(
    {
        *EXPECTED_FRONTMATTER_SCALARS.keys(),
        "phase0_locks",
        "domains",
        "invariants",
        "threats",
        "contracts_family",
        "immutable_aos_refs",
    }
)

EXPECTED_DOMAINS: tuple[str, ...] = tuple(f"H{i:02d}" for i in range(1, 6))
EXPECTED_INVARIANTS: tuple[str, ...] = tuple(f"HW-I{i:02d}" for i in range(1, 13))
EXPECTED_THREATS: tuple[str, ...] = tuple(f"HW-T{i:02d}" for i in range(1, 16))
EXPECTED_PHASES: tuple[str, ...] = tuple(f"F{i}" for i in range(0, 7))
EXPECTED_BLOCKERS: tuple[str, ...] = tuple(f"HW-B{i:02d}" for i in range(1, 11))

EXPECTED_ROOT_CONTRACT = "ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1"
EXPECTED_CHILD_CONTRACTS: tuple[str, ...] = (
    "ARKHE-HARDWARE-RD-HSE-METROLOGY-CONTRACT-v0.1",
    "ARKHE-HARDWARE-RD-DOMAINS-H01-H05-CONTRACT-v0.1",
    "ARKHE-HARDWARE-RD-SUPPLY-CHAIN-CONTRACT-v0.1",
)
EXPECTED_ALL_CONTRACTS: tuple[str, ...] = (EXPECTED_ROOT_CONTRACT, *EXPECTED_CHILD_CONTRACTS)

EXPECTED_IMMUTABLE_AOS_REFS: tuple[str, ...] = (
    "AOS-HW-001",
    "AOS-AUTH-001",
    "AOS-EFFECT-001",
    "AOS-RECOVERY-001",
    "AOS-PROVENANCE-001",
)

FORBIDDEN_PROMOTIONS: tuple[str, ...] = (
    "IMPLEMENTATION=AUTHORIZED",
    "FABRICATION=AUTHORIZED",
    "PROCUREMENT=AUTHORIZED",
    "LAB_ENERGIZATION=AUTHORIZED",
    "HSE_CLEARANCE=ESTABLISHED",
    "METROLOGY_CALIBRATION=VERIFIED",
    "SUPPLY_CHAIN_QUALIFICATION=ESTABLISHED",
    "HARDWARE_HOMOLOGATION=ESTABLISHED",
    "FIELD_DEPLOYMENT=AUTHORIZED",
    "TESTS=PASSED",
    "FREEZE=AUTHORIZED",
    "FREEZE_AUTHORIZED",
    "ARCHITECTURE=FROZEN",
)


class HardwareRdContractError(ValueError):
    """Erro fail-closed com veredito explícito INDETERMINATE."""

    verdict: str = "INDETERMINATE"

    def __init__(self, reason: str) -> None:
        super().__init__(f"INDETERMINATE (FAIL_CLOSED): {reason}")


def _require(condition: bool, message: str) -> None:
    """Asserção explícita imune a `PYTHONOPTIMIZE=1` (`-O`)."""
    if not condition:
        raise AssertionError(message)


def _parse_yaml_scalar(raw: str) -> Any:
    value = raw.strip()
    if not value:
        raise HardwareRdContractError("valor escalar YAML vazio não é permitido")
    if (value.startswith('"') and value.endswith('"')) or (
        value.startswith("'") and value.endswith("'")
    ):
        if len(value) < 2:
            raise HardwareRdContractError(f"string YAML malformada: {raw!r}")
        return value[1:-1]
    if value in ("true", "True"):
        return True
    if value in ("false", "False"):
        return False
    if re.fullmatch(r"-?[0-9]+", value):
        return int(value)
    return value


def _parse_yaml_block(
    lines: list[tuple[int, str]], start_idx: int, expected_indent: int
) -> tuple[Any, int]:
    if start_idx >= len(lines):
        raise HardwareRdContractError("bloco YAML aninhado ausente após chave")

    first_indent, first_content = lines[start_idx]
    if first_indent != expected_indent:
        raise HardwareRdContractError(
            f"indentação YAML inesperada: esperado {expected_indent}, obtido {first_indent}"
        )

    if first_content.startswith("- "):
        items: list[Any] = []
        idx = start_idx
        while idx < len(lines):
            indent, content = lines[idx]
            if indent < expected_indent:
                break
            if indent > expected_indent:
                raise HardwareRdContractError(
                    f"indentação excessiva em lista YAML na entrada {content!r}"
                )
            if not content.startswith("- "):
                raise HardwareRdContractError(
                    f"mistura inválida de lista e mapeamento YAML: {content!r}"
                )
            item_raw = content[2:].strip()
            items.append(_parse_yaml_scalar(item_raw))
            idx += 1
        return items, idx

    mapping: dict[str, Any] = {}
    idx = start_idx
    while idx < len(lines):
        indent, content = lines[idx]
        if indent < expected_indent:
            break
        if indent > expected_indent:
            raise HardwareRdContractError(
                f"indentação excessiva em mapeamento YAML na linha {content!r}"
            )
        if content.startswith("- "):
            raise HardwareRdContractError(
                f"item de lista inesperado dentro de mapeamento YAML: {content!r}"
            )
        if ":" not in content:
            raise HardwareRdContractError(f"linha YAML sem delimitador ':': {content!r}")
        key, _, rest = content.partition(":")
        key = key.strip()
        if not key:
            raise HardwareRdContractError(f"chave YAML vazia na linha {content!r}")
        if key in mapping:
            raise HardwareRdContractError(f"chave YAML duplicada detectada: {key!r}")

        rest_stripped = rest.strip()
        idx += 1
        if rest_stripped:
            mapping[key] = _parse_yaml_scalar(rest_stripped)
        else:
            if idx >= len(lines):
                raise HardwareRdContractError(f"chave YAML {key!r} sem bloco aninhado subsequente")
            next_indent, _ = lines[idx]
            if next_indent <= expected_indent:
                raise HardwareRdContractError(
                    f"chave YAML {key!r} exige bloco aninhado com indentação > {expected_indent}"
                )
            child_value, idx = _parse_yaml_block(lines, idx, next_indent)
            mapping[key] = child_value

    return mapping, idx


def parse_yaml_frontmatter(content: str) -> tuple[dict[str, Any], str]:
    """Extrai e valida estritamente o bloco YAML frontmatter de um documento Markdown."""
    raw_lines = content.splitlines()
    if not raw_lines or raw_lines[0].strip() != "---":
        raise HardwareRdContractError(
            "bloco YAML frontmatter obrigatório ausente na primeira linha ('---')"
        )

    closing_idx: int | None = None
    for idx in range(1, len(raw_lines)):
        if raw_lines[idx].strip() == "---":
            closing_idx = idx
            break

    if closing_idx is None:
        raise HardwareRdContractError(
            "delimitador de fechamento '---' do bloco YAML frontmatter ausente"
        )

    fm_lines: list[tuple[int, str]] = []
    for line_no, raw_line in enumerate(raw_lines[1:closing_idx], start=2):
        if "\t" in raw_line:
            raise HardwareRdContractError(
                f"caractere TAB proibido no frontmatter YAML (linha {line_no})"
            )
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent % 2 != 0:
            raise HardwareRdContractError(
                f"indentação YAML deve ser múltipla de 2 espaços (linha {line_no})"
            )
        fm_lines.append((indent, stripped))

    if not fm_lines:
        raise HardwareRdContractError("bloco YAML frontmatter vazio")

    parsed, consumed = _parse_yaml_block(fm_lines, 0, 0)
    if consumed != len(fm_lines) or not isinstance(parsed, dict):
        raise HardwareRdContractError("estrutura raiz do frontmatter YAML deve ser um mapeamento")

    body = "\n".join(raw_lines[closing_idx + 1 :])
    return parsed, body


def _extract_marked_block(body: str, block_name: str) -> str:
    begin_marker = f"<!-- BEGIN: {block_name} -->"
    end_marker = f"<!-- END: {block_name} -->"
    start = body.find(begin_marker)
    end = body.find(end_marker)
    if start == -1 or end == -1 or end <= start:
        raise HardwareRdContractError(
            f"marcadores BEGIN/END ausentes ou inválidos para {block_name}"
        )
    return body[start + len(begin_marker) : end]


def _parse_markdown_table_rows(block: str) -> list[list[str]]:
    rows: list[list[str]] = []
    header_seen = False
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        if all(set(cell) <= {"-", ":", " "} and "-" in cell for cell in cells):
            continue
        if not header_seen:
            header_seen = True
            continue
        rows.append(cells)
    return rows


def validate_hardware_rd_architecture_text(content: str) -> dict[str, Any]:
    """Valida frontmatter YAML e corpo Markdown de ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1."""
    if not content.strip():
        raise HardwareRdContractError("contrato normativo vazio")

    frontmatter, body = parse_yaml_frontmatter(content)

    # 1. Conjunto fechado de chaves raiz no frontmatter
    fm_keys = frozenset(frontmatter.keys())
    unknown_keys = sorted(fm_keys - EXPECTED_FRONTMATTER_KEYS)
    missing_keys = sorted(EXPECTED_FRONTMATTER_KEYS - fm_keys)
    if unknown_keys:
        raise HardwareRdContractError(
            f"chaves desconhecidas proibidas no frontmatter YAML: {unknown_keys}"
        )
    if missing_keys:
        raise HardwareRdContractError(
            f"chaves obrigatórias ausentes no frontmatter YAML: {missing_keys}"
        )

    for key, expected_val in EXPECTED_FRONTMATTER_SCALARS.items():
        actual = frontmatter.get(key)
        if actual != expected_val:
            raise HardwareRdContractError(
                f"frontmatter[{key!r}] divergente: esperado={expected_val!r}, obtido={actual!r}"
            )

    # 2. Travas epistêmicas de Fase 0 no frontmatter (conjunto fechado)
    locks = frontmatter.get("phase0_locks")
    if not isinstance(locks, dict):
        raise HardwareRdContractError("frontmatter['phase0_locks'] deve ser um mapeamento")
    lock_keys = frozenset(locks.keys())
    expected_lock_keys = frozenset(EXPECTED_PHASE0_LOCKS.keys())
    unknown_locks = sorted(lock_keys - expected_lock_keys)
    missing_locks = sorted(expected_lock_keys - lock_keys)
    if unknown_locks:
        raise HardwareRdContractError(f"chaves desconhecidas em phase0_locks: {unknown_locks}")
    if missing_locks:
        raise HardwareRdContractError(f"travas de Fase 0 ausentes em phase0_locks: {missing_locks}")
    for lock_key, expected_lock_val in EXPECTED_PHASE0_LOCKS.items():
        actual_lock_val = locks.get(lock_key)
        if actual_lock_val != expected_lock_val:
            raise HardwareRdContractError(
                f"trava de Fase 0 violada em phase0_locks[{lock_key!r}]: "
                f"esperado={expected_lock_val!r}, obtido={actual_lock_val!r}"
            )

    # 3. Listas normativas fechadas no frontmatter
    if tuple(frontmatter["domains"]) != EXPECTED_DOMAINS:
        raise HardwareRdContractError(
            f"domains divergentes no frontmatter: obtido={frontmatter['domains']!r}"
        )
    if tuple(frontmatter["invariants"]) != EXPECTED_INVARIANTS:
        raise HardwareRdContractError(
            f"invariants divergentes no frontmatter: obtido={frontmatter['invariants']!r}"
        )
    if tuple(frontmatter["threats"]) != EXPECTED_THREATS:
        raise HardwareRdContractError(
            f"threats divergentes no frontmatter: obtido={frontmatter['threats']!r}"
        )
    if tuple(frontmatter["immutable_aos_refs"]) != EXPECTED_IMMUTABLE_AOS_REFS:
        raise HardwareRdContractError(
            f"immutable_aos_refs divergentes no frontmatter: "
            f"obtido={frontmatter['immutable_aos_refs']!r}"
        )

    family = frontmatter["contracts_family"]
    if not isinstance(family, dict):
        raise HardwareRdContractError("contracts_family deve ser um mapeamento")
    if frozenset(family.keys()) != frozenset({"total", "root", "children"}):
        raise HardwareRdContractError(
            f"chaves inválidas em contracts_family: {sorted(family.keys())}"
        )
    if family["root"] != EXPECTED_ROOT_CONTRACT:
        raise HardwareRdContractError(f"contracts_family.root divergente: {family['root']!r}")
    if tuple(family["children"]) != EXPECTED_CHILD_CONTRACTS:
        raise HardwareRdContractError(
            f"contracts_family.children divergente: {family['children']!r}"
        )
    if family["total"] != 4 or 1 + len(family["children"]) != family["total"]:
        raise HardwareRdContractError(
            f"contracts_family.total deve ser 4 (1 raiz + 3 filhos), obtido={family['total']!r}"
        )

    # 4. Proibição de promoções prematuras no texto completo
    for forbidden in FORBIDDEN_PROMOTIONS:
        if forbidden in content:
            raise HardwareRdContractError(
                f"promoção prematura proibida detectada no documento: {forbidden!r}"
            )

    # 5. Paridade entre frontmatter YAML e blocos normativos do corpo Markdown
    state_block = _extract_marked_block(body, "HW-EPISTEMIC-STATE")
    for lock_key, expected_lock_val in EXPECTED_PHASE0_LOCKS.items():
        token = f"{lock_key.upper()}={expected_lock_val}"
        if f"`{token}`" not in state_block:
            raise HardwareRdContractError(
                f"trava obrigatória ausente no bloco HW-EPISTEMIC-STATE: {token}"
            )

    family_rows = _parse_markdown_table_rows(_extract_marked_block(body, "HW-CONTRACTS-FAMILY"))
    body_contracts = tuple(row[1].strip("`") for row in family_rows if len(row) >= 4)
    if body_contracts != EXPECTED_ALL_CONTRACTS:
        raise HardwareRdContractError(
            f"tabela HW-CONTRACTS-FAMILY diverge do frontmatter: {body_contracts!r}"
        )

    domain_rows = _parse_markdown_table_rows(_extract_marked_block(body, "HW-DOMAINS"))
    body_domains = tuple(row[0].strip("`") for row in domain_rows if len(row) >= 4)
    if body_domains != EXPECTED_DOMAINS:
        raise HardwareRdContractError(f"tabela HW-DOMAINS diverge do frontmatter: {body_domains!r}")

    inv_rows = _parse_markdown_table_rows(_extract_marked_block(body, "HW-INVARIANTS"))
    body_invariants = tuple(row[0].strip("`") for row in inv_rows if len(row) >= 2)
    if body_invariants != EXPECTED_INVARIANTS:
        raise HardwareRdContractError(
            f"tabela HW-INVARIANTS diverge do frontmatter: {body_invariants!r}"
        )

    threat_rows = _parse_markdown_table_rows(_extract_marked_block(body, "HW-THREATS"))
    body_threats = tuple(row[0].strip("`") for row in threat_rows if len(row) >= 3)
    if body_threats != EXPECTED_THREATS:
        raise HardwareRdContractError(f"tabela HW-THREATS diverge do frontmatter: {body_threats!r}")

    phase_rows = _parse_markdown_table_rows(_extract_marked_block(body, "HW-PHASES"))
    body_phases = tuple(row[0].strip("`") for row in phase_rows if len(row) >= 4)
    if body_phases != EXPECTED_PHASES:
        raise HardwareRdContractError(f"tabela HW-PHASES divergente: obtido={body_phases!r}")
    for row in phase_rows:
        phase_id = row[0].strip("`")
        status = row[-1].strip("`")
        expected_status = "ACTIVE_DRAFT" if phase_id == "F0" else "BLOCKED"
        if status != expected_status:
            raise HardwareRdContractError(
                f"fase {phase_id} deve estar em {expected_status!r}, obtido={status!r}"
            )

    blocker_rows = _parse_markdown_table_rows(_extract_marked_block(body, "HW-BLOCKERS"))
    body_blockers = tuple(row[0].strip("`") for row in blocker_rows if len(row) >= 4)
    if body_blockers != EXPECTED_BLOCKERS:
        raise HardwareRdContractError(f"tabela HW-BLOCKERS divergente: obtido={body_blockers!r}")
    for row in blocker_rows:
        blocker_id = row[0].strip("`")
        status = row[-1].strip("`")
        if status != "BLOCKED":
            raise HardwareRdContractError(
                f"bloqueio {blocker_id} deve permanecer BLOCKED na Fase 0, obtido={status!r}"
            )

    return frontmatter


def validate_hardware_rd_architecture_contract(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Lê e valida o contrato em disco em modo fail-closed."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise HardwareRdContractError(f"contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")
    return validate_hardware_rd_architecture_text(contract_path.read_text(encoding="utf-8"))


def _copy_contract_to_tmp(tmp_path: Path) -> Path:
    dest = tmp_path / CONTRACT_REL_PATH
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    return dest


def test_markdown_frontmatter_enforces_phase0_locks(tmp_path: Path) -> None:
    """Teste consumidor obrigatório: falha se deletado ou se qualquer trava de Fase 0 falhar."""
    # 1. Contrato real em disco passa e retorna todas as 12 travas de Fase 0
    frontmatter = validate_hardware_rd_architecture_contract(REPO_ROOT)
    _require(
        frontmatter["phase0_locks"] == EXPECTED_PHASE0_LOCKS,
        "phase0_locks do contrato em disco deve corresponder exatamente às 12 travas de Fase 0",
    )

    # 2. Deleção do contrato falha fechado com INDETERMINATE
    with pytest.raises(HardwareRdContractError, match="INDETERMINATE") as exc_del:
        validate_hardware_rd_architecture_contract(tmp_path)
    _require(exc_del.value.verdict == "INDETERMINATE", "veredito esperado INDETERMINATE")

    original = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")

    # 3. Remoção do bloco YAML frontmatter falha fechado
    _, body_only = parse_yaml_frontmatter(original)
    dest = _copy_contract_to_tmp(tmp_path)
    dest.write_text(body_only.lstrip("\n"), encoding="utf-8")
    with pytest.raises(HardwareRdContractError, match="INDETERMINATE"):
        validate_hardware_rd_architecture_contract(tmp_path)

    # 4. Promoção prematura ou remoção individual de cada uma das 12 travas no frontmatter falha fechado
    for lock_key, expected_val in EXPECTED_PHASE0_LOCKS.items():
        mutated = original.replace(
            f"  {lock_key}: {expected_val}\n",
            f"  {lock_key}: AUTHORIZED\n",
            1,
        )
        _require(mutated != original, f"mutação não aplicada para trava {lock_key}")
        dest.write_text(mutated, encoding="utf-8")
        with pytest.raises(HardwareRdContractError, match="INDETERMINATE") as exc_lock:
            validate_hardware_rd_architecture_contract(tmp_path)
        _require(exc_lock.value.verdict == "INDETERMINATE", "veredito esperado INDETERMINATE")

        removed = original.replace(f"  {lock_key}: {expected_val}\n", "", 1)
        dest.write_text(removed, encoding="utf-8")
        with pytest.raises(HardwareRdContractError, match="INDETERMINATE"):
            validate_hardware_rd_architecture_contract(tmp_path)

    # 5. Chave desconhecida em phase0_locks ou na raiz do frontmatter falha fechado
    extra_lock = original.replace(
        "  freeze: NOT_AUTHORIZED\n",
        "  freeze: NOT_AUTHORIZED\n  bypass_gate: true\n",
        1,
    )
    dest.write_text(extra_lock, encoding="utf-8")
    with pytest.raises(HardwareRdContractError, match="INDETERMINATE"):
        validate_hardware_rd_architecture_contract(tmp_path)

    extra_root = original.replace(
        "fail_closed_verdict: INDETERMINATE\n",
        "fail_closed_verdict: INDETERMINATE\nundocumented_field: true\n",
        1,
    )
    dest.write_text(extra_root, encoding="utf-8")
    with pytest.raises(HardwareRdContractError, match="INDETERMINATE"):
        validate_hardware_rd_architecture_contract(tmp_path)


def test_frontmatter_and_body_parity_fail_closed(tmp_path: Path) -> None:
    """Divergência entre frontmatter e corpo em H01..H05, HW-I01..I12, HW-T01..T15 ou bloqueios falha."""
    original = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    dest = _copy_contract_to_tmp(tmp_path)

    mutations: tuple[tuple[str, str], ...] = (
        ("  - H05\n", ""),
        ("  - HW-I12\n", ""),
        ("  - HW-T15\n", ""),
        ("| `HW-I12` |", "| `HW-I99` |"),
        ("| `HW-T15` |", "| `HW-T99` |"),
        ("| `H05` |", "| `H99` |"),
        ("| `HW-B10` |", "| `HW-B99` |"),
        (
            "| `HW-B10` | Portão de homologação final e congelamento normativo (`FREEZE`) não autorizado. | Fechar `HW-B01..HW-B09` e emitir relatório formal de homologação. | `BLOCKED` |",
            "| `HW-B10` | Portão de homologação final e congelamento normativo (`FREEZE`) não autorizado. | Fechar `HW-B01..HW-B09` e emitir relatório formal de homologação. | `CLOSED` |",
        ),
        ("IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"),
    )

    for old, new in mutations:
        mutated = original.replace(old, new, 1)
        _require(mutated != original, f"mutação de paridade não encontrada: {old!r}")
        dest.write_text(mutated, encoding="utf-8")
        with pytest.raises(HardwareRdContractError, match="INDETERMINATE"):
            validate_hardware_rd_architecture_contract(tmp_path)


def test_yaml_frontmatter_parser_rejects_adversarial_inputs() -> None:
    """Parser YAML stdlib rejeita chaves duplicadas, tabs, indentação ímpar e bloco aberto."""
    adversarial_cases: tuple[str, ...] = (
        "# Sem frontmatter\n",
        "---\ndocument_id: A\n",
        "---\ndocument_id: A\ndocument_id: B\n---\n",
        "---\nphase0_locks:\n\tfreeze: NOT_AUTHORIZED\n---\n",
        "---\nphase0_locks:\n   freeze: NOT_AUTHORIZED\n---\n",
        "---\nphase0_locks:\n---\n",
        "---\nlinha_sem_dois_pontos\n---\n",
    )
    for raw in adversarial_cases:
        with pytest.raises(HardwareRdContractError, match="INDETERMINATE"):
            parse_yaml_frontmatter(raw)


def test_contracts_guard_workflow_discovers_hardware_rd_suite() -> None:
    """Confirma que .github/workflows/contracts-guard.yml descobre automaticamente esta suíte."""
    workflow = (REPO_ROOT / WORKFLOW_REL_PATH).read_text(encoding="utf-8")
    _require(
        "docs/contracts/**" in workflow, "contracts-guard.yml deve monitorar docs/contracts/**"
    )
    _require(
        "test_*contract*.py" in workflow,
        "contracts-guard.yml deve executar o padrão test_*contract*.py",
    )
    matched = sorted(p.name for p in (REPO_ROOT / "tests").glob("test_*contract*.py"))
    _require(
        Path(__file__).name in matched,
        f"{Path(__file__).name} deve ser descoberto pelo padrão test_*contract*.py",
    )
