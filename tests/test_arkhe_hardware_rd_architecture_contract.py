"""Suíte consumidora fail-closed para ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.

Valida diretamente do disco ambos os artefatos normativos do contrato raiz de Fase 0:
1. `docs/contracts/ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.md` — contrato normativo em
   Markdown com bloco YAML frontmatter, travas epistêmicas de Fase 0 e paridade
   entre frontmatter e tabelas do corpo Markdown (`H01..H05`, `HW-I01..I12`,
   `HW-T01..T15`, `F0..F6` e `HW-B01..B10`), com veredito *fail-closed* `INDETERMINATE`.
2. `docs/contracts/ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.schema.json` — contrato raiz
   JSON Schema Draft 2020-12 e seus `$defs` embutidos de segurança laboratorial (HSE),
   metrologia/calibração, ensaio independente e proveniência/PI (`LaboratoryHseSafetySpec`,
   `MetrologyCalibrationSpec`, `IndependentTestingSpec` e `ProvenanceIpSpec`), incluindo
   composição somente leitura por `$ref` com `docs/contracts/AOS-PROVENANCE-001.schema.json`,
   distinção explícita frente ao e-stop em software (`hardware_stop_sink_contract.rs`)
   e bloqueio *fail-closed* de autovalidação e autoridade do AACA.

Compatível com o ambiente enxuto de `.github/workflows/contracts-guard.yml`
(biblioteca padrão do Python + `pytest`, com validação cruzada opcional via
`jsonschema` quando instalado no CI).
"""

from __future__ import annotations

import ast
import copy
import json
import re
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

try:
    import jsonschema
    from referencing import Registry, Resource
except ImportError:  # pragma: no cover - ambiente local sem jsonschema usa avaliador stdlib
    jsonschema = None  # type: ignore[assignment]
    Registry = None  # type: ignore[assignment,misc]
    Resource = None  # type: ignore[assignment,misc]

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
    "internal_lab_capability": "NOT_ESTABLISHED",
    "external_research_network": "NOT_ESTABLISHED",
    "partnerships": "NOT_ESTABLISHED",
    "facilities": "NOT_INVENTORIED",
    "equipment": "NOT_INVENTORIED",
    "partner_integration_contract": "SPECIFIED_DRAFT",
    "calibration_evidence_contract": "SPECIFIED_DRAFT",
    "digital_twin_handshake": "SPECIFIED_DRAFT",
    "schemas": "NOT_IMPLEMENTED",
    "implementation": "NOT_AUTHORIZED",
    "physical_tests": "NOT_AUTHORIZED",
    "tests": "NOT_RUN",
    "industrial_validation": "NOT_ESTABLISHED",
    "homologation": "NOT_ESTABLISHED",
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
EXPECTED_INVARIANTS: tuple[str, ...] = tuple(f"HW-I{i:02d}" for i in range(1, 21))
EXPECTED_THREATS: tuple[str, ...] = tuple(f"HW-T{i:02d}" for i in range(1, 23))
EXPECTED_PHASES: tuple[str, ...] = tuple(f"F{i}" for i in range(0, 7))
EXPECTED_BLOCKERS: tuple[str, ...] = tuple(f"HW-B{i:02d}" for i in range(1, 11))

EXPECTED_ROOT_CONTRACT = "ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1"
EXPECTED_CHILD_CONTRACTS: tuple[str, ...] = (
    "ARKHE-HARDWARE-RD-HSE-METROLOGY-CONTRACT-v0.1",
    "ARKHE-HARDWARE-RD-DOMAINS-H01-H05-CONTRACT-v0.1",
    "ARKHE-HARDWARE-RD-SUPPLY-CHAIN-CONTRACT-v0.1",
    "ARKHE-HARDWARE-PARTNER-INTEGRATION-CONTRACT-v0.1",
    "ARKHE-HARDWARE-CALIBRATION-EVIDENCE-CONTRACT-v0.1",
    "ARKHE-HARDWARE-DIGITAL-TWIN-HANDSHAKE-v0.1",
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
    "ARCHITECTURE=FROZEN",
    "INTERNAL_LAB_CAPABILITY=ESTABLISHED",
    "EXTERNAL_RESEARCH_NETWORK=ESTABLISHED",
    "PARTNERSHIPS=ESTABLISHED",
    "FACILITIES=INVENTORIED",
    "EQUIPMENT=INVENTORIED",
    "PARTNER_INTEGRATION_CONTRACT=FROZEN",
    "PARTNER_INTEGRATION_CONTRACT=AUTHORIZED",
    "CALIBRATION_EVIDENCE_CONTRACT=FROZEN",
    "CALIBRATION_EVIDENCE_CONTRACT=VERIFIED",
    "DIGITAL_TWIN_HANDSHAKE=FROZEN",
    "DIGITAL_TWIN_HANDSHAKE=AUTHORIZED",
    "SCHEMAS=IMPLEMENTED",
    "IMPLEMENTATION=AUTHORIZED",
    "PHYSICAL_TESTS=AUTHORIZED",
    "TESTS=PASSED",
    "INDUSTRIAL_VALIDATION=ESTABLISHED",
    "HOMOLOGATION=ESTABLISHED",
    "FREEZE=AUTHORIZED",
    "FREEZE_AUTHORIZED",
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
    if family["total"] != 7 or 1 + len(family["children"]) != family["total"]:
        raise HardwareRdContractError(
            f"contracts_family.total deve ser 7 (1 raiz + 6 filhos/autônomos), obtido={family['total']!r}"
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

    ssot_block = _extract_marked_block(body, "HW-SSOT-PRECEDENCE")
    for required_modular_ref in (
        "ARKHE-HARDWARE-PARTNER-INTEGRATION-CONTRACT-v0.1.schema.json",
        "ARKHE-HARDWARE-CALIBRATION-EVIDENCE-CONTRACT-v0.1.schema.json",
        "ARKHE-HARDWARE-DIGITAL-TWIN-HANDSHAKE-v0.1.schema.json",
        "ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1.schema.json",
        "ARKHE-HARDWARE-INGESTION-STATE-MACHINE-v0.1.schema.json",
    ):
        if required_modular_ref not in ssot_block:
            raise HardwareRdContractError(
                f"nota HW-SSOT-PRECEDENCE ausente de referência modular obrigatória: "
                f"{required_modular_ref}"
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
    # 1. Contrato real em disco passa e retorna todas as 16 travas de Fase 0
    frontmatter = validate_hardware_rd_architecture_contract(REPO_ROOT)
    _require(
        len(frontmatter["phase0_locks"]) == 16
        and frontmatter["phase0_locks"] == EXPECTED_PHASE0_LOCKS,
        "phase0_locks do contrato em disco deve corresponder exatamente às 16 travas de Fase 0",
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
        ("  - HW-I20\n", ""),
        ("  - HW-T22\n", ""),
        ("| `HW-I20` |", "| `HW-I99` |"),
        ("| `HW-T22` |", "| `HW-T99` |"),
        ("| `H05` |", "| `H99` |"),
        ("| `HW-B10` |", "| `HW-B99` |"),
        (
            "| `HW-B10` | Portão de homologação final e congelamento normativo (`FREEZE`) não autorizado. | Fechar `HW-B01..HW-B09` e emitir relatório formal de homologação. | `BLOCKED` |",
            "| `HW-B10` | Portão de homologação final e congelamento normativo (`FREEZE`) não autorizado. | Fechar `HW-B01..HW-B09` e emitir relatório formal de homologação. | `CLOSED` |",
        ),
        ("IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"),
        ("PARTNER_INTEGRATION_CONTRACT=SPECIFIED_DRAFT", "PARTNER_INTEGRATION_CONTRACT=AUTHORIZED"),
        ("CALIBRATION_EVIDENCE_CONTRACT=SPECIFIED_DRAFT", "CALIBRATION_EVIDENCE_CONTRACT=VERIFIED"),
        ("SCHEMAS=NOT_IMPLEMENTED", "SCHEMAS=IMPLEMENTED"),
        ("DIGITAL_TWIN_HANDSHAKE=SPECIFIED_DRAFT", "DIGITAL_TWIN_HANDSHAKE=AUTHORIZED"),
        ("HOMOLOGATION=NOT_ESTABLISHED", "HOMOLOGATION=ESTABLISHED"),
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


SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.schema.json")
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")
PARTNER_INTEGRATION_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-HARDWARE-PARTNER-INTEGRATION-CONTRACT-v0.1.schema.json"
)
CALIBRATION_EVIDENCE_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-HARDWARE-CALIBRATION-EVIDENCE-CONTRACT-v0.1.schema.json"
)
DIGITAL_TWIN_HANDSHAKE_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-HARDWARE-DIGITAL-TWIN-HANDSHAKE-v0.1.schema.json"
)

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.schema.json"
)
EXPECTED_PROVENANCE_REF = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
EXPECTED_PARTNER_INTEGRATION_REF = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-PARTNER-INTEGRATION-CONTRACT-v0.1.schema.json"
)
EXPECTED_CALIBRATION_EVIDENCE_REF = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-CALIBRATION-EVIDENCE-CONTRACT-v0.1.schema.json"
)
EXPECTED_DIGITAL_TWIN_HANDSHAKE_REF = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-DIGITAL-TWIN-HANDSHAKE-v0.1.schema.json"
)
EXPECTED_AUTONOMOUS_SUBCONTRACT_REFS: dict[str, str] = {
    "partner_integration_contract": EXPECTED_PARTNER_INTEGRATION_REF,
    "calibration_evidence_contract": EXPECTED_CALIBRATION_EVIDENCE_REF,
    "digital_twin_handshake": EXPECTED_DIGITAL_TWIN_HANDSHAKE_REF,
}
FORBIDDEN_DUPLICATED_SUBCONTRACT_DEFS: tuple[str, ...] = (
    "PartnerIntegrationTestCase",
    "CalibrationEvidenceTestCase",
    "DigitalTwinTestCase",
    "PARTNER_INTEGRATION_CONTRACT",
    "CALIBRATION_EVIDENCE_CONTRACT",
    "DigitalTwinDigestChain",
    "TripartiteDecisionSeparation",
    "DIGITAL_TWIN_HANDSHAKE",
)
REQUIRED_EMBEDDED_DEFS: tuple[str, ...] = (
    "AuthorityBoundary",
    "LaboratoryHseSafetySpec",
    "MetrologyCalibrationSpec",
    "IndependentTestingSpec",
    "ProvenanceIpSpec",
)


def _json_equal(left: Any, right: Any) -> bool:
    """Compara valores JSON preservando distinção estrita entre bool e int/float."""
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left is right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _json_equal(a, b) for a, b in zip(left, right, strict=True)
        )
    if isinstance(left, dict):
        if set(left.keys()) != set(right.keys()):
            return False
        return all(_json_equal(left[k], right[k]) for k in left)
    return bool(left == right)


def _matches_json_type(value: Any, expected_type: str) -> bool:
    """Valida o tipo primitivo JSON Schema excluindo bool de integer/number."""
    if expected_type == "null":
        return value is None
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    return False


def _resolve_json_pointer(root_schema: dict[str, Any], pointer: str) -> dict[str, Any]:
    """Resolve ponteiro JSON local (`#/$defs/...`) em modo fail-closed."""
    if not pointer.startswith("#/"):
        raise ValueError(f"FAIL_CLOSED: ponteiro JSON não suportado: {pointer!r}")
    current: Any = root_schema
    for raw_part in pointer[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or part not in current:
            raise ValueError(f"FAIL_CLOSED: referência local inexistente: {pointer!r}")
        current = current[part]
    if not isinstance(current, dict):
        raise ValueError(f"FAIL_CLOSED: alvo de referência não é objeto de schema: {pointer!r}")
    return current


def _parse_strict_rfc3339_utc(value: str) -> datetime | None:
    """Analisa timestamp RFC 3339 UTC estrito (ex.: rejeita 2026-02-30)."""
    if not value.endswith("Z"):
        return None
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return None


def _ecma_pattern_to_python(pattern: str) -> str:
    """Converte âncora `$` não escapada fora de `[...]` em `\\Z` (paridade ECMA-262)."""
    out: list[str] = []
    in_char_class = False
    char_class_pos = 0
    escaped = False
    for ch in pattern:
        if escaped:
            out.append(ch)
            escaped = False
            if in_char_class:
                char_class_pos += 1
        elif ch == "\\":
            out.append(ch)
            escaped = True
        elif in_char_class:
            out.append(ch)
            if ch == "]" and char_class_pos > 0:
                in_char_class = False
            elif ch == "^" and char_class_pos == 0:
                pass
            else:
                char_class_pos += 1
        elif ch == "[":
            in_char_class = True
            char_class_pos = 0
            out.append(ch)
        elif ch == "$":
            out.append(r"\Z")
        else:
            out.append(ch)
    return "".join(out)


def evaluate_schema(
    instance: Any,
    subschema: dict[str, Any],
    *,
    root_schema: dict[str, Any],
    registry: dict[str, dict[str, Any]],
    path: str = "$",
) -> list[str]:
    """Avaliador JSON Schema Draft 2020-12 em Python stdlib (fail-closed)."""
    errors: list[str] = []

    if "$ref" in subschema:
        ref = subschema["$ref"]
        if not isinstance(ref, str):
            return [f"{path}: $ref inválido {ref!r}"]
        if ref.startswith("#/"):
            target = _resolve_json_pointer(root_schema, ref)
            errors.extend(
                evaluate_schema(
                    instance,
                    target,
                    root_schema=root_schema,
                    registry=registry,
                    path=path,
                )
            )
        elif ref in registry:
            target_root = registry[ref]
            errors.extend(
                evaluate_schema(
                    instance,
                    target_root,
                    root_schema=target_root,
                    registry=registry,
                    path=path,
                )
            )
        else:
            return [f"{path}: $ref externo não registrado em modo offline: {ref!r}"]

    if "type" in subschema:
        expected = subschema["type"]
        allowed_types = [expected] if isinstance(expected, str) else list(expected)
        if not any(_matches_json_type(instance, t) for t in allowed_types):
            errors.append(
                f"{path}: tipo inválido (esperado {expected!r}, obtido {type(instance).__name__})"
            )
            return errors

    if "const" in subschema and not _json_equal(instance, subschema["const"]):
        errors.append(
            f"{path}: valor divergente de const {subschema['const']!r} (obtido {instance!r})"
        )

    if "enum" in subschema:
        if not any(_json_equal(instance, candidate) for candidate in subschema["enum"]):
            errors.append(
                f"{path}: valor {instance!r} fora do enum permitido {subschema['enum']!r}"
            )

    if "not" in subschema:
        not_errors = evaluate_schema(
            instance,
            subschema["not"],
            root_schema=root_schema,
            registry=registry,
            path=path,
        )
        if not not_errors:
            errors.append(f"{path}: valor {instance!r} proibido por restrição 'not'")

    if isinstance(instance, str):
        if "minLength" in subschema and len(instance) < subschema["minLength"]:
            errors.append(f"{path}: comprimento menor que minLength={subschema['minLength']}")
        if "maxLength" in subschema and len(instance) > subschema["maxLength"]:
            errors.append(f"{path}: comprimento maior que maxLength={subschema['maxLength']}")
        if (
            "pattern" in subschema
            and re.search(_ecma_pattern_to_python(subschema["pattern"]), instance) is None
        ):
            errors.append(
                f"{path}: string {instance!r} não satisfaz pattern {subschema['pattern']!r}"
            )
        if subschema.get("format") == "date-time" and _parse_strict_rfc3339_utc(instance) is None:
            errors.append(f"{path}: timestamp RFC 3339 UTC inválido: {instance!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in subschema and instance < subschema["minimum"]:
            errors.append(f"{path}: valor {instance!r} menor que minimum={subschema['minimum']}")
        if "maximum" in subschema and instance > subschema["maximum"]:
            errors.append(f"{path}: valor {instance!r} maior que maximum={subschema['maximum']}")
        if "exclusiveMinimum" in subschema and instance <= subschema["exclusiveMinimum"]:
            errors.append(
                f"{path}: valor {instance!r} não satisfaz "
                f"exclusiveMinimum={subschema['exclusiveMinimum']}"
            )
        if "exclusiveMaximum" in subschema and instance >= subschema["exclusiveMaximum"]:
            errors.append(
                f"{path}: valor {instance!r} não satisfaz "
                f"exclusiveMaximum={subschema['exclusiveMaximum']}"
            )

    if isinstance(instance, list):
        if "minItems" in subschema and len(instance) < subschema["minItems"]:
            errors.append(f"{path}: lista com {len(instance)} itens (< {subschema['minItems']})")
        if "maxItems" in subschema and len(instance) > subschema["maxItems"]:
            errors.append(f"{path}: lista com {len(instance)} itens (> {subschema['maxItems']})")
        if subschema.get("uniqueItems") is True:
            for idx, item in enumerate(instance):
                for prev in instance[:idx]:
                    if _json_equal(item, prev):
                        errors.append(f"{path}[{idx}]: item duplicado {item!r}")
                        break
        if "items" in subschema and isinstance(subschema["items"], dict):
            for idx, item in enumerate(instance):
                errors.extend(
                    evaluate_schema(
                        item,
                        subschema["items"],
                        root_schema=root_schema,
                        registry=registry,
                        path=f"{path}[{idx}]",
                    )
                )
        if "contains" in subschema and isinstance(subschema["contains"], dict):
            if not any(
                not evaluate_schema(
                    item,
                    subschema["contains"],
                    root_schema=root_schema,
                    registry=registry,
                    path=f"{path}[{idx}]",
                )
                for idx, item in enumerate(instance)
            ):
                errors.append(f"{path}: lista não contém item compatível com 'contains'")

    if isinstance(instance, dict):
        for req_key in subschema.get("required", ()):
            if req_key not in instance:
                errors.append(f"{path}: propriedade obrigatória ausente: {req_key!r}")
        properties = subschema.get("properties", {})
        for key, value in instance.items():
            if key in properties:
                errors.extend(
                    evaluate_schema(
                        value,
                        properties[key],
                        root_schema=root_schema,
                        registry=registry,
                        path=f"{path}.{key}",
                    )
                )
            elif subschema.get("additionalProperties") is False:
                errors.append(f"{path}: propriedade adicional proibida: {key!r}")

    if "allOf" in subschema:
        for idx, branch in enumerate(subschema["allOf"]):
            errors.extend(
                evaluate_schema(
                    instance,
                    branch,
                    root_schema=root_schema,
                    registry=registry,
                    path=f"{path}<allOf[{idx}]>",
                )
            )

    if "oneOf" in subschema:
        matches = 0
        for branch in subschema["oneOf"]:
            branch_errors = evaluate_schema(
                instance,
                branch,
                root_schema=root_schema,
                registry=registry,
                path=path,
            )
            if not branch_errors:
                matches += 1
        if matches != 1:
            errors.append(f"{path}: esperado exatamente 1 casamento em oneOf, obtidos {matches}")

    if "if" in subschema:
        if_errors = evaluate_schema(
            instance,
            subschema["if"],
            root_schema=root_schema,
            registry=registry,
            path=path,
        )
        if not if_errors and "then" in subschema:
            errors.extend(
                evaluate_schema(
                    instance,
                    subschema["then"],
                    root_schema=root_schema,
                    registry=registry,
                    path=path,
                )
            )
        elif if_errors and "else" in subschema:
            errors.extend(
                evaluate_schema(
                    instance,
                    subschema["else"],
                    root_schema=root_schema,
                    registry=registry,
                    path=path,
                )
            )

    return errors


def _validate_with_jsonschema_if_available(
    instance: dict[str, Any],
    schema: dict[str, Any],
    registry_map: dict[str, dict[str, Any]],
) -> list[str] | None:
    """Valida adicionalmente com jsonschema Draft202012Validator quando instalado."""
    if jsonschema is None or Registry is None or Resource is None:
        return None
    resources = [(uri, Resource.from_contents(doc)) for uri, doc in registry_map.items()]
    ref_registry = Registry().with_resources(resources)
    format_checker = jsonschema.FormatChecker()

    @format_checker.checks("date-time")
    def _check_date_time(value: object) -> bool:
        return isinstance(value, str) and _parse_strict_rfc3339_utc(value) is not None

    validator = jsonschema.Draft202012Validator(
        schema,
        registry=ref_registry,
        format_checker=format_checker,
    )
    return [err.message for err in validator.iter_errors(instance)]


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    """Garante recursivamente que todos os objetos estruturais declaram additionalProperties: false."""
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            errors.append(f"{path}: objeto estrutural sem additionalProperties: false")
        for key, value in node.items():
            if key in ("if", "then", "else", "contains", "x-arkhe-contract", "x-aos-contract"):
                continue
            _check_closed_objects(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", errors)


def validate_cross_field_invariants(record: dict[str, Any]) -> list[str]:
    """Valida invariantes relacionais entre campos (independência de papéis e vigência de calibração)."""
    errors: list[str] = []

    hse = record.get("hse_safety", {})
    if isinstance(hse, dict) and hse.get("safety_officer_identity_ref") == hse.get(
        "operator_identity_ref"
    ):
        errors.append(
            "hse_safety: safety_officer_identity_ref deve diferir de operator_identity_ref"
        )

    testing = record.get("independent_testing", {})
    if isinstance(testing, dict) and testing.get("producer_team_identity_ref") == testing.get(
        "independent_lab_identity_ref"
    ):
        errors.append(
            "independent_testing: independent_lab_identity_ref deve diferir de "
            "producer_team_identity_ref"
        )

    prov_ip = record.get("provenance_ip", {})
    prov = prov_ip.get("provenance", {}) if isinstance(prov_ip, dict) else {}
    if (
        isinstance(prov, dict)
        and prov.get("schema_version") == "aos.ucf.provenance.v0.1"
        and prov.get("executor_identity_ref") == prov.get("independent_verifier_identity_ref")
    ):
        errors.append(
            "provenance_ip.provenance: independent_verifier_identity_ref deve diferir de "
            "executor_identity_ref"
        )

    metrology = record.get("metrology_calibration", {})
    if isinstance(metrology, dict):
        cal_at = metrology.get("calibrated_at_utc")
        valid_until = metrology.get("calibration_valid_until_utc")
        if isinstance(cal_at, str) and isinstance(valid_until, str):
            dt_cal = _parse_strict_rfc3339_utc(cal_at)
            dt_until = _parse_strict_rfc3339_utc(valid_until)
            if dt_cal is not None and dt_until is not None and dt_until <= dt_cal:
                errors.append(
                    "metrology_calibration: calibration_valid_until_utc deve ser posterior a "
                    "calibrated_at_utc"
                )

    partner_contract = record.get("partner_integration_contract", {})
    if isinstance(partner_contract, dict):
        partner_profile = partner_contract.get("partner_profile", {})
        indep = partner_contract.get("independence_boundary", {})
        if (
            isinstance(partner_profile, dict)
            and isinstance(indep, dict)
            and partner_profile.get("partner_entity_id") is not None
            and partner_profile.get("partner_entity_id")
            == indep.get("independent_verifier_entity_id")
        ):
            errors.append(
                "partner_integration_contract: independent_verifier_entity_id deve diferir de "
                "partner_entity_id"
            )

    cal_contract = record.get("calibration_evidence_contract", {})
    if isinstance(cal_contract, dict):
        trace = cal_contract.get("traceability_chain", {})
        if isinstance(trace, dict):
            cal_at = trace.get("calibrated_at_utc")
            valid_until = trace.get("calibration_valid_until_utc")
            if isinstance(cal_at, str) and isinstance(valid_until, str):
                dt_cal = _parse_strict_rfc3339_utc(cal_at)
                dt_until = _parse_strict_rfc3339_utc(valid_until)
                if dt_cal is not None and dt_until is not None and dt_until <= dt_cal:
                    errors.append(
                        "calibration_evidence_contract: calibration_valid_until_utc deve ser "
                        "posterior a calibrated_at_utc"
                    )

    return errors


def _load_schema_and_registry(
    schema_path: Path | None = None,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Carrega o contrato raiz e o registro offline com AOS-PROVENANCE-001 e os 3 contratos autônomos."""
    target_schema = schema_path or (REPO_ROOT / SCHEMA_REL_PATH)
    provenance_path = REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH
    if not target_schema.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: schema ausente em {target_schema}")
    if not provenance_path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: AOS-PROVENANCE-001 ausente em {provenance_path}")

    schema = json.loads(target_schema.read_text(encoding="utf-8"))
    provenance_schema = json.loads(provenance_path.read_text(encoding="utf-8"))
    registry: dict[str, dict[str, Any]] = {
        schema["$id"]: schema,
        provenance_schema["$id"]: provenance_schema,
    }
    for rel_path in (
        PARTNER_INTEGRATION_SCHEMA_REL_PATH,
        CALIBRATION_EVIDENCE_SCHEMA_REL_PATH,
        DIGITAL_TWIN_HANDSHAKE_SCHEMA_REL_PATH,
    ):
        sub_path = REPO_ROOT / rel_path
        if not sub_path.is_file():
            raise FileNotFoundError(f"FAIL_CLOSED: contrato autônomo ausente em {sub_path}")
        sub_schema = json.loads(sub_path.read_text(encoding="utf-8"))
        registry[sub_schema["$id"]] = sub_schema
    return schema, registry


def _valid_provenance_v01() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.1 (AOS-EFFECT-HASH-1)."""
    return {
        "schema_version": "aos.ucf.provenance.v0.1",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-hwrd-0001",
        "hash_chain_profile": "AOS-EFFECT-HASH-1",
        "previous_record_digest": "sha256:" + "0" * 64,
        "current_record_digest": "sha256:" + "1" * 64,
        "external_checkpoint_digest": "sha256:" + "2" * 64,
        "executor_identity_ref": "hwrd-lab-executor-01",
        "independent_verifier_identity_ref": "hwrd-external-verifier-02",
        "self_verification_allowed": False,
        "fail_closed_on_fork_or_wal_corruption": True,
        "wal_tail_truncation_audit_required": True,
        "risk_tier": "R3",
        "recorded_at_utc": "2026-12-30T10:05:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_provenance_v04() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.4 (integridade vs confiança)."""
    return {
        "schema_version": "aos.ucf.provenance.v0.4",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-hwrd-0002",
        "artifact_digest": "blake3:" + "a" * 64,
        "integrity": "INTACT",
        "trust": "TRUSTED_ANCHOR",
        "scope_of_assertion": {
            "asserted_claims": ["BOM_DIGEST_INTACT", "LAB_REPORT_ANCHORED"],
            "excluded_claims": ["FIELD_QUALIFICATION_NOT_ASSERTED"],
            "trust_anchor_ref": "arkhe-hwrd-root-anchor-v1",
            "integrity_implies_trust": False,
        },
        "evaluated_at_utc": "2026-12-30T10:15:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_architecture_record(
    *,
    phase: str = "PHASE_0_SPECIFICATION",
    reproducibility_status: str = "NOT_RUN",
    provenance: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Monta registro válido completo de ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1."""
    return {
        "schema_version": "arkhe.hardware_rd.architecture.v0.1",
        "contract_id": "ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1",
        "architecture_record_id": "hwrd-arch-2026-0001",
        "phase": phase,
        "freeze_gate_status": "NOT_AUTHORIZED",
        "authority_boundary": {
            "authority_eligible": False,
            "approving_authority": "ActionGate",
            "mutated_by": "hwrd-governance-steward-01",
            "aaca_role": "READ_ONLY_OBSERVER",
            "aaca_can_approve_or_mutate": False,
            "self_validation_allowed": False,
        },
        "hse_safety": {
            "plane_refs": ["P2", "P8"],
            "hazard_classes": ["ELECTRICAL_HIGH_VOLTAGE", "OPTICAL_LASER"],
            "physical_estop_interlock_required": True,
            "software_estop_only_sufficient": False,
            "software_estop_reference": "kernel/arkhe-gate/tests/hardware_stop_sink_contract.rs",
            "fail_closed_deenergize_on_interlock_fault": True,
            "safety_officer_signoff_required": True,
            "safety_officer_identity_ref": "hse-officer-external-01",
            "operator_identity_ref": "bench-operator-07",
            "self_signoff_allowed": False,
            "aaca_hse_override_allowed": False,
            "sop_document_digest": "sha256:" + "3" * 64,
            "incident_containment_mode": "FAIL_CLOSED_HALT",
        },
        "metrology_calibration": {
            "plane_refs": ["P5"],
            "traceability_standard": "ISO_IEC_17025_ACCREDITED",
            "calibration_certificate_id": "cert-iso17025-2026-091",
            "calibration_certificate_digest": "sha256:" + "4" * 64,
            "calibration_lab_identity_ref": "inmetro-accredited-lab-04",
            "calibrated_at_utc": "2026-06-01T12:00:00Z",
            "calibration_valid_until_utc": "2027-06-01T12:00:00Z",
            "expired_calibration_action": "FAIL_CLOSED_REJECT",
            "uncertainty_budget_declared": True,
            "coverage_factor_k": 2.0,
            "expanded_uncertainty_spec": "+/- 0.05 mV (k=2, confiança aproximada de 95% conforme GUM)",
            "self_calibration_for_qualification_allowed": False,
            "aaca_can_waive_calibration": False,
            "uncalibrated_measurement_authority_eligible": False,
        },
        "independent_testing": {
            "plane_refs": ["P6"],
            "test_protocol_id": "proto-hwrd-bench-v0.1",
            "test_protocol_digest": "sha256:" + "5" * 64,
            "producer_team_identity_ref": "hwrd-design-team-alpha",
            "independent_lab_identity_ref": "external-metrology-test-lab-09",
            "self_validation_allowed": False,
            "organizational_independence_verified": True,
            "blind_sample_or_artifact_digest": "blake3:" + "6" * 64,
            "reproducibility_status": reproducibility_status,
            "aaca_observation_mode": "READ_ONLY_OBSERVER",
            "aaca_can_issue_pass_verdict": False,
            "simulation_substitutes_physical_test": False,
        },
        "provenance_ip": {
            "plane_refs": ["P1", "P9"],
            "provenance": provenance if provenance is not None else _valid_provenance_v01(),
            "provenance_composition_mode": "READ_ONLY_REF",
            "ip_license_profile": "OPEN_HARDWARE_CERN_OHL_S_V2",
            "clean_room_ip_attestation_digest": "sha256:" + "7" * 64,
            "third_party_ip_encumbered": False,
            "export_control_reviewed": True,
            "self_attestation_ip_clearance_allowed": False,
            "aaca_can_grant_ip_clearance": False,
            "bom_manifest_digest": "blake3:" + "8" * 64,
        },
        "recorded_at_utc": "2026-12-30T10:30:00Z",
        "immutable_contract_refs": {
            "provenance_contract_id": EXPECTED_PROVENANCE_REF,
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _evaluate_both(
    instance: dict[str, Any],
    schema: dict[str, Any],
    registry: dict[str, dict[str, Any]],
) -> list[str]:
    """Executa avaliador stdlib e cruza com jsonschema quando disponível."""
    stdlib_errors = evaluate_schema(
        instance,
        schema,
        root_schema=schema,
        registry=registry,
    )
    js_errors = _validate_with_jsonschema_if_available(instance, schema, registry)
    if js_errors is not None:
        _require(
            bool(stdlib_errors) == bool(js_errors),
            f"Divergência entre avaliador stdlib ({stdlib_errors}) e jsonschema ({js_errors})",
        )
    return stdlib_errors


def test_hardware_rd_architecture_contract_structure_and_positive_records() -> None:
    """Verifica estrutura fechada do contrato raiz, $defs embutidos e registros positivos."""
    schema, registry = _load_schema_and_registry()

    _require(
        schema["$schema"] == EXPECTED_DRAFT,
        'Falha de asserção de contrato: schema["$schema"] == EXPECTED_DRAFT',
    )
    _require(
        schema["$id"] == EXPECTED_SCHEMA_ID,
        'Falha de asserção de contrato: schema["$id"] == EXPECTED_SCHEMA_ID',
    )
    _require(
        schema["additionalProperties"] is False,
        'Falha de asserção de contrato: schema["additionalProperties"] is False',
    )

    meta = schema["x-arkhe-contract"]
    _require(
        meta["contract_id"] == "ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1",
        'Falha de asserção de contrato: meta["contract_id"] == "ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1"',
    )
    _require(
        meta["freeze_gate"] == "NOT_AUTHORIZED",
        'Falha de asserção de contrato: meta["freeze_gate"] == "NOT_AUTHORIZED"',
    )
    _require(
        meta["reference_boundaries"]["software_estop_substitutes_physical_hse"] is False,
        'Falha de asserção de contrato: meta["reference_boundaries"]["software_estop_substitutes_physical_hse"] is False',
    )
    _require(
        set(meta["planes_coupled"]) == {"P1", "P2", "P5", "P6", "P8", "P9"},
        'Falha de asserção de contrato: set(meta["planes_coupled"]) == {"P1", "P2", "P5", "P6", "P8", "P9"}',
    )

    defs = schema.get("$defs", {})
    for required_def in REQUIRED_EMBEDDED_DEFS:
        _require(required_def in defs, f"$defs obrigatório ausente: {required_def}")

    # Confirma composição somente leitura com AOS-PROVENANCE-001 via $ref direto.
    provenance_prop = defs["ProvenanceIpSpec"]["properties"]["provenance"]
    _require(
        provenance_prop["$ref"] == EXPECTED_PROVENANCE_REF,
        'Falha de asserção de contrato: provenance_prop["$ref"] == EXPECTED_PROVENANCE_REF',
    )

    closed_errors: list[str] = []
    _check_closed_objects(schema, "$", closed_errors)
    _require(closed_errors == [], f"Objetos abertos encontrados: {closed_errors}")

    # Registro positivo Fase 0 + AOS-PROVENANCE-001 v0.1 (AOS-EFFECT-HASH-1).
    rec_phase0 = _valid_architecture_record(
        phase="PHASE_0_SPECIFICATION",
        reproducibility_status="NOT_RUN",
        provenance=_valid_provenance_v01(),
    )
    _require(
        _evaluate_both(rec_phase0, schema, registry) == [],
        "Falha de asserção de contrato: _evaluate_both(rec_phase0, schema, registry) == []",
    )
    _require(
        validate_cross_field_invariants(rec_phase0) == [],
        "Falha de asserção de contrato: validate_cross_field_invariants(rec_phase0) == []",
    )

    # Registro positivo Fase 1 + AOS-PROVENANCE-001 v0.4 (integridade vs confiança).
    rec_phase1 = _valid_architecture_record(
        phase="PHASE_1_BENCH_QUALIFICATION",
        reproducibility_status="BENCH_PRELIMINARY",
        provenance=_valid_provenance_v04(),
    )
    _require(
        _evaluate_both(rec_phase1, schema, registry) == [],
        "Falha de asserção de contrato: _evaluate_both(rec_phase1, schema, registry) == []",
    )
    _require(
        validate_cross_field_invariants(rec_phase1) == [],
        "Falha de asserção de contrato: validate_cross_field_invariants(rec_phase1) == []",
    )


def test_hse_metrology_defs_block_self_validation_and_aaca_authority() -> None:
    """Teste consumidor fail-closed: bloqueia autovalidação, autoridade do AACA e bypass de HSE/metrologia."""
    schema, registry = _load_schema_and_registry()

    # Garante que os quatro $defs embutidos não podem ser removidos silenciosamente.
    for required_def in (
        "LaboratoryHseSafetySpec",
        "MetrologyCalibrationSpec",
        "IndependentTestingSpec",
        "ProvenanceIpSpec",
    ):
        _require(
            required_def in schema.get("$defs", {}),
            f"FAIL_CLOSED: $defs/{required_def} removido do contrato raiz",
        )

    def _mutate(
        fn: Callable[[dict[str, Any]], None],
        *,
        base_provenance: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        record = _valid_architecture_record(provenance=base_provenance)
        fn(record)
        return record

    negative_cases: list[tuple[str, dict[str, Any]]] = [
        # 1. Bloqueio de autovalidação em todos os $defs e no $ref de AOS-PROVENANCE-001.
        (
            "authority_boundary.self_validation_allowed=True",
            _mutate(lambda r: r["authority_boundary"].update({"self_validation_allowed": True})),
        ),
        (
            "hse_safety.self_signoff_allowed=True",
            _mutate(lambda r: r["hse_safety"].update({"self_signoff_allowed": True})),
        ),
        (
            "metrology_calibration.self_calibration_for_qualification_allowed=True",
            _mutate(
                lambda r: r["metrology_calibration"].update(
                    {"self_calibration_for_qualification_allowed": True}
                )
            ),
        ),
        (
            "independent_testing.self_validation_allowed=True",
            _mutate(lambda r: r["independent_testing"].update({"self_validation_allowed": True})),
        ),
        (
            "independent_testing.organizational_independence_verified=False",
            _mutate(
                lambda r: r["independent_testing"].update(
                    {"organizational_independence_verified": False}
                )
            ),
        ),
        (
            "provenance_ip.self_attestation_ip_clearance_allowed=True",
            _mutate(
                lambda r: r["provenance_ip"].update({"self_attestation_ip_clearance_allowed": True})
            ),
        ),
        (
            "provenance_ip.provenance.self_verification_allowed=True (AOS-PROVENANCE-001)",
            _mutate(
                lambda r: r["provenance_ip"]["provenance"].update(
                    {"self_verification_allowed": True}
                ),
                base_provenance=_valid_provenance_v01(),
            ),
        ),
        # 2. Bloqueio de qualquer autoridade de aprovação, dispensa ou mutação pelo AACA.
        (
            "authority_boundary.authority_eligible=True",
            _mutate(lambda r: r["authority_boundary"].update({"authority_eligible": True})),
        ),
        (
            "authority_boundary.approving_authority=AACA",
            _mutate(lambda r: r["authority_boundary"].update({"approving_authority": "AACA"})),
        ),
        (
            "authority_boundary.mutated_by=AACA",
            _mutate(lambda r: r["authority_boundary"].update({"mutated_by": "AACA"})),
        ),
        (
            "authority_boundary.mutated_by=AGI.go",
            _mutate(lambda r: r["authority_boundary"].update({"mutated_by": "AGI.go"})),
        ),
        (
            "authority_boundary.aaca_role=APPROVER",
            _mutate(lambda r: r["authority_boundary"].update({"aaca_role": "APPROVER"})),
        ),
        (
            "authority_boundary.aaca_can_approve_or_mutate=True",
            _mutate(lambda r: r["authority_boundary"].update({"aaca_can_approve_or_mutate": True})),
        ),
        (
            "hse_safety.aaca_hse_override_allowed=True",
            _mutate(lambda r: r["hse_safety"].update({"aaca_hse_override_allowed": True})),
        ),
        (
            "hse_safety.safety_officer_identity_ref=AACA",
            _mutate(lambda r: r["hse_safety"].update({"safety_officer_identity_ref": "AACA"})),
        ),
        (
            "metrology_calibration.aaca_can_waive_calibration=True",
            _mutate(
                lambda r: r["metrology_calibration"].update({"aaca_can_waive_calibration": True})
            ),
        ),
        (
            "metrology_calibration.calibration_lab_identity_ref=AACA",
            _mutate(
                lambda r: r["metrology_calibration"].update(
                    {"calibration_lab_identity_ref": "AACA"}
                )
            ),
        ),
        (
            "independent_testing.aaca_observation_mode=VERDICT_AUTHORITY",
            _mutate(
                lambda r: r["independent_testing"].update(
                    {"aaca_observation_mode": "VERDICT_AUTHORITY"}
                )
            ),
        ),
        (
            "independent_testing.aaca_can_issue_pass_verdict=True",
            _mutate(
                lambda r: r["independent_testing"].update({"aaca_can_issue_pass_verdict": True})
            ),
        ),
        (
            "independent_testing.independent_lab_identity_ref=AACA",
            _mutate(
                lambda r: r["independent_testing"].update({"independent_lab_identity_ref": "AACA"})
            ),
        ),
        (
            "provenance_ip.aaca_can_grant_ip_clearance=True",
            _mutate(lambda r: r["provenance_ip"].update({"aaca_can_grant_ip_clearance": True})),
        ),
        # 3. Travas HSE além do e-stop em software, metrologia fail-closed e disciplina de Fase 0.
        (
            "hse_safety.software_estop_only_sufficient=True",
            _mutate(lambda r: r["hse_safety"].update({"software_estop_only_sufficient": True})),
        ),
        (
            "hse_safety.physical_estop_interlock_required=False",
            _mutate(lambda r: r["hse_safety"].update({"physical_estop_interlock_required": False})),
        ),
        (
            "hse_safety.fail_closed_deenergize_on_interlock_fault=False",
            _mutate(
                lambda r: r["hse_safety"].update(
                    {"fail_closed_deenergize_on_interlock_fault": False}
                )
            ),
        ),
        (
            "metrology_calibration.expired_calibration_action=ALLOW_WITH_WARNING",
            _mutate(
                lambda r: r["metrology_calibration"].update(
                    {"expired_calibration_action": "ALLOW_WITH_WARNING"}
                )
            ),
        ),
        (
            "metrology_calibration.uncertainty_budget_declared=False",
            _mutate(
                lambda r: r["metrology_calibration"].update({"uncertainty_budget_declared": False})
            ),
        ),
        (
            "metrology_calibration.uncalibrated_measurement_authority_eligible=True",
            _mutate(
                lambda r: r["metrology_calibration"].update(
                    {"uncalibrated_measurement_authority_eligible": True}
                )
            ),
        ),
        (
            "independent_testing.simulation_substitutes_physical_test=True",
            _mutate(
                lambda r: r["independent_testing"].update(
                    {"simulation_substitutes_physical_test": True}
                )
            ),
        ),
        (
            "PHASE_0_SPECIFICATION com reproducibility_status=INDEPENDENTLY_REPRODUCED",
            _mutate(
                lambda r: r["independent_testing"].update(
                    {"reproducibility_status": "INDEPENDENTLY_REPRODUCED"}
                )
            ),
        ),
        (
            "freeze_gate_status=AUTHORIZED",
            _mutate(lambda r: r.update({"freeze_gate_status": "AUTHORIZED"})),
        ),
        (
            "provenance_ip.provenance_composition_mode=MUTABLE_COPY",
            _mutate(
                lambda r: r["provenance_ip"].update({"provenance_composition_mode": "MUTABLE_COPY"})
            ),
        ),
        (
            "provenance v0.4 integrity_implies_trust=True (AOS-PROVENANCE-001)",
            _mutate(
                lambda r: r["provenance_ip"]["provenance"]["scope_of_assertion"].update(
                    {"integrity_implies_trust": True}
                ),
                base_provenance=_valid_provenance_v04(),
            ),
        ),
        (
            "propriedade adicional proibida em hse_safety",
            _mutate(lambda r: r["hse_safety"].update({"unexpected_field": True})),
        ),
        (
            "data calendárica inválida em metrology_calibration.calibrated_at_utc",
            _mutate(
                lambda r: r["metrology_calibration"].update(
                    {"calibrated_at_utc": "2026-02-30T10:00:00Z"}
                )
            ),
        ),
    ]

    for label, mutated_record in negative_cases:
        errors = _evaluate_both(mutated_record, schema, registry)
        _require(errors, f"FAIL_CLOSED: caso negativo '{label}' foi aceito indevidamente")

    # 4. Invariantes relacionais (identidades iguais ou calibração expirada antes da emissão).
    same_hse = _mutate(
        lambda r: r["hse_safety"].update({"safety_officer_identity_ref": "bench-operator-07"})
    )
    _require(
        validate_cross_field_invariants(same_hse),
        "Falha de asserção de contrato: validate_cross_field_invariants(same_hse)",
    )

    same_lab = _mutate(
        lambda r: r["independent_testing"].update(
            {"independent_lab_identity_ref": "hwrd-design-team-alpha"}
        )
    )
    _require(
        validate_cross_field_invariants(same_lab),
        "Falha de asserção de contrato: validate_cross_field_invariants(same_lab)",
    )

    same_verifier = _mutate(
        lambda r: r["provenance_ip"]["provenance"].update(
            {"independent_verifier_identity_ref": "hwrd-lab-executor-01"}
        ),
        base_provenance=_valid_provenance_v01(),
    )
    _require(
        validate_cross_field_invariants(same_verifier),
        "Falha de asserção de contrato: validate_cross_field_invariants(same_verifier)",
    )

    inverted_cal = _mutate(
        lambda r: r["metrology_calibration"].update(
            {
                "calibrated_at_utc": "2026-12-30T12:00:00Z",
                "calibration_valid_until_utc": "2026-12-29T12:00:00Z",
            }
        )
    )
    _require(
        validate_cross_field_invariants(inverted_cal),
        "Falha de asserção de contrato: validate_cross_field_invariants(inverted_cal)",
    )


def test_fails_closed_when_schema_or_provenance_ref_missing_or_tampered(tmp_path: Path) -> None:
    """Garante falha fechada quando o schema não existe ou o $ref de proveniência é adulterado."""
    with pytest.raises(FileNotFoundError, match="FAIL_CLOSED"):
        _load_schema_and_registry(tmp_path / "nao_existe.schema.json")

    schema, registry = _load_schema_and_registry()
    tampered_schema = copy.deepcopy(schema)
    tampered_schema["$defs"]["ProvenanceIpSpec"]["properties"]["provenance"]["$ref"] = (
        "https://example.invalid/tampered/AOS-PROVENANCE-001.schema.json"
    )
    record = _valid_architecture_record()
    errors = evaluate_schema(
        record,
        tampered_schema,
        root_schema=tampered_schema,
        registry=registry,
    )
    _require(
        any("$ref externo não registrado" in err for err in errors),
        'Falha de asserção de contrato: any("$ref externo não registrado" in err for err in errors)',
    )


AOS_HW_SCHEMA_REL_PATH = Path("docs/contracts/AOS-HW-001.schema.json")
AOS_PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")

EXPECTED_AOS_HW_ID = "https://arkhe.computer/schemas/aos/v1/AOS-HW-001.schema.json"
EXPECTED_AOS_PROVENANCE_ID = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"

EXPECTED_NORMATIVE_STATUS: dict[str, str] = {
    "ARCHITECTURE": "SPECIFIED_DRAFT",
    "INTERNAL_LAB_CAPABILITY": "NOT_ESTABLISHED",
    "EXTERNAL_RESEARCH_NETWORK": "NOT_ESTABLISHED",
    "PARTNERSHIPS": "NOT_ESTABLISHED",
    "FACILITIES": "NOT_INVENTORIED",
    "EQUIPMENT": "NOT_INVENTORIED",
    "PARTNER_INTEGRATION_CONTRACT": "SPECIFIED_DRAFT",
    "CALIBRATION_EVIDENCE_CONTRACT": "SPECIFIED_DRAFT",
    "DIGITAL_TWIN_HANDSHAKE": "SPECIFIED_DRAFT",
    "SCHEMAS": "NOT_IMPLEMENTED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "PHYSICAL_TESTS": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN",
    "INDUSTRIAL_VALIDATION": "NOT_ESTABLISHED",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "FREEZE": "NOT_AUTHORIZED",
}

PREMATURE_PROMOTION_CASES: tuple[tuple[str, str], ...] = (
    ("ARCHITECTURE", "FROZEN"),
    ("INTERNAL_LAB_CAPABILITY", "ESTABLISHED"),
    ("EXTERNAL_RESEARCH_NETWORK", "ESTABLISHED"),
    ("PARTNERSHIPS", "ESTABLISHED"),
    ("FACILITIES", "INVENTORIED"),
    ("EQUIPMENT", "INVENTORIED"),
    ("PARTNER_INTEGRATION_CONTRACT", "FROZEN"),
    ("CALIBRATION_EVIDENCE_CONTRACT", "FROZEN"),
    ("DIGITAL_TWIN_HANDSHAKE", "FROZEN"),
    ("SCHEMAS", "IMPLEMENTED"),
    ("IMPLEMENTATION", "AUTHORIZED"),
    ("PHYSICAL_TESTS", "AUTHORIZED"),
    ("TESTS", "PASSED"),
    ("INDUSTRIAL_VALIDATION", "ESTABLISHED"),
    ("HOMOLOGATION", "ESTABLISHED"),
    ("FREEZE", "AUTHORIZED"),
)

LEGACY_NON_CANONICAL_NORMATIVE_KEYS: tuple[str, ...] = (
    "Estado",
    "HSE_CLEARANCE",
    "CALIBRATION_EVIDENCE",
    "PARTNER_INTEGRATION",
)

EXPECTED_PI_TEST_IDS: tuple[str, ...] = tuple(f"PI-T{idx:03d}" for idx in range(1, 11))
EXPECTED_CAL_TEST_IDS: tuple[str, ...] = tuple(f"CAL-T{idx:03d}" for idx in range(1, 11))
EXPECTED_DT_TEST_IDS: tuple[str, ...] = tuple(f"DT-T{idx:03d}" for idx in range(1, 13))

EXPECTED_PLANS: tuple[str, ...] = tuple(f"P{idx}" for idx in range(1, 11))
EXPECTED_MODULES: tuple[str, ...] = tuple(f"M{idx:02d}" for idx in range(1, 31))
EXPECTED_VERIFICATION_TRACKS: tuple[str, ...] = tuple(f"VT{idx:02d}" for idx in range(1, 11))
EXPECTED_MATURITY_STATES: tuple[str, ...] = tuple(f"H{idx}" for idx in range(0, 7))
EXPECTED_DEPLOYMENT_PHASES: tuple[str, ...] = tuple(f"Fase {idx}" for idx in range(0, 6))


def _load_root_schema(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Carrega o schema raiz de arquitetura de P&D de Hardware em modo fail-closed."""
    schema_path = repo_root / SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema ausente: {SCHEMA_REL_PATH.as_posix()}")
    return json.loads(schema_path.read_text(encoding="utf-8"))


def _valid_partner_integration_contract() -> dict[str, Any]:
    """Retorna instância válida do contrato autônomo ARKHE-HARDWARE-PARTNER-INTEGRATION-CONTRACT-v0.1."""
    return {
        "schema_version": "arkhe.hardware_rd.partner_integration.v0.1",
        "contract_id": "ARKHE-HARDWARE-PARTNER-INTEGRATION-CONTRACT-v0.1",
        "integration_record_id": "hwrd-pi-2026-0001",
        "epistemic_status": "SPECIFIED_DRAFT",
        "phase0_locks": {
            "PARTNER_INTEGRATION_CONTRACT": "SPECIFIED_DRAFT",
            "PARTNER_INTEGRATION": "NOT_AUTHORIZED",
            "PARTNERSHIPS": "NOT_ESTABLISHED",
            "FABRICATION": "NOT_AUTHORIZED",
            "FREEZE": "NOT_AUTHORIZED",
            "authority_eligible": False,
        },
        "partner_profile": {
            "partner_entity_id": "external-foundry-partner-01",
            "partner_role": "FOUNDRY",
            "contract_scope_digest": "sha256:" + "3" * 64,
            "nda_and_escrow_verified": True,
            "export_control_cleared": True,
            "agreement_valid_from_utc": "2026-01-01T00:00:00Z",
            "agreement_valid_until_utc": "2027-01-01T00:00:00Z",
        },
        "independence_boundary": {
            "arkhe_sponsor_entity_id": "arkhe-hardware-lab-sponsor-01",
            "independent_verifier_entity_id": "external-accredited-verifier-09",
            "partner_participation_counts_as_independent_validation": False,
            "partner_can_self_certify": False,
            "aaca_role": "READ_ONLY_OBSERVER",
            "aaca_can_approve_partner": False,
        },
        "ip_and_transfer_controls": {
            "pre_transfer_ip_registered": True,
            "ip_registration_digest": "sha256:" + "4" * 64,
            "hbom_manifest_digest": "blake3:" + "5" * 64,
            "sample_custody_seal_digest": "sha256:" + "6" * 64,
            "raw_secrets_excluded": True,
        },
        "provenance": _valid_provenance_v01(),
        "recorded_at_utc": "2026-12-30T10:30:00Z",
        "immutable_contract_refs": {
            "architecture_contract_id": EXPECTED_SCHEMA_ID,
            "hw_contract_id": EXPECTED_AOS_HW_ID,
            "provenance_contract_id": EXPECTED_PROVENANCE_REF,
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_calibration_evidence_contract() -> dict[str, Any]:
    """Retorna instância válida do contrato autônomo ARKHE-HARDWARE-CALIBRATION-EVIDENCE-CONTRACT-v0.1."""
    return {
        "schema_version": "arkhe.hardware_rd.calibration_evidence.v0.1",
        "contract_id": "ARKHE-HARDWARE-CALIBRATION-EVIDENCE-CONTRACT-v0.1",
        "calibration_evidence_id": "hwrd-cal-2026-0001",
        "epistemic_status": "SPECIFIED_DRAFT",
        "phase0_locks": {
            "CALIBRATION_EVIDENCE_CONTRACT": "SPECIFIED_DRAFT",
            "CALIBRATION_EVIDENCE": "NOT_VERIFIED",
            "METROLOGY_CALIBRATION": "NOT_VERIFIED",
            "PHYSICAL_TESTS": "NOT_AUTHORIZED",
            "FREEZE": "NOT_AUTHORIZED",
            "authority_eligible": False,
        },
        "instrument_identity": {
            "instrument_id": "inst-vna-0042",
            "serial_number": "SN-VNA-2026-8841",
            "asset_class": "VNA",
            "firmware_digest": "sha256:" + "3" * 64,
        },
        "traceability_chain": {
            "traceability_standard": "ISO_IEC_17025_ACCREDITED",
            "nmi_reference_standard_id": "INMETRO-RF-STD-2026-07",
            "calibration_lab_entity_id": "inmetro-accredited-lab-04",
            "operator_entity_id": "arkhe-bench-operator-07",
            "certificate_id": "CERT-ISO17025-2026-991",
            "certificate_digest": "sha256:" + "4" * 64,
            "calibrated_at_utc": "2026-06-01T12:00:00Z",
            "calibration_valid_until_utc": "2027-06-01T12:00:00Z",
            "expired_calibration_action": "FAIL_CLOSED_REJECT",
            "self_calibration_for_qualification_allowed": False,
        },
        "uncertainty_budget": {
            "gum_compliant": True,
            "coverage_factor_k": 2.0,
            "confidence_level_pct": 95.45,
            "expanded_uncertainty_spec": "+/- 0.08 dB em S21 (10 MHz..40 GHz, k=2, GUM)",
            "ambient_temperature_c": 23.0,
            "relative_humidity_pct": 45.0,
            "raw_measurement_digest": "blake3:" + "5" * 64,
            "destructive_raw_edit_allowed": False,
        },
        "authority_boundary": {
            "aaca_role": "READ_ONLY_OBSERVER",
            "aaca_can_waive_calibration": False,
            "uncalibrated_measurement_authority_eligible": False,
        },
        "provenance": _valid_provenance_v01(),
        "recorded_at_utc": "2026-12-30T10:30:00Z",
        "immutable_contract_refs": {
            "architecture_contract_id": EXPECTED_SCHEMA_ID,
            "hw_contract_id": EXPECTED_AOS_HW_ID,
            "provenance_contract_id": EXPECTED_PROVENANCE_REF,
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_digital_twin_handshake() -> dict[str, Any]:
    """Retorna instância válida do contrato autônomo ARKHE-HARDWARE-DIGITAL-TWIN-HANDSHAKE-v0.1."""
    return {
        "schema_version": "arkhe.hardware_rd.digital_twin_handshake.v0.1",
        "contract_id": "ARKHE-HARDWARE-DIGITAL-TWIN-HANDSHAKE-v0.1",
        "handshake_id": "hwrd-dt-2026-0001",
        "epistemic_status": "SPECIFIED_DRAFT",
        "phase0_locks": {
            "DIGITAL_TWIN_HANDSHAKE": "SPECIFIED_DRAFT",
            "LAB_ENERGIZATION": "NOT_AUTHORIZED",
            "PHYSICAL_TESTS": "NOT_AUTHORIZED",
            "FREEZE": "NOT_AUTHORIZED",
            "authority_eligible": False,
        },
        "twin_identity": {
            "twin_model_id": "twin-h03-thermal-fem",
            "twin_model_version": "v0.1.0-draft",
            "twin_model_digest": "sha256:" + "3" * 64,
            "target_hardware_domain": "H03",
            "physical_asset_id": "bench-power-stage-01",
            "calibration_evidence_ref": "hwrd-cal-2026-0001",
            "calibration_evidence_digest": "blake3:" + "4" * 64,
        },
        "epistemic_boundary": {
            "simulation_promotes_to_physical_evidence": False,
            "twin_can_actuate_physical_hardware": False,
            "telemetry_grants_authority": False,
            "agi_runtime_required_for_failsafe": False,
            "physical_estop_override_allowed": False,
        },
        "sync_and_drift_guard": {
            "handshake_state": "SPECIFIED_ONLY",
            "lease_issued_at_utc": "2026-12-30T10:00:00Z",
            "lease_expires_at_utc": "2026-12-30T11:00:00Z",
            "max_drift_tolerance_sigma": 2.0,
            "observed_drift_sigma": 0.4,
            "on_drift_breach_action": "FAIL_CLOSED_HOLD",
            "on_lease_expiry_action": "FAIL_CLOSED_HALT",
            "on_calibration_expiry_action": "FAIL_CLOSED_HOLD",
        },
        "authority_boundary": {
            "approving_authority": "ActionGate",
            "aaca_role": "READ_ONLY_OBSERVER",
            "aaca_can_authorize_handshake": False,
            "operator_entity_id": "arkhe-twin-operator-01",
            "independent_verifier_entity_id": "external-metrology-verifier-09",
        },
        "provenance": _valid_provenance_v01(),
        "recorded_at_utc": "2026-12-30T10:30:00Z",
        "immutable_contract_refs": {
            "architecture_contract_id": EXPECTED_SCHEMA_ID,
            "calibration_evidence_contract_id": EXPECTED_CALIBRATION_EVIDENCE_REF,
            "hw_contract_id": EXPECTED_AOS_HW_ID,
            "provenance_contract_id": EXPECTED_PROVENANCE_REF,
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _phase0_reference_payload() -> dict[str, Any]:
    """Constrói o payload de referência completo e válido para Fase 0."""
    return {
        "schema_version": "arkhe.hardware_rd.architecture.v0.1",
        "contract_id": "ARKHE-HARDWARE-R&D-ARCHITECTURE-v0.1",
        "normative_status": dict(EXPECTED_NORMATIVE_STATUS),
        "institutional_model": {
            "internal_unit": "Arkhe Hardware Laboratory",
            "external_network": "Arkhe Hardware Research Network",
            "partner_participation_is_independent_validation": False,
        },
        "plans": [
            {
                "id": plan_id,
                "name": f"Plano Arquitetural {plan_id}",
                "scope": f"Escopo normativo de Fase 0 para {plan_id}.",
            }
            for plan_id in EXPECTED_PLANS
        ],
        "modules": [
            {
                "id": module_id,
                "plan_id": EXPECTED_PLANS[idx % len(EXPECTED_PLANS)],
                "name": f"Módulo de Hardware {module_id}",
                "responsibility": f"Responsabilidade normativa do módulo {module_id} na Fase 0.",
            }
            for idx, module_id in enumerate(EXPECTED_MODULES)
        ],
        "invariants": [
            {
                "id": inv_id,
                "statement": f"Invariante normativo fail-closed {inv_id} da Fase 0.",
                "enforcement_mode": "FAIL_CLOSED_CI",
            }
            for inv_id in EXPECTED_INVARIANTS
        ],
        "threats": [
            {
                "id": threat_id,
                "description": f"Ameaça normativa catalogada {threat_id} em P&D de Hardware.",
                "mitigated_by_invariants": [EXPECTED_INVARIANTS[idx % len(EXPECTED_INVARIANTS)]],
            }
            for idx, threat_id in enumerate(EXPECTED_THREATS)
        ],
        "verification_tracks": [
            {
                "id": track_id,
                "name": f"Trilha de Verificação {track_id}",
                "target_scope": f"Escopo de verificação normativa para {track_id}.",
            }
            for track_id in EXPECTED_VERIFICATION_TRACKS
        ],
        "maturity_states": [
            {
                "id": state_id,
                "label": f"Estado de Maturidade {state_id}",
                "entry_criteria": f"Critérios normativos de entrada para o estado {state_id}.",
            }
            for state_id in EXPECTED_MATURITY_STATES
        ],
        "deployment_phases": [
            {
                "id": phase_id,
                "label": f"Implantação {phase_id}",
                "authorization_gate": f"Portão de autorização fail-closed da {phase_id}.",
            }
            for phase_id in EXPECTED_DEPLOYMENT_PHASES
        ],
        "boundaries": {
            "canonical_schemas_policy": "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
            "replaces_canonical_aos_schemas": False,
            "canonical_schema_refs": {
                "aos_hw_001": {
                    "schema_path": "docs/contracts/AOS-HW-001.schema.json",
                    "schema_id": EXPECTED_AOS_HW_ID,
                    "access_mode": "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
                },
                "aos_provenance_001": {
                    "schema_path": "docs/contracts/AOS-PROVENANCE-001.schema.json",
                    "schema_id": EXPECTED_AOS_PROVENANCE_ID,
                    "access_mode": "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
                },
            },
            "aaca_role": "SCIENTIFIC_ENGINEERING_OBSERVATION_ONLY",
            "aaca_hse_authority": False,
            "aaca_metrology_certifier": False,
        },
        "partner_integration_contract": _valid_partner_integration_contract(),
        "calibration_evidence_contract": _valid_calibration_evidence_contract(),
        "digital_twin_handshake": _valid_digital_twin_handshake(),
    }


def _validate_errors(
    schema: dict[str, Any],
    payload: dict[str, Any],
    registry: dict[str, dict[str, Any]] | None = None,
) -> list[str]:
    """Executa avaliador stdlib + Draft202012Validator (quando instalado) com registro offline."""
    if registry is None:
        _, registry = _load_schema_and_registry()
    return _evaluate_both(payload, schema, registry)


def test_meta_schema_and_phase0_reference_payload() -> None:
    """Valida meta-schema Draft 2020-12, fechamento de objetos e payload de referência Fase 0."""
    schema, registry = _load_schema_and_registry()

    _require(
        schema.get("$schema") == EXPECTED_DRAFT,
        'Falha de asserção de contrato: schema.get("$schema") == EXPECTED_DRAFT',
    )
    _require(
        schema.get("$id") == EXPECTED_SCHEMA_ID,
        'Falha de asserção de contrato: schema.get("$id") == EXPECTED_SCHEMA_ID',
    )
    if jsonschema is not None:
        jsonschema.Draft202012Validator.check_schema(schema)

    closure_errors: list[str] = []
    _check_closed_objects(schema, "$", closure_errors)
    _require(not closure_errors, f"Objetos estruturais abertos encontrados: {closure_errors}")

    reference = _phase0_reference_payload()
    errors = _validate_errors(schema, reference, registry)
    _require(not errors, f"Payload de referência Fase 0 deveria ser válido: {errors}")


def test_phase0_epistemic_locks_fail_closed() -> None:
    """Teste consumidor obrigatório: rejeita fail-closed qualquer promoção prematura na Fase 0."""
    schema, registry = _load_schema_and_registry()

    normative_props = schema["$defs"]["NormativeStatus"]["properties"]
    for key, expected_const in EXPECTED_NORMATIVE_STATUS.items():
        _require(
            normative_props[key]["const"] == expected_const,
            f"Chave epistêmica {key} deve estar travada por const={expected_const!r}",
        )

    for key, promoted_value in PREMATURE_PROMOTION_CASES:
        candidate = copy.deepcopy(_phase0_reference_payload())
        candidate["normative_status"][key] = promoted_value
        errors = _validate_errors(schema, candidate, registry)
        _require(
            errors,
            f"FAIL_CLOSED: promoção prematura {key}={promoted_value!r} deveria ser rejeitada",
        )

    institutional_negative_cases: list[tuple[str, Callable[[dict[str, Any]], None]]] = [
        (
            "partner_participation_as_independent_validation",
            lambda doc: doc["institutional_model"].__setitem__(
                "partner_participation_is_independent_validation", True
            ),
        ),
        (
            "internal_unit_tampered",
            lambda doc: doc["institutional_model"].__setitem__(
                "internal_unit", "External Partner Lab"
            ),
        ),
        (
            "external_network_tampered",
            lambda doc: doc["institutional_model"].__setitem__(
                "external_network", "Unverified Network"
            ),
        ),
        (
            "aaca_hse_authority_true",
            lambda doc: doc["boundaries"].__setitem__("aaca_hse_authority", True),
        ),
        (
            "aaca_metrology_certifier_true",
            lambda doc: doc["boundaries"].__setitem__("aaca_metrology_certifier", True),
        ),
        (
            "aaca_role_elevated_to_hse_authority",
            lambda doc: doc["boundaries"].__setitem__("aaca_role", "HSE_AUTHORITY"),
        ),
        (
            "aaca_role_elevated_to_metrology_certifier",
            lambda doc: doc["boundaries"].__setitem__("aaca_role", "METROLOGY_CERTIFIER"),
        ),
        (
            "canonical_schemas_policy_mutated",
            lambda doc: doc["boundaries"].__setitem__(
                "canonical_schemas_policy", "MUTATION_ALLOWED"
            ),
        ),
        (
            "replaces_canonical_aos_schemas_true",
            lambda doc: doc["boundaries"].__setitem__("replaces_canonical_aos_schemas", True),
        ),
        (
            "aos_hw_001_access_mode_mutated",
            lambda doc: doc["boundaries"]["canonical_schema_refs"]["aos_hw_001"].__setitem__(
                "access_mode", "READ_WRITE"
            ),
        ),
        (
            "aos_provenance_001_access_mode_mutated",
            lambda doc: doc["boundaries"]["canonical_schema_refs"][
                "aos_provenance_001"
            ].__setitem__("access_mode", "READ_WRITE"),
        ),
        (
            "undeclared_root_property_rejected",
            lambda doc: doc.__setitem__("silent_phase_promotion", True),
        ),
        (
            "undeclared_normative_status_key_rejected",
            lambda doc: doc["normative_status"].__setitem__("UNDECLARED_GATE", "AUTHORIZED"),
        ),
    ]

    for label, mutator in institutional_negative_cases:
        candidate = copy.deepcopy(_phase0_reference_payload())
        mutator(candidate)
        errors = _validate_errors(schema, candidate, registry)
        _require(errors, f"FAIL_CLOSED: vetor negativo deveria ser rejeitado ({label})")


def test_root_schema_covers_all_invariants_and_threats() -> None:
    """Teste consumidor obrigatório: garante cobertura integral de P1..P10, M01..M30, HW-I01..I12, HW-T01..T15, VT01..VT10, H0..H6 e Fase 0..5."""
    schema, registry = _load_schema_and_registry()
    defs = schema["$defs"]

    _require(
        tuple(defs["PlanId"]["enum"]) == EXPECTED_PLANS,
        'Falha de asserção de contrato: tuple(defs["PlanId"]["enum"]) == EXPECTED_PLANS',
    )
    _require(
        tuple(defs["ModuleId"]["enum"]) == EXPECTED_MODULES,
        'Falha de asserção de contrato: tuple(defs["ModuleId"]["enum"]) == EXPECTED_MODULES',
    )
    _require(
        tuple(defs["InvariantId"]["enum"]) == EXPECTED_INVARIANTS,
        'Falha de asserção de contrato: tuple(defs["InvariantId"]["enum"]) == EXPECTED_INVARIANTS',
    )
    _require(
        tuple(defs["ThreatId"]["enum"]) == EXPECTED_THREATS,
        'Falha de asserção de contrato: tuple(defs["ThreatId"]["enum"]) == EXPECTED_THREATS',
    )
    _require(
        tuple(defs["VerificationTrackId"]["enum"]) == EXPECTED_VERIFICATION_TRACKS,
        'Falha de asserção de contrato: tuple(defs["VerificationTrackId"]["enum"]) == EXPECTED_VERIFICATION_TRACKS',
    )
    _require(
        tuple(defs["MaturityStateId"]["enum"]) == EXPECTED_MATURITY_STATES,
        'Falha de asserção de contrato: tuple(defs["MaturityStateId"]["enum"]) == EXPECTED_MATURITY_STATES',
    )
    _require(
        tuple(defs["DeploymentPhaseId"]["enum"]) == EXPECTED_DEPLOYMENT_PHASES,
        'Falha de asserção de contrato: tuple(defs["DeploymentPhaseId"]["enum"]) == EXPECTED_DEPLOYMENT_PHASES',
    )

    # Omissão de qualquer HW-I01..HW-I12 deve falhar fechado (tanto por remoção quanto por substituição duplicada)
    for missing_inv in EXPECTED_INVARIANTS:
        candidate = copy.deepcopy(_phase0_reference_payload())
        candidate["invariants"] = [
            entry for entry in candidate["invariants"] if entry["id"] != missing_inv
        ]
        _require(
            _validate_errors(schema, candidate, registry),
            f"FAIL_CLOSED: omissão do invariante {missing_inv} deveria ser rejeitada",
        )

        # Mesmo mantendo 12 itens (duplicando outro ID para mascarar a omissão), deve falhar fechado
        replacement_id = "HW-I02" if missing_inv == "HW-I01" else "HW-I01"
        candidate["invariants"].append(
            {
                "id": replacement_id,
                "statement": f"Duplicata para mascarar ausência de {missing_inv}.",
                "enforcement_mode": "FAIL_CLOSED_CI",
            }
        )
        _require(
            _validate_errors(schema, candidate, registry),
            f"FAIL_CLOSED: substituição mascarada de {missing_inv} deveria ser rejeitada",
        )

    # Omissão de qualquer HW-T01..HW-T15 deve falhar fechado
    for missing_threat in EXPECTED_THREATS:
        candidate = copy.deepcopy(_phase0_reference_payload())
        candidate["threats"] = [
            entry for entry in candidate["threats"] if entry["id"] != missing_threat
        ]
        _require(
            _validate_errors(schema, candidate, registry),
            f"FAIL_CLOSED: omissão da ameaça {missing_threat} deveria ser rejeitada",
        )

        replacement_id = "HW-T02" if missing_threat == "HW-T01" else "HW-T01"
        candidate["threats"].append(
            {
                "id": replacement_id,
                "description": f"Duplicata para mascarar ausência de {missing_threat}.",
                "mitigated_by_invariants": ["HW-I01"],
            }
        )
        _require(
            _validate_errors(schema, candidate, registry),
            f"FAIL_CLOSED: substituição mascarada de {missing_threat} deveria ser rejeitada",
        )

    # Omissão representativa em planos, módulos, trilhas, estados de maturidade e fases de implantação
    catalog_omission_checks: tuple[tuple[str, str], ...] = (
        ("plans", "P10"),
        ("modules", "M30"),
        ("verification_tracks", "VT10"),
        ("maturity_states", "H6"),
        ("deployment_phases", "Fase 5"),
    )
    for field_name, omitted_id in catalog_omission_checks:
        candidate = copy.deepcopy(_phase0_reference_payload())
        candidate[field_name] = [
            entry for entry in candidate[field_name] if entry["id"] != omitted_id
        ]
        _require(
            _validate_errors(schema, candidate, registry),
            f"FAIL_CLOSED: omissão de {omitted_id} em {field_name} deveria ser rejeitada",
        )


def test_canonical_schemas_intact_and_readonly() -> None:
    """Verifica em modo somente leitura que AOS-HW-001 e AOS-PROVENANCE-001 existem intactos e sem mutação."""
    aos_hw_path = REPO_ROOT / AOS_HW_SCHEMA_REL_PATH
    aos_prov_path = REPO_ROOT / AOS_PROVENANCE_SCHEMA_REL_PATH

    _require(aos_hw_path.is_file(), f"Schema canônico ausente: {AOS_HW_SCHEMA_REL_PATH.as_posix()}")
    _require(
        aos_prov_path.is_file(),
        f"Schema canônico ausente: {AOS_PROVENANCE_SCHEMA_REL_PATH.as_posix()}",
    )

    aos_hw_raw = aos_hw_path.read_text(encoding="utf-8")
    aos_prov_raw = aos_prov_path.read_text(encoding="utf-8")

    aos_hw = json.loads(aos_hw_raw)
    aos_prov = json.loads(aos_prov_raw)

    if jsonschema is not None:
        jsonschema.Draft202012Validator.check_schema(aos_hw)
        jsonschema.Draft202012Validator.check_schema(aos_prov)

    _require(
        aos_hw.get("$schema") == EXPECTED_DRAFT,
        'Falha de asserção de contrato: aos_hw.get("$schema") == EXPECTED_DRAFT',
    )
    _require(
        aos_hw.get("$id") == EXPECTED_AOS_HW_ID,
        'Falha de asserção de contrato: aos_hw.get("$id") == EXPECTED_AOS_HW_ID',
    )
    _require(
        aos_hw.get("additionalProperties") is False,
        'Falha de asserção de contrato: aos_hw.get("additionalProperties") is False',
    )
    _require(
        aos_hw.get("properties", {}).get("contract_id", {}).get("const") == "AOS-HW-001",
        'Falha de asserção de contrato: aos_hw.get("properties", {}).get("contract_id", {}).get("const") == "AOS-HW-001"',
    )

    _require(
        aos_prov.get("$schema") == EXPECTED_DRAFT,
        'Falha de asserção de contrato: aos_prov.get("$schema") == EXPECTED_DRAFT',
    )
    _require(
        aos_prov.get("$id") == EXPECTED_AOS_PROVENANCE_ID,
        'Falha de asserção de contrato: aos_prov.get("$id") == EXPECTED_AOS_PROVENANCE_ID',
    )
    _require(
        aos_prov.get("additionalProperties") is False,
        'Falha de asserção de contrato: aos_prov.get("additionalProperties") is False',
    )
    _require(
        aos_prov.get("properties", {}).get("contract_id", {}).get("const") == "AOS-PROVENANCE-001",
        'Falha de asserção de contrato: aos_prov.get("properties", {}).get("contract_id", {}).get("const") == "AOS-PROVENANCE-001"',
    )

    # Garante que nenhuma mutação ou acoplamento reverso foi introduzido nos schemas canônicos
    for forbidden_token in ("ARKHE-HARDWARE-R&D", "ARKHE-HARDWARE-RD", "HW-I01", "HW-T01"):
        _require(
            forbidden_token not in aos_hw_raw,
            f"Mutação indevida detectada em AOS-HW-001.schema.json: {forbidden_token}",
        )
        _require(
            forbidden_token not in aos_prov_raw,
            f"Mutação indevida detectada em AOS-PROVENANCE-001.schema.json: {forbidden_token}",
        )


def test_fails_closed_when_schema_missing(tmp_path: Path) -> None:
    """Ausência do contrato raiz deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        _load_root_schema(tmp_path)


def test_consolidated_hw_i01_i20_and_tripartite_decision_separation() -> None:
    """Teste consumidor obrigatório do SSOT consolidado (1 contrato = 1 schema).

    Verifica em modo fail-closed:
    1. Presença exata de HW-I01..I20, HW-T01..T22 e dos 16 nomes canônicos em NormativeStatus
       (incluindo ARCHITECTURE=SPECIFIED_DRAFT, PARTNER_INTEGRATION_CONTRACT=SPECIFIED_DRAFT,
       CALIBRATION_EVIDENCE_CONTRACT=SPECIFIED_DRAFT, DIGITAL_TWIN_HANDSHAKE=SPECIFIED_DRAFT,
       HOMOLOGATION=NOT_ESTABLISHED e as demais 11 travas intactas), rejeitando chaves legadas.
    2. Eliminação dos 8 $defs duplicados de Partner/Calibration/DigitalTwin e substituição por
       referências diretas por $id aos 3 contratos autônomos (#739).
    3. Rejeição fail-closed de violações em cada um dos 3 contratos autônomos compostos por $ref
       (autovalidação/AACA em Partner, calibração expirada/autocalibração em Calibration,
       promoção de simulação/atuação física em Digital Twin) e matrizes planejadas PI/CAL/DT.
    """
    schema, registry = _load_schema_and_registry()
    defs = schema["$defs"]
    meta = schema["x-arkhe-contract"]

    # 1. Presença exata de HW-I01..I20, HW-T01..T22 e 16 nomes canônicos em NormativeStatus
    _require(
        tuple(defs["InvariantId"]["enum"]) == EXPECTED_INVARIANTS
        and len(EXPECTED_INVARIANTS) == 20,
        "InvariantId deve conter exatamente HW-I01..HW-I20 (20 invariantes)",
    )
    _require(
        tuple(defs["ThreatId"]["enum"]) == EXPECTED_THREATS and len(EXPECTED_THREATS) == 22,
        "ThreatId deve conter exatamente HW-T01..HW-T22 (22 ameaças)",
    )

    normative_status_def = defs["NormativeStatus"]
    _require(
        len(normative_status_def["required"]) == 16
        and set(normative_status_def["required"]) == set(EXPECTED_NORMATIVE_STATUS.keys())
        and set(normative_status_def["properties"].keys()) == set(EXPECTED_NORMATIVE_STATUS.keys()),
        "NormativeStatus deve exigir exatamente os 16 nomes canônicos de travas normativas",
    )
    for legacy_key in LEGACY_NON_CANONICAL_NORMATIVE_KEYS:
        _require(
            legacy_key not in normative_status_def["properties"]
            and legacy_key not in normative_status_def["required"],
            f"Chave legada não-canônica {legacy_key!r} não pode permanecer em NormativeStatus",
        )
    for lock_key, expected_const in EXPECTED_NORMATIVE_STATUS.items():
        _require(
            normative_status_def["properties"][lock_key]["const"] == expected_const,
            f"Trava {lock_key} em NormativeStatus deve estar travada em {expected_const!r}",
        )
    for critical_key, critical_val in (
        ("ARCHITECTURE", "SPECIFIED_DRAFT"),
        ("PARTNER_INTEGRATION_CONTRACT", "SPECIFIED_DRAFT"),
        ("CALIBRATION_EVIDENCE_CONTRACT", "SPECIFIED_DRAFT"),
        ("DIGITAL_TWIN_HANDSHAKE", "SPECIFIED_DRAFT"),
        ("IMPLEMENTATION", "NOT_AUTHORIZED"),
        ("PHYSICAL_TESTS", "NOT_AUTHORIZED"),
        ("SCHEMAS", "NOT_IMPLEMENTED"),
        ("TESTS", "NOT_RUN"),
        ("HOMOLOGATION", "NOT_ESTABLISHED"),
        ("FREEZE", "NOT_AUTHORIZED"),
    ):
        _require(
            normative_status_def["properties"][critical_key]["const"] == critical_val,
            f"Trava crítica {critical_key} deve permanecer {critical_val!r}",
        )

    # Tentativa de injetar chave legada em normative_status falha fechado
    for legacy_key in LEGACY_NON_CANONICAL_NORMATIVE_KEYS:
        legacy_payload = copy.deepcopy(_phase0_reference_payload())
        legacy_payload["normative_status"][legacy_key] = "NOT_ESTABLISHED"
        _require(
            bool(_validate_errors(schema, legacy_payload, registry)),
            f"FAIL_CLOSED: chave legada {legacy_key!r} em normative_status deveria ser rejeitada",
        )

    # Garante nota de precedência SSOT apontando para contratos modulares ativos em disco
    ssot_precedence = schema["x-arkhe-contract"].get("ssot_precedence")
    _require(isinstance(ssot_precedence, dict), "x-arkhe-contract.ssot_precedence ausente")
    _require(
        ssot_precedence.get("policy") == "MODULAR_CONTRACTS_PRECEDE_EMBEDDED_DEFS",
        "ssot_precedence.policy deve ser MODULAR_CONTRACTS_PRECEDE_EMBEDDED_DEFS",
    )
    _require(
        ssot_precedence.get("removal_in_this_stage") is True,
        "ssot_precedence.removal_in_this_stage deve ser True após consolidação SSOT",
    )
    _require(
        isinstance(ssot_precedence.get("note"), str) and "SSOT" in ssot_precedence["note"],
        "ssot_precedence.note deve declarar explicitamente a precedência SSOT",
    )
    modular_contracts = ssot_precedence.get("modular_contracts")
    _require(
        isinstance(modular_contracts, dict) and len(modular_contracts) >= 7,
        "ssot_precedence.modular_contracts deve mapear os contratos modulares dedicados",
    )
    for modular_key, rel_path in modular_contracts.items():
        _require(
            (REPO_ROOT / rel_path).is_file(),
            f"Contrato modular referenciado em ssot_precedence[{modular_key!r}] ausente: {rel_path}",
        )

    # 2. SSOT 1 contrato = 1 schema: nenhum $defs duplicado e $ref direto por $id aos 3 autônomos
    for forbidden_def in FORBIDDEN_DUPLICATED_SUBCONTRACT_DEFS:
        _require(
            forbidden_def not in defs,
            f"FAIL_CLOSED: $defs/{forbidden_def} duplicado deve ser removido (SSOT por $id)",
        )
    _require(
        set(meta["embedded_defs"])
        == {
            "LaboratoryHseSafetySpec",
            "MetrologyCalibrationSpec",
            "IndependentTestingSpec",
            "ProvenanceIpSpec",
        },
        "x-arkhe-contract.embedded_defs deve conter apenas os 4 $defs operacionais embutidos",
    )
    _require(
        meta["autonomous_contracts"] == list(EXPECTED_AUTONOMOUS_SUBCONTRACT_REFS.values()),
        "x-arkhe-contract.autonomous_contracts deve listar os 3 $ids dos contratos autônomos",
    )
    for prop_name, expected_id in EXPECTED_AUTONOMOUS_SUBCONTRACT_REFS.items():
        _require(
            schema["properties"][prop_name].get("$ref") == expected_id,
            f"properties.{prop_name}.$ref deve apontar para {expected_id}",
        )
        _require(
            meta["immutable_contract_refs"].get(prop_name) == expected_id,
            f"x-arkhe-contract.immutable_contract_refs.{prop_name} deve apontar para {expected_id}",
        )
        _require(
            expected_id in registry,
            f"Contrato autônomo {expected_id} ausente no registro offline",
        )

    # Paridade 1:1 entre Markdown em disco e schema (HW-I01..I20, HW-T01..T22 e 16 travas canônicas)
    frontmatter = validate_hardware_rd_architecture_contract(REPO_ROOT)
    _require(
        tuple(frontmatter["invariants"]) == EXPECTED_INVARIANTS, "MD invariants != HW-I01..I20"
    )
    _require(tuple(frontmatter["threats"]) == EXPECTED_THREATS, "MD threats != HW-T01..T22")
    _require(len(frontmatter["phase0_locks"]) == 16, "MD phase0_locks deve conter 16 travas")
    md_locks_upper = {k.upper(): v for k, v in frontmatter["phase0_locks"].items()}
    _require(
        md_locks_upper == EXPECTED_NORMATIVE_STATUS,
        "Paridade 1:1 violada entre frontmatter phase0_locks (MD) e $defs.NormativeStatus (schema)",
    )

    # 3. Casos negativos fail-closed sobre os 3 contratos autônomos resolvidos via $ref por $id
    autonomous_negative_cases: list[tuple[str, Callable[[dict[str, Any]], None]]] = [
        (
            "partner_can_self_certify=True",
            lambda doc: doc["partner_integration_contract"]["independence_boundary"].__setitem__(
                "partner_can_self_certify", True
            ),
        ),
        (
            "partner_participation_counts_as_independent_validation=True",
            lambda doc: doc["partner_integration_contract"]["independence_boundary"].__setitem__(
                "partner_participation_counts_as_independent_validation", True
            ),
        ),
        (
            "aaca_can_approve_partner=True",
            lambda doc: doc["partner_integration_contract"]["independence_boundary"].__setitem__(
                "aaca_can_approve_partner", True
            ),
        ),
        (
            "partner_integration_contract propriedade extra proibida",
            lambda doc: doc["partner_integration_contract"].__setitem__("bypass", True),
        ),
        (
            "calibration expired_calibration_action=WARN_ONLY",
            lambda doc: doc["calibration_evidence_contract"]["traceability_chain"].__setitem__(
                "expired_calibration_action", "WARN_ONLY"
            ),
        ),
        (
            "calibration self_calibration_for_qualification_allowed=True",
            lambda doc: doc["calibration_evidence_contract"]["traceability_chain"].__setitem__(
                "self_calibration_for_qualification_allowed", True
            ),
        ),
        (
            "calibration aaca_can_waive_calibration=True",
            lambda doc: doc["calibration_evidence_contract"]["authority_boundary"].__setitem__(
                "aaca_can_waive_calibration", True
            ),
        ),
        (
            "digital_twin simulation_promotes_to_physical_evidence=True",
            lambda doc: doc["digital_twin_handshake"]["epistemic_boundary"].__setitem__(
                "simulation_promotes_to_physical_evidence", True
            ),
        ),
        (
            "digital_twin twin_can_actuate_physical_hardware=True",
            lambda doc: doc["digital_twin_handshake"]["epistemic_boundary"].__setitem__(
                "twin_can_actuate_physical_hardware", True
            ),
        ),
        (
            "digital_twin aaca_can_authorize_handshake=True",
            lambda doc: doc["digital_twin_handshake"]["authority_boundary"].__setitem__(
                "aaca_can_authorize_handshake", True
            ),
        ),
    ]
    for label, mutator in autonomous_negative_cases:
        candidate = copy.deepcopy(_phase0_reference_payload())
        mutator(candidate)
        _require(
            bool(_validate_errors(schema, candidate, registry)),
            f"FAIL_CLOSED: contrato autônomo composto por $id deveria rejeitar ({label})",
        )

    # Invariante cross-field: parceiro não pode ser o próprio verificador independente
    same_partner_verifier = copy.deepcopy(_phase0_reference_payload())
    same_partner_verifier["partner_integration_contract"]["independence_boundary"][
        "independent_verifier_entity_id"
    ] = same_partner_verifier["partner_integration_contract"]["partner_profile"][
        "partner_entity_id"
    ]
    _require(
        bool(validate_cross_field_invariants(same_partner_verifier)),
        "FAIL_CLOSED: parceiro não pode ser o próprio verificador independente",
    )

    # Invariante cross-field: janela de calibração invertida falha fechado
    inverted_cal = copy.deepcopy(_phase0_reference_payload())
    inverted_cal["calibration_evidence_contract"]["traceability_chain"][
        "calibration_valid_until_utc"
    ] = "2026-05-01T12:00:00Z"
    _require(
        bool(validate_cross_field_invariants(inverted_cal)),
        "FAIL_CLOSED: calibração com validade anterior a calibrated_at_utc deveria falhar",
    )

    # Matrizes planejadas declaradas em x-arkhe-contract permanecem completas (PI/CAL/DT)
    matrices = meta["subcontract_test_matrices"]
    _require(
        tuple(matrices["PARTNER_INTEGRATION_CONTRACT"]) == EXPECTED_PI_TEST_IDS,
        "Matriz planejada PI-T001..010 divergente em x-arkhe-contract",
    )
    _require(
        tuple(matrices["CALIBRATION_EVIDENCE_CONTRACT"]) == EXPECTED_CAL_TEST_IDS,
        "Matriz planejada CAL-T001..010 divergente em x-arkhe-contract",
    )
    _require(
        tuple(matrices["DIGITAL_TWIN_HANDSHAKE"]) == EXPECTED_DT_TEST_IDS,
        "Matriz planejada DT-T001..012 divergente em x-arkhe-contract",
    )


def test_operational_subcontracts_phase0_locks_align_literally_with_normative_status() -> None:
    """Garante paridade literal entre Phase0Locks dos 3 contratos operacionais e NormativeStatus."""
    root_schema = _load_root_schema()
    normative_props = root_schema["$defs"]["NormativeStatus"]["properties"]

    operational_schemas: tuple[tuple[Path, str], ...] = (
        (PARTNER_INTEGRATION_SCHEMA_REL_PATH, "PARTNER_INTEGRATION_CONTRACT"),
        (CALIBRATION_EVIDENCE_SCHEMA_REL_PATH, "CALIBRATION_EVIDENCE_CONTRACT"),
        (DIGITAL_TWIN_HANDSHAKE_SCHEMA_REL_PATH, "DIGITAL_TWIN_HANDSHAKE"),
    )

    for rel_path, expected_normative_key in operational_schemas:
        sub_schema = json.loads((REPO_ROOT / rel_path).read_text(encoding="utf-8"))
        phase0_locks = sub_schema["$defs"]["Phase0Locks"]
        lock_props = phase0_locks["properties"]
        lock_required = set(phase0_locks["required"])

        _require(
            expected_normative_key in lock_props and expected_normative_key in lock_required,
            f"{rel_path}: Phase0Locks deve exigir a chave canônica {expected_normative_key}",
        )
        for key, prop_spec in lock_props.items():
            if key in normative_props:
                _require(
                    prop_spec.get("const") == normative_props[key].get("const"),
                    (
                        f"{rel_path}: divergência literal em Phase0Locks.{key} "
                        f"({prop_spec.get('const')!r} != {normative_props[key].get('const')!r})"
                    ),
                )


def test_all_hardware_contract_suites_are_o_safe_and_enforced_in_ci() -> None:
    """Garante 0 `assert` nus em todas as suítes `test_arkhe_hardware*contract*.py` e step `-O` no CI."""
    suites = sorted((REPO_ROOT / "tests").glob("test_arkhe_hardware*contract*.py"))
    _require(
        len(suites) >= 14, f"Esperava ao menos 14 suítes de contrato hardware, obtido {len(suites)}"
    )

    offenders: dict[str, list[int]] = {}
    for suite_path in suites:
        tree = ast.parse(suite_path.read_text(encoding="utf-8"), str(suite_path))
        assert_lines = sorted(
            node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)
        )
        if assert_lines:
            offenders[suite_path.relative_to(REPO_ROOT).as_posix()] = assert_lines

    _require(
        not offenders,
        f"FAIL_CLOSED: `assert` nus encontrados em suítes de contrato hardware (vulnerável a -O): {offenders}",
    )

    workflow_text = (REPO_ROOT / WORKFLOW_REL_PATH).read_text(encoding="utf-8")
    _require(
        "python3 -O -m pytest tests/test_arkhe_hardware*contract*.py -q" in workflow_text,
        "FAIL_CLOSED: contracts-guard.yml deve executar `python3 -O -m pytest tests/test_arkhe_hardware*contract*.py -q`",
    )


def test_prefixed_digest_rejects_trailing_newline_under_draft202012_validator() -> None:
    """Teste negativo fail-closed: exige minLength/maxLength 71 e rejeita '\\n' final sob Draft202012Validator."""
    schema, registry = _load_schema_and_registry()
    prefixed_digest = schema["$defs"]["PrefixedDigest"]
    _require(
        prefixed_digest.get("minLength") == 71 and prefixed_digest.get("maxLength") == 71,
        (
            "FAIL_CLOSED: $defs.PrefixedDigest em ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.schema.json "
            "deve declarar minLength=71 e maxLength=71"
        ),
    )

    if jsonschema is None:
        return

    valid_sha256 = "sha256:" + ("a" * 64)
    valid_blake3 = "blake3:" + ("b" * 64)
    digest_validator = jsonschema.Draft202012Validator(prefixed_digest)

    _require(
        digest_validator.is_valid(valid_sha256),
        "Draft202012Validator deve aceitar PrefixedDigest sha256 canônico (71 chars)",
    )
    _require(
        digest_validator.is_valid(valid_blake3),
        "Draft202012Validator deve aceitar PrefixedDigest blake3 canônico (71 chars)",
    )
    for bad_value in (
        valid_sha256 + "\n",
        valid_blake3 + "\n",
        valid_sha256[:-1],
        valid_sha256 + "0",
    ):
        _require(
            not digest_validator.is_valid(bad_value),
            f"FAIL_CLOSED: Draft202012Validator deve rejeitar PrefixedDigest inválido: {bad_value!r}",
        )

    # Validação no payload composto completo contra o schema raiz (sem FormatChecker)
    candidate = copy.deepcopy(_phase0_reference_payload())
    candidate["calibration_evidence_contract"]["traceability_chain"]["certificate_digest"] = (
        valid_sha256 + "\n"
    )
    js_errors = _validate_with_jsonschema_if_available(candidate, schema, registry)
    _require(
        js_errors is not None and len(js_errors) > 0,
        "FAIL_CLOSED: Draft202012Validator no schema raiz deve rejeitar certificate_digest com '\\n' final",
    )
