"""Suíte consumidora fail-closed de paridade cruzada para a trilha Windows 11 + WSL2.

Carrega diretamente do disco o índice externo `docs/contracts/windows11-crosswalk-index-v0.1.json`
e valida sua paridade estrita, somente leitura, contra os artefatos já mesclados da trilha:
- `docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md`
- `docs/contracts/windows11-blockers-status-v0.1.json`
- `docs/contracts/windows11-integration-traceability-v0.2.json`
- `docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`
- `docs/contracts/ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2.md`
- `docs/contracts/ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.md`
- `docs/contracts/windows11-host-guest-oracle-v0.3.schema.json`
- `docs/contracts/windows11-aos-bridge-mapping-v0.1.json`

Falha imediatamente em modo fail-closed se o índice estiver ausente, vazio, corrompido, contiver
chaves duplicadas ou campos desconhecidos, quebrar correspondências de bloqueios
(`CAT-B01..CAT-B09`, `W11-BR-01..W11-BR-09`, `WIN-B01..WIN-B12`, `HG-B01..HG-B10`), divergir nas
9 travas de status compartilhadas ou no ambiente alvo `ARKHE-WIN11-WSL2-E1-001`, perder paridade
com `deferred_scope.status=DEFERRED_TO_PR2` preservado em `windows11-blockers-status-v0.1.json`,
divergir nos dois oráculos de 16 campos ou nas 90 especificações de teste `NOT_RUN`, ou injetar
hashes SHA-256 fabricados (64 hex) ou alegações prematuras.
"""

from __future__ import annotations

import copy
import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CROSSWALK_REL_PATH = Path("docs/contracts/windows11-crosswalk-index-v0.1.json")

EXPECTED_SCHEMA_VERSION = "aos.windows11.crosswalk-index.v0.1"
EXPECTED_INDEX_ID = "ARKHE-WINDOWS11-CROSSWALK-INDEX-v0.1"
EXPECTED_ENVIRONMENT_ID = "ARKHE-WIN11-WSL2-E1-001"
EXPECTED_MUTATION_POLICY = "READ_ONLY_EXTERNAL_INDEX_NO_MUTATION_OF_MERGED_ARTIFACTS"

EXPECTED_SOURCE_ARTIFACTS: dict[str, str] = {
    "blocker_resolution_protocol": "docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md",
    "blockers_status_manifest": "docs/contracts/windows11-blockers-status-v0.1.json",
    "integration_traceability_matrix": "docs/contracts/windows11-integration-traceability-v0.2.json",
    "e1_operation_catalog": "docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md",
    "integration_contract": "docs/contracts/ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2.md",
    "host_guest_contract": "docs/contracts/ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.md",
    "host_guest_oracle_schema": "docs/contracts/windows11-host-guest-oracle-v0.3.schema.json",
    "aos_bridge_mapping": "docs/contracts/windows11-aos-bridge-mapping-v0.1.json",
}

REQUIRED_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "index_id",
        "version",
        "status",
        "repository",
        "linked_loop",
        "environment_id",
        "environment_lock_status",
        "consumer_test",
        "mutation_policy",
        "description",
        "source_artifacts",
        "deferred_scope_reconciliation",
        "epistemic_policy",
        "canonical_status_locks",
        "artifact_specific_locks",
        "target_environment_parity",
        "blocker_series_summary",
        "blocker_crosswalk",
        "oracle_schemas_reconciliation",
        "verification_suites_index",
    }
)

REQUIRED_CROSSWALK_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "cat_b_id",
        "associated_locks",
        "w11_br_ids",
        "win_b_ids",
        "hg_b_ids",
        "rationale",
    }
)

EXPECTED_CANONICAL_LOCKS: dict[str, str] = {
    "ENVIRONMENT_INSTALLED": "NOT_VERIFIED",
    "E1_G_BINARY_HASHES": "HASH_PENDING",
    "BINARY_MANIFEST": "NOT_GENERATED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "E1_PRODUCTION": "NOT_AUTHORIZED",
    "E2_PRIVILEGED_EFFECTS": "BLOCKED",
    "FREEZE": "NOT_AUTHORIZED",
}

EXPECTED_CAT_B_IDS: tuple[str, ...] = tuple(f"CAT-B{i:02d}" for i in range(1, 10))
EXPECTED_W11_BR_IDS: tuple[str, ...] = tuple(f"W11-BR-{i:02d}" for i in range(1, 10))
EXPECTED_WIN_B_IDS: tuple[str, ...] = tuple(f"WIN-B{i:02d}" for i in range(1, 13))
EXPECTED_HG_B_IDS: tuple[str, ...] = tuple(f"HG-B{i:02d}" for i in range(1, 11))

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "TESTS=PASSED",
    "HOMOLOGATION=ESTABLISHED",
    "IMPLEMENTATION=AUTHORIZED",
    "E1_PRODUCTION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "ENVIRONMENT_INSTALLED=VERIFIED",
    "BINARY_MANIFEST=GENERATED",
    "E2_PRIVILEGED_EFFECTS=AUTHORIZED",
    "E1_G_BINARY_HASHES=VERIFIED",
    "WSL2_IS_ADVERSARIAL_SANDBOX",
)

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
CAT_B_TOKEN_RE = re.compile(r"CAT-B\d{2}")


def _strict_no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves duplicadas no mesmo objeto JSON em modo fail-closed."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        result[key] = value
    return result


def _load_strict_json(path: Path) -> tuple[str, dict[str, Any]]:
    """Carrega um arquivo JSON garantindo existência, conteúdo não vazio e sem chaves duplicadas."""
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: artefato JSON ausente: {path.as_posix()}")

    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"FAIL_CLOSED: erro ao ler JSON {path.as_posix()}: {exc}") from exc

    if not raw_text.strip():
        raise ValueError(f"FAIL_CLOSED: artefato JSON vazio: {path.as_posix()}")

    try:
        parsed = json.loads(raw_text, object_pairs_hook=_strict_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(f"FAIL_CLOSED: JSON inválido em {path.as_posix()}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError(f"FAIL_CLOSED: raiz do artefato JSON deve ser objeto em {path.as_posix()}")
    return raw_text, parsed


def _load_non_empty_text(path: Path) -> str:
    """Lê documento Markdown normativo garantindo existência e conteúdo não vazio."""
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: documento normativo ausente: {path.as_posix()}")
    content = path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: documento normativo vazio: {path.as_posix()}")
    return content


def _extract_marked_table_rows(content: str, block_name: str) -> list[list[str]]:
    """Extrai linhas de tabela Markdown delimitadas por marcadores BEGIN/END."""
    begin_marker = f"<!-- BEGIN: {block_name} -->"
    end_marker = f"<!-- END: {block_name} -->"
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"FAIL_CLOSED: marcadores BEGIN/END ausentes para {block_name}")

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
        if all(set(cell) <= {"-", ":", " "} and "-" in cell for cell in cells):
            continue
        if not header_seen:
            header_seen = True
            continue
        rows.append(cells)
    return rows


def validate_windows11_crosswalk_index(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Valida `docs/contracts/windows11-crosswalk-index-v0.1.json` e sua paridade cruzada."""
    crosswalk_path = repo_root / CROSSWALK_REL_PATH
    raw_text, index = _load_strict_json(crosswalk_path)
    errors: list[str] = []

    # 1. Schema fechado de topo e metadados canônicos
    top_keys = set(index.keys())
    missing_top = sorted(REQUIRED_TOP_LEVEL_KEYS - top_keys)
    unknown_top = sorted(top_keys - REQUIRED_TOP_LEVEL_KEYS)
    if missing_top:
        errors.append(f"campos obrigatórios ausentes na raiz: {missing_top}")
    if unknown_top:
        errors.append(f"campos desconhecidos na raiz (schema fechado): {unknown_top}")

    if index.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        errors.append(f"schema_version divergente: {index.get('schema_version')!r}")
    if index.get("index_id") != EXPECTED_INDEX_ID:
        errors.append(f"index_id divergente: {index.get('index_id')!r}")
    if index.get("repository") != "rafael-arkhe/arkhe-os":
        errors.append(f"repository divergente: {index.get('repository')!r}")
    if index.get("environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(f"environment_id divergente: {index.get('environment_id')!r}")
    if index.get("environment_lock_status") != "NOT_GENERATED":
        errors.append(
            f"environment_lock_status divergente: {index.get('environment_lock_status')!r}"
        )
    if index.get("consumer_test") != "tests/test_windows11_cross_contract_parity.py":
        errors.append(f"consumer_test divergente: {index.get('consumer_test')!r}")
    if index.get("mutation_policy") != EXPECTED_MUTATION_POLICY:
        errors.append(f"mutation_policy divergente: {index.get('mutation_policy')!r}")

    # 2. Proibição de SHA-256 fabricado e alegações prematuras
    fabricated_hashes = SHA256_HEX_RE.findall(raw_text)
    if fabricated_hashes:
        errors.append(
            f"hash SHA-256 hexadecimal de 64 caracteres proibido detectado: {fabricated_hashes[:3]}"
        )
    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in raw_text:
            errors.append(f"alegação proibida detectada no índice: {forbidden}")

    # 3. Política epistêmica fail-closed
    epistemic = index.get("epistemic_policy")
    if not isinstance(epistemic, dict):
        errors.append("epistemic_policy ausente ou inválida")
    else:
        if epistemic.get("fail_closed_default") is not True:
            errors.append("epistemic_policy.fail_closed_default deve ser true")
        if epistemic.get("wsl2_is_adversarial_sandbox") is not False:
            errors.append("epistemic_policy.wsl2_is_adversarial_sandbox deve ser false")
        if epistemic.get("fabricated_sha256_forbidden") is not True:
            errors.append("epistemic_policy.fabricated_sha256_forbidden deve ser true")
        if epistemic.get("unknown_field_policy") != "REJECT_FAIL_CLOSED":
            errors.append("epistemic_policy.unknown_field_policy deve ser 'REJECT_FAIL_CLOSED'")

    # 4. Artefatos fonte em disco
    sources = index.get("source_artifacts")
    if sources != EXPECTED_SOURCE_ARTIFACTS:
        errors.append("source_artifacts diverge do conjunto canônico da trilha Windows 11")
    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de {EXPECTED_INDEX_ID}:\n - {joined}")

    blocker_res_md = _load_non_empty_text(repo_root / sources["blocker_resolution_protocol"])
    _, blockers_status = _load_strict_json(repo_root / sources["blockers_status_manifest"])
    _, integration_trace = _load_strict_json(repo_root / sources["integration_traceability_matrix"])
    catalog_md = _load_non_empty_text(repo_root / sources["e1_operation_catalog"])
    _load_non_empty_text(repo_root / sources["integration_contract"])
    host_guest_md = _load_non_empty_text(repo_root / sources["host_guest_contract"])
    _, hg_oracle_schema = _load_strict_json(repo_root / sources["host_guest_oracle_schema"])
    _, aos_bridge = _load_strict_json(repo_root / sources["aos_bridge_mapping"])

    # 5. Reconciliação de deferred_scope sem mutar windows11-blockers-status-v0.1.json
    deferred_rec = index.get("deferred_scope_reconciliation")
    if not isinstance(deferred_rec, dict):
        errors.append("deferred_scope_reconciliation ausente ou inválida")
    else:
        source_deferred = blockers_status.get("deferred_scope", {})
        if deferred_rec.get("source_artifact") != sources["blockers_status_manifest"]:
            errors.append("deferred_scope_reconciliation.source_artifact divergente")
        if deferred_rec.get("preserved_field_path") != "#/deferred_scope/status":
            errors.append("deferred_scope_reconciliation.preserved_field_path divergente")
        if deferred_rec.get("preserved_target_pr") != source_deferred.get("target_pr"):
            errors.append(
                "deferred_scope_reconciliation.preserved_target_pr diverge de "
                "windows11-blockers-status-v0.1.json"
            )
        if deferred_rec.get("preserved_value") != source_deferred.get("status"):
            errors.append(
                "deferred_scope_reconciliation.preserved_value diverge de "
                "windows11-blockers-status-v0.1.json"
            )
        if deferred_rec.get("preserved_value") != "DEFERRED_TO_PR2":
            errors.append(
                "deferred_scope_reconciliation.preserved_value deve preservar 'DEFERRED_TO_PR2'"
            )
        if deferred_rec.get("fulfilled_by_artifact") != sources["blocker_resolution_protocol"]:
            errors.append(
                "deferred_scope_reconciliation.fulfilled_by_artifact deve apontar para "
                "ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md"
            )
        if (
            deferred_rec.get("reconciliation_status")
            != "FULFILLED_EXTERNALLY_SOURCE_PRESERVED_READ_ONLY"
        ):
            errors.append("deferred_scope_reconciliation.reconciliation_status divergente")

    # 6. Paridade das 9 travas compartilhadas + extensões por artefato
    canonical_locks = index.get("canonical_status_locks")
    if canonical_locks != EXPECTED_CANONICAL_LOCKS:
        errors.append(f"canonical_status_locks diverge do esperado: obtido {canonical_locks!r}")

    if blockers_status.get("epistemic_locks") != EXPECTED_CANONICAL_LOCKS:
        errors.append("windows11-blockers-status-v0.1.json diverge das 9 travas canônicas")

    trace_locks = integration_trace.get("status_locks", {})
    hg_locks = hg_oracle_schema.get("x-arkhe-contract", {}).get("status_locks", {})
    for lock_key, lock_val in EXPECTED_CANONICAL_LOCKS.items():
        if trace_locks.get(lock_key) != lock_val:
            errors.append(
                f"trava {lock_key} em windows11-integration-traceability-v0.2.json diverge: "
                f"esperado {lock_val!r}, obtido {trace_locks.get(lock_key)!r}"
            )
        if hg_locks.get(lock_key) != lock_val:
            errors.append(
                f"trava {lock_key} em windows11-host-guest-oracle-v0.3.schema.json diverge: "
                f"esperado {lock_val!r}, obtido {hg_locks.get(lock_key)!r}"
            )
        literal = f"{lock_key}={lock_val}"
        if literal not in blocker_res_md:
            errors.append(
                f"trava literal {literal} ausente em ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md"
            )
        if literal not in catalog_md:
            errors.append(
                f"trava literal {literal} ausente em ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md"
            )

    artifact_specific = index.get("artifact_specific_locks", {})
    expected_specific = {
        sources["integration_traceability_matrix"]: {
            k: v for k, v in trace_locks.items() if k not in EXPECTED_CANONICAL_LOCKS
        },
        sources["host_guest_oracle_schema"]: {
            k: v for k, v in hg_locks.items() if k not in EXPECTED_CANONICAL_LOCKS
        },
    }
    if artifact_specific != expected_specific:
        errors.append(
            f"artifact_specific_locks diverge dos artefatos em disco: "
            f"esperado {expected_specific!r}, obtido {artifact_specific!r}"
        )

    # 7. Paridade de ambiente alvo ARKHE-WIN11-WSL2-E1-001
    target_env = index.get("target_environment_parity")
    trace_env = integration_trace.get("target_environment")
    if target_env != trace_env:
        errors.append(
            "target_environment_parity diverge de windows11-integration-traceability-v0.2.json"
        )
    if blockers_status.get("environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append("environment_id divergente em windows11-blockers-status-v0.1.json")
    if (
        hg_oracle_schema.get("x-arkhe-contract", {}).get("target_environment_id")
        != EXPECTED_ENVIRONMENT_ID
    ):
        errors.append(
            "target_environment_id divergente em windows11-host-guest-oracle-v0.3.schema.json"
        )
    if aos_bridge.get("target_environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append("target_environment_id divergente em windows11-aos-bridge-mapping-v0.1.json")
    if isinstance(target_env, dict):
        for directive in target_env.get("wsl_conf_directives", []):
            if directive not in blocker_res_md:
                errors.append(
                    f"diretiva /etc/wsl.conf {directive!r} ausente em "
                    "ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md"
                )

    # 8. Paridade cruzada completa de bloqueios (CAT-B, W11-BR, WIN-B, HG-B)
    w11_br_rows = _extract_marked_table_rows(blocker_res_md, "W11-BLOCKER-RESOLUTION-MATRIX")
    w11_br_edges_from_md: set[tuple[str, str]] = set()
    w11_br_ids_from_md: list[str] = []
    for row in w11_br_rows:
        br_id = row[0].strip("`")
        w11_br_ids_from_md.append(br_id)
        if row[-1].strip("`") != "BLOCKED":
            errors.append(f"bloqueio {br_id} saiu de BLOCKED em ARKHE-WINDOWS11-BLOCKER-RESOLUTION")
        for cat_id in CAT_B_TOKEN_RE.findall(row[2]):
            w11_br_edges_from_md.add((br_id, cat_id))

    cat_md_rows = _extract_marked_table_rows(catalog_md, "CAT-PROMOTION-BLOCKERS")
    cat_md_ids = [row[0].strip("`") for row in cat_md_rows]
    if tuple(cat_md_ids) != EXPECTED_CAT_B_IDS:
        errors.append(f"CAT-PROMOTION-BLOCKERS divergente no catálogo: {cat_md_ids}")
    for row in cat_md_rows:
        if row[-1].strip("`") != "BLOCKED":
            errors.append(f"bloqueio {row[0]} saiu de BLOCKED no catálogo E1")

    hg_md_rows = _extract_marked_table_rows(host_guest_md, "HG-PROMOTION-BLOCKERS")
    hg_md_ids = [row[0].strip("`") for row in hg_md_rows]
    hg_md_locks: dict[str, str] = {}
    if tuple(hg_md_ids) != EXPECTED_HG_B_IDS:
        errors.append(f"HG-PROMOTION-BLOCKERS divergente no contrato Host-Guest: {hg_md_ids}")
    for row in hg_md_rows:
        hg_id = row[0].strip("`")
        hg_md_locks[hg_id] = row[2]
        if row[-1].strip("`") != "BLOCKED":
            errors.append(f"bloqueio {hg_id} saiu de BLOCKED no contrato Host-Guest")

    manifest_blockers = {b["id"]: b for b in blockers_status.get("blockers", [])}
    trace_blockers = {b["id"]: b for b in integration_trace.get("promotion_blockers", [])}

    if tuple(manifest_blockers.keys()) != EXPECTED_CAT_B_IDS:
        errors.append("windows11-blockers-status-v0.1.json não contém exatamente CAT-B01..CAT-B09")
    if tuple(trace_blockers.keys()) != EXPECTED_WIN_B_IDS:
        errors.append(
            "windows11-integration-traceability-v0.2.json não contém exatamente WIN-B01..WIN-B12"
        )
    if tuple(w11_br_ids_from_md) != EXPECTED_W11_BR_IDS:
        errors.append(
            "ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md não contém exatamente W11-BR-01..W11-BR-09"
        )

    crosswalk = index.get("blocker_crosswalk")
    if not isinstance(crosswalk, list):
        errors.append("blocker_crosswalk ausente ou inválido")
    else:
        seen_cat: list[str] = []
        w11_br_edges_from_index: set[tuple[str, str]] = set()
        covered_w11_br: set[str] = set()
        covered_win_b: list[str] = []
        covered_hg_b: list[str] = []

        for idx, entry in enumerate(crosswalk):
            if not isinstance(entry, dict):
                errors.append(f"blocker_crosswalk[{idx}] deve ser objeto JSON")
                continue
            entry_keys = set(entry.keys())
            if entry_keys != REQUIRED_CROSSWALK_ENTRY_KEYS:
                errors.append(
                    f"blocker_crosswalk[{idx}] viola schema fechado: {sorted(entry_keys)}"
                )
                continue

            cat_id = entry["cat_b_id"]
            seen_cat.append(cat_id)
            manifest_item = manifest_blockers.get(cat_id)
            if manifest_item is None:
                errors.append(f"cat_b_id desconhecido no crosswalk: {cat_id!r}")
                continue
            if manifest_item.get("status") != "OPEN_BLOCKING":
                errors.append(f"{cat_id} saiu de OPEN_BLOCKING em windows11-blockers-status")
            if entry["associated_locks"] != manifest_item.get("associated_locks"):
                errors.append(
                    f"associated_locks de {cat_id} diverge de windows11-blockers-status-v0.1.json"
                )

            for br_id in entry["w11_br_ids"]:
                w11_br_edges_from_index.add((br_id, cat_id))
                covered_w11_br.add(br_id)

            for win_id in entry["win_b_ids"]:
                covered_win_b.append(win_id)
                win_item = trace_blockers.get(win_id)
                if win_item is None:
                    errors.append(f"win_b_id desconhecido no crosswalk: {win_id!r}")
                    continue
                if win_item.get("status") != "BLOCKED":
                    errors.append(f"{win_id} saiu de BLOCKED em integration-traceability")
                if win_item.get("associated_lock") not in entry["associated_locks"]:
                    errors.append(
                        f"associated_lock de {win_id} ({win_item.get('associated_lock')!r}) "
                        f"incompatível com {cat_id} ({entry['associated_locks']!r})"
                    )

            for hg_id in entry["hg_b_ids"]:
                covered_hg_b.append(hg_id)
                if hg_id not in hg_md_locks:
                    errors.append(f"hg_b_id desconhecido no crosswalk: {hg_id!r}")
                    continue
                lock_cell = hg_md_locks[hg_id]
                allowed_locks = set(entry["associated_locks"]) | {"VM_EVIDENCE=NOT_COLLECTED"}
                if not any(lock_lit in lock_cell for lock_lit in allowed_locks):
                    errors.append(
                        f"trava de {hg_id} ({lock_cell!r}) incompatível com {cat_id} "
                        f"({entry['associated_locks']!r})"
                    )

        if tuple(seen_cat) != EXPECTED_CAT_B_IDS:
            errors.append(
                f"blocker_crosswalk deve listar exatamente {list(EXPECTED_CAT_B_IDS)}, "
                f"obtido {seen_cat}"
            )
        if w11_br_edges_from_index != w11_br_edges_from_md:
            errors.append(
                "arestas W11-BR <-> CAT-B divergem de ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md: "
                f"faltando={sorted(w11_br_edges_from_md - w11_br_edges_from_index)}, "
                f"extras={sorted(w11_br_edges_from_index - w11_br_edges_from_md)}"
            )
        if covered_w11_br != set(EXPECTED_W11_BR_IDS):
            errors.append(
                f"cobertura incompleta de W11-BR-01..W11-BR-09: "
                f"faltando={sorted(set(EXPECTED_W11_BR_IDS) - covered_w11_br)}"
            )
        if len(covered_win_b) != len(set(covered_win_b)) or set(covered_win_b) != set(
            EXPECTED_WIN_B_IDS
        ):
            errors.append(
                "cobertura 1-para-1 de WIN-B01..WIN-B12 violada: "
                f"faltando={sorted(set(EXPECTED_WIN_B_IDS) - set(covered_win_b))}, "
                f"duplicados={len(covered_win_b) - len(set(covered_win_b))}"
            )
        if len(covered_hg_b) != len(set(covered_hg_b)) or set(covered_hg_b) != set(
            EXPECTED_HG_B_IDS
        ):
            errors.append(
                "cobertura 1-para-1 de HG-B01..HG-B10 violada: "
                f"faltando={sorted(set(EXPECTED_HG_B_IDS) - set(covered_hg_b))}, "
                f"duplicados={len(covered_hg_b) - len(set(covered_hg_b))}"
            )

    # 9. Resumo de séries de bloqueios
    series = index.get("blocker_series_summary", {})
    if series.get("CAT-B", {}).get("count") != len(manifest_blockers):
        errors.append("blocker_series_summary.CAT-B.count divergente")
    if series.get("W11-BR", {}).get("count") != len(w11_br_rows):
        errors.append("blocker_series_summary.W11-BR.count divergente")
    if series.get("WIN-B", {}).get("count") != len(trace_blockers):
        errors.append("blocker_series_summary.WIN-B.count divergente")
    if series.get("HG-B", {}).get("count") != len(hg_md_rows):
        errors.append("blocker_series_summary.HG-B.count divergente")
    if blockers_status.get("metrics", {}).get("open_blocking_count") != 9:
        errors.append("win11-blockers-open-count deve permanecer 9")

    # 10. Reconciliação dos dois oráculos distintos de 16 campos
    oracles = index.get("oracle_schemas_reconciliation", {})
    w11_oracle_md_fields = [
        row[1].strip("`")
        for row in _extract_marked_table_rows(blocker_res_md, "W11-ORACLE-16-FIELDS")
    ]
    hg_oracle_md_fields = [
        row[1].strip("`")
        for row in _extract_marked_table_rows(host_guest_md, "HG-ORACLE-16-FIELDS")
    ]
    hg_oracle_schema_fields = list(hg_oracle_schema.get("required", []))

    w11_oracle_idx = oracles.get("w11_vm_execution_oracle", {})
    hg_oracle_idx = oracles.get("hg_structural_contract_oracle", {})

    if (
        w11_oracle_idx.get("field_count") != 16
        or w11_oracle_idx.get("fields") != w11_oracle_md_fields
    ):
        errors.append(
            "w11_vm_execution_oracle diverge dos 16 campos de "
            "ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md"
        )
    if (
        hg_oracle_idx.get("field_count") != 16
        or hg_oracle_idx.get("fields") != hg_oracle_md_fields
        or hg_oracle_idx.get("fields") != hg_oracle_schema_fields
    ):
        errors.append(
            "hg_structural_contract_oracle diverge dos 16 campos de "
            "ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.md / windows11-host-guest-oracle-v0.3.schema.json"
        )

    # 11. Paridade das 3 suítes de verificação (90 casos, todos NOT_RUN)
    suites_idx = index.get("verification_suites_index", {})
    cat_tests_md = _extract_marked_table_rows(catalog_md, "CAT-VERIFICATION-CRITERIA")
    hg_tests_md = _extract_marked_table_rows(host_guest_md, "HG-ACCEPTANCE-TESTS")
    win_tests_json = integration_trace.get("verification_tests", [])

    expected_suite_counts = {
        "CAT-T": len(cat_tests_md),
        "WIN-VT": len(win_tests_json),
        "HG-AT": len(hg_tests_md),
    }
    declared_suites = {
        s["suite_id"]: s for s in suites_idx.get("suites", []) if isinstance(s, dict)
    }
    if set(declared_suites.keys()) != set(expected_suite_counts.keys()):
        errors.append(
            "verification_suites_index.suites deve cobrir exatamente CAT-T, WIN-VT e HG-AT"
        )
    else:
        for suite_id, expected_count in expected_suite_counts.items():
            suite_entry = declared_suites[suite_id]
            if suite_entry.get("count") != expected_count:
                errors.append(
                    f"contagem da suíte {suite_id} divergente: esperado {expected_count}, "
                    f"obtido {suite_entry.get('count')!r}"
                )
            if suite_entry.get("status") != "NOT_RUN":
                errors.append(f"suíte {suite_id} deve permanecer com status NOT_RUN")

    if suites_idx.get("total_specified_cases") != sum(expected_suite_counts.values()):
        errors.append("verification_suites_index.total_specified_cases divergente do total real")
    if any(t.get("status") != "NOT_RUN" for t in win_tests_json):
        errors.append("algum teste WIN-VT saiu de NOT_RUN em windows11-integration-traceability")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de {EXPECTED_INDEX_ID}:\n - {joined}")

    return index


def _clone_trail_to_tmp(tmp_path: Path) -> Path:
    """Clona o índice de correspondência e os 8 artefatos fonte para tmp_path."""
    rel_paths = [CROSSWALK_REL_PATH, *(Path(p) for p in EXPECTED_SOURCE_ARTIFACTS.values())]
    for rel_path in rel_paths:
        dst = tmp_path / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / rel_path, dst)
    return tmp_path / CROSSWALK_REL_PATH


def _write_json(path: Path, data: dict[str, Any]) -> None:
    """Grava dicionário JSON UTF-8 formatado."""
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


# =============================================================================
# Testes positivos (paridade real em disco)
# =============================================================================


def test_windows11_crosswalk_index_and_cross_contract_parity() -> None:
    """Valida integralmente o índice externo e a paridade cruzada com todos os artefatos em disco."""
    index = validate_windows11_crosswalk_index(REPO_ROOT)
    assert index["index_id"] == EXPECTED_INDEX_ID
    assert index["deferred_scope_reconciliation"]["preserved_value"] == "DEFERRED_TO_PR2"
    assert index["verification_suites_index"]["total_specified_cases"] == 90
    assert len(index["blocker_crosswalk"]) == 9


# =============================================================================
# Testes negativos / consumidores fail-closed (provam que qualquer deriva falha)
# =============================================================================


def test_fails_closed_when_crosswalk_missing(tmp_path: Path) -> None:
    """Remoção do índice externo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="artefato JSON ausente"):
        validate_windows11_crosswalk_index(tmp_path)


def test_fails_closed_when_crosswalk_empty(tmp_path: Path) -> None:
    """Índice externo vazio deve falhar imediatamente em modo fail-closed."""
    target = tmp_path / CROSSWALK_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("  \n\t\n", encoding="utf-8")

    with pytest.raises(ValueError, match="artefato JSON vazio"):
        validate_windows11_crosswalk_index(tmp_path)


def test_fails_closed_when_duplicate_json_key_present(tmp_path: Path) -> None:
    """Chaves duplicadas no mesmo objeto JSON devem falhar em modo fail-closed."""
    target = _clone_trail_to_tmp(tmp_path)
    target.write_text('{"schema_version": "a", "schema_version": "b"}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="chave JSON duplicada"):
        validate_windows11_crosswalk_index(tmp_path)


def test_fails_closed_when_unknown_top_level_field_added(tmp_path: Path) -> None:
    """Campo desconhecido na raiz deve ser rejeitado (schema fechado)."""
    target = _clone_trail_to_tmp(tmp_path)
    _, data = _load_strict_json(target)
    data["unexpected_extra_field"] = True
    _write_json(target, data)

    with pytest.raises(ValueError, match="campos desconhecidos na raiz"):
        validate_windows11_crosswalk_index(tmp_path)


def test_fails_closed_when_w11_br_edge_removed(tmp_path: Path) -> None:
    """Remover uma correspondência W11-BR <-> CAT-B deve falhar contra o protocolo em disco."""
    target = _clone_trail_to_tmp(tmp_path)
    _, data = _load_strict_json(target)
    data["blocker_crosswalk"][0]["w11_br_ids"].remove("W11-BR-01")
    _write_json(target, data)

    with pytest.raises(ValueError, match="arestas W11-BR <-> CAT-B divergem"):
        validate_windows11_crosswalk_index(tmp_path)


def test_fails_closed_when_win_b_blocker_unmapped(tmp_path: Path) -> None:
    """Deixar qualquer bloqueio WIN-B01..WIN-B12 órfão deve falhar em modo fail-closed."""
    target = _clone_trail_to_tmp(tmp_path)
    _, data = _load_strict_json(target)
    data["blocker_crosswalk"][-1]["win_b_ids"].remove("WIN-B12")
    _write_json(target, data)

    with pytest.raises(ValueError, match="WIN-B01..WIN-B12"):
        validate_windows11_crosswalk_index(tmp_path)


def test_fails_closed_when_hg_b_blocker_unmapped(tmp_path: Path) -> None:
    """Deixar qualquer bloqueio HG-B01..HG-B10 órfão deve falhar em modo fail-closed."""
    target = _clone_trail_to_tmp(tmp_path)
    _, data = _load_strict_json(target)
    data["blocker_crosswalk"][-1]["hg_b_ids"].remove("HG-B10")
    _write_json(target, data)

    with pytest.raises(ValueError, match="HG-B01..HG-B10"):
        validate_windows11_crosswalk_index(tmp_path)


def test_fails_closed_when_canonical_lock_drifts(tmp_path: Path) -> None:
    """Qualquer deriva nas 9 travas canônicas compartilhadas deve falhar fechado."""
    target = _clone_trail_to_tmp(tmp_path)
    _, data = _load_strict_json(target)
    mutated = copy.deepcopy(data)
    mutated["canonical_status_locks"]["TESTS"] = "PASSED"
    _write_json(target, mutated)

    with pytest.raises(ValueError, match="canonical_status_locks diverge"):
        validate_windows11_crosswalk_index(tmp_path)


def test_fails_closed_when_deferred_scope_reconciliation_drifts(tmp_path: Path) -> None:
    """Alterar o registro de preservação de DEFERRED_TO_PR2 deve falhar em modo fail-closed."""
    target = _clone_trail_to_tmp(tmp_path)
    _, data = _load_strict_json(target)
    data["deferred_scope_reconciliation"]["preserved_value"] = "RESOLVED"
    _write_json(target, data)

    with pytest.raises(ValueError, match="deferred_scope_reconciliation.preserved_value"):
        validate_windows11_crosswalk_index(tmp_path)


def test_fails_closed_when_oracle_field_drifts(tmp_path: Path) -> None:
    """Remover qualquer campo de um dos dois oráculos de 16 campos deve falhar fechado."""
    target = _clone_trail_to_tmp(tmp_path)
    _, data = _load_strict_json(target)
    data["oracle_schemas_reconciliation"]["w11_vm_execution_oracle"]["fields"].pop()
    _write_json(target, data)

    with pytest.raises(ValueError, match="w11_vm_execution_oracle diverge"):
        validate_windows11_crosswalk_index(tmp_path)


def test_fails_closed_when_fabricated_sha256_injected(tmp_path: Path) -> None:
    """Injeção de hash SHA-256 hexadecimal de 64 caracteres deve falhar imediatamente."""
    target = _clone_trail_to_tmp(tmp_path)
    _, data = _load_strict_json(target)
    data["description"] = f"{data['description']} {'a' * 64}"
    _write_json(target, data)

    with pytest.raises(ValueError, match="SHA-256 hexadecimal de 64 caracteres proibido"):
        validate_windows11_crosswalk_index(tmp_path)


@pytest.mark.parametrize("forbidden_claim", FORBIDDEN_CLAIM_TOKENS)
def test_fails_closed_when_premature_claim_injected(
    tmp_path: Path,
    forbidden_claim: str,
) -> None:
    """Alegação prematura de execução/homologação/autorização deve falhar imediatamente."""
    target = _clone_trail_to_tmp(tmp_path)
    _, data = _load_strict_json(target)
    data["description"] = f"{data['description']} {forbidden_claim}"
    _write_json(target, data)

    with pytest.raises(ValueError, match="alegação proibida detectada"):
        validate_windows11_crosswalk_index(tmp_path)


def test_fails_closed_when_source_artifact_missing(tmp_path: Path) -> None:
    """Remoção de qualquer artefato fonte referenciado deve falhar em modo fail-closed."""
    _clone_trail_to_tmp(tmp_path)
    (tmp_path / EXPECTED_SOURCE_ARTIFACTS["blockers_status_manifest"]).unlink()

    with pytest.raises(ValueError, match="artefato JSON ausente"):
        validate_windows11_crosswalk_index(tmp_path)
