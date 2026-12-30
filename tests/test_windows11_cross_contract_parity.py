"""Suíte consumidora fail-closed de paridade cruzada entre os contratos Windows 11.

Valida a coerência fechada entre todos os artefatos `docs/contracts/*WINDOWS11*` e
`docs/contracts/windows11-*.json` em `rafael-arkhe/arkhe-os`:
- inventário fechado dos 4 contratos Markdown e 4 artefatos JSON Windows 11;
- pinagem idêntica do ambiente alvo (`ARKHE-WIN11-WSL2-E1-001`, `26H2`, `26300.10253`,
  `PRO_OR_ENTERPRISE`, `3.1.0`, `6.18.58.1`, `24.04.5 LTS`, `ArkheExec`, `arkhe-runner`,
  `network_profile=DISABLED` e as 6 diretivas de `/etc/wsl.conf`);
- paridade integral das 9 travas epistêmicas literais, ausência de hashes SHA-256 fabricados
  de 64 hexadecimais e ausência de alegações prematuras em todos os artefatos;
- correspondência fechada de IDs entre contratos:
  - `CAT-B01..CAT-B09` ↔ `W11-BR-01..W11-BR-09` (bidirecional entre
    `windows11-blockers-status-v0.1.json`, `ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md` e
    `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`);
  - bijeção 1:1 `WIN-VT-001..WIN-VT-034` ↔ `WIN-T001..T018` (18), `WSL-T001..T008` (8) e
    `GOV-T001..T008` (8) via `canonical_loop_test_id`;
  - mapeamento fechado `WIN-B01..WIN-B12` → `W11-BR-01..W11-BR-09` via `promotion_blocker_refs`;
  - coerência de `environment_id`, política `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` e
    `WSL2` não-sandbox com `windows11-aos-bridge-mapping-v0.1.json` e
    `windows11-host-guest-oracle-v0.3.schema.json`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACTS_DIR_REL = Path("docs/contracts")

EXPECTED_MD_CONTRACTS: tuple[str, ...] = (
    "ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md",
    "ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md",
    "ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.md",
    "ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2.md",
)

EXPECTED_JSON_CONTRACTS: tuple[str, ...] = (
    "windows11-aos-bridge-mapping-v0.1.json",
    "windows11-blockers-status-v0.1.json",
    "windows11-host-guest-oracle-v0.3.schema.json",
    "windows11-integration-traceability-v0.2.json",
)

EXPECTED_ENVIRONMENT_ID = "ARKHE-WIN11-WSL2-E1-001"

REQUIRED_ENV_PIN_TOKENS: tuple[str, ...] = (
    EXPECTED_ENVIRONMENT_ID,
    "26H2",
    "26300.10253",
    "PRO_OR_ENTERPRISE",
    "3.1.0",
    "6.18.58.1",
    "24.04.5 LTS",
    "ArkheExec",
    "arkhe-runner",
    "network_profile=DISABLED",
    "/etc/wsl.conf",
    "automount.enabled=false",
    "mountFsTab=false",
    "interop.enabled=false",
    "appendWindowsPath=false",
    "user.default=arkhe-runner",
    "boot.systemd=false",
)

REQUIRED_WSL_CONF_DIRECTIVES: tuple[str, ...] = (
    "automount.enabled=false",
    "mountFsTab=false",
    "interop.enabled=false",
    "appendWindowsPath=false",
    "user.default=arkhe-runner",
    "boot.systemd=false",
)

SHARED_EPISTEMIC_LOCKS: dict[str, str] = {
    "E1_G_BINARY_HASHES": "HASH_PENDING",
    "ENVIRONMENT_INSTALLED": "NOT_VERIFIED",
    "BINARY_MANIFEST": "NOT_GENERATED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "E1_PRODUCTION": "NOT_AUTHORIZED",
    "E2_PRIVILEGED_EFFECTS": "BLOCKED",
    "FREEZE": "NOT_AUTHORIZED",
}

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
)

EXPECTED_W11_BR_IDS: tuple[str, ...] = tuple(f"W11-BR-{i:02d}" for i in range(1, 10))
EXPECTED_CAT_B_IDS: tuple[str, ...] = tuple(f"CAT-B{i:02d}" for i in range(1, 10))
EXPECTED_WIN_B_IDS: tuple[str, ...] = tuple(f"WIN-B{i:02d}" for i in range(1, 13))
EXPECTED_WIN_VT_IDS: tuple[str, ...] = tuple(f"WIN-VT-{i:03d}" for i in range(1, 35))

EXPECTED_WIN_LOOP_TEST_IDS: tuple[str, ...] = tuple(f"WIN-T{i:03d}" for i in range(1, 19))
EXPECTED_WSL_LOOP_TEST_IDS: tuple[str, ...] = tuple(f"WSL-T{i:03d}" for i in range(1, 9))
EXPECTED_GOV_LOOP_TEST_IDS: tuple[str, ...] = tuple(f"GOV-T{i:03d}" for i in range(1, 9))
EXPECTED_CANONICAL_LOOP_TEST_IDS: frozenset[str] = frozenset(
    (*EXPECTED_WIN_LOOP_TEST_IDS, *EXPECTED_WSL_LOOP_TEST_IDS, *EXPECTED_GOV_LOOP_TEST_IDS)
)

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
CAT_ID_RE = re.compile(r"CAT-B\d{2}")


def _extract_marked_table_rows(content: str, block_name: str) -> list[list[str]]:
    """Extrai linhas de tabela Markdown delimitadas por marcadores BEGIN/END."""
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
        if all(set(cell) <= {"-", ":", " "} and "-" in cell for cell in cells):
            continue
        if not header_seen:
            header_seen = True
            continue
        rows.append(cells)
    return rows


def _strict_no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves duplicadas no mesmo objeto JSON em modo fail-closed."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"chave JSON duplicada detectada: {key!r}")
        result[key] = value
    return result


def _load_json(path: Path) -> tuple[str, dict[str, Any]]:
    """Lê e faz parse estrito de um artefato JSON de contrato."""
    raw_text = path.read_text(encoding="utf-8")
    if not raw_text.strip():
        raise ValueError(f"artefato JSON vazio: {path.name}")
    parsed = json.loads(raw_text, object_pairs_hook=_strict_no_duplicate_keys_hook)
    if not isinstance(parsed, dict):
        raise ValueError(f"raiz JSON deve ser objeto em {path.name}")
    return raw_text, parsed


def validate_windows11_cross_contract_parity(repo_root: Path) -> None:
    """Valida paridade cruzada fail-closed entre todos os contratos Windows 11.

    Lança ValueError detalhado em caso de ausência de artefato, deriva de pinagem
    do ambiente alvo, divergência de travas epistêmicas, quebra de bijeção de IDs
    ou injeção de SHA-256 fabricado / alegação prematura.
    """
    contracts_dir = repo_root / CONTRACTS_DIR_REL
    if not contracts_dir.is_dir():
        raise ValueError(f"FAIL_CLOSED: diretório de contratos ausente: {contracts_dir}")

    errors: list[str] = []

    discovered_md = tuple(sorted(p.name for p in contracts_dir.glob("*WINDOWS11*")))
    discovered_json = tuple(sorted(p.name for p in contracts_dir.glob("windows11-*.json")))

    if discovered_md != EXPECTED_MD_CONTRACTS:
        errors.append(
            f"inventário de contratos Markdown divergente: esperado {list(EXPECTED_MD_CONTRACTS)}, "
            f"encontrado {list(discovered_md)}"
        )
    if discovered_json != EXPECTED_JSON_CONTRACTS:
        errors.append(
            f"inventário de artefatos JSON divergente: esperado {list(EXPECTED_JSON_CONTRACTS)}, "
            f"encontrado {list(discovered_json)}"
        )

    md_contents: dict[str, str] = {}
    for name in EXPECTED_MD_CONTRACTS:
        path = contracts_dir / name
        if not path.is_file():
            errors.append(f"contrato Markdown obrigatório ausente: {name}")
            continue
        text = path.read_text(encoding="utf-8")
        if not text.strip():
            errors.append(f"contrato Markdown vazio: {name}")
            continue
        md_contents[name] = text

    json_raws: dict[str, str] = {}
    json_docs: dict[str, dict[str, Any]] = {}
    for name in EXPECTED_JSON_CONTRACTS:
        path = contracts_dir / name
        if not path.is_file():
            errors.append(f"artefato JSON obrigatório ausente: {name}")
            continue
        try:
            raw_text, parsed = _load_json(path)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            errors.append(f"erro ao carregar {name}: {exc}")
            continue
        json_raws[name] = raw_text
        json_docs[name] = parsed

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: falha de inventário dos contratos Windows 11:\n - {joined}")

    # 1. Pinagem idêntica do ambiente alvo + travas epistêmicas nos 4 contratos Markdown
    for name, content in md_contents.items():
        for token in REQUIRED_ENV_PIN_TOKENS:
            if token not in content:
                errors.append(f"{name}: parâmetro de ambiente alvo ausente ({token})")
        for lock_key, lock_val in SHARED_EPISTEMIC_LOCKS.items():
            literal = f"{lock_key}={lock_val}"
            if literal not in content:
                errors.append(f"{name}: trava epistêmica literal ausente ({literal})")
        if not re.search(r"(?i)WSL2[^\n]*não[^\n]*sandbox", content):
            errors.append(f"{name}: declaração de que WSL2 não é sandbox adversarial ausente")

    # 2. Ausência absoluta de SHA-256 fabricado e alegações prematuras em TODOS os 8 artefatos
    all_texts: list[tuple[str, str]] = [
        *md_contents.items(),
        *json_raws.items(),
    ]
    for name, raw_text in all_texts:
        fabricated = SHA256_HEX_RE.findall(raw_text)
        if fabricated:
            errors.append(f"{name}: hash SHA-256 hexadecimal fabricado detectado: {fabricated[:3]}")
        for forbidden in FORBIDDEN_CLAIM_TOKENS:
            # Em windows11-integration-traceability-v0.2.json, os tokens aparecem na lista
            # explícita `epistemic_policy.forbidden_claims` (declaração de proibição).
            if name == "windows11-integration-traceability-v0.2.json":
                doc = json_docs[name]
                sanitized = json.dumps(
                    {
                        k: (
                            {ek: ev for ek, ev in v.items() if ek != "forbidden_claims"}
                            if k == "epistemic_policy" and isinstance(v, dict)
                            else v
                        )
                        for k, v in doc.items()
                    },
                    ensure_ascii=False,
                )
                if forbidden in sanitized:
                    errors.append(f"{name}: alegação prematura proibida detectada ({forbidden})")
            elif forbidden in raw_text:
                errors.append(f"{name}: alegação prematura proibida detectada ({forbidden})")

    # 3. Paridade de ambiente alvo e travas epistêmicas nos 4 artefatos JSON
    trace = json_docs["windows11-integration-traceability-v0.2.json"]
    blockers_status = json_docs["windows11-blockers-status-v0.1.json"]
    oracle_schema = json_docs["windows11-host-guest-oracle-v0.3.schema.json"]
    bridge_mapping = json_docs["windows11-aos-bridge-mapping-v0.1.json"]

    # 3a. target_environment em windows11-integration-traceability-v0.2.json
    target_env = trace.get("target_environment", {})
    if target_env.get("environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(
            f"traceability.target_environment.environment_id divergente: "
            f"{target_env.get('environment_id')!r}"
        )
    if "26H2" not in str(target_env.get("host_os", "")):
        errors.append(
            f"traceability.target_environment.host_os sem 26H2: {target_env.get('host_os')!r}"
        )
    if target_env.get("host_min_build") != "26300.10253":
        errors.append(
            f"traceability.target_environment.host_min_build divergente: "
            f"{target_env.get('host_min_build')!r}"
        )
    if target_env.get("host_edition") != "PRO_OR_ENTERPRISE":
        errors.append(
            f"traceability.target_environment.host_edition divergente: "
            f"{target_env.get('host_edition')!r}"
        )
    if "3.1.0" not in str(target_env.get("virtualization_layer", "")):
        errors.append(
            f"traceability.target_environment.virtualization_layer sem 3.1.0: "
            f"{target_env.get('virtualization_layer')!r}"
        )
    if target_env.get("wsl2_kernel") != "6.18.58.1":
        errors.append(
            f"traceability.target_environment.wsl2_kernel divergente: "
            f"{target_env.get('wsl2_kernel')!r}"
        )
    if "24.04.5 LTS" not in str(target_env.get("guest_distro", "")):
        errors.append(
            f"traceability.target_environment.guest_distro sem 24.04.5 LTS: "
            f"{target_env.get('guest_distro')!r}"
        )
    if target_env.get("wsl_instance_name") != "ArkheExec":
        errors.append(
            f"traceability.target_environment.wsl_instance_name divergente: "
            f"{target_env.get('wsl_instance_name')!r}"
        )
    if target_env.get("guest_default_user") != "arkhe-runner":
        errors.append(
            f"traceability.target_environment.guest_default_user divergente: "
            f"{target_env.get('guest_default_user')!r}"
        )
    if target_env.get("network_profile") != "DISABLED":
        errors.append(
            f"traceability.target_environment.network_profile divergente: "
            f"{target_env.get('network_profile')!r}"
        )
    if target_env.get("wsl_conf_path") != "/etc/wsl.conf":
        errors.append(
            f"traceability.target_environment.wsl_conf_path divergente: "
            f"{target_env.get('wsl_conf_path')!r}"
        )
    if list(target_env.get("wsl_conf_directives", [])) != list(REQUIRED_WSL_CONF_DIRECTIVES):
        errors.append(
            f"traceability.target_environment.wsl_conf_directives divergente: "
            f"{target_env.get('wsl_conf_directives')!r}"
        )

    # 3b. environment_id em todos os JSONs
    if blockers_status.get("environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(
            f"blockers-status.environment_id divergente: {blockers_status.get('environment_id')!r}"
        )
    oracle_meta = oracle_schema.get("x-arkhe-contract", {})
    if oracle_meta.get("target_environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(
            f"oracle-schema.x-arkhe-contract.target_environment_id divergente: "
            f"{oracle_meta.get('target_environment_id')!r}"
        )
    oracle_env_const = oracle_schema.get("properties", {}).get("environment_id", {}).get("const")
    if oracle_env_const != EXPECTED_ENVIRONMENT_ID:
        errors.append(
            f"oracle-schema.properties.environment_id.const divergente: {oracle_env_const!r}"
        )
    if bridge_mapping.get("target_environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(
            f"aos-bridge-mapping.target_environment_id divergente: "
            f"{bridge_mapping.get('target_environment_id')!r}"
        )

    # 3c. Pinagem explícita do ambiente nas condições de resolução de blockers-status
    status_raw = json_raws["windows11-blockers-status-v0.1.json"]
    for pin_token in (
        "26H2",
        "26300.10253",
        "PRO_OR_ENTERPRISE",
        "3.1.0",
        "6.18.58.1",
        "24.04.5 LTS",
        "ArkheExec",
        "network_profile=DISABLED",
    ):
        if pin_token not in status_raw:
            errors.append(
                f"windows11-blockers-status-v0.1.json: token de pinagem ausente ({pin_token})"
            )

    # 3d. Paridade das 9 travas epistêmicas nos JSONs com mapa de travas
    json_lock_sources: tuple[tuple[str, dict[str, Any]], ...] = (
        ("windows11-integration-traceability-v0.2.json", trace.get("status_locks", {})),
        ("windows11-blockers-status-v0.1.json", blockers_status.get("epistemic_locks", {})),
        ("windows11-host-guest-oracle-v0.3.schema.json", oracle_meta.get("status_locks", {})),
    )
    for source_name, locks_map in json_lock_sources:
        for lock_key, expected_val in SHARED_EPISTEMIC_LOCKS.items():
            actual_val = locks_map.get(lock_key)
            if actual_val != expected_val:
                errors.append(
                    f"{source_name}: trava {lock_key} divergente "
                    f"(esperado {expected_val!r}, obtido {actual_val!r})"
                )

    # 3e. Coerência de não-mutação de schemas canônicos e política não-sandbox
    trace_mut = trace.get("core_contracts", {}).get("mutation_policy")
    bridge_mut = bridge_mapping.get("canonical_contract_sources", {}).get("mutation_policy")
    if trace_mut != "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS" or trace_mut != bridge_mut:
        errors.append(
            f"divergência em mutation_policy entre traceability ({trace_mut!r}) "
            f"e aos-bridge-mapping ({bridge_mut!r})"
        )
    if oracle_meta.get("epistemic_boundary", {}).get("wsl2_not_adversarial_sandbox") is not True:
        errors.append("oracle-schema: wsl2_not_adversarial_sandbox deve ser true")
    if trace.get("epistemic_policy", {}).get("wsl2_is_adversarial_sandbox") is not False:
        errors.append("traceability: wsl2_is_adversarial_sandbox deve ser false")
    if bridge_mapping.get("epistemic_policy", {}).get("fail_closed_default") is not True:
        errors.append("aos-bridge-mapping: epistemic_policy.fail_closed_default deve ser true")

    # 4. Paridade fechada de IDs: CAT-B01..CAT-B09 ↔ W11-BR-01..W11-BR-09
    deferred_artifact = blockers_status.get("deferred_scope", {}).get("artifact")
    if deferred_artifact != "docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md":
        errors.append(f"blockers-status.deferred_scope.artifact divergente: {deferred_artifact!r}")
    elif not (repo_root / deferred_artifact).is_file():
        errors.append(f"documento referenciado ausente em disco: {deferred_artifact}")

    if blockers_status.get("metrics", {}).get("open_blocking_count") != 9:
        errors.append("blockers-status.metrics.open_blocking_count deve ser 9")

    # Extrair matriz W11-BLOCKER-RESOLUTION-MATRIX do protocolo MD
    resolution_md = md_contents["ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md"]
    try:
        w11_rows = _extract_marked_table_rows(resolution_md, "W11-BLOCKER-RESOLUTION-MATRIX")
    except ValueError as exc:
        errors.append(f"ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md: {exc}")
        w11_rows = []

    md_w11_ids = tuple(row[0].strip("`") for row in w11_rows)
    if md_w11_ids != EXPECTED_W11_BR_IDS:
        errors.append(
            f"W11-BLOCKER-RESOLUTION-MATRIX divergente: esperado {list(EXPECTED_W11_BR_IDS)}, "
            f"encontrado {list(md_w11_ids)}"
        )

    expected_cat_to_w11: dict[str, list[str]] = {cat_id: [] for cat_id in EXPECTED_CAT_B_IDS}
    for row in w11_rows:
        w11_id = row[0].strip("`")
        cat_refs = CAT_ID_RE.findall(row[2]) if len(row) > 2 else []
        for cat_id in cat_refs:
            if cat_id in expected_cat_to_w11:
                expected_cat_to_w11[cat_id].append(w11_id)

    # Extrair tabela CAT-PROMOTION-BLOCKERS do catálogo E1 MD
    catalog_md = md_contents["ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md"]
    try:
        cat_rows = _extract_marked_table_rows(catalog_md, "CAT-PROMOTION-BLOCKERS")
    except ValueError as exc:
        errors.append(f"ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md: {exc}")
        cat_rows = []
    md_cat_ids = tuple(row[0].strip("`") for row in cat_rows)
    if md_cat_ids != EXPECTED_CAT_B_IDS:
        errors.append(
            f"CAT-PROMOTION-BLOCKERS divergente: esperado {list(EXPECTED_CAT_B_IDS)}, "
            f"encontrado {list(md_cat_ids)}"
        )

    status_blockers = blockers_status.get("blockers", [])
    json_cat_ids = tuple(b.get("id") for b in status_blockers if isinstance(b, dict))
    if json_cat_ids != EXPECTED_CAT_B_IDS:
        errors.append(
            f"blockers-status.blockers IDs divergentes: esperado {list(EXPECTED_CAT_B_IDS)}, "
            f"encontrado {list(json_cat_ids)}"
        )

    covered_w11_from_status: set[str] = set()
    for item in status_blockers:
        cat_id = item.get("id")
        actual_refs = item.get("resolution_blocker_refs")
        expected_refs = expected_cat_to_w11.get(str(cat_id))
        if actual_refs != expected_refs:
            errors.append(
                f"deriva bidirecional em {cat_id}: blockers-status.resolution_blocker_refs="
                f"{actual_refs!r} vs ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md={expected_refs!r}"
            )
        if isinstance(actual_refs, list):
            covered_w11_from_status.update(actual_refs)

    if covered_w11_from_status != set(EXPECTED_W11_BR_IDS):
        errors.append(
            f"blockers-status não cobre integralmente W11-BR-01..W11-BR-09: "
            f"coberto={sorted(covered_w11_from_status)}"
        )

    # 5. Paridade fechada de IDs em windows11-integration-traceability-v0.2.json:
    #    5a. Bijeção 1:1 WIN-VT-001..034 <-> WIN-T001..T018 (18) + WSL-T001..T008 (8) + GOV-T001..T008 (8)
    vts = trace.get("verification_tests", [])
    vt_ids = tuple(v.get("id") for v in vts if isinstance(v, dict))
    if vt_ids != EXPECTED_WIN_VT_IDS:
        errors.append(
            f"traceability.verification_tests IDs divergentes: esperado {len(EXPECTED_WIN_VT_IDS)} "
            f"itens WIN-VT-001..034, encontrado {len(vt_ids)}"
        )

    canonical_ids: list[str] = []
    for vt in vts:
        vt_id = vt.get("id")
        canonical_id = vt.get("canonical_loop_test_id")
        if not isinstance(canonical_id, str) or not canonical_id.strip():
            errors.append(f"traceability.verification_tests[{vt_id}] sem canonical_loop_test_id")
            continue
        canonical_ids.append(canonical_id)
        if vt.get("status") != "NOT_RUN":
            errors.append(f"traceability.verification_tests[{vt_id}] deve permanecer NOT_RUN")

    if len(canonical_ids) != 34 or len(set(canonical_ids)) != 34:
        errors.append(
            f"canonical_loop_test_id deve formar bijeção 1:1 com 34 IDs únicos "
            f"(encontrados {len(canonical_ids)} total, {len(set(canonical_ids))} únicos)"
        )
    if set(canonical_ids) != EXPECTED_CANONICAL_LOOP_TEST_IDS:
        missing_canonical = sorted(EXPECTED_CANONICAL_LOOP_TEST_IDS - set(canonical_ids))
        extra_canonical = sorted(set(canonical_ids) - EXPECTED_CANONICAL_LOOP_TEST_IDS)
        errors.append(
            f"conjunto canonical_loop_test_id divergente: ausentes={missing_canonical}, "
            f"desconhecidos={extra_canonical}"
        )

    win_count = sum(1 for cid in canonical_ids if cid.startswith("WIN-T"))
    wsl_count = sum(1 for cid in canonical_ids if cid.startswith("WSL-T"))
    gov_count = sum(1 for cid in canonical_ids if cid.startswith("GOV-T"))
    if (win_count, wsl_count, gov_count) != (18, 8, 8):
        errors.append(
            f"partição canonical_loop_test_id deve ser (18 WIN-T, 8 WSL-T, 8 GOV-T), "
            f"obtido ({win_count}, {wsl_count}, {gov_count})"
        )

    #    5b. promotion_blocker_refs ligando WIN-B01..WIN-B12 a W11-BR-01..W11-BR-09
    promo_blockers = trace.get("promotion_blockers", [])
    promo_ids = tuple(b.get("id") for b in promo_blockers if isinstance(b, dict))
    if promo_ids != EXPECTED_WIN_B_IDS:
        errors.append(
            f"traceability.promotion_blockers IDs divergentes: esperado {list(EXPECTED_WIN_B_IDS)}, "
            f"encontrado {list(promo_ids)}"
        )

    covered_w11_from_trace: set[str] = set()
    valid_w11_set = set(EXPECTED_W11_BR_IDS)
    for blk in promo_blockers:
        blk_id = blk.get("id")
        if blk.get("status") != "BLOCKED":
            errors.append(f"traceability.promotion_blockers[{blk_id}] deve permanecer BLOCKED")
        refs = blk.get("promotion_blocker_refs")
        if not isinstance(refs, list) or not refs:
            errors.append(
                f"traceability.promotion_blockers[{blk_id}] deve definir promotion_blocker_refs não vazio"
            )
            continue
        invalid_refs = [ref for ref in refs if ref not in valid_w11_set]
        if invalid_refs:
            errors.append(
                f"traceability.promotion_blockers[{blk_id}] contém promotion_blocker_refs inválidos: "
                f"{invalid_refs}"
            )
        if len(refs) != len(set(refs)):
            errors.append(
                f"traceability.promotion_blockers[{blk_id}] contém promotion_blocker_refs duplicados: "
                f"{refs}"
            )
        covered_w11_from_trace.update(refs)

    if covered_w11_from_trace != valid_w11_set:
        missing_w11 = sorted(valid_w11_set - covered_w11_from_trace)
        errors.append(
            f"traceability.promotion_blockers não cobre todos os W11-BR-01..W11-BR-09: "
            f"ausentes={missing_w11}"
        )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: deriva cruzada nos contratos Windows 11:\n - {joined}")


def _clone_all_windows11_contracts_to_tmp(tmp_path: Path) -> Path:
    """Copia todos os 8 artefatos Windows 11 para tmp_path para testes negativos isolados."""
    target_dir = tmp_path / CONTRACTS_DIR_REL
    target_dir.mkdir(parents=True, exist_ok=True)
    for name in (*EXPECTED_MD_CONTRACTS, *EXPECTED_JSON_CONTRACTS):
        src = REPO_ROOT / CONTRACTS_DIR_REL / name
        (target_dir / name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    return target_dir


def test_windows11_cross_contract_parity_fail_closed() -> None:
    """Teste consumidor principal: valida paridade integral entre todos os contratos Windows 11."""
    validate_windows11_cross_contract_parity(REPO_ROOT)


@pytest.mark.parametrize(
    "pin_token",
    [
        "26H2",
        "26300.10253",
        "3.1.0",
        "6.18.58.1",
        "24.04.5 LTS",
        "ArkheExec",
        "arkhe-runner",
        "network_profile=DISABLED",
    ],
)
def test_fails_closed_on_environment_pin_drift_in_markdown(
    tmp_path: Path,
    pin_token: str,
) -> None:
    """Deriva de qualquer token de pinagem do ambiente alvo em contrato MD deve falhar fechado."""
    target_dir = _clone_all_windows11_contracts_to_tmp(tmp_path)
    doc_path = target_dir / "ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.md"
    tampered = doc_path.read_text(encoding="utf-8").replace(pin_token, "DRIFTED_ENV_VALUE")
    doc_path.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="parâmetro de ambiente alvo ausente"):
        validate_windows11_cross_contract_parity(tmp_path)


def test_fails_closed_on_epistemic_lock_drift_across_json(tmp_path: Path) -> None:
    """Enfraquecer qualquer trava epistêmica em um artefato JSON deve falhar fechado."""
    target_dir = _clone_all_windows11_contracts_to_tmp(tmp_path)
    schema_path = target_dir / "windows11-host-guest-oracle-v0.3.schema.json"
    data = json.loads(schema_path.read_text(encoding="utf-8"))
    data["x-arkhe-contract"]["status_locks"]["TESTS"] = "PASSED"
    schema_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="trava TESTS divergente"):
        validate_windows11_cross_contract_parity(tmp_path)


def test_fails_closed_when_canonical_loop_test_id_bijection_broken(tmp_path: Path) -> None:
    """Duplicar ou omitir canonical_loop_test_id em WIN-VT-001..034 deve falhar fechado."""
    target_dir = _clone_all_windows11_contracts_to_tmp(tmp_path)
    trace_path = target_dir / "windows11-integration-traceability-v0.2.json"
    data = json.loads(trace_path.read_text(encoding="utf-8"))
    data["verification_tests"][1]["canonical_loop_test_id"] = "WIN-T001"
    trace_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="bijeção 1:1"):
        validate_windows11_cross_contract_parity(tmp_path)


def test_fails_closed_when_promotion_blocker_refs_uncovered(tmp_path: Path) -> None:
    """Deixar qualquer W11-BR-01..W11-BR-09 descoberto em promotion_blocker_refs deve falhar."""
    target_dir = _clone_all_windows11_contracts_to_tmp(tmp_path)
    trace_path = target_dir / "windows11-integration-traceability-v0.2.json"
    data = json.loads(trace_path.read_text(encoding="utf-8"))
    data["promotion_blockers"][0]["promotion_blocker_refs"] = ["W11-BR-02"]
    trace_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="W11-BR-01"):
        validate_windows11_cross_contract_parity(tmp_path)


def test_fails_closed_when_cat_to_w11_bidirectional_parity_broken(tmp_path: Path) -> None:
    """Quebrar paridade bidirecional CAT-B01..CAT-B09 <-> W11-BR-01..W11-BR-09 deve falhar."""
    target_dir = _clone_all_windows11_contracts_to_tmp(tmp_path)
    status_path = target_dir / "windows11-blockers-status-v0.1.json"
    data = json.loads(status_path.read_text(encoding="utf-8"))
    data["blockers"][5]["resolution_blocker_refs"] = ["W11-BR-09"]
    status_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="deriva bidirecional em CAT-B06"):
        validate_windows11_cross_contract_parity(tmp_path)


def test_fails_closed_when_fabricated_sha256_injected_in_any_artifact(tmp_path: Path) -> None:
    """Injetar hash SHA-256 fabricado em qualquer artefato Windows 11 deve falhar fechado."""
    target_dir = _clone_all_windows11_contracts_to_tmp(tmp_path)
    bridge_path = target_dir / "windows11-aos-bridge-mapping-v0.1.json"
    data = json.loads(bridge_path.read_text(encoding="utf-8"))
    data["description"] = f"{data['description']} {'a' * 64}"
    bridge_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="hash SHA-256 hexadecimal fabricado"):
        validate_windows11_cross_contract_parity(tmp_path)
