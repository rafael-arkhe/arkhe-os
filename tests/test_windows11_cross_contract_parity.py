"""Suíte consumidora fail-closed de paridade cruzada entre os contratos Windows 11 + WSL2.

Unifica duas camadas complementares de verificação fail-closed sobre todos os artefatos
`*windows11*` em `docs/contracts/**` (4 Markdown, 9 JSON na raiz e 1 fixture JSON em
`docs/contracts/fixtures/`) em `rafael-arkhe/arkhe-os`:

1. Validador cruzado global (`validate_windows11_cross_contract_parity`):
   - inventário fechado dos 4 contratos Markdown, 9 artefatos JSON e 1 fixture JSON Windows 11,
     incluindo varredura recursiva case-insensitive de `*windows11*` em `docs/contracts/**`;
   - pinagem idêntica do ambiente alvo (`ARKHE-WIN11-WSL2-E1-001`, `26H2`, `26300.10253`,
     `PRO_OR_ENTERPRISE`, `3.1.0`, `6.18.58.1`, `24.04.5 LTS`, `ArkheExec`, `arkhe-runner`,
     `network_profile=DISABLED` e as 6 diretivas de `/etc/wsl.conf`);
   - paridade integral das 9 travas epistêmicas literais, ausência de hashes SHA-256 fabricados
     de 64 hexadecimais e ausência de alegações prematuras em todos os 14 artefatos;
   - correspondência fechada de IDs entre contratos:
     - `CAT-B01..CAT-B09` ↔ `W11-BR-01..W11-BR-09` (bidirecional entre
       `windows11-blockers-status-v0.1.json`, `ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md` e
       `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`);
     - bijeção 1:1 `WIN-VT-001..WIN-VT-034` ↔ `WIN-T001..T018` (18), `WSL-T001..T008` (8) e
       `GOV-T001..T008` (8) via `canonical_loop_test_id`;
     - mapeamento fechado `WIN-B01..WIN-B12` → `W11-BR-01..W11-BR-09` via `promotion_blocker_refs`;
     - coerência de `environment_id`, política `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` e
       `WSL2` não-sandbox com `windows11-aos-bridge-mapping-v0.1.json`,
       `windows11-host-guest-oracle-v0.3.schema.json`,
       `fixtures/windows11-host-guest-oracle-fixtures-v0.3.json`,
       `windows11-e1-manifests-v0.1.schema.json`,
       `windows11-e1g-binary-manifest-v0.1.schema.json`,
       `windows11-environment-lock-v0.1.schema.json` e
       `windows11-surface-approval-v0.1.schema.json`.

2. Validador do índice externo de correspondência (`validate_windows11_crosswalk_index`):
   - carrega `docs/contracts/windows11-crosswalk-index-v0.1.json` em schema fechado;
   - valida paridade estrita contra todos os 13 artefatos fonte (`CAT-B01..CAT-B09`,
     `W11-BR-01..W11-BR-09`, `WIN-B01..WIN-B12`, `HG-B01..HG-B10` e
     `host_guest_oracle_fixtures`), cobertura integral de todos os arquivos `*windows11*` em
     `docs/contracts/**`, reconciliação de `deferred_scope` (`RESOLVED_IN_PR560` / `PR2 (#560)`),
     travas canônicas e específicas por artefato, reconciliação dos dois oráculos de 16 campos
     (`W11-ORACLE-16-FIELDS` e `HG-ORACLE-16-FIELDS`), índice das 3 suítes de verificação
     (90 casos, todos `NOT_RUN`) e crosswalk 1:1 `WIN-VT-001..WIN-VT-034` ↔ `WIN-T001..T018`
     + `WSL-T001..T008` + `GOV-T001..T008`.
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
CONTRACTS_DIR_REL = Path("docs/contracts")
CROSSWALK_REL_PATH = Path("docs/contracts/windows11-crosswalk-index-v0.1.json")

EXPECTED_MD_CONTRACTS: tuple[str, ...] = (
    "ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md",
    "ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md",
    "ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.md",
    "ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2.md",
)

EXPECTED_JSON_CONTRACTS: tuple[str, ...] = (
    "windows11-aos-bridge-mapping-v0.1.json",
    "windows11-blockers-status-v0.1.json",
    "windows11-crosswalk-index-v0.1.json",
    "windows11-e1-manifests-v0.1.schema.json",
    "windows11-e1g-binary-manifest-v0.1.schema.json",
    "windows11-environment-lock-v0.1.schema.json",
    "windows11-host-guest-oracle-v0.3.schema.json",
    "windows11-integration-traceability-v0.2.json",
    "windows11-surface-approval-v0.1.schema.json",
    "windows11-vm-qualification-v0.1.schema.json",
)

EXPECTED_WINDOWS11_FIXTURES: tuple[str, ...] = (
    "fixtures/windows11-host-guest-oracle-fixtures-v0.3.json",
)

EXPECTED_ALL_WINDOWS11_FILES: tuple[str, ...] = tuple(
    sorted(
        (
            *EXPECTED_MD_CONTRACTS,
            *EXPECTED_JSON_CONTRACTS,
            *EXPECTED_WINDOWS11_FIXTURES,
        )
    )
)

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
    "host_guest_oracle_fixtures": "docs/contracts/fixtures/windows11-host-guest-oracle-fixtures-v0.3.json",
    "aos_bridge_mapping": "docs/contracts/windows11-aos-bridge-mapping-v0.1.json",
    "e1_manifests_schema": "docs/contracts/windows11-e1-manifests-v0.1.schema.json",
    "e1g_binary_manifest_schema": "docs/contracts/windows11-e1g-binary-manifest-v0.1.schema.json",
    "environment_lock_schema": "docs/contracts/windows11-environment-lock-v0.1.schema.json",
    "surface_approval_schema": "docs/contracts/windows11-surface-approval-v0.1.schema.json",
    "vm_qualification_schema": "docs/contracts/windows11-vm-qualification-v0.1.schema.json",
}

EXPECTED_WIN_VT_PARTITION: dict[str, dict[str, Any]] = {
    "WIN-T": {"range": "WIN-T001..WIN-T018", "count": 18},
    "WSL-T": {"range": "WSL-T001..WSL-T008", "count": 8},
    "GOV-T": {"range": "GOV-T001..GOV-T008", "count": 8},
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
        "e1_manifest_schemas_segregation",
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

REQUIRED_CANONICAL_LOOP_CROSSWALK_KEYS: frozenset[str] = frozenset(
    {
        "source_artifact",
        "mapped_suite_id",
        "bijection_total",
        "required_status",
        "series",
        "win_vt_to_canonical_loop_test_id",
    }
)

EXPECTED_CANONICAL_LOOP_SERIES: dict[str, dict[str, Any]] = {
    "WIN-T": {
        "range": "WIN-T001..WIN-T018",
        "count": 18,
        "status": "NOT_RUN",
    },
    "WSL-T": {
        "range": "WSL-T001..WSL-T008",
        "count": 8,
        "status": "NOT_RUN",
    },
    "GOV-T": {
        "range": "GOV-T001..GOV-T008",
        "count": 8,
        "status": "NOT_RUN",
    },
}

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
EXPECTED_CANONICAL_LOCKS: dict[str, str] = SHARED_EPISTEMIC_LOCKS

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

EXPECTED_W11_BR_IDS: tuple[str, ...] = tuple(f"W11-BR-{i:02d}" for i in range(1, 10))
EXPECTED_CAT_B_IDS: tuple[str, ...] = tuple(f"CAT-B{i:02d}" for i in range(1, 10))
EXPECTED_WIN_B_IDS: tuple[str, ...] = tuple(f"WIN-B{i:02d}" for i in range(1, 13))
EXPECTED_HG_B_IDS: tuple[str, ...] = tuple(f"HG-B{i:02d}" for i in range(1, 11))
EXPECTED_WIN_VT_IDS: tuple[str, ...] = tuple(f"WIN-VT-{i:03d}" for i in range(1, 35))

EXPECTED_WIN_LOOP_TEST_IDS: tuple[str, ...] = tuple(f"WIN-T{i:03d}" for i in range(1, 19))
EXPECTED_WSL_LOOP_TEST_IDS: tuple[str, ...] = tuple(f"WSL-T{i:03d}" for i in range(1, 9))
EXPECTED_GOV_LOOP_TEST_IDS: tuple[str, ...] = tuple(f"GOV-T{i:03d}" for i in range(1, 9))
EXPECTED_CANONICAL_LOOP_TEST_IDS: frozenset[str] = frozenset(
    (*EXPECTED_WIN_LOOP_TEST_IDS, *EXPECTED_WSL_LOOP_TEST_IDS, *EXPECTED_GOV_LOOP_TEST_IDS)
)

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
CAT_ID_RE = re.compile(r"CAT-B\d{2}")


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
        raise ValueError(
            f"FAIL_CLOSED: marcadores BEGIN/END ausentes ou inválidos para {block_name}"
        )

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


# =============================================================================
# Camada 1: Validador cruzado global sobre todos os artefatos Windows 11
# =============================================================================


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
    discovered_all_windows11 = tuple(
        sorted(
            p.relative_to(contracts_dir).as_posix()
            for p in contracts_dir.rglob("*")
            if p.is_file() and "windows11" in p.relative_to(contracts_dir).as_posix().lower()
        )
    )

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
    if discovered_all_windows11 != EXPECTED_ALL_WINDOWS11_FILES:
        missing_files = sorted(set(EXPECTED_ALL_WINDOWS11_FILES) - set(discovered_all_windows11))
        unexpected_files = sorted(set(discovered_all_windows11) - set(EXPECTED_ALL_WINDOWS11_FILES))
        errors.append(
            "inventário recursivo de arquivos *windows11* em docs/contracts/** divergente: "
            f"ausentes={missing_files}, não_registrados={unexpected_files}"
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
    for name in (*EXPECTED_JSON_CONTRACTS, *EXPECTED_WINDOWS11_FIXTURES):
        path = contracts_dir / name
        if not path.is_file():
            errors.append(f"artefato JSON obrigatório ausente: {name}")
            continue
        try:
            raw_text, parsed = _load_strict_json(path)
        except ValueError as exc:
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

    # 2. Ausência absoluta de SHA-256 fabricado e alegações prematuras em TODOS os 11 artefatos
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

    # 3. Paridade de ambiente alvo e travas epistêmicas nos 10 artefatos JSON (9 raiz + 1 fixture)
    trace = json_docs["windows11-integration-traceability-v0.2.json"]
    blockers_status = json_docs["windows11-blockers-status-v0.1.json"]
    crosswalk_index = json_docs["windows11-crosswalk-index-v0.1.json"]
    e1_manifests_schema = json_docs["windows11-e1-manifests-v0.1.schema.json"]
    e1g_manifest_schema = json_docs["windows11-e1g-binary-manifest-v0.1.schema.json"]
    env_lock_schema = json_docs["windows11-environment-lock-v0.1.schema.json"]
    oracle_schema = json_docs["windows11-host-guest-oracle-v0.3.schema.json"]
    oracle_fixtures = json_docs["fixtures/windows11-host-guest-oracle-fixtures-v0.3.json"]
    surface_approval_schema = json_docs["windows11-surface-approval-v0.1.schema.json"]
    bridge_mapping = json_docs["windows11-aos-bridge-mapping-v0.1.json"]
    vm_qualification_schema = json_docs["windows11-vm-qualification-v0.1.schema.json"]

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

    # 3b. environment_id em todos os 7 JSONs
    if blockers_status.get("environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(
            f"blockers-status.environment_id divergente: {blockers_status.get('environment_id')!r}"
        )
    if crosswalk_index.get("environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(
            f"crosswalk-index.environment_id divergente: {crosswalk_index.get('environment_id')!r}"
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
    e1_manifests_meta = e1_manifests_schema.get("x-arkhe-contract", {})
    if e1_manifests_meta.get("target_environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(
            f"e1-manifests-schema.x-arkhe-contract.target_environment_id divergente: "
            f"{e1_manifests_meta.get('target_environment_id')!r}"
        )
    e1g_manifest_meta = e1g_manifest_schema.get("x-arkhe-contract", {})
    if e1g_manifest_meta.get("target_environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(
            f"e1g-binary-manifest-schema.x-arkhe-contract.target_environment_id divergente: "
            f"{e1g_manifest_meta.get('target_environment_id')!r}"
        )
    env_lock_meta = env_lock_schema.get("x-arkhe-contract", {})
    if env_lock_meta.get("target_environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(
            f"environment-lock-schema.x-arkhe-contract.target_environment_id divergente: "
            f"{env_lock_meta.get('target_environment_id')!r}"
        )
    surface_approval_meta = surface_approval_schema.get("x-arkhe-contract", {})
    if surface_approval_meta.get("target_environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(
            f"surface-approval-schema.x-arkhe-contract.target_environment_id divergente: "
            f"{surface_approval_meta.get('target_environment_id')!r}"
        )
    if bridge_mapping.get("target_environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(
            f"aos-bridge-mapping.target_environment_id divergente: "
            f"{bridge_mapping.get('target_environment_id')!r}"
        )
    vm_qualification_meta = vm_qualification_schema.get("x-arkhe-contract", {})
    if vm_qualification_meta.get("target_environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(
            f"vm-qualification-schema.x-arkhe-contract.target_environment_id divergente: "
            f"{vm_qualification_meta.get('target_environment_id')!r}"
        )
    if oracle_fixtures.get("target_environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(
            f"oracle-fixtures.target_environment_id divergente: "
            f"{oracle_fixtures.get('target_environment_id')!r}"
        )
    if (
        oracle_fixtures.get("target_schema_path")
        != "docs/contracts/windows11-host-guest-oracle-v0.3.schema.json"
    ):
        errors.append(
            f"oracle-fixtures.target_schema_path divergente: "
            f"{oracle_fixtures.get('target_schema_path')!r}"
        )
    if oracle_fixtures.get("evidence_origin") != "SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE":
        errors.append(
            f"oracle-fixtures.evidence_origin divergente: "
            f"{oracle_fixtures.get('evidence_origin')!r}"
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

    # 3d. Paridade das 9 travas epistêmicas em todos os JSONs com mapa de travas
    json_lock_sources: tuple[tuple[str, dict[str, Any]], ...] = (
        ("windows11-integration-traceability-v0.2.json", trace.get("status_locks", {})),
        ("windows11-blockers-status-v0.1.json", blockers_status.get("epistemic_locks", {})),
        ("windows11-crosswalk-index-v0.1.json", crosswalk_index.get("canonical_status_locks", {})),
        ("windows11-host-guest-oracle-v0.3.schema.json", oracle_meta.get("status_locks", {})),
        ("windows11-e1-manifests-v0.1.schema.json", e1_manifests_meta.get("status_locks", {})),
        (
            "windows11-e1g-binary-manifest-v0.1.schema.json",
            e1g_manifest_meta.get("status_locks", {}),
        ),
        (
            "fixtures/windows11-host-guest-oracle-fixtures-v0.3.json",
            oracle_fixtures.get("status_locks", {}),
        ),
        (
            "windows11-environment-lock-v0.1.schema.json",
            env_lock_meta.get("status_locks", {}),
        ),
        (
            "windows11-surface-approval-v0.1.schema.json",
            surface_approval_meta.get("status_locks", {}),
        ),
        (
            "windows11-vm-qualification-v0.1.schema.json",
            vm_qualification_meta.get("status_locks", {}),
        ),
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
    if (
        oracle_fixtures.get("epistemic_boundary", {}).get("wsl2_not_adversarial_sandbox")
        is not True
    ):
        errors.append("oracle-fixtures: wsl2_not_adversarial_sandbox deve ser true")
    if oracle_fixtures.get("status_locks", {}).get("VM_EVIDENCE") != "NOT_COLLECTED":
        errors.append("oracle-fixtures: status_locks.VM_EVIDENCE deve ser NOT_COLLECTED")
    if (
        e1_manifests_meta.get("epistemic_boundary", {}).get("wsl2_not_adversarial_sandbox")
        is not True
    ):
        errors.append("e1-manifests-schema: wsl2_not_adversarial_sandbox deve ser true")
    if (
        e1g_manifest_meta.get("epistemic_boundary", {}).get("wsl2_not_adversarial_sandbox")
        is not True
    ):
        errors.append("e1g-binary-manifest-schema: wsl2_not_adversarial_sandbox deve ser true")
    if env_lock_meta.get("epistemic_boundary", {}).get("wsl2_not_adversarial_sandbox") is not True:
        errors.append("environment-lock-schema: wsl2_not_adversarial_sandbox deve ser true")
    if (
        surface_approval_meta.get("epistemic_boundary", {}).get("wsl2_not_adversarial_sandbox")
        is not True
    ):
        errors.append("surface-approval-schema: wsl2_not_adversarial_sandbox deve ser true")
    if (
        vm_qualification_meta.get("epistemic_boundary", {}).get("wsl2_not_adversarial_sandbox")
        is not True
    ):
        errors.append("vm-qualification-schema: wsl2_not_adversarial_sandbox deve ser true")
    if trace.get("epistemic_policy", {}).get("wsl2_is_adversarial_sandbox") is not False:
        errors.append("traceability: wsl2_is_adversarial_sandbox deve ser false")
    if bridge_mapping.get("epistemic_policy", {}).get("fail_closed_default") is not True:
        errors.append("aos-bridge-mapping: epistemic_policy.fail_closed_default deve ser true")

    # 3f. Segregação física W11-BR-09 entre E1-G (13 campos) e E1-X (20 campos), sem duplicação
    e1_manifests_raw = json_raws["windows11-e1-manifests-v0.1.schema.json"]
    e1g_manifest_raw = json_raws["windows11-e1g-binary-manifest-v0.1.schema.json"]
    if "E1GBinaryManifestEntry" in e1_manifests_raw or "E1GBinaryManifestEntry" in (
        e1_manifests_schema.get("$defs") or {}
    ):
        errors.append(
            "windows11-e1-manifests-v0.1.schema.json: definição E1GBinaryManifestEntry duplicada "
            "proibida (W11-BR-09)"
        )
    if "oneOf" in e1_manifests_schema:
        errors.append(
            "windows11-e1-manifests-v0.1.schema.json: oneOf raiz proibido no schema exclusivo E1-X"
        )
    if e1_manifests_meta.get("surface") != "E1-X":
        errors.append(
            f"windows11-e1-manifests-v0.1.schema.json: surface deve ser 'E1-X', "
            f"obtido {e1_manifests_meta.get('surface')!r}"
        )
    if len(e1_manifests_schema.get("required", [])) != 20:
        errors.append(
            "windows11-e1-manifests-v0.1.schema.json: objeto raiz E1-X deve exigir 20 campos"
        )
    if e1_manifests_schema.get("properties", {}).get("declared_sha256", {}).get("const") != (
        "HASH_PENDING"
    ):
        errors.append(
            "windows11-e1-manifests-v0.1.schema.json: declared_sha256.const deve ser 'HASH_PENDING'"
        )
    if e1g_manifest_meta.get("surface") != "E1-G":
        errors.append(
            f"windows11-e1g-binary-manifest-v0.1.schema.json: surface deve ser 'E1-G', "
            f"obtido {e1g_manifest_meta.get('surface')!r}"
        )
    if len(e1g_manifest_schema.get("required", [])) != 13:
        errors.append(
            "windows11-e1g-binary-manifest-v0.1.schema.json: objeto raiz E1-G deve exigir 13 campos"
        )
    if e1g_manifest_schema.get("properties", {}).get("sha256_digest", {}).get("const") != (
        "HASH_PENDING"
    ):
        errors.append(
            "windows11-e1g-binary-manifest-v0.1.schema.json: sha256_digest.const deve ser "
            "'HASH_PENDING' em modo pré-VM"
        )
    if "windows11-e1x-staging-manifest-v0.1.schema.json" in e1g_manifest_raw:
        errors.append(
            "windows11-e1g-binary-manifest-v0.1.schema.json: referência obsoleta a "
            "windows11-e1x-staging-manifest-v0.1.schema.json proibida"
        )

    e1g_schema_files = [
        name
        for name, doc in json_docs.items()
        if name.endswith(".schema.json")
        and (
            doc.get("x-arkhe-contract", {}).get("surface") == "E1-G"
            or "E1GBinaryManifestEntry" in (doc.get("$defs") or {})
        )
    ]
    if e1g_schema_files != ["windows11-e1g-binary-manifest-v0.1.schema.json"]:
        errors.append(
            "definição E1-G deve existir exclusivamente em "
            f"windows11-e1g-binary-manifest-v0.1.schema.json, encontrado em {e1g_schema_files}"
        )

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


# =============================================================================
# Camada 2: Validador do índice externo windows11-crosswalk-index-v0.1.json
# =============================================================================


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
    _, hg_oracle_fixtures = _load_strict_json(repo_root / sources["host_guest_oracle_fixtures"])
    _, aos_bridge = _load_strict_json(repo_root / sources["aos_bridge_mapping"])
    _, e1x_schema = _load_strict_json(repo_root / sources["e1_manifests_schema"])
    _, e1g_schema = _load_strict_json(repo_root / sources["e1g_binary_manifest_schema"])
    _, vm_qual_schema = _load_strict_json(repo_root / sources["vm_qualification_schema"])

    # 5. Reconciliação de deferred_scope alinhada com windows11-blockers-status-v0.1.json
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
        if deferred_rec.get("preserved_target_pr") != "PR2 (#560)":
            errors.append("deferred_scope_reconciliation.preserved_target_pr deve ser 'PR2 (#560)'")
        if deferred_rec.get("preserved_value") != source_deferred.get("status"):
            errors.append(
                "deferred_scope_reconciliation.preserved_value diverge de "
                "windows11-blockers-status-v0.1.json"
            )
        if deferred_rec.get("preserved_value") != "RESOLVED_IN_PR560":
            errors.append(
                "deferred_scope_reconciliation.preserved_value deve ser 'RESOLVED_IN_PR560'"
            )
        if (
            deferred_rec.get("fulfilled_by_artifact") != sources["blocker_resolution_protocol"]
            or source_deferred.get("artifact") != sources["blocker_resolution_protocol"]
        ):
            errors.append(
                "deferred_scope_reconciliation.fulfilled_by_artifact deve apontar para "
                "ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md"
            )
        if deferred_rec.get("reconciliation_status") != "FULFILLED_AND_LINKED_IN_SOURCE_MANIFEST":
            errors.append("deferred_scope_reconciliation.reconciliation_status divergente")

    # 6. Paridade das 9 travas compartilhadas + extensões por artefato
    canonical_locks = index.get("canonical_status_locks")
    if canonical_locks != EXPECTED_CANONICAL_LOCKS:
        errors.append(f"canonical_status_locks diverge do esperado: obtido {canonical_locks!r}")

    if blockers_status.get("epistemic_locks") != EXPECTED_CANONICAL_LOCKS:
        errors.append("windows11-blockers-status-v0.1.json diverge das 9 travas canônicas")

    trace_locks = integration_trace.get("status_locks", {})
    hg_locks = hg_oracle_schema.get("x-arkhe-contract", {}).get("status_locks", {})
    hg_fixtures_locks = hg_oracle_fixtures.get("status_locks", {})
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
        if hg_fixtures_locks.get(lock_key) != lock_val:
            errors.append(
                f"trava {lock_key} em windows11-host-guest-oracle-fixtures-v0.3.json diverge: "
                f"esperado {lock_val!r}, obtido {hg_fixtures_locks.get(lock_key)!r}"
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
        sources["host_guest_oracle_fixtures"]: {
            k: v for k, v in hg_fixtures_locks.items() if k not in EXPECTED_CANONICAL_LOCKS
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
    if (
        vm_qual_schema.get("x-arkhe-contract", {}).get("target_environment_id")
        != EXPECTED_ENVIRONMENT_ID
    ):
        errors.append(
            "target_environment_id divergente em windows11-vm-qualification-v0.1.schema.json"
        )
    if hg_oracle_fixtures.get("target_environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(
            "target_environment_id divergente em windows11-host-guest-oracle-fixtures-v0.3.json"
        )
    if hg_oracle_fixtures.get("target_schema_path") != sources["host_guest_oracle_schema"]:
        errors.append(
            "target_schema_path divergente em windows11-host-guest-oracle-fixtures-v0.3.json"
        )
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
        for cat_id in CAT_ID_RE.findall(row[2]):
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
            if entry["w11_br_ids"] != manifest_item.get("resolution_blocker_refs"):
                errors.append(
                    f"w11_br_ids de {cat_id} ({entry['w11_br_ids']!r}) diverge de "
                    f"windows11-blockers-status.resolution_blocker_refs "
                    f"({manifest_item.get('resolution_blocker_refs')!r})"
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

    # 9b. Registro de segregação física dos schemas E1-G e E1-X (W11-BR-09)
    segregation = index.get("e1_manifest_schemas_segregation")
    if not isinstance(segregation, dict):
        errors.append("e1_manifest_schemas_segregation ausente ou inválida")
    else:
        if segregation.get("segregation_policy") != "PHYSICAL_PER_SURFACE_W11_BR_09":
            errors.append(
                "e1_manifest_schemas_segregation.segregation_policy deve ser "
                "'PHYSICAL_PER_SURFACE_W11_BR_09'"
            )
        if segregation.get("approval_segregation_ref") != "W11-BR-09":
            errors.append(
                "e1_manifest_schemas_segregation.approval_segregation_ref deve ser 'W11-BR-09'"
            )
        if segregation.get("no_duplicate_e1g_definition") is not True:
            errors.append(
                "e1_manifest_schemas_segregation.no_duplicate_e1g_definition deve ser true"
            )
        e1g_reg = segregation.get("e1g_binary_manifest", {})
        e1x_reg = segregation.get("e1x_staging_manifest", {})
        if (
            e1g_reg.get("surface") != "E1-G"
            or e1g_reg.get("blocker_ref") != "W11-BR-03"
            or e1g_reg.get("schema_artifact") != sources["e1g_binary_manifest_schema"]
            or e1g_reg.get("field_count") != len(e1g_schema.get("required", []))
            or e1g_reg.get("pre_vm_sha256_lock")
            != e1g_schema.get("properties", {}).get("sha256_digest", {}).get("const")
        ):
            errors.append(
                "e1_manifest_schemas_segregation.e1g_binary_manifest diverge de "
                "windows11-e1g-binary-manifest-v0.1.schema.json"
            )
        if (
            e1x_reg.get("surface") != "E1-X"
            or e1x_reg.get("blocker_ref") != "W11-BR-07"
            or e1x_reg.get("schema_artifact") != sources["e1_manifests_schema"]
            or e1x_reg.get("field_count") != len(e1x_schema.get("required", []))
            or e1x_reg.get("pre_vm_sha256_lock")
            != e1x_schema.get("properties", {}).get("declared_sha256", {}).get("const")
            or "E1GBinaryManifestEntry" in (e1x_schema.get("$defs") or {})
        ):
            errors.append(
                "e1_manifest_schemas_segregation.e1x_staging_manifest diverge de "
                "windows11-e1-manifests-v0.1.schema.json"
            )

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
    if hg_oracle_idx.get("source_fixtures_artifact") != sources["host_guest_oracle_fixtures"]:
        errors.append(
            "hg_structural_contract_oracle.source_fixtures_artifact diverge de "
            "source_artifacts.host_guest_oracle_fixtures"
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

    loop_xwalk = suites_idx.get("canonical_loop_test_id_crosswalk")
    if not isinstance(loop_xwalk, dict):
        errors.append("verification_suites_index.canonical_loop_test_id_crosswalk ausente")
    else:
        loop_keys = set(loop_xwalk.keys())
        if loop_keys != REQUIRED_CANONICAL_LOOP_CROSSWALK_KEYS:
            errors.append(
                "verification_suites_index.canonical_loop_test_id_crosswalk viola schema fechado: "
                f"esperado {sorted(REQUIRED_CANONICAL_LOOP_CROSSWALK_KEYS)}, "
                f"obtido {sorted(loop_keys)}"
            )
        if loop_xwalk.get("source_artifact") != sources["integration_traceability_matrix"]:
            errors.append(
                "canonical_loop_test_id_crosswalk.source_artifact diverge de "
                "source_artifacts.integration_traceability_matrix"
            )
        if loop_xwalk.get("mapped_suite_id") != "WIN-VT":
            errors.append("canonical_loop_test_id_crosswalk.mapped_suite_id deve ser 'WIN-VT'")
        if loop_xwalk.get("bijection_total") != len(EXPECTED_WIN_VT_IDS):
            errors.append(
                f"canonical_loop_test_id_crosswalk.bijection_total deve ser "
                f"{len(EXPECTED_WIN_VT_IDS)}"
            )
        if loop_xwalk.get("required_status") != "NOT_RUN":
            errors.append("canonical_loop_test_id_crosswalk.required_status deve ser 'NOT_RUN'")
        if loop_xwalk.get("series") != EXPECTED_CANONICAL_LOOP_SERIES:
            errors.append(
                "canonical_loop_test_id_crosswalk.series diverge do particionamento canônico "
                "WIN-T001..WIN-T018 (18), WSL-T001..WSL-T008 (8) e GOV-T001..GOV-T008 (8)"
            )

        expected_vt_map = {
            str(t["id"]): str(t["canonical_loop_test_id"])
            for t in win_tests_json
            if isinstance(t, dict) and "id" in t and "canonical_loop_test_id" in t
        }
        actual_vt_map = loop_xwalk.get("win_vt_to_canonical_loop_test_id")
        if actual_vt_map != expected_vt_map:
            errors.append(
                "canonical_loop_test_id_crosswalk.win_vt_to_canonical_loop_test_id diverge de "
                "windows11-integration-traceability-v0.2.json"
            )
        elif (
            tuple(actual_vt_map.keys()) != EXPECTED_WIN_VT_IDS
            or set(actual_vt_map.values()) != EXPECTED_CANONICAL_LOOP_TEST_IDS
            or len(set(actual_vt_map.values())) != len(EXPECTED_WIN_VT_IDS)
        ):
            errors.append(
                "canonical_loop_test_id_crosswalk.win_vt_to_canonical_loop_test_id não forma "
                "bijeção 1:1 completa WIN-VT-001..034 <-> WIN-T001..T018 / WSL-T001..T008 / "
                "GOV-T001..T008"
            )

    win_vt_suite = declared_suites.get("WIN-VT")
    if isinstance(win_vt_suite, dict):
        expected_win_vt_crosswalk = {
            t["id"]: t["canonical_loop_test_id"]
            for t in win_tests_json
            if isinstance(t, dict) and "id" in t and "canonical_loop_test_id" in t
        }
        actual_partition = win_vt_suite.get("canonical_loop_test_id_partition")
        if actual_partition != EXPECTED_WIN_VT_PARTITION:
            errors.append(
                "verification_suites_index.suites[WIN-VT].canonical_loop_test_id_partition "
                f"divergente: esperado {EXPECTED_WIN_VT_PARTITION!r}, obtido {actual_partition!r}"
            )
        actual_crosswalk = win_vt_suite.get("canonical_loop_test_id_crosswalk")
        if actual_crosswalk != expected_win_vt_crosswalk:
            errors.append(
                "verification_suites_index.suites[WIN-VT].canonical_loop_test_id_crosswalk "
                "diverge da bijeção 1:1 de windows11-integration-traceability-v0.2.json"
            )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de {EXPECTED_INDEX_ID}:\n - {joined}")

    return index


def discover_windows11_contract_artifacts(repo_root: Path = REPO_ROOT) -> set[str]:
    """Lista recursivamente todos os arquivos `*windows11*` em `docs/contracts/**` exceto o índice."""
    contracts_dir = repo_root / CONTRACTS_DIR_REL
    if not contracts_dir.is_dir():
        raise ValueError(f"FAIL_CLOSED: diretório de contratos ausente: {contracts_dir}")
    crosswalk_posix = CROSSWALK_REL_PATH.as_posix()
    return {
        path.relative_to(repo_root).as_posix()
        for path in contracts_dir.rglob("*")
        if path.is_file()
        and "windows11" in path.name.lower()
        and path.relative_to(repo_root).as_posix() != crosswalk_posix
    }


def validate_crosswalk_covers_all_windows11_artifacts_on_disk(
    repo_root: Path = REPO_ROOT,
) -> set[str]:
    """Falha fechado se qualquer artefato `*windows11*` em `docs/contracts/**` estiver fora de `source_artifacts`."""
    _, index = _load_strict_json(repo_root / CROSSWALK_REL_PATH)
    sources = index.get("source_artifacts")
    if not isinstance(sources, dict) or not sources:
        raise ValueError("FAIL_CLOSED: source_artifacts ausente ou inválido no crosswalk")

    registered = set(sources.values())
    discovered = discover_windows11_contract_artifacts(repo_root)
    unregistered = sorted(discovered - registered)
    missing_on_disk = sorted(registered - discovered)
    if unregistered or missing_on_disk:
        raise ValueError(
            "FAIL_CLOSED: divergência entre arquivos *windows11* em docs/contracts/** e "
            f"source_artifacts do crosswalk: não_registrados={unregistered}, "
            f"ausentes_em_disco={missing_on_disk}"
        )
    return registered


# =============================================================================
# Helpers de clonagem isolada para testes negativos
# =============================================================================


def _clone_all_windows11_contracts_to_tmp(tmp_path: Path) -> Path:
    """Copia todos os 12 artefatos Windows 11 para tmp_path para testes negativos isolados."""
    target_dir = tmp_path / CONTRACTS_DIR_REL
    target_dir.mkdir(parents=True, exist_ok=True)
    for name in (*EXPECTED_MD_CONTRACTS, *EXPECTED_JSON_CONTRACTS, *EXPECTED_WINDOWS11_FIXTURES):
        src = REPO_ROOT / CONTRACTS_DIR_REL / name
        dst = target_dir / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    return target_dir


def _clone_trail_to_tmp(tmp_path: Path) -> Path:
    """Clona o índice de correspondência e os 11 artefatos fonte para tmp_path."""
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


def test_windows11_cross_contract_parity_fail_closed() -> None:
    """Teste consumidor principal: valida paridade integral entre todos os contratos Windows 11."""
    validate_windows11_cross_contract_parity(REPO_ROOT)


def test_windows11_crosswalk_index_and_cross_contract_parity() -> None:
    """Valida integralmente o índice externo e a paridade cruzada com todos os artefatos em disco."""
    index = validate_windows11_crosswalk_index(REPO_ROOT)
    assert index["index_id"] == EXPECTED_INDEX_ID
    assert index["deferred_scope_reconciliation"]["preserved_value"] == "RESOLVED_IN_PR560"
    assert len(index["source_artifacts"]) == 14
    assert (
        index["source_artifacts"]["host_guest_oracle_fixtures"]
        == "docs/contracts/fixtures/windows11-host-guest-oracle-fixtures-v0.3.json"
    )
    assert index["verification_suites_index"]["total_specified_cases"] == 90
    loop_xwalk = index["verification_suites_index"]["canonical_loop_test_id_crosswalk"]
    assert loop_xwalk["bijection_total"] == 34
    assert len(loop_xwalk["win_vt_to_canonical_loop_test_id"]) == 34
    assert len(index["blocker_crosswalk"]) == 9


def test_crosswalk_source_artifacts_covers_all_windows11_files_on_disk() -> None:
    """Lista todos os arquivos `*windows11*` em `docs/contracts/**` e exige cobertura total em `source_artifacts`."""
    registered = validate_crosswalk_covers_all_windows11_artifacts_on_disk(REPO_ROOT)
    assert "docs/contracts/fixtures/windows11-host-guest-oracle-fixtures-v0.3.json" in registered
    assert len(registered) == len(EXPECTED_SOURCE_ARTIFACTS)


# =============================================================================
# Testes negativos — Camada 1 (paridade global)
# =============================================================================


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
    _write_json(schema_path, data)

    with pytest.raises(ValueError, match="trava TESTS divergente"):
        validate_windows11_cross_contract_parity(tmp_path)


def test_fails_closed_when_canonical_loop_test_id_bijection_broken(tmp_path: Path) -> None:
    """Duplicar ou omitir canonical_loop_test_id em WIN-VT-001..034 deve falhar fechado."""
    target_dir = _clone_all_windows11_contracts_to_tmp(tmp_path)
    trace_path = target_dir / "windows11-integration-traceability-v0.2.json"
    data = json.loads(trace_path.read_text(encoding="utf-8"))
    data["verification_tests"][1]["canonical_loop_test_id"] = "WIN-T001"
    _write_json(trace_path, data)

    with pytest.raises(ValueError, match="bijeção 1:1"):
        validate_windows11_cross_contract_parity(tmp_path)


def test_fails_closed_when_promotion_blocker_refs_uncovered(tmp_path: Path) -> None:
    """Deixar qualquer W11-BR-01..W11-BR-09 descoberto em promotion_blocker_refs deve falhar."""
    target_dir = _clone_all_windows11_contracts_to_tmp(tmp_path)
    trace_path = target_dir / "windows11-integration-traceability-v0.2.json"
    data = json.loads(trace_path.read_text(encoding="utf-8"))
    data["promotion_blockers"][0]["promotion_blocker_refs"] = ["W11-BR-02"]
    _write_json(trace_path, data)

    with pytest.raises(ValueError, match="W11-BR-01"):
        validate_windows11_cross_contract_parity(tmp_path)


def test_fails_closed_when_cat_to_w11_bidirectional_parity_broken(tmp_path: Path) -> None:
    """Quebrar paridade bidirecional CAT-B01..CAT-B09 <-> W11-BR-01..W11-BR-09 deve falhar."""
    target_dir = _clone_all_windows11_contracts_to_tmp(tmp_path)
    status_path = target_dir / "windows11-blockers-status-v0.1.json"
    data = json.loads(status_path.read_text(encoding="utf-8"))
    data["blockers"][5]["resolution_blocker_refs"] = ["W11-BR-09"]
    _write_json(status_path, data)

    with pytest.raises(ValueError, match="deriva bidirecional em CAT-B06"):
        validate_windows11_cross_contract_parity(tmp_path)


def test_fails_closed_when_fabricated_sha256_injected_in_any_artifact(tmp_path: Path) -> None:
    """Injetar hash SHA-256 fabricado em qualquer artefato Windows 11 deve falhar fechado."""
    target_dir = _clone_all_windows11_contracts_to_tmp(tmp_path)
    bridge_path = target_dir / "windows11-aos-bridge-mapping-v0.1.json"
    data = json.loads(bridge_path.read_text(encoding="utf-8"))
    data["description"] = f"{data['description']} {'a' * 64}"
    _write_json(bridge_path, data)

    with pytest.raises(ValueError, match="hash SHA-256 hexadecimal fabricado"):
        validate_windows11_cross_contract_parity(tmp_path)


# =============================================================================
# Testes negativos — Camada 2 (índice externo crosswalk)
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
    """Alterar o registro de reconciliação de deferred_scope deve falhar em modo fail-closed."""
    target = _clone_trail_to_tmp(tmp_path)
    _, data = _load_strict_json(target)
    data["deferred_scope_reconciliation"]["preserved_value"] = "DEFERRED_TO_PR2"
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


def test_fails_closed_when_unregistered_windows11_file_added_under_contracts(
    tmp_path: Path,
) -> None:
    """Arquivo *windows11* não registrado em qualquer subdiretório de docs/contracts/** falha."""
    target_dir = _clone_all_windows11_contracts_to_tmp(tmp_path)
    rogue = target_dir / "fixtures" / "windows11-unregistered-draft.json"
    rogue.write_text('{"rogue": true}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="inventário recursivo de arquivos \\*windows11\\*"):
        validate_windows11_cross_contract_parity(tmp_path)


def test_fails_closed_when_windows11_fixture_missing(tmp_path: Path) -> None:
    """Ausência da fixture do oráculo em docs/contracts/fixtures/ deve falhar fechado."""
    target_dir = _clone_all_windows11_contracts_to_tmp(tmp_path)
    (target_dir / "fixtures" / "windows11-host-guest-oracle-fixtures-v0.3.json").unlink()

    with pytest.raises(ValueError, match="inventário recursivo de arquivos \\*windows11\\*"):
        validate_windows11_cross_contract_parity(tmp_path)


def test_fails_closed_when_canonical_loop_test_id_crosswalk_drifts(tmp_path: Path) -> None:
    """Deriva no mapeamento WIN-VT -> WIN-T/WSL-T/GOV-T no crosswalk deve falhar fechado."""
    target = _clone_trail_to_tmp(tmp_path)
    _, data = _load_strict_json(target)
    loop_map = data["verification_suites_index"]["canonical_loop_test_id_crosswalk"][
        "win_vt_to_canonical_loop_test_id"
    ]
    loop_map["WIN-VT-001"] = "WIN-T002"
    _write_json(target, data)

    with pytest.raises(
        ValueError,
        match="canonical_loop_test_id_crosswalk.win_vt_to_canonical_loop_test_id diverge",
    ):
        validate_windows11_crosswalk_index(tmp_path)


def test_fails_closed_when_canonical_loop_series_count_drifts(tmp_path: Path) -> None:
    """Deriva na contagem das séries WIN-T/WSL-T/GOV-T no crosswalk deve falhar fechado."""
    target = _clone_trail_to_tmp(tmp_path)
    _, data = _load_strict_json(target)
    data["verification_suites_index"]["canonical_loop_test_id_crosswalk"]["series"]["GOV-T"][
        "count"
    ] = 7
    _write_json(target, data)

    with pytest.raises(ValueError, match="canonical_loop_test_id_crosswalk.series diverge"):
        validate_windows11_crosswalk_index(tmp_path)


def test_fails_closed_when_host_guest_oracle_fixtures_missing(tmp_path: Path) -> None:
    """Remoção da fixture referenciada em source_artifacts.host_guest_oracle_fixtures falha."""
    _clone_trail_to_tmp(tmp_path)
    (tmp_path / EXPECTED_SOURCE_ARTIFACTS["host_guest_oracle_fixtures"]).unlink()

    with pytest.raises(ValueError, match="artefato JSON ausente"):
        validate_windows11_crosswalk_index(tmp_path)


def test_fails_closed_when_unregistered_windows11_artifact_exists_on_disk(tmp_path: Path) -> None:
    """Qualquer arquivo `*windows11*` em `docs/contracts/**` fora de `source_artifacts` deve falhar."""
    _clone_trail_to_tmp(tmp_path)
    orphan = tmp_path / "docs/contracts/fixtures/windows11-unregistered-orphan-v0.1.json"
    orphan.parent.mkdir(parents=True, exist_ok=True)
    orphan.write_text('{"orphan": true}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="não_registrados"):
        validate_crosswalk_covers_all_windows11_artifacts_on_disk(tmp_path)


def test_fails_closed_when_win_vt_canonical_crosswalk_drifts(tmp_path: Path) -> None:
    """Qualquer deriva no mapeamento WIN-VT-001..WIN-VT-034 <-> WIN-T/WSL-T/GOV-T deve falhar."""
    target = _clone_trail_to_tmp(tmp_path)
    _, data = _load_strict_json(target)
    for suite in data["verification_suites_index"]["suites"]:
        if suite["suite_id"] == "WIN-VT":
            suite["canonical_loop_test_id_crosswalk"]["WIN-VT-001"] = "GOV-T008"
            break
    _write_json(target, data)

    with pytest.raises(ValueError, match="canonical_loop_test_id_crosswalk"):
        validate_windows11_crosswalk_index(tmp_path)


def test_fails_closed_when_duplicate_e1g_definition_reintroduced_in_e1x_schema(
    tmp_path: Path,
) -> None:
    """Reintroduzir E1GBinaryManifestEntry no schema E1-X deve falhar fechado na paridade cruzada."""
    target_dir = _clone_all_windows11_contracts_to_tmp(tmp_path)
    e1x_path = target_dir / "windows11-e1-manifests-v0.1.schema.json"
    data = json.loads(e1x_path.read_text(encoding="utf-8"))
    data["$defs"] = {"E1GBinaryManifestEntry": {"type": "object"}}
    _write_json(e1x_path, data)

    with pytest.raises(ValueError, match="E1GBinaryManifestEntry duplicada"):
        validate_windows11_cross_contract_parity(tmp_path)


def test_fails_closed_when_e1g_schema_references_obsolete_e1x_filename(tmp_path: Path) -> None:
    """Reintroduzir referência obsoleta a windows11-e1x-staging-manifest-v0.1.schema.json deve falhar."""
    target_dir = _clone_all_windows11_contracts_to_tmp(tmp_path)
    e1g_path = target_dir / "windows11-e1g-binary-manifest-v0.1.schema.json"
    data = json.loads(e1g_path.read_text(encoding="utf-8"))
    data["x-arkhe-contract"]["delivery_plan"]["e1x_surface"] = [
        "docs/contracts/windows11-e1x-staging-manifest-v0.1.schema.json"
    ]
    _write_json(e1g_path, data)

    with pytest.raises(ValueError, match="windows11-e1x-staging-manifest-v0.1.schema.json"):
        validate_windows11_cross_contract_parity(tmp_path)


def test_fails_closed_when_e1_manifest_segregation_in_crosswalk_drifts(tmp_path: Path) -> None:
    """Alterar o registro de segregação E1-G/E1-X no crosswalk deve falhar fechado."""
    target = _clone_trail_to_tmp(tmp_path)
    _, data = _load_strict_json(target)
    data["e1_manifest_schemas_segregation"]["e1x_staging_manifest"]["field_count"] = 13
    _write_json(target, data)

    with pytest.raises(ValueError, match="e1_manifest_schemas_segregation.e1x_staging_manifest"):
        validate_windows11_crosswalk_index(tmp_path)
