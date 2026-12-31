"""Suíte consumidora fail-closed para os schemas Draft 2020-12 e paridade cruzada DNS v0.1.

Valida diretamente do disco:
1. `docs/contracts/ARKHE-LINUX-DNS-SCHEMAS-v0.1.schema.json` como JSON Schema Draft 2020-12
   fechado (`additionalProperties: false` em todos os `$defs`) para os 3 payloads normativos:
   - `DNSValidationManifest` (`ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1.md`)
   - `DNSHostNetworkInventory` (`ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.md`)
   - `DNSEgressPolicyProposal` (`ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1.md`)
2. Fixtures válidas (incluindo os blocos JSON canônicos extraídos diretamente dos 3 contratos
   Markdown) e fixtures negativas via `jsonschema.Draft202012Validator`, cobrindo rejeição de
   FQDNs crus, `NOT_RUN` com `exit_code`, campo desconhecido, promoção prematura de
   `VALIDATION_PASS` e `EGRESS_POLICY_READY`, bloqueio cego de `tcp dport 443` e `flush ruleset`.
3. Paridade cruzada estrita entre os 5 contratos `ARKHE-LINUX-DNS-*.md`:
   - Travas normativas (`DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`, `EGRESS_ENFORCEMENT=NOT_PERFORMED`,
     `VM_CREATION=NOT_PERFORMED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`);
   - Versões pinadas (`unbound 1.24.2-1ubuntu2.4`, `systemd 259.9-0ubuntu0.1`,
     `nftables 1.1.6-1`) e paridade dos 8 pacotes do snapshot APT;
   - Grafo de referências cruzadas e baseline arquitetural compartilhado.
"""

from __future__ import annotations

import copy
import json
import re
import shutil
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-LINUX-DNS-SCHEMAS-v0.1.schema.json")
FORBIDDEN_DUPLICATE_SCHEMA_PATHS: tuple[Path, ...] = (
    Path("docs/contracts/ARKHE-LINUX-DNS-VALIDATION-MANIFEST-v0.1.schema.json"),
    Path("docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.schema.json"),
    Path("docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL-v0.1.schema.json"),
)

CONTRACT_PATHS: dict[str, Path] = {
    "protocol_catalog": Path(
        "docs/contracts/ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1.md"
    ),
    "implementation_profile": Path("docs/contracts/ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.md"),
    "validation_plan": Path("docs/contracts/ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1.md"),
    "host_network_inventory": Path("docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.md"),
    "egress_policy": Path("docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1.md"),
}

CONTRACT_IDS: dict[str, str] = {key: path.stem for key, path in CONTRACT_PATHS.items()}

EXPECTED_PINNED_VERSIONS: dict[str, str] = {
    "unbound": "1.24.2-1ubuntu2.4",
    "systemd": "259.9-0ubuntu0.1",
    "systemd-resolved": "259.9-0ubuntu0.1",
    "nftables": "1.1.6-1",
}

EXPECTED_SNAPSHOT_PACKAGES: frozenset[str] = frozenset(
    {
        "unbound",
        "unbound-anchor",
        "libunbound8",
        "systemd",
        "systemd-resolved",
        "nftables",
        "bind9-dnsutils",
        "ldnsutils",
    }
)

EXPECTED_STATUS_LOCKS: dict[str, str] = {
    "DOH_BYPASS_PREVENTION": "NOT_ESTABLISHED",
    "EGRESS_ENFORCEMENT": "NOT_PERFORMED",
    "VM_CREATION": "NOT_PERFORMED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
}

REQUIRED_LOCKS_BY_CONTRACT: dict[str, tuple[str, ...]] = {
    "protocol_catalog": (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "TESTS=NOT_RUN",
        "HOMOLOGATION=NOT_ESTABLISHED",
    ),
    "implementation_profile": (
        "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "TESTS=NOT_RUN",
        "HOMOLOGATION=NOT_ESTABLISHED",
    ),
    "validation_plan": (
        "VM_CREATION=NOT_PERFORMED",
        "DOH_COVERAGE=NOT_ESTABLISHED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "TESTS=NOT_RUN",
        "HOMOLOGATION=NOT_ESTABLISHED",
    ),
    "host_network_inventory": (
        "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED",
        "EGRESS_ENFORCEMENT=NOT_PERFORMED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
    "egress_policy": (
        "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED",
        "EGRESS_ENFORCEMENT=NOT_PERFORMED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "TESTS=NOT_RUN",
        "HOMOLOGATION=NOT_ESTABLISHED",
    ),
}

FORBIDDEN_PROMOTION_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "HOMOLOGATION=ESTABLISHED",
    "TESTS=PASSED",
    "TESTS=PASS",
    "VM_CREATION=PERFORMED",
    "EGRESS_ENFORCEMENT=PERFORMED",
    "EGRESS_ENFORCEMENT=ACTIVE",
    "EGRESS_ENFORCEMENT=ENABLED",
    "DOH_BYPASS_PREVENTION=ESTABLISHED",
    "DOH_COVERAGE=ESTABLISHED",
)

EXPECTED_XREF_TOPOLOGY: dict[str, tuple[str, ...]] = {
    "ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1": (
        "ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1",
    ),
    "ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1": (
        "ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1",
        "ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1",
        "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1",
        "ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1",
    ),
    "ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1": ("ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1",),
    "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1": (
        "ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1",
        "ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1",
        "ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1",
    ),
    "ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1": (
        "ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1",
        "ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1",
        "ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1",
        "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1",
    ),
}

ALL_37_VALIDATION_TEST_IDS: tuple[str, ...] = tuple(
    f"DNS-IM-AT-{i:03d}" for i in range(0, 25)
) + tuple(f"DNS-IM-NT-{i:03d}" for i in range(1, 13))

UTC_ISO_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$")
SAMPLE_SHA256_A = "a" * 64
SAMPLE_SHA256_B = "b" * 64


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
        raise ValueError(f"FAIL_CLOSED: arquivo JSON ausente: {path.as_posix()}")

    raw_text = path.read_text(encoding="utf-8")
    if not raw_text.strip():
        raise ValueError(f"FAIL_CLOSED: arquivo JSON vazio: {path.as_posix()}")

    try:
        parsed = json.loads(raw_text, object_pairs_hook=_strict_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(f"FAIL_CLOSED: JSON inválido em {path.as_posix()}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError(f"FAIL_CLOSED: raiz do JSON deve ser objeto em {path.as_posix()}")
    return raw_text, parsed


def _load_non_empty_text(path: Path) -> str:
    """Lê um contrato Markdown garantindo existência e conteúdo não vazio."""
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {path.as_posix()}")
    content = path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato normativo vazio: {path.as_posix()}")
    return content


def _extract_marked_block(content: str, block_name: str) -> str:
    """Extrai o conteúdo delimitado por marcadores BEGIN/END em Markdown."""
    begin_marker = f"<!-- BEGIN: {block_name} -->"
    end_marker = f"<!-- END: {block_name} -->"
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"FAIL_CLOSED: marcadores BEGIN/END ausentes para {block_name}")
    return content[begin_idx + len(begin_marker) : end_idx]


def _extract_marked_json(content: str, block_name: str) -> dict[str, Any]:
    """Extrai e faz parse estrito de bloco JSON delimitado por BEGIN/END."""
    block = _extract_marked_block(content, block_name)
    match = re.search(r"```json\s*(\{.*?\})\s*```", block, flags=re.DOTALL)
    if match is None:
        raise ValueError(f"FAIL_CLOSED: bloco ```json ausente em {block_name}")
    parsed = json.loads(match.group(1), object_pairs_hook=_strict_no_duplicate_keys_hook)
    if not isinstance(parsed, dict):
        raise ValueError(f"FAIL_CLOSED: bloco JSON {block_name} deve ser objeto")
    return parsed


def _extract_marked_table_rows(content: str, block_name: str) -> list[list[str]]:
    """Extrai linhas de tabela Markdown delimitadas por marcadores BEGIN/END."""
    block = _extract_marked_block(content, block_name)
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


def _build_format_checker() -> FormatChecker:
    """Constrói FormatChecker com validação estrita de date-time UTC (RFC 3339)."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_strict_utc_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not UTC_ISO_RE.match(value):
            raise ValueError(f"timestamp UTC ISO-8601 inválido: {value!r}")
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True

    return checker


def _build_def_validator(schema: dict[str, Any], def_name: str) -> Draft202012Validator:
    """Constrói Draft202012Validator direcionado a um `$defs/<def_name>` específico."""
    sub_schema = {
        "$schema": schema["$schema"],
        "$defs": schema["$defs"],
        "$ref": f"#/$defs/{def_name}",
    }
    return Draft202012Validator(sub_schema, format_checker=_build_format_checker())


def _build_root_validator(schema: dict[str, Any]) -> Draft202012Validator:
    """Constrói Draft202012Validator para a raiz `oneOf` do schema consolidado."""
    return Draft202012Validator(schema, format_checker=_build_format_checker())


def _assert_all_object_schemas_closed(node: Any, path: str = "$") -> None:
    """Garante que todo schema de objeto sob `$defs` declara `additionalProperties: false`."""
    if isinstance(node, dict):
        if node.get("type") == "object" and "properties" in node:
            if node.get("additionalProperties") is not False:
                raise AssertionError(
                    f"FAIL_CLOSED: objeto em {path} deve declarar additionalProperties=false"
                )
        for key, value in node.items():
            # `if`/`then`/`else`/`not` são matchers parciais de propriedades, não definições de tipo.
            if key in {"if", "then", "else", "not"}:
                continue
            _assert_all_object_schemas_closed(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_all_object_schemas_closed(item, f"{path}[{idx}]")


def _make_evidence_artifact(
    test_id: str,
    *,
    command: str = "drill @127.0.0.53 fqdn_hash:abc12345",
    relative_path: str | None = None,
) -> dict[str, Any]:
    """Cria artefato de evidência válido com os 9 campos obrigatórios da Seção 12.3."""
    slug = test_id.lower()
    return {
        "artifact_id": f"ev-{slug}-01",
        "test_id": test_id,
        "relative_path": relative_path or f"evidence/{slug}.json",
        "sha256": SAMPLE_SHA256_A,
        "size_bytes": 512,
        "captured_at_utc": "2026-12-30T10:00:05Z",
        "command": command,
        "exit_code": 0,
        "redaction_applied": True,
    }


def _make_full_passing_validation_manifest() -> dict[str, Any]:
    """Constrói fixture válida de DNSValidationManifest satisfazendo VALIDATION_PASS (37/37)."""
    tests = [
        {
            "test_id": test_id,
            "status": "PASS",
            "started_at": "2026-12-30T10:00:00Z",
            "finished_at": "2026-12-30T10:00:10Z",
            "exit_code": 0,
            "reason": None,
            "evidence": [_make_evidence_artifact(test_id)],
        }
        for test_id in ALL_37_VALIDATION_TEST_IDS
    ]
    return {
        "schema_id": "ARKHE-LINUX-DNS-VALIDATION-MANIFEST",
        "schema_version": "0.1",
        "plan_id": "ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1",
        "dns_profile": "ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1",
        "execution_target": "DISPOSABLE_VM_ONLY",
        "environment": {
            "vm_name": "arkhe-dns-validation-01",
            "os": "Ubuntu 26.04 LTS",
            "codename": "resolute",
            "arch": "amd64",
            "vcpu": 2,
            "ram_mib": 4096,
            "disk_gib": 20,
            "host_directory_mounts": "NONE",
            "host_credentials": "NONE",
            "shared_host_dns": "NOT_ALLOWED_AS_TEST_EVIDENCE",
        },
        "provenance": {
            "image_sha256": SAMPLE_SHA256_B,
            "image_signature_status": "VERIFIED",
            "IMAGE_IDENTITY_VERIFIED": True,
            "PACKAGE_PROVENANCE_VERIFIED": True,
            "EVIDENCE_INTEGRITY_VERIFIED": True,
        },
        "evidence_root": "/var/lib/arkhe-dns-validation/",
        "tests": tests,
        "verdict": "VALIDATION_PASS",
    }


def _make_ready_host_network_inventory(base_template: dict[str, Any]) -> dict[str, Any]:
    """Constrói fixture válida de DNSHostNetworkInventory em modo REAL_RUNTIME pronto."""
    payload = copy.deepcopy(base_template)
    payload["capture"].update(
        {
            "capture_id": "runtime-capture-001",
            "host_profile_hash": SAMPLE_SHA256_A,
            "collector_mode": "READ_ONLY_RUNTIME",
            "collector_version": "0.1.0",
            "payload_sha256": SAMPLE_SHA256_B,
            "capture_origin": "REAL_RUNTIME",
            "declared_as_real": True,
        }
    )
    payload["open_blockers"] = []
    payload["egress_readiness"] = "EGRESS_POLICY_READY"
    return payload


def validate_dns_cross_contract_parity(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Valida em modo fail-closed o schema Draft 2020-12 e a paridade entre os 5 contratos DNS."""
    _, schema = _load_strict_json(repo_root / SCHEMA_REL_PATH)
    Draft202012Validator.check_schema(schema)
    _assert_all_object_schemas_closed(schema.get("$defs", {}), "$defs")

    errors: list[str] = []

    # 0. Guarda fail-closed de fonte única de verdade (proíbe reintrodução de schemas parciais #609)
    for forbidden_rel in FORBIDDEN_DUPLICATE_SCHEMA_PATHS:
        if (repo_root / forbidden_rel).exists():
            errors.append(
                f"schema JSON DNS parcial duplicado proibido reintroduzido: {forbidden_rel.as_posix()}"
            )
    contracts_dir = repo_root / SCHEMA_REL_PATH.parent
    if contracts_dir.is_dir():
        extra_dns_schemas = sorted(
            p.relative_to(repo_root).as_posix()
            for p in contracts_dir.glob("ARKHE-LINUX-DNS-*.schema.json")
            if p.relative_to(repo_root) != SCHEMA_REL_PATH
            and p.relative_to(repo_root) not in FORBIDDEN_DUPLICATE_SCHEMA_PATHS
        )
        for extra_schema in extra_dns_schemas:
            errors.append(
                f"schema JSON DNS fora da fonte única de verdade detectado: {extra_schema}"
            )

    meta = schema.get("x-arkhe-contract")
    if not isinstance(meta, dict):
        raise ValueError("FAIL_CLOSED: bloco x-arkhe-contract ausente ou inválido no schema")

    # 1. Metadados do schema e lista de contratos fonte
    expected_sources = {k: v.as_posix() for k, v in CONTRACT_PATHS.items()}
    if meta.get("source_contracts") != expected_sources:
        errors.append("x-arkhe-contract.source_contracts diverge dos 5 contratos DNS canônicos")
    if meta.get("pinned_package_versions") != EXPECTED_PINNED_VERSIONS:
        errors.append("x-arkhe-contract.pinned_package_versions diverge das versões pinadas")
    if set(meta.get("snapshot_packages", [])) != EXPECTED_SNAPSHOT_PACKAGES:
        errors.append("x-arkhe-contract.snapshot_packages diverge dos 8 pacotes obrigatórios")
    if meta.get("status_locks") != EXPECTED_STATUS_LOCKS:
        errors.append("x-arkhe-contract.status_locks diverge das 5 travas normativas")

    # 2. Carregamento dos 5 contratos Markdown
    contents: dict[str, str] = {
        key: _load_non_empty_text(repo_root / rel_path) for key, rel_path in CONTRACT_PATHS.items()
    }

    # 3. Verificação de travas obrigatórias e proibição global de promoções prematuras
    for key, required_locks in REQUIRED_LOCKS_BY_CONTRACT.items():
        text = contents[key]
        contract_id = CONTRACT_IDS[key]
        for lock_literal in required_locks:
            if lock_literal not in text:
                errors.append(f"trava obrigatória ausente em {contract_id}: {lock_literal}")
        for forbidden in FORBIDDEN_PROMOTION_TOKENS:
            if forbidden in text:
                errors.append(f"promoção prematura proibida em {contract_id}: {forbidden}")

    # 4. Verificação das versões pinadas em ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.md
    impl_md = contents["implementation_profile"]
    pkg_rows = _extract_marked_table_rows(impl_md, "DNS-IM-PACKAGES")
    impl_packages: dict[str, str] = {}
    for row in pkg_rows:
        pkg_name = row[0].strip("`")
        pkg_version = row[1].strip("`")
        impl_packages[pkg_name] = pkg_version

    if set(impl_packages.keys()) != EXPECTED_SNAPSHOT_PACKAGES:
        errors.append(
            f"tabela DNS-IM-PACKAGES diverge dos 8 pacotes obrigatórios: {sorted(impl_packages)}"
        )

    for pkg_name, expected_ver in EXPECTED_PINNED_VERSIONS.items():
        actual_ver = impl_packages.get(pkg_name)
        if actual_ver != expected_ver:
            errors.append(
                f"versão pinada divergente para {pkg_name} em DNS-IM-PACKAGES: "
                f"esperado {expected_ver!r}, obtido {actual_ver!r}"
            )

    if f"SYSTEMD_VERSION={EXPECTED_PINNED_VERSIONS['systemd']}" not in impl_md:
        errors.append("SYSTEMD_VERSION=259.9-0ubuntu0.1 ausente no estado final do perfil")

    # 5. Paridade dos 8 pacotes de snapshot entre IMPLEMENTATION-PROFILE e VALIDATION-PLAN
    val_md = contents["validation_plan"]
    val_pkg_rows = _extract_marked_table_rows(val_md, "DNS-V-PACKAGE-SNAPSHOT")
    val_packages = {row[1].strip("`") for row in val_pkg_rows}
    if val_packages != EXPECTED_SNAPSHOT_PACKAGES:
        errors.append(
            f"tabela DNS-V-PACKAGE-SNAPSHOT diverge dos 8 pacotes obrigatórios: {sorted(val_packages)}"
        )

    # 6. Grafo de referências cruzadas entre os 5 contratos irmãos
    all_contract_ids = set(CONTRACT_IDS.values())
    observed_topology: dict[str, tuple[str, ...]] = {}
    for key, text in contents.items():
        cid = CONTRACT_IDS[key]
        refs = tuple(sorted(other for other in all_contract_ids if other != cid and other in text))
        observed_topology[cid] = refs

    for cid, expected_refs in EXPECTED_XREF_TOPOLOGY.items():
        expected_sorted = tuple(sorted(expected_refs))
        if observed_topology.get(cid) != expected_sorted:
            errors.append(
                f"referências cruzadas divergentes em {cid}: "
                f"esperado {list(expected_sorted)}, obtido {list(observed_topology.get(cid, ()))}"
            )

    schema_topology = meta.get("cross_reference_topology", {})
    for cid, expected_refs in EXPECTED_XREF_TOPOLOGY.items():
        if sorted(schema_topology.get(cid, [])) != sorted(expected_refs):
            errors.append(
                f"x-arkhe-contract.cross_reference_topology diverge para {cid}: "
                f"esperado {sorted(expected_refs)}, obtido {schema_topology.get(cid)!r}"
            )

    # Pré-requisito explícito de HNI -> Egress Policy
    if "PREREQUISITE_FOR=ARKHE-LINUX-DNS-EGRESS-POLICY" not in contents["host_network_inventory"]:
        errors.append(
            "PREREQUISITE_FOR=ARKHE-LINUX-DNS-EGRESS-POLICY ausente em HOST-NETWORK-INVENTORY"
        )

    # 7. Paridade arquitetural comum aos 5 contratos
    for key, text in contents.items():
        cid = CONTRACT_IDS[key]
        for token in ("Ubuntu 26.04 LTS", "Unbound", "systemd-resolved", "nftables", "127.0.0.53"):
            if token not in text:
                errors.append(f"token arquitetural comum {token!r} ausente em {cid}")

    # 8. Validação viva dos 3 blocos JSON canônicos embutidos nos contratos Markdown via Draft 2020-12
    embedded_specs: tuple[tuple[str, str, str], ...] = (
        ("validation_plan", "DNS-V-MANIFEST-SCHEMA", "DNSValidationManifest"),
        ("host_network_inventory", "DNS-HNI-SCHEMA-JSON", "DNSHostNetworkInventory"),
        ("egress_policy", "DNS-EG-PROPOSAL-SCHEMA", "DNSEgressPolicyProposal"),
    )
    root_validator = _build_root_validator(schema)
    for contract_key, block_name, def_name in embedded_specs:
        payload = _extract_marked_json(contents[contract_key], block_name)
        def_validator = _build_def_validator(schema, def_name)
        def_errors = list(def_validator.iter_errors(payload))
        if def_errors:
            errors.append(
                f"bloco {block_name} em {CONTRACT_IDS[contract_key]} falhou no schema {def_name}: "
                f"{def_errors[0].message}"
            )
        root_errors = list(root_validator.iter_errors(payload))
        if root_errors:
            errors.append(
                f"bloco {block_name} em {CONTRACT_IDS[contract_key]} falhou na raiz oneOf: "
                f"{root_errors[0].message}"
            )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de paridade cruzada DNS v0.1:\n - {joined}")

    return schema


def _clone_dns_artifacts_to_tmp(tmp_path: Path) -> None:
    """Clona o JSON Schema e os 5 contratos DNS para tmp_path para testes negativos."""
    rel_paths = [SCHEMA_REL_PATH, *CONTRACT_PATHS.values()]
    for rel_path in rel_paths:
        dst = tmp_path / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / rel_path, dst)


@pytest.fixture(scope="module")
def dns_schema() -> dict[str, Any]:
    """Carrega e valida o metasschema Draft 2020-12 uma única vez por módulo."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    Draft202012Validator.check_schema(schema)
    return schema


@pytest.fixture(scope="module")
def canonical_templates() -> dict[str, dict[str, Any]]:
    """Extrai os 3 templates JSON canônicos diretamente dos contratos Markdown."""
    return {
        "DNSValidationManifest": _extract_marked_json(
            _load_non_empty_text(REPO_ROOT / CONTRACT_PATHS["validation_plan"]),
            "DNS-V-MANIFEST-SCHEMA",
        ),
        "DNSHostNetworkInventory": _extract_marked_json(
            _load_non_empty_text(REPO_ROOT / CONTRACT_PATHS["host_network_inventory"]),
            "DNS-HNI-SCHEMA-JSON",
        ),
        "DNSEgressPolicyProposal": _extract_marked_json(
            _load_non_empty_text(REPO_ROOT / CONTRACT_PATHS["egress_policy"]),
            "DNS-EG-PROPOSAL-SCHEMA",
        ),
    }


# =============================================================================
# 1. Validação do Metasschema Draft 2020-12 e Paridade Viva em Disco
# =============================================================================


def test_schema_is_valid_draft_2020_12_and_strictly_closed(dns_schema: dict[str, Any]) -> None:
    """Schema deve ser Draft 2020-12 válido com additionalProperties=false em todos os objetos."""
    assert dns_schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    Draft202012Validator.check_schema(dns_schema)
    _assert_all_object_schemas_closed(dns_schema["$defs"], "$defs")
    for def_name in (
        "DNSValidationManifest",
        "DNSHostNetworkInventory",
        "DNSEgressPolicyProposal",
    ):
        assert def_name in dns_schema["$defs"]


def test_cross_contract_parity_passes_on_repository_tree() -> None:
    """Valida paridade completa entre o JSON Schema e os 5 contratos ARKHE-LINUX-DNS-*.md."""
    schema = validate_dns_cross_contract_parity(REPO_ROOT)
    assert schema["x-arkhe-contract"]["schema_id"] == "ARKHE-LINUX-DNS-SCHEMAS-v0.1"


# =============================================================================
# 2. Fixtures Válidas e Negativas — DNSValidationManifest
# =============================================================================


def test_validation_manifest_accepts_canonical_draft_and_full_pass_fixtures(
    dns_schema: dict[str, Any],
    canonical_templates: dict[str, dict[str, Any]],
) -> None:
    """Aceita o rascunho canônico do contrato e um manifesto completo VALIDATION_PASS (37/37)."""
    validator = _build_def_validator(dns_schema, "DNSValidationManifest")
    root_validator = _build_root_validator(dns_schema)

    draft = copy.deepcopy(canonical_templates["DNSValidationManifest"])
    assert list(validator.iter_errors(draft)) == []
    assert list(root_validator.iter_errors(draft)) == []

    passing = _make_full_passing_validation_manifest()
    assert list(validator.iter_errors(passing)) == []
    assert list(root_validator.iter_errors(passing)) == []


@pytest.mark.parametrize(
    ("case_name", "mutator"),
    [
        (
            "unknown_root_field",
            lambda m: m.__setitem__("extra_unknown", True),
        ),
        (
            "unknown_nested_environment_field",
            lambda m: m["environment"].__setitem__("host_bridge", "br0"),
        ),
        (
            "not_run_with_fabricated_exit_code_0",
            lambda m: m["tests"][0].__setitem__("exit_code", 0),
        ),
        (
            "not_run_with_fabricated_exit_code_1",
            lambda m: m["tests"][0].__setitem__("exit_code", 1),
        ),
        (
            "raw_fqdn_in_reason",
            lambda m: m["tests"][0].update(
                {"status": "FAIL", "reason": "Falha ao resolver secret.corp.internal"}
            ),
        ),
        (
            "raw_fqdn_in_evidence_command",
            lambda m: m["tests"][0].update(
                {
                    "status": "PASS",
                    "started_at": "2026-12-30T10:00:00Z",
                    "finished_at": "2026-12-30T10:00:05Z",
                    "exit_code": 0,
                    "evidence": [
                        _make_evidence_artifact(
                            "DNS-IM-AT-000", command="dig @127.0.0.53 api.example.com"
                        )
                    ],
                }
            ),
        ),
        (
            "raw_fqdn_in_evidence_relative_path",
            lambda m: m["tests"][0].update(
                {
                    "status": "PASS",
                    "started_at": "2026-12-30T10:00:00Z",
                    "finished_at": "2026-12-30T10:00:05Z",
                    "exit_code": 0,
                    "evidence": [
                        _make_evidence_artifact(
                            "DNS-IM-AT-000", relative_path="logs/portal.example.org.txt"
                        )
                    ],
                }
            ),
        ),
        (
            "premature_validation_pass_on_draft",
            lambda m: m.__setitem__("verdict", "VALIDATION_PASS"),
        ),
        (
            "pass_without_timestamps_or_evidence",
            lambda m: m["tests"][0].update({"status": "PASS", "exit_code": 0}),
        ),
        (
            "fail_without_reason",
            lambda m: m["tests"][0].update({"status": "FAIL", "reason": None}),
        ),
        (
            "forbidden_execution_target_persistent_host",
            lambda m: m.__setitem__("execution_target", "PERSISTENT_HOST"),
        ),
        (
            "unknown_test_status",
            lambda m: m["tests"][0].__setitem__("status", "SKIPPED"),
        ),
    ],
)
def test_validation_manifest_rejects_negative_fixtures(
    dns_schema: dict[str, Any],
    canonical_templates: dict[str, dict[str, Any]],
    case_name: str,
    mutator: Any,
) -> None:
    """Rejeita em modo fail-closed cada violação de DNSValidationManifest."""
    validator = _build_def_validator(dns_schema, "DNSValidationManifest")
    payload = copy.deepcopy(canonical_templates["DNSValidationManifest"])
    mutator(payload)
    errors = list(validator.iter_errors(payload))
    assert errors, f"Caso negativo {case_name!r} deveria ter sido rejeitado pelo schema"


@pytest.mark.parametrize(
    ("case_name", "mutator"),
    [
        (
            "missing_image_identity_flag",
            lambda m: m["provenance"].__setitem__("IMAGE_IDENTITY_VERIFIED", False),
        ),
        (
            "missing_package_provenance_flag",
            lambda m: m["provenance"].__setitem__("PACKAGE_PROVENANCE_VERIFIED", False),
        ),
        (
            "missing_evidence_integrity_flag",
            lambda m: m["provenance"].__setitem__("EVIDENCE_INTEGRITY_VERIFIED", False),
        ),
        (
            "one_test_blocked_in_validation_pass",
            lambda m: m["tests"][-1].update(
                {
                    "status": "BLOCKED",
                    "started_at": None,
                    "finished_at": None,
                    "exit_code": None,
                    "evidence": [],
                }
            ),
        ),
        (
            "incomplete_test_set_36_of_37",
            lambda m: m["tests"].pop(),
        ),
    ],
)
def test_validation_manifest_rejects_premature_validation_pass(
    dns_schema: dict[str, Any],
    case_name: str,
    mutator: Any,
) -> None:
    """Bloqueia promoção prematura de VALIDATION_PASS se faltar qualquer condição da Seção 14."""
    validator = _build_def_validator(dns_schema, "DNSValidationManifest")
    payload = _make_full_passing_validation_manifest()
    mutator(payload)
    errors = list(validator.iter_errors(payload))
    assert errors, f"Promoção prematura {case_name!r} deveria ter sido bloqueada"


# =============================================================================
# 3. Fixtures Válidas e Negativas — DNSHostNetworkInventory
# =============================================================================


def test_host_network_inventory_accepts_draft_and_ready_fixtures(
    dns_schema: dict[str, Any],
    canonical_templates: dict[str, dict[str, Any]],
) -> None:
    """Aceita o template canônico SIMULATED e uma captura REAL_RUNTIME pronta para egress."""
    validator = _build_def_validator(dns_schema, "DNSHostNetworkInventory")
    root_validator = _build_root_validator(dns_schema)

    draft = copy.deepcopy(canonical_templates["DNSHostNetworkInventory"])
    assert list(validator.iter_errors(draft)) == []
    assert list(root_validator.iter_errors(draft)) == []

    ready = _make_ready_host_network_inventory(draft)
    assert list(validator.iter_errors(ready)) == []
    assert list(root_validator.iter_errors(ready)) == []


@pytest.mark.parametrize(
    ("case_name", "mutator"),
    [
        (
            "unknown_root_field",
            lambda p: p.__setitem__("extra_topology", {}),
        ),
        (
            "unknown_capture_field",
            lambda p: p["capture"].__setitem__("raw_hostname", "node-01"),
        ),
        (
            "raw_fqdn_in_vpn_split_dns_zones",
            lambda p: p["vpns"][0].__setitem__("split_dns_zones_hashed", ["corp.example.com"]),
        ),
        (
            "raw_fqdn_in_proxy_no_proxy",
            lambda p: p["proxies"][0]["no_proxy_entries_redacted"].append("intranet.company.local"),
        ),
        (
            "raw_credentials_in_proxy_endpoint",
            lambda p: p["proxies"][0].__setitem__(
                "endpoint_redacted", "http://admin:secret@proxy_ref:3128"
            ),
        ),
        (
            "raw_mac_in_interface",
            lambda p: p["interfaces"][1].__setitem__("mac_redacted", "aa:bb:cc:dd:ee:ff"),
        ),
        (
            "simulated_declared_as_real",
            lambda p: p["capture"].__setitem__("declared_as_real", True),
        ),
        (
            "simulated_claiming_egress_policy_ready",
            lambda p: p.update({"open_blockers": [], "egress_readiness": "EGRESS_POLICY_READY"}),
        ),
        (
            "tampered_pid_authority_note",
            lambda p: p["local_listeners"][0].__setitem__("pid_authority_note", "PID_IS_AUTHORITY"),
        ),
        (
            "redaction_disabled",
            lambda p: p["capture"].__setitem__("redaction_applied", False),
        ),
    ],
)
def test_host_network_inventory_rejects_negative_fixtures(
    dns_schema: dict[str, Any],
    canonical_templates: dict[str, dict[str, Any]],
    case_name: str,
    mutator: Any,
) -> None:
    """Rejeita em modo fail-closed cada violação de DNSHostNetworkInventory."""
    validator = _build_def_validator(dns_schema, "DNSHostNetworkInventory")
    payload = copy.deepcopy(canonical_templates["DNSHostNetworkInventory"])
    mutator(payload)
    errors = list(validator.iter_errors(payload))
    assert errors, f"Caso negativo {case_name!r} deveria ter sido rejeitado pelo schema"


@pytest.mark.parametrize(
    ("case_name", "mutator"),
    [
        (
            "ready_with_open_blockers",
            lambda p: p.__setitem__("open_blockers", ["DNS-HNI-B01"]),
        ),
        (
            "ready_with_wildcard_dns_listener",
            lambda p: p["local_listeners"][0].update(
                {"bind_address": "0.0.0.0", "bind_scope": "WILDCARD"}
            ),
        ),
        (
            "ready_with_unneutralized_dhcp",
            lambda p: p["dhcp_clients"][0].__setitem__("dhcp_dns_neutralized", False),
        ),
        (
            "ready_with_active_vpn_public_fallback",
            lambda p: p["vpns"][0].update({"active": True, "fallback_policy": "PUBLIC_FALLBACK"}),
        ),
        (
            "ready_with_proxy_local_host_dns",
            lambda p: p["proxies"][0].__setitem__("dns_resolution_side", "LOCAL_HOST"),
        ),
        (
            "ready_with_container_direct_dns_53",
            lambda p: p["namespaces_containers"][0].__setitem__("direct_dns_53_possible", True),
        ),
    ],
)
def test_host_network_inventory_rejects_premature_egress_ready(
    dns_schema: dict[str, Any],
    canonical_templates: dict[str, dict[str, Any]],
    case_name: str,
    mutator: Any,
) -> None:
    """Bloqueia EGRESS_POLICY_READY diante de qualquer violação de pré-requisito da Seção 1.1."""
    validator = _build_def_validator(dns_schema, "DNSHostNetworkInventory")
    payload = _make_ready_host_network_inventory(canonical_templates["DNSHostNetworkInventory"])
    mutator(payload)
    errors = list(validator.iter_errors(payload))
    assert errors, f"Promoção indevida {case_name!r} deveria ter sido bloqueada"


# =============================================================================
# 4. Fixtures Válidas e Negativas — DNSEgressPolicyProposal
# =============================================================================


def test_egress_policy_proposal_accepts_canonical_and_dot_profile_fixtures(
    dns_schema: dict[str, Any],
    canonical_templates: dict[str, dict[str, Any]],
) -> None:
    """Aceita a proposta canônica LOCAL_RECURSIVE e variante ENCRYPTED_FORWARDING com DoT pinado."""
    validator = _build_def_validator(dns_schema, "DNSEgressPolicyProposal")
    root_validator = _build_root_validator(dns_schema)

    baseline = copy.deepcopy(canonical_templates["DNSEgressPolicyProposal"])
    assert list(validator.iter_errors(baseline)) == []
    assert list(root_validator.iter_errors(baseline)) == []

    dot_variant = copy.deepcopy(baseline)
    dot_variant["active_profile"] = "ENCRYPTED_FORWARDING"
    dot_variant["rules"]["dot_tcp_853"]["enabled"] = True
    dot_variant["rules"]["dot_tcp_853"]["allowed_upstreams"] = ["upstream_pin:dot_primary_01"]
    assert list(validator.iter_errors(dot_variant)) == []


@pytest.mark.parametrize(
    ("case_name", "mutator"),
    [
        (
            "unknown_root_field",
            lambda p: p.__setitem__("bypass_flag", True),
        ),
        (
            "unknown_state_lock_field",
            lambda p: p["state_locks"].__setitem__("EXTRA_LOCK", "OPEN"),
        ),
        (
            "raw_fqdn_in_doh_allowed_endpoints",
            lambda p: p["rules"]["doh_443"].__setitem__(
                "allowed_endpoints", ["https://dns.example.com/dns-query"]
            ),
        ),
        (
            "raw_fqdn_in_inventory_upstreams",
            lambda p: p["inventory_domains"]["upstreams"].append("resolver.corp.internal"),
        ),
        (
            "blind_block_tcp_dport_443_flag",
            lambda p: p["rules"]["doh_443"].__setitem__("blind_block_tcp_dport_443", True),
        ),
        (
            "blind_block_tcp_dport_443_in_raw_nft",
            lambda p: p["rules"]["firewall_hygiene"]["raw_nft_rules"].append("tcp dport 443 drop"),
        ),
        (
            "flush_ruleset_flag",
            lambda p: p["rules"]["firewall_hygiene"].__setitem__("contains_flush_ruleset", True),
        ),
        (
            "flush_ruleset_in_raw_nft",
            lambda p: p["rules"]["firewall_hygiene"]["raw_nft_rules"].append("nft flush ruleset"),
        ),
        (
            "missing_loopback_accept_rule",
            lambda p: p["rules"]["firewall_hygiene"].__setitem__(
                "raw_nft_rules", ["tcp dport 853 reject with tcp reset"]
            ),
        ),
        (
            "mutation_by_agi_go",
            lambda p: p["authority"].__setitem__("mutated_by", "AGI.go"),
        ),
        (
            "simultaneous_dot_and_doq_enabled",
            lambda p: (
                p["rules"]["dot_tcp_853"].update(
                    {"enabled": True, "allowed_upstreams": ["upstream_pin:dot_01"]}
                ),
                p["rules"]["doq_udp_853"].update(
                    {"enabled": True, "allowed_upstreams": ["upstream_pin:doq_01"]}
                ),
            ),
        ),
        (
            "premature_doh_bypass_prevention_established",
            lambda p: p["state_locks"].__setitem__("DOH_BYPASS_PREVENTION", "ESTABLISHED"),
        ),
        (
            "premature_egress_enforcement_performed",
            lambda p: p["state_locks"].__setitem__("EGRESS_ENFORCEMENT", "PERFORMED"),
        ),
        (
            "log_raw_fqdns_enabled",
            lambda p: p["telemetry"].__setitem__("log_raw_fqdns", True),
        ),
    ],
)
def test_egress_policy_proposal_rejects_negative_fixtures(
    dns_schema: dict[str, Any],
    canonical_templates: dict[str, dict[str, Any]],
    case_name: str,
    mutator: Any,
) -> None:
    """Rejeita em modo fail-closed cada violação de DNSEgressPolicyProposal."""
    validator = _build_def_validator(dns_schema, "DNSEgressPolicyProposal")
    payload = copy.deepcopy(canonical_templates["DNSEgressPolicyProposal"])
    mutator(payload)
    errors = list(validator.iter_errors(payload))
    assert errors, f"Caso negativo {case_name!r} deveria ter sido rejeitado pelo schema"


# =============================================================================
# 5. Testes Consumidores Negativos de Paridade Cruzada (Clonagem em tmp_path)
# =============================================================================


def test_parity_fails_closed_when_schema_missing(tmp_path: Path) -> None:
    """Ausência do arquivo de schema deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="arquivo JSON ausente"):
        validate_dns_cross_contract_parity(tmp_path)


def test_parity_fails_closed_when_contract_missing(tmp_path: Path) -> None:
    """Ausência de qualquer um dos 5 contratos DNS deve falhar imediatamente."""
    _clone_dns_artifacts_to_tmp(tmp_path)
    (tmp_path / CONTRACT_PATHS["egress_policy"]).unlink()
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_dns_cross_contract_parity(tmp_path)


@pytest.mark.parametrize(
    ("contract_key", "old_token", "new_token", "expected_error"),
    [
        (
            "egress_policy",
            "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED",
            "DOH_BYPASS_PREVENTION=ESTABLISHED",
            "trava obrigatória ausente|promoção prematura proibida",
        ),
        (
            "host_network_inventory",
            "EGRESS_ENFORCEMENT=NOT_PERFORMED",
            "EGRESS_ENFORCEMENT=PERFORMED",
            "trava obrigatória ausente|promoção prematura proibida",
        ),
        (
            "validation_plan",
            "VM_CREATION=NOT_PERFORMED",
            "VM_CREATION=PERFORMED",
            "trava obrigatória ausente|promoção prematura proibida",
        ),
        (
            "protocol_catalog",
            "IMPLEMENTATION=NOT_AUTHORIZED",
            "IMPLEMENTATION=AUTHORIZED",
            "trava obrigatória ausente|promoção prematura proibida",
        ),
        (
            "implementation_profile",
            "FREEZE=NOT_AUTHORIZED",
            "FREEZE=AUTHORIZED",
            "trava obrigatória ausente|promoção prematura proibida",
        ),
        (
            "implementation_profile",
            "1.24.2-1ubuntu2.4",
            "1.24.2-9ubuntu9",
            "versão pinada divergente para unbound",
        ),
        (
            "implementation_profile",
            "259.9-0ubuntu0.1",
            "259.0-0ubuntu0.1",
            "versão pinada divergente para systemd",
        ),
        (
            "implementation_profile",
            "1.1.6-1",
            "1.0.9-1",
            "versão pinada divergente para nftables",
        ),
        (
            "egress_policy",
            "ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1",
            "ARKHE-LINUX-DNS-VALIDATION-PLAN-REMOVED",
            "referências cruzadas divergentes",
        ),
        (
            "implementation_profile",
            "ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1",
            "ARKHE-LINUX-DNS-EGRESS-POLICY-REMOVED",
            "referências cruzadas divergentes",
        ),
    ],
)
def test_parity_fails_closed_on_lock_version_or_xref_drift(
    tmp_path: Path,
    contract_key: str,
    old_token: str,
    new_token: str,
    expected_error: str,
) -> None:
    """Qualquer deriva em travas, versões pinadas ou referências cruzadas falha imediatamente."""
    _clone_dns_artifacts_to_tmp(tmp_path)
    target = tmp_path / CONTRACT_PATHS[contract_key]
    original = target.read_text(encoding="utf-8")
    assert old_token in original
    target.write_text(original.replace(old_token, new_token), encoding="utf-8")

    with pytest.raises(ValueError, match=expected_error):
        validate_dns_cross_contract_parity(tmp_path)


@pytest.mark.parametrize(
    ("duplicate_rel_path", "expected_error"),
    [
        (
            Path("docs/contracts/ARKHE-LINUX-DNS-VALIDATION-MANIFEST-v0.1.schema.json"),
            "schema JSON DNS parcial duplicado proibido reintroduzido",
        ),
        (
            Path("docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.schema.json"),
            "schema JSON DNS parcial duplicado proibido reintroduzido",
        ),
        (
            Path("docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL-v0.1.schema.json"),
            "schema JSON DNS parcial duplicado proibido reintroduzido",
        ),
        (
            Path("docs/contracts/ARKHE-LINUX-DNS-ROGUE-v0.1.schema.json"),
            "schema JSON DNS fora da fonte única de verdade detectado",
        ),
    ],
)
def test_parity_fails_closed_when_duplicate_dns_schema_reappears(
    tmp_path: Path,
    duplicate_rel_path: Path,
    expected_error: str,
) -> None:
    """Reintrodução de qualquer schema JSON DNS parcial ou duplicado deve falhar imediatamente."""
    _clone_dns_artifacts_to_tmp(tmp_path)
    rogue_path = tmp_path / duplicate_rel_path
    rogue_path.write_text("{}", encoding="utf-8")

    with pytest.raises(ValueError, match=expected_error):
        validate_dns_cross_contract_parity(tmp_path)
