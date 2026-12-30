"""Suíte consumidora fail-closed para `docs/contracts/windows11-e1-manifests-v0.1.schema.json`.

Valida o JSON Schema Draft 2020-12 fechado (`additionalProperties: false`) do Manifesto de
Binários `E1-G` (13 campos, `W11-BR-03`) e do `StagingManifest` `E1-X` (20 campos, `W11-BR-07`),
garantindo:
1. Paridade 1:1 dos 13 campos de `E1GBinaryManifestEntry` e dos 20 campos de `E1XStagingManifest`,
   além de `G-001..G-008`, `G-READ..G-WORKSPACE` e dos 9 estados de quarentena
   (`RECEIVING..INDETERMINATE`), diretamente contra
   `docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`.
2. Validade formal do schema via `Draft202012Validator.check_schema`.
3. Preservação integral das travas epistêmicas (`E1_G_BINARY_HASHES=HASH_PENDING`,
   `BINARY_MANIFEST=NOT_GENERATED`, `ENVIRONMENT_INSTALLED=NOT_VERIFIED`,
   `IMPLEMENTATION=NOT_AUTHORIZED`, `TESTS=NOT_RUN`, `FREEZE=NOT_AUTHORIZED`) e ausência de
   digests SHA-256 fabricados (64 caracteres hexadecimais).
4. Rejeição fail-closed de casos negativos: campo extra, campo ausente, tamanho `> 250 MiB`,
   chunk `> 1 MiB`, estado de quarentena inválido, operação fora de `G-001..G-008`, divergência
   operação/perfil, digest SHA-256 fabricado, variáveis de ambiente proibidas, falhas anti-TOCTOU
   Windows/Linux e nomes de artefato inválidos.
"""

from __future__ import annotations

import copy
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker, ValidationError

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/windows11-e1-manifests-v0.1.schema.json")
CATALOG_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md")

ONE_MIB_BYTES = 1_048_576
SIXTY_FOUR_MIB_BYTES = 67_108_864
TWO_HUNDRED_FIFTY_MIB_BYTES = 262_144_000

REQUIRED_STATUS_LOCKS: dict[str, str] = {
    "E1_G_BINARY_HASHES": "HASH_PENDING",
    "BINARY_MANIFEST": "NOT_GENERATED",
    "ENVIRONMENT_INSTALLED": "NOT_VERIFIED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN",
    "FREEZE": "NOT_AUTHORIZED",
}

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")


def _strict_no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Parser JSON estrito que falha fechado diante de chaves duplicadas no mesmo objeto."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        result[key] = value
    return result


def _load_strict_schema(repo_root: Path) -> tuple[str, dict[str, Any]]:
    """Carrega e valida sintaticamente o JSON Schema em modo fail-closed."""
    schema_path = repo_root / SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema ausente: {SCHEMA_REL_PATH.as_posix()}")

    raw_text = schema_path.read_text(encoding="utf-8")
    if not raw_text.strip():
        raise ValueError(f"FAIL_CLOSED: schema vazio: {SCHEMA_REL_PATH.as_posix()}")

    try:
        parsed = json.loads(raw_text, object_pairs_hook=_strict_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"FAIL_CLOSED: JSON inválido em {SCHEMA_REL_PATH.as_posix()}: {exc}"
        ) from exc

    if not isinstance(parsed, dict):
        raise ValueError("FAIL_CLOSED: raiz do schema deve ser um objeto JSON")

    return raw_text, parsed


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


def _build_format_checker() -> FormatChecker:
    """Constroi FormatChecker com validação estrita de date-time UTC (RFC 3339)."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_strict_utc_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not value.endswith("Z"):
            raise ValueError("carimbo temporal UTC deve terminar com 'Z'")
        datetime.fromisoformat(value[:-1] + "+00:00")
        return True

    return checker


def _build_def_validator(schema: dict[str, Any], def_name: str) -> Draft202012Validator:
    """Retorna Draft202012Validator focado em um dos $defs raiz do schema."""
    sub_schema: dict[str, Any] = {
        "$schema": schema["$schema"],
        "$defs": schema["$defs"],
        "$ref": f"#/$defs/{def_name}",
    }
    Draft202012Validator.check_schema(sub_schema)
    return Draft202012Validator(sub_schema, format_checker=_build_format_checker())


def _sample_e1g_entry() -> dict[str, Any]:
    """Retorna entrada válida de 13 campos do Manifesto de Binários E1-G (HASH_PENDING)."""
    return {
        "binary_id": "arkhe-e1g-bin-head-001",
        "operation_id": "G-001",
        "canonical_path": "/usr/bin/head",
        "sha256_digest": "HASH_PENDING",
        "package_name": "coreutils",
        "package_version": "9.4-3ubuntu6",
        "image_origin_id": "ARKHE-WIN11-WSL2-E1-001:ArkheExec",
        "architecture": "amd64",
        "capability_profile": "G-READ",
        "argument_constraints": {
            "allowed_flags": ["-n", "-c"],
            "max_arity": 4,
            "forbid_shell_metacharacters": True,
            "forbid_path_traversal": True,
        },
        "env_allowlist": ["LC_ALL", "LANG"],
        "review_status": "PENDING_GENERATION",
        "manifest_lock_state": "NOT_GENERATED",
    }


def _sample_e1x_host_to_guest_manifest() -> dict[str, Any]:
    """Retorna StagingManifest E1-X válido (20 campos, HOST_TO_GUEST, anti-TOCTOU Windows)."""
    return {
        "manifest_version": "ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1",
        "transfer_id": "xfer-win11-e1x-00000001",
        "direction": "HOST_TO_GUEST",
        "source_surface": "E1-H",
        "target_surface": "E1-G",
        "environment_id": "ARKHE-WIN11-WSL2-E1-001",
        "actor_identity": "arkhe-user:operator-local",
        "capability_token_ref": "cap-tok:e1x:host-to-guest:0001",
        "operation_id": "H-006",
        "artifact_name_canonical": "input_payload_01.json",
        "artifact_media_type": "application/json",
        "artifact_size_bytes": 4096,
        "chunk_size_limit_bytes": ONE_MIB_BYTES,
        "batch_total_size_bytes": 4096,
        "declared_sha256": "HASH_PENDING",
        "source_file_identity": {
            "platform": "WINDOWS",
            "open_api": "CreateFileW",
            "open_flags": ["FILE_FLAG_OPEN_REPARSE_POINT", "dwShareMode=0"],
            "reparse_point_rejected": True,
            "identity_api": "GetFileInformationByHandleEx",
            "info_class": "FILE_ID_INFO",
            "volume_serial_number": "A1B2-C3D4",
            "file_id_128": "00010002-0003-0004-0005-000600070008",
        },
        "created_at_utc": "2026-12-30T10:00:00Z",
        "expires_at_utc": "2026-12-30T10:05:00Z",
        "quarantine_state": "VALIDATING_SCHEMA",
        "manifest_signature_ref": "sig:staging-authority:00000001",
    }


def _sample_e1x_guest_to_host_manifest() -> dict[str, Any]:
    """Retorna StagingManifest E1-X válido (20 campos, GUEST_TO_HOST, anti-TOCTOU Linux)."""
    manifest = _sample_e1x_host_to_guest_manifest()
    manifest["transfer_id"] = "xfer-win11-e1x-00000002"
    manifest["direction"] = "GUEST_TO_HOST"
    manifest["source_surface"] = "E1-G"
    manifest["target_surface"] = "E1-H"
    manifest["operation_id"] = "G-007"
    manifest["artifact_name_canonical"] = "bundle_output_01.tar"
    manifest["artifact_media_type"] = "application/x-tar"
    manifest["artifact_size_bytes"] = SIXTY_FOUR_MIB_BYTES
    manifest["batch_total_size_bytes"] = TWO_HUNDRED_FIFTY_MIB_BYTES
    manifest["source_file_identity"] = {
        "platform": "LINUX",
        "open_api": "openat2",
        "resolve_flags": [
            "RESOLVE_NO_SYMLINKS",
            "RESOLVE_BENEATH",
            "RESOLVE_NO_MAGICLINKS",
        ],
        "open_flags": ["O_NOFOLLOW", "O_CLOEXEC"],
        "fstat_is_regular_file": True,
        "st_dev": 2049,
        "st_ino": 131072,
    }
    manifest["quarantine_state"] = "APPROVED_FOR_RELEASE"
    return manifest


def validate_windows11_e1_manifests_schema_parity(repo_root: Path) -> dict[str, Any]:
    """Valida schema Draft 2020-12 e paridade 1:1 com ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1."""
    raw_text, schema = _load_strict_schema(repo_root)

    if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        raise ValueError("FAIL_CLOSED: $schema deve ser Draft 2020-12 exato")

    Draft202012Validator.check_schema(schema)

    fabricated_hashes = SHA256_HEX_RE.findall(raw_text)
    if fabricated_hashes:
        raise ValueError(
            f"FAIL_CLOSED: hash SHA-256 fabricado detectado no schema: {fabricated_hashes[:3]}"
        )

    contract_meta = schema.get("x-arkhe-contract")
    if not isinstance(contract_meta, dict):
        raise ValueError("FAIL_CLOSED: metadados x-arkhe-contract ausentes")
    status_locks = contract_meta.get("status_locks")
    if not isinstance(status_locks, dict):
        raise ValueError("FAIL_CLOSED: x-arkhe-contract.status_locks ausente")
    for lock_key, expected_value in REQUIRED_STATUS_LOCKS.items():
        if status_locks.get(lock_key) != expected_value:
            raise ValueError(
                f"FAIL_CLOSED: trava {lock_key} deve permanecer {expected_value!r}, "
                f"obtido {status_locks.get(lock_key)!r}"
            )

    defs = schema.get("$defs")
    if not isinstance(defs, dict) or set(defs.keys()) != {
        "E1GBinaryManifestEntry",
        "E1XStagingManifest",
    }:
        raise ValueError(
            "FAIL_CLOSED: $defs raiz deve conter exatamente "
            "['E1GBinaryManifestEntry', 'E1XStagingManifest']"
        )

    catalog_path = repo_root / CATALOG_REL_PATH
    if not catalog_path.is_file():
        raise ValueError(f"FAIL_CLOSED: catálogo normativo ausente: {CATALOG_REL_PATH.as_posix()}")
    catalog_text = catalog_path.read_text(encoding="utf-8")

    # Paridade 1:1 dos 13 campos de E1GBinaryManifestEntry
    catalog_e1g_fields = [
        row[1].strip("`")
        for row in _extract_marked_table_rows(catalog_text, "E1-G-BINARY-MANIFEST-FIELDS")
    ]
    e1g_def = defs["E1GBinaryManifestEntry"]
    if len(catalog_e1g_fields) != 13:
        raise ValueError(
            f"FAIL_CLOSED: catálogo E1-G divergiu de 13 campos: {len(catalog_e1g_fields)}"
        )
    if e1g_def.get("additionalProperties") is not False:
        raise ValueError(
            "FAIL_CLOSED: E1GBinaryManifestEntry deve definir additionalProperties=false"
        )
    if e1g_def.get("minProperties") != 13 or e1g_def.get("maxProperties") != 13:
        raise ValueError(
            "FAIL_CLOSED: E1GBinaryManifestEntry deve exigir minProperties=13 e maxProperties=13"
        )
    if e1g_def.get("required") != catalog_e1g_fields:
        raise ValueError(
            f"FAIL_CLOSED: required de E1GBinaryManifestEntry diverge do catálogo: "
            f"{e1g_def.get('required')} != {catalog_e1g_fields}"
        )
    if list(e1g_def.get("properties", {}).keys()) != catalog_e1g_fields:
        raise ValueError(
            "FAIL_CLOSED: properties de E1GBinaryManifestEntry diverge dos 13 campos do catálogo"
        )

    # Paridade 1:1 de G-001..G-008 e G-READ..G-WORKSPACE
    catalog_g_ops = [
        row[0].strip("`") for row in _extract_marked_table_rows(catalog_text, "E1-G-OPERATIONS")
    ]
    if e1g_def["properties"]["operation_id"].get("enum") != catalog_g_ops:
        raise ValueError("FAIL_CLOSED: operation_id de E1-G diverge de G-001..G-008 no catálogo")

    catalog_g_profiles = [
        row[1].strip("`") for row in _extract_marked_table_rows(catalog_text, "E1-G-PROFILES")
    ]
    if e1g_def["properties"]["capability_profile"].get("enum") != catalog_g_profiles:
        raise ValueError("FAIL_CLOSED: capability_profile de E1-G diverge de G-READ..G-WORKSPACE")

    # Paridade 1:1 dos 20 campos de E1XStagingManifest
    catalog_e1x_fields = [
        row[1].strip("`")
        for row in _extract_marked_table_rows(catalog_text, "E1-X-STAGING-MANIFEST-FIELDS")
    ]
    e1x_def = defs["E1XStagingManifest"]
    if len(catalog_e1x_fields) != 20:
        raise ValueError(
            f"FAIL_CLOSED: catálogo E1-X divergiu de 20 campos: {len(catalog_e1x_fields)}"
        )
    if e1x_def.get("additionalProperties") is not False:
        raise ValueError("FAIL_CLOSED: E1XStagingManifest deve definir additionalProperties=false")
    if e1x_def.get("minProperties") != 20 or e1x_def.get("maxProperties") != 20:
        raise ValueError(
            "FAIL_CLOSED: E1XStagingManifest deve exigir minProperties=20 e maxProperties=20"
        )
    if e1x_def.get("required") != catalog_e1x_fields:
        raise ValueError(
            f"FAIL_CLOSED: required de E1XStagingManifest diverge do catálogo: "
            f"{e1x_def.get('required')} != {catalog_e1x_fields}"
        )
    if list(e1x_def.get("properties", {}).keys()) != catalog_e1x_fields:
        raise ValueError(
            "FAIL_CLOSED: properties de E1XStagingManifest diverge dos 20 campos do catálogo"
        )

    # Paridade 1:1 dos 9 estados de quarentena RECEIVING..INDETERMINATE
    catalog_states = [
        row[1].strip("`")
        for row in _extract_marked_table_rows(catalog_text, "E1-X-QUARANTINE-STATES")
    ]
    if e1x_def["properties"]["quarantine_state"].get("enum") != catalog_states:
        raise ValueError("FAIL_CLOSED: quarantine_state diverge dos 9 estados do catálogo")

    # Paridade dos limites numéricos 1 MiB e 250 MiB
    if e1x_def["properties"]["chunk_size_limit_bytes"].get("maximum") != ONE_MIB_BYTES:
        raise ValueError(
            "FAIL_CLOSED: teto de chunk_size_limit_bytes deve ser exatamente 1048576 (1 MiB)"
        )
    if (
        e1x_def["properties"]["batch_total_size_bytes"].get("maximum")
        != TWO_HUNDRED_FIFTY_MIB_BYTES
    ):
        raise ValueError(
            "FAIL_CLOSED: teto de batch_total_size_bytes deve ser exatamente 262144000 (250 MiB)"
        )

    return schema


def test_schema_draft202012_and_catalog_parity_fail_closed() -> None:
    """Teste consumidor principal: valida Draft 2020-12 e paridade 1:1 dos 13 e 20 campos."""
    schema = validate_windows11_e1_manifests_schema_parity(REPO_ROOT)
    root_validator = Draft202012Validator(schema, format_checker=_build_format_checker())
    root_validator.validate(_sample_e1g_entry())
    root_validator.validate(_sample_e1x_host_to_guest_manifest())
    root_validator.validate(_sample_e1x_guest_to_host_manifest())


def test_fails_closed_when_schema_missing_or_corrupted(tmp_path: Path) -> None:
    """Ausência do schema ou presença de chave JSON duplicada deve falhar imediatamente."""
    with pytest.raises(ValueError, match="schema ausente"):
        validate_windows11_e1_manifests_schema_parity(tmp_path)

    schema_copy = tmp_path / SCHEMA_REL_PATH
    schema_copy.parent.mkdir(parents=True, exist_ok=True)
    schema_copy.write_text('{"$schema": "a", "$schema": "b"}', encoding="utf-8")
    with pytest.raises(ValueError, match="chave JSON duplicada"):
        validate_windows11_e1_manifests_schema_parity(tmp_path)


def test_fails_closed_when_catalog_field_parity_drifts(tmp_path: Path) -> None:
    """Divergência em qualquer nome de campo entre schema e catálogo deve falhar fechado."""
    schema_dst = tmp_path / SCHEMA_REL_PATH
    schema_dst.parent.mkdir(parents=True, exist_ok=True)
    schema_dst.write_text(
        (REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8"
    )

    catalog_dst = tmp_path / CATALOG_REL_PATH
    catalog_dst.parent.mkdir(parents=True, exist_ok=True)
    catalog_text = (REPO_ROOT / CATALOG_REL_PATH).read_text(encoding="utf-8")
    tampered_catalog = catalog_text.replace("`manifest_signature_ref`", "`manifest_sig_renamed`", 1)
    assert tampered_catalog != catalog_text
    catalog_dst.write_text(tampered_catalog, encoding="utf-8")

    with pytest.raises(ValueError, match="diverge do catálogo"):
        validate_windows11_e1_manifests_schema_parity(tmp_path)


def test_e1g_rejects_extra_field_and_missing_field() -> None:
    """E1GBinaryManifestEntry deve rejeitar campo extra (additionalProperties=false) e falta de campo."""
    _, schema = _load_strict_schema(REPO_ROOT)
    validator = _build_def_validator(schema, "E1GBinaryManifestEntry")

    with_extra = _sample_e1g_entry()
    with_extra["unexpected_field"] = "forbidden"
    with pytest.raises(ValidationError):
        validator.validate(with_extra)

    with_missing = _sample_e1g_entry()
    del with_missing["manifest_lock_state"]
    with pytest.raises(ValidationError):
        validator.validate(with_missing)


@pytest.mark.parametrize(
    "invalid_op",
    ["G-000", "G-009", "H-001", "X-STEP-01", "/bin/bash", "E2-001"],
)
def test_e1g_rejects_operation_outside_g001_to_g008(invalid_op: str) -> None:
    """Operação fora da faixa fechada G-001..G-008 deve ser rejeitada."""
    _, schema = _load_strict_schema(REPO_ROOT)
    validator = _build_def_validator(schema, "E1GBinaryManifestEntry")

    payload = _sample_e1g_entry()
    payload["operation_id"] = invalid_op
    with pytest.raises(ValidationError):
        validator.validate(payload)


def test_e1g_rejects_operation_and_profile_mismatch() -> None:
    """Divergência entre operation_id e capability_profile (ex.: G-008 sob G-READ) deve falhar."""
    _, schema = _load_strict_schema(REPO_ROOT)
    validator = _build_def_validator(schema, "E1GBinaryManifestEntry")

    payload = _sample_e1g_entry()
    payload["operation_id"] = "G-008"
    payload["canonical_path"] = "/usr/bin/install"
    payload["capability_profile"] = "G-READ"
    with pytest.raises(ValidationError):
        validator.validate(payload)


@pytest.mark.parametrize(
    "fabricated_digest",
    [
        "a" * 64,
        "0123456789abcdef" * 4,
        "e3b0c44298fc1c14" * 4,
        "",
    ],
)
def test_e1g_and_e1x_reject_fabricated_sha256_digest(fabricated_digest: str) -> None:
    """Digest SHA-256 fabricado ou vazio deve falhar enquanto E1_G_BINARY_HASHES=HASH_PENDING."""
    _, schema = _load_strict_schema(REPO_ROOT)
    e1g_validator = _build_def_validator(schema, "E1GBinaryManifestEntry")
    e1x_validator = _build_def_validator(schema, "E1XStagingManifest")

    e1g_payload = _sample_e1g_entry()
    e1g_payload["sha256_digest"] = fabricated_digest
    with pytest.raises(ValidationError):
        e1g_validator.validate(e1g_payload)

    e1x_payload = _sample_e1x_host_to_guest_manifest()
    e1x_payload["declared_sha256"] = fabricated_digest
    with pytest.raises(ValidationError):
        e1x_validator.validate(e1x_payload)


@pytest.mark.parametrize("forbidden_env", ["LD_PRELOAD", "LD_LIBRARY_PATH", "PATH"])
def test_e1g_rejects_forbidden_env_variables(forbidden_env: str) -> None:
    """Variáveis de ambiente perigosas (LD_PRELOAD, LD_LIBRARY_PATH, PATH) devem ser rejeitadas."""
    _, schema = _load_strict_schema(REPO_ROOT)
    validator = _build_def_validator(schema, "E1GBinaryManifestEntry")

    payload = _sample_e1g_entry()
    payload["env_allowlist"] = ["LC_ALL", forbidden_env]
    with pytest.raises(ValidationError):
        validator.validate(payload)


def test_e1x_rejects_extra_field_and_missing_field() -> None:
    """E1XStagingManifest deve rejeitar campo extra e ausência de qualquer um dos 20 campos."""
    _, schema = _load_strict_schema(REPO_ROOT)
    validator = _build_def_validator(schema, "E1XStagingManifest")

    with_extra = _sample_e1x_host_to_guest_manifest()
    with_extra["extra_untracked_field"] = True
    with pytest.raises(ValidationError):
        validator.validate(with_extra)

    with_missing = _sample_e1x_host_to_guest_manifest()
    del with_missing["manifest_signature_ref"]
    with pytest.raises(ValidationError):
        validator.validate(with_missing)


def test_e1x_rejects_sizes_above_limits() -> None:
    """Tamanho de lote > 250 MiB, chunk > 1 MiB ou artefato > 64 MiB deve falhar fechado."""
    _, schema = _load_strict_schema(REPO_ROOT)
    validator = _build_def_validator(schema, "E1XStagingManifest")

    over_batch = _sample_e1x_host_to_guest_manifest()
    over_batch["batch_total_size_bytes"] = TWO_HUNDRED_FIFTY_MIB_BYTES + 1
    with pytest.raises(ValidationError):
        validator.validate(over_batch)

    over_chunk = _sample_e1x_host_to_guest_manifest()
    over_chunk["chunk_size_limit_bytes"] = ONE_MIB_BYTES + 1
    with pytest.raises(ValidationError):
        validator.validate(over_chunk)

    over_artifact = _sample_e1x_host_to_guest_manifest()
    over_artifact["artifact_size_bytes"] = SIXTY_FOUR_MIB_BYTES + 1
    with pytest.raises(ValidationError):
        validator.validate(over_artifact)


@pytest.mark.parametrize(
    "invalid_state",
    ["BYPASSED", "NOT_APPLICABLE", "PENDING", "AUTO_RELEASED", ""],
)
def test_e1x_rejects_invalid_quarantine_state(invalid_state: str) -> None:
    """Estado fora do enum fechado de 9 estados (RECEIVING..INDETERMINATE) deve falhar."""
    _, schema = _load_strict_schema(REPO_ROOT)
    validator = _build_def_validator(schema, "E1XStagingManifest")

    payload = _sample_e1x_host_to_guest_manifest()
    payload["quarantine_state"] = invalid_state
    with pytest.raises(ValidationError):
        validator.validate(payload)


def test_e1x_rejects_anti_toctou_and_surface_violations() -> None:
    """Controles anti-TOCTOU Windows/Linux e coerência de superfície devem falhar quando violados."""
    _, schema = _load_strict_schema(REPO_ROOT)
    validator = _build_def_validator(schema, "E1XStagingManifest")

    # Windows sem rejeição de reparse point
    win_bad = _sample_e1x_host_to_guest_manifest()
    win_bad["source_file_identity"]["reparse_point_rejected"] = False
    with pytest.raises(ValidationError):
        validator.validate(win_bad)

    # Linux sem RESOLVE_NO_SYMLINKS
    linux_bad = _sample_e1x_guest_to_host_manifest()
    linux_bad["source_file_identity"]["resolve_flags"] = [
        "RESOLVE_BENEATH",
        "RESOLVE_NO_MAGICLINKS",
        "RESOLVE_NO_XDEV",
    ]
    with pytest.raises(ValidationError):
        validator.validate(linux_bad)

    # Direção HOST_TO_GUEST com identidade de origem LINUX (inconsistente com E1-H)
    mismatch_platform = copy.deepcopy(_sample_e1x_host_to_guest_manifest())
    mismatch_platform["source_file_identity"] = _sample_e1x_guest_to_host_manifest()[
        "source_file_identity"
    ]
    with pytest.raises(ValidationError):
        validator.validate(mismatch_platform)


@pytest.mark.parametrize(
    "bad_name",
    ["../escape.txt", "dir/file.json", "CON", "NUL.txt", "COM1", ""],
)
def test_e1x_rejects_invalid_canonical_artifact_name(bad_name: str) -> None:
    """Nomes com traversal, separadores de caminho ou nomes reservados Windows devem falhar."""
    _, schema = _load_strict_schema(REPO_ROOT)
    validator = _build_def_validator(schema, "E1XStagingManifest")

    payload = _sample_e1x_host_to_guest_manifest()
    payload["artifact_name_canonical"] = bad_name
    with pytest.raises(ValidationError):
        validator.validate(payload)
