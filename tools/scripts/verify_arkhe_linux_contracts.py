#!/usr/bin/env python3
"""Verificador CLI offline fail-closed para contratos ARKHE-LINUX (F0, Boot RIM e DNS).

Executa verificações determinísticas 100% offline e compatíveis com `python3 -O`
(sem nenhuma instrução `assert` no caminho de verificação):

- `--check-locks`: valida travas normativas F0 obrigatórias (`IMPLEMENTATION=NOT_AUTHORIZED`,
  `FREEZE=NOT_AUTHORIZED`, `VM_CREATION=NOT_PERFORMED`, `EGRESS_ENFORCEMENT=NOT_PERFORMED`,
  `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`) nos contratos `docs/contracts/ARKHE-LINUX-*.md`,
  em `docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md`, no schema oficial do Boot RIM
  (`docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`) e nos schemas DNS Draft 2020-12
  (`docs/contracts/ARKHE-LINUX-DNS-*-v0.1.schema.json`), bloqueando qualquer promoção prematura.
- `--verify-boot-rim <path>`: valida primeiro o payload contra o schema oficial
  `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json` (JSON Schema Draft 2020-12 fechado)
  e em seguida executa replay determinístico de `Event Log` TPM 2.0 `SHA-256`
  (`PCR_new[p] = SHA-256(PCR_old[p] || bytes(e_k.digest_sha256))`) e verificação de `Quote`,
  `nonce` anti-replay (>= 32 bytes) e `AK` (`ARKHE-ATTESTATION-AK`), exigindo
  `VERIFIED_WITHIN_SCOPE` para saída com código 0.
- `--verify-dns-manifest <path>`: valida manifesto JSON DNS contra
  `docs/contracts/ARKHE-LINUX-DNS-VALIDATION-MANIFEST-v0.1.schema.json` (JSON Schema
  Draft 2020-12 fechado com `additionalProperties: false` e validação estrita de timestamps
  UTC ISO-8601).
- `--self-test`: executa bateria determinística em memória de casos positivos e negativos
  (mutação de SHA-256, downgrade SHA-1, `nonce` curto/reutilizado, trava ausente, promoção
  prematura e payload DNS inválido).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import hmac
import json
import re
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[2]
BOOT_RIM_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json")
BOOT_RIM_SCHEMA_REQUIRED_LOCKS: dict[str, str] = {
    "CONTRACT": "SPECIFIED_DRAFT",
    "RIM_SCHEMA": "SPECIFIED_DRAFT",
    "PCR_PROFILE": "SPECIFIED_DRAFT",
    "TPM_PROFILE": "NOT_FROZEN",
    "ATTESTATION": "NOT_IMPLEMENTED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
}
DNS_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-LINUX-DNS-VALIDATION-MANIFEST-v0.1.schema.json")
ADDITIONAL_DNS_SCHEMA_LOCKS: dict[Path, dict[str, str]] = {
    Path("docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL-v0.1.schema.json"): {
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
        "EGRESS_ENFORCEMENT": "NOT_PERFORMED",
        "DOH_BYPASS_PREVENTION": "NOT_ESTABLISHED",
    },
    Path("docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.schema.json"): {
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
        "EGRESS_ENFORCEMENT": "NOT_PERFORMED",
    },
}
DNS_VALIDATION_MANIFEST_REQUIRED_LOCKS: dict[str, str] = {
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
    "VM_CREATION": "NOT_PERFORMED",
    "DOH_COVERAGE": "NOT_ESTABLISHED",
    "HOMOLOGATION": "NOT_ESTABLISHED",
}
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

REQUIRED_STATUS_LOCKS: dict[str, str] = {
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
    "VM_CREATION": "NOT_PERFORMED",
    "EGRESS_ENFORCEMENT": "NOT_PERFORMED",
    "DOH_BYPASS_PREVENTION": "NOT_ESTABLISHED",
}

ARKHE_LINUX_LOCK_CONTRACTS: dict[Path, tuple[str, ...]] = {
    Path("docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md"): (
        "PCR_PROFILE=SPECIFIED_DRAFT",
        "TPM_PROFILE=NOT_FROZEN",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
    Path("docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
    Path("docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
    Path("docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
    Path("docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "EGRESS_ENFORCEMENT=NOT_PERFORMED",
        "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED",
    ),
    Path("docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "EGRESS_ENFORCEMENT=NOT_PERFORMED",
        "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED",
    ),
    Path("docs/contracts/ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED",
    ),
    Path("docs/contracts/ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
    Path("docs/contracts/ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "VM_CREATION=NOT_PERFORMED",
    ),
    Path("docs/contracts/ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
    Path("docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
}

FORBIDDEN_PROMOTION_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "HOMOLOGATION=ESTABLISHED",
    "TESTS=PASS",
    "TESTS=PASSED",
    "VM_CREATION=PERFORMED",
    "EGRESS_ENFORCEMENT=PERFORMED",
    "EGRESS_ENFORCEMENT=ACTIVE",
    "EGRESS_ENFORCEMENT=ENABLED",
    "DOH_BYPASS_PREVENTION=ESTABLISHED",
    "DOH_COVERAGE=ESTABLISHED",
    "PCR_PROFILE=FROZEN",
    "TPM_PROFILE=FROZEN",
    "ATTESTATION=IMPLEMENTED",
    "BOOT_CHAIN=IMPLEMENTED",
)

ALL_37_VALIDATION_TEST_IDS: tuple[str, ...] = tuple(
    f"DNS-IM-AT-{i:03d}" for i in range(0, 25)
) + tuple(f"DNS-IM-NT-{i:03d}" for i in range(1, 13))

_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_UTC_ISO_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$")
_NON_NEG_INT_RE = re.compile(r"^(0|[1-9][0-9]*)$")
_SYNTHETIC_AK_SECRET = b"synthetic-test-only-arkhe-attestation-ak-key-material"


class VerificationError(Exception):
    """Erro fail-closed emitido por qualquer violação estrutural, criptográfica ou normativa."""


# ---------------------------------------------------------------------------
# Utilitários JSON Estritos e Criptográficos
# ---------------------------------------------------------------------------


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_valid_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX_SHA256_RE.match(value))


def _strict_no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves duplicadas no mesmo objeto JSON em modo fail-closed."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise VerificationError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        result[key] = value
    return result


def _reject_non_finite_constant(token: str) -> Any:
    """Rejeita constantes JSON não finitas (NaN, Infinity, -Infinity)."""
    raise VerificationError(f"FAIL_CLOSED: constante JSON não finita proibida: {token!r}")


def load_strict_json_object(path: Path) -> dict[str, Any]:
    """Carrega objeto JSON do disco garantindo UTF-8 sem BOM, não vazio e sem chaves duplicadas."""
    if not path.is_file():
        raise VerificationError(f"FAIL_CLOSED: arquivo JSON ausente: {path.as_posix()}")

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise VerificationError(
            f"FAIL_CLOSED: falha de leitura em {path.as_posix()}: {exc}"
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise VerificationError(f"FAIL_CLOSED: UTF-8 BOM proibido em {path.as_posix()}")

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VerificationError(f"FAIL_CLOSED: UTF-8 inválido em {path.as_posix()}: {exc}") from exc

    if not raw_text.strip():
        raise VerificationError(f"FAIL_CLOSED: arquivo JSON vazio: {path.as_posix()}")

    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_strict_no_duplicate_keys_hook,
            parse_constant=_reject_non_finite_constant,
        )
    except json.JSONDecodeError as exc:
        raise VerificationError(f"FAIL_CLOSED: JSON inválido em {path.as_posix()}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise VerificationError(
            f"FAIL_CLOSED: raiz do JSON deve ser um objeto em {path.as_posix()}"
        )
    return parsed


# ---------------------------------------------------------------------------
# 1. Validação de Travas Normativas F0 (--check-locks)
# ---------------------------------------------------------------------------


def validate_contract_locks_text(
    contract_name: str,
    content: str,
    required_locks: Sequence[str],
) -> list[str]:
    """Valida travas obrigatórias e ausência de promoções prematuras em texto de contrato."""
    errors: list[str] = []
    if not content or not content.strip():
        return [f"contrato vazio: {contract_name}"]

    for lock_literal in required_locks:
        if lock_literal not in content:
            errors.append(f"trava obrigatória ausente em {contract_name}: {lock_literal}")

    for forbidden in FORBIDDEN_PROMOTION_TOKENS:
        if forbidden in content:
            errors.append(f"promoção prematura proibida em {contract_name}: {forbidden}")

    return errors


def check_locks(repo_root: Path = REPO_ROOT_DEFAULT) -> dict[str, Any]:
    """Valida em modo fail-closed todas as travas F0 obrigatórias em disco."""
    errors: list[str] = []
    checked_contracts: list[str] = []

    for rel_path, required_locks in ARKHE_LINUX_LOCK_CONTRACTS.items():
        full_path = repo_root / rel_path
        checked_contracts.append(rel_path.as_posix())
        if not full_path.is_file():
            errors.append(f"contrato obrigatório ausente: {rel_path.as_posix()}")
            continue
        content = full_path.read_text(encoding="utf-8")
        errors.extend(validate_contract_locks_text(rel_path.as_posix(), content, required_locks))

    def _validate_schema_locks(
        schema_rel: Path,
        locks_field: str,
        expected_locks: dict[str, str],
    ) -> None:
        schema_path = repo_root / schema_rel
        try:
            schema = load_strict_json_object(schema_path)
        except VerificationError as exc:
            errors.append(str(exc))
            return
        meta = schema.get("x-arkhe-contract")
        if not isinstance(meta, dict):
            errors.append(f"bloco x-arkhe-contract ausente ou inválido em {schema_rel.as_posix()}")
            return
        status_locks = meta.get(locks_field)
        if not isinstance(status_locks, dict):
            errors.append(f"x-arkhe-contract.{locks_field} ausente em {schema_rel.as_posix()}")
            return
        for lock_key, expected_val in expected_locks.items():
            actual_val = status_locks.get(lock_key)
            if actual_val != expected_val:
                errors.append(
                    f"trava divergente em {schema_rel.as_posix()} "
                    f"({lock_key}): esperado {expected_val!r}, obtido {actual_val!r}"
                )

    _validate_schema_locks(
        BOOT_RIM_SCHEMA_REL_PATH,
        "mandatory_locks",
        BOOT_RIM_SCHEMA_REQUIRED_LOCKS,
    )
    _validate_schema_locks(
        DNS_SCHEMA_REL_PATH,
        "status_locks",
        DNS_VALIDATION_MANIFEST_REQUIRED_LOCKS,
    )
    for extra_schema_rel, expected_locks in ADDITIONAL_DNS_SCHEMA_LOCKS.items():
        if (repo_root / extra_schema_rel).is_file():
            _validate_schema_locks(extra_schema_rel, "status_locks", expected_locks)

    if errors:
        joined = "\n - ".join(errors)
        raise VerificationError(
            f"FAIL_CLOSED: violação de travas obrigatórias ARKHE-LINUX:\n - {joined}"
        )

    return {
        "check": "locks",
        "status": "PASS",
        "contracts_checked": len(checked_contracts),
        "required_locks": [f"{k}={v}" for k, v in REQUIRED_STATUS_LOCKS.items()],
    }


# ---------------------------------------------------------------------------
# 2. Replay Determinístico TPM 2.0 SHA-256 + Quote/Nonce/AK (--verify-boot-rim)
# ---------------------------------------------------------------------------


def compute_composite_pcr_digest(pcr_map: dict[int, str]) -> str:
    """Calcula resumo SHA-256 composto determinístico sobre os PCRs ordenados por índice."""
    hasher = hashlib.sha256()
    for pcr_idx in sorted(pcr_map):
        hasher.update(pcr_idx.to_bytes(4, "big"))
        hasher.update(bytes.fromhex(pcr_map[pcr_idx]))
    return hasher.hexdigest()


def sign_synthetic_quote(
    qualifying_nonce_hex: str,
    pcr_composite_digest: str,
    ak_id: str,
    secret: bytes = _SYNTHETIC_AK_SECRET,
) -> str:
    """Calcula MAC determinístico da estrutura de Quote para verificação offline."""
    payload = json.dumps(
        {
            "ak_id": ak_id,
            "pcr_composite_digest": pcr_composite_digest,
            "qualifying_nonce_hex": qualifying_nonce_hex,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


def compute_event_log_digest_sha256(events: Sequence[dict[str, Any]]) -> str:
    """Calcula resumo SHA-256 canônico determinístico da sequência de entradas do Event Log."""
    canonical = json.dumps(events, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _sha256_hex(canonical)


def load_boot_rim_validator(repo_root: Path = REPO_ROOT_DEFAULT) -> Draft202012Validator:
    """Carrega, meta-valida (Draft 2020-12) e retorna o validador oficial do Boot RIM."""
    schema_path = repo_root / BOOT_RIM_SCHEMA_REL_PATH
    schema = load_strict_json_object(schema_path)
    if schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        raise VerificationError(
            f"FAIL_CLOSED: $schema divergente em {schema_path.as_posix()}: {schema.get('$schema')!r}"
        )
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise VerificationError(
            f"FAIL_CLOSED: metasschema Draft 2020-12 inválido em {schema_path.as_posix()}: {exc.message}"
        ) from exc

    defs = schema.get("$defs")
    if not isinstance(defs, dict) or not defs:
        raise VerificationError(
            f"FAIL_CLOSED: bloco $defs ausente ou vazio em {schema_path.as_posix()}"
        )
    _verify_all_object_schemas_closed(schema, "$")
    return Draft202012Validator(schema, format_checker=_build_utc_format_checker())


def verify_boot_rim_schema_payload(
    payload: dict[str, Any],
    *,
    validator: Draft202012Validator,
    source_label: str,
) -> None:
    """Valida payload Boot RIM contra `ARKHE-LINUX-BOOT-RIM-v0.1.schema.json` antes do replay."""
    errors = sorted(
        validator.iter_errors(payload),
        key=lambda err: (list(err.absolute_path), err.message),
    )
    if errors:
        first = errors[0]
        location = ".".join(str(part) for part in first.absolute_path) or "$"
        raise VerificationError(
            f"FAIL_CLOSED: payload Boot RIM inválido contra o schema oficial "
            f"({source_label}) em {location}: {first.message}"
        )


def replay_tpm2_event_log_sha256(events: Any) -> tuple[str, dict[int, str]]:
    """Executa replay determinístico de Event Log TPM 2.0 SHA-256 em modo fail-closed.

    Retorna `(status, pcr_digests)`:
    - `OK`: replay completo e íntegro.
    - `INDETERMINATE`: log ausente, vazio ou truncado.
    - `REJECTED`: algoritmo proibido (ex.: SHA-1), ordem quebrada ou digest SHA-256 inválido.
    """
    if not isinstance(events, list) or not events:
        return "INDETERMINATE", {}

    pcrs: dict[int, bytes] = {}
    for expected_seq, entry in enumerate(events):
        if not isinstance(entry, dict):
            return "REJECTED", {}

        if entry.get("truncated") is True:
            return "INDETERMINATE", {}

        seq = entry.get("sequence_index")
        if isinstance(seq, bool) or seq != expected_seq:
            return "REJECTED", {}

        if "hash_alg" in entry and entry.get("hash_alg") != "SHA-256":
            return "REJECTED", {}

        pcr_index = entry.get("pcr_index")
        if (
            not isinstance(pcr_index, int)
            or isinstance(pcr_index, bool)
            or not (0 <= pcr_index <= 23)
        ):
            return "REJECTED", {}

        digest_hex = entry.get("digest_sha256")
        if not _is_valid_sha256_hex(digest_hex):
            return "REJECTED", {}

        prev = pcrs.get(pcr_index, bytes(32))
        pcrs[pcr_index] = hashlib.sha256(prev + bytes.fromhex(digest_hex)).digest()

    return "OK", {idx: raw.hex() for idx, raw in pcrs.items()}


def _normalize_expected_pcr_digests(raw_expected: Any) -> dict[int, str] | None:
    """Normaliza mapa de PCRs esperados aceitando chaves inteiras ou strings decimais estritas."""
    if not isinstance(raw_expected, dict) or not raw_expected:
        return None

    normalized: dict[int, str] = {}
    for raw_key, digest_val in raw_expected.items():
        if isinstance(raw_key, bool):
            return None
        if isinstance(raw_key, int):
            if not (0 <= raw_key <= 23):
                return None
            pcr_idx = raw_key
        elif isinstance(raw_key, str) and _NON_NEG_INT_RE.match(raw_key):
            pcr_idx = int(raw_key)
            if not (0 <= pcr_idx <= 23):
                return None
        else:
            return None

        if pcr_idx in normalized or not _is_valid_sha256_hex(digest_val):
            return None
        normalized[pcr_idx] = digest_val
    return normalized


def evaluate_boot_rim_state(
    payload: dict[str, Any],
    *,
    expected_nonce_hex: str | None = None,
    consumed_nonces: set[str] | None = None,
    ak_secret: bytes = _SYNTHETIC_AK_SECRET,
) -> str:
    """Avalia payload oficial do Boot RIM + evidências e retorna o estado normativo fail-closed."""
    if not isinstance(payload, dict):
        return "INDETERMINATE"

    evidence = payload.get("evidence")
    if not isinstance(evidence, dict):
        return "INDETERMINATE"

    # 1. Modo de recuperação isolado (nunca promove para VERIFIED_WITHIN_SCOPE)
    if evidence.get("boot_integrity_state") == "RECOVERY_BOOTED":
        if evidence.get("uki_signer_key_id") == "ARKHE-RECOVERY-SIGNING-KEY":
            return "RECOVERY_BOOTED"
        return "REJECTED"

    # 2. Falhas críticas que exigem modo de recuperação isolado
    if evidence.get("bootloader_chain_status") == "CORRUPTED":
        return "RECOVERY_REQUIRED"
    if evidence.get("rootfs_integrity_state") == "CORRUPTED":
        return "RECOVERY_REQUIRED"

    # 3. Campos obrigatórios ausentes ou incertos -> INDETERMINATE
    mandatory_keys = (
        "uefi_secure_boot_state",
        "bootloader_chain_status",
        "uki_digest_sha256",
        "uki_signer_key_id",
        "kernel_cmdline_effective",
        "kernel_lockdown_mode",
        "kernel_module_enforcement_state",
        "rootfs_integrity_state",
        "tpm_hash_bank",
        "tpm_pcr_profile_ref",
        "tpm_event_log_digest_sha256",
        "attestation_quote_envelope",
        "anti_rollback_status",
        "boot_integrity_state",
    )
    for field in mandatory_keys:
        val = evidence.get(field)
        if val is None or val == "" or val == "UNKNOWN":
            return "INDETERMINATE"

    # 4. Validação de janela temporal UTC do RIM
    validity_window = payload.get("validity_window")
    if not isinstance(validity_window, dict):
        return "INDETERMINATE"
    issued_raw = validity_window.get("issued_at_utc")
    expires_raw = validity_window.get("expires_at_utc")
    if not isinstance(issued_raw, str) or not isinstance(expires_raw, str):
        return "INDETERMINATE"
    try:
        issued_dt = datetime.fromisoformat(issued_raw.replace("Z", "+00:00"))
        expires_dt = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
    except ValueError:
        return "REJECTED"
    if expires_dt <= issued_dt:
        return "REJECTED"

    # 5. Validação de política de boot verificado, UKI e chaves
    if evidence["uefi_secure_boot_state"] != "ENFORCING":
        return "REJECTED"
    if evidence["bootloader_chain_status"] != "VERIFIED":
        return "INDETERMINATE"
    if evidence["uki_signer_key_id"] != "ARKHE-BOOT-SIGNING-KEY":
        return "REJECTED"

    uki_ref = payload.get("uki_reference")
    if not isinstance(uki_ref, dict):
        return "INDETERMINATE"
    if uki_ref.get("uki_signer_key_id") != "ARKHE-BOOT-SIGNING-KEY":
        return "REJECTED"
    if not hmac.compare_digest(
        str(evidence["uki_digest_sha256"]), str(uki_ref.get("uki_digest_sha256", ""))
    ):
        return "REJECTED"
    cmdline_effective = evidence["kernel_cmdline_effective"]
    cmdline_expected_digest = uki_ref.get("cmdline_digest_sha256")
    if not isinstance(cmdline_effective, str) or not _is_valid_sha256_hex(cmdline_expected_digest):
        return "INDETERMINATE"
    if not hmac.compare_digest(
        _sha256_hex(cmdline_effective.encode("utf-8")), cmdline_expected_digest
    ):
        return "REJECTED"
    if evidence["kernel_lockdown_mode"] not in ("integrity", "confidentiality"):
        return "REJECTED"
    if evidence["kernel_module_enforcement_state"] != "ENFORCED_SIGNED_ONLY":
        return "REJECTED"
    if evidence["rootfs_integrity_state"] != "VERIFIED":
        return "INDETERMINATE"

    # 6. Honestidade epistêmica de anti-rollback (AL-BOOT-I10)
    ar_ref = payload.get("anti_rollback_reference")
    if not isinstance(ar_ref, dict):
        return "INDETERMINATE"
    svn = uki_ref.get("security_version_number")
    min_svn = ar_ref.get("minimum_svn")
    if (
        isinstance(svn, bool)
        or not isinstance(svn, int)
        or isinstance(min_svn, bool)
        or not isinstance(min_svn, int)
        or svn < min_svn
    ):
        return "REJECTED"
    ar_status = evidence["anti_rollback_status"]
    if ar_status == "ENFORCED" and ar_ref.get("hardware_counter_required") is not True:
        return "REJECTED"
    if ar_status not in ("ENFORCED", "NOT_ENFORCED"):
        return "INDETERMINATE"

    # 7. Validação do banco de hash TPM, perfil PCR e perfil TPM
    if evidence["tpm_hash_bank"] != "SHA-256" or payload.get("hash_bank") != "SHA-256":
        return "REJECTED"
    if (
        evidence["tpm_pcr_profile_ref"] != "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1"
        or payload.get("pcr_profile_ref") != "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1"
    ):
        return "INDETERMINATE"
    if payload.get("pcr_profile_status") != "FROZEN":
        return "INDETERMINATE"
    if payload.get("tpm_profile_status") != "FROZEN":
        return "INDETERMINATE"

    # 8. Replay determinístico do Event Log TPM 2.0 SHA-256 + vínculo criptográfico de digest
    events = payload.get("expected_event_log_entries")
    replay_status, replayed_pcrs = replay_tpm2_event_log_sha256(events)
    if replay_status != "OK":
        return replay_status

    expected_event_log_digest = compute_event_log_digest_sha256(events)
    evidence_event_log_digest = evidence["tpm_event_log_digest_sha256"]
    if not _is_valid_sha256_hex(evidence_event_log_digest) or not hmac.compare_digest(
        evidence_event_log_digest, expected_event_log_digest
    ):
        return "REJECTED"

    expected_pcrs = _normalize_expected_pcr_digests(payload.get("expected_pcr_digests"))
    if expected_pcrs is None:
        return "INDETERMINATE"
    for pcr_idx, expected_digest in expected_pcrs.items():
        if pcr_idx not in replayed_pcrs:
            return "INDETERMINATE"
        if not hmac.compare_digest(replayed_pcrs[pcr_idx], expected_digest):
            return "REJECTED"

    # 9. Verificação de Quote TPM 2.0 com nonce anti-replay (>= 32 bytes) e AK
    quote_policy = payload.get("quote_verification_policy")
    if not isinstance(quote_policy, dict):
        return "INDETERMINATE"
    min_nonce_bytes = quote_policy.get("min_nonce_bytes", 32)
    if (
        isinstance(min_nonce_bytes, bool)
        or not isinstance(min_nonce_bytes, int)
        or min_nonce_bytes < 32
    ):
        return "REJECTED"

    quote = evidence["attestation_quote_envelope"]
    if not isinstance(quote, dict):
        return "INDETERMINATE"

    if quote.get("ak_key_role") != "ARKHE-ATTESTATION-AK":
        return "REJECTED"
    if quote.get("ak_cert_chain_verified") is not True:
        return "INDETERMINATE"

    nonce_hex = quote.get("challenge_nonce")
    if not isinstance(nonce_hex, str):
        return "REJECTED"
    try:
        nonce_bytes = bytes.fromhex(nonce_hex)
    except ValueError:
        return "REJECTED"
    if len(nonce_bytes) < min_nonce_bytes:
        return "REJECTED"
    if consumed_nonces is not None and nonce_hex in consumed_nonces:
        return "REJECTED"
    if expected_nonce_hex is not None and not hmac.compare_digest(nonce_hex, expected_nonce_hex):
        return "REJECTED"

    replayed_composite = compute_composite_pcr_digest(
        {idx: replayed_pcrs[idx] for idx in expected_pcrs}
    )
    quote_composite = quote.get("pcr_composite_digest_sha256")
    if not isinstance(quote_composite, str) or not hmac.compare_digest(
        quote_composite, replayed_composite
    ):
        return "REJECTED"

    ak_id = quote.get("ak_id")
    signature_hex = quote.get("quote_signature_hex")
    if not isinstance(ak_id, str) or not ak_id or not isinstance(signature_hex, str):
        return "REJECTED"

    expected_sig = sign_synthetic_quote(
        qualifying_nonce_hex=nonce_hex,
        pcr_composite_digest=quote_composite,
        ak_id=ak_id,
        secret=ak_secret,
    )
    if not hmac.compare_digest(signature_hex, expected_sig):
        return "REJECTED"

    # 10. Nunca promover estado declarado divergente de VERIFIED_WITHIN_SCOPE
    declared_state = evidence.get("boot_integrity_state")
    if declared_state != "VERIFIED_WITHIN_SCOPE":
        return str(declared_state)

    if consumed_nonces is not None:
        consumed_nonces.add(nonce_hex)

    return "VERIFIED_WITHIN_SCOPE"


def verify_boot_rim_file(
    bundle_path: Path,
    *,
    repo_root: Path = REPO_ROOT_DEFAULT,
) -> dict[str, Any]:
    """Carrega payload JSON de Boot RIM, valida contra o schema oficial e executa replay TPM 2.0."""
    validator = load_boot_rim_validator(repo_root)
    payload = load_strict_json_object(bundle_path)
    verify_boot_rim_schema_payload(
        payload,
        validator=validator,
        source_label=bundle_path.as_posix(),
    )

    state = evaluate_boot_rim_state(payload)
    if state != "VERIFIED_WITHIN_SCOPE":
        raise VerificationError(
            f"FAIL_CLOSED: verificação Boot RIM rejeitada para {bundle_path.as_posix()}: "
            f"estado={state}"
        )

    return {
        "check": "boot_rim",
        "path": bundle_path.as_posix(),
        "status": "PASS",
        "state": state,
        "rim_schema_version": payload["rim_schema_version"],
    }


# ---------------------------------------------------------------------------
# 3. Validação Draft 2020-12 de Manifestos DNS (--verify-dns-manifest)
# ---------------------------------------------------------------------------


def _build_utc_format_checker() -> FormatChecker:
    """Constrói FormatChecker com validação estrita de date-time UTC (RFC 3339)."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_strict_utc_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not _UTC_ISO_RE.match(value):
            raise ValueError(f"timestamp UTC ISO-8601 inválido: {value!r}")
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True

    return checker


def _verify_all_object_schemas_closed(node: Any, path: str = "$") -> None:
    """Garante em modo fail-closed que todo objeto sob `$defs` declara `additionalProperties: false`."""
    if isinstance(node, dict):
        if node.get("type") == "object" and "properties" in node:
            if node.get("additionalProperties") is not False:
                raise VerificationError(
                    f"FAIL_CLOSED: objeto em {path} deve declarar additionalProperties=false"
                )
        for key, value in node.items():
            if key in {"if", "then", "else", "not"}:
                continue
            _verify_all_object_schemas_closed(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _verify_all_object_schemas_closed(item, f"{path}[{idx}]")


def load_dns_validator(repo_root: Path = REPO_ROOT_DEFAULT) -> Draft202012Validator:
    """Carrega, meta-valida (Draft 2020-12) e retorna o validador DNS fechado."""
    schema_path = repo_root / DNS_SCHEMA_REL_PATH
    schema = load_strict_json_object(schema_path)
    if schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        raise VerificationError(
            f"FAIL_CLOSED: $schema divergente em {schema_path.as_posix()}: {schema.get('$schema')!r}"
        )
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise VerificationError(
            f"FAIL_CLOSED: metasschema Draft 2020-12 inválido em {schema_path.as_posix()}: {exc.message}"
        ) from exc

    defs = schema.get("$defs")
    if not isinstance(defs, dict) or not defs:
        raise VerificationError(
            f"FAIL_CLOSED: bloco $defs ausente ou vazio em {schema_path.as_posix()}"
        )
    _verify_all_object_schemas_closed(defs, "$defs")
    return Draft202012Validator(schema, format_checker=_build_utc_format_checker())


def verify_dns_manifest_payload(
    payload: dict[str, Any],
    *,
    validator: Draft202012Validator,
    source_label: str,
) -> None:
    """Valida payload DNS contra o schema Draft 2020-12 fechado em modo fail-closed."""
    errors = sorted(
        validator.iter_errors(payload),
        key=lambda err: (list(err.absolute_path), err.message),
    )
    if errors:
        first = errors[0]
        location = ".".join(str(part) for part in first.absolute_path) or "$"
        raise VerificationError(
            f"FAIL_CLOSED: manifesto DNS inválido ({source_label}) em {location}: {first.message}"
        )


def verify_dns_manifest_file(
    manifest_path: Path,
    *,
    repo_root: Path = REPO_ROOT_DEFAULT,
) -> dict[str, Any]:
    """Carrega manifesto DNS JSON do disco e valida contra o schema Draft 2020-12."""
    validator = load_dns_validator(repo_root)
    payload = load_strict_json_object(manifest_path)
    verify_dns_manifest_payload(payload, validator=validator, source_label=manifest_path.as_posix())
    return {
        "check": "dns_manifest",
        "path": manifest_path.as_posix(),
        "status": "PASS",
        "schema_id": payload.get("schema_id", "UNKNOWN"),
    }


# ---------------------------------------------------------------------------
# 4. Autoteste Determinístico Offline (--self-test)
# ---------------------------------------------------------------------------


def build_synthetic_boot_rim_bundle() -> dict[str, Any]:
    """Constrói payload sintético completo em conformidade com `ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`."""
    events = [
        {
            "sequence_index": 0,
            "pcr_index": 0,
            "event_type": "EV_S_CRTM_VERSION",
            "digest_sha256": _sha256_hex(b"arkhe-synthetic-uefi-firmware-v0.1"),
            "component_role": "uefi_firmware",
            "required": True,
        },
        {
            "sequence_index": 1,
            "pcr_index": 4,
            "event_type": "EV_EFI_BOOT_SERVICES_APPLICATION",
            "digest_sha256": _sha256_hex(b"arkhe-synthetic-shim-and-boot-manager-v0.1"),
            "component_role": "shim_boot_manager",
            "required": True,
        },
        {
            "sequence_index": 2,
            "pcr_index": 4,
            "event_type": "EV_EFI_BOOT_SERVICES_APPLICATION",
            "digest_sha256": _sha256_hex(b"arkhe-synthetic-uki-bundle-v0.1"),
            "component_role": "uki_systemd_stub_kernel_initramfs_cmdline_metadata",
            "required": True,
        },
        {
            "sequence_index": 3,
            "pcr_index": 7,
            "event_type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
            "digest_sha256": _sha256_hex(b"arkhe-synthetic-secure-boot-policy-v0.1"),
            "component_role": "uefi_secure_boot_policy",
            "required": True,
        },
        {
            "sequence_index": 4,
            "pcr_index": 11,
            "event_type": "EV_IPL",
            "digest_sha256": _sha256_hex(b"arkhe-synthetic-uki-systemd-stub-v0.1"),
            "component_role": "uki_systemd_stub",
            "required": True,
        },
        {
            "sequence_index": 5,
            "pcr_index": 14,
            "event_type": "EV_IPL",
            "digest_sha256": _sha256_hex(b"arkhe-synthetic-shim-mok-v0.1"),
            "component_role": "shim_mok",
            "required": True,
        },
    ]
    replay_status, expected_pcrs = replay_tpm2_event_log_sha256(events)
    if replay_status != "OK":
        raise VerificationError(
            f"FAIL_CLOSED: replay sintético falhou internamente: {replay_status}"
        )

    cmdline_effective = "ro lockdown=integrity quiet"
    nonce_hex = _sha256_hex(b"fresh-challenge-nonce-session-001")
    ak_id = "ak-synthetic-platform-001"
    composite = compute_composite_pcr_digest(expected_pcrs)
    sig_hex = sign_synthetic_quote(nonce_hex, composite, ak_id)
    uki_digest = _sha256_hex(b"arkhe-synthetic-signed-uki-pe-coff")

    return {
        "rim_schema_version": "arkhe.linux.boot.rim.v0.1-draft",
        "rim_id": "rim-arkhe-linux-x86_64-synthetic-001",
        "release_identifier": "arkhe-linux-26.04-draft-0.1",
        "target_architecture": "x86_64",
        "pcr_profile_ref": "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
        "pcr_profile_status": "FROZEN",
        "tpm_profile_status": "FROZEN",
        "hash_bank": "SHA-256",
        "key_roles": [
            "ARKHE-ROOT-RELEASE-KEY",
            "ARKHE-BOOT-SIGNING-KEY",
            "ARKHE-RECOVERY-SIGNING-KEY",
            "ARKHE-REPOSITORY-KEY",
            "ARKHE-ATTESTATION-AK",
        ],
        "uki_reference": {
            "systemd_stub_digest_sha256": _sha256_hex(b"arkhe-synthetic-systemd-stub"),
            "kernel_digest_sha256": _sha256_hex(b"arkhe-synthetic-vmlinuz"),
            "initramfs_digest_sha256": _sha256_hex(b"arkhe-synthetic-initramfs"),
            "cmdline_digest_sha256": _sha256_hex(cmdline_effective.encode("utf-8")),
            "metadata_digest_sha256": _sha256_hex(b"arkhe-synthetic-os-release-sbat"),
            "uki_digest_sha256": uki_digest,
            "uki_signer_key_id": "ARKHE-BOOT-SIGNING-KEY",
            "security_version_number": 1,
        },
        "expected_event_log_entries": events,
        "expected_pcr_digests": {str(idx): digest for idx, digest in expected_pcrs.items()},
        "quote_verification_policy": {
            "min_nonce_bytes": 32,
            "ak_key_role": "ARKHE-ATTESTATION-AK",
            "require_ak_cert_chain": True,
            "require_event_log_quote_match": True,
            "reject_sha1_only": True,
        },
        "anti_rollback_reference": {
            "minimum_svn": 1,
            "hardware_counter_required": False,
            "fallback_status": "NOT_ENFORCED",
        },
        "rim_signature": {
            "signer_key_role": "ARKHE-ROOT-RELEASE-KEY",
            "signature_algorithm": "Ed25519",
            "signature_hex": "a" * 128,
        },
        "validity_window": {
            "issued_at_utc": "2026-12-31T00:00:00Z",
            "expires_at_utc": "2027-06-30T23:59:59Z",
        },
        "evidence": {
            "evidence_schema_version": "arkhe.linux.boot.evidence.v0.1-draft",
            "boot_session_id": "boot-session-x86_64-synthetic-0001",
            "timestamp_utc": "2026-12-31T12:00:00Z",
            "platform_identity_ref": "AOS-HW-REF-001:synthetic-node-01",
            "uefi_secure_boot_state": "ENFORCING",
            "uefi_trust_variables_digest": _sha256_hex(b"pk-kek-db-dbx-oem-ms"),
            "bootloader_chain_status": "VERIFIED",
            "uki_digest_sha256": uki_digest,
            "uki_signer_key_id": "ARKHE-BOOT-SIGNING-KEY",
            "kernel_cmdline_effective": cmdline_effective,
            "kernel_lockdown_mode": "integrity",
            "kernel_module_enforcement_state": "ENFORCED_SIGNED_ONLY",
            "rootfs_integrity_state": "VERIFIED",
            "tpm_hash_bank": "SHA-256",
            "tpm_pcr_profile_ref": "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
            "tpm_event_log_digest_sha256": compute_event_log_digest_sha256(events),
            "attestation_quote_envelope": {
                "challenge_nonce": nonce_hex,
                "ak_id": ak_id,
                "ak_key_role": "ARKHE-ATTESTATION-AK",
                "ak_cert_chain_verified": True,
                "pcr_composite_digest_sha256": composite,
                "quote_signature_hex": sig_hex,
            },
            "anti_rollback_status": "NOT_ENFORCED",
            "boot_integrity_state": "VERIFIED_WITHIN_SCOPE",
        },
    }


def build_synthetic_valid_dns_manifest() -> dict[str, Any]:
    """Constrói fixture válida de DNSValidationManifest (37/37 PASS) para autoteste."""
    sample_sha256_a = "a" * 64
    sample_sha256_b = "b" * 64
    tests = [
        {
            "test_id": test_id,
            "status": "PASS",
            "started_at": "2026-12-30T10:00:00Z",
            "finished_at": "2026-12-30T10:00:10Z",
            "exit_code": 0,
            "reason": None,
            "evidence": [
                {
                    "artifact_id": f"ev-{test_id.lower()}-01",
                    "test_id": test_id,
                    "relative_path": f"evidence/{test_id.lower()}.json",
                    "sha256": sample_sha256_a,
                    "size_bytes": 512,
                    "captured_at_utc": "2026-12-30T10:00:05Z",
                    "command": "drill @127.0.0.53 fqdn_hash:abc12345",
                    "exit_code": 0,
                    "redaction_applied": True,
                }
            ],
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
            "image_sha256": sample_sha256_b,
            "image_signature_status": "VERIFIED",
            "IMAGE_IDENTITY_VERIFIED": True,
            "PACKAGE_PROVENANCE_VERIFIED": True,
            "EVIDENCE_INTEGRITY_VERIFIED": True,
        },
        "evidence_root": "/var/lib/arkhe-dns-validation/",
        "tests": tests,
        "verdict": "VALIDATION_PASS",
    }


def _require_condition(condition: bool, message: str) -> None:
    """Substituto fail-closed para `assert`, seguro sob `python3 -O`."""
    if not condition:
        raise VerificationError(f"FAIL_CLOSED: autoteste falhou — {message}")


def run_self_test(repo_root: Path = REPO_ROOT_DEFAULT) -> dict[str, Any]:
    """Executa bateria completa de autotestes positivos e negativos sem usar `assert`."""
    executed_checks: list[str] = []

    # 1. Boot RIM: conformidade oficial Draft 2020-12 + replay TPM 2.0 SHA-256 + anti-replay de nonce
    boot_rim_validator = load_boot_rim_validator(repo_root)
    bundle = build_synthetic_boot_rim_bundle()
    verify_boot_rim_schema_payload(
        bundle,
        validator=boot_rim_validator,
        source_label="self-test:boot-rim-valid",
    )
    consumed: set[str] = set()
    state_ok = evaluate_boot_rim_state(bundle, consumed_nonces=consumed)
    _require_condition(
        state_ok == "VERIFIED_WITHIN_SCOPE",
        f"esperado VERIFIED_WITHIN_SCOPE para bundle válido, obtido {state_ok}",
    )
    state_replay = evaluate_boot_rim_state(bundle, consumed_nonces=consumed)
    _require_condition(
        state_replay == "REJECTED",
        f"reutilização de nonce deveria retornar REJECTED, obtido {state_replay}",
    )
    executed_checks.append("boot_rim_schema_positive_and_nonce_replay")

    # 2. Boot RIM negativos de schema (rejeitados antes do replay TPM 2.0)
    invalid_boot_rim_schema_cases = [
        ("unknown_root_field", lambda b: b.__setitem__("unexpected_field", True)),
        ("sha1_downgrade", lambda b: b["evidence"].__setitem__("tpm_hash_bank", "SHA-1")),
        (
            "short_nonce",
            lambda b: b["evidence"]["attestation_quote_envelope"].__setitem__(
                "challenge_nonce", "deadbeef"
            ),
        ),
        (
            "wrong_ak_role",
            lambda b: b["evidence"]["attestation_quote_envelope"].__setitem__(
                "ak_key_role", "ARKHE-BOOT-SIGNING-KEY"
            ),
        ),
        (
            "tpm_profile_not_frozen_verified",
            lambda b: b.__setitem__("tpm_profile_status", "NOT_FROZEN"),
        ),
    ]
    for case_name, mutator in invalid_boot_rim_schema_cases:
        mutated = copy.deepcopy(bundle)
        mutator(mutated)
        rejected = False
        try:
            verify_boot_rim_schema_payload(
                mutated,
                validator=boot_rim_validator,
                source_label=f"self-test:{case_name}",
            )
        except VerificationError:
            rejected = True
        _require_condition(
            rejected,
            f"payload Boot RIM inválido no schema {case_name!r} não foi rejeitado antes do replay",
        )

    # 3. Boot RIM negativos de replay/semântica: mutação SHA-256, ordem, Quote, PCR/TPM não congelados, recovery
    tampered_sha = copy.deepcopy(bundle)
    tampered_sha["expected_event_log_entries"][2]["digest_sha256"] = _sha256_hex(b"tampered-uki")
    _require_condition(
        evaluate_boot_rim_state(tampered_sha) == "REJECTED",
        "mutação de SHA-256 no Event Log deveria retornar REJECTED",
    )

    reordered_log = copy.deepcopy(bundle)
    reordered_log["expected_event_log_entries"][1]["sequence_index"] = 9
    _require_condition(
        evaluate_boot_rim_state(reordered_log) == "REJECTED",
        "Event Log fora de ordem deveria retornar REJECTED",
    )

    tampered_sig = copy.deepcopy(bundle)
    tampered_sig["evidence"]["attestation_quote_envelope"]["quote_signature_hex"] = "0" * 64
    _require_condition(
        evaluate_boot_rim_state(tampered_sig) == "REJECTED",
        "assinatura de Quote adulterada deveria retornar REJECTED",
    )

    pcr_not_spec = copy.deepcopy(bundle)
    pcr_not_spec["pcr_profile_status"] = "NOT_SPECIFIED"
    pcr_not_spec["evidence"]["boot_integrity_state"] = "INDETERMINATE"
    _require_condition(
        evaluate_boot_rim_state(pcr_not_spec) == "INDETERMINATE",
        "PCR_PROFILE=NOT_SPECIFIED deveria retornar INDETERMINATE",
    )

    tpm_not_frozen = copy.deepcopy(bundle)
    tpm_not_frozen["tpm_profile_status"] = "NOT_FROZEN"
    tpm_not_frozen["evidence"]["boot_integrity_state"] = "INDETERMINATE"
    _require_condition(
        evaluate_boot_rim_state(tpm_not_frozen) == "INDETERMINATE",
        "TPM_PROFILE=NOT_FROZEN deveria retornar INDETERMINATE",
    )

    recovery_ev = copy.deepcopy(bundle)
    recovery_ev["evidence"]["uki_signer_key_id"] = "ARKHE-RECOVERY-SIGNING-KEY"
    recovery_ev["evidence"]["boot_integrity_state"] = "RECOVERY_BOOTED"
    _require_condition(
        evaluate_boot_rim_state(recovery_ev) == "RECOVERY_BOOTED",
        "modo RECOVERY autenticado deveria retornar RECOVERY_BOOTED",
    )
    executed_checks.append("boot_rim_negative_mutations")

    # 3. DNS Draft 2020-12 positivo e negativo
    dns_validator = load_dns_validator(repo_root)
    valid_dns = build_synthetic_valid_dns_manifest()
    verify_dns_manifest_payload(valid_dns, validator=dns_validator, source_label="self-test:valid")

    invalid_dns_cases = [
        ("unknown_field", lambda d: d.__setitem__("unexpected_field", True)),
        (
            "raw_fqdn",
            lambda d: d["tests"][0].update(
                {"status": "FAIL", "reason": "Falha em corp.example.com"}
            ),
        ),
        (
            "premature_validation_pass",
            lambda d: d["provenance"].__setitem__("IMAGE_IDENTITY_VERIFIED", False),
        ),
    ]
    for case_name, mutator in invalid_dns_cases:
        mutated = copy.deepcopy(valid_dns)
        mutator(mutated)
        rejected = False
        try:
            verify_dns_manifest_payload(
                mutated,
                validator=dns_validator,
                source_label=f"self-test:{case_name}",
            )
        except VerificationError:
            rejected = True
        _require_condition(rejected, f"payload DNS inválido {case_name!r} não foi rejeitado")
    executed_checks.append("dns_draft_2020_12_positive_and_negative")

    # 4. Travas F0 negativo em memória
    missing_lock_errors = validate_contract_locks_text(
        "synthetic-contract.md",
        "IMPLEMENTATION=NOT_AUTHORIZED\n",
        ("IMPLEMENTATION=NOT_AUTHORIZED", "FREEZE=NOT_AUTHORIZED"),
    )
    _require_condition(
        bool(missing_lock_errors),
        "ausência de trava obrigatória deveria produzir erro",
    )
    premature_errors = validate_contract_locks_text(
        "synthetic-contract.md",
        "IMPLEMENTATION=NOT_AUTHORIZED\nFREEZE=AUTHORIZED\n",
        ("IMPLEMENTATION=NOT_AUTHORIZED",),
    )
    _require_condition(
        bool(premature_errors),
        "promoção prematura FREEZE=AUTHORIZED deveria produzir erro",
    )
    executed_checks.append("locks_negative_in_memory")

    return {
        "check": "self_test",
        "status": "PASS",
        "executed": executed_checks,
    }


# ---------------------------------------------------------------------------
# Interface CLI
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verify_arkhe_linux_contracts.py",
        description=(
            "Verificador CLI offline fail-closed para travas F0, Boot RIM (TPM 2.0 SHA-256) "
            "e manifestos DNS Draft 2020-12 do ARKHE-LINUX."
        ),
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Executa autoteste determinístico em memória (casos positivos e negativos).",
    )
    parser.add_argument(
        "--check-locks",
        action="store_true",
        help="Valida travas obrigatórias F0 nos contratos ARKHE-LINUX em disco.",
    )
    parser.add_argument(
        "--verify-dns-manifest",
        metavar="PATH",
        help="Valida um manifesto JSON DNS contra o schema Draft 2020-12 fechado.",
    )
    parser.add_argument(
        "--verify-boot-rim",
        metavar="PATH",
        help="Valida um bundle JSON de Boot RIM (replay TPM 2.0 SHA-256 + Quote/nonce/AK).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT_DEFAULT,
        help="Raiz do repositório contendo docs/contracts/ (padrão: raiz detectada).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="emit_json",
        help="Emite resultado estruturado em JSON determinístico.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    has_action = any(
        (
            args.self_test,
            args.check_locks,
            args.verify_dns_manifest is not None,
            args.verify_boot_rim is not None,
        )
    )
    if not has_action:
        message = (
            "FAIL_CLOSED: informe ao menos uma ação (--self-test, --check-locks, "
            "--verify-dns-manifest <path> ou --verify-boot-rim <path>)."
        )
        if args.emit_json:
            print(json.dumps({"status": "FAIL", "error": message}, sort_keys=True))
        else:
            print(message, file=sys.stderr)
        return 2

    repo_root = args.repo_root.resolve()
    results: list[dict[str, Any]] = []

    try:
        if args.self_test:
            results.append(run_self_test(repo_root))
        if args.check_locks:
            results.append(check_locks(repo_root))
        if args.verify_dns_manifest is not None:
            results.append(
                verify_dns_manifest_file(Path(args.verify_dns_manifest), repo_root=repo_root)
            )
        if args.verify_boot_rim is not None:
            results.append(verify_boot_rim_file(Path(args.verify_boot_rim), repo_root=repo_root))
    except VerificationError as exc:
        if args.emit_json:
            print(
                json.dumps(
                    {"status": "FAIL", "results": results, "error": str(exc)},
                    ensure_ascii=False,
                    sort_keys=True,
                )
            )
        else:
            print(str(exc), file=sys.stderr)
        return 1

    if args.emit_json:
        print(
            json.dumps(
                {"status": "PASS", "results": results},
                ensure_ascii=False,
                sort_keys=True,
            )
        )
    else:
        for item in results:
            print(f"OK [{item['check']}]: {item['status']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
