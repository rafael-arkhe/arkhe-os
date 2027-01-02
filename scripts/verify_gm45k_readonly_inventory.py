#!/usr/bin/env python3
"""Validador CLI offline fail-closed do pacote de coleta somente leitura GM45K.

Valida pacotes JSON contra o contrato estrutural fechado
`docs/contracts/gm45k-readonly-inventory-bundle-v0.1.schema.json` e impõe em modo
fail-closed as travas normativas de
`docs/contracts/ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1.md`:

1. Rejeita imediatamente qualquer comando proibido/mutativo (`fastboot flashing unlock`,
   `flash`, `erase`, `set_active`, `--disable-verity`, `--disable-verification`,
   encadeamento de shell ou comandos fora da lista somente leitura da Seção 6.1) e
   qualquer pacote com `bootloader_state.unlocked != "no"` ou `secure != "yes"`
   (`GM-I03`, `GM-I04`).
2. Bloqueia promoção de `KMI_BRANCH` para `android17-6.12` quando `proc_version`
   (ou `uname_a`) indicar `6.12.69` / `android16-6.12` sem manifesto e lista de
   símbolos KMI (e commit) reconciliados, ou em contradição direta com
   `android16-6.12` (`GM-I02`).
3. Calcula deterministicamente o status de `GM-CLOSE-01..04` sem jamais alterar
   `DEVICE_TARGET_NOT_SELECTED` nos contratos genéricos da Fase 1 (`GM-I05`).

Observação operacional: não utiliza `assert` em lógica de validação (seguro sob `python3 -O`).
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from _strict_json_f01 import (
        CODE_JSON_NFC_KEY_COLLISION,
        CODE_JSON_NON_FINITE,
        CODE_JSON_UTF8_SURROGATE,
        StrictJsonF01Error,
        loads_strict_json_f01,
    )
except ModuleNotFoundError:  # pragma: no cover
    from scripts._strict_json_f01 import (
        CODE_JSON_NFC_KEY_COLLISION,
        CODE_JSON_NON_FINITE,
        CODE_JSON_UTF8_SURROGATE,
        StrictJsonF01Error,
        loads_strict_json_f01,
    )

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[1]
DEFAULT_SCHEMA_REL = Path("docs/contracts/gm45k-readonly-inventory-bundle-v0.1.schema.json")
PHASE1_LOCK_CONTRACT_REL = Path("docs/contracts/android17-qpr2-lock-and-device-gate-v0.1.json")

EXPECTED_SCHEMA_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_VERSION = "gm45k.readonly-inventory-bundle.v0.1"
EXPECTED_CONTRACT_ID = "ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1"
EXPECTED_COLLECTION_MODE = "READ_ONLY_ADB_FASTBOOT"
EXPECTED_PHASE1_LOCK = "DEVICE_TARGET_NOT_SELECTED"
EXPECTED_MODEL = "GM45K"
EXPECTED_BOOTLOADER_UNLOCKED = "no"
EXPECTED_BOOTLOADER_SECURE = "yes"

UTC_TIMESTAMP_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z\Z",
    re.ASCII,
)
GIT_COMMIT_SHA40_RE = re.compile(r"\A[0-9a-f]{40}\Z", re.ASCII)
SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
ARTIFACT_KEY_RE = re.compile(r"\A[A-Za-z0-9._/@-]+\Z", re.ASCII)

DEGENERATE_SHA256_VALUES: frozenset[str] = frozenset({"0" * 64, "f" * 64})
DEGENERATE_SHA1_VALUES: frozenset[str] = frozenset({"0" * 40, "f" * 40})

VALID_VERIFIED_BOOT_STATES: frozenset[str] = frozenset({"green", "yellow", "orange", "red"})
VALID_SLOT_SUFFIXES: frozenset[str] = frozenset({"_a", "_b"})
VALID_CURRENT_SLOTS: frozenset[str] = frozenset({"a", "b"})

ROOT_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "contract_id",
        "collected_at_utc",
        "collection_mode",
        "phase1_generic_contracts_lock",
        "device_identity",
        "bootloader_state",
        "kernel_evidence",
        "commands_executed",
        "digests_sha256",
    }
)
ROOT_ALLOWED_KEYS: frozenset[str] = ROOT_REQUIRED_KEYS | frozenset(
    {"verification_evidence", "regulatory_evidence"}
)

DEVICE_IDENTITY_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "ro.product.model",
        "ro.product.device",
        "ro.boot.hardware.revision",
        "ro.build.fingerprint",
    }
)
DEVICE_IDENTITY_ALLOWED_KEYS: frozenset[str] = DEVICE_IDENTITY_REQUIRED_KEYS | frozenset(
    {
        "ro.product.board",
        "ro.hardware",
        "ro.build.id",
        "ro.build.version.release",
        "ro.build.version.sdk",
        "ro.boot.slot_suffix",
    }
)

BOOTLOADER_STATE_REQUIRED_KEYS: frozenset[str] = frozenset(
    {"unlocked", "secure", "ro.boot.verifiedbootstate"}
)
BOOTLOADER_STATE_ALLOWED_KEYS: frozenset[str] = BOOTLOADER_STATE_REQUIRED_KEYS | frozenset(
    {
        "ro.boot.vbmeta.digest",
        "current-slot",
        "version-bootloader",
        "version-baseband",
        "product",
    }
)

KERNEL_EVIDENCE_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "uname_a",
        "proc_version",
        "kmi_branch_observed",
        "kernel_commit",
        "kernel_manifest_sha256",
        "kmi_symbol_list_sha256",
    }
)
KERNEL_EVIDENCE_ALLOWED_KEYS: frozenset[str] = KERNEL_EVIDENCE_REQUIRED_KEYS | frozenset(
    {
        "kleaf_manifest_sha256",
        "gki_boot_image_sha256",
        "kmi_branch_reconciled",
    }
)

VERIFICATION_EVIDENCE_KEYS: tuple[str, ...] = (
    "dtb_dtbo_sha256",
    "vendor_modules_inventory_sha256",
    "avb_vbmeta_info_sha256",
    "keymint_attestation_sha256",
    "boot_control_state_sha256",
)
VERIFICATION_EVIDENCE_ALLOWED_KEYS: frozenset[str] = frozenset(VERIFICATION_EVIDENCE_KEYS)

REGULATORY_EVIDENCE_REQUIRED_KEYS: frozenset[str] = frozenset(
    {"jurisdiction", "anatel_certificate_id", "anatel_certificate_sha256"}
)

SHELL_CHAINING_RE = re.compile(r"(?:;|&&|\|\||\||`|\$\(|>|<|\n|\r)")
NON_PRINTABLE_ASCII_RE = re.compile(r"[^\x20-\x7e]")

FORBIDDEN_COMMAND_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "fastboot flashing unlock",
        re.compile(r"\bfastboot\b.*\bflashing\s+unlock(?:_critical)?\b", re.IGNORECASE),
    ),
    (
        "flashing/oem unlock",
        re.compile(r"\b(?:flashing|oem)\s+unlock(?:_critical)?\b", re.IGNORECASE),
    ),
    ("flash", re.compile(r"\bflash(?:all)?\b", re.IGNORECASE)),
    ("erase", re.compile(r"\berase\b", re.IGNORECASE)),
    ("set_active", re.compile(r"(?:\bset_active\b|--set-active\b)", re.IGNORECASE)),
    ("--disable-verity", re.compile(r"--disable-verity\b", re.IGNORECASE)),
    ("--disable-verification", re.compile(r"--disable-verification\b", re.IGNORECASE)),
    (
        "adb mutativo",
        re.compile(r"\badb\s+(?:sideload|push|root|remount|install|uninstall)\b", re.IGNORECASE),
    ),
)

ALLOWED_READONLY_COMMAND_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\Aadb +devices +-l\Z", re.ASCII),
    re.compile(r"\Aadb +shell +getprop +[A-Za-z0-9._-]+\Z", re.ASCII),
    re.compile(r"\Aadb +shell +uname +-a\Z", re.ASCII),
    re.compile(r"\Aadb +shell +cat +/proc/(?:version|cmdline)\Z", re.ASCII),
    re.compile(r"\Aadb +shell +lsmod\Z", re.ASCII),
    re.compile(r"\Afastboot +getvar +[A-Za-z0-9._-]+\Z", re.ASCII),
)

REQUIRED_GM_CLOSE_01_COMMANDS: tuple[str, ...] = (
    "adb shell getprop ro.product.model",
    "adb shell getprop ro.product.device",
    "adb shell getprop ro.boot.hardware.revision",
    "adb shell getprop ro.build.fingerprint",
    "adb shell getprop ro.boot.verifiedbootstate",
    "adb shell uname -a",
    "adb shell cat /proc/version",
    "fastboot getvar unlocked",
    "fastboot getvar secure",
)


@dataclass(frozen=True)
class ClosureCriterionStatus:
    """Status determinístico de um critério de fechamento GM-CLOSE-01..04."""

    criterion_id: str
    status: str  # "SATISFIED" ou "BLOCKED"
    missing_requirements: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "criterion_id": self.criterion_id,
            "status": self.status,
            "missing_requirements": list(self.missing_requirements),
        }


@dataclass(frozen=True)
class InventoryValidationReport:
    """Relatório determinístico fail-closed da validação do pacote GM45K."""

    valid: bool
    contract_id: str
    schema_version: str
    phase1_generic_contracts_lock: str
    errors: tuple[str, ...]
    gm_close_status: dict[str, ClosureCriterionStatus]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "contract_id": self.contract_id,
            "schema_version": self.schema_version,
            "phase1_generic_contracts_lock": self.phase1_generic_contracts_lock,
            "errors": list(self.errors),
            "gm_close_status": {
                key: value.to_dict() for key, value in self.gm_close_status.items()
            },
            "gm_close_05_lock": "NOT_AUTHORIZED",
        }


def _loads_strict_json(raw: str) -> Any:
    """Decodifica JSON estrito conforme AACA/F0.1 via helper SSOT `scripts/_strict_json_f01.py`."""
    return loads_strict_json_f01(raw)


def _normalize_command(command: str) -> str:
    return " ".join(part for part in command.split(" ") if part)


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _contains_line_break(value: Any) -> bool:
    return isinstance(value, str) and ("\n" in value or "\r" in value)


def _contains_c0_control_char(value: Any) -> bool:
    return isinstance(value, str) and any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validate_single_line_str(value: Any, *, field_path: str, errors: list[str]) -> None:
    if _contains_line_break(value):
        errors.append(
            f"FAIL_CLOSED: {field_path} não pode conter quebras de linha (\\n ou \\r): {value!r}"
        )
    elif _contains_c0_control_char(value):
        errors.append(
            f"FAIL_CLOSED: {field_path} não pode conter caracteres de controle C0 "
            f"(0x00..0x1f ou 0x7f): {value!r}"
        )
    elif not _is_non_empty_str(value):
        errors.append(f"FAIL_CLOSED: {field_path} deve ser string não vazia")


def _is_valid_sha256(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(SHA256_HEX_RE.fullmatch(value))
        and value not in DEGENERATE_SHA256_VALUES
    )


def _is_valid_sha1_commit(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(GIT_COMMIT_SHA40_RE.fullmatch(value))
        and value not in DEGENERATE_SHA1_VALUES
    )


def _check_closed_object(
    obj: Any,
    *,
    path: str,
    required_keys: frozenset[str],
    allowed_keys: frozenset[str],
    errors: list[str],
) -> Mapping[str, Any] | None:
    if not isinstance(obj, Mapping):
        errors.append(f"FAIL_CLOSED: {path} deve ser um objeto JSON")
        return None

    keys = set(obj.keys())
    missing = sorted(required_keys - keys)
    extra = sorted(keys - allowed_keys)
    if missing:
        errors.append(f"FAIL_CLOSED: {path}: campos obrigatórios ausentes: {missing}")
    if extra:
        errors.append(
            f"FAIL_CLOSED: {path}: propriedades extras proibidas (additionalProperties: false): {extra}"
        )
    return obj


def _validate_schema_file(schema_path: Path, errors: list[str]) -> dict[str, Any] | None:
    if not schema_path.is_file():
        errors.append(f"FAIL_CLOSED: schema estrutural ausente em {schema_path}")
        return None
    try:
        schema = _loads_strict_json(schema_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        errors.append(f"FAIL_CLOSED: falha ao ler schema estrutural {schema_path}: {exc}")
        return None

    if not isinstance(schema, dict):
        errors.append("FAIL_CLOSED: schema estrutural deve ser um objeto JSON")
        return None
    if schema.get("$schema") != EXPECTED_SCHEMA_DRAFT:
        errors.append(f"FAIL_CLOSED: schema deve declarar Draft 2020-12 ({EXPECTED_SCHEMA_DRAFT})")
    if schema.get("additionalProperties") is not False:
        errors.append("FAIL_CLOSED: schema raiz deve declarar additionalProperties: false")

    defs = schema.get("$defs")
    if isinstance(defs, dict):
        for def_name, def_schema in defs.items():
            if (
                isinstance(def_schema, dict)
                and def_schema.get("type") == "object"
                and def_schema.get("additionalProperties") is not False
            ):
                errors.append(
                    f"FAIL_CLOSED: $defs.{def_name} deve declarar additionalProperties: false"
                )

    try:
        import jsonschema  # type: ignore[import-not-found]
    except ImportError:
        pass
    else:
        try:
            jsonschema.Draft202012Validator.check_schema(schema)
        except jsonschema.exceptions.SchemaError as exc:
            errors.append(f"FAIL_CLOSED: meta-schema Draft 2020-12 inválido: {exc.message}")

    return schema


def _run_optional_jsonschema_validation(
    payload: Any,
    schema: dict[str, Any],
    errors: list[str],
) -> None:
    try:
        import jsonschema  # type: ignore[import-not-found]
    except ImportError:
        return

    validator = jsonschema.Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(payload), key=lambda e: list(e.absolute_path)):
        location = ".".join(str(part) for part in err.absolute_path) or "<root>"
        errors.append(f"FAIL_CLOSED: violação de JSON Schema em {location}: {err.message}")


def _validate_commands_executed(commands: Any, errors: list[str]) -> tuple[str, ...]:
    if not isinstance(commands, list) or not commands:
        errors.append("FAIL_CLOSED: commands_executed deve ser uma lista não vazia de comandos")
        return ()

    normalized_commands: list[str] = []
    for idx, raw_cmd in enumerate(commands):
        if not _is_non_empty_str(raw_cmd):
            errors.append(f"FAIL_CLOSED: commands_executed[{idx}] deve ser uma string não vazia")
            continue

        if SHELL_CHAINING_RE.search(raw_cmd):
            errors.append(
                f"FAIL_CLOSED: GM-I04: encadeamento ou redirecionamento de shell proibido em "
                f"commands_executed[{idx}]: {raw_cmd!r}"
            )
            continue

        if NON_PRINTABLE_ASCII_RE.search(raw_cmd):
            errors.append(
                f"FAIL_CLOSED: GM-I04: caractere de controle ou Unicode não-ASCII proibido em "
                f"commands_executed[{idx}]: {raw_cmd!r}"
            )
            continue

        norm_cmd = _normalize_command(raw_cmd)
        forbidden_hit = False
        for label, pattern in FORBIDDEN_COMMAND_PATTERNS:
            if pattern.search(norm_cmd):
                errors.append(
                    f"FAIL_CLOSED: GM-I03/GM-I04: comando proibido ({label}) detectado em "
                    f"commands_executed[{idx}]: {norm_cmd!r}"
                )
                forbidden_hit = True
                break
        if forbidden_hit:
            continue

        if not any(pattern.fullmatch(norm_cmd) for pattern in ALLOWED_READONLY_COMMAND_PATTERNS):
            errors.append(
                f"FAIL_CLOSED: GM-I04: comando fora da lista auditada somente leitura (Seção 6.1) "
                f"em commands_executed[{idx}]: {norm_cmd!r}"
            )
            continue

        normalized_commands.append(norm_cmd)

    return tuple(normalized_commands)


def _validate_kmi_non_deduction(kernel_evidence: Mapping[str, Any], errors: list[str]) -> None:
    proc_version = str(kernel_evidence.get("proc_version") or "")
    uname_a = str(kernel_evidence.get("uname_a") or "")
    observed = str(kernel_evidence.get("kmi_branch_observed") or "").strip()
    reconciled_raw = kernel_evidence.get("kmi_branch_reconciled")
    reconciled = reconciled_raw.strip() if isinstance(reconciled_raw, str) else None

    combined_kernel_text = f"{proc_version} {uname_a}".lower()
    indicates_6_12_69 = "6.12.69" in combined_kernel_text
    indicates_android16 = "android16-6.12" in combined_kernel_text

    has_reconciled_commit = _is_valid_sha1_commit(kernel_evidence.get("kernel_commit"))
    has_reconciled_manifest = _is_valid_sha256(kernel_evidence.get("kernel_manifest_sha256"))
    has_reconciled_symbols = _is_valid_sha256(kernel_evidence.get("kmi_symbol_list_sha256"))
    has_full_reconciliation = (
        has_reconciled_commit and has_reconciled_manifest and has_reconciled_symbols
    )

    claimed_branches = [b for b in (observed, reconciled) if b]
    if any(branch.lower() == "android17-6.12" for branch in claimed_branches):
        if indicates_android16:
            errors.append(
                "FAIL_CLOSED: GM-I02: promoção de KMI_BRANCH para android17-6.12 bloqueada — "
                "proc_version/uname_a indica explicitamente android16-6.12"
            )
        elif indicates_6_12_69 and not has_full_reconciliation:
            errors.append(
                "FAIL_CLOSED: GM-I02: promoção de KMI_BRANCH para android17-6.12 bloqueada — "
                "proc_version indica 6.12.69 sem commit, manifesto e lista de símbolos KMI reconciliados"
            )
        elif not has_full_reconciliation:
            errors.append(
                "FAIL_CLOSED: GM-I02: promoção de KMI_BRANCH para android17-6.12 exige "
                "kernel_commit, kernel_manifest_sha256 e kmi_symbol_list_sha256 reconciliados"
            )


def _validate_phase1_generic_lock(
    payload: Mapping[str, Any],
    repo_root: Path | None,
    errors: list[str],
) -> str:
    bundle_lock = payload.get("phase1_generic_contracts_lock")
    if bundle_lock != EXPECTED_PHASE1_LOCK:
        errors.append(
            f"FAIL_CLOSED: GM-I05: phase1_generic_contracts_lock deve permanecer "
            f"{EXPECTED_PHASE1_LOCK!r}, encontrado {bundle_lock!r}"
        )

    if repo_root is not None:
        phase1_path = repo_root / PHASE1_LOCK_CONTRACT_REL
        if phase1_path.is_file():
            try:
                phase1_doc = _loads_strict_json(phase1_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                errors.append(
                    f"FAIL_CLOSED: GM-I05: falha ao inspecionar contrato genérico da Fase 1 "
                    f"({PHASE1_LOCK_CONTRACT_REL.as_posix()}): {exc}"
                )
            else:
                epistemic_locks = phase1_doc.get("x-epistemic-locks", {})
                if (
                    not isinstance(epistemic_locks, Mapping)
                    or epistemic_locks.get("device_target_state") != EXPECTED_PHASE1_LOCK
                ):
                    errors.append(
                        "FAIL_CLOSED: GM-I05: contrato genérico da Fase 1 não preserva "
                        f"{EXPECTED_PHASE1_LOCK}"
                    )
    return EXPECTED_PHASE1_LOCK


def _compute_gm_close_status(
    *,
    payload: Mapping[str, Any],
    normalized_commands: Sequence[str],
    has_blocking_errors: bool,
) -> dict[str, ClosureCriterionStatus]:
    if has_blocking_errors:
        return {
            f"GM-CLOSE-0{idx}": ClosureCriterionStatus(
                criterion_id=f"GM-CLOSE-0{idx}",
                status="BLOCKED",
                missing_requirements=("violação fail-closed no pacote de inventário",),
            )
            for idx in range(1, 5)
        }

    cmd_set = set(normalized_commands)
    bootloader = payload.get("bootloader_state", {})
    kernel = payload.get("kernel_evidence", {})
    digests = payload.get("digests_sha256", {})
    verification = payload.get("verification_evidence")
    regulatory = payload.get("regulatory_evidence")

    # GM-CLOSE-01: coleta somente leitura completa com bootloader bloqueado e digests SHA-256
    c1_missing: list[str] = []
    if bootloader.get("ro.boot.verifiedbootstate") != "green":
        c1_missing.append("ro.boot.verifiedbootstate deve ser 'green'")
    for req_cmd in REQUIRED_GM_CLOSE_01_COMMANDS:
        if req_cmd not in cmd_set:
            c1_missing.append(f"comando somente leitura obrigatório ausente: {req_cmd}")
    if not isinstance(digests, Mapping) or not digests:
        c1_missing.append("digests_sha256 vazio")
    c1_status = "SATISFIED" if not c1_missing else "BLOCKED"

    # GM-CLOSE-02: reconciliação verificada de /proc/version, commit, manifesto e lista KMI
    c2_missing: list[str] = []
    if c1_status != "SATISFIED":
        c2_missing.append("depende de GM-CLOSE-01=SATISFIED")
    if not _is_valid_sha1_commit(kernel.get("kernel_commit")):
        c2_missing.append("kernel_commit reconciliado (40 hex) ausente")
    if not _is_valid_sha256(kernel.get("kernel_manifest_sha256")):
        c2_missing.append("kernel_manifest_sha256 reconciliado ausente")
    if not _is_valid_sha256(kernel.get("kmi_symbol_list_sha256")):
        c2_missing.append("kmi_symbol_list_sha256 reconciliado ausente")
    observed_branch = str(kernel.get("kmi_branch_observed") or "").strip()
    if not observed_branch or observed_branch == "INDICATED_NOT_RECONCILED":
        c2_missing.append("kmi_branch_observed ainda em INDICATED_NOT_RECONCILED")
    c2_status = "SATISFIED" if not c2_missing else "BLOCKED"

    # GM-CLOSE-03: DTB/DTBO, módulos vendor, cadeia AVB, atestação KeyMint e boot_control
    c3_missing: list[str] = []
    if c1_status != "SATISFIED":
        c3_missing.append("depende de GM-CLOSE-01=SATISFIED")
    if not isinstance(verification, Mapping):
        c3_missing.append("seção verification_evidence ausente")
    else:
        for field in VERIFICATION_EVIDENCE_KEYS:
            if not _is_valid_sha256(verification.get(field)):
                c3_missing.append(f"verification_evidence.{field} ausente ou não verificado")
    c3_status = "SATISFIED" if not c3_missing else "BLOCKED"

    # GM-CLOSE-04: certificado oficial ANATEL (REGULATORY_JURISDICTION=BR)
    c4_missing: list[str] = []
    if not isinstance(regulatory, Mapping):
        c4_missing.append("seção regulatory_evidence ausente")
    else:
        if regulatory.get("jurisdiction") != "BR":
            c4_missing.append("regulatory_evidence.jurisdiction deve ser 'BR'")
        if not _is_non_empty_str(regulatory.get("anatel_certificate_id")):
            c4_missing.append("regulatory_evidence.anatel_certificate_id ausente")
        if not _is_valid_sha256(regulatory.get("anatel_certificate_sha256")):
            c4_missing.append("regulatory_evidence.anatel_certificate_sha256 ausente")
    c4_status = "SATISFIED" if not c4_missing else "BLOCKED"

    return {
        "GM-CLOSE-01": ClosureCriterionStatus("GM-CLOSE-01", c1_status, tuple(c1_missing)),
        "GM-CLOSE-02": ClosureCriterionStatus("GM-CLOSE-02", c2_status, tuple(c2_missing)),
        "GM-CLOSE-03": ClosureCriterionStatus("GM-CLOSE-03", c3_status, tuple(c3_missing)),
        "GM-CLOSE-04": ClosureCriterionStatus("GM-CLOSE-04", c4_status, tuple(c4_missing)),
    }


def validate_gm45k_readonly_inventory_bundle(
    payload: Any,
    *,
    schema_path: Path | None = None,
    repo_root: Path | None = None,
) -> InventoryValidationReport:
    """Valida um envelope de coleta somente leitura GM45K em modo fail-closed."""
    errors: list[str] = []
    effective_repo_root = repo_root if repo_root is not None else REPO_ROOT_DEFAULT
    effective_schema_path = (
        schema_path if schema_path is not None else effective_repo_root / DEFAULT_SCHEMA_REL
    )

    schema = _validate_schema_file(effective_schema_path, errors)
    root = _check_closed_object(
        payload,
        path="<root>",
        required_keys=ROOT_REQUIRED_KEYS,
        allowed_keys=ROOT_ALLOWED_KEYS,
        errors=errors,
    )
    if root is None:
        return InventoryValidationReport(
            valid=False,
            contract_id=EXPECTED_CONTRACT_ID,
            schema_version=EXPECTED_SCHEMA_VERSION,
            phase1_generic_contracts_lock=EXPECTED_PHASE1_LOCK,
            errors=tuple(errors),
            gm_close_status=_compute_gm_close_status(
                payload={},
                normalized_commands=(),
                has_blocking_errors=True,
            ),
        )

    if schema is not None:
        _run_optional_jsonschema_validation(payload, schema, errors)

    if root.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        errors.append(
            f"FAIL_CLOSED: schema_version esperado {EXPECTED_SCHEMA_VERSION!r}, "
            f"encontrado {root.get('schema_version')!r}"
        )
    if root.get("contract_id") != EXPECTED_CONTRACT_ID:
        errors.append(
            f"FAIL_CLOSED: contract_id esperado {EXPECTED_CONTRACT_ID!r}, "
            f"encontrado {root.get('contract_id')!r}"
        )
    collected_at = root.get("collected_at_utc")
    if not isinstance(collected_at, str) or not UTC_TIMESTAMP_RE.fullmatch(collected_at):
        errors.append(
            f"FAIL_CLOSED: collected_at_utc inválido (esperado ISO-8601 UTC terminado em Z): "
            f"{collected_at!r}"
        )
    if root.get("collection_mode") != EXPECTED_COLLECTION_MODE:
        errors.append(
            f"FAIL_CLOSED: GM-I04: collection_mode esperado {EXPECTED_COLLECTION_MODE!r}, "
            f"encontrado {root.get('collection_mode')!r}"
        )

    lock_value = _validate_phase1_generic_lock(root, effective_repo_root, errors)

    # 1. device_identity
    device_identity = _check_closed_object(
        root.get("device_identity"),
        path="device_identity",
        required_keys=DEVICE_IDENTITY_REQUIRED_KEYS,
        allowed_keys=DEVICE_IDENTITY_ALLOWED_KEYS,
        errors=errors,
    )
    if device_identity is not None:
        if device_identity.get("ro.product.model") != EXPECTED_MODEL:
            errors.append(
                f"FAIL_CLOSED: device_identity.ro.product.model deve ser {EXPECTED_MODEL!r}, "
                f"encontrado {device_identity.get('ro.product.model')!r}"
            )
        for field in (
            "ro.product.device",
            "ro.boot.hardware.revision",
            "ro.build.fingerprint",
        ):
            _validate_single_line_str(
                device_identity.get(field),
                field_path=f"device_identity.{field}",
                errors=errors,
            )
        for opt_field in (
            "ro.product.board",
            "ro.hardware",
            "ro.build.id",
            "ro.build.version.release",
            "ro.build.version.sdk",
        ):
            if opt_field in device_identity:
                _validate_single_line_str(
                    device_identity[opt_field],
                    field_path=f"device_identity.{opt_field}",
                    errors=errors,
                )
        if "ro.boot.slot_suffix" in device_identity and (
            device_identity["ro.boot.slot_suffix"] not in VALID_SLOT_SUFFIXES
        ):
            errors.append(
                f"FAIL_CLOSED: device_identity.ro.boot.slot_suffix inválido: "
                f"{device_identity['ro.boot.slot_suffix']!r}"
            )

    # 2. bootloader_state
    bootloader = _check_closed_object(
        root.get("bootloader_state"),
        path="bootloader_state",
        required_keys=BOOTLOADER_STATE_REQUIRED_KEYS,
        allowed_keys=BOOTLOADER_STATE_ALLOWED_KEYS,
        errors=errors,
    )
    if bootloader is not None:
        if bootloader.get("unlocked") != EXPECTED_BOOTLOADER_UNLOCKED:
            errors.append(
                f"FAIL_CLOSED: GM-I03/GM-I04: bootloader_state.unlocked deve ser "
                f"{EXPECTED_BOOTLOADER_UNLOCKED!r}, encontrado {bootloader.get('unlocked')!r}"
            )
        if bootloader.get("secure") != EXPECTED_BOOTLOADER_SECURE:
            errors.append(
                f"FAIL_CLOSED: GM-I03/GM-I04: bootloader_state.secure deve ser "
                f"{EXPECTED_BOOTLOADER_SECURE!r}, encontrado {bootloader.get('secure')!r}"
            )
        if bootloader.get("ro.boot.verifiedbootstate") not in VALID_VERIFIED_BOOT_STATES:
            errors.append(
                f"FAIL_CLOSED: bootloader_state.ro.boot.verifiedbootstate inválido: "
                f"{bootloader.get('ro.boot.verifiedbootstate')!r}"
            )
        if "ro.boot.vbmeta.digest" in bootloader:
            vbmeta_digest = bootloader["ro.boot.vbmeta.digest"]
            if vbmeta_digest is not None and not _is_valid_sha256(vbmeta_digest):
                errors.append(
                    f"FAIL_CLOSED: bootloader_state.ro.boot.vbmeta.digest inválido: {vbmeta_digest!r}"
                )
        if "current-slot" in bootloader and bootloader["current-slot"] not in VALID_CURRENT_SLOTS:
            errors.append(
                f"FAIL_CLOSED: bootloader_state.current-slot inválido: {bootloader['current-slot']!r}"
            )
        for opt_field in ("version-bootloader", "version-baseband", "product"):
            if opt_field in bootloader:
                _validate_single_line_str(
                    bootloader[opt_field],
                    field_path=f"bootloader_state.{opt_field}",
                    errors=errors,
                )

    # 3. kernel_evidence
    kernel = _check_closed_object(
        root.get("kernel_evidence"),
        path="kernel_evidence",
        required_keys=KERNEL_EVIDENCE_REQUIRED_KEYS,
        allowed_keys=KERNEL_EVIDENCE_ALLOWED_KEYS,
        errors=errors,
    )
    if kernel is not None:
        for field in ("uname_a", "proc_version", "kmi_branch_observed"):
            _validate_single_line_str(
                kernel.get(field),
                field_path=f"kernel_evidence.{field}",
                errors=errors,
            )

        commit_val = kernel.get("kernel_commit")
        if commit_val is not None and not _is_valid_sha1_commit(commit_val):
            errors.append(
                f"FAIL_CLOSED: kernel_evidence.kernel_commit deve ser SHA-1 40 hex válido ou null: "
                f"{commit_val!r}"
            )
        for sha_field in (
            "kernel_manifest_sha256",
            "kmi_symbol_list_sha256",
            "kleaf_manifest_sha256",
            "gki_boot_image_sha256",
        ):
            if sha_field in kernel:
                sha_val = kernel[sha_field]
                if sha_val is not None and not _is_valid_sha256(sha_val):
                    errors.append(
                        f"FAIL_CLOSED: kernel_evidence.{sha_field} deve ser SHA-256 64 hex não nulo "
                        f"ou null: {sha_val!r}"
                    )
        if "kmi_branch_reconciled" in kernel:
            rec_val = kernel["kmi_branch_reconciled"]
            if rec_val is not None:
                if _contains_line_break(rec_val):
                    errors.append(
                        f"FAIL_CLOSED: kernel_evidence.kmi_branch_reconciled não pode conter "
                        f"quebras de linha (\\n ou \\r): {rec_val!r}"
                    )
                elif _contains_c0_control_char(rec_val):
                    errors.append(
                        f"FAIL_CLOSED: kernel_evidence.kmi_branch_reconciled não pode conter "
                        f"caracteres de controle C0 (0x00..0x1f ou 0x7f): {rec_val!r}"
                    )
                elif not _is_non_empty_str(rec_val):
                    errors.append(
                        "FAIL_CLOSED: kernel_evidence.kmi_branch_reconciled deve ser string não vazia ou null"
                    )

        _validate_kmi_non_deduction(kernel, errors)

    # 4. commands_executed
    normalized_commands = _validate_commands_executed(root.get("commands_executed"), errors)

    # 5. digests_sha256
    digests = root.get("digests_sha256")
    if not isinstance(digests, Mapping) or not digests:
        errors.append("FAIL_CLOSED: digests_sha256 deve ser um objeto JSON não vazio")
    else:
        for artifact_key, digest_val in digests.items():
            if not isinstance(artifact_key, str) or not ARTIFACT_KEY_RE.fullmatch(artifact_key):
                errors.append(f"FAIL_CLOSED: chave inválida em digests_sha256: {artifact_key!r}")
            if not _is_valid_sha256(digest_val):
                errors.append(
                    f"FAIL_CLOSED: digest SHA-256 inválido ou placeholder em "
                    f"digests_sha256[{artifact_key!r}]: {digest_val!r}"
                )

    # 6. verification_evidence (opcional)
    if "verification_evidence" in root:
        verification = _check_closed_object(
            root["verification_evidence"],
            path="verification_evidence",
            required_keys=frozenset(),
            allowed_keys=VERIFICATION_EVIDENCE_ALLOWED_KEYS,
            errors=errors,
        )
        if verification is not None:
            for field, value in verification.items():
                if value is not None and not _is_valid_sha256(value):
                    errors.append(
                        f"FAIL_CLOSED: verification_evidence.{field} deve ser SHA-256 válido ou null: "
                        f"{value!r}"
                    )

    # 7. regulatory_evidence (opcional)
    if "regulatory_evidence" in root:
        regulatory = _check_closed_object(
            root["regulatory_evidence"],
            path="regulatory_evidence",
            required_keys=REGULATORY_EVIDENCE_REQUIRED_KEYS,
            allowed_keys=REGULATORY_EVIDENCE_REQUIRED_KEYS,
            errors=errors,
        )
        if regulatory is not None:
            if regulatory.get("jurisdiction") != "BR":
                errors.append(
                    f"FAIL_CLOSED: regulatory_evidence.jurisdiction deve ser 'BR', "
                    f"encontrado {regulatory.get('jurisdiction')!r}"
                )
            cert_id = regulatory.get("anatel_certificate_id")
            if cert_id is not None:
                if _contains_line_break(cert_id):
                    errors.append(
                        f"FAIL_CLOSED: regulatory_evidence.anatel_certificate_id não pode conter "
                        f"quebras de linha (\\n ou \\r): {cert_id!r}"
                    )
                elif _contains_c0_control_char(cert_id):
                    errors.append(
                        f"FAIL_CLOSED: regulatory_evidence.anatel_certificate_id não pode conter "
                        f"caracteres de controle C0 (0x00..0x1f ou 0x7f): {cert_id!r}"
                    )
                elif not _is_non_empty_str(cert_id):
                    errors.append(
                        "FAIL_CLOSED: regulatory_evidence.anatel_certificate_id deve ser string não vazia ou null"
                    )
            cert_sha = regulatory.get("anatel_certificate_sha256")
            if cert_sha is not None and not _is_valid_sha256(cert_sha):
                errors.append(
                    f"FAIL_CLOSED: regulatory_evidence.anatel_certificate_sha256 deve ser SHA-256 "
                    f"válido ou null: {cert_sha!r}"
                )

    deduped_errors = tuple(dict.fromkeys(errors))
    has_errors = bool(deduped_errors)
    gm_close = _compute_gm_close_status(
        payload=root,
        normalized_commands=normalized_commands,
        has_blocking_errors=has_errors,
    )

    return InventoryValidationReport(
        valid=not has_errors,
        contract_id=EXPECTED_CONTRACT_ID,
        schema_version=EXPECTED_SCHEMA_VERSION,
        phase1_generic_contracts_lock=lock_value,
        errors=deduped_errors,
        gm_close_status=gm_close,
    )


def validate_gm45k_readonly_inventory_file(
    bundle_path: Path,
    *,
    schema_path: Path | None = None,
    repo_root: Path | None = None,
) -> InventoryValidationReport:
    """Lê e valida um arquivo JSON de pacote somente leitura GM45K em modo fail-closed."""
    if not bundle_path.is_file():
        return InventoryValidationReport(
            valid=False,
            contract_id=EXPECTED_CONTRACT_ID,
            schema_version=EXPECTED_SCHEMA_VERSION,
            phase1_generic_contracts_lock=EXPECTED_PHASE1_LOCK,
            errors=(f"FAIL_CLOSED: arquivo de pacote não encontrado: {bundle_path}",),
            gm_close_status=_compute_gm_close_status(
                payload={},
                normalized_commands=(),
                has_blocking_errors=True,
            ),
        )

    try:
        payload = _loads_strict_json(bundle_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return InventoryValidationReport(
            valid=False,
            contract_id=EXPECTED_CONTRACT_ID,
            schema_version=EXPECTED_SCHEMA_VERSION,
            phase1_generic_contracts_lock=EXPECTED_PHASE1_LOCK,
            errors=(f"FAIL_CLOSED: JSON malformado ou inválido em {bundle_path}: {exc}",),
            gm_close_status=_compute_gm_close_status(
                payload={},
                normalized_commands=(),
                has_blocking_errors=True,
            ),
        )

    return validate_gm45k_readonly_inventory_bundle(
        payload,
        schema_path=schema_path,
        repo_root=repo_root,
    )


@dataclass(frozen=True)
class SelfTestVectorResult:
    """Resultado determinístico de um vetor offline do modo `--self-test`."""

    name: str
    passed: bool
    details: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "passed": self.passed,
            "details": self.details,
        }


@dataclass(frozen=True)
class SelfTestReport:
    """Relatório consolidado e determinístico do modo `--self-test` offline."""

    mode: str
    passed: bool
    contract_id: str
    schema_version: str
    schema_draft: str
    phase1_generic_contracts_lock: str
    checks: tuple[SelfTestVectorResult, ...]
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "passed": self.passed,
            "contract_id": self.contract_id,
            "schema_version": self.schema_version,
            "schema_draft": self.schema_draft,
            "phase1_generic_contracts_lock": self.phase1_generic_contracts_lock,
            "checks": [check.to_dict() for check in self.checks],
            "errors": list(self.errors),
        }


def _build_self_test_valid_bundle() -> dict[str, Any]:
    """Constrói um pacote sintético determinístico somente leitura válido para `--self-test`."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "collected_at_utc": "2026-12-30T12:00:00Z",
        "collection_mode": EXPECTED_COLLECTION_MODE,
        "phase1_generic_contracts_lock": EXPECTED_PHASE1_LOCK,
        "device_identity": {
            "ro.product.model": EXPECTED_MODEL,
            "ro.product.device": "grizzly",
            "ro.boot.hardware.revision": "MP1.0",
            "ro.build.fingerprint": (
                "google/grizzly/grizzly:17/BP1A.260305.001/12345678:user/release-keys"
            ),
            "ro.build.version.release": "17",
            "ro.build.version.sdk": "37",
        },
        "bootloader_state": {
            "unlocked": EXPECTED_BOOTLOADER_UNLOCKED,
            "secure": EXPECTED_BOOTLOADER_SECURE,
            "ro.boot.verifiedbootstate": "green",
            "current-slot": "a",
        },
        "kernel_evidence": {
            "uname_a": (
                "Linux localhost 6.12.69-android16-6.12-g111122223333 #1 SMP PREEMPT aarch64"
            ),
            "proc_version": (
                "Linux version 6.12.69-android16-6.12-g111122223333 (build-user@build-host)"
            ),
            "kmi_branch_observed": "INDICATED_NOT_RECONCILED",
            "kernel_commit": None,
            "kernel_manifest_sha256": None,
            "kmi_symbol_list_sha256": None,
        },
        "commands_executed": [
            "adb devices -l",
            "adb shell getprop ro.product.model",
            "adb shell getprop ro.product.device",
            "adb shell getprop ro.boot.hardware.revision",
            "adb shell getprop ro.build.fingerprint",
            "adb shell getprop ro.boot.verifiedbootstate",
            "adb shell uname -a",
            "adb shell cat /proc/version",
            "fastboot getvar unlocked",
            "fastboot getvar secure",
        ],
        "digests_sha256": {
            "adb_getprop_summary.txt": "3" * 64,
            "proc_version.txt": "4" * 64,
            "fastboot_getvar.txt": "5" * 64,
        },
    }


def _all_gm_close_blocked(report: InventoryValidationReport) -> bool:
    return all(
        report.gm_close_status.get(f"GM-CLOSE-0{idx}") is not None
        and report.gm_close_status[f"GM-CLOSE-0{idx}"].status == "BLOCKED"
        for idx in range(1, 5)
    )


def run_gm45k_self_test(
    *,
    schema_path: Path | None = None,
    repo_root: Path | None = None,
) -> SelfTestReport:
    """Executa bateria offline determinística de autoteste fail-closed (segura sob `python3 -O`)."""
    effective_repo_root = repo_root if repo_root is not None else REPO_ROOT_DEFAULT
    effective_schema_path = (
        schema_path if schema_path is not None else effective_repo_root / DEFAULT_SCHEMA_REL
    )

    checks: list[SelfTestVectorResult] = []
    errors: list[str] = []

    # 1. Validação do schema JSON Draft 2020-12 fechado
    schema_errors: list[str] = []
    schema = _validate_schema_file(effective_schema_path, schema_errors)
    schema_ok = schema is not None and not schema_errors
    if schema_ok:
        checks.append(
            SelfTestVectorResult(
                name="schema_draft_2020_12",
                passed=True,
                details=f"schema Draft 2020-12 fechado validado em {effective_schema_path.name}",
            )
        )
    else:
        detail = "; ".join(schema_errors) or "falha desconhecida ao validar schema Draft 2020-12"
        checks.append(
            SelfTestVectorResult(
                name="schema_draft_2020_12",
                passed=False,
                details=detail,
            )
        )
        errors.append(f"FAIL_CLOSED: self-test[schema_draft_2020_12]: {detail}")

    # 2. Aceitação de bundle sintético somente leitura válido
    base_bundle = _build_self_test_valid_bundle()
    valid_report = validate_gm45k_readonly_inventory_bundle(
        base_bundle,
        schema_path=effective_schema_path,
        repo_root=effective_repo_root,
    )
    valid_ok = (
        valid_report.valid
        and not valid_report.errors
        and valid_report.phase1_generic_contracts_lock == EXPECTED_PHASE1_LOCK
        and valid_report.gm_close_status["GM-CLOSE-01"].status == "SATISFIED"
        and all(
            valid_report.gm_close_status[f"GM-CLOSE-0{idx}"].status == "BLOCKED"
            for idx in range(2, 5)
        )
    )
    if valid_ok:
        checks.append(
            SelfTestVectorResult(
                name="valid_readonly_bundle",
                passed=True,
                details="bundle sintético somente leitura válido aceito com GM-CLOSE-01=SATISFIED",
            )
        )
    else:
        detail = (
            "; ".join(valid_report.errors)
            or "bundle sintético válido não produziu GM-CLOSE-01=SATISFIED e GM-CLOSE-02..04=BLOCKED"
        )
        checks.append(
            SelfTestVectorResult(
                name="valid_readonly_bundle",
                passed=False,
                details=detail,
            )
        )
        errors.append(f"FAIL_CLOSED: self-test[valid_readonly_bundle]: {detail}")

    # 3. Rejeição fail-closed de comando proibido `fastboot flashing unlock`
    unlock_bundle = copy.deepcopy(base_bundle)
    unlock_bundle["commands_executed"].append("fastboot flashing unlock")
    unlock_report = validate_gm45k_readonly_inventory_bundle(
        unlock_bundle,
        schema_path=effective_schema_path,
        repo_root=effective_repo_root,
    )
    unlock_rejected = (
        not unlock_report.valid
        and _all_gm_close_blocked(unlock_report)
        and any(
            "GM-I03/GM-I04" in err and "fastboot flashing unlock" in err
            for err in unlock_report.errors
        )
    )
    if unlock_rejected:
        checks.append(
            SelfTestVectorResult(
                name="reject_forbidden_fastboot_flashing_unlock",
                passed=True,
                details="comando proibido 'fastboot flashing unlock' rejeitado em modo fail-closed",
            )
        )
    else:
        detail = "payload com 'fastboot flashing unlock' não foi rejeitado com erro GM-I03/GM-I04"
        checks.append(
            SelfTestVectorResult(
                name="reject_forbidden_fastboot_flashing_unlock",
                passed=False,
                details=detail,
            )
        )
        errors.append(
            f"FAIL_CLOSED: self-test[reject_forbidden_fastboot_flashing_unlock]: {detail}"
        )

    # 4. Rejeição fail-closed de comando proibido `flash`
    flash_bundle = copy.deepcopy(base_bundle)
    flash_bundle["commands_executed"].append("fastboot flash boot boot.img")
    flash_report = validate_gm45k_readonly_inventory_bundle(
        flash_bundle,
        schema_path=effective_schema_path,
        repo_root=effective_repo_root,
    )
    flash_rejected = (
        not flash_report.valid
        and _all_gm_close_blocked(flash_report)
        and any("GM-I03/GM-I04" in err and "flash" in err for err in flash_report.errors)
    )
    if flash_rejected:
        checks.append(
            SelfTestVectorResult(
                name="reject_forbidden_fastboot_flash",
                passed=True,
                details="comando proibido 'flash' rejeitado em modo fail-closed",
            )
        )
    else:
        detail = "payload com comando proibido 'flash' não foi rejeitado com erro GM-I03/GM-I04"
        checks.append(
            SelfTestVectorResult(
                name="reject_forbidden_fastboot_flash",
                passed=False,
                details=detail,
            )
        )
        errors.append(f"FAIL_CLOSED: self-test[reject_forbidden_fastboot_flash]: {detail}")

    # 5. Rejeição fail-closed de inferência indevida de `android17-6.12` (GM-I02)
    kmi_bundle = copy.deepcopy(base_bundle)
    kmi_bundle["kernel_evidence"]["proc_version"] = (
        "Linux version 6.12.69-g111122223333 (build-user@build-host)"
    )
    kmi_bundle["kernel_evidence"]["kmi_branch_observed"] = "android17-6.12"
    kmi_report = validate_gm45k_readonly_inventory_bundle(
        kmi_bundle,
        schema_path=effective_schema_path,
        repo_root=effective_repo_root,
    )
    kmi_rejected = (
        not kmi_report.valid
        and _all_gm_close_blocked(kmi_report)
        and any("GM-I02" in err and "android17-6.12" in err for err in kmi_report.errors)
    )
    if kmi_rejected:
        checks.append(
            SelfTestVectorResult(
                name="reject_undue_kmi_android17_deduction_gm_i02",
                passed=True,
                details="inferência indevida de android17-6.12 bloqueada por GM-I02",
            )
        )
    else:
        detail = "inferência indevida de android17-6.12 não foi rejeitada por GM-I02"
        checks.append(
            SelfTestVectorResult(
                name="reject_undue_kmi_android17_deduction_gm_i02",
                passed=False,
                details=detail,
            )
        )
        errors.append(
            f"FAIL_CLOSED: self-test[reject_undue_kmi_android17_deduction_gm_i02]: {detail}"
        )

    # 6. Rejeição fail-closed de chave JSON duplicada e constante não finita (parser JSON estrito)
    dup_key_rejected = False
    try:
        _loads_strict_json('{"unlocked": "no", "unlocked": "yes"}')
    except ValueError:
        dup_key_rejected = True

    nan_const_rejected = False
    try:
        _loads_strict_json('{"metric": NaN}')
    except ValueError:
        nan_const_rejected = True

    if dup_key_rejected and nan_const_rejected:
        checks.append(
            SelfTestVectorResult(
                name="reject_duplicate_json_key_and_non_finite_constant",
                passed=True,
                details="parser JSON estrito rejeitou chave duplicada e constante NaN em modo fail-closed",
            )
        )
    else:
        detail = (
            f"parser JSON estrito falhou: dup_key_rejected={dup_key_rejected}, "
            f"nan_const_rejected={nan_const_rejected}"
        )
        checks.append(
            SelfTestVectorResult(
                name="reject_duplicate_json_key_and_non_finite_constant",
                passed=False,
                details=detail,
            )
        )
        errors.append(
            f"FAIL_CLOSED: self-test[reject_duplicate_json_key_and_non_finite_constant]: {detail}"
        )

    # 6b. Rejeição fail-closed AACA/F0.1: colisão NFC, overflow IEEE-754 (1e309) e surrogate UTF-8 (\ud800)
    f01_self_test_cases: tuple[tuple[str, str, str, str], ...] = (
        (
            "reject_f01_nfc_key_collision",
            r'{"caf\u00e9": 1, "cafe\u0301": 2}',
            CODE_JSON_NFC_KEY_COLLISION,
            "colisão Unicode NFC entre chaves rejeitada via SSOT F0.1",
        ),
        (
            "reject_f01_ieee754_overflow",
            '{"metric": 1e309}',
            CODE_JSON_NON_FINITE,
            "overflow IEEE-754 (1e309) rejeitado via SSOT F0.1",
        ),
        (
            "reject_f01_utf8_surrogate",
            r'{"field": "\ud800"}',
            CODE_JSON_UTF8_SURROGATE,
            "surrogate UTF-8 (\\ud800) rejeitado via SSOT F0.1",
        ),
    )
    for f01_name, raw_payload, expected_f01_code, ok_detail in f01_self_test_cases:
        observed_code: str | None = None
        try:
            _loads_strict_json(raw_payload)
        except StrictJsonF01Error as exc:
            observed_code = exc.code
        if observed_code == expected_f01_code:
            checks.append(
                SelfTestVectorResult(
                    name=f01_name,
                    passed=True,
                    details=ok_detail,
                )
            )
        else:
            detail = (
                f"parser F0.1 falhou: esperado código {expected_f01_code!r}, "
                f"observado {observed_code!r}"
            )
            checks.append(
                SelfTestVectorResult(
                    name=f01_name,
                    passed=False,
                    details=detail,
                )
            )
            errors.append(f"FAIL_CLOSED: self-test[{f01_name}]: {detail}")

    # 7. Rejeição fail-closed de caracteres de controle ASCII e espaços Unicode não-ASCII em comandos
    adversarial_whitespace_cmds = (
        "adb\tshell uname -a",
        "adb\x0bshell uname -a",
        "adb\x0cshell uname -a",
        "adb\u00a0shell uname -a",
        "adb\u2000shell uname -a",
        "adb\u200bshell uname -a",
    )
    ws_failed_samples: list[str] = []
    for bad_cmd in adversarial_whitespace_cmds:
        ws_bundle = copy.deepcopy(base_bundle)
        ws_bundle["commands_executed"].append(bad_cmd)
        ws_report = validate_gm45k_readonly_inventory_bundle(
            ws_bundle,
            schema_path=effective_schema_path,
            repo_root=effective_repo_root,
        )
        if not (
            not ws_report.valid
            and _all_gm_close_blocked(ws_report)
            and any("GM-I04" in err for err in ws_report.errors)
        ):
            ws_failed_samples.append(repr(bad_cmd))

    if not ws_failed_samples:
        checks.append(
            SelfTestVectorResult(
                name="reject_control_and_non_ascii_whitespace_commands",
                passed=True,
                details=(
                    "comandos com controle ASCII (TAB/VTAB/FF) e espaços Unicode não-ASCII "
                    "(NBSP/U+2000/U+200B) rejeitados por GM-I04"
                ),
            )
        )
    else:
        detail = (
            "comandos com controle ASCII ou espaço Unicode não-ASCII aceitos indevidamente: "
            + ", ".join(ws_failed_samples)
        )
        checks.append(
            SelfTestVectorResult(
                name="reject_control_and_non_ascii_whitespace_commands",
                passed=False,
                details=detail,
            )
        )
        errors.append(
            f"FAIL_CLOSED: self-test[reject_control_and_non_ascii_whitespace_commands]: {detail}"
        )

    # 8. Rejeição fail-closed de quebra de linha (\n/\r) nos 8 campos escalares físicos
    physical_newline_targets: tuple[tuple[str, str], ...] = (
        ("device_identity", "ro.product.device"),
        ("device_identity", "ro.boot.hardware.revision"),
        ("device_identity", "ro.build.fingerprint"),
        ("device_identity", "ro.build.version.release"),
        ("device_identity", "ro.build.version.sdk"),
        ("kernel_evidence", "uname_a"),
        ("kernel_evidence", "proc_version"),
        ("kernel_evidence", "kmi_branch_observed"),
    )
    nl_failed_fields: list[str] = []
    for section_name, field_name in physical_newline_targets:
        for suffix in ("\n", "\r"):
            nl_bundle = copy.deepcopy(base_bundle)
            nl_bundle[section_name][field_name] = f"{nl_bundle[section_name][field_name]}{suffix}"
            nl_report = validate_gm45k_readonly_inventory_bundle(
                nl_bundle,
                schema_path=effective_schema_path,
                repo_root=effective_repo_root,
            )
            if not (
                not nl_report.valid
                and _all_gm_close_blocked(nl_report)
                and any(
                    f"{section_name}.{field_name}" in err and "quebras de linha" in err
                    for err in nl_report.errors
                )
            ):
                nl_failed_fields.append(f"{section_name}.{field_name}+{suffix!r}")

    if not nl_failed_fields:
        checks.append(
            SelfTestVectorResult(
                name="reject_trailing_newline_in_device_and_kernel_fields",
                passed=True,
                details=(
                    "quebras de linha (\\n/\\r) nos 8 campos escalares de device_identity e "
                    "kernel_evidence rejeitadas em modo fail-closed"
                ),
            )
        )
    else:
        detail = (
            "campos escalares com quebra de linha (\\n/\\r) aceitos indevidamente: "
            + ", ".join(nl_failed_fields)
        )
        checks.append(
            SelfTestVectorResult(
                name="reject_trailing_newline_in_device_and_kernel_fields",
                passed=False,
                details=detail,
            )
        )
        errors.append(
            f"FAIL_CLOSED: self-test[reject_trailing_newline_in_device_and_kernel_fields]: {detail}"
        )

    # 9. Rejeição fail-closed de caracteres de controle C0 (\x00 / \x1b) nos 8 campos físicos
    c0_failed_fields: list[str] = []
    for section_name, field_name in physical_newline_targets:
        for suffix in ("\x00", "\x1b"):
            c0_bundle = copy.deepcopy(base_bundle)
            c0_bundle[section_name][field_name] = f"{c0_bundle[section_name][field_name]}{suffix}"
            c0_report = validate_gm45k_readonly_inventory_bundle(
                c0_bundle,
                schema_path=effective_schema_path,
                repo_root=effective_repo_root,
            )
            if not (
                not c0_report.valid
                and _all_gm_close_blocked(c0_report)
                and any(
                    f"{section_name}.{field_name}" in err and "controle C0" in err
                    for err in c0_report.errors
                )
            ):
                c0_failed_fields.append(f"{section_name}.{field_name}+{suffix!r}")

    if not c0_failed_fields:
        checks.append(
            SelfTestVectorResult(
                name="reject_c0_control_chars_in_device_and_kernel_fields",
                passed=True,
                details=(
                    "caracteres de controle C0 (\\x00/\\x1b) nos 8 campos escalares de "
                    "device_identity e kernel_evidence rejeitados em modo fail-closed"
                ),
            )
        )
    else:
        detail = (
            "campos escalares com caractere de controle C0 aceitos indevidamente: "
            + ", ".join(c0_failed_fields)
        )
        checks.append(
            SelfTestVectorResult(
                name="reject_c0_control_chars_in_device_and_kernel_fields",
                passed=False,
                details=detail,
            )
        )
        errors.append(
            f"FAIL_CLOSED: self-test[reject_c0_control_chars_in_device_and_kernel_fields]: {detail}"
        )

    passed = bool(checks) and all(item.passed for item in checks) and not errors
    return SelfTestReport(
        mode="self_test",
        passed=passed,
        contract_id=EXPECTED_CONTRACT_ID,
        schema_version=EXPECTED_SCHEMA_VERSION,
        schema_draft=EXPECTED_SCHEMA_DRAFT,
        phase1_generic_contracts_lock=EXPECTED_PHASE1_LOCK,
        checks=tuple(checks),
        errors=tuple(errors),
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Validador CLI offline fail-closed para pacotes de coleta somente leitura "
            "ADB/Fastboot de GM45K (ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1)."
        )
    )
    parser.add_argument(
        "bundle",
        nargs="?",
        type=Path,
        default=None,
        help=(
            "Caminho para o arquivo JSON do pacote de coleta somente leitura GM45K "
            "(opcional quando --self-test for informado)."
        ),
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa autoteste offline determinístico do schema Draft 2020-12 e dos "
            "vetores positivos e negativos fail-closed."
        ),
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=None,
        help=(
            "Caminho opcional para o JSON Schema Draft 2020-12 "
            "(padrão: docs/contracts/gm45k-readonly-inventory-bundle-v0.1.schema.json)."
        ),
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Raiz opcional do repositório arkhe-os para auditoria somente leitura de GM-I05.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emite o relatório estruturado em JSON determinístico na saída padrão.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_test and args.bundle is not None:
        parser.error("não informe o caminho de 'bundle' ao executar com --self-test")
    if not args.self_test and args.bundle is None:
        parser.error("informe o caminho de 'bundle' ou utilize --self-test")

    if args.self_test:
        self_test_report = run_gm45k_self_test(
            schema_path=args.schema,
            repo_root=args.repo_root,
        )
        if args.as_json:
            print(
                json.dumps(
                    self_test_report.to_dict(),
                    ensure_ascii=False,
                    indent=2,
                    sort_keys=True,
                )
            )
        else:
            status_label = "PASS" if self_test_report.passed else "FAIL_CLOSED"
            print(
                f"[{status_label}] {self_test_report.contract_id} "
                f"(mode=self_test, phase1_lock={self_test_report.phase1_generic_contracts_lock})"
            )
            for check in self_test_report.checks:
                check_label = "PASS" if check.passed else "FAIL"
                print(f"  - [{check_label}] {check.name}: {check.details}")
            for err in self_test_report.errors:
                print(f"  ! {err}", file=sys.stderr)
        return 0 if self_test_report.passed else 1

    report = validate_gm45k_readonly_inventory_file(
        args.bundle,
        schema_path=args.schema,
        repo_root=args.repo_root,
    )

    if args.as_json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True))
    else:
        status_label = "PASS" if report.valid else "FAIL_CLOSED"
        print(
            f"[{status_label}] {report.contract_id} "
            f"(phase1_lock={report.phase1_generic_contracts_lock})"
        )
        for criterion_id, criterion in report.gm_close_status.items():
            print(f"  - {criterion_id}: {criterion.status}")
        for err in report.errors:
            print(f"  ! {err}", file=sys.stderr)

    return 0 if report.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
