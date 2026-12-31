#!/usr/bin/env python3
"""Verificador CLI offline fail-closed para contratos normativos do ARKHE-LINUX.

Valida em modo somente leitura e determinístico (100% offline, sem chamadas de rede
e sem instruções `assert`, seguro sob `python3 -O`):
1. Travas F0 da arquitetura de distribuição, matriz de hardware/boot e ponte de
   governança/MAC (`arkhe-linux-baseline-status-v0.1.json`,
   `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md`,
   `arkhe-linux-hardware-boot-matrix-v0.1.json` e
   `arkhe-linux-governance-mac-bridge-v0.1.json`).
2. Contratos Boot RIM e integridade de boot
   (`ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md` e
   `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md`), além de replay determinístico
   de Event Log TPM 2.0 `SHA-256` e verificação de Quote/nonce/AK em `--self-test`
   e `--boot-rim-bundle`.
3. Schemas Draft 2020-12 fechados (`additionalProperties: false`) e travas dos 5
   contratos DNS (`ARKHE-LINUX-DNS-*.schema.json` e `ARKHE-LINUX-DNS-*.md`), além
   de validação de manifestos DNS em `--self-test` e `--dns-manifest`.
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
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

try:
    from jsonschema import Draft202012Validator, FormatChecker
    from jsonschema.exceptions import SchemaError
except ImportError as exc:  # pragma: no cover - proteção fail-closed de dependência
    raise SystemExit(
        f"FAIL_CLOSED: dependência obrigatória 'jsonschema' ausente para verificação Draft 2020-12: {exc}"
    ) from exc

REPORT_SCHEMA_VERSION = "aos.arkhe-linux.contracts_verifier.report.v0.1"
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

# ---------------------------------------------------------------------------
# Caminhos e constantes normativas — F0, Boot RIM e DNS
# ---------------------------------------------------------------------------

BASELINE_STATUS_REL = Path("docs/contracts/arkhe-linux-baseline-status-v0.1.json")
DISTRO_ARCH_REL = Path("docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md")
HW_BOOT_MATRIX_REL = Path("docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json")
GOV_MAC_BRIDGE_REL = Path("docs/contracts/arkhe-linux-governance-mac-bridge-v0.1.json")

RIM_CONTRACT_REL = Path("docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md")
BOOT_CONTRACT_REL = Path("docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md")

DNS_CONSOLIDATED_SCHEMA_REL = Path("docs/contracts/ARKHE-LINUX-DNS-SCHEMAS-v0.1.schema.json")
DNS_INVENTORY_SCHEMA_REL = Path(
    "docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.schema.json"
)
DNS_MANIFEST_SCHEMA_REL = Path(
    "docs/contracts/ARKHE-LINUX-DNS-VALIDATION-MANIFEST-v0.1.schema.json"
)

DNS_CONTRACT_PATHS: dict[str, Path] = {
    "protocol_catalog": Path(
        "docs/contracts/ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1.md"
    ),
    "implementation_profile": Path("docs/contracts/ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.md"),
    "validation_plan": Path("docs/contracts/ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1.md"),
    "host_network_inventory": Path("docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.md"),
    "egress_policy": Path("docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1.md"),
}

EXPECTED_F0_LOCK_STATES: dict[str, str] = {
    "ARTIFACT_STATUS": "ARCHITECTURE_PROPOSAL",
    "ARCHITECTURE": "SPECIFIED_DRAFT",
    "BASE_DISTRIBUTION": "PROPOSED",
    "KERNEL_BASELINE": "NOT_FROZEN",
    "KERNEL_CONFIG": "NOT_GENERATED",
    "BOOT_CHAIN": "NOT_IMPLEMENTED",
    "BOOTABLE_ISO": "NOT_IMPLEMENTED",
    "ARKHE_GOVERNANCE": "NOT_IMPLEMENTED",
    "AGI_RUNTIME": "NOT_INTEGRATED",
    "BUILD_PIPELINE": "NOT_IMPLEMENTED",
    "IMAGE_BUILD": "NOT_AUTHORIZED",
    "PACKAGE_REPO": "NOT_PROVISIONED",
    "HARDWARE_TARGET": "NOT_SELECTED",
    "REPRODUCIBLE_BUILD": "NOT_VERIFIED",
    "SBOM": "NOT_GENERATED",
    "TESTS": "NOT_RUN",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "SECURITY_HOMOLOGATION": "NOT_ESTABLISHED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "PRODUCTION_RELEASE": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
}

REQUIRED_F0_DISTRO_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
    "IMAGE_BUILD=NOT_AUTHORIZED",
    "BOOTABLE_ISO=NOT_IMPLEMENTED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
)

FORBIDDEN_F0_PREMATURE_CLAIMS: tuple[str, ...] = (
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "IMAGE_BUILD=AUTHORIZED",
    "PRODUCTION_RELEASE=AUTHORIZED",
    "HOMOLOGATION=ESTABLISHED",
    "TESTS=PASSED",
    "TESTS=PASS",
)

EXPECTED_HW_BOOT_CRITICAL_LOCKS: dict[str, str] = {
    "CONTRACT": "SPECIFIED_DRAFT",
    "KERNEL_BASELINE": "NOT_FROZEN",
    "BOOT_CHAIN": "NOT_IMPLEMENTED",
    "TPM_PROFILE": "NOT_FROZEN",
    "PCR_PROFILE": "NOT_SPECIFIED",
    "ATTESTATION": "NOT_IMPLEMENTED",
    "TESTS": "NOT_RUN",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
}

REQUIRED_NINE_BOOT_STATES: tuple[str, ...] = (
    "UNVERIFIED",
    "VERIFIED_BOOT_CHAIN",
    "MEASURED_BOOT_AVAILABLE",
    "VERIFIED_WITHIN_SCOPE",
    "INDETERMINATE",
    "REJECTED",
    "RECOVERY_REQUIRED",
    "RECOVERY_BOOTED",
    "QUARANTINED",
)

UNCERTAINTY_FAIL_CLOSED_STATES: frozenset[str] = frozenset(
    {
        "INDETERMINATE",
        "REJECTED",
        "RECOVERY_REQUIRED",
    }
)

REQUIRED_FIVE_BOOT_KEYS: tuple[str, ...] = (
    "ARKHE-ROOT-RELEASE-KEY",
    "ARKHE-BOOT-SIGNING-KEY",
    "ARKHE-RECOVERY-SIGNING-KEY",
    "ARKHE-REPOSITORY-KEY",
    "ARKHE-ATTESTATION-AK",
)

REQUIRED_RIM_LOCKS: tuple[str, ...] = (
    "CONTRACT=SPECIFIED_DRAFT",
    "RIM_SCHEMA=SPECIFIED_DRAFT",
    "PCR_PROFILE=NOT_SPECIFIED",
    "TPM_PROFILE=NOT_FROZEN",
    "ATTESTATION=NOT_IMPLEMENTED",
    "BOOT_CHAIN=NOT_IMPLEMENTED",
    "KEY_CEREMONY=NOT_EXECUTED",
    "TRUST_ANCHORS=NOT_SELECTED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

REQUIRED_RIM_BLOCKERS: tuple[str, ...] = tuple(f"AL-RIM-B{i:02d}" for i in range(1, 7))

FORBIDDEN_RIM_PREMATURE_CLAIMS: tuple[str, ...] = (
    "PCR_PROFILE=FROZEN",
    "TPM_PROFILE=FROZEN",
    "ATTESTATION=IMPLEMENTED",
    "BOOT_CHAIN=IMPLEMENTED",
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "HOMOLOGATION=ESTABLISHED",
    "TESTS=PASS",
    "TESTS=PASSED",
    "KERNEL_CONFIG=GENERATED",
    "ISO=GENERATED",
    "INSTALLER=GENERATED",
)

EXPECTED_DNS_STATUS_LOCKS: dict[Path, dict[str, str]] = {
    DNS_CONSOLIDATED_SCHEMA_REL: {
        "DOH_BYPASS_PREVENTION": "NOT_ESTABLISHED",
        "EGRESS_ENFORCEMENT": "NOT_PERFORMED",
        "VM_CREATION": "NOT_PERFORMED",
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
    },
    DNS_INVENTORY_SCHEMA_REL: {
        "HOST_NETWORK_INVENTORY": "SPECIFIED_DRAFT",
        "RUNTIME_CAPTURE": "NOT_PERFORMED",
        "EGRESS_ENFORCEMENT": "NOT_PERFORMED",
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
    },
    DNS_MANIFEST_SCHEMA_REL: {
        "VALIDATION_PLAN": "SPECIFIED_DRAFT",
        "VM_CREATION": "NOT_PERFORMED",
        "CONFIGURATION_DEPLOYMENT": "NOT_PERFORMED",
        "FIREWALL_DEPLOYMENT": "NOT_PERFORMED",
        "HOMOLOGATION": "NOT_ESTABLISHED",
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
    },
}

REQUIRED_DNS_LOCKS_BY_CONTRACT: dict[str, tuple[str, ...]] = {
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

FORBIDDEN_DNS_PROMOTION_TOKENS: tuple[str, ...] = (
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

ALL_37_DNS_VALIDATION_TEST_IDS: tuple[str, ...] = tuple(
    f"DNS-IM-AT-{i:03d}" for i in range(0, 25)
) + tuple(f"DNS-IM-NT-{i:03d}" for i in range(1, 13))

_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_UTC_ISO_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$")
_SYNTHETIC_AK_SECRET = b"synthetic-test-only-arkhe-attestation-ak-key-material"


@dataclass(frozen=True)
class Violation:
    """Violação fail-closed estruturada emitida pelo verificador offline."""

    category: str
    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "category": self.category,
            "code": self.code,
            "message": self.message,
        }


# ---------------------------------------------------------------------------
# Utilitários de leitura estrita e JSON Schema Draft 2020-12
# ---------------------------------------------------------------------------


def _strict_no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves JSON duplicadas no mesmo objeto em modo fail-closed."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        result[key] = value
    return result


def load_strict_json(path: Path) -> dict[str, Any]:
    """Carrega um objeto JSON estrito do disco (não vazio, sem chaves duplicadas)."""
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: arquivo JSON ausente: {path.as_posix()}")
    raw = path.read_text(encoding="utf-8")
    if not raw.strip():
        raise ValueError(f"FAIL_CLOSED: arquivo JSON vazio: {path.as_posix()}")
    try:
        parsed = json.loads(raw, object_pairs_hook=_strict_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(f"FAIL_CLOSED: JSON inválido em {path.as_posix()}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"FAIL_CLOSED: raiz JSON deve ser objeto em {path.as_posix()}")
    return parsed


def load_non_empty_text(path: Path) -> str:
    """Lê um contrato textual garantindo existência e conteúdo não vazio."""
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {path.as_posix()}")
    content = path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato normativo vazio: {path.as_posix()}")
    return content


def build_strict_format_checker() -> FormatChecker:
    """Constrói FormatChecker Draft 2020-12 com validação estrita de date-time UTC (RFC 3339)."""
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


def collect_open_object_schema_paths(node: Any, path: str = "$") -> list[str]:
    """Retorna caminhos de objetos JSON Schema que omitam `additionalProperties: false`."""
    open_paths: list[str] = []
    if isinstance(node, dict):
        if node.get("type") == "object" and "properties" in node:
            if node.get("additionalProperties") is not False:
                open_paths.append(path)
        for key, value in node.items():
            if key in {"if", "then", "else", "not"}:
                continue
            open_paths.extend(collect_open_object_schema_paths(value, f"{path}.{key}"))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            open_paths.extend(collect_open_object_schema_paths(item, f"{path}[{idx}]"))
    return open_paths


# ---------------------------------------------------------------------------
# Validação de Travas F0 (Distribuição, Hardware/Boot e Governança/MAC)
# ---------------------------------------------------------------------------


def validate_f0_baseline_data(data: dict[str, Any]) -> list[Violation]:
    """Valida em memória o manifesto F0 `arkhe-linux-baseline-status-v0.1.json`."""
    violations: list[Violation] = []
    if data.get("phase") != "F0":
        violations.append(
            Violation(
                "f0_locks",
                "F0_PHASE_MISMATCH",
                f"phase esperado 'F0', obtido {data.get('phase')!r}",
            )
        )
    if data.get("epistemic_status") != "ARCHITECTURE_DRAFT_NOT_AUTHORIZED":
        violations.append(
            Violation(
                "f0_locks",
                "F0_EPISTEMIC_STATUS_MISMATCH",
                "epistemic_status deve ser 'ARCHITECTURE_DRAFT_NOT_AUTHORIZED'",
            )
        )

    lock_states = data.get("lock_states")
    if not isinstance(lock_states, dict):
        violations.append(
            Violation("f0_locks", "F0_LOCKS_MISSING", "bloco 'lock_states' ausente ou inválido")
        )
    else:
        for key, expected_val in EXPECTED_F0_LOCK_STATES.items():
            actual_val = lock_states.get(key)
            if actual_val != expected_val:
                violations.append(
                    Violation(
                        "f0_locks",
                        "F0_LOCK_VIOLATION",
                        f"trava F0 {key} esperada {expected_val!r}, obtida {actual_val!r}",
                    )
                )

    blockers = data.get("blockers")
    if not isinstance(blockers, list) or len(blockers) != 10:
        violations.append(
            Violation(
                "f0_locks",
                "F0_BLOCKERS_COUNT",
                "devem existir exatamente 10 bloqueios AL-B01..AL-B10",
            )
        )
    else:
        expected_ids = {f"AL-B{i:02d}" for i in range(1, 11)}
        seen_ids: set[str] = set()
        for entry in blockers:
            if not isinstance(entry, dict):
                violations.append(
                    Violation("f0_locks", "F0_BLOCKER_INVALID", "entrada de bloqueio inválida")
                )
                continue
            bid = entry.get("id")
            if isinstance(bid, str):
                seen_ids.add(bid)
            if entry.get("status") != "BLOCKED":
                violations.append(
                    Violation(
                        "f0_locks",
                        "F0_BLOCKER_NOT_BLOCKED",
                        f"bloqueio {bid!r} deve permanecer com status 'BLOCKED'",
                    )
                )
        missing_ids = sorted(expected_ids - seen_ids)
        if missing_ids:
            violations.append(
                Violation(
                    "f0_locks",
                    "F0_BLOCKERS_MISSING",
                    f"bloqueios F0 ausentes: {missing_ids}",
                )
            )

    variants = data.get("variants")
    if not isinstance(variants, list) or len(variants) != 5:
        violations.append(
            Violation(
                "f0_locks", "F0_VARIANTS_COUNT", "devem existir exatamente 5 variantes oficiais"
            )
        )
    else:
        for variant in variants:
            if (
                not isinstance(variant, dict)
                or variant.get("status") != "IMAGE_BUILD=NOT_AUTHORIZED"
            ):
                violations.append(
                    Violation(
                        "f0_locks",
                        "F0_VARIANT_STATUS",
                        f"variante {variant.get('code') if isinstance(variant, dict) else variant!r} "
                        "deve manter status 'IMAGE_BUILD=NOT_AUTHORIZED'",
                    )
                )

    return violations


def check_f0_locks_on_disk(repo_root: Path) -> list[Violation]:
    """Valida todas as travas F0 em disco (distribuição, hardware/boot e governança/MAC)."""
    violations: list[Violation] = []

    try:
        baseline = load_strict_json(repo_root / BASELINE_STATUS_REL)
    except ValueError as exc:
        violations.append(Violation("f0_locks", "F0_BASELINE_LOAD_ERROR", str(exc)))
    else:
        violations.extend(validate_f0_baseline_data(baseline))

    try:
        distro_md = load_non_empty_text(repo_root / DISTRO_ARCH_REL)
    except ValueError as exc:
        violations.append(Violation("f0_locks", "F0_DISTRO_MD_LOAD_ERROR", str(exc)))
    else:
        for token in REQUIRED_F0_DISTRO_TOKENS:
            if token not in distro_md:
                violations.append(
                    Violation(
                        "f0_locks",
                        "F0_DISTRO_LOCK_MISSING",
                        f"trava obrigatória ausente em {DISTRO_ARCH_REL.as_posix()}: {token}",
                    )
                )
        for forbidden in FORBIDDEN_F0_PREMATURE_CLAIMS:
            if forbidden in distro_md:
                violations.append(
                    Violation(
                        "f0_locks",
                        "F0_DISTRO_FORBIDDEN_CLAIM",
                        f"alegação prematura proibida em {DISTRO_ARCH_REL.as_posix()}: {forbidden}",
                    )
                )

    try:
        hw_matrix = load_strict_json(repo_root / HW_BOOT_MATRIX_REL)
    except ValueError as exc:
        violations.append(Violation("f0_locks", "F0_HW_MATRIX_LOAD_ERROR", str(exc)))
    else:
        if hw_matrix.get("epistemic_status") != "SPECIFIED_DRAFT":
            violations.append(
                Violation(
                    "f0_locks",
                    "F0_HW_MATRIX_STATUS",
                    f"epistemic_status de {HW_BOOT_MATRIX_REL.as_posix()} deve ser 'SPECIFIED_DRAFT'",
                )
            )
        hw_locks = hw_matrix.get("mandatory_locks")
        if not isinstance(hw_locks, dict):
            violations.append(
                Violation(
                    "f0_locks",
                    "F0_HW_MATRIX_LOCKS_MISSING",
                    f"mandatory_locks ausente em {HW_BOOT_MATRIX_REL.as_posix()}",
                )
            )
        else:
            for key, expected_val in EXPECTED_HW_BOOT_CRITICAL_LOCKS.items():
                if hw_locks.get(key) != expected_val:
                    violations.append(
                        Violation(
                            "f0_locks",
                            "F0_HW_MATRIX_LOCK_VIOLATION",
                            f"{HW_BOOT_MATRIX_REL.as_posix()}: mandatory_locks.{key} esperado "
                            f"{expected_val!r}, obtido {hw_locks.get(key)!r}",
                        )
                    )

    try:
        gov_bridge = load_strict_json(repo_root / GOV_MAC_BRIDGE_REL)
    except ValueError as exc:
        violations.append(Violation("f0_locks", "F0_GOV_BRIDGE_LOAD_ERROR", str(exc)))
    else:
        gov_locks = gov_bridge.get("epistemic_and_integration_locks")
        if not isinstance(gov_locks, dict):
            violations.append(
                Violation(
                    "f0_locks",
                    "F0_GOV_LOCKS_MISSING",
                    f"epistemic_and_integration_locks ausente em {GOV_MAC_BRIDGE_REL.as_posix()}",
                )
            )
        else:
            expected_gov = {
                "ARKHE_GOVERNANCE": "NOT_IMPLEMENTED",
                "AGI_RUNTIME": "NOT_INTEGRATED",
                "fail_closed_default": True,
                "canonical_schemas_mutation_policy": "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
            }
            for key, expected_val in expected_gov.items():
                if gov_locks.get(key) != expected_val:
                    violations.append(
                        Violation(
                            "f0_locks",
                            "F0_GOV_LOCK_VIOLATION",
                            f"{GOV_MAC_BRIDGE_REL.as_posix()}: {key} esperado {expected_val!r}, "
                            f"obtido {gov_locks.get(key)!r}",
                        )
                    )

    return violations


# ---------------------------------------------------------------------------
# Validação de Boot RIM (Disco + Replay Determinístico TPM 2.0 SHA-256)
# ---------------------------------------------------------------------------


def validate_rim_documents_content(rim_content: str, boot_content: str) -> list[Violation]:
    """Valida em memória o par normativo Boot RIM + Boot Integrity Contract."""
    violations: list[Violation] = []
    if not rim_content.strip():
        violations.append(Violation("boot_rim_locks", "RIM_EMPTY", "documento RIM está vazio"))
    if not boot_content.strip():
        violations.append(
            Violation("boot_rim_locks", "BOOT_EMPTY", "contrato de integridade de boot está vazio")
        )
    if violations:
        return violations

    for lock in REQUIRED_RIM_LOCKS:
        if lock not in rim_content:
            violations.append(
                Violation("boot_rim_locks", "RIM_LOCK_MISSING", f"trava ausente no RIM: {lock}")
            )

    for state in REQUIRED_NINE_BOOT_STATES:
        if f"`{state}`" not in rim_content:
            violations.append(
                Violation("boot_rim_locks", "RIM_STATE_MISSING", f"estado ausente no RIM: {state}")
            )
        if f"`{state}`" not in boot_content:
            violations.append(
                Violation(
                    "boot_rim_locks",
                    "BOOT_STATE_MISSING",
                    f"estado ausente no contrato de boot: {state}",
                )
            )

    for key_id in REQUIRED_FIVE_BOOT_KEYS:
        if f"`{key_id}`" not in rim_content:
            violations.append(
                Violation("boot_rim_locks", "RIM_KEY_MISSING", f"chave ausente no RIM: {key_id}")
            )
        if f"`{key_id}`" not in boot_content:
            violations.append(
                Violation(
                    "boot_rim_locks",
                    "BOOT_KEY_MISSING",
                    f"chave ausente no contrato de boot: {key_id}",
                )
            )

    for blocker_id in REQUIRED_RIM_BLOCKERS:
        if not re.search(
            rf"\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*`BLOCKED`\s*\|",
            rim_content,
        ):
            violations.append(
                Violation(
                    "boot_rim_locks",
                    "RIM_BLOCKER_NOT_BLOCKED",
                    f"bloqueio do RIM ausente ou sem status BLOCKED: {blocker_id}",
                )
            )

    for critical_lock in (
        "PCR_PROFILE=NOT_SPECIFIED",
        "ATTESTATION=NOT_IMPLEMENTED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ):
        if critical_lock not in boot_content:
            violations.append(
                Violation(
                    "boot_rim_locks",
                    "BOOT_CRITICAL_LOCK_MISSING",
                    f"trava crítica ausente no contrato de boot: {critical_lock}",
                )
            )

    for forbidden in FORBIDDEN_RIM_PREMATURE_CLAIMS:
        if forbidden in rim_content:
            violations.append(
                Violation(
                    "boot_rim_locks",
                    "RIM_FORBIDDEN_CLAIM",
                    f"alegação prematura proibida detectada no RIM: {forbidden}",
                )
            )

    return violations


def check_boot_rim_locks_on_disk(repo_root: Path) -> list[Violation]:
    """Carrega e valida os contratos Boot RIM e Boot Integrity em disco."""
    violations: list[Violation] = []
    try:
        rim_content = load_non_empty_text(repo_root / RIM_CONTRACT_REL)
    except ValueError as exc:
        violations.append(Violation("boot_rim_locks", "RIM_LOAD_ERROR", str(exc)))
        return violations

    try:
        boot_content = load_non_empty_text(repo_root / BOOT_CONTRACT_REL)
    except ValueError as exc:
        violations.append(Violation("boot_rim_locks", "BOOT_LOAD_ERROR", str(exc)))
        return violations

    return validate_rim_documents_content(rim_content, boot_content)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_valid_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX_SHA256_RE.match(value))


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
    """Gera assinatura determinística sintética exclusivamente para self-test em memória."""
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


def replay_tpm2_event_log_sha256(events: Any) -> tuple[str, dict[int, str]]:
    """Executa replay determinístico de Event Log TPM 2.0 SHA-256 em modo fail-closed.

    Fórmula canônica: `PCR_new[p] = SHA-256(PCR_old[p] || bytes(e_k.digest_sha256))`.
    """
    if not isinstance(events, list) or not events:
        return "INDETERMINATE", {}

    pcrs: dict[int, bytes] = {}
    for expected_seq, entry in enumerate(events):
        if not isinstance(entry, dict):
            return "REJECTED", {}
        if entry.get("truncated") is True:
            return "INDETERMINATE", {}
        if entry.get("sequence_index") != expected_seq:
            return "REJECTED", {}
        if entry.get("hash_alg") != "SHA-256":
            return "REJECTED", {}

        pcr_index = entry.get("pcr_index")
        if not isinstance(pcr_index, int) or isinstance(pcr_index, bool) or pcr_index < 0:
            return "REJECTED", {}

        digest_hex = entry.get("digest_sha256")
        if not _is_valid_sha256_hex(digest_hex):
            return "REJECTED", {}

        prev = pcrs.get(pcr_index, bytes(32))
        pcrs[pcr_index] = hashlib.sha256(prev + bytes.fromhex(digest_hex)).digest()

    return "OK", {idx: raw.hex() for idx, raw in pcrs.items()}


def evaluate_boot_rim_state(
    evidence: dict[str, Any],
    rim: dict[str, Any],
    *,
    expected_nonce_hex: str,
    consumed_nonces: set[str] | None = None,
    ak_secret: bytes = _SYNTHETIC_AK_SECRET,
) -> str:
    """Avalia evidências de boot contra o RIM e retorna um dos 9 estados normativos."""
    if not isinstance(evidence, dict) or not isinstance(rim, dict):
        return "INDETERMINATE"

    if evidence.get("boot_mode") == "RECOVERY":
        if (
            evidence.get("uki_signer_key_id") == "ARKHE-RECOVERY-SIGNING-KEY"
            and evidence.get("recovery_independent_of_agi_go") is True
            and evidence.get("recovery_independent_of_network") is True
        ):
            return "RECOVERY_BOOTED"
        return "REJECTED"

    if evidence.get("bootloader_chain_status") == "CORRUPTED":
        return "RECOVERY_REQUIRED"
    if evidence.get("rootfs_integrity_state") == "CORRUPTED":
        return "RECOVERY_REQUIRED"
    if evidence.get("uki_integrity_state") == "CORRUPTED":
        return "RECOVERY_REQUIRED"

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
        "tpm_pcr_profile_status",
        "event_log",
        "quote",
        "anti_rollback_status",
    )
    for field in mandatory_keys:
        val = evidence.get(field)
        if val is None or val == "" or val == "UNKNOWN":
            return "INDETERMINATE"

    if evidence["uefi_secure_boot_state"] != "ENFORCING":
        return "REJECTED"
    if evidence["bootloader_chain_status"] != "VERIFIED":
        return "INDETERMINATE"
    if evidence["uki_signer_key_id"] != "ARKHE-BOOT-SIGNING-KEY":
        return "REJECTED"

    uki_ref = rim.get("uki_reference")
    if not isinstance(uki_ref, dict):
        return "INDETERMINATE"
    if evidence["uki_digest_sha256"] != uki_ref.get("uki_digest_sha256"):
        return "REJECTED"
    if evidence["kernel_cmdline_effective"] != uki_ref.get("cmdline_expected"):
        return "REJECTED"
    if evidence["kernel_lockdown_mode"] not in ("integrity", "confidentiality"):
        return "REJECTED"
    if evidence["kernel_module_enforcement_state"] != "ENFORCED_SIGNED_ONLY":
        return "REJECTED"
    if evidence["rootfs_integrity_state"] != "VERIFIED":
        return "INDETERMINATE"

    ar_status = evidence["anti_rollback_status"]
    hw_counter_validated = evidence.get("hardware_monotonic_counter_validated")
    if ar_status == "ENFORCED" and hw_counter_validated is not True:
        return "REJECTED"
    if ar_status not in ("ENFORCED", "NOT_ENFORCED"):
        return "INDETERMINATE"

    if evidence["tpm_hash_bank"] != "SHA-256" or rim.get("hash_bank") != "SHA-256":
        return "REJECTED"
    if evidence["tpm_pcr_profile_ref"] != "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1":
        return "INDETERMINATE"
    if evidence["tpm_pcr_profile_status"] != "FROZEN" or rim.get("pcr_profile_status") != "FROZEN":
        return "INDETERMINATE"

    replay_status, replayed_pcrs = replay_tpm2_event_log_sha256(evidence["event_log"])
    if replay_status != "OK":
        return replay_status

    raw_expected_pcrs = rim.get("expected_pcr_digests")
    if not isinstance(raw_expected_pcrs, dict) or not raw_expected_pcrs:
        return "INDETERMINATE"

    expected_pcrs: dict[int, str] = {}
    for raw_idx, expected_digest in raw_expected_pcrs.items():
        if isinstance(raw_idx, bool):
            return "REJECTED"
        try:
            idx = int(raw_idx)
        except (TypeError, ValueError):
            return "REJECTED"
        if not _is_valid_sha256_hex(expected_digest):
            return "REJECTED"
        expected_pcrs[idx] = expected_digest

    for pcr_idx, expected_digest in expected_pcrs.items():
        if pcr_idx not in replayed_pcrs:
            return "INDETERMINATE"
        if not hmac.compare_digest(replayed_pcrs[pcr_idx], expected_digest):
            return "REJECTED"

    quote = evidence["quote"]
    if not isinstance(quote, dict):
        return "INDETERMINATE"
    if quote.get("ak_key_role") != "ARKHE-ATTESTATION-AK":
        return "REJECTED"
    if quote.get("ak_cert_chain_verified") is not True:
        return "INDETERMINATE"

    nonce_hex = quote.get("qualifying_nonce_hex")
    if not isinstance(nonce_hex, str):
        return "REJECTED"
    try:
        nonce_bytes = bytes.fromhex(nonce_hex)
    except ValueError:
        return "REJECTED"
    if len(nonce_bytes) < 32:
        return "REJECTED"
    if consumed_nonces is not None and nonce_hex in consumed_nonces:
        return "REJECTED"
    if not hmac.compare_digest(nonce_hex, expected_nonce_hex):
        return "REJECTED"

    replayed_composite = compute_composite_pcr_digest(
        {idx: replayed_pcrs[idx] for idx in expected_pcrs}
    )
    quote_composite = quote.get("pcr_composite_digest")
    if not isinstance(quote_composite, str) or not hmac.compare_digest(
        quote_composite, replayed_composite
    ):
        return "REJECTED"

    ak_id = quote.get("ak_id")
    signature_hex = quote.get("signature_hex")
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

    if consumed_nonces is not None:
        consumed_nonces.add(nonce_hex)

    return "VERIFIED_WITHIN_SCOPE"


# ---------------------------------------------------------------------------
# Validação de Schemas DNS Draft 2020-12 e Travas dos 5 Contratos DNS
# ---------------------------------------------------------------------------


def check_dns_schemas_and_locks_on_disk(repo_root: Path) -> list[Violation]:
    """Valida os 3 schemas JSON Draft 2020-12 e as travas dos 5 contratos DNS em disco."""
    violations: list[Violation] = []

    for rel_path, expected_locks in EXPECTED_DNS_STATUS_LOCKS.items():
        full_path = repo_root / rel_path
        try:
            schema = load_strict_json(full_path)
        except ValueError as exc:
            violations.append(Violation("dns_schemas_and_locks", "DNS_SCHEMA_LOAD_ERROR", str(exc)))
            continue

        if schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
            violations.append(
                Violation(
                    "dns_schemas_and_locks",
                    "DNS_SCHEMA_DRAFT_MISMATCH",
                    f"{rel_path.as_posix()}: $schema deve ser {JSON_SCHEMA_DRAFT_2020_12}",
                )
            )
        try:
            Draft202012Validator.check_schema(schema)
        except SchemaError as exc:
            violations.append(
                Violation(
                    "dns_schemas_and_locks",
                    "DNS_SCHEMA_INVALID",
                    f"{rel_path.as_posix()}: schema Draft 2020-12 inválido: {exc.message}",
                )
            )

        open_paths = collect_open_object_schema_paths(schema)
        for open_path in open_paths:
            violations.append(
                Violation(
                    "dns_schemas_and_locks",
                    "DNS_SCHEMA_OPEN_OBJECT",
                    f"{rel_path.as_posix()}: objeto em {open_path} deve declarar additionalProperties=false",
                )
            )

        meta = schema.get("x-arkhe-contract")
        status_locks = meta.get("status_locks") if isinstance(meta, dict) else None
        if not isinstance(status_locks, dict):
            violations.append(
                Violation(
                    "dns_schemas_and_locks",
                    "DNS_SCHEMA_LOCKS_MISSING",
                    f"{rel_path.as_posix()}: x-arkhe-contract.status_locks ausente",
                )
            )
        else:
            for lock_key, expected_val in expected_locks.items():
                actual_val = status_locks.get(lock_key)
                if actual_val != expected_val:
                    violations.append(
                        Violation(
                            "dns_schemas_and_locks",
                            "DNS_SCHEMA_LOCK_VIOLATION",
                            f"{rel_path.as_posix()}: status_locks.{lock_key} esperado "
                            f"{expected_val!r}, obtido {actual_val!r}",
                        )
                    )

    for key, rel_path in DNS_CONTRACT_PATHS.items():
        try:
            content = load_non_empty_text(repo_root / rel_path)
        except ValueError as exc:
            violations.append(Violation("dns_schemas_and_locks", "DNS_MD_LOAD_ERROR", str(exc)))
            continue

        for required_lock in REQUIRED_DNS_LOCKS_BY_CONTRACT[key]:
            if required_lock not in content:
                violations.append(
                    Violation(
                        "dns_schemas_and_locks",
                        "DNS_MD_LOCK_MISSING",
                        f"trava ausente em {rel_path.as_posix()}: {required_lock}",
                    )
                )
        for forbidden in FORBIDDEN_DNS_PROMOTION_TOKENS:
            if forbidden in content:
                violations.append(
                    Violation(
                        "dns_schemas_and_locks",
                        "DNS_MD_FORBIDDEN_PROMOTION",
                        f"promoção prematura proibida em {rel_path.as_posix()}: {forbidden}",
                    )
                )

    return violations


def validate_dns_payload_against_schema(
    payload: dict[str, Any],
    schema: dict[str, Any],
) -> list[Violation]:
    """Valida um payload DNS (manifesto, inventário ou política de egresso) contra o schema."""
    validator = Draft202012Validator(schema, format_checker=build_strict_format_checker())
    errors = sorted(validator.iter_errors(payload), key=lambda err: list(err.absolute_path))
    return [
        Violation(
            "dns_manifest",
            "DNS_MANIFEST_SCHEMA_VIOLATION",
            f"caminho={'/'.join(str(p) for p in err.absolute_path) or '$'}: {err.message}",
        )
        for err in errors
    ]


# ---------------------------------------------------------------------------
# Auto-teste Determinístico Offline (--self-test, sem assert, seguro com -O)
# ---------------------------------------------------------------------------


def _build_synthetic_valid_boot_bundle() -> tuple[dict[str, Any], dict[str, Any], str]:
    """Constrói pacote sintético completo em memória para validar replay TPM 2.0 SHA-256 e Quote."""
    events = [
        {
            "sequence_index": 0,
            "pcr_index": 0,
            "hash_alg": "SHA-256",
            "component_role": "uefi_firmware",
            "digest_sha256": _sha256_hex(b"arkhe-synthetic-uefi-firmware-v0.1"),
        },
        {
            "sequence_index": 1,
            "pcr_index": 4,
            "hash_alg": "SHA-256",
            "component_role": "shim_boot_manager",
            "digest_sha256": _sha256_hex(b"arkhe-synthetic-shim-and-boot-manager-v0.1"),
        },
        {
            "sequence_index": 2,
            "pcr_index": 4,
            "hash_alg": "SHA-256",
            "component_role": "uki_systemd_stub_kernel_initramfs_cmdline_metadata",
            "digest_sha256": _sha256_hex(b"arkhe-synthetic-uki-bundle-v0.1"),
        },
    ]
    replay_status, expected_pcrs = replay_tpm2_event_log_sha256(events)
    if replay_status != "OK":
        raise RuntimeError(
            f"FAIL_CLOSED: falha interna no replay sintético TPM 2.0 SHA-256: {replay_status}"
        )

    nonce_hex = _sha256_hex(b"fresh-challenge-nonce-session-001")
    ak_id = "ak-synthetic-platform-001"
    composite = compute_composite_pcr_digest(expected_pcrs)
    sig_hex = sign_synthetic_quote(nonce_hex, composite, ak_id)
    uki_digest = _sha256_hex(b"arkhe-synthetic-signed-uki-pe-coff")

    rim: dict[str, Any] = {
        "rim_schema_version": "arkhe.linux.boot.rim.v0.1-draft",
        "hash_bank": "SHA-256",
        "pcr_profile_ref": "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
        "pcr_profile_status": "FROZEN",
        "uki_reference": {
            "uki_digest_sha256": uki_digest,
            "cmdline_expected": "ro lockdown=integrity quiet",
        },
        "expected_pcr_digests": expected_pcrs,
    }
    evidence: dict[str, Any] = {
        "boot_mode": "NORMAL",
        "uefi_secure_boot_state": "ENFORCING",
        "bootloader_chain_status": "VERIFIED",
        "uki_integrity_state": "VERIFIED",
        "uki_digest_sha256": uki_digest,
        "uki_signer_key_id": "ARKHE-BOOT-SIGNING-KEY",
        "kernel_cmdline_effective": "ro lockdown=integrity quiet",
        "kernel_lockdown_mode": "integrity",
        "kernel_module_enforcement_state": "ENFORCED_SIGNED_ONLY",
        "rootfs_integrity_state": "VERIFIED",
        "tpm_hash_bank": "SHA-256",
        "tpm_pcr_profile_ref": "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
        "tpm_pcr_profile_status": "FROZEN",
        "event_log": events,
        "quote": {
            "ak_id": ak_id,
            "ak_key_role": "ARKHE-ATTESTATION-AK",
            "ak_cert_chain_verified": True,
            "qualifying_nonce_hex": nonce_hex,
            "pcr_composite_digest": composite,
            "signature_hex": sig_hex,
        },
        "anti_rollback_status": "NOT_ENFORCED",
        "hardware_monotonic_counter_validated": False,
    }
    return evidence, rim, nonce_hex


def _make_synthetic_valid_dns_manifest() -> dict[str, Any]:
    """Constrói manifesto sintético válido de DNSValidationManifest (37/37 PASS)."""
    sample_a = "a" * 64
    sample_b = "b" * 64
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
                    "sha256": sample_a,
                    "size_bytes": 512,
                    "captured_at_utc": "2026-12-30T10:00:05Z",
                    "command": "drill @127.0.0.53 fqdn_hash:abc12345",
                    "exit_code": 0,
                    "redaction_applied": True,
                }
            ],
        }
        for test_id in ALL_37_DNS_VALIDATION_TEST_IDS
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
            "image_sha256": sample_b,
            "image_signature_status": "VERIFIED",
            "IMAGE_IDENTITY_VERIFIED": True,
            "PACKAGE_PROVENANCE_VERIFIED": True,
            "EVIDENCE_INTEGRITY_VERIFIED": True,
        },
        "evidence_root": "/var/lib/arkhe-dns-validation/",
        "tests": tests,
        "verdict": "VALIDATION_PASS",
    }


def _expect_state(
    violations: list[Violation],
    case_id: str,
    actual: str,
    expected: str,
) -> None:
    if actual != expected:
        violations.append(
            Violation(
                "self_test_tpm2_boot_rim",
                f"SELF_TEST_{case_id}",
                f"caso {case_id}: esperado {expected!r}, obtido {actual!r}",
            )
        )


def run_self_test_tpm2_boot_rim() -> list[Violation]:
    """Executa vetores positivos e negativos de replay TPM 2.0 SHA-256 e Quote/nonce/AK."""
    violations: list[Violation] = []
    base_evidence, base_rim, nonce_hex = _build_synthetic_valid_boot_bundle()

    # 1. Caminho feliz + anti-replay de nonce
    consumed: set[str] = set()
    _expect_state(
        violations,
        "VALID_BUNDLE",
        evaluate_boot_rim_state(
            base_evidence, base_rim, expected_nonce_hex=nonce_hex, consumed_nonces=consumed
        ),
        "VERIFIED_WITHIN_SCOPE",
    )
    _expect_state(
        violations,
        "NONCE_REPLAY",
        evaluate_boot_rim_state(
            base_evidence, base_rim, expected_nonce_hex=nonce_hex, consumed_nonces=consumed
        ),
        "REJECTED",
    )

    # 2. Modo RECOVERY autenticado nunca promove para VERIFIED_WITHIN_SCOPE
    rec_ev = copy.deepcopy(base_evidence)
    rec_ev["boot_mode"] = "RECOVERY"
    rec_ev["uki_signer_key_id"] = "ARKHE-RECOVERY-SIGNING-KEY"
    rec_ev["recovery_independent_of_agi_go"] = True
    rec_ev["recovery_independent_of_network"] = True
    _expect_state(
        violations,
        "RECOVERY_BOOTED",
        evaluate_boot_rim_state(rec_ev, base_rim, expected_nonce_hex=nonce_hex),
        "RECOVERY_BOOTED",
    )

    # 3. PCR_PROFILE=NOT_SPECIFIED -> INDETERMINATE
    unfrozen_ev = copy.deepcopy(base_evidence)
    unfrozen_rim = copy.deepcopy(base_rim)
    unfrozen_ev["tpm_pcr_profile_status"] = "NOT_SPECIFIED"
    unfrozen_rim["pcr_profile_status"] = "NOT_SPECIFIED"
    _expect_state(
        violations,
        "PCR_PROFILE_NOT_SPECIFIED",
        evaluate_boot_rim_state(unfrozen_ev, unfrozen_rim, expected_nonce_hex=nonce_hex),
        "INDETERMINATE",
    )

    # 4. Downgrade SHA-1, truncamento, fora de ordem e adulteração do Event Log
    sha1_ev = copy.deepcopy(base_evidence)
    sha1_ev["tpm_hash_bank"] = "SHA-1"
    _expect_state(
        violations,
        "SHA1_DOWNGRADE",
        evaluate_boot_rim_state(sha1_ev, base_rim, expected_nonce_hex=nonce_hex),
        "REJECTED",
    )

    trunc_ev = copy.deepcopy(base_evidence)
    trunc_ev["event_log"][-1]["truncated"] = True
    _expect_state(
        violations,
        "TRUNCATED_EVENT_LOG",
        evaluate_boot_rim_state(trunc_ev, base_rim, expected_nonce_hex=nonce_hex),
        "INDETERMINATE",
    )

    reordered_ev = copy.deepcopy(base_evidence)
    reordered_ev["event_log"][1]["sequence_index"] = 9
    _expect_state(
        violations,
        "REORDERED_EVENT_LOG",
        evaluate_boot_rim_state(reordered_ev, base_rim, expected_nonce_hex=nonce_hex),
        "REJECTED",
    )

    tampered_ev = copy.deepcopy(base_evidence)
    tampered_ev["event_log"][2]["digest_sha256"] = _sha256_hex(b"tampered-uki-event")
    _expect_state(
        violations,
        "TAMPERED_EVENT_LOG",
        evaluate_boot_rim_state(tampered_ev, base_rim, expected_nonce_hex=nonce_hex),
        "REJECTED",
    )

    # 5. Nonce curto, assinatura inválida, cadeia AK não verificada e uso cruzado de chaves
    short_nonce_ev = copy.deepcopy(base_evidence)
    short_nonce_ev["quote"]["qualifying_nonce_hex"] = "deadbeef"
    _expect_state(
        violations,
        "SHORT_NONCE",
        evaluate_boot_rim_state(short_nonce_ev, base_rim, expected_nonce_hex="deadbeef"),
        "REJECTED",
    )

    bad_sig_ev = copy.deepcopy(base_evidence)
    bad_sig_ev["quote"]["signature_hex"] = "0" * 64
    _expect_state(
        violations,
        "BAD_QUOTE_SIGNATURE",
        evaluate_boot_rim_state(bad_sig_ev, base_rim, expected_nonce_hex=nonce_hex),
        "REJECTED",
    )

    unverified_ak_ev = copy.deepcopy(base_evidence)
    unverified_ak_ev["quote"]["ak_cert_chain_verified"] = False
    _expect_state(
        violations,
        "UNVERIFIED_AK_CHAIN",
        evaluate_boot_rim_state(unverified_ak_ev, base_rim, expected_nonce_hex=nonce_hex),
        "INDETERMINATE",
    )

    wrong_key_ev = copy.deepcopy(base_evidence)
    wrong_key_ev["uki_signer_key_id"] = "ARKHE-REPOSITORY-KEY"
    _expect_state(
        violations,
        "KEY_ROLE_MISUSE",
        evaluate_boot_rim_state(wrong_key_ev, base_rim, expected_nonce_hex=nonce_hex),
        "REJECTED",
    )

    # 6. Corrupção crítica -> RECOVERY_REQUIRED e anti-rollback sem contador -> REJECTED
    corrupt_boot_ev = copy.deepcopy(base_evidence)
    corrupt_boot_ev["bootloader_chain_status"] = "CORRUPTED"
    _expect_state(
        violations,
        "CORRUPTED_BOOTLOADER",
        evaluate_boot_rim_state(corrupt_boot_ev, base_rim, expected_nonce_hex=nonce_hex),
        "RECOVERY_REQUIRED",
    )

    bad_ar_ev = copy.deepcopy(base_evidence)
    bad_ar_ev["anti_rollback_status"] = "ENFORCED"
    bad_ar_ev["hardware_monotonic_counter_validated"] = False
    _expect_state(
        violations,
        "ANTI_ROLLBACK_NO_HW_COUNTER",
        evaluate_boot_rim_state(bad_ar_ev, base_rim, expected_nonce_hex=nonce_hex),
        "REJECTED",
    )

    return violations


def run_self_test_f0_negative() -> list[Violation]:
    """Valida que mutações adversariais em travas F0 são detectadas em modo fail-closed."""
    violations: list[Violation] = []
    mutated = {
        "phase": "F0",
        "epistemic_status": "ARCHITECTURE_DRAFT_NOT_AUTHORIZED",
        "lock_states": dict(EXPECTED_F0_LOCK_STATES, IMPLEMENTATION="AUTHORIZED"),
        "blockers": [{"id": f"AL-B{i:02d}", "status": "BLOCKED"} for i in range(1, 11)],
        "variants": [{"code": f"V{i}", "status": "IMAGE_BUILD=NOT_AUTHORIZED"} for i in range(5)],
    }
    detected = validate_f0_baseline_data(mutated)
    if not any(v.code == "F0_LOCK_VIOLATION" for v in detected):
        violations.append(
            Violation(
                "self_test_f0_negative",
                "F0_MUTATION_NOT_CAUGHT",
                "mutação adversarial IMPLEMENTATION=AUTHORIZED não foi bloqueada",
            )
        )
    return violations


def run_self_test_dns_schemas(repo_root: Path) -> list[Violation]:
    """Valida fixture positiva e 4 mutações negativas contra ARKHE-LINUX-DNS-SCHEMAS-v0.1."""
    violations: list[Violation] = []
    try:
        schema = load_strict_json(repo_root / DNS_CONSOLIDATED_SCHEMA_REL)
    except ValueError as exc:
        return [Violation("self_test_dns_schemas", "DNS_SCHEMA_LOAD_ERROR", str(exc))]

    valid_manifest = _make_synthetic_valid_dns_manifest()
    positive_errors = validate_dns_payload_against_schema(valid_manifest, schema)
    if positive_errors:
        violations.append(
            Violation(
                "self_test_dns_schemas",
                "DNS_POSITIVE_FIXTURE_FAILED",
                f"fixture positiva DNSValidationManifest falhou: {positive_errors[0].message}",
            )
        )

    # Negativo 1: campo desconhecido (additionalProperties: false)
    unknown_field = copy.deepcopy(valid_manifest)
    unknown_field["unexpected_extra_field"] = True
    if not validate_dns_payload_against_schema(unknown_field, schema):
        violations.append(
            Violation(
                "self_test_dns_schemas",
                "DNS_UNKNOWN_FIELD_ACCEPTED",
                "schema DNS aceitou campo desconhecido em violação a additionalProperties: false",
            )
        )

    # Negativo 2: FQDN cru em evidência
    raw_fqdn = copy.deepcopy(valid_manifest)
    raw_fqdn["tests"][0]["evidence"][0]["command"] = "drill @127.0.0.53 secret.example.com"
    if not validate_dns_payload_against_schema(raw_fqdn, schema):
        violations.append(
            Violation(
                "self_test_dns_schemas",
                "DNS_RAW_FQDN_ACCEPTED",
                "schema DNS aceitou FQDN cru não redigido",
            )
        )

    # Negativo 3: NOT_RUN com exit_code fabricado
    not_run_with_exit = copy.deepcopy(valid_manifest)
    not_run_with_exit["tests"][0]["status"] = "NOT_RUN"
    not_run_with_exit["tests"][0]["exit_code"] = 0
    not_run_with_exit["verdict"] = "VALIDATION_INCOMPLETE"
    if not validate_dns_payload_against_schema(not_run_with_exit, schema):
        violations.append(
            Violation(
                "self_test_dns_schemas",
                "DNS_NOT_RUN_EXIT_CODE_ACCEPTED",
                "schema DNS aceitou teste NOT_RUN com exit_code fabricado",
            )
        )

    # Negativo 4: promoção prematura de VALIDATION_PASS com teste FAIL
    premature_pass = copy.deepcopy(valid_manifest)
    premature_pass["tests"][0]["status"] = "FAIL"
    premature_pass["tests"][0]["exit_code"] = 1
    premature_pass["tests"][0]["reason"] = "falha simulada"
    if not validate_dns_payload_against_schema(premature_pass, schema):
        violations.append(
            Violation(
                "self_test_dns_schemas",
                "DNS_PREMATURE_PASS_ACCEPTED",
                "schema DNS aceitou VALIDATION_PASS contendo teste com status FAIL",
            )
        )

    return violations


# ---------------------------------------------------------------------------
# CLI principal
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    """Constrói o parser CLI do verificador offline ARKHE-LINUX."""
    parser = argparse.ArgumentParser(
        prog="verify_arkhe_linux_contracts.py",
        description=(
            "Verificador CLI offline fail-closed para travas F0, Boot RIM (replay TPM 2.0 "
            "SHA-256 + Quote/nonce/AK) e schemas/manifestos DNS do ARKHE-LINUX."
        ),
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Raiz do repositório arkhe-os (padrão: inferido pela localização do script).",
    )
    parser.add_argument(
        "--check-locks",
        action="store_true",
        help="Valida em disco (somente leitura) todas as travas F0, Boot RIM e schemas/contratos DNS.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Executa auto-testes determinísticos em memória (TPM 2.0 SHA-256, F0 negativo e DNS).",
    )
    parser.add_argument(
        "--dns-manifest",
        type=Path,
        default=None,
        help="Valida um arquivo JSON de manifesto/inventário/política DNS contra o schema Draft 2020-12.",
    )
    parser.add_argument(
        "--boot-rim-bundle",
        type=Path,
        default=None,
        help="Avalia um arquivo JSON {evidence, rim, expected_nonce_hex} via replay TPM 2.0 SHA-256.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite relatório estruturado determinístico em JSON na saída padrão.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI fail-closed (compatível com `python3 -O`)."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    modes: list[str] = []
    if args.check_locks:
        modes.append("check-locks")
    if args.self_test:
        modes.append("self-test")
    if args.dns_manifest is not None:
        modes.append("dns-manifest")
    if args.boot_rim_bundle is not None:
        modes.append("boot-rim-bundle")

    if not modes:
        msg = (
            "FAIL_CLOSED: informe ao menos um modo de verificação "
            "(--check-locks, --self-test, --dns-manifest ou --boot-rim-bundle)."
        )
        if args.json:
            print(
                json.dumps(
                    {
                        "schema_version": REPORT_SCHEMA_VERSION,
                        "passed": False,
                        "status": "FAIL_CLOSED",
                        "modes": [],
                        "checks": {},
                        "violations": [
                            Violation("cli", "NO_MODE_SELECTED", msg).to_dict(),
                        ],
                    },
                    indent=2,
                    sort_keys=True,
                    ensure_ascii=False,
                )
            )
        else:
            print(msg, file=sys.stderr)
        return 1

    repo_root = args.repo_root.resolve()
    checks: dict[str, str] = {}
    violations: list[Violation] = []

    if args.check_locks:
        f0_v = check_f0_locks_on_disk(repo_root)
        checks["f0_locks"] = "PASS" if not f0_v else "FAIL"
        violations.extend(f0_v)

        rim_v = check_boot_rim_locks_on_disk(repo_root)
        checks["boot_rim_locks"] = "PASS" if not rim_v else "FAIL"
        violations.extend(rim_v)

        dns_v = check_dns_schemas_and_locks_on_disk(repo_root)
        checks["dns_schemas_and_locks"] = "PASS" if not dns_v else "FAIL"
        violations.extend(dns_v)

    if args.self_test:
        tpm_v = run_self_test_tpm2_boot_rim()
        checks["self_test_tpm2_boot_rim"] = "PASS" if not tpm_v else "FAIL"
        violations.extend(tpm_v)

        f0_neg_v = run_self_test_f0_negative()
        checks["self_test_f0_negative"] = "PASS" if not f0_neg_v else "FAIL"
        violations.extend(f0_neg_v)

        dns_st_v = run_self_test_dns_schemas(repo_root)
        checks["self_test_dns_schemas"] = "PASS" if not dns_st_v else "FAIL"
        violations.extend(dns_st_v)

    if args.dns_manifest is not None:
        manifest_v: list[Violation] = []
        try:
            schema = load_strict_json(repo_root / DNS_CONSOLIDATED_SCHEMA_REL)
            payload = load_strict_json(args.dns_manifest)
        except ValueError as exc:
            manifest_v.append(Violation("dns_manifest", "DNS_MANIFEST_LOAD_ERROR", str(exc)))
        else:
            manifest_v.extend(validate_dns_payload_against_schema(payload, schema))
        checks["dns_manifest"] = "PASS" if not manifest_v else "FAIL"
        violations.extend(manifest_v)

    if args.boot_rim_bundle is not None:
        bundle_v: list[Violation] = []
        try:
            bundle = load_strict_json(args.boot_rim_bundle)
        except ValueError as exc:
            bundle_v.append(Violation("boot_rim_bundle", "BOOT_RIM_BUNDLE_LOAD_ERROR", str(exc)))
        else:
            expected_nonce = bundle.get("expected_nonce_hex")
            if not isinstance(expected_nonce, str) or not expected_nonce:
                bundle_v.append(
                    Violation(
                        "boot_rim_bundle",
                        "BOOT_RIM_NONCE_MISSING",
                        "campo obrigatório 'expected_nonce_hex' ausente ou inválido",
                    )
                )
            else:
                state = evaluate_boot_rim_state(
                    bundle.get("evidence", {}),
                    bundle.get("rim", {}),
                    expected_nonce_hex=expected_nonce,
                )
                if state != "VERIFIED_WITHIN_SCOPE":
                    bundle_v.append(
                        Violation(
                            "boot_rim_bundle",
                            f"BOOT_RIM_STATE_{state}",
                            f"avaliação Boot RIM resultou em {state} (esperado VERIFIED_WITHIN_SCOPE)",
                        )
                    )
        checks["boot_rim_bundle"] = "PASS" if not bundle_v else "FAIL"
        violations.extend(bundle_v)

    passed = len(violations) == 0
    report = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "passed": passed,
        "status": "PASS" if passed else "FAIL_CLOSED",
        "modes": modes,
        "checks": checks,
        "violations": [v.to_dict() for v in violations],
    }

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False))
    elif passed:
        print(
            f"OK: verificador ARKHE-LINUX aprovado ({', '.join(modes)}; "
            f"{len(checks)} verificação(ões))."
        )
    else:
        print(
            f"FAIL_CLOSED: verificador ARKHE-LINUX detectou {len(violations)} violação(ões):",
            file=sys.stderr,
        )
        for v in violations:
            print(f"  - [{v.category}/{v.code}] {v.message}", file=sys.stderr)

    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
