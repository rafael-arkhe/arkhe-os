#!/usr/bin/env python3
"""Validador determinístico fail-closed do portão Fase 1 Android 17 QPR2 + GKI.

Foco estrito na trilha `dHi93Ie89Sc` (`rafael-arkhe/arkhe-os`):
1. Validador de lock QPR2 (`A17-B09`): valida formato XML e integridade `SHA-256`
   de `android17-qpr2-locked.xml`, rejeitando qualquer `<project>` com `revision`
   ausente ou fora de SHA-1 completo de 40 caracteres hexadecimais, e reportando
   `FULL_REPOSITORY_REVISION_LOCK_PENDING` quando o manifesto ainda não foi fornecido.
2. Pré-checagem Soong/AIDL (`A17-B02`/`A17-B10`): valida estaticamente
   `device/arkhe/common/aidl/Android.bp` (`unstable: true`, ausência de
   `stability: "vintf"`, `vendor_available`, `product_available`, `apex_available`
   e `ndk_platform`) e os 9 arquivos `.aidl` do pacote `com.arkhe.android.update`
   (`progressPermille` em `-1 | 0..1000` ou baseline `progressPercent`, 18 estados
   `IDLE..QUARANTINED` sem `PAYLOAD_APPLICATION_COMPLETE`, zero métodos de
   escrita ou controle de slot/boot/OTA).
3. Guarda de não-interferência GKI/KMI (`A17-B03`): verifica que nenhum arquivo
   sob `kernel/`, `system/update_engine/` ou política específica de dispositivo
   (`Pixel`, `Tensor`, `Snapdragon`, `MediaTek`) existe na árvore ou foi modificado.

Travas de não-autorização preservadas:
- `DEVICE_TARGET_NOT_SELECTED`
- `SERVICE_IMPLEMENTATION_NOT_AUTHORIZED`
- `GKI_MODIFICATION_NOT_AUTHORIZED`
- `AIDL_COMPILATION_NOT_RUN`
- `FREEZE_NOT_AUTHORIZED`

Observação operacional: não utiliza `assert` em lógica de validação (seguro sob `python3 -O`).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ACTIVE_LOCKS: tuple[str, ...] = (
    "DEVICE_TARGET_NOT_SELECTED",
    "SERVICE_IMPLEMENTATION_NOT_AUTHORIZED",
    "GKI_MODIFICATION_NOT_AUTHORIZED",
    "AIDL_COMPILATION_NOT_RUN",
    "FREEZE_NOT_AUTHORIZED",
)

LOCK_PENDING_CODE = "FULL_REPOSITORY_REVISION_LOCK_PENDING"

PHASE1_CONTRACTS_DOC_REL = Path(
    "docs/contracts/ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1.md"
)
PHASE1_BLOCKERS_SECTION_TITLE = "10. Matriz de Bloqueios (A17-B01..B12)"
EXPECTED_PHASE1_BLOCKER_IDS: tuple[str, ...] = tuple(f"A17-B{i:02d}" for i in range(1, 13))
PHASE1_BLOCKER_REQUIRED_LOCKS: dict[str, str] = {
    "A17-B01": "DEVICE_TARGET_NOT_SELECTED",
    "A17-B02": "AIDL_COMPILATION_NOT_RUN",
    "A17-B03": "GKI_MODIFICATION_NOT_AUTHORIZED",
    "A17-B04": "SERVICE_IMPLEMENTATION_NOT_AUTHORIZED",
    "A17-B05": "SERVICE_IMPLEMENTATION_NOT_AUTHORIZED",
    "A17-B06": "SERVICE_IMPLEMENTATION_NOT_AUTHORIZED",
    "A17-B07": "DEVICE_TARGET_NOT_SELECTED",
    "A17-B08": "DEVICE_TARGET_NOT_SELECTED",
    "A17-B09": LOCK_PENDING_CODE,
    "A17-B10": "AIDL_COMPILATION_NOT_RUN",
    "A17-B11": "SERVICE_IMPLEMENTATION_NOT_AUTHORIZED",
    "A17-B12": "FREEZE_NOT_AUTHORIZED",
}

AIDL_ROOT_REL = Path("device/arkhe/common/aidl")
ANDROID_BP_REL = AIDL_ROOT_REL / "Android.bp"
AIDL_PKG_DIR_REL = AIDL_ROOT_REL / "aidl/com/arkhe/android/update"
EXPECTED_PACKAGE = "com.arkhe.android.update"
EXPECTED_MODULE_NAME = "arkhe_android_update_aidl"

EXPECTED_AIDL_FILES: tuple[str, ...] = (
    "ArkheError.aidl",
    "ArkheUpdateState.aidl",
    "ArkheUpdateEventType.aidl",
    "ArkheServiceHealth.aidl",
    "UpdateEvent.aidl",
    "UpdateSnapshot.aidl",
    "IUpdateObserver.aidl",
    "IArkheUpdateCallback.aidl",
    "IUpdateManager.aidl",
)

EXPECTED_STATES: tuple[str, ...] = (
    "IDLE",
    "CHECKING_FOR_UPDATE",
    "UPDATE_AVAILABLE",
    "DOWNLOADING",
    "VERIFYING",
    "FINALIZING",
    "UPDATED_NEED_REBOOT",
    "REPORTING_ERROR_EVENT",
    "ATTEMPTING_ROLLBACK",
    "DISABLED",
    "NEED_PERMISSION_TO_UPDATE",
    "CLEANUP_PREVIOUS_UPDATE",
    "BOOT_EVIDENCE_PENDING",
    "BOOT_VERIFIED",
    "PERSISTENCE_FAILED",
    "DEGRADED_OBSERVATION",
    "FAIL_CLOSED_HALT",
    "QUARANTINED",
)

FORBIDDEN_ANDROID_BP_PROPERTIES: tuple[str, ...] = (
    "stability",
    "vendor_available",
    "product_available",
    "apex_available",
    "ndk_platform",
)

FORBIDDEN_MUTATION_METHOD_PREFIXES: tuple[str, ...] = (
    "apply",
    "boot",
    "cancel",
    "commit",
    "delete",
    "erase",
    "execute",
    "flash",
    "format",
    "install",
    "mark",
    "mutate",
    "reboot",
    "reset",
    "rollback",
    "set",
    "slot",
    "start",
    "stop",
    "switch",
    "trigger",
    "write",
)

FORBIDDEN_MUTATION_SUBSTRINGS: tuple[str, ...] = (
    "applypayload",
    "markboot",
    "reboot",
    "setactive",
    "setslot",
    "switchslot",
    "writeslot",
)

FORBIDDEN_IMPL_EXTENSIONS: frozenset[str] = frozenset(
    {".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".java", ".kt", ".te"}
)

FORBIDDEN_DEVICE_SOC_TOKENS: tuple[str, ...] = (
    "pixel",
    "tensor",
    "snapdragon",
    "mediatek",
)

FORBIDDEN_SOC_OR_GKI_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("referência a kernel/", re.compile(r"\bkernel/", re.IGNORECASE)),
    ("referência a system/update_engine/", re.compile(r"system/update_engine/", re.IGNORECASE)),
    ("referência a Pixel", re.compile(r"\bpixel\b", re.IGNORECASE)),
    ("referência a Tensor", re.compile(r"\btensor\b", re.IGNORECASE)),
    ("referência a Snapdragon", re.compile(r"\bsnapdragon\b", re.IGNORECASE)),
    ("referência a MediaTek", re.compile(r"\bmediatek\b", re.IGNORECASE)),
)

SHA1_HEX_RE = re.compile(r"^[0-9a-fA-F]{40}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SHA256SUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})(?:\s+\*?(.+))?$")


class Phase1GateError(ValueError):
    """Erro fail-closed lançado quando o portão Fase 1 Android 17 falha."""


@dataclass(frozen=True)
class GateCheckResult:
    """Resultado estruturado de uma checagem determinística do portão Fase 1."""

    gate_id: str
    name: str
    status: str  # "PASS", "PENDING", "FAIL"
    code: str
    errors: tuple[str, ...]
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate_id": self.gate_id,
            "name": self.name,
            "status": self.status,
            "code": self.code,
            "errors": list(self.errors),
            "details": self.details,
        }


@dataclass(frozen=True)
class Phase1BlockerEntry:
    """Entrada individual reconciliada da Matriz de Bloqueios (Seção 10)."""

    id: str
    blocker: str
    precondition: str
    status: str
    required_lock: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "blocker": self.blocker,
            "precondition": self.precondition,
            "status": self.status,
            "required_lock": self.required_lock,
        }


@dataclass(frozen=True)
class Phase1BlockersReport:
    """Resumo reconciliado dos 12 bloqueios `A17-B01..A17-B12` da Fase 1."""

    source_document: str
    section: str
    total_count: int
    blocked_count: int
    summary: str
    reconciled: bool
    blockers: tuple[Phase1BlockerEntry, ...]
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_document": self.source_document,
            "section": self.section,
            "total_count": self.total_count,
            "blocked_count": self.blocked_count,
            "summary": self.summary,
            "reconciled": self.reconciled,
            "blockers": [entry.to_dict() for entry in self.blockers],
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class SelfTestVectorResult:
    """Resultado individual de uma fixture positiva ou negativa do `--self-test`."""

    name: str
    gate_id: str
    expectation: str  # "POSITIVE" ou "NEGATIVE"
    passed: bool
    details: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "gate_id": self.gate_id,
            "expectation": self.expectation,
            "passed": self.passed,
            "details": self.details,
        }


@dataclass(frozen=True)
class SelfTestReport:
    """Relatório determinístico do modo `--self-test` (compatível com `python3 -O`)."""

    mode: str
    passed: bool
    active_locks: tuple[str, ...]
    phase1_blockers: Phase1BlockersReport
    checks: tuple[SelfTestVectorResult, ...]
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "passed": self.passed,
            "active_locks": list(self.active_locks),
            "phase1_blockers": self.phase1_blockers.to_dict(),
            "checks": [check.to_dict() for check in self.checks],
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class Phase1GateReport:
    """Relatório consolidado das checagens fail-closed e bloqueios da Fase 1."""

    repo_root: str
    passed: bool
    active_locks: tuple[str, ...]
    phase1_blockers: Phase1BlockersReport
    checks: tuple[GateCheckResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo_root": self.repo_root,
            "passed": self.passed,
            "active_locks": list(self.active_locks),
            "phase1_blockers": self.phase1_blockers.to_dict(),
            "checks": [check.to_dict() for check in self.checks],
        }


def _strip_comments(text: str) -> str:
    """Remove comentários de bloco /* ... */ e de linha // ... para análise estática."""
    no_block = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", no_block)


def _extract_brace_body(code: str, header_pattern: str, context: str) -> str:
    """Extrai o corpo entre chaves de uma declaração AIDL."""
    match = re.search(header_pattern, code, flags=re.MULTILINE)
    if not match:
        raise ValueError(f"declaração esperada não encontrada em {context}")
    start_brace = code.find("{", match.end() - 1)
    if start_brace == -1:
        raise ValueError(f"bloco '{{' não encontrado em {context}")
    end_brace = code.find("}", start_brace + 1)
    if end_brace == -1:
        raise ValueError(f"bloco '}}' não encontrado em {context}")
    return code[start_brace + 1 : end_brace]


def validate_progress_permille(value: int) -> bool:
    """Valida domínio fechado de `progressPermille`: `-1` (indisponível) ou `0..1000`."""
    if isinstance(value, bool) or not isinstance(value, int):
        return False
    return value == -1 or 0 <= value <= 1000


def _parse_sha256_file(sha256_path: Path, expected_filename: str, errors: list[str]) -> str | None:
    """Lê e valida um arquivo no formato `sha256sum`."""
    if not sha256_path.is_file():
        errors.append(f"A17-B09: arquivo de digest SHA-256 ausente: {sha256_path}")
        return None

    lines = [
        line.strip()
        for line in sha256_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if len(lines) != 1:
        errors.append(
            f"A17-B09: arquivo SHA-256 deve conter exatamente 1 linha válida, encontrado {len(lines)}"
        )
        return None

    match = SHA256SUM_LINE_RE.fullmatch(lines[0])
    if not match:
        errors.append(f"A17-B09: formato inválido no arquivo SHA-256: {lines[0]!r}")
        return None

    digest = match.group(1).lower()
    listed_name = match.group(2)
    if listed_name is not None:
        clean_name = Path(listed_name.strip()).name
        if clean_name != expected_filename:
            errors.append(
                f"A17-B09: nome de arquivo no .sha256 ({clean_name!r}) diverge do manifesto ({expected_filename!r})"
            )
    return digest


def validate_qpr2_lock(
    locked_manifest_path: Path | None = None,
    sha256_path: Path | None = None,
    expected_sha256: str | None = None,
    *,
    require_lock: bool = False,
) -> GateCheckResult:
    """Checagem 1 (`A17-B09`): valida `android17-qpr2-locked.xml` + `sha256`."""
    if locked_manifest_path is None:
        if sha256_path is not None or expected_sha256 is not None:
            return GateCheckResult(
                gate_id="A17-B09",
                name="qpr2_manifest_lock",
                status="FAIL",
                code=LOCK_PENDING_CODE,
                errors=(
                    "A17-B09: digest SHA-256 fornecido sem o arquivo android17-qpr2-locked.xml",
                ),
                details={"status_token": LOCK_PENDING_CODE, "locked_manifest": None},
            )
        if require_lock:
            return GateCheckResult(
                gate_id="A17-B09",
                name="qpr2_manifest_lock",
                status="FAIL",
                code=LOCK_PENDING_CODE,
                errors=(
                    "A17-B09: manifesto travado android17-qpr2-locked.xml obrigatório e não fornecido "
                    f"({LOCK_PENDING_CODE})",
                ),
                details={"status_token": LOCK_PENDING_CODE, "locked_manifest": None},
            )
        return GateCheckResult(
            gate_id="A17-B09",
            name="qpr2_manifest_lock",
            status="PENDING",
            code=LOCK_PENDING_CODE,
            errors=(),
            details={"status_token": LOCK_PENDING_CODE, "locked_manifest": None},
        )

    if not locked_manifest_path.is_file():
        if require_lock or sha256_path is not None or expected_sha256 is not None:
            return GateCheckResult(
                gate_id="A17-B09",
                name="qpr2_manifest_lock",
                status="FAIL",
                code=LOCK_PENDING_CODE,
                errors=(
                    f"A17-B09: manifesto travado não encontrado em {locked_manifest_path} "
                    f"({LOCK_PENDING_CODE})",
                ),
                details={
                    "status_token": LOCK_PENDING_CODE,
                    "locked_manifest": str(locked_manifest_path),
                },
            )
        return GateCheckResult(
            gate_id="A17-B09",
            name="qpr2_manifest_lock",
            status="PENDING",
            code=LOCK_PENDING_CODE,
            errors=(),
            details={
                "status_token": LOCK_PENDING_CODE,
                "locked_manifest": str(locked_manifest_path),
            },
        )

    errors: list[str] = []
    raw_bytes = locked_manifest_path.read_bytes()
    if not raw_bytes.strip():
        errors.append("A17-B09: arquivo android17-qpr2-locked.xml está vazio")

    actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    effective_sha256_path = sha256_path
    if effective_sha256_path is None and expected_sha256 is None:
        sibling = locked_manifest_path.with_name(f"{locked_manifest_path.name}.sha256")
        if sibling.is_file():
            effective_sha256_path = sibling
        else:
            errors.append(
                "A17-B09: digest SHA-256 obrigatório ausente (forneça --locked-manifest-sha256, "
                "--expected-sha256 ou arquivo irmão .sha256)"
            )

    if effective_sha256_path is not None:
        file_digest = _parse_sha256_file(effective_sha256_path, locked_manifest_path.name, errors)
        if file_digest is not None and not hmac.compare_digest(actual_sha256, file_digest):
            errors.append(
                f"A17-B09: divergência de SHA-256 do manifesto: esperado {file_digest}, calculado {actual_sha256}"
            )

    if expected_sha256 is not None:
        clean_expected = expected_sha256.strip().lower()
        if not SHA256_HEX_RE.fullmatch(clean_expected):
            errors.append(
                f"A17-B09: expected_sha256 inválido (esperado 64 hex): {expected_sha256!r}"
            )
        elif not hmac.compare_digest(actual_sha256, clean_expected):
            errors.append(
                f"A17-B09: divergência de SHA-256 esperado: esperado {clean_expected}, calculado {actual_sha256}"
            )

    project_count = 0
    try:
        xml_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"A17-B09: manifesto XML não está em UTF-8 válido: {exc}")
        xml_text = ""

    if xml_text:
        if "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
            errors.append("A17-B09: declarações DOCTYPE/ENTITY são proibidas no manifesto travado")
        else:
            try:
                root = ET.fromstring(xml_text)
            except ET.ParseError as exc:
                errors.append(f"A17-B09: XML malformado em {locked_manifest_path.name}: {exc}")
                root = None

            if root is not None:
                if root.tag != "manifest":
                    errors.append(
                        f"A17-B09: elemento raiz esperado <manifest>, encontrado <{root.tag}>"
                    )

                includes = root.findall(".//include")
                if includes:
                    errors.append(
                        f"A17-B09: elemento <include> proibido em manifesto travado ({len(includes)} encontrado(s))"
                    )

                projects = root.findall(".//project")
                project_count = len(projects)
                if project_count == 0:
                    errors.append("A17-B09: manifesto travado não declara nenhum <project>")

                seen_paths: set[str] = set()
                for idx, proj in enumerate(projects):
                    name = (proj.attrib.get("name") or "").strip()
                    path = (proj.attrib.get("path") or name).strip()
                    revision = (proj.attrib.get("revision") or "").strip()
                    proj_label = name or path or f"project[{idx}]"

                    if not name:
                        errors.append(f"A17-B09: <project> #{idx} sem atributo 'name'")
                    if path:
                        if path in seen_paths:
                            errors.append(
                                f"A17-B09: atributo 'path' duplicado no manifesto: {path}"
                            )
                        seen_paths.add(path)

                    if not revision:
                        errors.append(
                            f"A17-B09: projeto {proj_label!r} sem atributo 'revision' fixado em SHA-1"
                        )
                    elif not SHA1_HEX_RE.fullmatch(revision):
                        errors.append(
                            f"A17-B09: projeto {proj_label!r} com 'revision' não fixada em SHA-1 "
                            f"completo de 40 caracteres hex: {revision!r}"
                        )

    status = "FAIL" if errors else "PASS"
    return GateCheckResult(
        gate_id="A17-B09",
        name="qpr2_manifest_lock",
        status=status,
        code="FAIL_CLOSED" if errors else "OK",
        errors=tuple(errors),
        details={
            "locked_manifest": str(locked_manifest_path),
            "sha256": actual_sha256,
            "project_count": project_count,
        },
    )


def _validate_android_bp_precheck(bp_path: Path, errors: list[str]) -> None:
    if not bp_path.is_file():
        errors.append(f"A17-B02: Android.bp ausente em {ANDROID_BP_REL.as_posix()}")
        return

    raw = bp_path.read_text(encoding="utf-8")
    code = _strip_comments(raw)

    if not re.search(r"\baidl_interface\s*\{", code):
        errors.append("A17-B02: módulo aidl_interface ausente em Android.bp")

    if not re.search(rf'\bname\s*:\s*"{re.escape(EXPECTED_MODULE_NAME)}"', code):
        errors.append(f"A17-B02: name esperado {EXPECTED_MODULE_NAME!r} ausente em Android.bp")

    if not re.search(r"\bunstable\s*:\s*true\b", code):
        errors.append("A17-B02: propriedade obrigatória 'unstable: true' ausente em Android.bp")

    if re.search(r"\bunstable\s*:\s*false\b", code):
        errors.append("A17-B02: 'unstable: false' proibido sob FREEZE_NOT_AUTHORIZED")

    for prop in FORBIDDEN_ANDROID_BP_PROPERTIES:
        if prop == "ndk_platform":
            if re.search(r"\bndk_platform\b", code):
                errors.append(
                    "A17-B02: backend legado 'ndk_platform' proibido em Android 13+/17 (usar 'ndk')"
                )
        elif re.search(rf"\b{re.escape(prop)}\s*:", code):
            errors.append(f"A17-B02: propriedade proibida detectada em Android.bp: {prop}")

    if not re.search(r"\bjava\s*:\s*\{\s*enabled\s*:\s*true\s*,?\s*\}", code, flags=re.DOTALL):
        errors.append("A17-B02: backend java com enabled: true ausente em Android.bp")

    if not re.search(r"\bndk\s*:\s*\{\s*enabled\s*:\s*true\s*,?\s*\}", code, flags=re.DOTALL):
        errors.append("A17-B02: backend ndk com enabled: true ausente em Android.bp")

    for filename in EXPECTED_AIDL_FILES:
        expected_src = f"aidl/com/arkhe/android/update/{filename}"
        if f'"{expected_src}"' not in code:
            errors.append(f"A17-B02: arquivo .aidl ausente em srcs do Android.bp: {expected_src}")


def _validate_enum_aidl(path: Path, code: str, errors: list[str]) -> None:
    type_name = path.stem
    if '@Backing(type="int")' not in code:
        errors.append(f'A17-B10: {path.name}: anotação @Backing(type="int") obrigatória ausente')

    try:
        body = _extract_brace_body(code, rf"\benum\s+{re.escape(type_name)}\s*\{{", path.name)
    except ValueError as exc:
        errors.append(f"A17-B10: {exc}")
        return

    members: list[tuple[str, int]] = []
    seen_names: set[str] = set()
    seen_ids: dict[int, str] = {}

    for raw_line in body.splitlines():
        line = raw_line.strip().rstrip(",").strip()
        if not line:
            continue
        match = re.fullmatch(r"([A-Z][A-Z0-9_]*)\s*=\s*(-?\d+)", line)
        if not match:
            errors.append(
                f"A17-B10: {path.name}: membro de enum sem valor inteiro explícito: {line!r}"
            )
            continue
        name, val = match.group(1), int(match.group(2))
        if name in seen_names:
            errors.append(f"A17-B10: {path.name}: nome de enum duplicado: {name}")
        if val in seen_ids:
            errors.append(
                f"A17-B10: {path.name}: ID inteiro duplicado {val} em {name} (já usado por {seen_ids[val]})"
            )
        seen_names.add(name)
        seen_ids[val] = name
        members.append((name, val))

    if type_name == "ArkheUpdateState":
        if "PAYLOAD_APPLICATION_COMPLETE" in seen_names:
            errors.append(
                "A17-B10: ArkheUpdateState.aidl não pode conter PAYLOAD_APPLICATION_COMPLETE"
            )
        expected_pairs = [(state, idx) for idx, state in enumerate(EXPECTED_STATES)]
        if members != expected_pairs:
            errors.append(
                "A17-B10: ArkheUpdateState.aidl deve definir exatamente os 18 estados contíguos "
                f"IDLE=0..QUARANTINED=17 (encontrado {len(members)} estado(s))"
            )
    elif type_name == "ArkheUpdateEventType":
        if "PAYLOAD_APPLICATION_COMPLETE" not in seen_names:
            errors.append(
                "A17-B10: ArkheUpdateEventType.aidl deve conter PAYLOAD_APPLICATION_COMPLETE"
            )


def _validate_parcelable_aidl(path: Path, code: str, errors: list[str]) -> None:
    type_name = path.stem
    try:
        body = _extract_brace_body(code, rf"\bparcelable\s+{re.escape(type_name)}\s*\{{", path.name)
    except ValueError as exc:
        errors.append(f"A17-B10: {exc}")
        return

    fields: dict[str, tuple[str, str]] = {}
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if not line.endswith(";"):
            errors.append(f"A17-B10: {path.name}: declaração de campo sem ';': {line!r}")
            continue
        stmt = line[:-1].strip()
        match = re.fullmatch(
            r"([A-Za-z_][A-Za-z0-9_<>\[\]\.]*)\s+([a-z][A-Za-z0-9_]*)\s*=\s*(.+)",
            stmt,
        )
        if not match:
            errors.append(f"A17-B10: {path.name}: campo sem valor default explícito: {line!r}")
            continue
        field_type, field_name, default_expr = (
            match.group(1),
            match.group(2),
            match.group(3).strip(),
        )
        fields[field_name] = (field_type, default_expr)

    for raw_field in ("rawUpdateEngineStatus", "rawUpdateEngineErrorCode"):
        if raw_field not in fields:
            errors.append(f"A17-B10: {path.name}: campo obrigatório ausente: {raw_field}")
        elif fields[raw_field][1] != "-1":
            errors.append(
                f"A17-B10: {path.name}: {raw_field} deve ter default '-1' (encontrado {fields[raw_field][1]!r})"
            )

    if "progressPermille" in fields:
        ptype, pdefault = fields["progressPermille"]
        if ptype != "int":
            errors.append(
                f"A17-B10: {path.name}: progressPermille deve ser do tipo 'int' (encontrado {ptype!r})"
            )
        else:
            try:
                pval = int(pdefault)
            except ValueError:
                errors.append(
                    f"A17-B10: {path.name}: default inválido para progressPermille: {pdefault!r}"
                )
            else:
                if not validate_progress_permille(pval):
                    errors.append(
                        f"A17-B10: {path.name}: progressPermille fora do domínio -1 | 0..1000: {pval}"
                    )
    elif "progressPercent" in fields:
        ptype, pdefault = fields["progressPercent"]
        if ptype not in {"float", "double"}:
            errors.append(
                f"A17-B10: {path.name}: progressPercent deve ser float/double (encontrado {ptype!r})"
            )
        else:
            clean_num = pdefault.rstrip("fFdD")
            try:
                fval = float(clean_num)
            except ValueError:
                errors.append(
                    f"A17-B10: {path.name}: default inválido para progressPercent: {pdefault!r}"
                )
            else:
                if not math.isfinite(fval) or not (fval == -1.0 or 0.0 <= fval <= 100.0):
                    errors.append(
                        f"A17-B10: {path.name}: progressPercent fora do domínio -1.0 | 0.0..100.0: {fval}"
                    )
    else:
        errors.append(
            f"A17-B10: {path.name}: campo de progresso (progressPermille ou progressPercent) ausente"
        )


def _validate_interface_aidl(path: Path, code: str, errors: list[str]) -> None:
    type_name = path.stem
    expect_oneway = type_name in {"IUpdateObserver", "IArkheUpdateCallback"}

    if expect_oneway:
        header_pattern = rf"\boneway\s+interface\s+{re.escape(type_name)}\s*\{{"
    else:
        if re.search(rf"\boneway\s+interface\s+{re.escape(type_name)}\b", code):
            errors.append(f"A17-B10: {path.name}: interface {type_name} não deve ser oneway")
        header_pattern = rf"\binterface\s+{re.escape(type_name)}\s*\{{"

    try:
        body = _extract_brace_body(code, header_pattern, path.name)
    except ValueError as exc:
        errors.append(f"A17-B10: {exc}")
        return

    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = re.fullmatch(
            r"(?:oneway\s+)?([A-Za-z_][A-Za-z0-9_<>\[\]\.]*)\s+([a-z][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*;",
            line,
        )
        if not match:
            errors.append(f"A17-B10: {path.name}: assinatura de método inválida: {line!r}")
            continue
        method_name = match.group(2)
        lower_name = method_name.lower()
        if any(lower_name.startswith(prefix) for prefix in FORBIDDEN_MUTATION_METHOD_PREFIXES) or (
            any(sub in lower_name for sub in FORBIDDEN_MUTATION_SUBSTRINGS)
        ):
            errors.append(
                f"A17-B10: {path.name}: método proibido de escrita ou controle de slot/boot/OTA: {method_name}"
            )


def validate_soong_aidl_precheck(repo_root: Path) -> GateCheckResult:
    """Checagem 2 (`A17-B02`/`A17-B10`): pré-checagem estática de `Android.bp` e 9 `.aidl`."""
    errors: list[str] = []
    _validate_android_bp_precheck(repo_root / ANDROID_BP_REL, errors)

    pkg_dir = repo_root / AIDL_PKG_DIR_REL
    if not pkg_dir.is_dir():
        errors.append(f"A17-B10: diretório do pacote AIDL ausente: {AIDL_PKG_DIR_REL.as_posix()}")
        actual_names: set[str] = set()
    else:
        actual_names = {p.name for p in pkg_dir.glob("*.aidl")}

    expected_set = set(EXPECTED_AIDL_FILES)
    missing = sorted(expected_set - actual_names)
    extra = sorted(actual_names - expected_set)
    if missing:
        errors.append(f"A17-B10: arquivos .aidl ausentes: {missing}")
    if extra:
        errors.append(f"A17-B10: arquivos .aidl inesperados fora do inventário fechado: {extra}")

    for filename in EXPECTED_AIDL_FILES:
        aidl_path = pkg_dir / filename
        if not aidl_path.is_file():
            continue
        raw = aidl_path.read_text(encoding="utf-8")
        code = _strip_comments(raw)
        if f"package {EXPECTED_PACKAGE};" not in code:
            errors.append(f"A17-B10: {filename}: declaração 'package {EXPECTED_PACKAGE};' ausente")

        if filename.startswith("I"):
            _validate_interface_aidl(aidl_path, code, errors)
        elif filename in {"UpdateEvent.aidl", "UpdateSnapshot.aidl"}:
            _validate_parcelable_aidl(aidl_path, code, errors)
        else:
            _validate_enum_aidl(aidl_path, code, errors)

    device_arkhe_dir = repo_root / "device" / "arkhe"
    if device_arkhe_dir.exists():
        for path in device_arkhe_dir.rglob("*"):
            if path.is_dir() and path.name == "aidl_api":
                errors.append(
                    f"A17-B02: diretório de freeze aidl_api proibido sob FREEZE_NOT_AUTHORIZED: "
                    f"{path.relative_to(repo_root).as_posix()}"
                )
            if path.is_file() and path.suffix in FORBIDDEN_IMPL_EXTENSIONS:
                errors.append(
                    f"A17-B02: arquivo de implementação/política proibido sob "
                    f"SERVICE_IMPLEMENTATION_NOT_AUTHORIZED: {path.relative_to(repo_root).as_posix()}"
                )

    return GateCheckResult(
        gate_id="A17-B02/A17-B10",
        name="soong_aidl_precheck",
        status="FAIL" if errors else "PASS",
        code="FAIL_CLOSED" if errors else "OK",
        errors=tuple(errors),
        details={
            "android_bp": ANDROID_BP_REL.as_posix(),
            "aidl_count": len(actual_names),
            "expected_aidl_count": len(EXPECTED_AIDL_FILES),
            "soong_compilation": "AIDL_COMPILATION_NOT_RUN",
        },
    )


def _normalize_rel_path(path_str: str) -> str:
    normalized = path_str.strip().replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized.lstrip("/")


def _check_forbidden_changed_path(rel_path: str, errors: list[str]) -> None:
    norm = _normalize_rel_path(rel_path)
    if not norm:
        return
    lower = norm.lower()

    if lower == "kernel" or lower.startswith("kernel/"):
        errors.append(
            f"A17-B03: modificação proibida sob kernel/ (GKI_MODIFICATION_NOT_AUTHORIZED): {norm}"
        )
        return
    if lower == "system/update_engine" or lower.startswith("system/update_engine/"):
        errors.append(
            f"A17-B03: modificação proibida sob system/update_engine/ (GKI_MODIFICATION_NOT_AUTHORIZED): {norm}"
        )
        return

    if lower.startswith("device/") and not lower.startswith("device/arkhe/common/"):
        errors.append(
            f"A17-B03: caminho de dispositivo fora de device/arkhe/common/ "
            f"(DEVICE_TARGET_NOT_SELECTED): {norm}"
        )

    if lower.endswith(".te") and (
        lower.startswith("device/")
        or lower.startswith("sepolicy/")
        or lower.startswith("system/sepolicy/")
        or lower.startswith("vendor/")
    ):
        errors.append(
            f"A17-B03: política SELinux compilável proibida na Fase 1 "
            f"(SERVICE_IMPLEMENTATION_NOT_AUTHORIZED): {norm}"
        )

    if (
        lower.startswith("device/")
        or lower.startswith("sepolicy/")
        or lower.startswith("system/sepolicy/")
        or lower.startswith("vendor/")
    ):
        for token in FORBIDDEN_DEVICE_SOC_TOKENS:
            if re.search(rf"(?:^|[/_\-.]){re.escape(token)}(?:$|[/_\-.])", lower):
                errors.append(
                    f"A17-B03: política ou artefato específico de dispositivo/SoC ({token}) "
                    f"proibido sob DEVICE_TARGET_NOT_SELECTED: {norm}"
                )


def validate_gki_kmi_non_interference(
    repo_root: Path,
    changed_paths: Sequence[str] | None = None,
) -> GateCheckResult:
    """Checagem 3 (`A17-B03`): guarda de não-interferência GKI/KMI e hardware alvo."""
    errors: list[str] = []

    for forbidden_rel in (Path("kernel"), Path("system/update_engine")):
        target = repo_root / forbidden_rel
        if target.exists():
            errors.append(
                f"A17-B03: diretório/arquivo proibido existente na árvore "
                f"(GKI_MODIFICATION_NOT_AUTHORIZED): {forbidden_rel.as_posix()}"
            )

    device_dir = repo_root / "device"
    if device_dir.is_dir():
        for path in sorted(device_dir.rglob("*")):
            rel = path.relative_to(repo_root).as_posix()
            lower_rel = rel.lower()
            if path.is_file() and not lower_rel.startswith("device/arkhe/common/"):
                errors.append(
                    f"A17-B03: arquivo específico de dispositivo fora de device/arkhe/common/ "
                    f"(DEVICE_TARGET_NOT_SELECTED): {rel}"
                )
            for token in FORBIDDEN_DEVICE_SOC_TOKENS:
                if re.search(rf"(?:^|[/_\-.]){re.escape(token)}(?:$|[/_\-.])", lower_rel):
                    errors.append(
                        f"A17-B03: caminho específico de dispositivo/SoC ({token}) existente na árvore "
                        f"(DEVICE_TARGET_NOT_SELECTED): {rel}"
                    )

    aidl_root = repo_root / AIDL_ROOT_REL
    if aidl_root.is_dir():
        files_to_scan = [repo_root / ANDROID_BP_REL] + sorted(
            (repo_root / AIDL_PKG_DIR_REL).glob("*.aidl")
            if (repo_root / AIDL_PKG_DIR_REL).is_dir()
            else []
        )
        for file_path in files_to_scan:
            if not file_path.is_file():
                continue
            raw = file_path.read_text(encoding="utf-8")
            rel = file_path.relative_to(repo_root).as_posix()
            for label, pattern in FORBIDDEN_SOC_OR_GKI_PATTERNS:
                if pattern.search(raw):
                    errors.append(f"A17-B03: {rel}: {label} proibida detectada")

    inspected_changed: list[str] = []
    if changed_paths is not None:
        for path_str in changed_paths:
            norm = _normalize_rel_path(path_str)
            if norm:
                inspected_changed.append(norm)
                _check_forbidden_changed_path(norm, errors)

    return GateCheckResult(
        gate_id="A17-B03",
        name="gki_kmi_non_interference",
        status="FAIL" if errors else "PASS",
        code="FAIL_CLOSED" if errors else "OK",
        errors=tuple(errors),
        details={
            "checked_changed_paths": len(inspected_changed),
            "gki_lock": "GKI_MODIFICATION_NOT_AUTHORIZED",
            "device_lock": "DEVICE_TARGET_NOT_SELECTED",
        },
    )


def _extract_section_10_text(doc_text: str) -> str | None:
    """Extrai o conteúdo da Seção 10 (`## 10. Matriz de Bloqueios`) do documento normativo."""
    heading_match = re.search(
        r"^##\s+10\.\s+Matriz de Bloqueios\b.*$",
        doc_text,
        flags=re.MULTILINE,
    )
    if not heading_match:
        return None
    rest = doc_text[heading_match.end() :]
    next_heading = re.search(r"^##\s+", rest, flags=re.MULTILINE)
    if next_heading:
        return rest[: next_heading.start()]
    return rest


def _parse_markdown_table_row(line: str) -> list[str] | None:
    stripped = line.strip()
    if not stripped.startswith("|") or not stripped.endswith("|"):
        return None
    cells = [cell.strip() for cell in stripped.strip("|").split("|")]
    if len(cells) < 4:
        return None
    if all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
        return None
    return cells


def reconcile_phase1_blockers(
    repo_root: Path,
) -> tuple[Phase1BlockersReport, GateCheckResult]:
    """Reconcilia os 12 bloqueios `A17-B01..A17-B12` com a Seção 10 do contrato Fase 1.

    Falha fechado se o documento ou a Seção 10 estiverem ausentes, se qualquer bloqueio
    for omitido, duplicado, desconhecido ou fora de ordem, ou se qualquer bloqueio for
    promovido para fora de `BLOCKED` sem evidência verificada sob as travas vigentes.
    """
    doc_path = repo_root / PHASE1_CONTRACTS_DOC_REL
    errors: list[str] = []
    entries: list[Phase1BlockerEntry] = []

    if not doc_path.is_file():
        errors.append(
            f"A17-B01..A17-B12: documento normativo ausente: {PHASE1_CONTRACTS_DOC_REL.as_posix()}"
        )
    else:
        doc_text = doc_path.read_text(encoding="utf-8")
        section_text = _extract_section_10_text(doc_text)
        if section_text is None:
            errors.append(
                "A17-B01..A17-B12: Seção 10 ('## 10. Matriz de Bloqueios') ausente em "
                f"{PHASE1_CONTRACTS_DOC_REL.as_posix()}"
            )
        else:
            seen_ids: set[str] = set()
            for raw_line in section_text.splitlines():
                cells = _parse_markdown_table_row(raw_line)
                if cells is None:
                    continue
                first_col = cells[0].strip("` ").strip()
                if first_col.upper() == "ID":
                    continue
                if len(cells) != 4:
                    errors.append(
                        f"A17-B01..A17-B12: linha de tabela malformada na Seção 10: {raw_line.strip()!r}"
                    )
                    continue

                blocker_id = first_col
                blocker_desc = cells[1].strip()
                precondition = cells[2].strip()
                status = cells[3].strip("` ").strip()

                if blocker_id in seen_ids:
                    errors.append(f"A17-B01..A17-B12: bloqueio duplicado na Seção 10: {blocker_id}")
                    continue
                seen_ids.add(blocker_id)

                if blocker_id not in PHASE1_BLOCKER_REQUIRED_LOCKS:
                    errors.append(
                        f"A17-B01..A17-B12: bloqueio desconhecido fora do inventário fechado: {blocker_id}"
                    )
                    continue

                if not blocker_desc:
                    errors.append(f"{blocker_id}: descrição do bloqueio vazia na Seção 10")
                if not precondition:
                    errors.append(f"{blocker_id}: dependência/pré-condição vazia na Seção 10")

                required_lock = PHASE1_BLOCKER_REQUIRED_LOCKS[blocker_id]
                if status != "BLOCKED":
                    errors.append(
                        f"{blocker_id}: promoção indevida sem evidência (status={status!r}, "
                        f"esperado='BLOCKED' sob trava {required_lock})"
                    )

                entries.append(
                    Phase1BlockerEntry(
                        id=blocker_id,
                        blocker=blocker_desc,
                        precondition=precondition,
                        status=status,
                        required_lock=required_lock,
                    )
                )

            actual_ids = tuple(entry.id for entry in entries)
            missing_ids = [bid for bid in EXPECTED_PHASE1_BLOCKER_IDS if bid not in seen_ids]
            if missing_ids:
                errors.append(
                    f"A17-B01..A17-B12: bloqueio(s) omitido(s) na Seção 10: {missing_ids}"
                )
            elif actual_ids != EXPECTED_PHASE1_BLOCKER_IDS:
                errors.append(
                    "A17-B01..A17-B12: ordem ou conjunto de bloqueios diverge de "
                    f"A17-B01..A17-B12 (encontrado={list(actual_ids)})"
                )

    blocked_count = sum(1 for entry in entries if entry.status == "BLOCKED")
    expected_total = len(EXPECTED_PHASE1_BLOCKER_IDS)
    summary = f"{blocked_count}/{expected_total} BLOCKED"
    reconciled = not errors and len(entries) == expected_total and blocked_count == expected_total

    blockers_report = Phase1BlockersReport(
        source_document=PHASE1_CONTRACTS_DOC_REL.as_posix(),
        section=PHASE1_BLOCKERS_SECTION_TITLE,
        total_count=len(entries),
        blocked_count=blocked_count,
        summary=summary,
        reconciled=reconciled,
        blockers=tuple(entries),
        errors=tuple(errors),
    )

    check_result = GateCheckResult(
        gate_id="A17-B01..A17-B12",
        name="phase1_blockers_reconciliation",
        status="PASS" if reconciled else "FAIL",
        code="OK" if reconciled else "FAIL_CLOSED",
        errors=tuple(errors),
        details={
            "source_document": PHASE1_CONTRACTS_DOC_REL.as_posix(),
            "expected_count": expected_total,
            "reconciled_count": len(entries),
            "blocked_count": blocked_count,
            "summary": summary,
        },
    )
    return blockers_report, check_result


def run_phase1_gate(
    repo_root: Path,
    *,
    locked_manifest_path: Path | None = None,
    sha256_path: Path | None = None,
    expected_sha256: str | None = None,
    require_lock: bool = False,
    changed_paths: Sequence[str] | None = None,
) -> Phase1GateReport:
    """Executa as checagens determinísticas fail-closed e reconciliação de bloqueios da Fase 1."""
    lock_check = validate_qpr2_lock(
        locked_manifest_path=locked_manifest_path,
        sha256_path=sha256_path,
        expected_sha256=expected_sha256,
        require_lock=require_lock,
    )
    soong_check = validate_soong_aidl_precheck(repo_root)
    gki_check = validate_gki_kmi_non_interference(repo_root, changed_paths=changed_paths)
    phase1_blockers, blockers_check = reconcile_phase1_blockers(repo_root)

    checks = (lock_check, soong_check, gki_check, blockers_check)
    passed = all(c.status != "FAIL" for c in checks) and phase1_blockers.reconciled
    return Phase1GateReport(
        repo_root=str(repo_root),
        passed=passed,
        active_locks=ACTIVE_LOCKS,
        phase1_blockers=phase1_blockers,
        checks=checks,
    )


def assert_phase1_gate(
    repo_root: Path,
    *,
    locked_manifest_path: Path | None = None,
    sha256_path: Path | None = None,
    expected_sha256: str | None = None,
    require_lock: bool = False,
    changed_paths: Sequence[str] | None = None,
) -> Phase1GateReport:
    """Executa o portão e lança `Phase1GateError` em qualquer violação fail-closed."""
    report = run_phase1_gate(
        repo_root,
        locked_manifest_path=locked_manifest_path,
        sha256_path=sha256_path,
        expected_sha256=expected_sha256,
        require_lock=require_lock,
        changed_paths=changed_paths,
    )
    if not report.passed:
        all_errors = [err for check in report.checks for err in check.errors]
        joined = "\n - ".join(all_errors)
        raise Phase1GateError(f"FAIL_CLOSED: portão Fase 1 Android 17 reprovado:\n - {joined}")
    return report


def _collect_git_changed_paths(repo_root: Path, base_ref: str) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "diff", "--name-only", base_ref],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise Phase1GateError(
            f"FAIL_CLOSED: falha ao coletar git diff contra {base_ref!r}: {proc.stderr.strip()}"
        )
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def _write_self_test_manifest(
    directory: Path,
    filename: str,
    xml_content: str,
    *,
    tamper_sha256: bool = False,
) -> tuple[Path, Path]:
    manifest_path = directory / filename
    manifest_path.write_text(xml_content, encoding="utf-8")
    digest = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    if tamper_sha256:
        digest = ("0" if digest[0] != "0" else "1") + digest[1:]
    sha_path = directory / f"{filename}.sha256"
    sha_path.write_text(f"{digest}  {manifest_path.name}\n", encoding="utf-8")
    return manifest_path, sha_path


def _clone_phase1_fixture_workspace(source_repo: Path, dst_root: Path) -> Path:
    dst_root.mkdir(parents=True, exist_ok=True)
    doc_src = source_repo / PHASE1_CONTRACTS_DOC_REL
    if doc_src.is_file():
        doc_dst = dst_root / PHASE1_CONTRACTS_DOC_REL
        doc_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(doc_src, doc_dst)
    aidl_src = source_repo / AIDL_ROOT_REL
    if aidl_src.is_dir():
        shutil.copytree(aidl_src, dst_root / AIDL_ROOT_REL)
    return dst_root


def run_phase1_self_test(repo_root: Path | None = None) -> SelfTestReport:
    """Executa autoteste determinístico fail-closed (compatível com `python3 -O`, sem `assert`).

    Cobre fixtures positivas e negativas para:
    - `A17-B09`: manifesto válido pinado + SHA-256, modo pendente, `DOCTYPE`/`ENTITY`,
      `<include>`, `revision` sem SHA-1 de 40 hex e divergência de SHA-256;
    - `A17-B02/A17-B10`: `Android.bp` íntegro + 9 `.aidl`, remoção de `unstable: true`,
      inclusão de `vendor_available` e inclusão de `stability: "vintf"`;
    - `A17-B03`: diff limpo em userspace e diffs proibidos em `kernel/` e `system/update_engine/`;
    - `A17-B01..A17-B12`: reconciliação `12/12 BLOCKED`, omissão de bloqueio e promoção sem evidência.
    """
    effective_repo = (repo_root or Path(__file__).resolve().parents[1]).resolve()
    checks: list[SelfTestVectorResult] = []
    errors: list[str] = []

    def _record(
        name: str,
        gate_id: str,
        expectation: str,
        condition: bool,
        ok_detail: str,
        fail_detail: str,
    ) -> None:
        if condition:
            checks.append(
                SelfTestVectorResult(
                    name=name,
                    gate_id=gate_id,
                    expectation=expectation,
                    passed=True,
                    details=ok_detail,
                )
            )
        else:
            checks.append(
                SelfTestVectorResult(
                    name=name,
                    gate_id=gate_id,
                    expectation=expectation,
                    passed=False,
                    details=fail_detail,
                )
            )
            errors.append(f"FAIL_CLOSED: self-test[{name}]: {fail_detail}")

    phase1_blockers, blockers_check = reconcile_phase1_blockers(effective_repo)
    _record(
        "phase1_blockers_reconciled_12_of_12",
        "A17-B01..A17-B12",
        "POSITIVE",
        phase1_blockers.reconciled
        and blockers_check.status == "PASS"
        and phase1_blockers.total_count == 12
        and phase1_blockers.blocked_count == 12
        and phase1_blockers.summary == "12/12 BLOCKED",
        "12/12 bloqueios A17-B01..A17-B12 reconciliados como BLOCKED",
        f"reconciliação de bloqueios falhou: summary={phase1_blockers.summary!r}, errors={list(phase1_blockers.errors)}",
    )

    valid_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<manifest>\n"
        '  <remote name="aosp" fetch="https://android.googlesource.com/" />\n'
        '  <default revision="android17-qpr2-release" remote="aosp" />\n'
        '  <project path="build/soong" name="platform/build/soong" '
        'revision="ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821" />\n'
        '  <project path="system/tools/aidl" name="platform/system/tools/aidl" '
        'revision="c8e0a5f29d507a128fc51a16dba09ed9c6fa7bb3" />\n'
        "</manifest>\n"
    )

    with tempfile.TemporaryDirectory(prefix="arkhe_a17_self_test_") as tmp_dir:
        tmp_path = Path(tmp_dir)

        # --- A17-B09: Fixtures positivas e negativas ---
        pending_res = validate_qpr2_lock(locked_manifest_path=None, require_lock=False)
        _record(
            "a17_b09_positive_pending_without_manifest",
            "A17-B09",
            "POSITIVE",
            pending_res.status == "PENDING" and pending_res.code == LOCK_PENDING_CODE,
            "ausência de manifesto reporta PENDING com FULL_REPOSITORY_REVISION_LOCK_PENDING",
            f"esperado PENDING/{LOCK_PENDING_CODE}, obtido {pending_res.status}/{pending_res.code}",
        )

        valid_m, valid_sha = _write_self_test_manifest(
            tmp_path, "android17-qpr2-locked.xml", valid_xml
        )
        valid_res = validate_qpr2_lock(valid_m, valid_sha, require_lock=True)
        _record(
            "a17_b09_positive_valid_pinned_manifest",
            "A17-B09",
            "POSITIVE",
            valid_res.status == "PASS"
            and valid_res.code == "OK"
            and valid_res.details.get("project_count") == 2,
            "manifesto travado com SHA-1 de 40 hex e SHA-256 íntegro aprovado",
            f"manifesto válido rejeitado: status={valid_res.status}, errors={list(valid_res.errors)}",
        )

        doctype_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE manifest [<!ENTITY xxe "blocked">]>\n'
            "<manifest>\n"
            '  <project path="build/soong" name="platform/build/soong" '
            'revision="ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821" />\n'
            "</manifest>\n"
        )
        doctype_m, doctype_sha = _write_self_test_manifest(tmp_path, "doctype.xml", doctype_xml)
        doctype_res = validate_qpr2_lock(doctype_m, doctype_sha, require_lock=True)
        _record(
            "a17_b09_negative_xml_doctype",
            "A17-B09",
            "NEGATIVE",
            doctype_res.status == "FAIL"
            and any("DOCTYPE/ENTITY" in err for err in doctype_res.errors),
            "XML com DOCTYPE/ENTITY rejeitado em modo fail-closed",
            f"XML com DOCTYPE não foi rejeitado corretamente: {doctype_res.to_dict()}",
        )

        include_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            "<manifest>\n"
            '  <include name="base.xml" />\n'
            '  <project path="build/soong" name="platform/build/soong" '
            'revision="ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821" />\n'
            "</manifest>\n"
        )
        include_m, include_sha = _write_self_test_manifest(tmp_path, "include.xml", include_xml)
        include_res = validate_qpr2_lock(include_m, include_sha, require_lock=True)
        _record(
            "a17_b09_negative_xml_include",
            "A17-B09",
            "NEGATIVE",
            include_res.status == "FAIL" and any("<include>" in err for err in include_res.errors),
            "XML com <include> rejeitado em modo fail-closed",
            f"XML com <include> não foi rejeitado corretamente: {include_res.to_dict()}",
        )

        floating_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            "<manifest>\n"
            '  <project path="build/soong" name="platform/build/soong" '
            'revision="android17-qpr2-release" />\n'
            "</manifest>\n"
        )
        floating_m, floating_sha = _write_self_test_manifest(tmp_path, "floating.xml", floating_xml)
        floating_res = validate_qpr2_lock(floating_m, floating_sha, require_lock=True)
        _record(
            "a17_b09_negative_non_sha1_revision",
            "A17-B09",
            "NEGATIVE",
            floating_res.status == "FAIL"
            and any("não fixada em SHA-1 completo" in err for err in floating_res.errors),
            "revision sem SHA-1 completo de 40 hex rejeitada em modo fail-closed",
            f"revision flutuante não foi rejeitada corretamente: {floating_res.to_dict()}",
        )

        mismatch_m, mismatch_sha = _write_self_test_manifest(
            tmp_path, "mismatch.xml", valid_xml, tamper_sha256=True
        )
        mismatch_res = validate_qpr2_lock(mismatch_m, mismatch_sha, require_lock=True)
        _record(
            "a17_b09_negative_sha256_mismatch",
            "A17-B09",
            "NEGATIVE",
            mismatch_res.status == "FAIL"
            and any("divergência de SHA-256" in err for err in mismatch_res.errors),
            "divergência de SHA-256 rejeitada em modo fail-closed",
            f"SHA-256 divergente não foi rejeitado corretamente: {mismatch_res.to_dict()}",
        )

        # --- A17-B02/A17-B10: Fixtures positivas e negativas de Android.bp ---
        ws_valid = _clone_phase1_fixture_workspace(effective_repo, tmp_path / "ws_valid")
        soong_valid_res = validate_soong_aidl_precheck(ws_valid)
        _record(
            "a17_b02_b10_positive_android_bp_and_aidl",
            "A17-B02/A17-B10",
            "POSITIVE",
            soong_valid_res.status == "PASS"
            and soong_valid_res.code == "OK"
            and soong_valid_res.details.get("soong_compilation") == "AIDL_COMPILATION_NOT_RUN",
            "Android.bp e 9 arquivos .aidl aprovados preservando AIDL_COMPILATION_NOT_RUN",
            f"pré-checagem Soong/AIDL válida falhou: {soong_valid_res.to_dict()}",
        )

        ws_no_unstable = _clone_phase1_fixture_workspace(
            effective_repo, tmp_path / "ws_no_unstable"
        )
        bp_no_unstable = ws_no_unstable / ANDROID_BP_REL
        bp_orig = bp_no_unstable.read_text(encoding="utf-8") if bp_no_unstable.is_file() else ""
        bp_removed = re.sub(r"^\s*unstable\s*:\s*true\s*,?\s*$", "", bp_orig, flags=re.MULTILINE)
        bp_no_unstable.write_text(bp_removed, encoding="utf-8")
        no_unstable_res = validate_soong_aidl_precheck(ws_no_unstable)
        _record(
            "a17_b02_b10_negative_missing_unstable_true",
            "A17-B02/A17-B10",
            "NEGATIVE",
            bp_removed != bp_orig
            and no_unstable_res.status == "FAIL"
            and any("unstable: true" in err for err in no_unstable_res.errors),
            "remoção de unstable: true em Android.bp rejeitada em modo fail-closed",
            f"remoção de unstable: true não foi rejeitada: {no_unstable_res.to_dict()}",
        )

        ws_vendor = _clone_phase1_fixture_workspace(effective_repo, tmp_path / "ws_vendor")
        bp_vendor = ws_vendor / ANDROID_BP_REL
        bp_with_vendor = bp_orig.replace(
            "    unstable: true,",
            "    unstable: true,\n    vendor_available: true,",
            1,
        )
        bp_vendor.write_text(bp_with_vendor, encoding="utf-8")
        vendor_res = validate_soong_aidl_precheck(ws_vendor)
        _record(
            "a17_b02_b10_negative_vendor_available",
            "A17-B02/A17-B10",
            "NEGATIVE",
            bp_with_vendor != bp_orig
            and vendor_res.status == "FAIL"
            and any("vendor_available" in err for err in vendor_res.errors),
            "inclusão de vendor_available em Android.bp rejeitada em modo fail-closed",
            f"vendor_available não foi rejeitado: {vendor_res.to_dict()}",
        )

        ws_vintf = _clone_phase1_fixture_workspace(effective_repo, tmp_path / "ws_vintf")
        bp_vintf = ws_vintf / ANDROID_BP_REL
        bp_with_vintf = bp_orig.replace(
            "    unstable: true,",
            '    unstable: true,\n    stability: "vintf",',
            1,
        )
        bp_vintf.write_text(bp_with_vintf, encoding="utf-8")
        vintf_res = validate_soong_aidl_precheck(ws_vintf)
        _record(
            "a17_b02_b10_negative_stability_vintf",
            "A17-B02/A17-B10",
            "NEGATIVE",
            bp_with_vintf != bp_orig
            and vintf_res.status == "FAIL"
            and any("stability" in err for err in vintf_res.errors),
            'inclusão de stability: "vintf" em Android.bp rejeitada em modo fail-closed',
            f'stability: "vintf" não foi rejeitado: {vintf_res.to_dict()}',
        )

        # --- A17-B03: Fixtures positivas e negativas de não-interferência GKI/KMI ---
        gki_clean_res = validate_gki_kmi_non_interference(
            ws_valid,
            changed_paths=["device/arkhe/common/aidl/Android.bp"],
        )
        _record(
            "a17_b03_positive_clean_userspace_diff",
            "A17-B03",
            "POSITIVE",
            gki_clean_res.status == "PASS" and gki_clean_res.code == "OK",
            "diff restrito a device/arkhe/common/ aprovado preservando GKI_MODIFICATION_NOT_AUTHORIZED",
            f"diff limpo em userspace falhou: {gki_clean_res.to_dict()}",
        )

        gki_kernel_res = validate_gki_kmi_non_interference(
            ws_valid,
            changed_paths=["kernel/gki/kmi_abi.xml"],
        )
        _record(
            "a17_b03_negative_forbidden_kernel_diff",
            "A17-B03",
            "NEGATIVE",
            gki_kernel_res.status == "FAIL"
            and any(
                "kernel/" in err and "GKI_MODIFICATION_NOT_AUTHORIZED" in err
                for err in gki_kernel_res.errors
            ),
            "diff proibido em kernel/ rejeitado sob GKI_MODIFICATION_NOT_AUTHORIZED",
            f"diff em kernel/ não foi rejeitado: {gki_kernel_res.to_dict()}",
        )

        gki_ue_res = validate_gki_kmi_non_interference(
            ws_valid,
            changed_paths=["system/update_engine/payload_consumer/delta_performer.cc"],
        )
        _record(
            "a17_b03_negative_forbidden_update_engine_diff",
            "A17-B03",
            "NEGATIVE",
            gki_ue_res.status == "FAIL"
            and any(
                "system/update_engine/" in err and "GKI_MODIFICATION_NOT_AUTHORIZED" in err
                for err in gki_ue_res.errors
            ),
            "diff proibido em system/update_engine/ rejeitado sob GKI_MODIFICATION_NOT_AUTHORIZED",
            f"diff em system/update_engine/ não foi rejeitado: {gki_ue_res.to_dict()}",
        )

        # --- A17-B01..A17-B12: Fixtures negativas de omissão e promoção sem evidência ---
        ws_omitted = _clone_phase1_fixture_workspace(effective_repo, tmp_path / "ws_omitted")
        doc_omitted = ws_omitted / PHASE1_CONTRACTS_DOC_REL
        doc_orig = doc_omitted.read_text(encoding="utf-8") if doc_omitted.is_file() else ""
        doc_without_b12 = "\n".join(
            line for line in doc_orig.splitlines() if not line.startswith("| `A17-B12` |")
        )
        doc_omitted.write_text(doc_without_b12 + "\n", encoding="utf-8")
        omitted_blockers, omitted_check = reconcile_phase1_blockers(ws_omitted)
        _record(
            "phase1_blockers_negative_omitted_blocker",
            "A17-B01..A17-B12",
            "NEGATIVE",
            doc_without_b12 != doc_orig
            and not omitted_blockers.reconciled
            and omitted_check.status == "FAIL"
            and any("A17-B12" in err and "omitido" in err for err in omitted_blockers.errors),
            "omissão de bloqueio (A17-B12) na Seção 10 rejeitada em modo fail-closed",
            f"omissão de A17-B12 não foi rejeitada: {omitted_blockers.to_dict()}",
        )

        ws_promoted = _clone_phase1_fixture_workspace(effective_repo, tmp_path / "ws_promoted")
        doc_promoted = ws_promoted / PHASE1_CONTRACTS_DOC_REL
        doc_with_promoted_b09 = doc_orig.replace(
            "| `A17-B09` | Geração de manifesto travado `android17-qpr2-locked.xml` + SHA-256 | "
            "Execução de `repo manifest -r -o android17-qpr2-locked.xml` em árvore AOSP | `BLOCKED` |",
            "| `A17-B09` | Geração de manifesto travado `android17-qpr2-locked.xml` + SHA-256 | "
            "Execução de `repo manifest -r -o android17-qpr2-locked.xml` em árvore AOSP | `RESOLVED` |",
            1,
        )
        doc_promoted.write_text(doc_with_promoted_b09, encoding="utf-8")
        promoted_blockers, promoted_check = reconcile_phase1_blockers(ws_promoted)
        _record(
            "phase1_blockers_negative_promoted_without_evidence",
            "A17-B01..A17-B12",
            "NEGATIVE",
            doc_with_promoted_b09 != doc_orig
            and not promoted_blockers.reconciled
            and promoted_check.status == "FAIL"
            and any(
                "A17-B09" in err and "promoção indevida sem evidência" in err
                for err in promoted_blockers.errors
            ),
            "promoção de bloqueio sem evidência (A17-B09 -> RESOLVED) rejeitada em modo fail-closed",
            f"promoção sem evidência de A17-B09 não foi rejeitada: {promoted_blockers.to_dict()}",
        )

    passed = bool(checks) and all(item.passed for item in checks) and not errors
    return SelfTestReport(
        mode="self_test",
        passed=passed,
        active_locks=ACTIVE_LOCKS,
        phase1_blockers=phase1_blockers,
        checks=tuple(checks),
        errors=tuple(errors),
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Validador determinístico fail-closed do portão Fase 1 Android 17 QPR2 + GKI "
            "(A17-B09, A17-B02/A17-B10, A17-B03, A17-B01..A17-B12)."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Raiz do repositório arkhe-os a validar.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa autoteste determinístico fail-closed (compatível com python3 -O) "
            "cobrindo fixtures positivas e negativas de A17-B09, A17-B02/B10, A17-B03 "
            "e reconciliação A17-B01..A17-B12."
        ),
    )
    parser.add_argument(
        "--locked-manifest",
        type=Path,
        default=None,
        help="Caminho opcional para android17-qpr2-locked.xml.",
    )
    parser.add_argument(
        "--locked-manifest-sha256",
        type=Path,
        default=None,
        help="Caminho opcional para arquivo .sha256 no formato sha256sum.",
    )
    parser.add_argument(
        "--expected-sha256",
        type=str,
        default=None,
        help="Digest SHA-256 esperado (64 hex) para android17-qpr2-locked.xml.",
    )
    parser.add_argument(
        "--require-lock",
        action="store_true",
        help="Falha fechado se android17-qpr2-locked.xml ainda estiver pendente.",
    )
    parser.add_argument(
        "--changed-path",
        action="append",
        default=None,
        help="Caminho relativo modificado para auditoria A17-B03 (pode ser repetido).",
    )
    parser.add_argument(
        "--git-diff-base",
        type=str,
        default=None,
        help="Referência Git base opcional para coletar caminhos alterados via git diff --name-only.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite relatório estruturado em JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        if any(
            (
                args.locked_manifest is not None,
                args.locked_manifest_sha256 is not None,
                args.expected_sha256 is not None,
                args.require_lock,
                bool(args.changed_path),
                args.git_diff_base is not None,
            )
        ):
            parser.error(
                "não combine --self-test com flags de manifesto externo, --require-lock ou diff"
            )
        self_test_report = run_phase1_self_test(args.repo_root)
        if args.json:
            print(json.dumps(self_test_report.to_dict(), indent=2, ensure_ascii=False))
        else:
            status_label = "PASS" if self_test_report.passed else "FAIL_CLOSED"
            print(
                f"[{status_label}] android17_phase1_gate "
                f"(mode=self_test, phase1_blockers={self_test_report.phase1_blockers.summary})"
            )
            for check in self_test_report.checks:
                check_label = "PASS" if check.passed else "FAIL"
                print(
                    f"  - [{check_label}] {check.gate_id} ({check.expectation}) "
                    f"{check.name}: {check.details}"
                )
            for err in self_test_report.errors:
                print(f"  ! {err}", file=sys.stderr)
        return 0 if self_test_report.passed else 1

    changed_paths: list[str] = list(args.changed_path or [])
    if args.git_diff_base:
        try:
            changed_paths.extend(_collect_git_changed_paths(args.repo_root, args.git_diff_base))
        except Phase1GateError as exc:
            print(str(exc), file=sys.stderr)
            return 1

    report = run_phase1_gate(
        args.repo_root,
        locked_manifest_path=args.locked_manifest,
        sha256_path=args.locked_manifest_sha256,
        expected_sha256=args.expected_sha256,
        require_lock=args.require_lock,
        changed_paths=changed_paths if changed_paths else None,
    )

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        for check in report.checks:
            print(f"[{check.status}] {check.gate_id} ({check.name}): {check.code}")
            for err in check.errors:
                print(f"  - {err}")
        print(
            f"[BLOCKERS] phase1_blockers: {report.phase1_blockers.summary} "
            f"(reconciled={report.phase1_blockers.reconciled})"
        )

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
