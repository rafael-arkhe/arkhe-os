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
   (`Pixel`, `Tensor`, `Snapdragon`, `MediaTek`, `GM45K`, `grizzly`, `malibu`)
   existe na árvore ou foi modificado.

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
    "gm45k",
    "grizzly",
    "malibu",
)

FORBIDDEN_SOC_OR_GKI_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("referência a kernel/", re.compile(r"\bkernel/", re.IGNORECASE)),
    ("referência a system/update_engine/", re.compile(r"system/update_engine/", re.IGNORECASE)),
    ("referência a Pixel", re.compile(r"\bpixel\b", re.IGNORECASE)),
    ("referência a Tensor", re.compile(r"\btensor\b", re.IGNORECASE)),
    ("referência a Snapdragon", re.compile(r"\bsnapdragon\b", re.IGNORECASE)),
    ("referência a MediaTek", re.compile(r"\bmediatek\b", re.IGNORECASE)),
    ("referência a GM45K", re.compile(r"\bgm45k\b", re.IGNORECASE)),
    ("referência a grizzly", re.compile(r"\bgrizzly\b", re.IGNORECASE)),
    ("referência a malibu", re.compile(r"\bmalibu\b", re.IGNORECASE)),
)

SHA1_HEX_RE = re.compile(r"\A[0-9a-fA-F]{40}\Z", re.ASCII)
SHA256_HEX_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z", re.ASCII)
SHA256SUM_LINE_RE = re.compile(r"\A([0-9a-fA-F]{64})(?:[ \t]+\*?([^\r\n]+))?\Z", re.ASCII)


def _contains_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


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
        if _contains_control_chars(expected_sha256):
            errors.append(
                f"A17-B09: expected_sha256 inválido (esperado 64 hex sem caracteres de controle): "
                f"{expected_sha256!r}"
            )
        else:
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
                    raw_revision = proj.attrib.get("revision") or ""
                    revision = raw_revision.strip()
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
                    elif _contains_control_chars(raw_revision) or not SHA1_HEX_RE.fullmatch(
                        revision
                    ):
                        errors.append(
                            f"A17-B09: projeto {proj_label!r} com 'revision' não fixada em SHA-1 "
                            f"completo de 40 caracteres hex: {raw_revision!r}"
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

    sepolicy_dir = repo_root / "system" / "sepolicy"
    if sepolicy_dir.is_dir():
        for path in sorted(sepolicy_dir.rglob("*.te")):
            if path.is_file():
                rel = path.relative_to(repo_root).as_posix()
                errors.append(
                    f"A17-B03: política SELinux compilável proibida na Fase 1 "
                    f"(SERVICE_IMPLEMENTATION_NOT_AUTHORIZED): {rel}"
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


def _write_self_test_manifest(
    directory: Path,
    filename: str,
    xml_content: str,
    *,
    tamper_sha256: bool = False,
) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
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


def _run_self_test_a17_b09(
    tmp_dir: Path,
    record: Any,
) -> None:
    """Vetores positivos e negativos para A17-B09 (qpr2_manifest_lock)."""
    pending_res = validate_qpr2_lock(require_lock=False)
    record(
        "A17-B09",
        "pending_without_manifest",
        pending_res.status == "PENDING" and pending_res.code == LOCK_PENDING_CODE,
        "ausência de manifesto sem --require-lock reporta PENDING/FULL_REPOSITORY_REVISION_LOCK_PENDING"
        if pending_res.status == "PENDING" and pending_res.code == LOCK_PENDING_CODE
        else f"resultado inesperado: status={pending_res.status!r}, code={pending_res.code!r}",
    )

    missing_req_res = validate_qpr2_lock(require_lock=True)
    record(
        "A17-B09",
        "reject_missing_manifest_when_required",
        missing_req_res.status == "FAIL" and missing_req_res.code == LOCK_PENDING_CODE,
        "ausência de manifesto com --require-lock rejeitada em modo fail-closed"
        if missing_req_res.status == "FAIL" and missing_req_res.code == LOCK_PENDING_CODE
        else f"ausência obrigatória não foi rejeitada: status={missing_req_res.status!r}",
    )

    valid_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<manifest>\n"
        '  <remote name="aosp" fetch="https://android.googlesource.com/" />\n'
        '  <project path="build/soong" name="platform/build/soong" '
        'revision="ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821" />\n'
        "</manifest>\n"
    )
    valid_manifest, valid_sha = _write_self_test_manifest(
        tmp_dir / "b09_valid", "android17-qpr2-locked.xml", valid_xml
    )

    valid_res = validate_qpr2_lock(valid_manifest, valid_sha, require_lock=True)
    record(
        "A17-B09",
        "accept_pinned_manifest_and_sha256",
        valid_res.status == "PASS"
        and valid_res.code == "OK"
        and valid_res.details.get("project_count") == 1,
        "manifesto travado com SHA-1 de 40 hex e SHA-256 íntegro aprovado"
        if valid_res.status == "PASS" and valid_res.code == "OK"
        else f"manifesto válido foi rejeitado: {valid_res.errors}",
    )

    mismatch_manifest, mismatch_sha = _write_self_test_manifest(
        tmp_dir / "b09_mismatch",
        "android17-qpr2-locked.xml",
        valid_xml,
        tamper_sha256=True,
    )
    mismatch_res = validate_qpr2_lock(mismatch_manifest, mismatch_sha, require_lock=True)
    mismatch_ok = mismatch_res.status == "FAIL" and any(
        "divergência de SHA-256" in err for err in mismatch_res.errors
    )
    record(
        "A17-B09",
        "reject_sha256_mismatch",
        mismatch_ok,
        "divergência de SHA-256 rejeitada em modo fail-closed"
        if mismatch_ok
        else f"divergência de SHA-256 não foi rejeitada: {mismatch_res.errors}",
    )

    floating_manifest, floating_sha = _write_self_test_manifest(
        tmp_dir / "b09_floating",
        "android17-qpr2-locked.xml",
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<manifest>\n"
        '  <project path="build/soong" name="platform/build/soong" '
        'revision="android17-qpr2-release" />\n'
        "</manifest>\n",
    )
    floating_res = validate_qpr2_lock(floating_manifest, floating_sha, require_lock=True)
    floating_ok = floating_res.status == "FAIL" and any(
        "não fixada em SHA-1 completo" in err for err in floating_res.errors
    )
    record(
        "A17-B09",
        "reject_floating_revision",
        floating_ok,
        "revisão flutuante não-SHA-1 rejeitada em modo fail-closed"
        if floating_ok
        else f"revisão flutuante não foi rejeitada: {floating_res.errors}",
    )

    doctype_manifest, doctype_sha = _write_self_test_manifest(
        tmp_dir / "b09_doctype",
        "doctype.xml",
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE manifest [<!ENTITY xxe "blocked">]>\n'
        "<manifest>\n"
        '  <project path="build/soong" name="platform/build/soong" '
        'revision="ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821" />\n'
        "</manifest>\n",
    )
    doctype_res = validate_qpr2_lock(doctype_manifest, doctype_sha, require_lock=True)
    doctype_ok = doctype_res.status == "FAIL" and any(
        "DOCTYPE/ENTITY" in err for err in doctype_res.errors
    )
    record(
        "A17-B09",
        "reject_xml_doctype",
        doctype_ok,
        "XML com DOCTYPE/ENTITY rejeitado em modo fail-closed"
        if doctype_ok
        else f"XML com DOCTYPE não foi rejeitado: {doctype_res.errors}",
    )

    include_manifest, include_sha = _write_self_test_manifest(
        tmp_dir / "b09_include",
        "include.xml",
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<manifest>\n"
        '  <include name="base.xml" />\n'
        '  <project path="build/soong" name="platform/build/soong" '
        'revision="ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821" />\n'
        "</manifest>\n",
    )
    include_res = validate_qpr2_lock(include_manifest, include_sha, require_lock=True)
    include_ok = include_res.status == "FAIL" and any(
        "<include>" in err for err in include_res.errors
    )
    record(
        "A17-B09",
        "reject_xml_include",
        include_ok,
        "XML com <include> rejeitado em modo fail-closed"
        if include_ok
        else f"XML com <include> não foi rejeitado: {include_res.errors}",
    )

    valid_manifest_nl, _ = _write_self_test_manifest(
        tmp_dir / "b09_trailing_nl_expected",
        "valid_nl.xml",
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<manifest>\n"
        '  <project path="build/soong" name="platform/build/soong" '
        'revision="ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821" />\n'
        "</manifest>\n",
    )
    actual_valid_digest = hashlib.sha256(valid_manifest_nl.read_bytes()).hexdigest()
    nl_sha_res = validate_qpr2_lock(
        valid_manifest_nl,
        expected_sha256=f"{actual_valid_digest}\n",
        require_lock=True,
    )
    nl_sha_ok = nl_sha_res.status == "FAIL" and any(
        "expected_sha256 inválido" in err for err in nl_sha_res.errors
    )
    record(
        "A17-B09",
        "reject_trailing_newline_expected_sha256",
        nl_sha_ok,
        "expected_sha256 com trailing newline rejeitado em modo fail-closed"
        if nl_sha_ok
        else f"expected_sha256 com trailing newline não foi rejeitado: {nl_sha_res.errors}",
    )

    nl_rev_manifest, nl_rev_sha = _write_self_test_manifest(
        tmp_dir / "b09_trailing_nl_rev",
        "nl_rev.xml",
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<manifest>\n"
        '  <project path="build/soong" name="platform/build/soong" '
        'revision="ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821&#10;" />\n'
        "</manifest>\n",
    )
    nl_rev_res = validate_qpr2_lock(nl_rev_manifest, nl_rev_sha, require_lock=True)
    nl_rev_ok = nl_rev_res.status == "FAIL" and any(
        "não fixada em SHA-1 completo" in err for err in nl_rev_res.errors
    )
    record(
        "A17-B09",
        "reject_trailing_newline_revision",
        nl_rev_ok,
        "revision com trailing newline rejeitada em modo fail-closed"
        if nl_rev_ok
        else f"revision com trailing newline não foi rejeitada: {nl_rev_res.errors}",
    )


def _run_self_test_a17_b02_b10(
    repo_root: Path,
    tmp_dir: Path,
    record: Any,
) -> None:
    """Vetores positivos e negativos para A17-B02/A17-B10 (soong_aidl_precheck)."""
    permille_ok = (
        validate_progress_permille(-1) is True
        and validate_progress_permille(0) is True
        and validate_progress_permille(1000) is True
        and validate_progress_permille(-2) is False
        and validate_progress_permille(1001) is False
        and validate_progress_permille(True) is False
    )
    record(
        "A17-B02/A17-B10",
        "validate_progress_permille_domain",
        permille_ok,
        "domínio fechado progressPermille (-1 | 0..1000) validado sem exceções"
        if permille_ok
        else "domínio fechado progressPermille falhou na validação de limites",
    )

    baseline_res = validate_soong_aidl_precheck(repo_root)
    record(
        "A17-B02/A17-B10",
        "accept_baseline_soong_aidl_tree",
        baseline_res.status == "PASS" and baseline_res.code == "OK",
        "baseline Soong/AIDL do repositório aprovado"
        if baseline_res.status == "PASS" and baseline_res.code == "OK"
        else f"baseline Soong/AIDL reprovado: {baseline_res.errors}",
    )

    aidl_src = repo_root / AIDL_ROOT_REL
    if not aidl_src.is_dir():
        for name in (
            "reject_missing_unstable_true",
            "reject_forbidden_android_bp_vendor_available",
            "reject_forbidden_android_bp_stability",
            "reject_mutation_method_in_interface",
            "reject_out_of_range_progress_permille",
        ):
            record(
                "A17-B02/A17-B10",
                name,
                False,
                f"diretório AIDL base ausente em {aidl_src}",
            )
        return

    def _clone_aidl_workspace(case_name: str) -> Path:
        ws = tmp_dir / case_name
        shutil.copytree(aidl_src, ws / AIDL_ROOT_REL)
        return ws

    ws_no_unstable = _clone_aidl_workspace("b02_missing_unstable")
    bp_no_unstable = ws_no_unstable / ANDROID_BP_REL
    bp_orig = bp_no_unstable.read_text(encoding="utf-8")
    bp_removed = re.sub(r"^\s*unstable\s*:\s*true\s*,?\s*$", "", bp_orig, flags=re.MULTILINE)
    bp_no_unstable.write_text(bp_removed, encoding="utf-8")
    no_unstable_res = validate_soong_aidl_precheck(ws_no_unstable)
    no_unstable_ok = (
        bp_removed != bp_orig
        and no_unstable_res.status == "FAIL"
        and any("unstable: true" in e for e in no_unstable_res.errors)
    )
    record(
        "A17-B02/A17-B10",
        "reject_missing_unstable_true",
        no_unstable_ok,
        "remoção de unstable: true em Android.bp rejeitada em modo fail-closed"
        if no_unstable_ok
        else f"remoção de unstable: true não foi rejeitada: {no_unstable_res.errors}",
    )

    ws_vendor = _clone_aidl_workspace("b02_forbidden_vendor_available")
    bp_vendor = ws_vendor / ANDROID_BP_REL
    bp_with_vendor = bp_orig.replace(
        "    unstable: true,",
        "    unstable: true,\n    vendor_available: true,",
        1,
    )
    bp_vendor.write_text(bp_with_vendor, encoding="utf-8")
    vendor_res = validate_soong_aidl_precheck(ws_vendor)
    vendor_ok = (
        bp_with_vendor != bp_orig
        and vendor_res.status == "FAIL"
        and any("vendor_available" in e for e in vendor_res.errors)
    )
    record(
        "A17-B02/A17-B10",
        "reject_forbidden_android_bp_vendor_available",
        vendor_ok,
        "inclusão de vendor_available em Android.bp rejeitada em modo fail-closed"
        if vendor_ok
        else f"vendor_available não foi rejeitado: {vendor_res.errors}",
    )

    ws_bp = _clone_aidl_workspace("b02_forbidden_stability")
    bp_file = ws_bp / ANDROID_BP_REL
    bp_raw = bp_file.read_text(encoding="utf-8")
    bp_mutated = bp_raw.replace(
        "    unstable: true,",
        '    unstable: true,\n    stability: "vintf",',
        1,
    )
    bp_file.write_text(bp_mutated, encoding="utf-8")
    bp_res = validate_soong_aidl_precheck(ws_bp)
    bp_ok = (
        bp_mutated != bp_raw
        and bp_res.status == "FAIL"
        and any(
            "propriedade proibida detectada em Android.bp: stability" in e for e in bp_res.errors
        )
    )
    record(
        "A17-B02/A17-B10",
        "reject_forbidden_android_bp_stability",
        bp_ok,
        'propriedade proibida stability: "vintf" em Android.bp rejeitada em modo fail-closed'
        if bp_ok
        else f"mutação proibida em Android.bp não foi rejeitada: {bp_res.errors}",
    )

    ws_iface = _clone_aidl_workspace("b10_forbidden_method")
    mgr_file = ws_iface / AIDL_PKG_DIR_REL / "IUpdateManager.aidl"
    mgr_raw = mgr_file.read_text(encoding="utf-8")
    mgr_mutated = mgr_raw.replace(
        "ArkheError unregisterCallback(in IArkheUpdateCallback callback);",
        "ArkheError unregisterCallback(in IArkheUpdateCallback callback);\n"
        "    ArkheError switchSlot(int slot);",
        1,
    )
    mgr_file.write_text(mgr_mutated, encoding="utf-8")
    iface_res = validate_soong_aidl_precheck(ws_iface)
    iface_ok = (
        mgr_mutated != mgr_raw
        and iface_res.status == "FAIL"
        and any(
            "método proibido de escrita ou controle de slot/boot/OTA: switchSlot" in e
            for e in iface_res.errors
        )
    )
    record(
        "A17-B02/A17-B10",
        "reject_mutation_method_in_interface",
        iface_ok,
        "método proibido de controle de slot (switchSlot) rejeitado em modo fail-closed"
        if iface_ok
        else f"método proibido em interface AIDL não foi rejeitado: {iface_res.errors}",
    )

    ws_prog = _clone_aidl_workspace("b10_invalid_permille")
    ev_file = ws_prog / AIDL_PKG_DIR_REL / "UpdateEvent.aidl"
    ev_raw = ev_file.read_text(encoding="utf-8")
    ev_mutated = ev_raw.replace(
        "float progressPercent = 0.0f;",
        "int progressPermille = 1001;",
        1,
    )
    ev_file.write_text(ev_mutated, encoding="utf-8")
    prog_res = validate_soong_aidl_precheck(ws_prog)
    prog_ok = (
        ev_mutated != ev_raw
        and prog_res.status == "FAIL"
        and any("progressPermille fora do domínio" in e for e in prog_res.errors)
    )
    record(
        "A17-B02/A17-B10",
        "reject_out_of_range_progress_permille",
        prog_ok,
        "progressPermille fora do domínio (-1 | 0..1000) rejeitado em modo fail-closed"
        if prog_ok
        else f"progressPermille fora do domínio não foi rejeitado: {prog_res.errors}",
    )


def _run_self_test_a17_b03(
    repo_root: Path,
    tmp_dir: Path,
    record: Any,
) -> None:
    """Vetores positivos e negativos para A17-B03 (gki_kmi_non_interference)."""
    baseline_res = validate_gki_kmi_non_interference(repo_root)
    record(
        "A17-B03",
        "accept_baseline_gki_kmi_tree",
        baseline_res.status == "PASS" and baseline_res.code == "OK",
        "árvore do repositório livre de interferência GKI/KMI e de alvo específico"
        if baseline_res.status == "PASS" and baseline_res.code == "OK"
        else f"baseline GKI/KMI reprovado: {baseline_res.errors}",
    )

    clean_res = validate_gki_kmi_non_interference(
        repo_root,
        changed_paths=["device/arkhe/common/aidl/Android.bp"],
    )
    record(
        "A17-B03",
        "accept_clean_userspace_changed_path",
        clean_res.status == "PASS" and clean_res.code == "OK",
        "diff restrito a device/arkhe/common/ aprovado preservando GKI_MODIFICATION_NOT_AUTHORIZED"
        if clean_res.status == "PASS" and clean_res.code == "OK"
        else f"diff limpo em userspace reprovado: {clean_res.errors}",
    )

    forbidden_cases = (
        ("reject_kernel_changed_path", "kernel/gki/kmi_abi.xml", "GKI_MODIFICATION_NOT_AUTHORIZED"),
        (
            "reject_update_engine_changed_path",
            "system/update_engine/payload_consumer/delta_performer.cc",
            "GKI_MODIFICATION_NOT_AUTHORIZED",
        ),
        (
            "reject_device_soc_changed_path",
            "device/google/pixel/sepolicy/arkhe.te",
            "DEVICE_TARGET_NOT_SELECTED",
        ),
    )
    for vector_name, changed_path, expected_token in forbidden_cases:
        res = validate_gki_kmi_non_interference(repo_root, changed_paths=[changed_path])
        ok = res.status == "FAIL" and any(expected_token in err for err in res.errors)
        record(
            "A17-B03",
            vector_name,
            ok,
            f"caminho proibido {changed_path!r} rejeitado com {expected_token}"
            if ok
            else f"caminho proibido {changed_path!r} não foi rejeitado: {res.errors}",
        )

    ws_kernel = tmp_dir / "b03_kernel_tree"
    (ws_kernel / "kernel").mkdir(parents=True, exist_ok=True)
    (ws_kernel / "kernel" / "Kconfig").write_text("# forbidden\n", encoding="utf-8")
    kernel_res = validate_gki_kmi_non_interference(ws_kernel)
    kernel_ok = kernel_res.status == "FAIL" and any(
        "GKI_MODIFICATION_NOT_AUTHORIZED" in err for err in kernel_res.errors
    )
    record(
        "A17-B03",
        "reject_existing_kernel_directory",
        kernel_ok,
        "diretório kernel/ existente na árvore rejeitado com GKI_MODIFICATION_NOT_AUTHORIZED"
        if kernel_ok
        else f"diretório kernel/ não foi rejeitado: {kernel_res.errors}",
    )

    ws_ue = tmp_dir / "b03_update_engine_tree"
    ue_file = ws_ue / "system" / "update_engine" / "payload_consumer" / "delta_performer.cc"
    ue_file.parent.mkdir(parents=True, exist_ok=True)
    ue_file.write_text("// forbidden update_engine modification\n", encoding="utf-8")
    ue_res = validate_gki_kmi_non_interference(ws_ue)
    ue_ok = ue_res.status == "FAIL" and any(
        "GKI_MODIFICATION_NOT_AUTHORIZED" in err and "system/update_engine" in err
        for err in ue_res.errors
    )
    record(
        "A17-B03",
        "reject_existing_update_engine_directory",
        ue_ok,
        "modificação proibida em system/update_engine/ rejeitada com GKI_MODIFICATION_NOT_AUTHORIZED"
        if ue_ok
        else f"diretório system/update_engine/ não foi rejeitado: {ue_res.errors}",
    )

    ws_sepolicy = tmp_dir / "b03_system_sepolicy_te"
    sepolicy_file = ws_sepolicy / "system" / "sepolicy" / "private" / "arkhe_update.te"
    sepolicy_file.parent.mkdir(parents=True, exist_ok=True)
    sepolicy_file.write_text("type arkhe_update;\n", encoding="utf-8")
    sepolicy_res = validate_gki_kmi_non_interference(ws_sepolicy)
    sepolicy_ok = sepolicy_res.status == "FAIL" and any(
        "SERVICE_IMPLEMENTATION_NOT_AUTHORIZED" in err and "system/sepolicy" in err
        for err in sepolicy_res.errors
    )
    record(
        "A17-B03",
        "reject_forbidden_system_sepolicy_te",
        sepolicy_ok,
        "arquivo .te proibido em system/sepolicy/ rejeitado com SERVICE_IMPLEMENTATION_NOT_AUTHORIZED"
        if sepolicy_ok
        else f"arquivo .te em system/sepolicy/ não foi rejeitado: {sepolicy_res.errors}",
    )

    gm45k_codename_paths = (
        ("gm45k", "device/arkhe/common/gm45k.bp"),
        ("grizzly", "device/arkhe/common/grizzly_overlay.xml"),
        ("malibu", "device/arkhe/common/malibu_hal.aidl"),
    )
    codename_path_failures: list[str] = []
    for token, changed_path in gm45k_codename_paths:
        res = validate_gki_kmi_non_interference(repo_root, changed_paths=[changed_path])
        if res.status != "FAIL" or not any(
            "A17-B03" in err and "DEVICE_TARGET_NOT_SELECTED" in err and f"({token})" in err
            for err in res.errors
        ):
            codename_path_failures.append(f"{changed_path}: {res.errors}")
    codename_paths_ok = not codename_path_failures
    record(
        "A17-B03",
        "reject_gm45k_grizzly_malibu_changed_paths",
        codename_paths_ok,
        "caminhos proibidos gm45k/grizzly/malibu rejeitados com A17-B03 sob DEVICE_TARGET_NOT_SELECTED"
        if codename_paths_ok
        else f"caminhos gm45k/grizzly/malibu não foram rejeitados: {codename_path_failures}",
    )

    aidl_src = repo_root / AIDL_ROOT_REL
    if not aidl_src.is_dir():
        for vector_name in (
            "reject_hardcoded_soc_reference_in_phase1_contract",
            "reject_gm45k_grizzly_malibu_content_in_aidl",
        ):
            record(
                "A17-B03",
                vector_name,
                False,
                f"diretório AIDL base ausente em {aidl_src}",
            )
    else:
        ws_soc = tmp_dir / "b03_hardcoded_soc_contract"
        shutil.copytree(aidl_src, ws_soc / AIDL_ROOT_REL)
        bp_soc = ws_soc / ANDROID_BP_REL
        bp_soc_orig = bp_soc.read_text(encoding="utf-8")
        bp_soc_mutated = bp_soc_orig + "\n// Tensor / Pixel hardcoded target\n"
        bp_soc.write_text(bp_soc_mutated, encoding="utf-8")
        soc_res = validate_gki_kmi_non_interference(ws_soc)
        soc_ok = (
            bp_soc_mutated != bp_soc_orig
            and soc_res.status == "FAIL"
            and any("referência a Tensor" in err for err in soc_res.errors)
            and any("referência a Pixel" in err for err in soc_res.errors)
        )
        record(
            "A17-B03",
            "reject_hardcoded_soc_reference_in_phase1_contract",
            soc_ok,
            "referência hardcoded de SoC/dispositivo em contrato genérico Fase 1 rejeitada em modo fail-closed"
            if soc_ok
            else f"referência hardcoded de SoC/dispositivo não foi rejeitada: {soc_res.errors}",
        )

        ws_codenames = tmp_dir / "b03_gm45k_grizzly_malibu_aidl"
        shutil.copytree(aidl_src, ws_codenames / AIDL_ROOT_REL)
        aidl_target = ws_codenames / AIDL_PKG_DIR_REL / "IUpdateManager.aidl"
        aidl_orig = aidl_target.read_text(encoding="utf-8")
        aidl_mutated = aidl_orig + "\n// Alvo proibido: GM45K / grizzly / malibu\n"
        aidl_target.write_text(aidl_mutated, encoding="utf-8")
        codenames_res = validate_gki_kmi_non_interference(ws_codenames)
        codenames_ok = (
            aidl_mutated != aidl_orig
            and codenames_res.status == "FAIL"
            and any(
                "A17-B03" in err and "referência a GM45K" in err for err in codenames_res.errors
            )
            and any(
                "A17-B03" in err and "referência a grizzly" in err for err in codenames_res.errors
            )
            and any(
                "A17-B03" in err and "referência a malibu" in err for err in codenames_res.errors
            )
        )
        record(
            "A17-B03",
            "reject_gm45k_grizzly_malibu_content_in_aidl",
            codenames_ok,
            "referências GM45K/grizzly/malibu em conteúdo .aidl rejeitadas com A17-B03 em modo fail-closed"
            if codenames_ok
            else f"referências GM45K/grizzly/malibu em .aidl não foram rejeitadas: {codenames_res.errors}",
        )


def _run_self_test_a17_blockers(
    repo_root: Path,
    tmp_dir: Path,
    record: Any,
) -> None:
    """Vetores positivos e negativos para A17-B01..A17-B12 (reconciliação da Seção 10)."""
    baseline_blockers, baseline_check = reconcile_phase1_blockers(repo_root)
    baseline_ok = (
        baseline_blockers.reconciled
        and baseline_check.status == "PASS"
        and baseline_blockers.total_count == 12
        and baseline_blockers.blocked_count == 12
        and baseline_blockers.summary == "12/12 BLOCKED"
    )
    record(
        "A17-B01..A17-B12",
        "phase1_blockers_reconciled_12_of_12",
        baseline_ok,
        "12/12 bloqueios A17-B01..A17-B12 reconciliados como BLOCKED"
        if baseline_ok
        else f"reconciliação de bloqueios falhou: summary={baseline_blockers.summary!r}, "
        f"errors={list(baseline_blockers.errors)}",
    )

    doc_src = repo_root / PHASE1_CONTRACTS_DOC_REL
    if not doc_src.is_file():
        for name in (
            "reject_omitted_phase1_blocker",
            "reject_promoted_phase1_blocker_without_evidence",
        ):
            record(
                "A17-B01..A17-B12",
                name,
                False,
                f"documento normativo ausente em {doc_src}",
            )
        return

    doc_orig = doc_src.read_text(encoding="utf-8")

    ws_omitted = _clone_phase1_fixture_workspace(repo_root, tmp_dir / "blockers_omitted")
    doc_omitted = ws_omitted / PHASE1_CONTRACTS_DOC_REL
    doc_without_b12 = "\n".join(
        line for line in doc_orig.splitlines() if not line.startswith("| `A17-B12` |")
    )
    doc_omitted.write_text(doc_without_b12 + "\n", encoding="utf-8")
    omitted_blockers, omitted_check = reconcile_phase1_blockers(ws_omitted)
    omitted_ok = (
        doc_without_b12 != doc_orig
        and not omitted_blockers.reconciled
        and omitted_check.status == "FAIL"
        and any("A17-B12" in err and "omitido" in err for err in omitted_blockers.errors)
    )
    record(
        "A17-B01..A17-B12",
        "reject_omitted_phase1_blocker",
        omitted_ok,
        "omissão de bloqueio (A17-B12) na Seção 10 rejeitada em modo fail-closed"
        if omitted_ok
        else f"omissão de A17-B12 não foi rejeitada: {omitted_blockers.to_dict()}",
    )

    ws_promoted = _clone_phase1_fixture_workspace(repo_root, tmp_dir / "blockers_promoted")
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
    promoted_ok = (
        doc_with_promoted_b09 != doc_orig
        and not promoted_blockers.reconciled
        and promoted_check.status == "FAIL"
        and any(
            "A17-B09" in err and "promoção indevida sem evidência" in err
            for err in promoted_blockers.errors
        )
    )
    record(
        "A17-B01..A17-B12",
        "reject_promoted_phase1_blocker_without_evidence",
        promoted_ok,
        "promoção de bloqueio sem evidência (A17-B09 -> RESOLVED) rejeitada em modo fail-closed"
        if promoted_ok
        else f"promoção sem evidência de A17-B09 não foi rejeitada: {promoted_blockers.to_dict()}",
    )


def run_phase1_self_test(repo_root: Path) -> GateCheckResult:
    """Executa bateria determinística fail-closed (`--self-test`, segura sob `python3 -O`)."""
    errors: list[str] = []
    vectors: list[dict[str, Any]] = []

    def _record(gate_id: str, name: str, passed: bool, details: str) -> None:
        vectors.append(
            {
                "gate_id": gate_id,
                "name": name,
                "passed": passed,
                "details": details,
            }
        )
        if not passed:
            errors.append(f"A17-SELF-TEST [{gate_id}/{name}]: {details}")

    with tempfile.TemporaryDirectory(prefix="arkhe_a17_phase1_selftest_") as tmp_name:
        tmp_dir = Path(tmp_name)
        _run_self_test_a17_b09(tmp_dir, _record)
        _run_self_test_a17_b02_b10(repo_root, tmp_dir, _record)
        _run_self_test_a17_b03(repo_root, tmp_dir, _record)
        _run_self_test_a17_blockers(repo_root, tmp_dir, _record)

    covered_gates = ["A17-B09", "A17-B02/A17-B10", "A17-B03", "A17-B01..A17-B12"]
    passed = bool(vectors) and all(v["passed"] for v in vectors) and not errors
    return GateCheckResult(
        gate_id="A17-SELF-TEST",
        name="phase1_gate_self_test",
        status="PASS" if passed else "FAIL",
        code="OK" if passed else "FAIL_CLOSED",
        errors=tuple(errors),
        details={
            "covered_gates": covered_gates,
            "python_optimize": not __debug__,
            "vector_count": len(vectors),
            "vectors": vectors,
        },
    )


def run_phase1_gate(
    repo_root: Path,
    *,
    locked_manifest_path: Path | None = None,
    sha256_path: Path | None = None,
    expected_sha256: str | None = None,
    require_lock: bool = False,
    changed_paths: Sequence[str] | None = None,
    self_test: bool = False,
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

    checks_list: list[GateCheckResult] = [lock_check, soong_check, gki_check, blockers_check]
    if self_test:
        checks_list.append(run_phase1_self_test(repo_root))

    checks = tuple(checks_list)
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
        "--self-test",
        action="store_true",
        help=(
            "Executa autoteste determinístico fail-closed (compatível com python3 -O) "
            "cobrindo fixtures positivas e negativas de A17-B09, A17-B02/A17-B10, "
            "A17-B03 e reconciliação A17-B01..A17-B12."
        ),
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
        self_test=bool(args.self_test),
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
