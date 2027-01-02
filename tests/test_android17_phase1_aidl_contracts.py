"""Suíte estática fail-closed para contratos Fase 1 Android 17 QPR2 + GKI e baseline AIDL.

Valida estaticamente `AIDL-C001..C010` e exercita testes negativos sintéticos equivalentes a
`AIDL-N001..N002` para o loop `dHi93Ie89Sc` em `rafael-arkhe/arkhe-os`:
- `docs/contracts/ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1.md`
- `docs/contracts/ARKHE-ANDROID17-AIDL-CONTRACT-COMPILATION-BASELINE-v0.1.md`
- `device/arkhe/common/aidl/Android.bp`
- `device/arkhe/common/aidl/aidl/com/arkhe/android/update/*.aidl` (9 arquivos)
- `device/arkhe/common/aidl/tests/expected/contract_inventory.json`

Nota normativa: `AIDL_COMPILATION_NOT_RUN` — esta suíte executa validação estática determinística
no repositório e não alega compilação Soong em árvore AOSP.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

PHASE1_DOC_REL = Path("docs/contracts/ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1.md")
BASELINE_DOC_REL = Path("docs/contracts/ARKHE-ANDROID17-AIDL-CONTRACT-COMPILATION-BASELINE-v0.1.md")
AIDL_ROOT_REL = Path("device/arkhe/common/aidl")
ANDROID_BP_REL = AIDL_ROOT_REL / "Android.bp"
AIDL_PKG_DIR_REL = AIDL_ROOT_REL / "aidl/com/arkhe/android/update"
INVENTORY_REL = AIDL_ROOT_REL / "tests/expected/contract_inventory.json"

REQUIRED_LOCKS: tuple[str, ...] = (
    "DEVICE_TARGET_NOT_SELECTED",
    "SERVICE_IMPLEMENTATION_NOT_AUTHORIZED",
    "GKI_MODIFICATION_NOT_AUTHORIZED",
    "AIDL_COMPILATION_NOT_RUN",
    "FREEZE_NOT_AUTHORIZED",
)

FORBIDDEN_SOC_OR_GKI_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("referência a kernel/", re.compile(r"\bkernel/", re.IGNORECASE)),
    ("referência a system/update_engine/", re.compile(r"system/update_engine/", re.IGNORECASE)),
    ("referência a Pixel", re.compile(r"\bpixel\b", re.IGNORECASE)),
    ("referência a Tensor", re.compile(r"\btensor\b", re.IGNORECASE)),
    ("referência a Snapdragon", re.compile(r"\bsnapdragon\b", re.IGNORECASE)),
    ("referência a MediaTek", re.compile(r"\bmediatek\b", re.IGNORECASE)),
)

FORBIDDEN_MUTATION_METHOD_PREFIXES: tuple[str, ...] = (
    "apply",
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
    "set",
    "start",
    "stop",
    "switch",
    "trigger",
    "write",
)

FORBIDDEN_IMPL_EXTENSIONS: frozenset[str] = frozenset(
    {".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".java", ".kt", ".te"}
)

FORBIDDEN_GKI_PATHS: tuple[Path, ...] = (
    Path("kernel"),
    Path("system/update_engine"),
)

LOCKED_MANIFEST_FILENAME = "android17-qpr2-locked.xml"
SHA1_HEX_RE = re.compile(r"^[0-9a-f]{40}$")


def validate_locked_manifest_xml(manifest_path: Path) -> str:
    """Valida sintaticamente um manifesto travado `android17-qpr2-locked.xml` (A17-B09).

    Retorna o digest SHA-256 hexadecimal do arquivo quando válido; caso contrário falha fechado.
    """
    if not manifest_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: A17-B09: manifesto travado ausente: {manifest_path.as_posix()}"
        )

    raw_bytes = manifest_path.read_bytes()
    try:
        root = ET.fromstring(raw_bytes)
    except ET.ParseError as exc:
        raise ValueError(
            f"FAIL_CLOSED: A17-B09: XML malformado em {manifest_path.name}: {exc}"
        ) from exc

    if root.tag != "manifest":
        raise ValueError(
            f"FAIL_CLOSED: A17-B09: elemento raiz esperado <manifest> em {manifest_path.name}, "
            f"encontrado <{root.tag}>"
        )

    projects = root.findall("project")
    if not projects:
        raise ValueError(
            f"FAIL_CLOSED: A17-B09: nenhum elemento <project> encontrado em {manifest_path.name}"
        )

    seen_paths: set[str] = set()
    for idx, project in enumerate(projects):
        name = (project.attrib.get("name") or "").strip()
        proj_path = (project.attrib.get("path") or "").strip()
        revision = (project.attrib.get("revision") or "").strip()

        if not name or not proj_path:
            raise ValueError(
                f"FAIL_CLOSED: A17-B09: <project> #{idx} sem atributos obrigatórios 'name'/'path'"
            )
        if proj_path in seen_paths:
            raise ValueError(
                f"FAIL_CLOSED: A17-B09: path duplicado em {manifest_path.name}: {proj_path}"
            )
        if not SHA1_HEX_RE.fullmatch(revision):
            raise ValueError(
                f"FAIL_CLOSED: A17-B09: revisão não travada (esperado SHA-1 de 40 hex) "
                f"para projeto {name!r}: {revision!r}"
            )
        seen_paths.add(proj_path)

    return hashlib.sha256(raw_bytes).hexdigest()


def _strip_comments(text: str) -> str:
    """Remove comentários de bloco /* ... */ e de linha // ... para parsing estático."""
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


def _validate_enum_file(path: Path, spec: dict[str, object], errors: list[str]) -> None:
    raw = path.read_text(encoding="utf-8")
    code = _strip_comments(raw)
    type_name = str(spec["type_name"])

    if '@Backing(type="int")' not in code:
        errors.append(f'{path.name}: anotação @Backing(type="int") obrigatória ausente')

    try:
        body = _extract_brace_body(code, rf"\benum\s+{re.escape(type_name)}\s*\{{", path.name)
    except ValueError as exc:
        errors.append(str(exc))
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
                f"{path.name}: membro de enum sem valor inteiro explícito ou inválido: {line!r}"
            )
            continue
        name, val_str = match.group(1), match.group(2)
        val = int(val_str)
        if name in seen_names:
            errors.append(f"{path.name}: nome de enum duplicado: {name}")
        if val in seen_ids:
            errors.append(
                f"{path.name}: ID inteiro duplicado {val} em {name} (já usado por {seen_ids[val]})"
            )
        seen_names.add(name)
        seen_ids[val] = name
        members.append((name, val))

    expected_count = int(spec["expected_member_count"])
    if len(members) != expected_count:
        errors.append(
            f"{path.name}: esperados {expected_count} membros de enum, encontrados {len(members)}"
        )

    if members:
        if "first_member" in spec and members[0][0] != spec["first_member"]:
            errors.append(
                f"{path.name}: primeiro membro esperado {spec['first_member']}, encontrado {members[0][0]}"
            )
        if "last_member" in spec and members[-1][0] != spec["last_member"]:
            errors.append(
                f"{path.name}: último membro esperado {spec['last_member']}, encontrado {members[-1][0]}"
            )

    for req_member in spec.get("required_members", []):
        if str(req_member) not in seen_names:
            errors.append(f"{path.name}: membro obrigatório ausente: {req_member}")

    for forb_member in spec.get("forbidden_members", []):
        if str(forb_member) in seen_names:
            errors.append(f"{path.name}: membro proibido encontrado: {forb_member}")


def _validate_parcelable_file(path: Path, spec: dict[str, object], errors: list[str]) -> None:
    raw = path.read_text(encoding="utf-8")
    code = _strip_comments(raw)
    type_name = str(spec["type_name"])

    try:
        body = _extract_brace_body(code, rf"\bparcelable\s+{re.escape(type_name)}\s*\{{", path.name)
    except ValueError as exc:
        errors.append(str(exc))
        return

    fields: list[str] = []
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if not line.endswith(";"):
            errors.append(f"{path.name}: declaração de campo inválida (sem ';'): {line!r}")
            continue
        stmt = line[:-1].strip()
        match = re.fullmatch(
            r"([A-Za-z_][A-Za-z0-9_<>\[\]\.]*)\s+([a-z][A-Za-z0-9_]*)\s*=\s*(.+)",
            stmt,
        )
        if not match:
            errors.append(f"{path.name}: campo de parcelable sem valor default explícito: {line!r}")
            continue
        field_name = match.group(2)
        default_expr = match.group(3).strip()
        if not default_expr:
            errors.append(f"{path.name}: valor default vazio para campo {field_name}")
            continue
        fields.append(field_name)

    expected_count = int(spec["expected_field_count"])
    if len(fields) != expected_count:
        errors.append(
            f"{path.name}: esperados {expected_count} campos no parcelable, encontrados {len(fields)}"
        )

    for req_field in spec.get("required_fields", []):
        if str(req_field) not in fields:
            errors.append(f"{path.name}: campo obrigatório ausente: {req_field}")


def _validate_interface_file(path: Path, spec: dict[str, object], errors: list[str]) -> None:
    raw = path.read_text(encoding="utf-8")
    code = _strip_comments(raw)
    type_name = str(spec["type_name"])
    expect_oneway = bool(spec.get("oneway", False))

    if expect_oneway:
        header_pattern = rf"\boneway\s+interface\s+{re.escape(type_name)}\s*\{{"
    else:
        if re.search(rf"\boneway\s+interface\s+{re.escape(type_name)}\b", code):
            errors.append(f"{path.name}: interface {type_name} não deve ser oneway")
        header_pattern = rf"\binterface\s+{re.escape(type_name)}\s*\{{"

    try:
        body = _extract_brace_body(code, header_pattern, path.name)
    except ValueError as exc:
        errors.append(str(exc))
        return

    methods: list[str] = []
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = re.fullmatch(
            r"(?:oneway\s+)?([A-Za-z_][A-Za-z0-9_<>\[\]\.]*)\s+([a-z][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*;",
            line,
        )
        if not match:
            errors.append(f"{path.name}: assinatura de método inválida: {line!r}")
            continue
        method_name = match.group(2)
        methods.append(method_name)
        lower_name = method_name.lower()
        for prefix in FORBIDDEN_MUTATION_METHOD_PREFIXES:
            if lower_name.startswith(prefix):
                errors.append(
                    f"{path.name}: método de escrita/mutação de boot ou OTA proibido detectado: {method_name}"
                )

    expected_methods = [str(m) for m in spec.get("expected_methods", [])]
    if len(methods) != int(spec["expected_method_count"]) or methods != expected_methods:
        errors.append(
            f"{path.name}: métodos divergentes do inventário; esperados {expected_methods}, encontrados {methods}"
        )


def _validate_android_bp(
    bp_path: Path,
    inventory: dict[str, object],
    errors: list[str],
) -> None:
    if not bp_path.is_file():
        errors.append(f"Android.bp ausente: {ANDROID_BP_REL.as_posix()}")
        return

    raw = bp_path.read_text(encoding="utf-8")
    code = _strip_comments(raw)

    for label, pattern in FORBIDDEN_SOC_OR_GKI_PATTERNS:
        if pattern.search(raw):
            errors.append(f"Android.bp: {label} proibida detectada")

    bp_spec = inventory["android_bp"]
    assert isinstance(bp_spec, dict)
    expected_name = str(bp_spec["name"])

    if not re.search(r"\baidl_interface\s*\{", code):
        errors.append("Android.bp: módulo aidl_interface ausente")

    if not re.search(rf'\bname\s*:\s*"{re.escape(expected_name)}"', code):
        errors.append(f"Android.bp: name esperado {expected_name!r} ausente")

    if not re.search(r"\bunstable\s*:\s*true\b", code):
        errors.append("Android.bp: propriedade obrigatória 'unstable: true' ausente")

    if re.search(r"\bunstable\s*:\s*false\b", code):
        errors.append("Android.bp: 'unstable: false' proibido sob FREEZE_NOT_AUTHORIZED")

    for forbidden_prop in bp_spec["forbidden_properties"]:
        if re.search(rf"\b{re.escape(str(forbidden_prop))}\s*:", code):
            errors.append(f"Android.bp: propriedade proibida detectada: {forbidden_prop}")

    if re.search(r"\bndk_platform\b", code):
        errors.append(
            "Android.bp: backend legado 'ndk_platform' proibido em Android 13+/17 (usar backend 'ndk')"
        )

    if not re.search(r"\bjava\s*:\s*\{\s*enabled\s*:\s*true\s*,?\s*\}", code, flags=re.DOTALL):
        errors.append("Android.bp: backend java com enabled: true ausente")

    if not re.search(r"\bndk\s*:\s*\{\s*enabled\s*:\s*true\s*,?\s*\}", code, flags=re.DOTALL):
        errors.append("Android.bp: backend ndk com enabled: true ausente")

    files_spec = inventory["files"]
    assert isinstance(files_spec, list)
    for item in files_spec:
        assert isinstance(item, dict)
        expected_src = f"aidl/com/arkhe/android/update/{item['filename']}"
        if f'"{expected_src}"' not in code:
            errors.append(f"Android.bp: arquivo .aidl ausente em srcs: {expected_src}")


def _validate_docs(repo_root: Path, errors: list[str]) -> None:
    phase1_path = repo_root / PHASE1_DOC_REL
    baseline_path = repo_root / BASELINE_DOC_REL

    if not phase1_path.is_file():
        errors.append(f"documento normativo ausente: {PHASE1_DOC_REL.as_posix()}")
    else:
        p1 = phase1_path.read_text(encoding="utf-8")
        for lock in REQUIRED_LOCKS:
            if lock not in p1:
                errors.append(f"{PHASE1_DOC_REL.name}: trava obrigatória ausente: {lock}")
        for inv_idx in range(1, 11):
            inv_id = f"A17-I{inv_idx:02d}"
            if f"| `{inv_id}` |" not in p1:
                errors.append(f"{PHASE1_DOC_REL.name}: invariante ausente: {inv_id}")
        for blk_idx in range(1, 13):
            blk_id = f"A17-B{blk_idx:02d}"
            if not re.search(rf"\|\s*`{re.escape(blk_id)}`\s*\|[^\n]*\|\s*`BLOCKED`\s*\|", p1):
                errors.append(
                    f"{PHASE1_DOC_REL.name}: bloqueio {blk_id} ausente ou sem status BLOCKED"
                )
        for ev_idx in range(1, 6):
            ev_id = f"E{ev_idx}"
            if f"| `{ev_id}` |" not in p1:
                errors.append(f"{PHASE1_DOC_REL.name}: item de verificação ausente: {ev_id}")

        required_p1_tokens = (
            "com.arkhe.android.update",
            "ArkheError",
            "UpdateEvent",
            "IUpdateObserver",
            "UpdateSnapshot",
            "IUpdateManager",
            "IArkheUpdateCallback",
            "IDLE..QUARANTINED",
            "rawUpdateEngineStatus",
            "rawUpdateEngineErrorCode",
            "PAYLOAD_APPLICATION_COMPLETE",
            "RECEIVE_EVENT -> COMMIT -> ACKNOWLEDGE",
            "arkhe_update",
            "SELINUX_POLICY_CANDIDATE",
            "system_ext",
            "BootEvidence",
            "IBootControl",
            "KeyMint",
            "RootOfTrust",
            "challenge",
            "BOOT_EVIDENCE_VALID",
            "BOOT_EVIDENCE_DEGRADED",
            "BOOT_EVIDENCE_STALE",
            "BOOT_EVIDENCE_INVALID",
            "BOOT_EVIDENCE_UNAVAILABLE",
        )
        for token in required_p1_tokens:
            if token not in p1:
                errors.append(f"{PHASE1_DOC_REL.name}: token normativo ausente: {token}")

    if not baseline_path.is_file():
        errors.append(f"documento normativo ausente: {BASELINE_DOC_REL.as_posix()}")
    else:
        b1 = baseline_path.read_text(encoding="utf-8")
        for lock in REQUIRED_LOCKS:
            if lock not in b1:
                errors.append(f"{BASELINE_DOC_REL.name}: trava obrigatória ausente: {lock}")
        for inv_idx in range(1, 8):
            inv_id = f"AIDL-I{inv_idx:02d}"
            if f"| `{inv_id}` |" not in b1:
                errors.append(f"{BASELINE_DOC_REL.name}: invariante ausente: {inv_id}")
        for c_idx in range(1, 19):
            c_id = f"AIDL-C{c_idx:03d}"
            if f"| `{c_id}` |" not in b1:
                errors.append(f"{BASELINE_DOC_REL.name}: caso de teste ausente: {c_id}")
        for c_idx in range(11, 19):
            c_id = f"AIDL-C{c_idx:03d}"
            if not re.search(rf"\|\s*`{re.escape(c_id)}`\s*\|[^\n]*`NOT_RUN`", b1):
                errors.append(f"{BASELINE_DOC_REL.name}: {c_id} deve permanecer marcado NOT_RUN")
        for n_idx in range(1, 7):
            n_id = f"AIDL-N{n_idx:03d}"
            if f"| `{n_id}` |" not in b1:
                errors.append(f"{BASELINE_DOC_REL.name}: teste negativo ausente: {n_id}")
        for n_idx in range(3, 7):
            n_id = f"AIDL-N{n_idx:03d}"
            if not re.search(rf"\|\s*`{re.escape(n_id)}`\s*\|[^\n]*`NOT_RUN`", b1):
                errors.append(f"{BASELINE_DOC_REL.name}: {n_id} deve permanecer marcado NOT_RUN")

        required_b1_tokens = (
            "android17-qpr2-release",
            "ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821",
            "2026-12-01",
            "c8e0a5f29d507a128fc51a16dba09ed9c6fa7bb3",
            "repo manifest -r -o android17-qpr2-locked.xml",
            "sha256sum android17-qpr2-locked.xml",
            "FULL_REPOSITORY_REVISION_LOCK_PENDING",
            "inicializar o Soong",
            "m nothing",
            "SOONG_GRAPH = NOT_VALIDATED",
            "não comprova compilação dos backends",
            "m arkhe_android_update_aidl-java",
            "JAVA_BACKEND = NOT_COMPILED",
            "m arkhe_android_update_aidl-ndk",
            "NDK_BACKEND = NOT_COMPILED",
            "ndk_platform",
            "sem `-k` na primeira rodada",
            "android17-qpr2-locked.xml",
            "SHA-256",
            "exit code",
            "Inventário dos módulos Soong gerados",
            "Revisão Git de `Android.bp` e `.aidl`",
            "Comparação de enums/parcelables com o contrato",
            "device/arkhe/common/aidl/",
            "arkhe_android_update_aidl",
            "unstable: true",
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
        for token in required_b1_tokens:
            if token not in b1:
                errors.append(f"{BASELINE_DOC_REL.name}: token normativo ausente: {token}")


def validate_android17_phase1_aidl_contracts(repo_root: Path) -> None:
    """Executa validação estática completa AIDL-C001..C010 em modo fail-closed."""
    errors: list[str] = []

    inventory_path = repo_root / INVENTORY_REL
    if not inventory_path.is_file():
        raise ValueError(f"FAIL_CLOSED: inventário AIDL ausente: {INVENTORY_REL.as_posix()}")

    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    expected_pkg = str(inventory["package"])
    expected_files = inventory["files"]
    assert isinstance(expected_files, list)

    if len(expected_files) != 9 or int(inventory["expected_file_count"]) != 9:
        errors.append(
            f"inventário deve declarar exatamente 9 arquivos .aidl (encontrado {len(expected_files)})"
        )

    pkg_dir = repo_root / AIDL_PKG_DIR_REL
    if not pkg_dir.is_dir():
        errors.append(f"diretório do pacote AIDL ausente: {AIDL_PKG_DIR_REL.as_posix()}")
        actual_aidl_names: set[str] = set()
    else:
        actual_aidl_names = {p.name for p in pkg_dir.glob("*.aidl")}

    expected_aidl_names = {str(item["filename"]) for item in expected_files}
    missing_aidl = sorted(expected_aidl_names - actual_aidl_names)
    extra_aidl = sorted(actual_aidl_names - expected_aidl_names)
    if missing_aidl:
        errors.append(f"arquivos .aidl ausentes: {missing_aidl}")
    if extra_aidl:
        errors.append(f"arquivos .aidl inesperados fora do inventário: {extra_aidl}")

    for item in expected_files:
        assert isinstance(item, dict)
        aidl_path = repo_root / str(item["rel_path"])
        if not aidl_path.is_file():
            continue
        raw = aidl_path.read_text(encoding="utf-8")
        code = _strip_comments(raw)

        if f"package {expected_pkg};" not in code:
            errors.append(f"{aidl_path.name}: declaração 'package {expected_pkg};' ausente")

        for label, pattern in FORBIDDEN_SOC_OR_GKI_PATTERNS:
            if pattern.search(raw):
                errors.append(f"{aidl_path.name}: {label} proibida detectada")

        kind = str(item["kind"])
        if kind == "enum":
            _validate_enum_file(aidl_path, item, errors)
        elif kind == "parcelable":
            _validate_parcelable_file(aidl_path, item, errors)
        elif kind == "interface":
            _validate_interface_file(aidl_path, item, errors)
        else:
            errors.append(f"{aidl_path.name}: tipo de contrato desconhecido no inventário: {kind}")

    _validate_android_bp(repo_root / ANDROID_BP_REL, inventory, errors)

    # Verifica ausência de implementações de serviço ou diretórios aidl_api (freeze) sob device/arkhe/
    device_arkhe_dir = repo_root / "device" / "arkhe"
    if device_arkhe_dir.exists():
        for path in device_arkhe_dir.rglob("*"):
            if path.is_dir() and path.name == "aidl_api":
                errors.append(
                    f"diretório de freeze aidl_api não autorizado detectado: {path.relative_to(repo_root).as_posix()}"
                )
            if path.is_file() and path.suffix in FORBIDDEN_IMPL_EXTENSIONS:
                errors.append(
                    f"arquivo de implementação de serviço/política não autorizado: {path.relative_to(repo_root).as_posix()}"
                )

    # A17-B03: presença proibida de caminhos kernel/ ou system/update_engine/ sob GKI_MODIFICATION_NOT_AUTHORIZED
    for forbidden_rel in FORBIDDEN_GKI_PATHS:
        if (repo_root / forbidden_rel).exists():
            errors.append(
                "A17-B03: caminho proibido sob GKI_MODIFICATION_NOT_AUTHORIZED detectado: "
                f"{forbidden_rel.as_posix()}/"
            )

    # A17-B09: validação sintática fail-closed caso exista fixture de manifesto travado no workspace
    locked_manifest_path = repo_root / LOCKED_MANIFEST_FILENAME
    if locked_manifest_path.exists():
        try:
            validate_locked_manifest_xml(locked_manifest_path)
        except ValueError as exc:
            errors.append(str(exc))

    _validate_docs(repo_root, errors)

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação dos contratos Fase 1 Android 17 / AIDL:\n - {joined}"
        )


def _clone_contract_workspace(tmp_path: Path) -> Path:
    """Copia os artefatos de contrato para tmp_path para testes negativos isolados."""
    for rel in (PHASE1_DOC_REL, BASELINE_DOC_REL):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / rel, dst)

    shutil.copytree(REPO_ROOT / AIDL_ROOT_REL, tmp_path / AIDL_ROOT_REL)
    return tmp_path


def test_android17_phase1_aidl_contracts_fail_closed() -> None:
    """Teste consumidor principal (AIDL-C001..C010): valida toda a árvore real do repositório."""
    validate_android17_phase1_aidl_contracts(REPO_ROOT)


def test_aidl_n001_fails_when_aidl_file_deleted(tmp_path: Path) -> None:
    """AIDL-N001: remoção de qualquer arquivo .aidl deve falhar imediatamente."""
    ws = _clone_contract_workspace(tmp_path)
    (ws / AIDL_PKG_DIR_REL / "UpdateEvent.aidl").unlink()

    with pytest.raises(ValueError, match="arquivos .aidl ausentes"):
        validate_android17_phase1_aidl_contracts(ws)


def test_aidl_n001_fails_on_duplicate_enum_id(tmp_path: Path) -> None:
    """AIDL-N001: ID duplicado em enum deve falhar imediatamente."""
    ws = _clone_contract_workspace(tmp_path)
    state_file = ws / AIDL_PKG_DIR_REL / "ArkheUpdateState.aidl"
    original = state_file.read_text(encoding="utf-8")
    tampered = original.replace("DOWNLOADING = 3,", "DOWNLOADING = 2,", 1)
    assert tampered != original
    state_file.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="ID inteiro duplicado"):
        validate_android17_phase1_aidl_contracts(ws)


def test_aidl_n001_fails_on_parcelable_field_without_default(tmp_path: Path) -> None:
    """AIDL-N001: campo de parcelable sem valor default explícito deve falhar imediatamente."""
    ws = _clone_contract_workspace(tmp_path)
    ev_file = ws / AIDL_PKG_DIR_REL / "UpdateEvent.aidl"
    original = ev_file.read_text(encoding="utf-8")
    tampered = original.replace("int rawUpdateEngineStatus = -1;", "int rawUpdateEngineStatus;", 1)
    assert tampered != original
    ev_file.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="sem valor default explícito"):
        validate_android17_phase1_aidl_contracts(ws)


def test_aidl_n002_fails_on_vintf_stability_in_android_bp(tmp_path: Path) -> None:
    """AIDL-N002: inserção de stability: 'vintf' no Android.bp deve falhar imediatamente."""
    ws = _clone_contract_workspace(tmp_path)
    bp_file = ws / ANDROID_BP_REL
    original = bp_file.read_text(encoding="utf-8")
    tampered = original.replace("unstable: true,", 'unstable: true,\n    stability: "vintf",', 1)
    bp_file.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="propriedade proibida detectada: stability"):
        validate_android17_phase1_aidl_contracts(ws)


def test_aidl_n002_fails_on_vendor_available_in_android_bp(tmp_path: Path) -> None:
    """AIDL-N002: inserção de vendor_available no Android.bp deve falhar imediatamente."""
    ws = _clone_contract_workspace(tmp_path)
    bp_file = ws / ANDROID_BP_REL
    original = bp_file.read_text(encoding="utf-8")
    tampered = original.replace(
        "unstable: true,", "unstable: true,\n    vendor_available: true,", 1
    )
    bp_file.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="propriedade proibida detectada: vendor_available"):
        validate_android17_phase1_aidl_contracts(ws)


def test_aidl_n002_fails_on_ndk_platform_in_android_bp(tmp_path: Path) -> None:
    """AIDL-N002: inserção de backend legado ndk_platform no Android.bp deve falhar imediatamente."""
    ws = _clone_contract_workspace(tmp_path)
    bp_file = ws / ANDROID_BP_REL
    original = bp_file.read_text(encoding="utf-8")
    tampered = original.replace(
        "        ndk: {\n            enabled: true,\n        },",
        "        ndk: {\n            enabled: true,\n        },\n"
        "        ndk_platform: {\n            enabled: true,\n        },",
        1,
    )
    assert tampered != original
    bp_file.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="ndk_platform"):
        validate_android17_phase1_aidl_contracts(ws)


def test_aidl_n002_fails_on_boot_ota_write_method_in_interface(tmp_path: Path) -> None:
    """AIDL-N002: método de escrita/mutação de boot ou OTA em interface deve falhar imediatamente."""
    ws = _clone_contract_workspace(tmp_path)
    mgr_file = ws / AIDL_PKG_DIR_REL / "IUpdateManager.aidl"
    original = mgr_file.read_text(encoding="utf-8")
    tampered = original.replace(
        "ArkheError unregisterCallback(in IArkheUpdateCallback callback);",
        "ArkheError unregisterCallback(in IArkheUpdateCallback callback);\n"
        "    ArkheError applyPayload(String url);",
        1,
    )
    mgr_file.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="método de escrita/mutação de boot ou OTA proibido"):
        validate_android17_phase1_aidl_contracts(ws)


@pytest.mark.parametrize(
    "forbidden_ref",
    [
        "Pixel",
        "Tensor",
        "Snapdragon",
        "MediaTek",
        "kernel/gki",
        "system/update_engine/binder",
    ],
)
def test_aidl_n002_fails_on_soc_device_or_gki_reference(
    tmp_path: Path,
    forbidden_ref: str,
) -> None:
    """AIDL-N002: qualquer referência a SoC/dispositivo ou GKI em .aidl/Android.bp deve falhar."""
    ws = _clone_contract_workspace(tmp_path)
    bp_file = ws / ANDROID_BP_REL
    bp_file.write_text(
        bp_file.read_text(encoding="utf-8") + f"\n// {forbidden_ref}\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="proibida detectada"):
        validate_android17_phase1_aidl_contracts(ws)


def test_aidl_n002_fails_on_unauthorized_service_implementation_file(tmp_path: Path) -> None:
    """SERVICE_IMPLEMENTATION_NOT_AUTHORIZED: arquivo .cpp/.rs/.java sob device/arkhe/ deve falhar."""
    ws = _clone_contract_workspace(tmp_path)
    rogue_service = ws / "device/arkhe/common/aidl/service.cpp"
    rogue_service.write_text("// unauthorized binder daemon\n", encoding="utf-8")

    with pytest.raises(ValueError, match="implementação de serviço/política não autorizado"):
        validate_android17_phase1_aidl_contracts(ws)


@pytest.mark.parametrize("lock_token", REQUIRED_LOCKS)
def test_docs_fail_closed_when_authorization_lock_removed(
    tmp_path: Path,
    lock_token: str,
) -> None:
    """Remoção de qualquer trava obrigatória nos contratos normativos deve falhar fechado."""
    ws = _clone_contract_workspace(tmp_path)
    doc = ws / PHASE1_DOC_REL
    doc.write_text(
        doc.read_text(encoding="utf-8").replace(lock_token, "LOCK_REMOVED"),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="trava obrigatória ausente"):
        validate_android17_phase1_aidl_contracts(ws)


@pytest.mark.parametrize(
    "baseline_token",
    [
        "SOONG_GRAPH = NOT_VALIDATED",
        "JAVA_BACKEND = NOT_COMPILED",
        "NDK_BACKEND = NOT_COMPILED",
        "FULL_REPOSITORY_REVISION_LOCK_PENDING",
        "sha256sum android17-qpr2-locked.xml",
        "ndk_platform",
        "m nothing",
        "m arkhe_android_update_aidl-java",
        "m arkhe_android_update_aidl-ndk",
        "Inventário dos módulos Soong gerados",
    ],
)
def test_baseline_doc_fails_closed_when_validation_state_or_audit_token_removed(
    tmp_path: Path,
    baseline_token: str,
) -> None:
    """Remoção de estado pendente, comando ou evidência obrigatória do baseline deve falhar fechado."""
    ws = _clone_contract_workspace(tmp_path)
    doc = ws / BASELINE_DOC_REL
    original = doc.read_text(encoding="utf-8")
    tampered = original.replace(baseline_token, "REMOVED_TOKEN")
    assert tampered != original
    doc.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="token normativo ausente"):
        validate_android17_phase1_aidl_contracts(ws)


def test_android17_phase1_negative_guards_b02_b03_b09(tmp_path: Path) -> None:
    """Casos negativos simulados para A17-B02, A17-B03 e A17-B09 em modo fail-closed."""
    # A17-B02 (1/2): stability: "vintf" em Android.bp deve falhar fechado
    ws_b02_vintf = _clone_contract_workspace(tmp_path / "b02_vintf")
    bp_vintf = ws_b02_vintf / ANDROID_BP_REL
    bp_vintf_orig = bp_vintf.read_text(encoding="utf-8")
    bp_vintf_tampered = bp_vintf_orig.replace(
        "unstable: true,", 'unstable: true,\n    stability: "vintf",', 1
    )
    assert bp_vintf_tampered != bp_vintf_orig
    bp_vintf.write_text(bp_vintf_tampered, encoding="utf-8")
    with pytest.raises(ValueError, match="propriedade proibida detectada: stability"):
        validate_android17_phase1_aidl_contracts(ws_b02_vintf)

    # A17-B02 (2/2): vendor_available: true em Android.bp deve falhar fechado
    ws_b02_vendor = _clone_contract_workspace(tmp_path / "b02_vendor_available")
    bp_vendor = ws_b02_vendor / ANDROID_BP_REL
    bp_vendor_orig = bp_vendor.read_text(encoding="utf-8")
    bp_vendor_tampered = bp_vendor_orig.replace(
        "unstable: true,", "unstable: true,\n    vendor_available: true,", 1
    )
    assert bp_vendor_tampered != bp_vendor_orig
    bp_vendor.write_text(bp_vendor_tampered, encoding="utf-8")
    with pytest.raises(ValueError, match="propriedade proibida detectada: vendor_available"):
        validate_android17_phase1_aidl_contracts(ws_b02_vendor)

    # A17-B03 (1/2): presença proibida de caminho kernel/ deve falhar fechado
    ws_b03_kernel = _clone_contract_workspace(tmp_path / "b03_kernel")
    rogue_kernel = ws_b03_kernel / "kernel" / "gki_patch.c"
    rogue_kernel.parent.mkdir(parents=True, exist_ok=True)
    rogue_kernel.write_text("// unauthorized GKI patch\n", encoding="utf-8")
    with pytest.raises(ValueError, match=r"A17-B03.*kernel/"):
        validate_android17_phase1_aidl_contracts(ws_b03_kernel)

    # A17-B03 (2/2): presença proibida de caminho system/update_engine/ deve falhar fechado
    ws_b03_ue = _clone_contract_workspace(tmp_path / "b03_update_engine")
    rogue_ue = ws_b03_ue / "system" / "update_engine" / "binder_service.cc"
    rogue_ue.parent.mkdir(parents=True, exist_ok=True)
    rogue_ue.write_text("// unauthorized update_engine modification\n", encoding="utf-8")
    with pytest.raises(ValueError, match=r"A17-B03.*system/update_engine/"):
        validate_android17_phase1_aidl_contracts(ws_b03_ue)

    # A17-B09 (controle positivo): fixture sintaticamente válida de android17-qpr2-locked.xml
    ws_b09_valid = _clone_contract_workspace(tmp_path / "b09_valid")
    valid_manifest_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<manifest>\n"
        '  <remote name="aosp" fetch="https://android.googlesource.com/" />\n'
        '  <default revision="android17-qpr2-release" remote="aosp" />\n'
        '  <project name="platform/build" path="build/make" '
        'revision="ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821" />\n'
        '  <project name="platform/system/tools/aidl" path="system/tools/aidl" '
        'revision="c8e0a5f29d507a128fc51a16dba09ed9c6fa7bb3" />\n'
        "</manifest>\n"
    )
    valid_manifest_path = ws_b09_valid / LOCKED_MANIFEST_FILENAME
    valid_manifest_path.write_text(valid_manifest_xml, encoding="utf-8")
    digest = validate_locked_manifest_xml(valid_manifest_path)
    assert digest == hashlib.sha256(valid_manifest_xml.encode("utf-8")).hexdigest()
    validate_android17_phase1_aidl_contracts(ws_b09_valid)

    # A17-B09 (casos negativos): XML malformado, raiz inválida, vazio, revisão não travada,
    # atributos ausentes e path duplicado devem falhar fechado
    invalid_manifest_cases: tuple[tuple[str, str, str], ...] = (
        (
            "b09_malformed_xml",
            "<manifest><project name='platform/build' path='build/make' "
            "revision='ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821'",
            r"A17-B09.*XML malformado",
        ),
        (
            "b09_invalid_root",
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<projects><project name="platform/build" path="build/make" '
            'revision="ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821" /></projects>\n',
            r"A17-B09.*elemento raiz esperado <manifest>",
        ),
        (
            "b09_no_projects",
            '<?xml version="1.0" encoding="UTF-8"?>\n<manifest />\n',
            r"A17-B09.*nenhum elemento <project>",
        ),
        (
            "b09_unpinned_revision",
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            "<manifest>\n"
            '  <project name="platform/build" path="build/make" '
            'revision="android17-qpr2-release" />\n'
            "</manifest>\n",
            r"A17-B09.*revisão não travada",
        ),
        (
            "b09_missing_attrs",
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            "<manifest>\n"
            '  <project name="platform/build" '
            'revision="ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821" />\n'
            "</manifest>\n",
            r"A17-B09.*atributos obrigatórios",
        ),
        (
            "b09_duplicate_path",
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            "<manifest>\n"
            '  <project name="platform/build" path="build/make" '
            'revision="ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821" />\n'
            '  <project name="platform/build2" path="build/make" '
            'revision="c8e0a5f29d507a128fc51a16dba09ed9c6fa7bb3" />\n'
            "</manifest>\n",
            r"A17-B09.*path duplicado",
        ),
    )

    for case_name, xml_payload, expected_pattern in invalid_manifest_cases:
        ws_case = _clone_contract_workspace(tmp_path / case_name)
        (ws_case / LOCKED_MANIFEST_FILENAME).write_text(xml_payload, encoding="utf-8")
        with pytest.raises(ValueError, match=expected_pattern):
            validate_android17_phase1_aidl_contracts(ws_case)


GATE_VALIDATOR_SCRIPT_REL = Path("scripts/verify_android17_phase1_gate.py")


def _load_gate_validator_module() -> ModuleType:
    """Carrega dinamicamente scripts/verify_android17_phase1_gate.py (falha se deletado)."""
    script_path = REPO_ROOT / GATE_VALIDATOR_SCRIPT_REL
    if not script_path.is_file():
        raise FileNotFoundError(
            f"FAIL_CLOSED: validador obrigatório ausente: {GATE_VALIDATOR_SCRIPT_REL.as_posix()}"
        )
    spec = importlib.util.spec_from_file_location("verify_android17_phase1_gate", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _write_locked_manifest(
    directory: Path,
    xml_content: str,
    *,
    write_sha256: bool = True,
    tamper_sha256: bool = False,
) -> tuple[Path, Path | None]:
    manifest_path = directory / "android17-qpr2-locked.xml"
    manifest_path.write_text(xml_content, encoding="utf-8")
    if not write_sha256:
        return manifest_path, None
    digest = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    if tamper_sha256:
        digest = ("0" if digest[0] != "0" else "1") + digest[1:]
    sha_path = directory / "android17-qpr2-locked.xml.sha256"
    sha_path.write_text(f"{digest}  {manifest_path.name}\n", encoding="utf-8")
    return manifest_path, sha_path


def test_android17_phase1_gate_validator_fail_closed() -> None:
    """Teste consumidor principal do validador Fase 1 (falha se o script for deletado)."""
    gate = _load_gate_validator_module()
    report = gate.assert_phase1_gate(REPO_ROOT)

    assert report.passed is True
    assert tuple(report.active_locks) == REQUIRED_LOCKS

    checks_by_id = {c.gate_id: c for c in report.checks}
    assert checks_by_id["A17-B09"].status == "PENDING"
    assert checks_by_id["A17-B09"].code == "FULL_REPOSITORY_REVISION_LOCK_PENDING"
    assert checks_by_id["A17-B02/A17-B10"].status == "PASS"
    assert checks_by_id["A17-B03"].status == "PASS"

    proc = subprocess.run(
        [sys.executable, "-O", str(REPO_ROOT / GATE_VALIDATOR_SCRIPT_REL), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["passed"] is True
    assert payload["checks"][0]["code"] == "FULL_REPOSITORY_REVISION_LOCK_PENDING"


def test_gate_a17_b09_accepts_valid_pinned_locked_manifest_and_sha256(tmp_path: Path) -> None:
    """A17-B09 positivo: manifesto XML com revisões SHA-1 de 40 hex + SHA-256 íntegro passa."""
    gate = _load_gate_validator_module()
    xml = (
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
    manifest_path, sha_path = _write_locked_manifest(tmp_path, xml)

    result = gate.validate_qpr2_lock(manifest_path, sha_path, require_lock=True)
    assert result.status == "PASS"
    assert result.code == "OK"
    assert result.details["project_count"] == 2


@pytest.mark.parametrize(
    ("revision_attr", "expected_error"),
    [
        ("", "sem atributo 'revision'"),
        ('revision="android17-qpr2-release"', "não fixada em SHA-1 completo"),
        ('revision="refs/tags/android-17.0.0_r1"', "não fixada em SHA-1 completo"),
        ('revision="ca5ae5d0"', "não fixada em SHA-1 completo"),
    ],
)
def test_gate_a17_b09_rejects_unpinned_or_missing_revision(
    tmp_path: Path,
    revision_attr: str,
    expected_error: str,
) -> None:
    """A17-B09 negativo: manifesto sem revisão pinada em SHA-1 de 40 hex falha fechado."""
    gate = _load_gate_validator_module()
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<manifest>\n"
        f'  <project path="build/soong" name="platform/build/soong" {revision_attr} />\n'
        "</manifest>\n"
    )
    manifest_path, sha_path = _write_locked_manifest(tmp_path, xml)

    with pytest.raises(gate.Phase1GateError, match=expected_error):
        gate.assert_phase1_gate(
            REPO_ROOT,
            locked_manifest_path=manifest_path,
            sha256_path=sha_path,
            require_lock=True,
        )


def test_gate_a17_b09_rejects_sha256_mismatch_and_missing_lock_when_required(
    tmp_path: Path,
) -> None:
    """A17-B09 negativo: divergência de SHA-256 ou ausência sob require_lock falha fechado."""
    gate = _load_gate_validator_module()
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<manifest>\n"
        '  <project path="build/soong" name="platform/build/soong" '
        'revision="ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821" />\n'
        "</manifest>\n"
    )
    manifest_path, sha_path = _write_locked_manifest(tmp_path, xml, tamper_sha256=True)

    with pytest.raises(gate.Phase1GateError, match="divergência de SHA-256"):
        gate.assert_phase1_gate(
            REPO_ROOT,
            locked_manifest_path=manifest_path,
            sha256_path=sha_path,
        )

    with pytest.raises(gate.Phase1GateError, match="FULL_REPOSITORY_REVISION_LOCK_PENDING"):
        gate.assert_phase1_gate(REPO_ROOT, require_lock=True)


@pytest.mark.parametrize(
    ("forbidden_line", "expected_prop"),
    [
        ('    stability: "vintf",', "stability"),
        ("    vendor_available: true,", "vendor_available"),
        ("    product_available: true,", "product_available"),
        ('    apex_available: ["//apex_available:platform"],', "apex_available"),
    ],
)
def test_gate_a17_b02_rejects_forbidden_android_bp_properties(
    tmp_path: Path,
    forbidden_line: str,
    expected_prop: str,
) -> None:
    """A17-B02 negativo: Android.bp com stability/vendor/product/apex_available falha fechado."""
    gate = _load_gate_validator_module()
    ws = _clone_contract_workspace(tmp_path)
    bp_file = ws / ANDROID_BP_REL
    original = bp_file.read_text(encoding="utf-8")
    tampered = original.replace("    unstable: true,", f"    unstable: true,\n{forbidden_line}", 1)
    assert tampered != original
    bp_file.write_text(tampered, encoding="utf-8")

    with pytest.raises(
        gate.Phase1GateError,
        match=rf"propriedade proibida detectada em Android\.bp: {expected_prop}",
    ):
        gate.assert_phase1_gate(ws)


@pytest.mark.parametrize("valid_permille", [-1, 0, 500, 1000])
def test_gate_a17_b10_accepts_valid_progress_permille_domain(
    tmp_path: Path,
    valid_permille: int,
) -> None:
    """A17-B10 positivo: progressPermille em -1 | 0..1000 é aceito pela pré-checagem AIDL."""
    gate = _load_gate_validator_module()
    assert gate.validate_progress_permille(valid_permille) is True
    ws = _clone_contract_workspace(tmp_path)
    ev_file = ws / AIDL_PKG_DIR_REL / "UpdateEvent.aidl"
    ev_file.write_text(
        ev_file.read_text(encoding="utf-8").replace(
            "float progressPercent = 0.0f;",
            f"int progressPermille = {valid_permille};",
            1,
        ),
        encoding="utf-8",
    )

    result = gate.validate_soong_aidl_precheck(ws)
    assert result.status == "PASS"


@pytest.mark.parametrize("invalid_permille", [-2, 1001])
def test_gate_a17_b10_rejects_out_of_range_progress_permille(
    tmp_path: Path,
    invalid_permille: int,
) -> None:
    """A17-B10 negativo: progressPermille fora de -1 | 0..1000 falha fechado."""
    gate = _load_gate_validator_module()
    assert gate.validate_progress_permille(invalid_permille) is False
    ws = _clone_contract_workspace(tmp_path)
    ev_file = ws / AIDL_PKG_DIR_REL / "UpdateEvent.aidl"
    ev_file.write_text(
        ev_file.read_text(encoding="utf-8").replace(
            "float progressPercent = 0.0f;",
            f"int progressPermille = {invalid_permille};",
            1,
        ),
        encoding="utf-8",
    )

    with pytest.raises(gate.Phase1GateError, match=r"progressPermille fora do domínio"):
        gate.assert_phase1_gate(ws)


def test_gate_a17_b10_rejects_slot_control_method_in_interface(tmp_path: Path) -> None:
    """A17-B10 negativo: método de escrita ou controle de slot em interface falha fechado."""
    gate = _load_gate_validator_module()
    ws = _clone_contract_workspace(tmp_path)
    mgr_file = ws / AIDL_PKG_DIR_REL / "IUpdateManager.aidl"
    mgr_file.write_text(
        mgr_file.read_text(encoding="utf-8").replace(
            "ArkheError unregisterCallback(in IArkheUpdateCallback callback);",
            "ArkheError unregisterCallback(in IArkheUpdateCallback callback);\n"
            "    ArkheError switchSlot(int slot);",
            1,
        ),
        encoding="utf-8",
    )

    with pytest.raises(
        gate.Phase1GateError,
        match="método proibido de escrita ou controle de slot/boot/OTA: switchSlot",
    ):
        gate.assert_phase1_gate(ws)


@pytest.mark.parametrize(
    ("forbidden_path", "expected_pattern"),
    [
        ("kernel/gki/kmi_abi.xml", "GKI_MODIFICATION_NOT_AUTHORIZED"),
        (
            "system/update_engine/payload_consumer/delta_performer.cc",
            "GKI_MODIFICATION_NOT_AUTHORIZED",
        ),
        ("device/google/pixel/sepolicy/arkhe.te", "DEVICE_TARGET_NOT_SELECTED"),
        ("sepolicy/tensor/arkhe_update.te", "SERVICE_IMPLEMENTATION_NOT_AUTHORIZED"),
        ("vendor/snapdragon/ota_policy.conf", "DEVICE_TARGET_NOT_SELECTED"),
        ("device/mediatek/common/BoardConfig.mk", "DEVICE_TARGET_NOT_SELECTED"),
    ],
)
def test_gate_a17_b03_rejects_forbidden_gki_or_device_diff(
    forbidden_path: str,
    expected_pattern: str,
) -> None:
    """A17-B03 negativo: diff em kernel/, system/update_engine/ ou política de dispositivo falha."""
    gate = _load_gate_validator_module()
    with pytest.raises(gate.Phase1GateError, match=expected_pattern):
        gate.assert_phase1_gate(REPO_ROOT, changed_paths=[forbidden_path])


def test_gate_a17_b03_rejects_existing_kernel_tree_in_workspace(tmp_path: Path) -> None:
    """A17-B03 negativo: criação de diretório kernel/ na árvore falha fechado."""
    gate = _load_gate_validator_module()
    ws = _clone_contract_workspace(tmp_path)
    (ws / "kernel").mkdir(parents=True)
    (ws / "kernel" / "Kconfig").write_text("# forbidden\n", encoding="utf-8")

    with pytest.raises(gate.Phase1GateError, match="GKI_MODIFICATION_NOT_AUTHORIZED"):
        gate.assert_phase1_gate(ws)


def test_gate_a17_b03_rejects_existing_system_sepolicy_te_in_workspace(tmp_path: Path) -> None:
    """A17-B03 negativo: criação de arquivo .te sob system/sepolicy/ falha fechado."""
    gate = _load_gate_validator_module()
    ws = _clone_contract_workspace(tmp_path)
    sepolicy_te = ws / "system" / "sepolicy" / "private" / "arkhe_update.te"
    sepolicy_te.parent.mkdir(parents=True)
    sepolicy_te.write_text("type arkhe_update;\n", encoding="utf-8")

    with pytest.raises(gate.Phase1GateError, match="SERVICE_IMPLEMENTATION_NOT_AUTHORIZED"):
        gate.assert_phase1_gate(ws)


def test_phase1_gate_cli_self_test_passes_under_python_dash_o() -> None:
    """Teste consumidor: `--self-test --json` sob `python3 -O` executa sem `assert` e cobre os 5 vetores negativos."""
    script_path = REPO_ROOT / GATE_VALIDATOR_SCRIPT_REL
    assert script_path.is_file(), (
        f"FAIL_CLOSED: script obrigatório ausente: {GATE_VALIDATOR_SCRIPT_REL.as_posix()}"
    )

    tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert not assert_lines, (
        "FAIL_CLOSED: `verify_android17_phase1_gate.py` não pode usar `assert` "
        f"(compatibilidade obrigatória com `python3 -O`); linhas: {assert_lines}"
    )

    proc = subprocess.run(
        [sys.executable, "-O", str(script_path), "--self-test", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        "FAIL_CLOSED: `python3 -O scripts/verify_android17_phase1_gate.py --self-test --json` "
        f"falhou (rc={proc.returncode}): stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )

    payload = json.loads(proc.stdout)
    assert payload["passed"] is True
    assert tuple(payload["active_locks"]) == REQUIRED_LOCKS

    checks_by_id = {check["gate_id"]: check for check in payload["checks"]}
    assert "A17-SELF-TEST" in checks_by_id
    self_test_check = checks_by_id["A17-SELF-TEST"]
    assert self_test_check["status"] == "PASS"
    assert self_test_check["code"] == "OK"
    assert self_test_check["errors"] == []

    details = self_test_check["details"]
    assert details["python_optimize"] is True
    vectors = details["vectors"]
    assert isinstance(vectors, list) and vectors
    assert all(vec.get("passed") is True for vec in vectors), f"vetores reprovados: {vectors!r}"

    vectors_by_name = {vec["name"]: vec for vec in vectors}
    required_negative_vectors = (
        "reject_existing_kernel_directory",
        "reject_existing_update_engine_directory",
        "reject_forbidden_system_sepolicy_te",
        "reject_hardcoded_soc_reference_in_phase1_contract",
        "reject_mutation_method_in_interface",
    )
    for vector_name in required_negative_vectors:
        assert vector_name in vectors_by_name, (
            f"FAIL_CLOSED: fixture negativa obrigatória ausente em --self-test: {vector_name}"
        )
        assert vectors_by_name[vector_name]["passed"] is True, (
            f"FAIL_CLOSED: fixture negativa reprovada em --self-test: {vectors_by_name[vector_name]!r}"
        )
