#!/usr/bin/env python3
"""Verificador independente em Python dos estágios `S0–S9` para `AdapterManifest v0.2`.

Implementação independente (stdlib + utilitários `AOS-JSON-C14N-1` e `Ucd18NfcEngine`
de `tools/scripts/verify_aos_json_c14n_1.py`, sem duplicar tabela UCD) para paridade
cross-implementation byte-a-byte e de decisão (`ALLOW`/`REJECT`/`INDETERMINATE`) contra
a suíte Rust `crates/arkhe-usf/tests/aos_ucf_adapter_manifest_s0_s9_test.rs`.

Cobertura normativa:
- `S0`: Parser JSON estrito (UTF-8, sem BOM, chaves únicas, Unicode 18.0.0 NFC, inteiros seguros);
- `S1`: Meta-validação Draft 2020-12 (`META-001..012`) e reconciliação `C14N-B01..B12`;
- `S2`: Validação estrutural com `format-assertion` obrigatório e calendário estrito (`STR-001..028`);
- `S3–S5`: Integridade de catálogos, resolução de referências e semântica (`SEM-001..034`);
- `S6`: Semântica de arrays conjuntos vs. sequências e ordenação UTF-16/JCS (`ARR-001..016`);
- `S7`: Resolução fail-closed no Extension Registry versionado (`EXT-001..012`);
- `S8`: Perfis criptográficos fechados, registry de chaves e preimage binário (`CRY-001..012`);
- `S9`: Separação epistemológica (`EPI-001..007`), determinismo (`DET-001..010`) e `canonical_sha256`.

Nota de segurança: nenhuma instrução `assert` é utilizada em código de verificação,
garantindo execução fail-closed mesmo sob `python3 -O`.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DRAFT_2020_12_URI = "https://json-schema.org/draft/2020-12/schema"
CANONICAL_UCF_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v0.2/AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json"
)
FORMAT_ASSERTION_VOCAB = "https://json-schema.org/draft/2020-12/vocab/format-assertion"
MAX_SAFE_INTEGER = 9_007_199_254_740_991
# 2028-01-01T00:00:00Z em epoch Unix (AOS-PQC-TRANSITION-POLICY-v0.1)
PQC_CUTOFF_EPOCH_S = 1_830_297_600
PQC_CUTOFF_DATE = "2028-01-01"
PQC_POLICY_ID = "AOS-PQC-TRANSITION-POLICY-v0.1"
PQC_POLICY_SCHEMA_REF = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
)
PREF_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

REQUIRED_UCF_STAGES = ("S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S9")
REQUIRED_C14N_BLOCKERS = tuple(f"C14N-B{i:02d}" for i in range(1, 13))
REQUIRED_EPISTEMIC_FLAGS = (
    "FIXTURE_GENERATION_NOT_AUTHORIZED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "FREEZE_NOT_AUTHORIZED",
)

IDENTIFIER_RE = re.compile(r"^[A-Z][A-Z0-9._:-]*$")
SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$"
)
DIGEST256_RE = re.compile(r"^[0-9a-f]{64}$")
TIMESTAMP_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$")
URI_RE = re.compile(r'^[A-Za-z][A-Za-z0-9+.-]*:[^\s<>"{}|\\^`]+$')
REVERSE_NS_RE = re.compile(r"^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+$")

SUPPORTED_PATTERNS = {
    r"^[A-Z][A-Z0-9._:-]*$": IDENTIFIER_RE,
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$": SEMVER_RE,
    r"^[0-9a-f]{64}$": DIGEST256_RE,
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$": TIMESTAMP_RE,
    r'^[A-Za-z][A-Za-z0-9+.-]*:[^\s<>"{}|\\^`]+$': URI_RE,
    r"^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+$": REVERSE_NS_RE,
}

ROOT_CATALOGS = (
    ("protocol_bindings", "protocol_binding_id"),
    ("transport_bindings", "transport_binding_id"),
    ("endpoint_profiles", "endpoint_profile_id"),
    ("operation_catalog", "operation_id"),
    ("resource_catalog", "resource_id"),
    ("risk_profiles", "risk_profile_id"),
    ("identity_profiles", "identity_profile_id"),
    ("capability_requirements", "capability_profile_id"),
    ("evidence_profiles", "evidence_profile_id"),
    ("declared_constraints", "constraint_id"),
)

EXIT_CODE_BY_DECISION = {
    "ALLOW": 0,
    "REJECT": 1,
    "INDETERMINATE": 2,
}


def _load_c14n_module() -> Any:
    """Importa `tools/scripts/verify_aos_json_c14n_1.py` para reutilizar UCD 18.0.0 e JCS."""
    script_path = Path(__file__).resolve().parent / "verify_aos_json_c14n_1.py"
    spec = importlib.util.spec_from_file_location("verify_aos_json_c14n_1", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"FALHA_FAIL_CLOSED: não foi possível carregar {script_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["verify_aos_json_c14n_1"] = module
    spec.loader.exec_module(module)
    return module


C14N = _load_c14n_module()


@dataclass(frozen=True)
class DeterministicVerdict:
    """Contrato de saída JSON determinística do verificador cross-implementation `S0–S9`."""

    stage: str
    code: str
    decision: str
    canonical_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "code": self.code,
            "decision": self.decision,
            "canonical_sha256": self.canonical_sha256,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, separators=(",", ":"))

    def exit_code(self) -> int:
        return EXIT_CODE_BY_DECISION.get(self.decision, 1)


class StageFailureError(Exception):
    """Falha determinística de estágio `S0–S9` com decisão fail-closed."""

    def __init__(
        self,
        stage: str,
        code: str,
        detail: str,
        *,
        decision: str = "REJECT",
    ) -> None:
        super().__init__(f"{stage}/{code}: {detail}")
        self.stage = stage
        self.code = code
        self.detail = detail
        self.decision = decision

    def to_verdict(self) -> DeterministicVerdict:
        return DeterministicVerdict(
            stage=self.stage,
            code=self.code,
            decision=self.decision,
            canonical_sha256=None,
        )


def _require_equal(label: str, actual: Any, expected: Any) -> None:
    if actual != expected:
        raise RuntimeError(f"FALHA_PARIDADE [{label}]: esperado={expected!r}, obtido={actual!r}")


# =============================================================================
# S0 — Parser JSON Estrito (reutilizando StrictAosJsonParser + UCD 18.0.0 NFC)
# =============================================================================

_S0_CODE_MAP = {
    "REJECTED_UTF8_BOM": "S0-BOM",
    "REJECTED_INVALID_UTF8": "S0-UTF8",
    "REJECTED_DUPLICATE_KEY": "S0-DUPLICATE-KEY",
    "REJECTED_NON_NFC_STRING": "S0-NON-NFC",
    "REJECTED_LONE_SURROGATE": "S0-LONE-SURROGATE",
    "REJECTED_NEGATIVE_OR_NEG_ZERO": "S0-NEGATIVE-OR-NEG-ZERO",
    "REJECTED_FLOAT_OR_EXPONENT": "S0-FLOAT-OR-EXPONENT",
    "REJECTED_LEADING_ZERO_NUMBER": "S0-LEADING-ZERO",
    "REJECTED_INTEGER_OUT_OF_SAFE_RANGE": "S0-INTEGER-OUT-OF-RANGE",
    "REJECTED_NON_FINITE_NUMBER": "S0-NON-FINITE",
}


def parse_strict_s0(raw_bytes: bytes, nfc_engine: Any) -> dict[str, Any]:
    """Executa estágio S0 sobre bytes UTF-8 brutos de um manifesto."""
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise StageFailureError("S0", "S0-BOM", "BOM UTF-8 proibido")
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as err:
        raise StageFailureError("S0", "S0-UTF8", f"UTF-8 inválido: {err}") from err
    try:
        parsed = C14N.StrictAosJsonParser(text, nfc_engine=nfc_engine).parse(
            require_root_object=True
        )
    except C14N.C14nRejectionError as err:
        mapped = _S0_CODE_MAP.get(err.code, "S0-SYNTAX")
        raise StageFailureError("S0", mapped, err.detail) from err
    if not isinstance(parsed, dict):
        raise StageFailureError("S0", "S0-SYNTAX", "raiz JSON deve ser objeto")
    return parsed


# =============================================================================
# S1 & S2 — Compilação Draft 2020-12 (META-001..012) e Validação Estrutural (STR-001..028)
# =============================================================================


def _resolve_json_pointer(root: Any, pointer: str) -> Any:
    if pointer == "":
        return root
    if not pointer.startswith("/"):
        return None
    cur = root
    for raw_part in pointer.lstrip("/").split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit():
            idx = int(part)
            if 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return None
        else:
            return None
    return cur


def _collect_refs(node: Any, out: list[str]) -> None:
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str):
            out.append(ref)
        for val in node.values():
            _collect_refs(val, out)
    elif isinstance(node, list):
        for item in node:
            _collect_refs(item, out)


def _detect_ref_cycles(schema: dict[str, Any]) -> None:
    defs = schema.get("$defs")
    if not isinstance(defs, dict):
        raise StageFailureError("S1", "META-012", "$defs ausente")

    graph: dict[str, list[str]] = {}
    for name, def_node in defs.items():
        refs: list[str] = []
        _collect_refs(def_node, refs)
        graph[name] = [r[len("#/$defs/") :] for r in refs if r.startswith("#/$defs/")]

    visiting: set[str] = set()
    visited: set[str] = set()

    def dfs(node: str) -> None:
        if node in visited:
            return
        if node in visiting:
            raise StageFailureError("S1", "META-012", f"ciclo de $ref detectado em '{node}'")
        visiting.add(node)
        for nxt in graph.get(node, []):
            dfs(nxt)
        visiting.remove(node)
        visited.add(node)

    for key in sorted(graph.keys()):
        dfs(key)


def _validate_required_against_properties(node: Any, path: str) -> None:
    if not isinstance(node, dict):
        return
    required = node.get("required")
    if required is None:
        return
    if not isinstance(required, list):
        raise StageFailureError("S1", "META-010", f"{path}: required deve ser array")
    props = node.get("properties")
    if not isinstance(props, dict):
        raise StageFailureError("S1", "META-010", f"{path} declara required sem properties")
    for req in required:
        if not isinstance(req, str):
            raise StageFailureError("S1", "META-010", f"{path} contém item não-string em required")
        if req not in props:
            raise StageFailureError(
                "S1",
                "META-010",
                f"{path} exige '{req}' mas não declara em properties",
            )


def is_valid_absolute_uri(value: str) -> bool:
    if not value or any(ch.isspace() for ch in value):
        return False
    if ":" not in value:
        return False
    scheme, rest = value.split(":", 1)
    if not scheme:
        return False
    if not (scheme[0].isascii() and scheme[0].isalpha()):
        return False
    if not all((c.isascii() and c.isalnum()) or c in "+-." for c in scheme[1:]):
        return False
    if not rest:
        return False
    if rest.startswith("//"):
        after_slashes = rest[2:]
        authority = re.split(r"[/?#]", after_slashes, maxsplit=1)[0]
        if not authority or authority.startswith(":"):
            return False
    return "<" not in value and ">" not in value and '"' not in value


def validate_strict_utc_timestamp(value: str, path: str) -> None:
    if not TIMESTAMP_RE.fullmatch(value):
        raise StageFailureError(
            "S2",
            "STR-FORMAT-DATETIME",
            f"{path}: timestamp '{value}' deve ser RFC 3339 UTC com sufixo Z",
        )
    year = int(value[0:4])
    month = int(value[5:7])
    day = int(value[8:10])
    hour = int(value[11:13])
    minute = int(value[14:16])
    second = int(value[17:19])

    if not (1 <= month <= 12):
        raise StageFailureError(
            "S2", "STR-FORMAT-DATETIME", f"{path}: mês inválido ({month}) em '{value}'"
        )
    is_leap = (year % 4 == 0 and year % 100 != 0) or (year % 400 == 0)
    if month in (1, 3, 5, 7, 8, 10, 12):
        max_day = 31
    elif month in (4, 6, 9, 11):
        max_day = 30
    else:
        max_day = 29 if is_leap else 28
    if day < 1 or day > max_day:
        raise StageFailureError(
            "S2",
            "STR-FORMAT-DATETIME",
            f"{path}: data calendárica impossível '{value}' (dia {day} fora de 1..={max_day})",
        )
    if hour > 23 or minute > 59 or second > 59:
        raise StageFailureError(
            "S2", "STR-FORMAT-DATETIME", f"{path}: horário inválido em '{value}'"
        )


def _matches_ucf_pattern(pattern: str, value: str, path: str) -> bool:
    regex = SUPPORTED_PATTERNS.get(pattern)
    if regex is None:
        raise StageFailureError(
            "S2",
            "STR-PATTERN",
            f"{path}: padrão regex não suportado pelo validador fail-closed: '{pattern}'",
        )
    if pattern == r'^[A-Za-z][A-Za-z0-9+.-]*:[^\s<>"{}|\\^`]+$':
        return is_valid_absolute_uri(value)
    return regex.fullmatch(value) is not None


def _is_json_integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _typed_json_equal(left: Any, right: Any) -> bool:
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(_typed_json_equal(a, b) for a, b in zip(left, right))
    if isinstance(left, dict):
        if set(left.keys()) != set(right.keys()):
            return False
        return all(_typed_json_equal(left[k], right[k]) for k in left)
    return left == right


class CompiledDraft202012Schema:
    """Compilador e validador Draft 2020-12 fail-closed com `format-assertion` obrigatório."""

    def __init__(self, root: dict[str, Any], format_assertion_enabled: bool) -> None:
        self.root = root
        self.format_assertion_enabled = format_assertion_enabled

    @classmethod
    def compile(cls, raw_json: str) -> CompiledDraft202012Schema:
        # META-003: sintaxe JSON válida
        try:
            root = C14N._loads_strict_json(raw_json, label="UCF-schema-v0.2")
        except Exception as err:
            raise StageFailureError("S1", "META-003", f"JSON inválido: {err}") from err
        if not isinstance(root, dict):
            raise StageFailureError("S1", "META-003", "raiz do schema deve ser objeto")

        # META-001: Draft 2020-12 e $id canônico
        if root.get("$schema") != DRAFT_2020_12_URI:
            raise StageFailureError(
                "S1",
                "META-001",
                f"$schema esperado '{DRAFT_2020_12_URI}', recebido {root.get('$schema')!r}",
            )
        if root.get("$id") != CANONICAL_UCF_SCHEMA_ID:
            raise StageFailureError(
                "S1",
                "META-001",
                f"$id esperado '{CANONICAL_UCF_SCHEMA_ID}', recebido {root.get('$id')!r}",
            )

        # META-008: format-assertion obrigatório em $vocabulary
        vocab = root.get("$vocabulary")
        format_assertion_enabled = (
            isinstance(vocab, dict) and vocab.get(FORMAT_ASSERTION_VOCAB) is True
        )
        if not format_assertion_enabled:
            raise StageFailureError(
                "S1",
                "META-008",
                "$vocabulary deve declarar format-assertion: true",
            )

        # META-002 & META-011: todos os $refs internos resolvem para $defs existentes
        defs = root.get("$defs")
        if not isinstance(defs, dict):
            raise StageFailureError("S1", "META-011", "$defs ausente")

        refs: list[str] = []
        _collect_refs(root, refs)
        for reference in refs:
            if not reference.startswith("#"):
                raise StageFailureError(
                    "S1",
                    "META-002",
                    f"$ref externo não suportado no contrato fechado: '{reference}'",
                )
            pointer = reference[1:]
            if _resolve_json_pointer(root, pointer) is None:
                raise StageFailureError("S1", "META-002", f"$ref não resolvido: '{reference}'")
            if reference.startswith("#/$defs/"):
                def_name = reference[len("#/$defs/") :]
                if def_name not in defs:
                    raise StageFailureError(
                        "S1", "META-011", f"definição '$defs/{def_name}' inexistente"
                    )

        # META-005: objetos normativos fechados (additionalProperties: false)
        if root.get("additionalProperties") is not False:
            raise StageFailureError(
                "S1", "META-005", "raiz deve declarar additionalProperties: false"
            )
        for def_name, def_val in defs.items():
            if (
                isinstance(def_val, dict)
                and def_val.get("type") == "object"
                and def_val.get("additionalProperties") is not False
            ):
                raise StageFailureError(
                    "S1",
                    "META-005",
                    f"$defs/{def_name} deve declarar additionalProperties: false",
                )

        # META-006: signatureProfile com exatamente 3 valores
        sig_enum = _resolve_json_pointer(root, "/$defs/signatureProfile/enum")
        expected_sigs = ["ED25519", "ML_DSA_65", "HYBRID_ED25519_ML_DSA_65"]
        if sig_enum != expected_sigs:
            raise StageFailureError(
                "S1", "META-006", f"signatureProfile.enum divergente: {sig_enum!r}"
            )

        # META-007: limites de inteiros seguros
        if (
            _resolve_json_pointer(root, "/$defs/safeInteger/minimum") != 0
            or _resolve_json_pointer(root, "/$defs/safeInteger/maximum") != MAX_SAFE_INTEGER
            or _resolve_json_pointer(root, "/$defs/positiveInteger/minimum") != 1
            or _resolve_json_pointer(root, "/$defs/positiveInteger/maximum") != MAX_SAFE_INTEGER
        ):
            raise StageFailureError(
                "S1", "META-007", "limites de safeInteger/positiveInteger divergentes"
            )

        # META-009: contract_version const "0.1.0"
        if _resolve_json_pointer(root, "/properties/contract_version/const") != "0.1.0":
            raise StageFailureError("S1", "META-009", "contract_version deve ser const '0.1.0'")

        # META-010: propriedades obrigatórias consistentes na raiz e em todos os $defs
        _validate_required_against_properties(root, "$")
        for def_name, def_val in defs.items():
            _validate_required_against_properties(def_val, f"$/$defs/{def_name}")

        # META-012: sem ciclos de $ref
        _detect_ref_cycles(root)

        return cls(root=root, format_assertion_enabled=format_assertion_enabled)

    def validate_instance(self, instance: Any) -> None:
        self._validate_node(self.root, instance, "$")

    def validate_def(self, def_name: str, instance: Any) -> None:
        def_node = _resolve_json_pointer(self.root, f"/$defs/{def_name}")
        if not isinstance(def_node, dict):
            raise StageFailureError("S2", "STR-TYPE", f"definição '$defs/{def_name}' inexistente")
        self._validate_node(def_node, instance, f"$({def_name})")

    def _validate_node(self, schema: Any, instance: Any, path: str) -> None:
        if not isinstance(schema, dict):
            raise StageFailureError("S2", "STR-TYPE", f"{path}: nó de schema deve ser objeto")

        ref = schema.get("$ref")
        if isinstance(ref, str):
            if not ref.startswith("#"):
                raise StageFailureError("S2", "STR-TYPE", f"{path}: $ref externo não suportado")
            target = _resolve_json_pointer(self.root, ref[1:])
            if target is None:
                raise StageFailureError("S2", "STR-TYPE", f"{path}: $ref não resolvido '{ref}'")
            self._validate_node(target, instance, path)

        one_of = schema.get("oneOf")
        if isinstance(one_of, list):
            matched = 0
            for branch in one_of:
                try:
                    self._validate_node(branch, instance, path)
                    matched += 1
                except StageFailureError:
                    pass
            if matched != 1:
                raise StageFailureError(
                    "S2",
                    "STR-TYPE",
                    f"{path}: oneOf exige exatamente 1 correspondência, obtido {matched}",
                )

        expected_type = schema.get("type")
        if isinstance(expected_type, str):
            type_ok = {
                "object": isinstance(instance, dict),
                "array": isinstance(instance, list),
                "string": isinstance(instance, str),
                "integer": _is_json_integer(instance),
                "boolean": isinstance(instance, bool),
                "null": instance is None,
            }.get(expected_type)
            if type_ok is None:
                raise StageFailureError(
                    "S2", "STR-TYPE", f"{path}: tipo não suportado '{expected_type}'"
                )
            if not type_ok:
                raise StageFailureError(
                    "S2", "STR-TYPE", f"{path}: tipo inválido, esperado '{expected_type}'"
                )

        if "const" in schema:
            if not _typed_json_equal(instance, schema["const"]):
                raise StageFailureError(
                    "S2",
                    "STR-CONST",
                    f"{path}: valor deve ser const {schema['const']!r}, recebido {instance!r}",
                )

        enum_vals = schema.get("enum")
        if isinstance(enum_vals, list):
            if not any(_typed_json_equal(instance, allowed) for allowed in enum_vals):
                raise StageFailureError(
                    "S2", "STR-ENUM", f"{path}: valor {instance!r} fora do enum permitido"
                )

        if isinstance(instance, str):
            char_len = len(instance)
            min_len = schema.get("minLength")
            if _is_json_integer(min_len) and char_len < min_len:
                raise StageFailureError(
                    "S2", "STR-LENGTH", f"{path}: comprimento {char_len} < minLength {min_len}"
                )
            max_len = schema.get("maxLength")
            if _is_json_integer(max_len) and char_len > max_len:
                raise StageFailureError(
                    "S2", "STR-LENGTH", f"{path}: comprimento {char_len} > maxLength {max_len}"
                )
            pattern = schema.get("pattern")
            if isinstance(pattern, str):
                if not _matches_ucf_pattern(pattern, instance, path):
                    # Se o campo tem format-assertion, preserva classificação específica de format
                    fmt = schema.get("format")
                    if self.format_assertion_enabled and fmt == "date-time":
                        raise StageFailureError(
                            "S2",
                            "STR-FORMAT-DATETIME",
                            f"{path}: timestamp '{instance}' não corresponde ao formato UTC Z",
                        )
                    if self.format_assertion_enabled and fmt == "uri":
                        raise StageFailureError(
                            "S2",
                            "STR-FORMAT-URI",
                            f"{path}: URI '{instance}' inválida ou relativa",
                        )
                    raise StageFailureError(
                        "S2",
                        "STR-PATTERN",
                        f"{path}: string '{instance}' não corresponde ao padrão '{pattern}'",
                    )
            if self.format_assertion_enabled:
                fmt = schema.get("format")
                if isinstance(fmt, str):
                    if fmt == "date-time":
                        validate_strict_utc_timestamp(instance, path)
                    elif fmt == "uri":
                        if not is_valid_absolute_uri(instance):
                            raise StageFailureError(
                                "S2",
                                "STR-FORMAT-URI",
                                f"{path}: URI inválida ou relativa rejeitada: '{instance}'",
                            )
                    else:
                        raise StageFailureError(
                            "S2",
                            "STR-FORMAT-URI",
                            f"{path}: format '{fmt}' não suportado pelo validador fail-closed",
                        )

        if _is_json_integer(instance):
            min_v = schema.get("minimum")
            if _is_json_integer(min_v) and instance < min_v:
                raise StageFailureError(
                    "S2", "STR-RANGE", f"{path}: inteiro {instance} < minimum {min_v}"
                )
            max_v = schema.get("maximum")
            if _is_json_integer(max_v) and instance > max_v:
                raise StageFailureError(
                    "S2", "STR-RANGE", f"{path}: inteiro {instance} > maximum {max_v}"
                )

        if isinstance(instance, list):
            if schema.get("uniqueItems") is True:
                for i in range(len(instance)):
                    for j in range(i + 1, len(instance)):
                        if _typed_json_equal(instance[i], instance[j]):
                            raise StageFailureError(
                                "S2",
                                "STR-UNIQUE-ITEMS",
                                f"{path}: elemento duplicado rejeitado por uniqueItems",
                            )
            item_schema = schema.get("items")
            if isinstance(item_schema, dict):
                for idx, item in enumerate(instance):
                    self._validate_node(item_schema, item, f"{path}[{idx}]")

        if isinstance(instance, dict):
            required = schema.get("required")
            if isinstance(required, list):
                for field in required:
                    if not isinstance(field, str):
                        raise StageFailureError(
                            "S2", "STR-REQUIRED", f"{path}: required deve conter strings"
                        )
                    if field not in instance:
                        raise StageFailureError(
                            "S2", "STR-REQUIRED", f"{path}: campo obrigatório ausente '{field}'"
                        )

            prop_names_schema = schema.get("propertyNames")
            if isinstance(prop_names_schema, dict):
                for key in instance:
                    self._validate_node(prop_names_schema, key, f"{path}.<key:{key}>")

            props = schema.get("properties")
            props_dict = props if isinstance(props, dict) else {}
            add_props = schema.get("additionalProperties")
            for key, val in instance.items():
                if key in props_dict:
                    self._validate_node(props_dict[key], val, f"{path}.{key}")
                elif add_props is False:
                    raise StageFailureError(
                        "S2",
                        "STR-ADDITIONAL-PROPERTY",
                        f"{path}: campo adicional '{key}' rejeitado por additionalProperties: false",
                    )
                elif isinstance(add_props, dict):
                    self._validate_node(add_props, val, f"{path}.{key}")


# =============================================================================
# S3–S5 — Integridade de Catálogos, Referências e Semântica (SEM-001..034)
# =============================================================================


def _index_catalog(
    manifest: dict[str, Any], catalog_field: str, id_field: str, dup_code: str
) -> dict[str, dict[str, Any]]:
    arr = manifest.get(catalog_field)
    if not isinstance(arr, list):
        raise StageFailureError("S3", "S3-DUPLICATE-ID", f"catálogo '{catalog_field}' ausente")
    index: dict[str, dict[str, Any]] = {}
    for item in arr:
        if not isinstance(item, dict) or not isinstance(item.get(id_field), str):
            raise StageFailureError(
                "S3", "S3-DUPLICATE-ID", f"'{catalog_field}' contém entrada sem '{id_field}'"
            )
        item_id = item[id_field]
        if item_id in index:
            raise StageFailureError(
                "S3", dup_code, f"ID duplicado '{item_id}' no catálogo '{catalog_field}'"
            )
        index[item_id] = item
    return index


def validate_semantics_s3_s5(manifest: dict[str, Any]) -> bool:
    """Executa S3 (catálogos), S4 (referências) e S5 (semântica). Retorna `policy_review_required`."""
    # S3: unicidade de IDs em cada catálogo (MESMO ID em catálogos diferentes é permitido: SEM-005)
    protocols = _index_catalog(
        manifest, "protocol_bindings", "protocol_binding_id", "S3-DUPLICATE-ID"
    )
    transports = _index_catalog(
        manifest, "transport_bindings", "transport_binding_id", "S3-DUPLICATE-ID"
    )
    endpoints = _index_catalog(manifest, "endpoint_profiles", "endpoint_profile_id", "SEM-004")
    operations = _index_catalog(manifest, "operation_catalog", "operation_id", "SEM-002")
    resources = _index_catalog(manifest, "resource_catalog", "resource_id", "SEM-003")
    risks = _index_catalog(manifest, "risk_profiles", "risk_profile_id", "S3-DUPLICATE-ID")
    _index_catalog(manifest, "identity_profiles", "identity_profile_id", "S3-DUPLICATE-ID")
    capabilities = _index_catalog(
        manifest, "capability_requirements", "capability_profile_id", "S3-DUPLICATE-ID"
    )
    evidences = _index_catalog(
        manifest, "evidence_profiles", "evidence_profile_id", "S3-DUPLICATE-ID"
    )
    _index_catalog(manifest, "declared_constraints", "constraint_id", "S3-DUPLICATE-ID")

    # S4: endpoints -> protocolos e transportes
    for ep_id, ep in sorted(endpoints.items()):
        for pb_id in ep["protocol_binding_ids"]:
            if pb_id not in protocols:
                raise StageFailureError(
                    "S4",
                    "SEM-016",
                    f"endpoint '{ep_id}' referencia protocol_binding inexistente '{pb_id}'",
                )
        for tb_id in ep["transport_binding_ids"]:
            if tb_id not in transports:
                raise StageFailureError(
                    "S4",
                    "SEM-017",
                    f"endpoint '{ep_id}' referencia transport_binding inexistente '{tb_id}'",
                )

    # S4: recursos -> endpoints e allowed_operations
    for res_id, res in sorted(resources.items()):
        for ep_id in res["endpoint_profile_ids"]:
            if ep_id not in endpoints:
                raise StageFailureError(
                    "S4",
                    "S4-RESOURCE-ENDPOINT",
                    f"recurso '{res_id}' referencia endpoint inexistente '{ep_id}'",
                )
        for op_id in res["allowed_operations"]:
            if op_id not in operations:
                raise StageFailureError(
                    "S4",
                    "SEM-015",
                    f"recurso '{res_id}' permite operação inexistente '{op_id}'",
                )

    # S4/S5: operações -> recursos, endpoints, risco, capability, evidência
    for op_id, op in sorted(operations.items()):
        op_type = op["operation_type"]
        op_timeout_ms = op["timeout_ms"]
        op_res_ids = op["resource_ids"]

        for res_id in op_res_ids:
            if res_id not in resources:
                raise StageFailureError(
                    "S4",
                    "SEM-007",
                    f"operação '{op_id}' referencia recurso inexistente '{res_id}'",
                )
        for ep_id in op["endpoint_profile_ids"]:
            if ep_id not in endpoints:
                raise StageFailureError(
                    "S4",
                    "SEM-010",
                    f"operação '{op_id}' referencia endpoint inexistente '{ep_id}'",
                )

        risk_id = op["risk_profile_id"]
        if risk_id not in risks:
            raise StageFailureError(
                "S4",
                "SEM-011",
                f"operação '{op_id}' referencia risk_profile inexistente '{risk_id}'",
            )
        risk = risks[risk_id]
        if risk["operation_type"] != op_type:
            raise StageFailureError(
                "S5",
                "SEM-012",
                f"operação '{op_id}' ({op_type}) incompatível com risk_profile '{risk_id}' ({risk['operation_type']})",
            )

        cap_id = op["capability_profile_id"]
        if cap_id not in capabilities:
            raise StageFailureError(
                "S4",
                "SEM-013",
                f"operação '{op_id}' referencia capability inexistente '{cap_id}'",
            )
        cap = capabilities[cap_id]

        ev_id = op["evidence_profile_id"]
        if ev_id not in evidences:
            raise StageFailureError(
                "S4",
                "SEM-014",
                f"operação '{op_id}' referencia evidence_profile inexistente '{ev_id}'",
            )

        # SEM-022: capability contém ação exigida pela operação
        req_actions = set(cap["required_actions"])
        if op_type not in req_actions and op_id not in req_actions:
            raise StageFailureError(
                "S5",
                "SEM-022",
                f"capability '{cap_id}' não contém ação '{op_type}' ou '{op_id}'",
            )

        # SEM-023: capability cobre todos os recursos exigidos pela operação
        res_scope = set(cap["resource_scope"])
        for res_id in op_res_ids:
            if res_id not in res_scope:
                raise StageFailureError(
                    "S5",
                    "SEM-023",
                    f"capability '{cap_id}' não cobre recurso '{res_id}'",
                )

        # SEM-024: delegação proibida com profundidade > 0
        if not cap["delegation_allowed"] and cap["max_delegation_depth"] > 0:
            raise StageFailureError(
                "S5",
                "SEM-024",
                f"capability '{cap_id}' proíbe delegação mas declara max_delegation_depth={cap['max_delegation_depth']}",
            )

        # SEM-026: timeout da operação não excede lifetime da capability
        max_lifetime_ms = cap["max_lifetime_seconds"] * 1000
        if op_timeout_ms > max_lifetime_ms:
            raise StageFailureError(
                "S5",
                "SEM-026",
                f"timeout_ms ({op_timeout_ms}) excede max_lifetime_seconds*1000 ({max_lifetime_ms})",
            )

        # SEM-027: approval_requirements obrigatório quando risk_profile exige aprovação
        authority_req = risk["authority_required"]
        if (
            authority_req in ("HUMAN_APPROVAL", "EXTERNAL_APPROVAL")
            and len(cap["approval_requirements"]) == 0
        ):
            raise StageFailureError(
                "S5",
                "SEM-027",
                f"capability '{cap_id}' exige approval_requirements não vazio para '{authority_req}'",
            )

    # S4/S5: recovery_profile
    recovery = manifest["recovery_profile"]
    sq_id = recovery.get("status_query_operation_id")
    if isinstance(sq_id, str):
        if sq_id not in operations:
            raise StageFailureError(
                "S4",
                "SEM-019",
                f"status_query_operation_id inexistente '{sq_id}'",
            )
        sq_op = operations[sq_id]
        if sq_op["operation_type"] != "READ":
            raise StageFailureError(
                "S5",
                "SEM-020",
                f"status_query_operation_id '{sq_id}' incompatível (esperado READ, recebido {sq_op['operation_type']})",
            )

    for comp_id in recovery["compensation_operation_ids"]:
        if comp_id not in operations:
            raise StageFailureError(
                "S4",
                "SEM-018",
                f"compensation_operation_id inexistente '{comp_id}'",
            )

    return not bool(recovery["reconciliation_required"])


# =============================================================================
# S6 — Semântica de Arrays (Conjuntos vs. Sequências, UTF-16/JCS, ARR-001..016)
# =============================================================================


def _validate_string_set_no_dups(
    arr: list[Any], label: str, *, stage: str = "S6", dup_code: str = "ARR-002"
) -> None:
    seen: set[str] = set()
    for item in arr:
        if not isinstance(item, str):
            raise StageFailureError(stage, dup_code, f"{label} contém item não-string")
        if item in seen:
            raise StageFailureError(
                stage, dup_code, f"duplicata '{item}' proibida em conjunto {label}"
            )
        seen.add(item)


def _ensure_sorted_strings(arr: list[str], label: str) -> None:
    for idx in range(len(arr) - 1):
        a, b = arr[idx], arr[idx + 1]
        if C14N.utf16_code_unit_key(a) > C14N.utf16_code_unit_key(b):
            raise StageFailureError(
                "S6",
                "ARR-003",
                f"conjunto '{label}' fora da ordem canônica UTF-16/JCS ('{a}' > '{b}')",
            )


def validate_arrays_s6(manifest: dict[str, Any], *, require_canonical_order: bool = False) -> None:
    """Executa estágio S6: conjuntos sem duplicatas e ordem canônica UTF-16/JCS."""
    string_sets = (
        ("/adapter_identity/supported_platforms", "supported_platforms"),
        ("/recovery_profile/compensation_operation_ids", "compensation_operation_ids"),
        ("/conformance_profile/required_test_profile_ids", "required_test_profile_ids"),
        ("/conformance_profile/required_evidence_types", "required_evidence_types"),
        ("/conformance_profile/homologation_scope", "homologation_scope"),
    )
    for ptr, label in string_sets:
        arr = _resolve_json_pointer(manifest, ptr)
        if not isinstance(arr, list):
            raise StageFailureError("S6", "ARR-002", f"array '{label}' ausente")
        _validate_string_set_no_dups(arr, label)
        if require_canonical_order:
            _ensure_sorted_strings(arr, label)

    for idx, id_prof in enumerate(manifest["identity_profiles"]):
        arr = id_prof["evidence_refs"]
        label = f"identity_profiles[{idx}].evidence_refs"
        _validate_string_set_no_dups(arr, label)
        if require_canonical_order:
            _ensure_sorted_strings(arr, label)

    for idx, op in enumerate(manifest["operation_catalog"]):
        for field in ("resource_ids", "endpoint_profile_ids"):
            arr = op[field]
            label = f"operation_catalog[{idx}].{field}"
            _validate_string_set_no_dups(arr, label)
            if require_canonical_order:
                _ensure_sorted_strings(arr, label)


def normalize_manifest_sets_preserving_sequences(manifest: dict[str, Any]) -> dict[str, Any]:
    """Normaliza determinísticamente apenas conjuntos (NUNCA sequências) para `AOS-JSON-C14N-1`."""
    out = copy.deepcopy(manifest)

    for cat, key in ROOT_CATALOGS:
        if isinstance(out.get(cat), list):
            out[cat].sort(key=lambda item: C14N.utf16_code_unit_key(str(item.get(key, ""))))

    if isinstance(out.get("adapter_identity", {}).get("supported_platforms"), list):
        out["adapter_identity"]["supported_platforms"].sort(key=C14N.utf16_code_unit_key)

    for ep in out.get("endpoint_profiles", []):
        for field in ("protocol_binding_ids", "transport_binding_ids"):
            if isinstance(ep.get(field), list):
                ep[field].sort(key=C14N.utf16_code_unit_key)

    for op in out.get("operation_catalog", []):
        # Apenas conjuntos; side_effects/preconditions/postconditions permanecem na ordem original!
        for field in ("resource_ids", "endpoint_profile_ids"):
            if isinstance(op.get(field), list):
                op[field].sort(key=C14N.utf16_code_unit_key)

    for res in out.get("resource_catalog", []):
        for field in ("endpoint_profile_ids", "allowed_operations"):
            if isinstance(res.get(field), list):
                res[field].sort(key=C14N.utf16_code_unit_key)

    for risk in out.get("risk_profiles", []):
        if isinstance(risk.get("evidence_requirement"), list):
            risk["evidence_requirement"].sort(key=C14N.utf16_code_unit_key)

    for idp in out.get("identity_profiles", []):
        # C14N-B02 reconciliado: evidence_refs é conjunto ordenado UTF-16/JCS
        if isinstance(idp.get("evidence_refs"), list):
            idp["evidence_refs"].sort(key=C14N.utf16_code_unit_key)

    for cap in out.get("capability_requirements", []):
        for field in ("required_actions", "resource_scope", "approval_requirements"):
            if isinstance(cap.get(field), list):
                cap[field].sort(key=C14N.utf16_code_unit_key)

    for ev in out.get("evidence_profiles", []):
        if isinstance(ev.get("required_evidence_types"), list):
            ev["required_evidence_types"].sort(key=C14N.utf16_code_unit_key)

    if isinstance(out.get("recovery_profile", {}).get("compensation_operation_ids"), list):
        out["recovery_profile"]["compensation_operation_ids"].sort(key=C14N.utf16_code_unit_key)

    for field in ("required_test_profile_ids", "required_evidence_types", "homologation_scope"):
        if isinstance(out.get("conformance_profile", {}).get(field), list):
            out["conformance_profile"][field].sort(key=C14N.utf16_code_unit_key)

    return out


# =============================================================================
# S7 — Extension Registry (versionado, digest SHA-256, fail-closed, EXT-001..012)
# =============================================================================


def validate_extensions_s7(manifest: dict[str, Any], registry_cfg: dict[str, Any] | None) -> None:
    """Executa estágio S7 fail-closed sobre `manifest['extensions']`."""
    exts = manifest.get("extensions")
    if not isinstance(exts, dict):
        raise StageFailureError("S7", "EXT-002", "campo extensions ausente")
    if len(exts) == 0:
        return

    cfg = registry_cfg or {"active": False, "available": True, "entries": []}
    if not cfg.get("available", True):
        raise StageFailureError(
            "S7",
            "EXT-010",
            "Extension Registry indisponível (INDETERMINATE; nunca aceitar)",
            decision="INDETERMINATE",
        )
    if not cfg.get("active", False):
        raise StageFailureError(
            "S7",
            "EXT-INACTIVE",
            "Extension Registry inativo — rejeição fail-closed de extensionEnvelope.data",
        )

    entries_map: dict[tuple[str, str], dict[str, Any]] = {}
    namespaces: set[str] = set()
    for entry in cfg.get("entries", []):
        ns = entry["namespace"]
        ver = entry["version"]
        namespaces.add(ns)
        entries_map[(ns, ver)] = entry

    for ns, env in sorted(exts.items()):
        if not REVERSE_NS_RE.fullmatch(ns):
            raise StageFailureError("S7", "EXT-012", f"namespace inválido '{ns}'")
        version = env.get("extension_version", "")
        digest = env.get("schema_digest", "")
        reg = entries_map.get((ns, version))
        if reg is None:
            if ns not in namespaces:
                raise StageFailureError("S7", "EXT-002", f"namespace não registrado '{ns}'")
            raise StageFailureError("S7", "EXT-003", f"versão '{version}' inexistente para '{ns}'")
        if not reg.get("schema_valid", True):
            raise StageFailureError(
                "S7", "EXT-006", f"schema registrado inválido para '{ns}@{version}'"
            )
        if reg.get("schema_digest") != digest:
            raise StageFailureError(
                "S7", "EXT-005", f"schema_digest divergente para '{ns}@{version}'"
            )
        data_obj = env.get("data")
        if not isinstance(data_obj, dict):
            raise StageFailureError("S7", "EXT-007", f"data deve ser objeto em '{ns}@{version}'")
        if "$array_semantics_override" in data_obj:
            raise StageFailureError(
                "S7",
                "ARR-015",
                f"manifesto tentou sobrescrever semântica de array registrada em '{ns}'",
            )
        allowed_fields = set(reg.get("allowed_fields", []))
        allow_additional = bool(reg.get("allow_additional_properties", False))
        array_semantics = reg.get("array_semantics", {})
        for k, v in data_obj.items():
            if not allow_additional and k not in allowed_fields:
                raise StageFailureError(
                    "S7",
                    "EXT-007",
                    f"campo adicional '{k}' proibido pelo schema de '{ns}@{version}'",
                )
            if isinstance(v, list) and array_semantics.get(k) == "set":
                _validate_string_set_no_dups(v, f"{ns}.{k}", stage="S7", dup_code="ARR-014")


# =============================================================================
# S8 — Perfis Criptográficos, Registry de Chaves e Preimage Binário (CRY-001..012)
# =============================================================================


def validate_crypto_key_s8(
    profile_raw: str,
    key: dict[str, Any],
    now_epoch_s: int,
    ed25519_sig_valid: bool,
    ml_dsa_65_sig_valid: bool,
    *,
    operation: str = "sign",
    usage_mode: str = "standard",
    legacy_provenance: dict[str, Any] | None = None,
) -> str:
    """Executa estágio S8 sobre perfil criptográfico, chave, assinaturas e janela PQC 2028-01-01."""
    if profile_raw not in C14N.ALLOWED_PROFILES:
        raise StageFailureError(
            "S8", "CRY-004", f"perfil criptográfico não autorizado '{profile_raw}'"
        )
    if operation not in ("sign", "verify"):
        raise StageFailureError(
            "S8", "CRY-PQC-INVALID-OPERATION", f"operação criptográfica inválida '{operation}'"
        )
    if usage_mode not in ("standard", "legacy-use"):
        raise StageFailureError(
            "S8", "CRY-PQC-INVALID-USAGE-MODE", f"modo de uso inválido '{usage_mode}'"
        )
    if operation == "sign" and usage_mode != "standard":
        raise StageFailureError(
            "S8",
            "ED25519_SIGN_DISALLOWED_POST_2028",
            "operação sign exige usage_mode='standard' (legacy-use proibido para assinatura)",
        )
    if profile_raw == "ED25519" and now_epoch_s >= PQC_CUTOFF_EPOCH_S:
        if operation == "sign":
            raise StageFailureError(
                "S8",
                "ED25519_SIGN_DISALLOWED_POST_2028",
                "ED25519 isolado é proibido para operação sign a partir de 2028-01-01T00:00:00Z",
            )
        if usage_mode != "legacy-use" or not isinstance(legacy_provenance, dict):
            raise StageFailureError(
                "S8",
                "ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE",
                "verify ED25519 pós-2028-01-01 exige usage_mode='legacy-use' e legacy_provenance válido",
            )
        prov_id = legacy_provenance.get("provenance_id")
        origin_epoch = legacy_provenance.get("origin_signed_epoch_s")
        art_digest = legacy_provenance.get("artifact_digest")
        if (
            not isinstance(prov_id, str)
            or not prov_id.strip()
            or not isinstance(art_digest, str)
            or PREF_SHA256_RE.fullmatch(art_digest) is None
            or not _is_json_integer(origin_epoch)
        ):
            raise StageFailureError(
                "S8",
                "ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE",
                "legacy_provenance incompleto ou malformado para verify ED25519 pós-2028-01-01",
            )
        if origin_epoch >= PQC_CUTOFF_EPOCH_S:
            raise StageFailureError(
                "S8",
                "ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID",
                "legacy_provenance.origin_signed_epoch_s deve ser estritamente anterior a 2028-01-01T00:00:00Z",
            )
    if key.get("profile") != profile_raw:
        raise StageFailureError("S8", "CRY-009", "chave incompatível com signature_profile")
    if key.get("revoked", False):
        raise StageFailureError("S8", "CRY-010", "chave revogada rejeitada")
    if now_epoch_s < key["valid_from_epoch_s"] or now_epoch_s > key["valid_until_epoch_s"]:
        raise StageFailureError("S8", "CRY-011", "chave fora da janela de validade")
    if not key.get("purpose_manifest_signing", False):
        raise StageFailureError("S8", "CRY-012", "chave sem finalidade de assinatura de manifestos")
    if profile_raw == "ED25519" and not ed25519_sig_valid:
        raise StageFailureError("S8", "CRY-SIG-INVALID", "assinatura Ed25519 ausente ou inválida")
    if profile_raw == "ML_DSA_65" and not ml_dsa_65_sig_valid:
        raise StageFailureError("S8", "CRY-SIG-INVALID", "assinatura ML-DSA-65 ausente ou inválida")
    if profile_raw == "HYBRID_ED25519_ML_DSA_65" and not (
        ed25519_sig_valid and ml_dsa_65_sig_valid
    ):
        raise StageFailureError(
            "S8", "CRY-007", "perfil híbrido exige ambas as assinaturas válidas"
        )
    return profile_raw


# =============================================================================
# Pipeline Unificado S0–S9 -> Veredito JSON Determinístico
# =============================================================================


def evaluate_manifest_s0_s9(
    raw_bytes: bytes,
    compiled_schema: CompiledDraft202012Schema,
    nfc_engine: Any,
    *,
    extension_registry: dict[str, Any] | None = None,
    crypto_context: dict[str, Any] | None = None,
    require_canonical_order: bool = False,
) -> DeterministicVerdict:
    """Executa pipeline completo S0→S9 e retorna veredito determinístico."""
    try:
        # S0: Parser estrito
        manifest = parse_strict_s0(raw_bytes, nfc_engine)
        # S2: Validação estrutural Draft 2020-12 (format-assertion)
        compiled_schema.validate_instance(manifest)
        # S3–S5: Catálogos, referências e semântica
        validate_semantics_s3_s5(manifest)
        # S6: Semântica de arrays (conjuntos vs. sequências)
        validate_arrays_s6(manifest, require_canonical_order=require_canonical_order)
        # S7: Extension Registry
        validate_extensions_s7(manifest, extension_registry)
        # S8: Perfil criptográfico e chave (se contexto criptográfico fornecido; caso contrário valida enum)
        sig_profile = manifest["adapter_identity"]["signature_profile"]
        if crypto_context is not None:
            validate_crypto_key_s8(
                sig_profile,
                crypto_context["key"],
                int(crypto_context["now_epoch_s"]),
                bool(crypto_context["ed25519_sig_valid"]),
                bool(crypto_context["ml_dsa_65_sig_valid"]),
                operation=str(crypto_context.get("operation", "sign")),
                usage_mode=str(crypto_context.get("usage_mode", "standard")),
                legacy_provenance=crypto_context.get("legacy_provenance"),
            )
        elif sig_profile not in C14N.ALLOWED_PROFILES:
            raise StageFailureError(
                "S8", "CRY-004", f"perfil criptográfico não autorizado '{sig_profile}'"
            )
        # S9: Normalização canônica de conjuntos preservando sequências + JCS + SHA-256
        normalized = normalize_manifest_sets_preserving_sequences(manifest)
        canon_bytes = C14N.serialize_jcs(normalized).encode("utf-8")
        canonical_sha256 = hashlib.sha256(canon_bytes).hexdigest()
        return DeterministicVerdict(
            stage="S9",
            code="OK_S0_S9_CANONICAL_ELIGIBLE",
            decision="ALLOW",
            canonical_sha256=canonical_sha256,
        )
    except StageFailureError as err:
        return err.to_verdict()


def verify_baseline_reconciliation(repo_root: Path) -> None:
    """Verifica reconciliação exata C14N-B01..B12 e contrato determinístico S0–S9."""
    baseline_path = repo_root / "docs/contracts/AOS-UCF-BASELINE-STATUS.json"
    profile_path = repo_root / "docs/contracts/AOS-JSON-C14N-1-PROFILE.json"

    baseline = C14N._loads_strict_json(
        baseline_path.read_text(encoding="utf-8"), label=str(baseline_path)
    )
    profile = C14N._loads_strict_json(
        profile_path.read_text(encoding="utf-8"), label=str(profile_path)
    )

    c14n_blockers = baseline.get("c14n_blockers", {})
    profile_blockers = profile.get("blockers_status", {})
    for blocker in REQUIRED_C14N_BLOCKERS:
        _require_equal(
            f"reconciliation.{blocker}",
            c14n_blockers.get(blocker),
            profile_blockers.get(blocker, {}).get("status"),
        )

    # Portões epistêmicos permanecem fail-closed
    gates = baseline.get("gates", {})
    _require_equal(
        "gates.fixture_generation",
        gates.get("fixture_generation"),
        "FIXTURE_GENERATION_NOT_AUTHORIZED",
    )
    _require_equal(
        "gates.implementation", gates.get("implementation"), "IMPLEMENTATION_NOT_AUTHORIZED"
    )
    _require_equal("gates.freeze", gates.get("freeze"), "FREEZE_NOT_AUTHORIZED")
    for flag in REQUIRED_EPISTEMIC_FLAGS:
        if flag not in baseline.get("epistemic_flags", []):
            raise RuntimeError(f"FALHA_EPISTEMICA: flag obrigatório '{flag}' ausente")

    # Contrato determinístico declarado
    contract = baseline.get("cross_implementation_verifier", {}).get(
        "deterministic_output_contract", {}
    )
    _require_equal(
        "deterministic_output_contract.required_fields",
        contract.get("required_fields"),
        ["stage", "code", "decision", "canonical_sha256"],
    )
    _require_equal(
        "deterministic_output_contract.decisions",
        contract.get("decisions"),
        ["ALLOW", "REJECT", "INDETERMINATE"],
    )
    _require_equal(
        "deterministic_output_contract.stages",
        contract.get("stages"),
        list(REQUIRED_UCF_STAGES),
    )


def in_memory_valid_manifest() -> dict[str, Any]:
    """Manifesto canônico em memória idêntico ao de `aos_ucf_adapter_manifest_s0_s9_test.rs`."""
    return {
        "manifest_id": "UCF.ADAPTER.HTTP.MANIFEST:001",
        "manifest_version": "1.0.0",
        "contract_version": "0.1.0",
        "adapter_identity": {
            "adapter_id": "ADAPTER.HTTP.REST",
            "adapter_version": "1.2.3",
            "implementation_digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "publisher_id": "PUBLISHER.ARKHE.CORE",
            "signing_key_id": "KEY.ARKHE.UCF.2026",
            "signature_profile": "ED25519",
            "source_repository": "https://github.com/rafael-arkhe/arkhe-os",
            "build_provenance": "https://arkhe.computer/provenance/ucf/http-rest/1.2.3",
            "supported_platforms": ["linux-aarch64", "linux-x86_64"],
            "lifecycle_state": "DECLARED",
        },
        "protocol_bindings": [
            {
                "protocol_binding_id": "PROTO.HTTP.11",
                "protocol_family": "HTTP",
                "protocol_version": "1.1",
                "conformance_ref": "https://www.rfc-editor.org/rfc/rfc9110",
                "implementation_name": "arkhe-http-client",
                "implementation_version": "0.1.0",
            }
        ],
        "transport_bindings": [
            {
                "transport_binding_id": "TRANS.TLS.13",
                "transport_name": "TLS",
                "transport_version": "1.3",
                "security_profile": "SEC.TLS13.STRICT",
            }
        ],
        "endpoint_profiles": [
            {
                "endpoint_profile_id": "EP.API.INTERNAL",
                "protocol_binding_ids": ["PROTO.HTTP.11"],
                "transport_binding_ids": ["TRANS.TLS.13"],
                "endpoint_kind": "CLIENT",
                "exposure": "PRIVATE_NETWORK",
                "endpoint_template": "https://{host}/v1/items/{id}",
            }
        ],
        "operation_catalog": [
            {
                "operation_id": "OP.ITEM.READ",
                "operation_version": "1.0.0",
                "operation_name": "read_item",
                "operation_type": "READ",
                "resource_ids": ["RES.ITEMS"],
                "endpoint_profile_ids": ["EP.API.INTERNAL"],
                "input_schema_ref": "https://arkhe.computer/schemas/items/read-in.json",
                "output_schema_ref": "https://arkhe.computer/schemas/items/read-out.json",
                "side_effects": ["audit.read.logged"],
                "preconditions": ["session.authenticated", "quota.available"],
                "postconditions": ["response.verified"],
                "timeout_ms": 5000,
                "idempotency_mode": "REMOTE_IDEMPOTENT",
                "reversibility": "REVERSIBLE",
                "risk_profile_id": "RISK.READ.LOW",
                "capability_profile_id": "CAP.READ.ITEMS",
                "evidence_profile_id": "EV.STANDARD",
            },
            {
                "operation_id": "OP.ITEM.WRITE",
                "operation_version": "1.0.0",
                "operation_name": "write_item",
                "operation_type": "WRITE",
                "resource_ids": ["RES.ITEMS"],
                "endpoint_profile_ids": ["EP.API.INTERNAL"],
                "input_schema_ref": "https://arkhe.computer/schemas/items/write-in.json",
                "output_schema_ref": "https://arkhe.computer/schemas/items/write-out.json",
                "side_effects": ["state.mutated", "audit.write.logged"],
                "preconditions": ["capability.valid", "approval.attached"],
                "postconditions": ["ledger.recorded"],
                "timeout_ms": 5000,
                "idempotency_mode": "REMOTE_STATUS_QUERY",
                "reversibility": "COMPENSATABLE",
                "risk_profile_id": "RISK.WRITE.MATERIAL",
                "capability_profile_id": "CAP.WRITE.ITEMS",
                "evidence_profile_id": "EV.STANDARD",
            },
        ],
        "resource_catalog": [
            {
                "resource_id": "RES.ITEMS",
                "resource_type": "rest_collection",
                "resource_class": "PRIVATE_DATA",
                "namespace": "arkhe.items",
                "owner_identity": "ID.OWNER.ITEMS",
                "endpoint_profile_ids": ["EP.API.INTERNAL"],
                "sensitivity": "INTERNAL",
                "criticality": "MEDIUM",
                "allowed_operations": ["OP.ITEM.READ", "OP.ITEM.WRITE"],
                "resource_constraints": ["tenant.isolated", "pii.redacted"],
                "provenance": "https://arkhe.computer/resources/items",
            }
        ],
        "risk_profiles": [
            {
                "risk_profile_id": "RISK.READ.LOW",
                "operation_type": "READ",
                "resource_class": "PRIVATE_DATA",
                "exposure": "PRIVATE_NETWORK",
                "impact": "NONE",
                "reversibility": "REVERSIBLE",
                "authority_required": "READ_CAPABILITY",
                "evidence_requirement": ["IDENTITY", "TRANSPORT"],
            },
            {
                "risk_profile_id": "RISK.WRITE.MATERIAL",
                "operation_type": "WRITE",
                "resource_class": "PRIVATE_DATA",
                "exposure": "PRIVATE_NETWORK",
                "impact": "MATERIAL",
                "reversibility": "COMPENSATABLE",
                "authority_required": "HUMAN_APPROVAL",
                "evidence_requirement": ["EXECUTION", "IDENTITY", "OUTCOME"],
            },
        ],
        "identity_profiles": [
            {
                "identity_profile_id": "ID.OWNER.ITEMS",
                "namespace": "arkhe.identities",
                "authentication_method": "mtls-spiffe",
                "verification_method": "x509-chain",
                "identity_state": "AUTHENTICATED",
                "revocation_source": "https://arkhe.computer/ocsp/identities",
                "evidence_refs": [
                    "https://arkhe.computer/evidence/id-01",
                    "https://arkhe.computer/evidence/id-02",
                ],
            }
        ],
        "capability_requirements": [
            {
                "capability_profile_id": "CAP.READ.ITEMS",
                "required_actions": ["READ"],
                "resource_scope": ["RES.ITEMS"],
                "subject_constraints": ["principal.active"],
                "audience": "AUD.ARKHE.ITEMS",
                "delegation_allowed": True,
                "max_delegation_depth": 0,
                "usage_constraints": ["rate.limited"],
                "max_lifetime_seconds": 60,
                "approval_requirements": [],
                "revocation_domain": "REV.ARKHE.CORE",
            },
            {
                "capability_profile_id": "CAP.WRITE.ITEMS",
                "required_actions": ["WRITE"],
                "resource_scope": ["RES.ITEMS"],
                "subject_constraints": ["principal.active"],
                "audience": "AUD.ARKHE.ITEMS",
                "delegation_allowed": False,
                "max_delegation_depth": 0,
                "usage_constraints": ["single.use"],
                "max_lifetime_seconds": 60,
                "approval_requirements": ["APPR.HUMAN.OPS"],
                "revocation_domain": "REV.ARKHE.CORE",
            },
        ],
        "evidence_profiles": [
            {
                "evidence_profile_id": "EV.STANDARD",
                "required_evidence_types": ["EXECUTION", "IDENTITY", "OUTCOME"],
                "independent_verification_required": True,
                "retention_seconds": 86400,
                "evidence_source_constraints": ["signed.receipt", "monotonic.clock"],
            }
        ],
        "resource_limits": {
            "quota_scope": "ADAPTER",
            "max_connections": 16,
            "max_sessions": 8,
            "max_requests": 1000,
            "max_bytes": 1048576,
            "max_memory_bytes": 67108864,
            "max_cpu_millis": 1000,
            "max_pending_operations": 32,
            "max_execution_seconds": 60,
        },
        "recovery_profile": {
            "timeout_outcome": "UNCONFIRMED",
            "acknowledgement_is_terminal": False,
            "blind_retry_allowed": False,
            "unknown_outcome": "UNCONFIRMED",
            "reconciliation_required": True,
            "status_query_operation_id": "OP.ITEM.READ",
            "compensation_operation_ids": ["OP.ITEM.READ"],
        },
        "conformance_profile": {
            "required_test_profile_ids": ["TEST.UCF.CORE"],
            "required_evidence_types": ["EXECUTION", "INDEPENDENT_VERIFICATION"],
            "homologation_scope": ["SCOPE.PRIVATE.NET"],
        },
        "declared_constraints": [
            {
                "constraint_id": "CONST.NO.BLIND.RETRY",
                "description": "Retry cego proibido em timeout",
                "mandatory": True,
            }
        ],
        "extensions": {},
    }


def run_self_verification(repo_root: Path) -> DeterministicVerdict:
    """Executa a suíte autocontida Python de conformidade `S0–S9` sobre `AdapterManifest v0.2`."""
    verify_baseline_reconciliation(repo_root)
    nfc_engine = C14N.get_default_nfc_engine(repo_root)
    schema_path = repo_root / "docs/contracts/AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json"
    compiled = CompiledDraft202012Schema.compile(schema_path.read_text(encoding="utf-8"))

    # S1: cobertura de 100% dos arrays do schema (27 sets + 7 sequences)
    set_arrays: list[str] = []
    seq_arrays: list[str] = []
    unclassified: list[str] = []

    def inspect_props(props: dict[str, Any], prefix: str) -> None:
        for prop_name, prop_schema in props.items():
            full_path = f"{prefix}.{prop_name}"
            if prop_schema.get("type") == "array":
                sem = prop_schema.get("x-arkhe-array-semantics")
                if sem == "set":
                    set_arrays.append(full_path)
                elif sem == "sequence":
                    seq_arrays.append(full_path)
                else:
                    unclassified.append(full_path)
            elif prop_schema.get("$ref") == "#/$defs/stringSequence":
                seq_arrays.append(full_path)

    inspect_props(compiled.root["properties"], "$")
    for def_name, def_val in compiled.root["$defs"].items():
        if isinstance(def_val, dict) and isinstance(def_val.get("properties"), dict):
            inspect_props(def_val["properties"], f"$.$defs.{def_name}")

    _require_equal("S1.unclassified_arrays", unclassified, [])
    _require_equal("S1.set_arrays.len", len(set_arrays), 27)
    _require_equal("S1.seq_arrays.len", len(seq_arrays), 7)
    if "$.$defs.identityProfile.evidence_refs" not in set_arrays:
        raise RuntimeError("FALHA_S1: identityProfile.evidence_refs ausente em set_arrays")

    # S0–S9 positivo completo
    valid = in_memory_valid_manifest()
    valid_bytes = json.dumps(valid, ensure_ascii=False).encode("utf-8")
    verdict = evaluate_manifest_s0_s9(
        valid_bytes, compiled, nfc_engine, require_canonical_order=True
    )
    _require_equal("self.valid.decision", verdict.decision, "ALLOW")
    _require_equal("self.valid.stage", verdict.stage, "S9")
    if not isinstance(verdict.canonical_sha256, str) or len(verdict.canonical_sha256) != 64:
        raise RuntimeError("FALHA_S9: canonical_sha256 ausente ou inválido")

    # ARR-004/005: reordenação de conjuntos gera mesmo canonical_sha256
    reordered = copy.deepcopy(valid)
    reordered["operation_catalog"].reverse()
    reordered["identity_profiles"][0]["evidence_refs"].reverse()
    v_reordered = evaluate_manifest_s0_s9(
        json.dumps(reordered, ensure_ascii=False).encode("utf-8"),
        compiled,
        nfc_engine,
        require_canonical_order=False,
    )
    _require_equal("ARR-004.sha256", v_reordered.canonical_sha256, verdict.canonical_sha256)

    # ARR-008..010: inversão de sequência altera canonical_sha256
    seq_inv = copy.deepcopy(valid)
    seq_inv["operation_catalog"][1]["side_effects"] = ["audit.write.logged", "state.mutated"]
    v_seq_inv = evaluate_manifest_s0_s9(
        json.dumps(seq_inv, ensure_ascii=False).encode("utf-8"),
        compiled,
        nfc_engine,
        require_canonical_order=True,
    )
    _require_equal("ARR-010.decision", v_seq_inv.decision, "ALLOW")
    if v_seq_inv.canonical_sha256 == verdict.canonical_sha256:
        raise RuntimeError("FALHA_ARR-010: inversão de sequência não alterou canonical_sha256")

    # Preimage 103B (§10.1 / CRY)
    preimage = C14N.build_signature_preimage(
        C14N.MANIFEST_DOMAIN, "ED25519", C14N.CONTRACT_VERSION, bytes([0xAB] * 32)
    )
    _require_equal("S8.preimage_103.len", len(preimage), 103)

    # S8 / PQC 2028-01-01: reconciliação de standard_identifiers (oid/iana/cyclonedx) no schema v0.2
    contract_meta = compiled.root.get("x-aos-contract", {})
    pqc_meta = contract_meta.get("pqc_transition_policy", {})
    _require_equal("S8.schema.pqc.policy_id", pqc_meta.get("policy_id"), PQC_POLICY_ID)
    _require_equal("S8.schema.pqc.schema_ref", pqc_meta.get("schema_ref"), PQC_POLICY_SCHEMA_REF)
    _require_equal("S8.schema.pqc.cutoff_date", pqc_meta.get("cutoff_date"), PQC_CUTOFF_DATE)
    std_ids = contract_meta.get("standard_identifiers", {})
    for prof in C14N.ALLOWED_PROFILES:
        entry = std_ids.get(prof, {})
        for req_key in C14N.REQUIRED_STANDARD_ID_KEYS:
            _require_equal(
                f"S8.schema.standard_identifiers.{prof}.{req_key}",
                entry.get(req_key),
                C14N.EXPECTED_STANDARD_IDENTIFIERS[prof][req_key],
            )

    # S8 / PQC 2028-01-01: autoverificação positiva e negativa fail-closed
    ed_key = {
        "profile": "ED25519",
        "revoked": False,
        "valid_from_epoch_s": 1_700_000_000,
        "valid_until_epoch_s": 1_900_000_000,
        "purpose_manifest_signing": True,
    }
    hyb_key = {
        "profile": "HYBRID_ED25519_ML_DSA_65",
        "revoked": False,
        "valid_from_epoch_s": 1_700_000_000,
        "valid_until_epoch_s": 1_900_000_000,
        "purpose_manifest_signing": True,
    }
    mldsa_key = {
        "profile": "ML_DSA_65",
        "revoked": False,
        "valid_from_epoch_s": 1_700_000_000,
        "valid_until_epoch_s": 1_900_000_000,
        "purpose_manifest_signing": True,
    }
    # Pré-corte (2027-12-31T23:59:59Z) permitido para ED25519
    validate_crypto_key_s8("ED25519", ed_key, PQC_CUTOFF_EPOCH_S - 1, True, False, operation="sign")
    # Pós-corte (2028-01-01T00:00:00Z): ED25519 sign deve falhar com ED25519_SIGN_DISALLOWED_POST_2028
    try:
        validate_crypto_key_s8("ED25519", ed_key, PQC_CUTOFF_EPOCH_S, True, False, operation="sign")
    except StageFailureError as err:
        _require_equal(
            "S8.pqc.ed25519_post_2028_sign.code", err.code, "ED25519_SIGN_DISALLOWED_POST_2028"
        )
    else:
        raise RuntimeError(
            "FALHA_S8_PQC: ED25519 isolado foi aceito para sign em 2028-01-01T00:00:00Z"
        )

    # Pós-corte: ED25519 verify sem legacy-use/legacy-provenance deve falhar
    try:
        validate_crypto_key_s8(
            "ED25519",
            ed_key,
            PQC_CUTOFF_EPOCH_S,
            True,
            False,
            operation="verify",
            usage_mode="standard",
        )
    except StageFailureError as err:
        _require_equal(
            "S8.pqc.ed25519_post_2028_verify_no_prov.code",
            err.code,
            "ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE",
        )
    else:
        raise RuntimeError("FALHA_S8_PQC: verify ED25519 pós-2028 sem legacy-provenance foi aceito")

    # Pós-corte: ED25519 verify com legacy-provenance pós-corte deve falhar
    try:
        validate_crypto_key_s8(
            "ED25519",
            ed_key,
            PQC_CUTOFF_EPOCH_S + 3600,
            True,
            False,
            operation="verify",
            usage_mode="legacy-use",
            legacy_provenance={
                "provenance_id": "PROV-POST-2028",
                "origin_signed_epoch_s": PQC_CUTOFF_EPOCH_S,
                "artifact_digest": "sha256:" + ("a" * 64),
            },
        )
    except StageFailureError as err:
        _require_equal(
            "S8.pqc.ed25519_post_2028_verify_bad_origin.code",
            err.code,
            "ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID",
        )
    else:
        raise RuntimeError(
            "FALHA_S8_PQC: verify ED25519 com origin_signed_epoch_s >= 2028 foi aceito"
        )

    # Pós-corte: ED25519 verify com legacy-use + legacy-provenance pré-corte válido -> ALLOW
    validate_crypto_key_s8(
        "ED25519",
        ed_key,
        PQC_CUTOFF_EPOCH_S + 3600,
        True,
        False,
        operation="verify",
        usage_mode="legacy-use",
        legacy_provenance={
            "provenance_id": "PROV-PRE-2028",
            "origin_signed_epoch_s": PQC_CUTOFF_EPOCH_S - 1,
            "artifact_digest": "sha256:" + ("b" * 64),
        },
    )
    # Pós-corte: ML_DSA_65 e HYBRID_ED25519_ML_DSA_65 permitidos
    validate_crypto_key_s8(
        "ML_DSA_65", mldsa_key, PQC_CUTOFF_EPOCH_S, False, True, operation="sign"
    )
    validate_crypto_key_s8(
        "HYBRID_ED25519_ML_DSA_65", hyb_key, PQC_CUTOFF_EPOCH_S, True, True, operation="sign"
    )

    return verdict


def _eval_batch_item(
    item: dict[str, Any], compiled: CompiledDraft202012Schema, nfc_engine: Any
) -> dict[str, Any]:
    kind = item["kind"]
    if kind == "manifest":
        if "raw_utf8" in item:
            raw_bytes = item["raw_utf8"].encode("utf-8")
        elif "raw_hex" in item:
            raw_bytes = bytes.fromhex(item["raw_hex"])
        else:
            raw_bytes = json.dumps(item["manifest"], ensure_ascii=False).encode("utf-8")
        verdict = evaluate_manifest_s0_s9(
            raw_bytes,
            compiled,
            nfc_engine,
            extension_registry=item.get("extension_registry"),
            crypto_context=item.get("crypto_context"),
            require_canonical_order=bool(item.get("require_canonical_order", False)),
        )
    elif kind == "def":
        try:
            compiled.validate_def(item["def_name"], item["value"])
            verdict = DeterministicVerdict("S2", "OK_DEF_VALID", "ALLOW", None)
        except StageFailureError as err:
            verdict = err.to_verdict()
    elif kind == "crypto":
        try:
            validate_crypto_key_s8(
                item["profile"],
                item["key"],
                int(item["now_epoch_s"]),
                bool(item["ed25519_sig_valid"]),
                bool(item["ml_dsa_65_sig_valid"]),
                operation=str(item.get("operation", "sign")),
                usage_mode=str(item.get("usage_mode", "standard")),
                legacy_provenance=item.get("legacy_provenance"),
            )
            verdict = DeterministicVerdict("S8", "OK_CRYPTO_VALID", "ALLOW", None)
        except StageFailureError as err:
            verdict = err.to_verdict()
    elif kind == "schema":
        try:
            CompiledDraft202012Schema.compile(item["raw_schema"])
            verdict = DeterministicVerdict("S1", "OK_SCHEMA_VALID", "ALLOW", None)
        except StageFailureError as err:
            verdict = err.to_verdict()
    else:
        verdict = DeterministicVerdict("S9", "DET-008", "REJECT", None)

    out = verdict.to_dict()
    out["id"] = item["id"]
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verificador independente Python S0–S9 para AOS-UCF AdapterManifest v0.2"
    )
    parser.add_argument(
        "--mode",
        choices=("self-test", "eval-manifest", "eval-batch"),
        default="self-test",
        help="Modo de execução do verificador determinístico S0–S9.",
    )
    parser.add_argument(
        "--require-canonical-order",
        action="store_true",
        help="Em --mode eval-manifest, rejeita conjuntos fora da ordem canônica UTF-16/JCS (ARR-003).",
    )
    args = parser.parse_args(argv)
    repo_root = Path(__file__).resolve().parents[2]

    try:
        if args.mode == "self-test":
            verdict = run_self_verification(repo_root)
            print(verdict.to_json())
            return verdict.exit_code()

        nfc_engine = C14N.get_default_nfc_engine(repo_root)
        schema_path = repo_root / "docs/contracts/AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json"
        compiled = CompiledDraft202012Schema.compile(schema_path.read_text(encoding="utf-8"))

        if args.mode == "eval-manifest":
            raw_bytes = sys.stdin.buffer.read()
            verdict = evaluate_manifest_s0_s9(
                raw_bytes,
                compiled,
                nfc_engine,
                require_canonical_order=args.require_canonical_order,
            )
            print(verdict.to_json())
            return verdict.exit_code()

        # eval-batch
        batch_input = json.loads(sys.stdin.read())
        results = [_eval_batch_item(item, compiled, nfc_engine) for item in batch_input]
        print(json.dumps(results, ensure_ascii=False, separators=(",", ":")))
        return 0
    except Exception as exc:
        err_verdict = DeterministicVerdict("S9", "DET-008", "REJECT", None)
        print(err_verdict.to_json())
        print(f"ERRO_FAIL_CLOSED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
