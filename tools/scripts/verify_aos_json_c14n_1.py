#!/usr/bin/env python3
"""Verificador independente em Python do perfil normativo `AOS-JSON-C14N-1`.

Implementação independente (stdlib + `cryptography` para Ed25519) para validação
diferencial bit-a-bit contra o módulo Rust `crates/arkhe-usf/src/aos_json_c14n_1.rs`
e os contratos `docs/contracts/AOS-JSON-C14N-1-PROFILE.json` e
`docs/contracts/AOS-UCF-EXTENSION-REGISTRY.json`.

Nota de segurança: nenhuma instrução `assert` é utilizada em código de verificação,
garantindo execução fail-closed mesmo sob `python3 -O`.
"""

from __future__ import annotations

import copy
import hashlib
import re
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

try:
    from scripts._strict_json_f01 import (
        CODE_JSON_DUPLICATE_KEY,
        CODE_JSON_INVALID,
        CODE_JSON_NFC_KEY_COLLISION,
        CODE_JSON_NON_FINITE,
        CODE_JSON_UTF8_SURROGATE,
        StrictJsonF01Error,
        loads_strict_json_f01,
    )
except ModuleNotFoundError:  # pragma: no cover
    _SCRIPTS_DIR = str(Path(__file__).resolve().parents[2] / "scripts")
    if _SCRIPTS_DIR not in sys.path:
        sys.path.insert(0, _SCRIPTS_DIR)
    from _strict_json_f01 import (
        CODE_JSON_DUPLICATE_KEY,
        CODE_JSON_INVALID,
        CODE_JSON_NFC_KEY_COLLISION,
        CODE_JSON_NON_FINITE,
        CODE_JSON_UTF8_SURROGATE,
        StrictJsonF01Error,
        loads_strict_json_f01,
    )

SAFE_UINT_MAX = 9_007_199_254_740_991
PREIMAGE_MAGIC = b"AOS-SIG-PREIMAGE-V1\x00"
MANIFEST_DOMAIN = b"ARKHE-OS:AOS-UCF-ADAPTER-MANIFEST"
CONTRACT_VERSION = b"0.1.0"
REF_PREIMAGE_103B_SHA256 = "cca18e5dc552277ff5770eccaa3a3d87229006c698d8ab76466fece4e1565d6e"
PINNED_UNICODE_VERSION = "18.0.0"
UCD_18_TABLE_REL_PATH = Path("docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json")
UCD_18_TABLE_SHA256 = "110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9"
UCD_18_TABLES_RS_SHA256 = "950e75c9512eb70a42457bf854ac6a2a26645cc3e80572f21404d3a4427663f3"
NFC_SCALAR_TABLE_DOMAIN = b"ARKHE/AOS-JSON-C14N-1/NFC-TABLE/v1\x00"
NFC_SCALAR_NON_NFC_COUNT = 1120
NFC_SCALAR_TABLE_SHA256 = "5760e05e245a7f8e776477895af94f3db2c668f1c74f2ddae9b070158debf558"
HANGUL_S_BASE = 0xAC00
HANGUL_L_BASE = 0x1100
HANGUL_V_BASE = 0x1161
HANGUL_T_BASE = 0x11A7
HANGUL_L_COUNT = 19
HANGUL_V_COUNT = 21
HANGUL_T_COUNT = 28
HANGUL_N_COUNT = HANGUL_V_COUNT * HANGUL_T_COUNT
HANGUL_S_COUNT = HANGUL_L_COUNT * HANGUL_N_COUNT
NAMESPACE_RE = re.compile(r"\A[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+\Z", re.ASCII)
SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
ALLOWED_PROFILES = ("ED25519", "ML_DSA_65", "HYBRID_ED25519_ML_DSA_65")
PQC_POLICY_ID = "AOS-PQC-TRANSITION-POLICY-v0.1"
PQC_POLICY_SCHEMA_REF = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
)
PQC_CUTOFF_DATE = "2028-01-01"
REQUIRED_STANDARD_ID_KEYS = ("oid", "iana", "cyclonedx")
EXPECTED_STANDARD_IDENTIFIERS = {
    "ED25519": {
        "oid": "1.3.101.112",
        "iana": "ed25519 (TLS 0x0807; COSE alg=-8/crv=6; JOSE EdDSA)",
        "cyclonedx": "Ed25519",
    },
    "ML_DSA_65": {
        "oid": "2.16.840.1.101.3.4.3.18",
        "iana": "ML-DSA-65 (COSE alg=-49; TLS 0x0905 mldsa65; JOSE ML-DSA-65)",
        "cyclonedx": "ML-DSA-65",
    },
    "HYBRID_ED25519_ML_DSA_65": {
        "oid": "1.3.101.112+2.16.840.1.101.3.4.3.18",
        "iana": "ed25519+mldsa65 (COSE -8 + -49; TLS 0x0807 + 0x0905)",
        "cyclonedx": "Ed25519+ML-DSA-65",
    },
}
FORBIDDEN_ENVELOPE_FIELDS = (
    "integrity",
    "signature",
    "payload_digest",
    "homologation_state",
    "registry_internal_state",
)


class C14nRejectionError(ValueError):
    """Erro fail-closed explícito com código normativo de rejeição."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class Ucd18NfcEngine:
    """Motor UAX #15 NFC em Python puro derivado de UCD 18.0.0 com SHA-256 verificado."""

    def __init__(
        self,
        *,
        unicode_version: str,
        table_sha256: str,
        source_tables_rs_sha256: str,
        ccc: dict[int, int],
        decomp: dict[int, tuple[int, ...]],
        comp: dict[tuple[int, int], int],
    ) -> None:
        self.unicode_version = unicode_version
        self.table_sha256 = table_sha256
        self.source_tables_rs_sha256 = source_tables_rs_sha256
        self.ccc = ccc
        self.decomp = decomp
        self.comp = comp

    @classmethod
    def load_verified(
        cls,
        table_path: Path,
        expected_sha256: str = UCD_18_TABLE_SHA256,
    ) -> Ucd18NfcEngine:
        """Carrega a tabela UCD 18.0.0 NFC e verifica seu digest SHA-256 de forma fail-closed."""
        if not table_path.is_file():
            raise RuntimeError(f"FALHA_FAIL_CLOSED: tabela UCD 18.0.0 ausente em '{table_path}'")
        raw = table_path.read_bytes()
        actual_sha256 = hashlib.sha256(raw).hexdigest()
        if actual_sha256 != expected_sha256:
            raise RuntimeError(
                f"FALHA_DIGEST_UCD_18: esperado={expected_sha256}, obtido={actual_sha256}"
            )
        doc = _loads_strict_json(raw.decode("utf-8"), label=str(table_path))
        if doc.get("unicode_version") != PINNED_UNICODE_VERSION:
            raise RuntimeError(
                f"FALHA_VERSAO_UCD: esperado={PINNED_UNICODE_VERSION}, "
                f"obtido={doc.get('unicode_version')!r}"
            )
        if doc.get("source_tables_rs_sha256") != UCD_18_TABLES_RS_SHA256:
            raise RuntimeError(
                "FALHA_ORIGEM_UCD_18: source_tables_rs_sha256 divergente do crate pinado"
            )
        ccc = {int(k, 16): int(v) for k, v in doc["ccc"].items()}
        decomp = {int(k, 16): tuple(int(c, 16) for c in v) for k, v in doc["decomp"].items()}
        comp: dict[tuple[int, int], int] = {}
        for pair_key, composed_hex in doc["comp"].items():
            left_hex, right_hex = pair_key.split("+", 1)
            comp[(int(left_hex, 16), int(right_hex, 16))] = int(composed_hex, 16)
        return cls(
            unicode_version=doc["unicode_version"],
            table_sha256=actual_sha256,
            source_tables_rs_sha256=doc["source_tables_rs_sha256"],
            ccc=ccc,
            decomp=decomp,
            comp=comp,
        )

    def normalize_nfc(self, text: str) -> str:
        """Executa normalização canônica NFC (UAX #15) estritamente sob UCD 18.0.0."""
        if text.isascii():
            return text

        ccc_map = self.ccc
        decomp_map = self.decomp
        comp_map = self.comp

        # 1. Decomposição canônica (NFD), incluindo Hangul algorítmico
        decomposed: list[int] = []
        for ch in text:
            cp = ord(ch)
            s_index = cp - HANGUL_S_BASE
            if 0 <= s_index < HANGUL_S_COUNT:
                l_cp = HANGUL_L_BASE + s_index // HANGUL_N_COUNT
                v_cp = HANGUL_V_BASE + (s_index % HANGUL_N_COUNT) // HANGUL_T_COUNT
                t_cp = HANGUL_T_BASE + s_index % HANGUL_T_COUNT
                decomposed.append(l_cp)
                decomposed.append(v_cp)
                if t_cp != HANGUL_T_BASE:
                    decomposed.append(t_cp)
            elif cp in decomp_map:
                decomposed.extend(decomp_map[cp])
            else:
                decomposed.append(cp)

        # 2. Ordenação canônica por Canonical_Combining_Class (estável)
        total = len(decomposed)
        idx = 0
        while idx < total:
            if ccc_map.get(decomposed[idx], 0) == 0:
                idx += 1
                continue
            end = idx + 1
            while end < total and ccc_map.get(decomposed[end], 0) != 0:
                end += 1
            if end - idx > 1:
                decomposed[idx:end] = sorted(decomposed[idx:end], key=lambda c: ccc_map.get(c, 0))
            idx = end

        # 3. Composição canônica (UAX #15 D117)
        out: list[int] = []
        starter_idx = -1
        last_ccc = -1
        for cp in decomposed:
            ccc = ccc_map.get(cp, 0)
            if starter_idx != -1 and (last_ccc < ccc or last_ccc == 0):
                starter = out[starter_idx]
                l_idx = starter - HANGUL_L_BASE
                v_idx = cp - HANGUL_V_BASE
                if 0 <= l_idx < HANGUL_L_COUNT and 0 <= v_idx < HANGUL_V_COUNT:
                    out[starter_idx] = (
                        HANGUL_S_BASE + (l_idx * HANGUL_V_COUNT + v_idx) * HANGUL_T_COUNT
                    )
                    continue
                s_idx = starter - HANGUL_S_BASE
                t_idx = cp - HANGUL_T_BASE
                if (
                    0 <= s_idx < HANGUL_S_COUNT
                    and s_idx % HANGUL_T_COUNT == 0
                    and 0 < t_idx < HANGUL_T_COUNT
                ):
                    out[starter_idx] = starter + t_idx
                    continue
                composed = comp_map.get((starter, cp))
                if composed is not None:
                    out[starter_idx] = composed
                    continue
            if ccc == 0:
                starter_idx = len(out)
            last_ccc = ccc
            out.append(cp)

        return "".join(chr(c) for c in out)

    def is_nfc(self, text: str) -> bool:
        """Retorna True se e somente se `text` já está em Unicode 18.0.0 NFC."""
        return text.isascii() or self.normalize_nfc(text) == text

    def compute_scalar_table_digest(self) -> tuple[int, str]:
        """Computa o digest SHA-256 determinístico da tabela escalar NFC UCD 18.0.0."""
        hasher = hashlib.sha256(NFC_SCALAR_TABLE_DOMAIN)
        count = 0
        for cp in range(0x110000):
            if 0xD800 <= cp <= 0xDFFF:
                continue
            ch = chr(cp)
            nfc = self.normalize_nfc(ch)
            if nfc != ch:
                count += 1
                hasher.update(f"{cp:06X}:{nfc.encode('utf-8').hex()}\n".encode("ascii"))
        return count, hasher.hexdigest()


_DEFAULT_NFC_ENGINE: Ucd18NfcEngine | None = None


def get_default_nfc_engine(repo_root: Path | None = None) -> Ucd18NfcEngine:
    """Obtém o motor NFC Unicode 18.0.0 com verificação SHA-256 fail-closed."""
    global _DEFAULT_NFC_ENGINE
    if _DEFAULT_NFC_ENGINE is None or repo_root is not None:
        root = repo_root if repo_root is not None else Path(__file__).resolve().parents[2]
        engine = Ucd18NfcEngine.load_verified(root / UCD_18_TABLE_REL_PATH)
        if repo_root is None:
            _DEFAULT_NFC_ENGINE = engine
        return engine
    return _DEFAULT_NFC_ENGINE


def utf16_code_unit_key(text: str) -> tuple[int, ...]:
    """Chave de ordenação RFC 8785 §3.2.3 por unidades UTF-16 unsigned (big-endian)."""
    raw = text.encode("utf-16-be")
    return tuple(int.from_bytes(raw[i : i + 2], "big") for i in range(0, len(raw), 2))


def check_nfc(text: str, path: str, nfc_engine: Ucd18NfcEngine | None = None) -> None:
    """Rejeita fail-closed qualquer string fora de Unicode 18.0.0 NFC (nunca auto-normaliza)."""
    engine = nfc_engine if nfc_engine is not None else get_default_nfc_engine()
    if not engine.is_nfc(text):
        raise C14nRejectionError("REJECTED_NON_NFC_STRING", f"string fora de NFC em '{path}'")


class StrictAosJsonParser:
    """Parser JSON lexical estrito fail-closed para `AOS-JSON-C14N-1`."""

    def __init__(self, src: str, nfc_engine: Ucd18NfcEngine | None = None) -> None:
        self.src = src
        self.length = len(src)
        self.pos = 0
        self.nfc_engine = nfc_engine

    def skip_ws(self) -> None:
        while self.pos < self.length and self.src[self.pos] in " \t\r\n":
            self.pos += 1

    def parse(self, require_root_object: bool = True) -> Any:
        self.skip_ws()
        if self.pos >= self.length:
            raise C14nRejectionError("REJECTED_EMPTY_INPUT", "entrada JSON vazia")
        val = self._parse_value("$", 0)
        self.skip_ws()
        if self.pos < self.length:
            raise C14nRejectionError(
                "REJECTED_TRAILING_DATA", f"dados excedentes na posição {self.pos}"
            )
        if require_root_object and not isinstance(val, dict):
            raise C14nRejectionError("REJECTED_ROOT_MUST_BE_OBJECT", "raiz deve ser objeto JSON")
        return val

    def _parse_value(self, path: str, depth: int) -> Any:
        if depth > 64:
            raise C14nRejectionError("REJECTED_MAX_DEPTH_EXCEEDED", "profundidade > 64")
        self.skip_ws()
        if self.pos >= self.length:
            raise C14nRejectionError("REJECTED_JSON_SYNTAX", "fim inesperado da entrada")
        ch = self.src[self.pos]
        if ch == "{":
            return self._parse_object(path, depth + 1)
        if ch == "[":
            return self._parse_array(path, depth + 1)
        if ch == '"':
            return self._parse_string(path)
        if self.src.startswith("true", self.pos):
            self.pos += 4
            return True
        if self.src.startswith("false", self.pos):
            self.pos += 5
            return False
        if self.src.startswith("null", self.pos):
            self.pos += 4
            return None
        if self.src.startswith("NaN", self.pos) or self.src.startswith("Infinity", self.pos):
            raise C14nRejectionError("REJECTED_NON_FINITE_NUMBER", f"literal não finito em {path}")
        if ch == "-" or ("0" <= ch <= "9"):
            return self._parse_number(path)
        raise C14nRejectionError("REJECTED_JSON_SYNTAX", f"caractere inesperado '{ch}'")

    def _parse_object(self, path: str, depth: int) -> dict[str, Any]:
        self.pos += 1
        self.skip_ws()
        out: dict[str, Any] = {}
        if self.pos < self.length and self.src[self.pos] == "}":
            self.pos += 1
            return out
        while True:
            self.skip_ws()
            if self.pos >= self.length or self.src[self.pos] != '"':
                raise C14nRejectionError("REJECTED_JSON_SYNTAX", "esperada chave string")
            key = self._parse_string(path)
            if key in out:
                raise C14nRejectionError("REJECTED_DUPLICATE_KEY", f"chave duplicada '{key}'")
            self.skip_ws()
            if self.pos >= self.length or self.src[self.pos] != ":":
                raise C14nRejectionError("REJECTED_JSON_SYNTAX", "esperado ':'")
            self.pos += 1
            child_path = f"$.{key}" if path == "$" else f"{path}.{key}"
            out[key] = self._parse_value(child_path, depth)
            self.skip_ws()
            if self.pos >= self.length:
                raise C14nRejectionError("REJECTED_JSON_SYNTAX", "objeto não terminado")
            if self.src[self.pos] == ",":
                self.pos += 1
                continue
            if self.src[self.pos] == "}":
                self.pos += 1
                return out
            raise C14nRejectionError("REJECTED_JSON_SYNTAX", "esperado ',' ou '}'")

    def _parse_array(self, path: str, depth: int) -> list[Any]:
        self.pos += 1
        self.skip_ws()
        out: list[Any] = []
        if self.pos < self.length and self.src[self.pos] == "]":
            self.pos += 1
            return out
        idx = 0
        while True:
            out.append(self._parse_value(f"{path}[{idx}]", depth))
            idx += 1
            self.skip_ws()
            if self.pos >= self.length:
                raise C14nRejectionError("REJECTED_JSON_SYNTAX", "array não terminado")
            if self.src[self.pos] == ",":
                self.pos += 1
                continue
            if self.src[self.pos] == "]":
                self.pos += 1
                return out
            raise C14nRejectionError("REJECTED_JSON_SYNTAX", "esperado ',' ou ']'")

    def _parse_string(self, path: str) -> str:
        self.pos += 1
        chars: list[str] = []
        while self.pos < self.length:
            ch = self.src[self.pos]
            if ch == '"':
                self.pos += 1
                result = "".join(chars)
                check_nfc(result, path, self.nfc_engine)
                return result
            if ch == "\\":
                self.pos += 1
                if self.pos >= self.length:
                    raise C14nRejectionError("REJECTED_JSON_SYNTAX", "escape truncado")
                esc = self.src[self.pos]
                self.pos += 1
                simple = {
                    '"': '"',
                    "\\": "\\",
                    "/": "/",
                    "b": "\b",
                    "f": "\f",
                    "n": "\n",
                    "r": "\r",
                    "t": "\t",
                }
                if esc in simple:
                    chars.append(simple[esc])
                elif esc == "u":
                    unit = self._parse_hex4()
                    if 0xD800 <= unit <= 0xDBFF:
                        if not self.src.startswith("\\u", self.pos):
                            raise C14nRejectionError(
                                "REJECTED_LONE_SURROGATE", f"high surrogate isolado U+{unit:04X}"
                            )
                        self.pos += 2
                        low = self._parse_hex4()
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise C14nRejectionError(
                                "REJECTED_LONE_SURROGATE", f"low surrogate inválido U+{low:04X}"
                            )
                        scalar = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                        chars.append(chr(scalar))
                    elif 0xDC00 <= unit <= 0xDFFF:
                        raise C14nRejectionError(
                            "REJECTED_LONE_SURROGATE", f"low surrogate isolado U+{unit:04X}"
                        )
                    else:
                        chars.append(chr(unit))
                else:
                    raise C14nRejectionError("REJECTED_JSON_SYNTAX", f"escape inválido '\\{esc}'")
            elif ord(ch) <= 0x1F:
                raise C14nRejectionError("REJECTED_JSON_SYNTAX", "caractere de controle sem escape")
            else:
                chars.append(ch)
                self.pos += 1
        raise C14nRejectionError("REJECTED_JSON_SYNTAX", "string não terminada")

    def _parse_hex4(self) -> int:
        if self.pos + 4 > self.length:
            raise C14nRejectionError("REJECTED_JSON_SYNTAX", "escape \\uXXXX truncado")
        chunk = self.src[self.pos : self.pos + 4]
        try:
            val = int(chunk, 16)
        except ValueError as err:
            raise C14nRejectionError("REJECTED_JSON_SYNTAX", f"hex inválido '{chunk}'") from err
        self.pos += 4
        return val

    def _parse_number(self, path: str) -> int:
        start = self.pos
        if self.src.startswith("-NaN", start) or self.src.startswith("-Infinity", start):
            raise C14nRejectionError("REJECTED_NON_FINITE_NUMBER", f"literal não finito em {path}")
        while self.pos < self.length and self.src[self.pos] in "-+0123456789.eE":
            self.pos += 1
        token = self.src[start : self.pos]
        if token.startswith("-"):
            raise C14nRejectionError(
                "REJECTED_NEGATIVE_OR_NEG_ZERO", f"negativo/-0 proibido em {path}: {token}"
            )
        if "." in token or "e" in token or "E" in token:
            raise C14nRejectionError(
                "REJECTED_FLOAT_OR_EXPONENT", f"decimal/expoente proibido em {path}: {token}"
            )
        if len(token) > 1 and token.startswith("0"):
            raise C14nRejectionError(
                "REJECTED_LEADING_ZERO_NUMBER", f"zero à esquerda proibido em {path}: {token}"
            )
        if not token.isdigit():
            raise C14nRejectionError("REJECTED_JSON_SYNTAX", f"token numérico inválido '{token}'")
        val = int(token)
        if val > SAFE_UINT_MAX:
            raise C14nRejectionError(
                "REJECTED_INTEGER_OUT_OF_SAFE_RANGE", f"inteiro > 2^53-1 em {path}: {token}"
            )
        return val


def serialize_jcs_string(value: str) -> str:
    """Serializa uma string JSON conforme RFC 8785 §3.2.2.2."""
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x09:
            out.append("\\t")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0D:
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def serialize_jcs(value: Any) -> str:
    """Serializa recursivamente para RFC 8785 JCS no domínio permitido por `AOS-JSON-C14N-1`."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return serialize_jcs_string(value)
    if isinstance(value, list):
        return "[" + ",".join(serialize_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        sorted_keys = sorted(value.keys(), key=utf16_code_unit_key)
        parts = [f"{serialize_jcs_string(k)}:{serialize_jcs(value[k])}" for k in sorted_keys]
        return "{" + ",".join(parts) + "}"
    raise C14nRejectionError(
        "REJECTED_CANONICALIZATION_FAILURE", f"tipo não suportado: {type(value)}"
    )


def project_arrays(
    value: Any,
    segments: list[str],
    set_string_pointers: set[str],
    set_catalog_pointers: dict[str, str],
) -> Any:
    """Aplica projeção canônica de arrays (conjuntos vs. sequências) com rejeição de duplicatas."""
    if isinstance(value, dict):
        return {
            k: project_arrays(v, [*segments, k], set_string_pointers, set_catalog_pointers)
            for k, v in value.items()
        }
    if isinstance(value, list):
        projected = [
            project_arrays(item, [*segments, str(i)], set_string_pointers, set_catalog_pointers)
            for i, item in enumerate(value)
        ]
        pointer = "" if not segments else "/" + "/".join(segments)
        wildcard = (
            "" if not segments else "/" + "/".join("*" if s.isdigit() else s for s in segments)
        )
        if pointer in set_string_pointers or wildcard in set_string_pointers:
            seen: set[str] = set()
            for item in projected:
                if not isinstance(item, str):
                    raise C14nRejectionError(
                        "REJECTED_INVALID_SET_ELEMENT", f"elemento não string em {pointer}"
                    )
                if item in seen:
                    raise C14nRejectionError(
                        "REJECTED_DUPLICATE_SET_MEMBER", f"duplicata '{item}' em {pointer}"
                    )
                seen.add(item)
            projected.sort(key=utf16_code_unit_key)
        elif pointer in set_catalog_pointers or wildcard in set_catalog_pointers:
            key_field = set_catalog_pointers.get(pointer) or set_catalog_pointers[wildcard]
            seen_keys: set[str] = set()
            for item in projected:
                if not isinstance(item, dict) or not isinstance(item.get(key_field), str):
                    raise C14nRejectionError(
                        "REJECTED_INVALID_SET_ELEMENT",
                        f"elemento de catálogo inválido em {pointer} (chave '{key_field}')",
                    )
                kval = item[key_field]
                if kval in seen_keys:
                    raise C14nRejectionError(
                        "REJECTED_DUPLICATE_SET_MEMBER", f"chave duplicada '{kval}' em {pointer}"
                    )
                seen_keys.add(kval)
            projected.sort(key=lambda item: utf16_code_unit_key(item[key_field]))
        return projected
    return value


def canonicalize_aos_json_c14n_1(
    raw_bytes: bytes,
    *,
    require_root_object: bool = True,
    reject_envelope_fields: bool = True,
    set_string_pointers: set[str] | None = None,
    set_catalog_pointers: dict[str, str] | None = None,
    nfc_engine: Ucd18NfcEngine | None = None,
) -> tuple[bytes, str]:
    """Executa o pipeline completo `AOS-JSON-C14N-1` em Python independente."""
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as err:
        raise C14nRejectionError("REJECTED_INVALID_UTF8", str(err)) from err
    if text.startswith("\ufeff"):
        raise C14nRejectionError("REJECTED_UTF8_BOM", "BOM UTF-8 proibido")
    parsed = StrictAosJsonParser(text, nfc_engine=nfc_engine).parse(
        require_root_object=require_root_object
    )
    if reject_envelope_fields and isinstance(parsed, dict):
        for field in FORBIDDEN_ENVELOPE_FIELDS:
            if field in parsed:
                raise C14nRejectionError(
                    "REJECTED_ENVELOPE_FIELD_IN_PAYLOAD", f"campo '{field}' proibido no payload"
                )
    projected = project_arrays(
        parsed,
        [],
        set_string_pointers or set(),
        set_catalog_pointers or {},
    )
    canon_bytes = serialize_jcs(projected).encode("utf-8")
    digest_hex = hashlib.sha256(canon_bytes).hexdigest()
    return canon_bytes, digest_hex


def build_signature_preimage(
    domain: bytes, profile: str, contract_version: bytes, payload_digest: bytes
) -> bytes:
    """Constrói o preimage binário normativo de assinatura sob `AOS-JSON-C14N-1`."""
    if profile not in ALLOWED_PROFILES:
        raise C14nRejectionError(
            "REJECTED_UNKNOWN_SIGNATURE_PROFILE", f"perfil desconhecido '{profile}'"
        )
    if len(payload_digest) != 32:
        raise C14nRejectionError("REJECTED_INVALID_PREIMAGE_FIELD", "digest deve ter 32 bytes")
    profile_bytes = profile.encode("ascii")
    return (
        PREIMAGE_MAGIC
        + len(domain).to_bytes(2, "big")
        + domain
        + len(profile_bytes).to_bytes(2, "big")
        + profile_bytes
        + len(contract_version).to_bytes(2, "big")
        + contract_version
        + payload_digest
    )


def require_equal(label: str, actual: Any, expected: Any) -> None:
    """Compara dois valores de forma fail-closed (sem uso de `assert`)."""
    if actual != expected:
        raise RuntimeError(f"FALHA_PARIDADE [{label}]: esperado={expected!r}, obtido={actual!r}")


def verify_profile_epistemic_and_blockers_consistency(profile: dict[str, Any]) -> None:
    """Falha fechado se `blockers_status`, `unicode_policy` (18.0.0) e `epistemic_state` divergirem."""
    require_equal("profile.unicode_version", profile.get("unicode_version"), PINNED_UNICODE_VERSION)
    require_equal("profile.adr_absent", "adr" in profile, False)
    unicode_policy = profile.get("unicode_policy", {})
    require_equal(
        "unicode_policy.pinned_version",
        unicode_policy.get("pinned_version"),
        PINNED_UNICODE_VERSION,
    )
    require_equal(
        "unicode_policy.rust_library.embedded_unicode_version",
        unicode_policy.get("rust_library", {}).get("embedded_unicode_version"),
        PINNED_UNICODE_VERSION,
    )
    py_lib = unicode_policy.get("python_library", {})
    require_equal(
        "unicode_policy.python_library.embedded_unicode_version",
        py_lib.get("embedded_unicode_version"),
        PINNED_UNICODE_VERSION,
    )
    require_equal(
        "unicode_policy.python_library.ucd_nfc_table_sha256",
        py_lib.get("ucd_nfc_table_sha256"),
        UCD_18_TABLE_SHA256,
    )

    blockers = profile.get("blockers_status", {})
    for idx in range(1, 13):
        bid = f"C14N-B{idx:02d}"
        require_equal(f"{bid}.status", blockers.get(bid, {}).get("status"), "CLOSED_VERIFIED")

    b12_status = blockers.get("C14N-B12", {}).get("status")
    epistemic = profile.get("epistemic_state", {})
    fixture_generation = epistemic.get("fixture_generation")
    implementation_state = epistemic.get("implementation")
    freeze_state = epistemic.get("freeze")
    report_rel = epistemic.get("homologation_report_path")

    if (
        not isinstance(b12_status, str)
        or not isinstance(fixture_generation, str)
        or not isinstance(implementation_state, str)
        or not isinstance(freeze_state, str)
    ):
        raise RuntimeError(
            "FALHA_CONSISTENCIA: blockers_status.C14N-B12.status e epistemic_state.{fixture_generation,implementation,freeze} obrigatórios"
        )
    if "UNLOCKED" in b12_status or "AUTHORIZED" in b12_status:
        raise RuntimeError(
            f"FALHA_CONSISTENCIA [C14N-B12]: status={b12_status!r} não pode declarar UNLOCKED/AUTHORIZED"
        )
    require_equal("C14N-B12.status", b12_status, "CLOSED_VERIFIED")
    require_equal("epistemic_state.fixture_generation", fixture_generation, "NOT_AUTHORIZED")
    require_equal("epistemic_state.implementation", implementation_state, "NOT_AUTHORIZED")
    require_equal("epistemic_state.freeze", freeze_state, "NOT_AUTHORIZED")
    require_equal(
        "epistemic_state.homologation_report_path",
        report_rel,
        "docs/contracts/AOS-UCF-S0-S9-HOMOLOGATION-REPORT-v0.1.json",
    )

    # Reconciliação aditiva com AOS-PQC-TRANSITION-POLICY-v0.1 e tabela standard_identifiers (oid/iana/cyclonedx)
    sig_profiles = profile.get("signature_profiles", {})
    pqc_ref = sig_profiles.get("pqc_transition_policy_ref", {})
    require_equal(
        "signature_profiles.pqc_transition_policy_ref.contract_id",
        pqc_ref.get("contract_id"),
        PQC_POLICY_ID,
    )
    require_equal(
        "signature_profiles.pqc_transition_policy_ref.schema_ref",
        pqc_ref.get("schema_ref"),
        PQC_POLICY_SCHEMA_REF,
    )
    require_equal(
        "signature_profiles.pqc_transition_policy_ref.cutoff_date",
        pqc_ref.get("cutoff_date"),
        PQC_CUTOFF_DATE,
    )
    require_equal(
        "signature_profiles.pqc_transition_policy_ref.rejection_code_post_2028",
        pqc_ref.get("rejection_code_post_2028"),
        "ED25519_SIGN_DISALLOWED_POST_2028",
    )

    std_ids = sig_profiles.get("standard_identifiers")
    if not isinstance(std_ids, dict):
        raise RuntimeError(
            "FALHA_PQC_STANDARD_IDS: signature_profiles.standard_identifiers obrigatório ausente"
        )
    for prof in ALLOWED_PROFILES:
        entry = std_ids.get(prof)
        if not isinstance(entry, dict):
            raise RuntimeError(
                f"FALHA_PQC_STANDARD_IDS: perfil '{prof}' ausente em standard_identifiers"
            )
        for key in REQUIRED_STANDARD_ID_KEYS:
            val = entry.get(key)
            if not isinstance(val, str) or not val.strip():
                raise RuntimeError(
                    f"FALHA_PQC_STANDARD_IDS: campo obrigatório '{key}' ausente ou vazio em standard_identifiers.{prof}"
                )
            require_equal(
                f"signature_profiles.standard_identifiers.{prof}.{key}",
                val,
                EXPECTED_STANDARD_IDENTIFIERS[prof][key],
            )


def verify_homologation_report_and_baseline(
    repo_root: Path,
    profile: dict[str, Any],
    nfc_engine: Ucd18NfcEngine,
    baseline_override: dict[str, Any] | None = None,
    report_bytes_override: bytes | None = None,
) -> dict[str, Any]:
    """Valida reconciliação com `AOS-UCF-BASELINE-STATUS.json` e o relatório S0–S9 sob `AOS-JSON-C14N-1`."""
    if baseline_override is None:
        baseline_path = repo_root / "docs/contracts/AOS-UCF-BASELINE-STATUS.json"
        if not baseline_path.is_file():
            raise RuntimeError(f"FALHA_FAIL_CLOSED: baseline ausente em '{baseline_path}'")
        baseline = _loads_strict_json(
            baseline_path.read_text(encoding="utf-8"), label=str(baseline_path)
        )
    else:
        baseline = baseline_override

    for idx in range(1, 13):
        bid = f"C14N-B{idx:02d}"
        require_equal(
            f"baseline.c14n_blockers.{bid}",
            baseline.get("c14n_blockers", {}).get(bid),
            "CLOSED_VERIFIED",
        )
        require_equal(
            f"reconciliation.{bid}",
            baseline.get("c14n_blockers", {}).get(bid),
            profile.get("blockers_status", {}).get(bid, {}).get("status"),
        )

    for stage_idx in range(10):
        stage = f"S{stage_idx}"
        require_equal(
            f"baseline.validation_stages.{stage}.status",
            baseline.get("validation_stages", {}).get(stage, {}).get("status"),
            "CLOSED_VERIFIED_CI",
        )

    closure = baseline.get("closure", {})
    require_equal(
        "baseline.closure.s0_s9_cross_implementation_closed",
        closure.get("s0_s9_cross_implementation_closed"),
        True,
    )
    require_equal(
        "baseline.closure.c14n_b01_b12_closed",
        closure.get("c14n_b01_b12_closed"),
        True,
    )
    report_rel = closure.get("homologation_report_path")
    if not isinstance(report_rel, str) or not report_rel:
        raise RuntimeError("FALHA_FAIL_CLOSED: closure.homologation_report_path obrigatório")
    rel_path = Path(report_rel)
    if rel_path.is_absolute() or ".." in rel_path.parts:
        raise RuntimeError(f"FALHA_FAIL_CLOSED: homologation_report_path inseguro: '{report_rel}'")

    gates = baseline.get("gates", {})
    require_equal(
        "baseline.gates.fixture_generation",
        gates.get("fixture_generation"),
        "FIXTURE_GENERATION_NOT_AUTHORIZED",
    )
    require_equal(
        "baseline.gates.implementation",
        gates.get("implementation"),
        "IMPLEMENTATION_NOT_AUTHORIZED",
    )
    require_equal("baseline.gates.freeze", gates.get("freeze"), "FREEZE_NOT_AUTHORIZED")
    flags = baseline.get("epistemic_flags", [])
    for required_flag in (
        "FIXTURE_GENERATION_NOT_AUTHORIZED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        "FREEZE_NOT_AUTHORIZED",
    ):
        if required_flag not in flags:
            raise RuntimeError(
                f"FALHA_EPISTEMICA: flag obrigatório '{required_flag}' ausente em baseline.epistemic_flags"
            )

    if report_bytes_override is None:
        report_path = repo_root / rel_path
        if not report_path.is_file():
            raise RuntimeError(
                f"FALHA_FAIL_CLOSED: homologation_report_path inexistente em '{report_path}'"
            )
        report_bytes = report_path.read_bytes()
    else:
        report_bytes = report_bytes_override

    # Validação estrita do relatório sob AOS-JSON-C14N-1 (UTF-8 sem BOM, Unicode 18.0.0 NFC, inteiros seguros, sem campos de envelope).
    canonicalize_aos_json_c14n_1(report_bytes, nfc_engine=nfc_engine)
    report = _loads_strict_json(report_bytes.decode("utf-8"), label=report_rel)

    ci_ev = report.get("ci_evidence", {})
    require_equal("report.ci_evidence.commit_sha_short", ci_ev.get("commit_sha_short"), "14ac3fa")
    require_equal("report.ci_evidence.workflow", ci_ev.get("workflow"), "contracts-guard.yml")
    require_equal("report.ci_evidence.run_id", ci_ev.get("run_id"), 52943184184)
    require_equal(
        "report.cross_implementation_parity.canonical_sha256",
        report.get("cross_implementation_parity", {}).get("canonical_sha256"),
        "33ab432a7b8c19f786e01fd186553a9742b124412c87bfe4e87fc1a000c91644",
    )
    for stage_idx in range(10):
        stage = f"S{stage_idx}"
        require_equal(
            f"report.validation_stages.{stage}.status",
            report.get("validation_stages", {}).get(stage, {}).get("status"),
            "CLOSED_VERIFIED_CI",
        )
    require_equal(
        "report.c14n_blockers_closure.open_count",
        report.get("c14n_blockers_closure", {}).get("open_count"),
        0,
    )
    for idx in range(1, 13):
        bid = f"C14N-B{idx:02d}"
        require_equal(
            f"report.c14n_blockers_closure.statuses.{bid}",
            report.get("c14n_blockers_closure", {}).get("statuses", {}).get(bid),
            "CLOSED_VERIFIED",
        )
    sep = report.get("epistemic_separation", {})
    require_equal(
        "report.epistemic_separation.c14n_b12_status", sep.get("c14n_b12_status"), "CLOSED_VERIFIED"
    )
    require_equal(
        "report.epistemic_separation.implementation_gate",
        sep.get("implementation_gate"),
        "IMPLEMENTATION_NOT_AUTHORIZED",
    )
    require_equal(
        "report.epistemic_separation.freeze_gate",
        sep.get("freeze_gate"),
        "FREEZE_NOT_AUTHORIZED",
    )
    report_gates = report.get("gates", {})
    require_equal(
        "report.gates.fixture_generation",
        report_gates.get("fixture_generation"),
        "FIXTURE_GENERATION_NOT_AUTHORIZED",
    )
    require_equal(
        "report.gates.implementation",
        report_gates.get("implementation"),
        "IMPLEMENTATION_NOT_AUTHORIZED",
    )
    require_equal("report.gates.freeze", report_gates.get("freeze"), "FREEZE_NOT_AUTHORIZED")
    report_flags = report.get("epistemic_flags", [])
    for required_flag in (
        "FIXTURE_GENERATION_NOT_AUTHORIZED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        "FREEZE_NOT_AUTHORIZED",
    ):
        if required_flag not in report_flags:
            raise RuntimeError(
                f"FALHA_EPISTEMICA: flag obrigatório '{required_flag}' ausente em report.epistemic_flags"
            )
    return baseline


_STRICT_JSON_F01_ERROR_CODES: dict[str, str] = {
    CODE_JSON_DUPLICATE_KEY: "REJECTED_DUPLICATE_KEY",
    CODE_JSON_NFC_KEY_COLLISION: "REJECTED_NFC_KEY_COLLISION",
    CODE_JSON_NON_FINITE: "REJECTED_NON_FINITE_NUMBER",
    CODE_JSON_UTF8_SURROGATE: "REJECTED_UTF8_SURROGATE",
    CODE_JSON_INVALID: "REJECTED_JSON_INVALID",
}


def _loads_strict_json(raw: str, *, label: str) -> Any:
    """Carrega JSON estrito conforme a semântica fechada AACA/F0.1 via helper SSOT."""
    try:
        return loads_strict_json_f01(raw)
    except StrictJsonF01Error as exc:
        code = _STRICT_JSON_F01_ERROR_CODES.get(exc.code, exc.code)
        raise C14nRejectionError(code, f"{exc.message} em {label}") from exc


def verify_all(repo_root: Path) -> None:
    """Executa a suíte completa de verificação independente e paridade diferencial."""
    profile_path = repo_root / "docs/contracts/AOS-JSON-C14N-1-PROFILE.json"
    registry_path = repo_root / "docs/contracts/AOS-UCF-EXTENSION-REGISTRY.json"

    profile = _loads_strict_json(profile_path.read_text(encoding="utf-8"), label=str(profile_path))
    registry = _loads_strict_json(
        registry_path.read_text(encoding="utf-8"), label=str(registry_path)
    )

    # 0. Paridade estrita Unicode 18.0.0 (sem emenda ADR 15.0.0) e consistência epistêmica C14N-B12
    verify_profile_epistemic_and_blockers_consistency(profile)

    # Autoverificação negativa fail-closed (sem `assert`) contra regressões de contradição
    for neg_label, mutator in (
        (
            "C14N-B12-unlocked-with-not-authorized",
            lambda p: p["blockers_status"]["C14N-B12"].__setitem__(
                "status", "UNLOCKED_FIXTURE_GENERATION_AUTHORIZED"
            ),
        ),
        (
            "profile-implementation-authorized",
            lambda p: p["epistemic_state"].__setitem__("implementation", "AUTHORIZED"),
        ),
        (
            "profile-freeze-authorized",
            lambda p: p["epistemic_state"].__setitem__("freeze", "FREEZE_AUTHORIZED"),
        ),
        (
            "legacy-adr-15-reintroduced",
            lambda p: p.__setitem__("adr", {"adr_id": "ADR-AOS-C14N-001"}),
        ),
        (
            "unicode-python-drift-15",
            lambda p: p["unicode_policy"]["python_library"].__setitem__(
                "embedded_unicode_version", "15.0.0"
            ),
        ),
        (
            "pqc-cutoff-date-drift",
            lambda p: p["signature_profiles"]["pqc_transition_policy_ref"].__setitem__(
                "cutoff_date", "2030-01-01"
            ),
        ),
        (
            "pqc-missing-oid-ed25519",
            lambda p: p["signature_profiles"]["standard_identifiers"]["ED25519"].pop("oid", None),
        ),
        (
            "pqc-missing-iana-mldsa65",
            lambda p: p["signature_profiles"]["standard_identifiers"]["ML_DSA_65"].pop(
                "iana", None
            ),
        ),
        (
            "pqc-missing-cyclonedx-hybrid",
            lambda p: p["signature_profiles"]["standard_identifiers"][
                "HYBRID_ED25519_ML_DSA_65"
            ].pop("cyclonedx", None),
        ),
    ):
        mutated = copy.deepcopy(profile)
        mutator(mutated)
        try:
            verify_profile_epistemic_and_blockers_consistency(mutated)
        except RuntimeError:
            pass
        else:
            raise RuntimeError(
                f"FALHA_FAIL_CLOSED [{neg_label}]: contradição no perfil foi aceita indevidamente"
            )

    unicode_policy = profile["unicode_policy"]
    py_lib = unicode_policy["python_library"]
    nfc_engine = Ucd18NfcEngine.load_verified(
        repo_root / py_lib["ucd_nfc_table_path"],
        expected_sha256=py_lib["ucd_nfc_table_sha256"],
    )
    scalar_count, scalar_sha256 = nfc_engine.compute_scalar_table_digest()
    require_equal(
        "nfc_tables_digest.non_nfc_scalar_count",
        scalar_count,
        unicode_policy["nfc_tables_digest"]["non_nfc_scalar_count"],
    )
    require_equal(
        "nfc_tables_digest.sha256",
        scalar_sha256,
        unicode_policy["nfc_tables_digest"]["sha256"],
    )
    require_equal("nfc_tables_digest.pinned_count", scalar_count, NFC_SCALAR_NON_NFC_COUNT)
    require_equal("nfc_tables_digest.pinned_sha256", scalar_sha256, NFC_SCALAR_TABLE_SHA256)

    # 1. Vetores C14N-V01..C14N-V08 + sonda positiva Unicode 18.0.0 (U+05C8 CCC=10, U+05C9 CCC=21)
    vectors = profile["reference_vectors"]
    for vid in (
        "C14N-V01",
        "C14N-V02",
        "C14N-V03",
        "C14N-V04",
        "C14N-V05",
        "C14N-V06",
        "C14N-V07",
        "C14N-V08",
    ):
        entry = vectors[vid]
        set_str = {entry["set_pointer"]} if "set_pointer" in entry else set()
        set_cat = (
            {entry["catalog_pointer"]: entry["catalog_sort_key"]}
            if "catalog_pointer" in entry
            else {}
        )
        require_obj = vid != "C14N-V08"
        canon_bytes, sha = canonicalize_aos_json_c14n_1(
            entry["input_json"].encode("utf-8"),
            require_root_object=require_obj,
            set_string_pointers=set_str,
            set_catalog_pointers=set_cat,
            nfc_engine=nfc_engine,
        )
        require_equal(f"{vid}.utf8", canon_bytes.decode("utf-8"), entry["canonical_utf8"])
        require_equal(f"{vid}.sha256", sha, entry["sha256"])

    u18_valid_raw = '{"s":"\u05c8\u05c9"}'.encode()
    u18_valid_canon, _ = canonicalize_aos_json_c14n_1(u18_valid_raw, nfc_engine=nfc_engine)
    require_equal("C14N-B01-u18-ccc-valid", u18_valid_canon, u18_valid_raw)

    # 2. Rejeição fail-closed de entradas não-NFC (incl. UCD 18.0.0), duplicatas, floats, -0, inteiros > 2^53-1
    negative_cases = [
        ("C14N-V04-non-nfc", '{"s":"e\u0301"}'.encode(), "REJECTED_NON_NFC_STRING"),
        ("C14N-V04-angstrom", '{"s":"\u212b"}'.encode(), "REJECTED_NON_NFC_STRING"),
        ("C14N-B01-u18-ccc-order", '{"s":"\u05c9\u05c8"}'.encode(), "REJECTED_NON_NFC_STRING"),
        (
            "C14N-T03-dup-escape",
            rb'{"adapter_id":"A","\u0061dapter_id":"B"}',
            "REJECTED_DUPLICATE_KEY",
        ),
        ("C14N-T05-utf8", b"{\xff}", "REJECTED_INVALID_UTF8"),
        ("C14N-T05-bom", "\ufeff{}".encode(), "REJECTED_UTF8_BOM"),
        ("C14N-T06-surrogate", rb'{"s":"\uD800"}', "REJECTED_LONE_SURROGATE"),
        ("C14N-T07-unsafe-int", rb'{"n":9007199254740992}', "REJECTED_INTEGER_OUT_OF_SAFE_RANGE"),
        ("C14N-T08-float", rb'{"n":1.0}', "REJECTED_FLOAT_OR_EXPONENT"),
        ("C14N-T09-exp", rb'{"n":1e3}', "REJECTED_FLOAT_OR_EXPONENT"),
        ("C14N-T10-neg0", rb'{"n":-0}', "REJECTED_NEGATIVE_OR_NEG_ZERO"),
        (
            "C14N-T21-envelope",
            rb'{"integrity":{"signature":"x"}}',
            "REJECTED_ENVELOPE_FIELD_IN_PAYLOAD",
        ),
    ]
    for case_id, payload, expected_code in negative_cases:
        try:
            canonicalize_aos_json_c14n_1(payload, nfc_engine=nfc_engine)
        except C14nRejectionError as err:
            require_equal(f"{case_id}.code", err.code, expected_code)
        else:
            raise RuntimeError(f"FALHA_FAIL_CLOSED [{case_id}]: entrada inválida foi aceita")

    # 3. Preimage de 103 bytes + vetores criptográficos ED25519 / ML_DSA_65 / HYBRID
    v01_digest = bytes.fromhex(vectors["C14N-V01"]["sha256"])
    preimage_103 = build_signature_preimage(
        MANIFEST_DOMAIN, "ED25519", CONTRACT_VERSION, v01_digest
    )
    require_equal("preimage_103.len", len(preimage_103), 103)
    require_equal(
        "preimage_103.hex",
        preimage_103.hex(),
        profile["preimage_103b_reference_vector"]["preimage_hex"],
    )
    require_equal(
        "preimage_103.sha256",
        hashlib.sha256(preimage_103).hexdigest(),
        REF_PREIMAGE_103B_SHA256,
    )

    crypto_vecs = profile["cryptographic_vectors"]
    # ED25519 (verificação independente de assinatura RFC 8032 via cryptography)
    ed_vec = crypto_vecs["ED25519"]
    ed_sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(ed_vec["ed25519_seed_hex"]))
    ed_pk = ed_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ed_sig = ed_sk.sign(preimage_103)
    require_equal("ED25519.pk", ed_pk.hex(), ed_vec["ed25519_public_key_hex"])
    require_equal("ED25519.sig", ed_sig.hex(), ed_vec["ed25519_signature_hex"])
    Ed25519PublicKey.from_public_bytes(ed_pk).verify(ed_sig, preimage_103)

    # ML_DSA_65 (paridade de framing 105B e metadados de tamanho FIPS 204)
    mldsa_vec = crypto_vecs["ML_DSA_65"]
    preimage_105 = build_signature_preimage(
        MANIFEST_DOMAIN, "ML_DSA_65", CONTRACT_VERSION, v01_digest
    )
    require_equal("ML_DSA_65.len", len(preimage_105), 105)
    require_equal("ML_DSA_65.hex", preimage_105.hex(), mldsa_vec["preimage_hex"])
    require_equal(
        "ML_DSA_65.sha256", hashlib.sha256(preimage_105).hexdigest(), mldsa_vec["preimage_sha256"]
    )
    require_equal("ML_DSA_65.pk_len", mldsa_vec["ml_dsa_65_public_key_bytes"], 1952)
    require_equal("ML_DSA_65.sig_len", mldsa_vec["ml_dsa_65_signature_bytes"], 3309)

    # HYBRID_ED25519_ML_DSA_65 (framing 120B + assinatura Ed25519 independente)
    hyb_vec = crypto_vecs["HYBRID_ED25519_ML_DSA_65"]
    preimage_120 = build_signature_preimage(
        MANIFEST_DOMAIN, "HYBRID_ED25519_ML_DSA_65", CONTRACT_VERSION, v01_digest
    )
    require_equal("HYBRID.len", len(preimage_120), 120)
    require_equal("HYBRID.hex", preimage_120.hex(), hyb_vec["preimage_hex"])
    require_equal(
        "HYBRID.sha256", hashlib.sha256(preimage_120).hexdigest(), hyb_vec["preimage_sha256"]
    )
    hyb_ed_sig = ed_sk.sign(preimage_120)
    require_equal("HYBRID.ed25519_sig", hyb_ed_sig.hex(), hyb_vec["ed25519_signature_hex"])
    Ed25519PublicKey.from_public_bytes(ed_pk).verify(hyb_ed_sig, preimage_120)

    # 4. Extension Registry: valida namespace reverso e schema_digest JCS exato
    for ns, ns_entry in registry["extensions"].items():
        if not NAMESPACE_RE.fullmatch(ns):
            raise RuntimeError(f"Namespace inválido no Extension Registry: '{ns}'")
        for ver, ver_entry in ns_entry["versions"].items():
            declared = ver_entry["schema_digest"]
            if not SHA256_HEX_RE.fullmatch(declared):
                raise RuntimeError(f"schema_digest inválido em {ns}@{ver}: '{declared}'")
            schema_jcs = serialize_jcs(ver_entry["schema"]).encode("utf-8")
            computed = hashlib.sha256(schema_jcs).hexdigest()
            require_equal(f"registry.{ns}@{ver}.schema_digest", computed, declared)

    # 5. Reconciliação com AOS-UCF-BASELINE-STATUS.json e validação AOS-JSON-C14N-1 do relatório S0–S9
    baseline = verify_homologation_report_and_baseline(repo_root, profile, nfc_engine)
    for neg_label, mutator in (
        (
            "baseline-missing-homologation-report",
            lambda b: b["closure"].__setitem__(
                "homologation_report_path", "docs/contracts/MISSING-REPORT.json"
            ),
        ),
        (
            "baseline-implementation-authorized",
            lambda b: b["gates"].__setitem__("implementation", "IMPLEMENTATION_AUTHORIZED"),
        ),
        (
            "baseline-freeze-authorized",
            lambda b: b["gates"].__setitem__("freeze", "FREEZE_AUTHORIZED"),
        ),
        (
            "baseline-removed-implementation-flag",
            lambda b: b["epistemic_flags"].remove("IMPLEMENTATION_NOT_AUTHORIZED"),
        ),
        (
            "baseline-removed-freeze-flag",
            lambda b: b["epistemic_flags"].remove("FREEZE_NOT_AUTHORIZED"),
        ),
    ):
        mutated_baseline = copy.deepcopy(baseline)
        mutator(mutated_baseline)
        try:
            verify_homologation_report_and_baseline(
                repo_root, profile, nfc_engine, baseline_override=mutated_baseline
            )
        except (RuntimeError, C14nRejectionError):
            pass
        else:
            raise RuntimeError(
                f"FALHA_FAIL_CLOSED [{neg_label}]: mutação proibida no baseline foi aceita indevidamente"
            )

    # Autoverificação negativa fail-closed sobre o relatório sob AOS-JSON-C14N-1
    report_bytes = (repo_root / baseline["closure"]["homologation_report_path"]).read_bytes()
    for neg_label, mutated_bytes in (
        (
            "report-invalid-float-c14n",
            b'{"invalid_float":1.5,' + report_bytes.lstrip()[1:],
        ),
        (
            "report-non-nfc-c14n",
            '{"non_nfc":"e\u0301",'.encode() + report_bytes.lstrip()[1:],
        ),
        (
            "report-removed-freeze-gate",
            report_bytes.replace(b'"FREEZE_NOT_AUTHORIZED"', b'"FREEZE_AUTHORIZED"'),
        ),
        (
            "report-removed-implementation-gate",
            report_bytes.replace(
                b'"IMPLEMENTATION_NOT_AUTHORIZED"', b'"IMPLEMENTATION_AUTHORIZED"'
            ),
        ),
    ):
        try:
            verify_homologation_report_and_baseline(
                repo_root, profile, nfc_engine, report_bytes_override=mutated_bytes
            )
        except (RuntimeError, C14nRejectionError):
            pass
        else:
            raise RuntimeError(
                f"FALHA_FAIL_CLOSED [{neg_label}]: relatório inválido foi aceito indevidamente"
            )

    print(
        "OK: verificação independente Python AOS-JSON-C14N-1 concluída "
        "(Unicode 18.0.0 UCD NFC SHA-256 verificado, C14N-V01..V08, 12 testes negativos, "
        "preimages 103B/105B/120B, ED25519 RFC 8032, metadados ML-DSA-65/Híbrido, "
        "Extension Registry, relatório de homologação S0–S9 sob AOS-JSON-C14N-1 e travas epistêmicas C14N-B12)."
    )


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    try:
        verify_all(repo_root)
    except Exception as exc:
        print(f"ERRO_FAIL_CLOSED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
