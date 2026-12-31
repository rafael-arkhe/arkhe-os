#!/usr/bin/env python3
"""Suíte consumidora e verificador independente fail-closed para ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1.

Valida o contrato normativo `docs/contracts/ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1.json`
e todos os 32 vetores `CAN-T001..CAN-T032` em Python puro (stdlib + tabela UCD 18.0.0 NFC
verificada por SHA-256 + RFC 8032 PureEdDSA Ed25519 em stdlib, com validação cruzada opcional
via `cryptography` quando presente no ambiente, como no job `aos-json-c14n-ucf-guard`).

Nota de segurança: nenhuma instrução `assert` é utilizada neste módulo, garantindo
execução estritamente fail-closed tanto via `pytest` (`contracts-guard`) quanto via
`python3 -O tests/test_arkhe_hardware_canonicalization_contract.py` (`aos-json-c14n-ucf-guard`).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1.json")
PARENT_PROFILE_REL_PATH = Path("docs/contracts/AOS-JSON-C14N-1-PROFILE.json")
UCD_18_TABLE_REL_PATH = Path("docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json")
UCD_18_TABLE_SHA256 = "110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9"

SAFE_UINT_MAX = 9_007_199_254_740_991
PPM_MAX = 1_000_000
PPB_MAX = 1_000_000_000
BPS_MAX = 10_000
MAX_DECIMAL_FRAC_DIGITS = 12
MAX_SIGNED_SCALE_POWER10 = 12
MAX_LENGTH_PREFIX_BYTES = 65_535
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
CANONICAL_DECIMAL_RE = re.compile(r"^(0|[1-9][0-9]*)(\.[0-9]*[1-9])?$")
DOMAIN_ASCII_RE = re.compile(r"^ARKHE:HARDWARE:[A-Z0-9_]+:V1$")

HANGUL_S_BASE = 0xAC00
HANGUL_L_BASE = 0x1100
HANGUL_V_BASE = 0x1161
HANGUL_T_BASE = 0x11A7
HANGUL_L_COUNT = 19
HANGUL_V_COUNT = 21
HANGUL_T_COUNT = 28
HANGUL_N_COUNT = HANGUL_V_COUNT * HANGUL_T_COUNT
HANGUL_S_COUNT = HANGUL_L_COUNT * HANGUL_N_COUNT

EXPECTED_DOMAIN_KEYS = (
    "ARTIFACT",
    "BENCH_RECORD",
    "HSE_CLEARANCE",
    "HBOM_MANIFEST",
    "CALIBRATION_CERT",
    "HOMOLOGATION_DOSSIER",
)
EXPECTED_DOMAINS_BY_KEY = {
    "ARTIFACT": "ARKHE:HARDWARE:ARTIFACT:V1",
    "BENCH_RECORD": "ARKHE:HARDWARE:BENCH_RECORD:V1",
    "HSE_CLEARANCE": "ARKHE:HARDWARE:HSE_CLEARANCE:V1",
    "HBOM_MANIFEST": "ARKHE:HARDWARE:HBOM_MANIFEST:V1",
    "CALIBRATION_CERT": "ARKHE:HARDWARE:CALIBRATION_CERT:V1",
    "HOMOLOGATION_DOSSIER": "ARKHE:HARDWARE:HOMOLOGATION_DOSSIER:V1",
}
ALLOWED_DOMAINS = frozenset(EXPECTED_DOMAINS_BY_KEY.values())
FORBIDDEN_ENVELOPE_FIELDS = (
    "artifact_digest",
    "hardware_digest",
    "signature",
    "signature_envelope",
    "hardware_signature_envelope",
    "integrity",
    "homologation_state",
)
SIG_MAGIC_NULL_TERMINATED = b"ARKHE:HARDWARE:SIG:V1\x00"
EXPECTED_VECTOR_IDS = tuple(f"CAN-T{i:03d}" for i in range(1, 33))

# Parâmetros RFC 8032 Ed25519 (Python puro, zero dependências externas)
_ED25519_P = 2**255 - 19
_ED25519_L = 2**252 + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


class HardwareC14nRejectionError(ValueError):
    """Erro fail-closed explícito com código normativo de rejeição."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def require(cond: bool, msg: str) -> None:
    """Invariante fail-closed imune a `python3 -O`."""
    if not cond:
        raise RuntimeError(f"FAIL_CLOSED: {msg}")


class Ucd18NfcChecker:
    """Verificador UAX #15 NFC em Python puro sobre a tabela UCD 18.0.0 verificada por SHA-256."""

    def __init__(
        self,
        ccc: dict[int, int],
        decomp: dict[int, tuple[int, ...]],
        comp: dict[tuple[int, int], int],
    ) -> None:
        self.ccc = ccc
        self.decomp = decomp
        self.comp = comp

    @classmethod
    def load_verified(cls, repo_root: Path = REPO_ROOT) -> Ucd18NfcChecker:
        table_path = repo_root / UCD_18_TABLE_REL_PATH
        require(table_path.is_file(), f"tabela UCD 18.0.0 ausente em '{table_path}'")
        raw = table_path.read_bytes()
        actual_sha256 = hashlib.sha256(raw).hexdigest()
        require(
            actual_sha256 == UCD_18_TABLE_SHA256,
            f"digest UCD 18.0.0 divergente: esperado={UCD_18_TABLE_SHA256}, obtido={actual_sha256}",
        )
        doc = json.loads(raw.decode("utf-8"))
        require(
            doc.get("unicode_version") == "18.0.0",
            f"versão UCD inesperada: {doc.get('unicode_version')!r}",
        )
        ccc = {int(k, 16): int(v) for k, v in doc["ccc"].items()}
        decomp = {int(k, 16): tuple(int(c, 16) for c in v) for k, v in doc["decomp"].items()}
        comp: dict[tuple[int, int], int] = {}
        for pair_key, composed_hex in doc["comp"].items():
            left_hex, right_hex = pair_key.split("+", 1)
            comp[(int(left_hex, 16), int(right_hex, 16))] = int(composed_hex, 16)
        return cls(ccc=ccc, decomp=decomp, comp=comp)

    def normalize_nfc(self, text: str) -> str:
        if text.isascii():
            return text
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
            elif cp in self.decomp:
                decomposed.extend(self.decomp[cp])
            else:
                decomposed.append(cp)

        total = len(decomposed)
        idx = 0
        while idx < total:
            if self.ccc.get(decomposed[idx], 0) == 0:
                idx += 1
                continue
            end = idx + 1
            while end < total and self.ccc.get(decomposed[end], 0) != 0:
                end += 1
            if end - idx > 1:
                decomposed[idx:end] = sorted(decomposed[idx:end], key=lambda c: self.ccc.get(c, 0))
            idx = end

        out: list[int] = []
        starter_idx = -1
        last_ccc = -1
        for cp in decomposed:
            ccc_val = self.ccc.get(cp, 0)
            if starter_idx != -1 and (last_ccc < ccc_val or last_ccc == 0):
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
                composed = self.comp.get((starter, cp))
                if composed is not None:
                    out[starter_idx] = composed
                    continue
            if ccc_val == 0:
                starter_idx = len(out)
            last_ccc = ccc_val
            out.append(cp)

        return "".join(chr(c) for c in out)

    def is_nfc(self, text: str) -> bool:
        return text.isascii() or self.normalize_nfc(text) == text


_CACHED_NFC: Ucd18NfcChecker | None = None


def get_nfc_checker(repo_root: Path = REPO_ROOT) -> Ucd18NfcChecker:
    global _CACHED_NFC
    if _CACHED_NFC is None:
        _CACHED_NFC = Ucd18NfcChecker.load_verified(repo_root)
    return _CACHED_NFC


def utf16_code_unit_key(text: str) -> tuple[int, ...]:
    """Chave de ordenação RFC 8785 §3.2.3 por unidades UTF-16 unsigned (big-endian)."""
    raw = text.encode("utf-16-be")
    return tuple(int.from_bytes(raw[i : i + 2], "big") for i in range(0, len(raw), 2))


class StrictHardwareJsonParser:
    """Parser JSON lexical estrito fail-closed (sem float, sem negativo, sem auto-NFC)."""

    def __init__(self, src: str, nfc_checker: Ucd18NfcChecker) -> None:
        self.src = src
        self.length = len(src)
        self.pos = 0
        self.nfc = nfc_checker

    def skip_ws(self) -> None:
        while self.pos < self.length and self.src[self.pos] in " \t\r\n":
            self.pos += 1

    def parse(self, *, require_root_object: bool = True) -> Any:
        self.skip_ws()
        if self.pos >= self.length:
            raise HardwareC14nRejectionError("REJECTED_EMPTY_INPUT", "entrada JSON vazia")
        val = self._parse_value("$", 0)
        self.skip_ws()
        if self.pos < self.length:
            raise HardwareC14nRejectionError(
                "REJECTED_TRAILING_DATA", f"dados excedentes na posição {self.pos}"
            )
        if require_root_object and not isinstance(val, dict):
            raise HardwareC14nRejectionError(
                "REJECTED_ROOT_MUST_BE_OBJECT", "raiz deve ser objeto JSON"
            )
        return val

    def _parse_value(self, path: str, depth: int) -> Any:
        if depth > 64:
            raise HardwareC14nRejectionError("REJECTED_MAX_DEPTH_EXCEEDED", "profundidade > 64")
        self.skip_ws()
        if self.pos >= self.length:
            raise HardwareC14nRejectionError("REJECTED_JSON_SYNTAX", "fim inesperado da entrada")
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
            raise HardwareC14nRejectionError("REJECTED_NON_FINITE_NUMBER", f"não finito em {path}")
        if ch == "-" or ("0" <= ch <= "9"):
            return self._parse_number(path)
        raise HardwareC14nRejectionError("REJECTED_JSON_SYNTAX", f"caractere inesperado '{ch}'")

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
                raise HardwareC14nRejectionError("REJECTED_JSON_SYNTAX", "esperada chave string")
            key = self._parse_string(path)
            if key in out:
                raise HardwareC14nRejectionError(
                    "REJECTED_DUPLICATE_KEY", f"chave duplicada '{key}'"
                )
            self.skip_ws()
            if self.pos >= self.length or self.src[self.pos] != ":":
                raise HardwareC14nRejectionError("REJECTED_JSON_SYNTAX", "esperado ':'")
            self.pos += 1
            child_path = f"$.{key}" if path == "$" else f"{path}.{key}"
            out[key] = self._parse_value(child_path, depth)
            self.skip_ws()
            if self.pos >= self.length:
                raise HardwareC14nRejectionError("REJECTED_JSON_SYNTAX", "objeto não terminado")
            if self.src[self.pos] == ",":
                self.pos += 1
                continue
            if self.src[self.pos] == "}":
                self.pos += 1
                return out
            raise HardwareC14nRejectionError("REJECTED_JSON_SYNTAX", "esperado ',' ou '}'")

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
                raise HardwareC14nRejectionError("REJECTED_JSON_SYNTAX", "array não terminado")
            if self.src[self.pos] == ",":
                self.pos += 1
                continue
            if self.src[self.pos] == "]":
                self.pos += 1
                return out
            raise HardwareC14nRejectionError("REJECTED_JSON_SYNTAX", "esperado ',' ou ']'")

    def _parse_string(self, path: str) -> str:
        self.pos += 1
        chars: list[str] = []
        while self.pos < self.length:
            ch = self.src[self.pos]
            if ch == '"':
                self.pos += 1
                result = "".join(chars)
                if not self.nfc.is_nfc(result):
                    raise HardwareC14nRejectionError(
                        "REJECTED_NON_NFC_STRING", f"string fora de NFC em '{path}'"
                    )
                return result
            if ch == "\\":
                self.pos += 1
                if self.pos >= self.length:
                    raise HardwareC14nRejectionError("REJECTED_JSON_SYNTAX", "escape truncado")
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
                            raise HardwareC14nRejectionError(
                                "REJECTED_LONE_SURROGATE", f"high surrogate isolado U+{unit:04X}"
                            )
                        self.pos += 2
                        low = self._parse_hex4()
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise HardwareC14nRejectionError(
                                "REJECTED_LONE_SURROGATE", f"low surrogate inválido U+{low:04X}"
                            )
                        scalar = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                        chars.append(chr(scalar))
                    elif 0xDC00 <= unit <= 0xDFFF:
                        raise HardwareC14nRejectionError(
                            "REJECTED_LONE_SURROGATE", f"low surrogate isolado U+{unit:04X}"
                        )
                    else:
                        chars.append(chr(unit))
                else:
                    raise HardwareC14nRejectionError(
                        "REJECTED_JSON_SYNTAX", f"escape inválido '\\{esc}'"
                    )
            elif ord(ch) <= 0x1F:
                raise HardwareC14nRejectionError("REJECTED_JSON_SYNTAX", "controle sem escape")
            else:
                chars.append(ch)
                self.pos += 1
        raise HardwareC14nRejectionError("REJECTED_JSON_SYNTAX", "string não terminada")

    def _parse_hex4(self) -> int:
        if self.pos + 4 > self.length:
            raise HardwareC14nRejectionError("REJECTED_JSON_SYNTAX", "escape \\uXXXX truncado")
        chunk = self.src[self.pos : self.pos + 4]
        try:
            val = int(chunk, 16)
        except ValueError as err:
            raise HardwareC14nRejectionError(
                "REJECTED_JSON_SYNTAX", f"hex inválido '{chunk}'"
            ) from err
        self.pos += 4
        return val

    def _parse_number(self, path: str) -> int:
        start = self.pos
        if self.src.startswith("-NaN", start) or self.src.startswith("-Infinity", start):
            raise HardwareC14nRejectionError("REJECTED_NON_FINITE_NUMBER", f"não finito em {path}")
        while self.pos < self.length and self.src[self.pos] in "-+0123456789.eE":
            self.pos += 1
        token = self.src[start : self.pos]
        if token.startswith("-"):
            raise HardwareC14nRejectionError(
                "REJECTED_NEGATIVE_OR_NEG_ZERO", f"negativo/-0 proibido em {path}: {token}"
            )
        if "." in token or "e" in token or "E" in token:
            raise HardwareC14nRejectionError(
                "REJECTED_FLOAT_OR_EXPONENT", f"float/expoente proibido em {path}: {token}"
            )
        if len(token) > 1 and token.startswith("0"):
            raise HardwareC14nRejectionError(
                "REJECTED_LEADING_ZERO_NUMBER", f"zero à esquerda em {path}: {token}"
            )
        if not token.isdigit():
            raise HardwareC14nRejectionError("REJECTED_JSON_SYNTAX", f"número inválido '{token}'")
        val = int(token)
        if val > SAFE_UINT_MAX:
            raise HardwareC14nRejectionError(
                "REJECTED_INTEGER_OUT_OF_SAFE_RANGE", f"{val} > {SAFE_UINT_MAX} em {path}"
            )
        return val


def serialize_jcs_str(text: str) -> str:
    out = ['"']
    for ch in text:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def serialize_jcs(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return serialize_jcs_str(value)
    if isinstance(value, list):
        return "[" + ",".join(serialize_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: utf16_code_unit_key(kv[0]))
        return "{" + ",".join(f"{serialize_jcs_str(k)}:{serialize_jcs(v)}" for k, v in items) + "}"
    raise TypeError(f"tipo JSON não suportado: {type(value)!r}")


def validate_hardware_metrology_fields(node: Any, path: str = "$") -> None:
    """Valida limites metrológicos (*_ppm, *_ppb, *_bps, *_dec, RATIONAL_UINT_PAIR, SIGNED_DECIMAL_SCALED_UINT)."""
    if isinstance(node, dict):
        keys = set(node.keys())
        if keys == {"numerator", "denominator"}:
            num = node["numerator"]
            den = node["denominator"]
            if (
                not isinstance(num, int)
                or isinstance(num, bool)
                or not isinstance(den, int)
                or isinstance(den, bool)
            ):
                raise HardwareC14nRejectionError(
                    "REJECTED_JSON_SYNTAX", f"racional inválido em {path}"
                )
            if den == 0:
                raise HardwareC14nRejectionError(
                    "REJECTED_ZERO_DENOMINATOR", f"denominador 0 em {path}"
                )
            if num == 0 and den != 1:
                raise HardwareC14nRejectionError(
                    "REJECTED_UNREDUCED_RATIONAL", f"zero não canônico 0/{den} em {path}"
                )
            if num > 0 and math.gcd(num, den) != 1:
                raise HardwareC14nRejectionError(
                    "REJECTED_UNREDUCED_RATIONAL", f"fração redutível {num}/{den} em {path}"
                )
            return
        if keys == {"sign", "magnitude_scaled", "scale_power10"}:
            sign = node["sign"]
            mag = node["magnitude_scaled"]
            scale = node["scale_power10"]
            if sign not in ("POS", "NEG"):
                raise HardwareC14nRejectionError(
                    "REJECTED_INVALID_RATIO_SIGN", f"sinal '{sign}' em {path}"
                )
            if (
                not isinstance(mag, int)
                or isinstance(mag, bool)
                or not isinstance(scale, int)
                or isinstance(scale, bool)
            ):
                raise HardwareC14nRejectionError(
                    "REJECTED_JSON_SYNTAX", f"decimal com sinal inválido em {path}"
                )
            if scale > MAX_SIGNED_SCALE_POWER10:
                raise HardwareC14nRejectionError(
                    "REJECTED_RATIO_SCALE_OUT_OF_BOUNDS",
                    f"scale_power10={scale} > {MAX_SIGNED_SCALE_POWER10}",
                )
            if mag == 0 and sign == "NEG":
                raise HardwareC14nRejectionError(
                    "REJECTED_NEGATIVE_OR_NEG_ZERO", f"-0 proibido em {path}"
                )
            return

        for key, value in node.items():
            child_path = f"{path}.{key}"
            if key.endswith("_ppm"):
                if (
                    not isinstance(value, int)
                    or isinstance(value, bool)
                    or not (0 <= value <= PPM_MAX)
                ):
                    raise HardwareC14nRejectionError(
                        "REJECTED_HARDWARE_METRIC_OUT_OF_RANGE",
                        f"{child_path}={value!r} fora de [0, {PPM_MAX}]",
                    )
            elif key.endswith("_ppb"):
                if (
                    not isinstance(value, int)
                    or isinstance(value, bool)
                    or not (0 <= value <= PPB_MAX)
                ):
                    raise HardwareC14nRejectionError(
                        "REJECTED_HARDWARE_METRIC_OUT_OF_RANGE",
                        f"{child_path}={value!r} fora de [0, {PPB_MAX}]",
                    )
            elif key.endswith("_bps"):
                if (
                    not isinstance(value, int)
                    or isinstance(value, bool)
                    or not (0 <= value <= BPS_MAX)
                ):
                    raise HardwareC14nRejectionError(
                        "REJECTED_HARDWARE_METRIC_OUT_OF_RANGE",
                        f"{child_path}={value!r} fora de [0, {BPS_MAX}]",
                    )
            elif key.endswith("_dec"):
                if not isinstance(value, str) or not CANONICAL_DECIMAL_RE.match(value):
                    raise HardwareC14nRejectionError(
                        "REJECTED_NON_CANONICAL_DECIMAL_STRING",
                        f"{child_path}={value!r} não é decimal canônico",
                    )
                if "." in value and len(value.split(".", 1)[1]) > MAX_DECIMAL_FRAC_DIGITS:
                    raise HardwareC14nRejectionError(
                        "REJECTED_NON_CANONICAL_DECIMAL_STRING",
                        f"{child_path} excede {MAX_DECIMAL_FRAC_DIGITS} casas decimais",
                    )
            else:
                validate_hardware_metrology_fields(value, child_path)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            validate_hardware_metrology_fields(item, f"{path}[{idx}]")


def _project_arrays(node: Any, segments: list[str], rules: dict[str, dict[str, Any]]) -> Any:
    if isinstance(node, dict):
        return {k: _project_arrays(v, [*segments, k], rules) for k, v in node.items()}
    if isinstance(node, list):
        pointer = "" if not segments else "/" + "/".join(segments)
        projected = [
            _project_arrays(item, [*segments, str(i)], rules) for i, item in enumerate(node)
        ]
        rule = rules.get(pointer)
        if rule is None or rule["kind"] == "sequence":
            return projected
        if rule["kind"] == "set_strings":
            seen: set[str] = set()
            for item in projected:
                if not isinstance(item, str):
                    raise HardwareC14nRejectionError(
                        "REJECTED_INVALID_SET_ELEMENT", f"elemento não-string em {pointer}"
                    )
                if item in seen:
                    raise HardwareC14nRejectionError(
                        "REJECTED_DUPLICATE_SET_MEMBER", f"membro duplicado '{item}' em {pointer}"
                    )
                seen.add(item)
            return sorted(projected, key=utf16_code_unit_key)
        if rule["kind"] == "set_catalog":
            sort_key = rule["sort_key"]
            seen_keys: set[str] = set()
            for item in projected:
                if not isinstance(item, dict) or not isinstance(item.get(sort_key), str):
                    raise HardwareC14nRejectionError(
                        "REJECTED_INVALID_SET_ELEMENT",
                        f"catálogo sem chave string '{sort_key}' em {pointer}",
                    )
                key_val = item[sort_key]
                if key_val in seen_keys:
                    raise HardwareC14nRejectionError(
                        "REJECTED_DUPLICATE_SET_MEMBER", f"chave duplicada '{key_val}' em {pointer}"
                    )
                seen_keys.add(key_val)
            return sorted(projected, key=lambda o: utf16_code_unit_key(o[sort_key]))
    return node


def canonicalize_hardware_json(
    raw_bytes: bytes,
    *,
    array_policy: list[dict[str, Any]] | None = None,
    reject_envelope_fields: bool = True,
) -> tuple[bytes, str]:
    """Executa o pipeline completo ARKHE-HARDWARE-C14N-1 -> (canonical_jcs_bytes, jcs_sha256_hex)."""
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise HardwareC14nRejectionError("REJECTED_UTF8_BOM", "BOM UTF-8 proibido")
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as err:
        raise HardwareC14nRejectionError("REJECTED_INVALID_UTF8", str(err)) from err

    parsed = StrictHardwareJsonParser(text, get_nfc_checker()).parse(require_root_object=True)
    if reject_envelope_fields:
        for field in FORBIDDEN_ENVELOPE_FIELDS:
            if field in parsed:
                raise HardwareC14nRejectionError(
                    "REJECTED_ENVELOPE_FIELD_IN_PAYLOAD", f"campo de envelope '{field}' proibido"
                )
    validate_hardware_metrology_fields(parsed)
    rules = {r["pointer"]: r for r in (array_policy or [])}
    projected = _project_arrays(parsed, [], rules)
    canon_bytes = serialize_jcs(projected).encode("utf-8")
    return canon_bytes, hashlib.sha256(canon_bytes).hexdigest()


def compute_hardware_domain_digest(domain_ascii: str, canonical_bytes: bytes) -> str:
    if domain_ascii not in ALLOWED_DOMAINS:
        raise HardwareC14nRejectionError(
            "REJECTED_DIGEST_DOMAIN_CONFUSION", f"domínio desconhecido '{domain_ascii}'"
        )
    return hashlib.sha256(domain_ascii.encode("ascii") + b"\x00" + canonical_bytes).hexdigest()


def encode_length_prefix_u32be(field_bytes: bytes) -> bytes:
    if len(field_bytes) > MAX_LENGTH_PREFIX_BYTES:
        raise HardwareC14nRejectionError(
            "REJECTED_LENGTH_PREFIX_OVERFLOW", f"campo excede {MAX_LENGTH_PREFIX_BYTES} bytes"
        )
    return len(field_bytes).to_bytes(4, "big") + field_bytes


def build_hardware_signing_preimage(
    *,
    signer_role: str,
    key_id: str,
    signature_profile: str,
    digest_domain: str,
    payload_digest_hex: str,
    expected_domain: str | None = None,
) -> bytes:
    nfc = get_nfc_checker()
    if not nfc.is_nfc(signer_role):
        raise HardwareC14nRejectionError("REJECTED_NON_NFC_STRING", "signer_role fora de NFC")
    if not nfc.is_nfc(key_id):
        raise HardwareC14nRejectionError("REJECTED_NON_NFC_STRING", "key_id fora de NFC")
    if digest_domain not in ALLOWED_DOMAINS or (
        expected_domain is not None and digest_domain != expected_domain
    ):
        raise HardwareC14nRejectionError(
            "REJECTED_DIGEST_DOMAIN_CONFUSION",
            f"domínio '{digest_domain}' inválido (esperado '{expected_domain}')",
        )
    if not SHA256_HEX_RE.match(payload_digest_hex):
        raise HardwareC14nRejectionError(
            "REJECTED_INVALID_DIGEST", "payload_digest deve ser hex SHA-256"
        )
    return (
        SIG_MAGIC_NULL_TERMINATED
        + encode_length_prefix_u32be(signer_role.encode("utf-8"))
        + encode_length_prefix_u32be(key_id.encode("utf-8"))
        + encode_length_prefix_u32be(signature_profile.encode("ascii"))
        + encode_length_prefix_u32be(digest_domain.encode("ascii"))
        + encode_length_prefix_u32be(bytes.fromhex(payload_digest_hex))
    )


# ---------------------------------------------------------------------------
# Verificador RFC 8032 PureEdDSA Ed25519 em Python puro (stdlib)
# ---------------------------------------------------------------------------


def _ed25519_recover_x(y: int, sign: int) -> int:
    if y >= _ED25519_P:
        raise HardwareC14nRejectionError("REJECTED_ED25519_INVALID_KEY", "coordenada y >= p")
    y2 = (y * y) % _ED25519_P
    u = (y2 - 1) % _ED25519_P
    v = (_ED25519_D * y2 + 1) % _ED25519_P
    x2 = (u * pow(v, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    if x2 == 0:
        if sign == 1:
            raise HardwareC14nRejectionError("REJECTED_ED25519_INVALID_KEY", "x=0 com sinal 1")
        return 0
    x = pow(x2, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - x2) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if (x * x - x2) % _ED25519_P != 0:
        raise HardwareC14nRejectionError(
            "REJECTED_ED25519_INVALID_KEY", "ponto fora de Edwards25519"
        )
    if (x & 1) != sign:
        x = _ED25519_P - x
    return x


def _ed25519_decode_point(raw: bytes) -> tuple[int, int, int, int]:
    if len(raw) != 32:
        raise HardwareC14nRejectionError("REJECTED_ED25519_INVALID_KEY", "ponto deve ter 32 bytes")
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    sign = (raw[31] >> 7) & 1
    x = _ed25519_recover_x(y, sign)
    return (x, y, 1, (x * y) % _ED25519_P)


def _ed25519_point_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED25519_P
    b = ((y1 + x1) * (y2 + x2)) % _ED25519_P
    c = (t1 * 2 * _ED25519_D * t2) % _ED25519_P
    d = (z1 * 2 * z2) % _ED25519_P
    e = (b - a) % _ED25519_P
    f = (d - c) % _ED25519_P
    g = (d + c) % _ED25519_P
    h = (b + a) % _ED25519_P
    return (
        (e * f) % _ED25519_P,
        (g * h) % _ED25519_P,
        (f * g) % _ED25519_P,
        (e * h) % _ED25519_P,
    )


def _ed25519_scalar_mult(
    scalar: int, point: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    acc: tuple[int, int, int, int] = (0, 1, 1, 0)
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _ed25519_point_add(acc, addend)
        addend = _ed25519_point_add(addend, addend)
        k >>= 1
    return acc


def _ed25519_point_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _ED25519_P == 0 and (y1 * z2 - y2 * z1) % _ED25519_P == 0


_ED25519_BY: int = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_BX: int = _ed25519_recover_x(_ED25519_BY, 0)
_ED25519_BASE_POINT: tuple[int, int, int, int] = (
    _ED25519_BX,
    _ED25519_BY,
    1,
    (_ED25519_BX * _ED25519_BY) % _ED25519_P,
)


def verify_ed25519_pure(public_key: bytes, message: bytes, signature: bytes) -> None:
    """Verifica assinatura PureEdDSA Ed25519 (RFC 8032, S canônico < L) em Python puro."""
    if len(public_key) != 32:
        raise HardwareC14nRejectionError(
            "REJECTED_ED25519_INVALID_KEY", "chave pública != 32 bytes"
        )
    if len(signature) != 64:
        raise HardwareC14nRejectionError(
            "REJECTED_ED25519_INVALID_SIGNATURE", "assinatura != 64 bytes"
        )
    s_scalar = int.from_bytes(signature[32:], "little")
    if s_scalar >= _ED25519_L:
        raise HardwareC14nRejectionError(
            "REJECTED_ED25519_MALLEABLE_SIGNATURE", "escalar S >= L fora do intervalo canônico"
        )
    point_a = _ed25519_decode_point(public_key)
    r_bytes = signature[:32]
    point_r = _ed25519_decode_point(r_bytes)
    h_digest = hashlib.sha512(r_bytes + public_key + message).digest()
    k_scalar = int.from_bytes(h_digest, "little") % _ED25519_L
    lhs = _ed25519_scalar_mult(s_scalar, _ED25519_BASE_POINT)
    rhs = _ed25519_point_add(point_r, _ed25519_scalar_mult(k_scalar, point_a))
    if not _ed25519_point_equal(lhs, rhs):
        raise HardwareC14nRejectionError(
            "REJECTED_ED25519_SIGNATURE_MISMATCH", "assinatura Ed25519 não confere"
        )


def _cross_verify_with_cryptography_if_installed(
    seed_hex: str, public_key_hex: str, preimage: bytes, signature_hex: str
) -> None:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    except ImportError:
        return

    sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
    pk = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    require(pk.hex() == public_key_hex, "chave pública cryptography divergente do vetor")
    sig = sk.sign(preimage)
    require(sig.hex() == signature_hex, "assinatura cryptography divergente do vetor")
    Ed25519PublicKey.from_public_bytes(pk).verify(sig, preimage)


def load_contract(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    path = repo_root / CONTRACT_REL_PATH
    require(path.is_file(), f"contrato ausente em '{path}'")
    return json.loads(path.read_text(encoding="utf-8"))


def _expect_rejection(fn: Any, expected_code: str, label: str) -> None:
    try:
        fn()
    except HardwareC14nRejectionError as err:
        require(
            err.code == expected_code,
            f"{label}: esperado '{expected_code}', obtido '{err.code}' ({err.detail})",
        )
        return
    raise RuntimeError(
        f"FAIL_CLOSED: {label}: entrada inválida foi aceita (esperado '{expected_code}')"
    )


def _case_raw_bytes(case: dict[str, Any]) -> bytes:
    if "input_hex" in case:
        return bytes.fromhex(case["input_hex"])
    if "input_json_escaped" in case:
        return case["input_json_escaped"].encode("utf-8")
    return case["input_json"].encode("utf-8")


# ---------------------------------------------------------------------------
# Testes consumidores (compatíveis com pytest e CLI standalone python3 -O)
# ---------------------------------------------------------------------------


def test_profile_metadata_parent_parity_and_epistemic_locks() -> None:
    """Valida metadados, paridade com AOS-JSON-C14N-1 e travas epistêmicas de Fase 0."""
    contract = load_contract()
    parent = json.loads((REPO_ROOT / PARENT_PROFILE_REL_PATH).read_text(encoding="utf-8"))

    require(
        contract["contract_id"] == "ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1", "contract_id"
    )
    require(contract["profile_id"] == "ARKHE-HARDWARE-C14N-1", "profile_id")
    require(contract["program"] == "ARKHE-HARDWARE-R&D", "program")
    require(
        contract["unicode_policy"]["pinned_version"] == parent["unicode_policy"]["pinned_version"],
        "unicode",
    )
    require(
        contract["unicode_policy"]["ucd_nfc_table_sha256"] == UCD_18_TABLE_SHA256,
        "ucd_nfc_table_sha256",
    )
    require(
        contract["numeric_domain"]["max_value"]
        == parent["numeric_domain"]["max_value"]
        == SAFE_UINT_MAX,
        "safe_uint_max",
    )
    require(contract["numeric_domain"]["forbid_floats"] is True, "forbid_floats")
    require(
        contract["hardware_signature_envelope"]["envelope_schema"]["additionalProperties"] is False,
        "envelope additionalProperties must be false",
    )

    epistemic = contract["epistemic_state"]
    require(epistemic["CANONICALIZATION_PROFILE"] == "SPECIFIED_DRAFT", "CANONICALIZATION_PROFILE")
    require(epistemic["IMPLEMENTATION"] == "NOT_AUTHORIZED", "IMPLEMENTATION")
    require(epistemic["FIXTURE_GENERATION"] == "NOT_AUTHORIZED", "FIXTURE_GENERATION")
    require(epistemic["FABRICATION"] == "NOT_AUTHORIZED", "FABRICATION")
    require(epistemic["FREEZE"] == "NOT_AUTHORIZED", "FREEZE")


def test_six_hardware_domain_separators_prefix_free() -> None:
    """Valida os 6 separadores de domínio SHA-256 (prefix-free, null-terminated)."""
    contract = load_contract()
    dom_block = contract["domain_separators"]
    entries = dom_block["entries"]
    require(dom_block["count"] == 6 and len(entries) == 6, "exatamente 6 domínios")
    require(tuple(e["key"] for e in entries) == EXPECTED_DOMAIN_KEYS, "chaves de domínio")

    raw_list: list[bytes] = []
    for entry in entries:
        ascii_dom = entry["ascii"]
        require(
            DOMAIN_ASCII_RE.match(ascii_dom) is not None, f"domínio fora do padrão: {ascii_dom}"
        )
        require(
            ascii_dom == EXPECTED_DOMAINS_BY_KEY[entry["key"]], f"domínio divergente: {ascii_dom}"
        )
        raw = ascii_dom.encode("ascii") + b"\x00"
        require(entry["null_terminated_hex"] == raw.hex(), "null_terminated_hex")
        require(entry["byte_length_with_null"] == len(raw), "byte_length_with_null")
        raw_list.append(raw)

    for i, a in enumerate(raw_list):
        for j, b in enumerate(raw_list):
            if i != j:
                require(not b.startswith(a), "separadores não podem ser prefixos entre si")


def test_conformance_vectors_can_t001_to_t032_complete_and_verified() -> None:
    """Verifica todos os 32 vetores CAN-T001..CAN-T032 (positivos e negativos) fail-closed."""
    contract = load_contract()
    vectors = contract["conformance_vectors"]
    summary = contract["conformance_vectors_summary"]

    require(tuple(vectors.keys()) == EXPECTED_VECTOR_IDS, "sequência exata CAN-T001..CAN-T032")
    require(summary["total_count"] == 32, "total_count == 32")
    require(
        summary["positive_count"] + summary["negative_count"] == 32,
        "positive_count + negative_count == 32",
    )

    for vec_id in EXPECTED_VECTOR_IDS:
        vec = vectors[vec_id]
        require(vec["id"] == vec_id, f"{vec_id}: id divergente")
        kind = vec["kind"]
        cat = vec["category"]

        if kind == "positive":
            if cat == "sha256_six_domain_separation":
                canon_bytes, jcs_sha = canonicalize_hardware_json(vec["input_json"].encode("utf-8"))
                require(canon_bytes.decode("utf-8") == vec["canonical_utf8"], vec_id)
                require(canon_bytes.hex() == vec["canonical_hex"], vec_id)
                require(jcs_sha == vec["jcs_sha256"], vec_id)
                seen_digests: set[str] = set()
                for dom_key, expected_hex in vec["expected_domain_digests"].items():
                    actual = compute_hardware_domain_digest(
                        EXPECTED_DOMAINS_BY_KEY[dom_key], canon_bytes
                    )
                    require(actual == expected_hex, f"{vec_id}:{dom_key}")
                    require(actual != jcs_sha, f"{vec_id}:{dom_key} igual ao JCS bruto")
                    seen_digests.add(actual)
                require(len(seen_digests) == 6, f"{vec_id}: 6 digests distintos")
            elif cat == "sha256_avalanche_sensitivity":
                canon_bytes, jcs_sha = canonicalize_hardware_json(vec["input_json"].encode("utf-8"))
                dom_sha = compute_hardware_domain_digest(vec["digest_domain"], canon_bytes)
                require(jcs_sha == vec["jcs_sha256"], vec_id)
                require(dom_sha == vec["domain_digest_sha256"], vec_id)
                mutated = bytearray(canon_bytes)
                mutated[vec["flip_byte_index"]] ^= vec["flip_xor_mask"]
                mut_jcs = hashlib.sha256(bytes(mutated)).hexdigest()
                mut_dom = compute_hardware_domain_digest(vec["digest_domain"], bytes(mutated))
                require(mut_jcs == vec["mutated_jcs_sha256"] and mut_jcs != jcs_sha, vec_id)
                require(
                    mut_dom == vec["mutated_domain_digest_sha256"] and mut_dom != dom_sha, vec_id
                )
            else:
                array_policy = vec.get("array_policy")
                canon_bytes, jcs_sha = canonicalize_hardware_json(
                    vec["input_json"].encode("utf-8"), array_policy=array_policy
                )
                dom_sha = compute_hardware_domain_digest(vec["digest_domain"], canon_bytes)
                require(canon_bytes.decode("utf-8") == vec["canonical_utf8"], vec_id)
                require(canon_bytes.hex() == vec["canonical_hex"], vec_id)
                require(jcs_sha == vec["jcs_sha256"], vec_id)
                require(dom_sha == vec["domain_digest_sha256"], vec_id)
                require(dom_sha != jcs_sha, f"{vec_id}: separação de domínio")

                # Idempotência obrigatória
                recanon, rejcs = canonicalize_hardware_json(canon_bytes, array_policy=array_policy)
                require(recanon == canon_bytes and rejcs == jcs_sha, f"{vec_id}: idempotência")

                if "input_json_alt" in vec:
                    alt_bytes, alt_sha = canonicalize_hardware_json(
                        vec["input_json_alt"].encode("utf-8"), array_policy=array_policy
                    )
                    require(alt_bytes == canon_bytes and alt_sha == jcs_sha, f"{vec_id}: alt eq")

                if "input_json_permuted" in vec:
                    perm_bytes, perm_sha = canonicalize_hardware_json(
                        vec["input_json_permuted"].encode("utf-8"), array_policy=array_policy
                    )
                    require(
                        perm_bytes != canon_bytes and perm_sha != jcs_sha, f"{vec_id}: seq order"
                    )

                if "hardware_signature_envelope" in vec:
                    env = vec["hardware_signature_envelope"]
                    preimage = build_hardware_signing_preimage(
                        signer_role=env["signer_role"],
                        key_id=env["key_id"],
                        signature_profile=env["signature_profile"],
                        digest_domain=env["digest_domain"],
                        payload_digest_hex=env["payload_digest"],
                        expected_domain=vec["digest_domain"],
                    )
                    require(
                        len(preimage) == vec["signing_preimage_byte_length"], f"{vec_id}: pre len"
                    )
                    require(preimage.hex() == vec["signing_preimage_hex"], f"{vec_id}: pre hex")
                    require(
                        hashlib.sha256(preimage).hexdigest() == vec["signing_preimage_sha256"],
                        f"{vec_id}: pre sha256",
                    )
                    verify_ed25519_pure(
                        bytes.fromhex(env["public_key_hex"]),
                        preimage,
                        bytes.fromhex(env["signature_hex"]),
                    )
                    _cross_verify_with_cryptography_if_installed(
                        vec["ed25519_seed_hex"],
                        env["public_key_hex"],
                        preimage,
                        env["signature_hex"],
                    )
        elif kind == "negative":
            if "cases" in vec:
                require(len(vec["cases"]) >= 1, f"{vec_id}: cases vazio")
                for case in vec["cases"]:
                    raw_case = _case_raw_bytes(case)
                    policy_case = case.get("array_policy")
                    _expect_rejection(
                        lambda r=raw_case, p=policy_case: canonicalize_hardware_json(
                            r, array_policy=p
                        ),
                        case["expected_error"],
                        f"{vec_id}:{case['label']}",
                    )
            elif cat == "digest_domain_confusion":
                src = vectors[vec["source_vector_ref"]]["hardware_signature_envelope"]
                _expect_rejection(
                    lambda s=src, v=vec: build_hardware_signing_preimage(
                        signer_role=s["signer_role"],
                        key_id=s["key_id"],
                        signature_profile=s["signature_profile"],
                        digest_domain=v["substituted_domain"],
                        payload_digest_hex=s["payload_digest"],
                        expected_domain=v["expected_domain"],
                    ),
                    vec["expected_error"],
                    vec_id,
                )
            elif cat == "ed25519_length_prefix_boundary_shift":
                src = vectors[vec["source_vector_ref"]]["hardware_signature_envelope"]
                shifted_preimage = build_hardware_signing_preimage(
                    signer_role=vec["shifted_signer_role"],
                    key_id=vec["shifted_key_id"],
                    signature_profile=src["signature_profile"],
                    digest_domain=src["digest_domain"],
                    payload_digest_hex=src["payload_digest"],
                    expected_domain=src["digest_domain"],
                )
                _expect_rejection(
                    lambda pk=bytes.fromhex(src["public_key_hex"]), pre=shifted_preimage, sig=bytes.fromhex(src["signature_hex"]): (
                        verify_ed25519_pure(pk, pre, sig)
                    ),
                    vec["expected_error"],
                    vec_id,
                )
            elif cat == "ed25519_tampered_signature_or_digest":
                src_vec = vectors[vec["source_vector_ref"]]
                src = src_vec["hardware_signature_envelope"]
                pre = bytes.fromhex(src_vec["signing_preimage_hex"])
                tampered_sig = bytearray(bytes.fromhex(src["signature_hex"]))
                tampered_sig[vec["tamper_signature_byte_index"]] ^= vec["tamper_xor_mask"]
                _expect_rejection(
                    lambda pk=bytes.fromhex(src["public_key_hex"]), m=pre, s=bytes(tampered_sig): (
                        verify_ed25519_pure(pk, m, s)
                    ),
                    vec["expected_error"],
                    f"{vec_id}:tampered_sig",
                )
                tampered_pre = bytearray(pre)
                tampered_pre[-1] ^= 0x01
                _expect_rejection(
                    lambda pk=bytes.fromhex(src["public_key_hex"]), m=bytes(tampered_pre), s=bytes.fromhex(src["signature_hex"]): (
                        verify_ed25519_pure(pk, m, s)
                    ),
                    vec["expected_error"],
                    f"{vec_id}:tampered_digest",
                )
            elif cat == "ed25519_malleable_s_and_invalid_lengths":
                src_vec = vectors[vec["source_vector_ref"]]
                src = src_vec["hardware_signature_envelope"]
                pre = bytes.fromhex(src_vec["signing_preimage_hex"])
                sig_bytes = bytes.fromhex(src["signature_hex"])
                s_val = int.from_bytes(sig_bytes[32:], "little")
                malleable_sig = sig_bytes[:32] + (s_val + _ED25519_L).to_bytes(32, "little")
                _expect_rejection(
                    lambda pk=bytes.fromhex(src["public_key_hex"]), m=pre, s=malleable_sig: (
                        verify_ed25519_pure(pk, m, s)
                    ),
                    vec["expected_error"],
                    f"{vec_id}:malleable_s",
                )
                for bad in vec["invalid_length_cases"]:
                    pk_raw = bytes.fromhex(bad.get("public_key_hex", src["public_key_hex"]))
                    sig_raw = bytes.fromhex(bad.get("signature_hex", src["signature_hex"]))
                    _expect_rejection(
                        lambda pk=pk_raw, m=pre, s=sig_raw: verify_ed25519_pure(pk, m, s),
                        bad["expected_error"],
                        f"{vec_id}:{bad['label']}",
                    )
            else:
                raise RuntimeError(f"FAIL_CLOSED: categoria negativa não tratada: {vec_id} ({cat})")
        else:
            raise RuntimeError(f"FAIL_CLOSED: kind inválido '{kind}' em {vec_id}")


def main() -> int:
    test_profile_metadata_parent_parity_and_epistemic_locks()
    test_six_hardware_domain_separators_prefix_free()
    test_conformance_vectors_can_t001_to_t032_complete_and_verified()
    print(
        "OK: ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1 verificado (CAN-T001..CAN-T032, 32/32)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
