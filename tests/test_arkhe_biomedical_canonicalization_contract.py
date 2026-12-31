"""Suíte consumidora fail-closed para ARKHE-BIOMEDICAL-CANONICALIZATION-v0.1.

Valida o contrato normativo em `docs/contracts/ARKHE-BIOMEDICAL-CANONICALIZATION-v0.1.json`:
1. Paridade estrita com `docs/contracts/AOS-JSON-C14N-1-PROFILE.json` (linhas 90-113,
   `NON_NEGATIVE_SAFE_INTEGER_ONLY`, `forbid_floats=true`, Unicode 18.0.0 NFC fail-closed);
2. Reconciliação determinística de ratios e métricas biomédicas sem ponto flutuante
   (`SCALED_UINT_PPM`, `SCALED_UINT_PPB`, `RATIONAL_UINT_PAIR`, `SIGNED_DECIMAL_SCALED_UINT`);
3. Catálogo fechado dos 6 separadores de domínio biomédicos e cálculo determinístico de
   `cou_digest` (`SHA-256`);
4. Reprodução bit-a-bit dos vetores `BIO-C14N-V01`..`BIO-C14N-V06` e rejeição fail-closed de
   entradas inválidas;
5. Honestidade epistêmica quanto ao adiamento explícito de `BIOMEDICAL_SIGNATURE_ENVELOPE`
   (Ed25519 + `LENGTH_PREFIX`) para `ARKHE-BIOMEDICAL-CRYPTOGRAPHIC-VECTORS-v0.1` e status
   pendente do Gate `G01–G10`.

Nota de segurança: nenhuma instrução `assert` é utilizada nas funções verificadoras, garantindo
execução fail-closed inclusive sob `python3 -O`.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-CANONICALIZATION-v0.1.json")
PARENT_PROFILE_REL_PATH = Path("docs/contracts/AOS-JSON-C14N-1-PROFILE.json")
UCD_18_TABLE_REL_PATH = Path("docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json")
UCD_18_TABLE_SHA256 = "110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9"

SAFE_UINT_MAX = 9_007_199_254_740_991
PPM_MAX = 1_000_000
PPB_MAX = 1_000_000_000
MAX_SIGNED_SCALE_POWER10 = 12
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
DOMAIN_ASCII_RE = re.compile(r"^ARKHE/BIOMEDICAL/[A-Z0-9-]+/v1$")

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
    "COU_DIGEST",
    "OBSERVATION_RECORD",
    "COHORT_AGGREGATE",
    "SPECIMEN_PROVENANCE",
    "CLINICAL_DECISION_INPUT",
    "DEIDENTIFICATION_RECEIPT",
)
FORBIDDEN_ENVELOPE_FIELDS = (
    "cou_digest",
    "signature",
    "signature_envelope",
    "biomedical_signature_envelope",
    "integrity",
)


class BioC14nRejectionError(ValueError):
    """Erro fail-closed explícito com código normativo de rejeição."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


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
        if not table_path.is_file():
            raise RuntimeError(f"FAIL_CLOSED: tabela UCD 18.0.0 ausente em '{table_path}'")
        raw = table_path.read_bytes()
        actual_sha256 = hashlib.sha256(raw).hexdigest()
        if actual_sha256 != UCD_18_TABLE_SHA256:
            raise RuntimeError(
                f"FAIL_CLOSED: digest UCD 18.0.0 divergente: esperado={UCD_18_TABLE_SHA256}, "
                f"obtido={actual_sha256}"
            )
        doc = json.loads(raw.decode("utf-8"))
        if doc.get("unicode_version") != "18.0.0":
            raise RuntimeError(
                f"FAIL_CLOSED: versão UCD inesperada: {doc.get('unicode_version')!r}"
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


class StrictBiomedicalJsonParser:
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
            raise BioC14nRejectionError("REJECTED_EMPTY_INPUT", "entrada JSON vazia")
        val = self._parse_value("$", 0)
        self.skip_ws()
        if self.pos < self.length:
            raise BioC14nRejectionError(
                "REJECTED_TRAILING_DATA", f"dados excedentes na posição {self.pos}"
            )
        if require_root_object and not isinstance(val, dict):
            raise BioC14nRejectionError("REJECTED_ROOT_MUST_BE_OBJECT", "raiz deve ser objeto JSON")
        return val

    def _parse_value(self, path: str, depth: int) -> Any:
        if depth > 64:
            raise BioC14nRejectionError("REJECTED_MAX_DEPTH_EXCEEDED", "profundidade > 64")
        self.skip_ws()
        if self.pos >= self.length:
            raise BioC14nRejectionError("REJECTED_JSON_SYNTAX", "fim inesperado da entrada")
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
            raise BioC14nRejectionError("REJECTED_NON_FINITE_NUMBER", f"não finito em {path}")
        if ch == "-" or ("0" <= ch <= "9"):
            return self._parse_number(path)
        raise BioC14nRejectionError("REJECTED_JSON_SYNTAX", f"caractere inesperado '{ch}'")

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
                raise BioC14nRejectionError("REJECTED_JSON_SYNTAX", "esperada chave string")
            key = self._parse_string(path)
            if key in out:
                raise BioC14nRejectionError("REJECTED_DUPLICATE_KEY", f"chave duplicada '{key}'")
            self.skip_ws()
            if self.pos >= self.length or self.src[self.pos] != ":":
                raise BioC14nRejectionError("REJECTED_JSON_SYNTAX", "esperado ':'")
            self.pos += 1
            child_path = f"$.{key}" if path == "$" else f"{path}.{key}"
            out[key] = self._parse_value(child_path, depth)
            self.skip_ws()
            if self.pos >= self.length:
                raise BioC14nRejectionError("REJECTED_JSON_SYNTAX", "objeto não terminado")
            if self.src[self.pos] == ",":
                self.pos += 1
                continue
            if self.src[self.pos] == "}":
                self.pos += 1
                return out
            raise BioC14nRejectionError("REJECTED_JSON_SYNTAX", "esperado ',' ou '}'")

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
                raise BioC14nRejectionError("REJECTED_JSON_SYNTAX", "array não terminado")
            if self.src[self.pos] == ",":
                self.pos += 1
                continue
            if self.src[self.pos] == "]":
                self.pos += 1
                return out
            raise BioC14nRejectionError("REJECTED_JSON_SYNTAX", "esperado ',' ou ']'")

    def _parse_string(self, path: str) -> str:
        self.pos += 1
        chars: list[str] = []
        while self.pos < self.length:
            ch = self.src[self.pos]
            if ch == '"':
                self.pos += 1
                result = "".join(chars)
                if not self.nfc.is_nfc(result):
                    raise BioC14nRejectionError(
                        "REJECTED_NON_NFC_STRING", f"string fora de NFC em '{path}'"
                    )
                return result
            if ch == "\\":
                self.pos += 1
                if self.pos >= self.length:
                    raise BioC14nRejectionError("REJECTED_JSON_SYNTAX", "escape truncado")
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
                            raise BioC14nRejectionError(
                                "REJECTED_LONE_SURROGATE", f"high surrogate isolado U+{unit:04X}"
                            )
                        self.pos += 2
                        low = self._parse_hex4()
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise BioC14nRejectionError(
                                "REJECTED_LONE_SURROGATE", f"low surrogate inválido U+{low:04X}"
                            )
                        scalar = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                        chars.append(chr(scalar))
                    elif 0xDC00 <= unit <= 0xDFFF:
                        raise BioC14nRejectionError(
                            "REJECTED_LONE_SURROGATE", f"low surrogate isolado U+{unit:04X}"
                        )
                    else:
                        chars.append(chr(unit))
                else:
                    raise BioC14nRejectionError(
                        "REJECTED_JSON_SYNTAX", f"escape inválido '\\{esc}'"
                    )
            elif ord(ch) <= 0x1F:
                raise BioC14nRejectionError("REJECTED_JSON_SYNTAX", "controle sem escape")
            else:
                chars.append(ch)
                self.pos += 1
        raise BioC14nRejectionError("REJECTED_JSON_SYNTAX", "string não terminada")

    def _parse_hex4(self) -> int:
        if self.pos + 4 > self.length:
            raise BioC14nRejectionError("REJECTED_JSON_SYNTAX", "escape \\uXXXX truncado")
        chunk = self.src[self.pos : self.pos + 4]
        try:
            val = int(chunk, 16)
        except ValueError as err:
            raise BioC14nRejectionError("REJECTED_JSON_SYNTAX", f"hex inválido '{chunk}'") from err
        self.pos += 4
        return val

    def _parse_number(self, path: str) -> int:
        start = self.pos
        if self.src.startswith("-NaN", start) or self.src.startswith("-Infinity", start):
            raise BioC14nRejectionError("REJECTED_NON_FINITE_NUMBER", f"não finito em {path}")
        while self.pos < self.length and self.src[self.pos] in "-+0123456789.eE":
            self.pos += 1
        token = self.src[start : self.pos]
        if token.startswith("-"):
            raise BioC14nRejectionError(
                "REJECTED_NEGATIVE_OR_NEG_ZERO", f"negativo/-0 proibido em {path}: {token}"
            )
        if "." in token or "e" in token or "E" in token:
            raise BioC14nRejectionError(
                "REJECTED_FLOAT_OR_EXPONENT", f"float/expoente proibido em {path}: {token}"
            )
        if len(token) > 1 and token.startswith("0"):
            raise BioC14nRejectionError(
                "REJECTED_LEADING_ZERO_NUMBER", f"zero à esquerda proibido em {path}: {token}"
            )
        if not token.isdigit():
            raise BioC14nRejectionError(
                "REJECTED_JSON_SYNTAX", f"token numérico inválido '{token}'"
            )
        val = int(token)
        if val > SAFE_UINT_MAX:
            raise BioC14nRejectionError(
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
    """Serializa recursivamente para RFC 8785 JCS no domínio sem ponto flutuante."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if value < 0 or value > SAFE_UINT_MAX:
            raise BioC14nRejectionError(
                "REJECTED_INTEGER_OUT_OF_SAFE_RANGE", f"inteiro fora de [0..2^53-1]: {value}"
            )
        return str(value)
    if isinstance(value, str):
        return serialize_jcs_string(value)
    if isinstance(value, list):
        return "[" + ",".join(serialize_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        sorted_keys = sorted(value.keys(), key=utf16_code_unit_key)
        parts = [f"{serialize_jcs_string(k)}:{serialize_jcs(value[k])}" for k in sorted_keys]
        return "{" + ",".join(parts) + "}"
    raise BioC14nRejectionError("REJECTED_FLOAT_OR_EXPONENT", f"tipo não permitido: {type(value)}")


def canonicalize_biomedical_json(
    raw_bytes: bytes,
    *,
    reject_envelope_fields: bool = True,
    repo_root: Path = REPO_ROOT,
) -> tuple[bytes, str]:
    """Executa canonicalização JCS estrita e retorna (bytes_canonicos_utf8, jcs_sha256_hex)."""
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as err:
        raise BioC14nRejectionError("REJECTED_INVALID_UTF8", str(err)) from err
    if text.startswith("\ufeff"):
        raise BioC14nRejectionError("REJECTED_UTF8_BOM", "BOM UTF-8 proibido")
    parsed = StrictBiomedicalJsonParser(text, get_nfc_checker(repo_root)).parse(
        require_root_object=True
    )
    if reject_envelope_fields:
        for field in FORBIDDEN_ENVELOPE_FIELDS:
            if field in parsed:
                raise BioC14nRejectionError(
                    "REJECTED_ENVELOPE_FIELD_IN_PAYLOAD",
                    f"campo de envelope '{field}' proibido no payload canônico",
                )
    canon_bytes = serialize_jcs(parsed).encode("utf-8")
    jcs_sha256 = hashlib.sha256(canon_bytes).hexdigest()
    return canon_bytes, jcs_sha256


def compute_domain_digest(
    raw_bytes: bytes,
    domain_separator_ascii: str,
    *,
    repo_root: Path = REPO_ROOT,
) -> tuple[bytes, str, str]:
    """Calcula SHA-256(ASCII(domain_separator) || 0x00 || JCS_UTF8(payload))."""
    if not DOMAIN_ASCII_RE.match(domain_separator_ascii):
        raise BioC14nRejectionError(
            "REJECTED_INVALID_DOMAIN_SEPARATOR",
            f"separador de domínio inválido: {domain_separator_ascii!r}",
        )
    canon_bytes, jcs_sha256 = canonicalize_biomedical_json(raw_bytes, repo_root=repo_root)
    preimage = domain_separator_ascii.encode("ascii") + b"\x00" + canon_bytes
    domain_digest = hashlib.sha256(preimage).hexdigest()
    return canon_bytes, jcs_sha256, domain_digest


def validate_scaled_uint_ppm(value: Any) -> int:
    """Valida ratio biomédico em partes por milhão [0 .. 1_000_000]."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise BioC14nRejectionError("REJECTED_FLOAT_OR_EXPONENT", f"esperado uint PPM: {value!r}")
    if value < 0 or value > PPM_MAX:
        raise BioC14nRejectionError("REJECTED_RATIO_OUT_OF_BOUNDS", f"PPM fora de faixa: {value}")
    return value


def validate_scaled_uint_ppb(value: Any) -> int:
    """Valida ratio biomédico em partes por bilhão [0 .. 1_000_000_000]."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise BioC14nRejectionError("REJECTED_FLOAT_OR_EXPONENT", f"esperado uint PPB: {value!r}")
    if value < 0 or value > PPB_MAX:
        raise BioC14nRejectionError("REJECTED_RATIO_OUT_OF_BOUNDS", f"PPB fora de faixa: {value}")
    return value


def validate_rational_uint_pair(obj: Any) -> tuple[int, int]:
    """Valida par racional irredutível {numerator, denominator} sem ponto flutuante."""
    if not isinstance(obj, dict) or set(obj.keys()) != {"numerator", "denominator"}:
        raise BioC14nRejectionError(
            "REJECTED_INVALID_RATIO_OBJECT", "esperado objeto fechado {numerator, denominator}"
        )
    num = obj["numerator"]
    den = obj["denominator"]
    if (
        isinstance(num, bool)
        or not isinstance(num, int)
        or isinstance(den, bool)
        or not isinstance(den, int)
    ):
        raise BioC14nRejectionError(
            "REJECTED_FLOAT_OR_EXPONENT", "numerator/denominator devem ser inteiros seguros"
        )
    if num < 0 or den < 0:
        raise BioC14nRejectionError(
            "REJECTED_NEGATIVE_OR_NEG_ZERO", "componentes negativos proibidos em RATIONAL_UINT_PAIR"
        )
    if den == 0:
        raise BioC14nRejectionError("REJECTED_ZERO_DENOMINATOR", "denominator não pode ser zero")
    if num > SAFE_UINT_MAX or den > SAFE_UINT_MAX:
        raise BioC14nRejectionError(
            "REJECTED_INTEGER_OUT_OF_SAFE_RANGE", "componente racional > 2^53 - 1"
        )
    if math.gcd(num, den) != 1:
        raise BioC14nRejectionError(
            "REJECTED_UNREDUCED_RATIONAL", f"fração não irredutível: {num}/{den}"
        )
    return num, den


def validate_signed_decimal_scaled_uint(obj: Any) -> tuple[str, int, int]:
    """Valida métrica biomédica com sinal sem literais JSON negativos e sem -0."""
    required = {"sign", "magnitude_scaled", "scale_power10"}
    if not isinstance(obj, dict) or set(obj.keys()) != required:
        raise BioC14nRejectionError(
            "REJECTED_INVALID_RATIO_OBJECT",
            "esperado objeto fechado {sign, magnitude_scaled, scale_power10}",
        )
    sign = obj["sign"]
    mag = obj["magnitude_scaled"]
    scale = obj["scale_power10"]
    if sign not in ("POS", "NEG"):
        raise BioC14nRejectionError("REJECTED_INVALID_RATIO_SIGN", f"sinal inválido: {sign!r}")
    if (
        isinstance(mag, bool)
        or not isinstance(mag, int)
        or isinstance(scale, bool)
        or not isinstance(scale, int)
    ):
        raise BioC14nRejectionError(
            "REJECTED_FLOAT_OR_EXPONENT", "magnitude_scaled e scale_power10 devem ser inteiros"
        )
    if mag < 0 or scale < 0:
        raise BioC14nRejectionError("REJECTED_NEGATIVE_OR_NEG_ZERO", "valores negativos proibidos")
    if mag > SAFE_UINT_MAX:
        raise BioC14nRejectionError("REJECTED_INTEGER_OUT_OF_SAFE_RANGE", "magnitude > 2^53 - 1")
    if scale > MAX_SIGNED_SCALE_POWER10:
        raise BioC14nRejectionError(
            "REJECTED_RATIO_SCALE_OUT_OF_BOUNDS", f"scale_power10 > {MAX_SIGNED_SCALE_POWER10}"
        )
    if mag == 0 and sign == "NEG":
        raise BioC14nRejectionError(
            "REJECTED_NEGATIVE_OR_NEG_ZERO", "zero negativo proibido (use sign='POS')"
        )
    return sign, mag, scale


def load_contract(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    path = repo_root / CONTRACT_REL_PATH
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato ausente em {CONTRACT_REL_PATH.as_posix()}")
    return json.loads(path.read_text(encoding="utf-8"))


def load_parent_profile(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    path = repo_root / PARENT_PROFILE_REL_PATH
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: perfil pai ausente em {PARENT_PROFILE_REL_PATH.as_posix()}")
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Testes de contrato, paridade com AOS-JSON-C14N-1 e honestidade epistêmica
# ---------------------------------------------------------------------------


def test_contract_numeric_domain_parity_with_aos_json_c14n_1_profile() -> None:
    """Garante paridade 1-para-1 do numeric_domain com AOS-JSON-C14N-1-PROFILE.json:90-113."""
    contract = load_contract()
    parent = load_parent_profile()

    assert contract["contract_id"] == "ARKHE-BIOMEDICAL-CANONICALIZATION-v0.1"
    assert contract["numeric_domain"] == parent["numeric_domain"]
    assert contract["numeric_domain"]["allowed_kind"] == "NON_NEGATIVE_SAFE_INTEGER_ONLY"
    assert contract["numeric_domain"]["forbid_floats"] is True
    assert contract["numeric_domain"]["max_value"] == SAFE_UINT_MAX

    assert (
        contract["unicode_policy"]["pinned_version"] == parent["unicode_policy"]["pinned_version"]
    )
    assert (
        contract["unicode_policy"]["enforcement_mode"]
        == parent["unicode_policy"]["enforcement_mode"]
    )
    assert (
        contract["unicode_policy"]["ucd_nfc_table_sha256"]
        == parent["unicode_policy"]["python_library"]["ucd_nfc_table_sha256"]
    )


def test_six_domain_separators_are_closed_unique_and_byte_exact() -> None:
    """Valida exatamente 6 separadores de domínio biomédicos com hex e comprimento exatos."""
    contract = load_contract()
    dom_block = contract["domain_separators"]
    entries = dom_block["entries"]

    assert dom_block["count"] == 6
    assert len(entries) == 6
    assert tuple(e["key"] for e in entries) == EXPECTED_DOMAIN_KEYS

    seen_ids: set[str] = set()
    seen_ascii: set[str] = set()
    seen_raw: list[bytes] = []
    for entry in entries:
        dom_id = entry["id"]
        ascii_str = entry["ascii"]
        assert dom_id not in seen_ids
        assert ascii_str not in seen_ascii
        assert DOMAIN_ASCII_RE.match(ascii_str), f"domínio fora do padrão: {ascii_str}"
        assert "\x00" not in ascii_str

        raw = ascii_str.encode("ascii") + b"\x00"
        assert entry["null_terminated_hex"] == raw.hex()
        assert entry["byte_length_with_null"] == len(raw)

        seen_ids.add(dom_id)
        seen_ascii.add(ascii_str)
        seen_raw.append(raw)

    # Nenhum separador null-terminated pode ser prefixo de outro
    for i, raw_a in enumerate(seen_raw):
        for j, raw_b in enumerate(seen_raw):
            if i != j:
                assert not raw_b.startswith(raw_a)


def test_signature_envelope_and_epistemic_locks_honesty() -> None:
    """Garante travas epistêmicas (SPECIFIED_DRAFT / NOT_AUTHORIZED) e BIOMEDICAL_SIGNATURE_ENVELOPE."""
    contract = load_contract()
    sig_scope = contract["scope"]["signature_envelope"]
    epistemic = contract["epistemic_state"]

    assert contract["layer"] == "S3_INTEGRITY"
    assert sig_scope["status"] == "SPECIFIED_DRAFT_IN_CONTRACT"
    assert sig_scope["envelope_name"] == "BIOMEDICAL_SIGNATURE_ENVELOPE"
    assert set(sig_scope["included_components"]) == {
        "BIOMEDICAL_SIGNATURE_ENVELOPE",
        "ED25519_SIGNATURE_VECTORS",
        "LENGTH_PREFIX_BINARY_FRAMING",
    }
    assert sig_scope["ed25519_vectors_included"] is True
    assert sig_scope["length_prefix_framing_included"] is True
    assert sig_scope["implementation_status"] == "NOT_AUTHORIZED"

    assert epistemic["CANONICALIZATION_PROFILE"] == "SPECIFIED_DRAFT"
    assert epistemic["IMPLEMENTATION"] == "NOT_AUTHORIZED"
    assert epistemic["FIXTURE_GENERATION"] == "NOT_AUTHORIZED"
    assert epistemic["FREEZE"] == "NOT_AUTHORIZED"
    assert epistemic["freeze"] == "NOT_AUTHORIZED"

    ratios = contract["biomedical_ratio_reconciliation"]["encodings"]
    assert ratios["SCALED_UINT_BPS"]["min_value"] == 0
    assert ratios["SCALED_UINT_BPS"]["max_value"] == BPS_MAX
    assert ratios["CANONICAL_DECIMAL_STRING"]["regex"] == CANONICAL_DECIMAL_RE.pattern

    s3_cou_spec = contract["s3_cou_digest_spec"]
    assert s3_cou_spec["domain_separator_ascii"] == "ARKHE:BIOMEDICAL:COU:V1"
    assert s3_cou_spec["delimiter_byte_hex"] == "00"
    assert tuple(s3_cou_spec["excluded_fields"]) == COU_EXCLUDED_FIELDS

    lp = contract["biomedical_signature_envelope"]["length_prefix"]
    assert lp["name"] == "LENGTH_PREFIX"
    assert lp["encoding"] == "UINT32_BE"
    assert lp["byte_length"] == 4
    assert lp["endianness"] == "big-endian"
    assert (
        contract["biomedical_signature_envelope"]["envelope_schema"]["additionalProperties"]
        is False
    )


# ---------------------------------------------------------------------------
# Testes de vetores de referência JCS + SHA-256 + cou_digest
# ---------------------------------------------------------------------------


def test_reference_vectors_bit_exact_jcs_and_cou_digest() -> None:
    """Reproduz bit-a-bit BIO-C14N-V01..BIO-C14N-V06 e verifica idempotência."""
    contract = load_contract()
    cou_domain = contract["cou_digest_spec"]["domain_separator_ascii"]
    vectors = contract["reference_vectors"]

    assert len(vectors) == 6
    for vec_id, vec in vectors.items():
        raw_input = vec["input_json"].encode("utf-8")
        canon_bytes, jcs_sha256, cou_digest = compute_domain_digest(raw_input, cou_domain)

        assert canon_bytes.decode("utf-8") == vec["canonical_utf8"], vec_id
        assert canon_bytes.hex() == vec["canonical_hex"], vec_id
        assert jcs_sha256 == vec["jcs_sha256"], vec_id
        assert cou_digest == vec["cou_digest"], vec_id
        assert SHA256_HEX_RE.match(cou_digest)
        # Separação de domínio obrigatória: cou_digest nunca coincide com SHA-256 bruto do JCS
        assert cou_digest != jcs_sha256, vec_id

        # Idempotência de re-canonicalização
        recanon_bytes, rejcs_sha256, recou_digest = compute_domain_digest(canon_bytes, cou_domain)
        assert recanon_bytes == canon_bytes
        assert rejcs_sha256 == jcs_sha256
        assert recou_digest == cou_digest


def test_v06_cross_domain_separation_across_all_six_domains() -> None:
    """O mesmo payload canônico sob os 6 separadores produz 6 digests SHA-256 distintos."""
    contract = load_contract()
    v06 = contract["reference_vectors"]["BIO-C14N-V06"]
    raw_input = v06["input_json"].encode("utf-8")
    expected_map = v06["domain_digests"]

    produced: dict[str, str] = {}
    for entry in contract["domain_separators"]["entries"]:
        key = entry["key"]
        _, jcs_sha256, dom_digest = compute_domain_digest(raw_input, entry["ascii"])
        assert dom_digest == expected_map[key]
        assert dom_digest != jcs_sha256
        produced[key] = dom_digest

    assert len(set(produced.values())) == 6


def test_utf16_code_unit_key_ordering_rfc8785() -> None:
    """Valida ordenação RFC 8785 por UTF-16 code units (U+10000 precede U+E000)."""
    # U+10000 em UTF-16-BE é 0xD800 0xDC00 (< 0xE000), enquanto em UTF-8/codepoint seria maior.
    raw = '{"\ue000":1,"\U00010000":2}'.encode("utf-8")
    canon_bytes, _ = canonicalize_biomedical_json(raw)
    assert canon_bytes.decode("utf-8") == '{"\U00010000":2,"\ue000":1}'


# ---------------------------------------------------------------------------
# Testes negativos fail-closed (números, NFC, duplicatas, envelope, ratios)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_json", "expected_code"),
    [
        ('{"ratio":0.5}', "REJECTED_FLOAT_OR_EXPONENT"),
        ('{"ratio":1.0}', "REJECTED_FLOAT_OR_EXPONENT"),
        ('{"ratio":1e3}', "REJECTED_FLOAT_OR_EXPONENT"),
        ('{"ratio":1E-6}', "REJECTED_FLOAT_OR_EXPONENT"),
        ('{"delta":-1}', "REJECTED_NEGATIVE_OR_NEG_ZERO"),
        ('{"delta":-0}', "REJECTED_NEGATIVE_OR_NEG_ZERO"),
        ('{"count":01}', "REJECTED_LEADING_ZERO_NUMBER"),
        ('{"overflow":9007199254740992}', "REJECTED_INTEGER_OUT_OF_SAFE_RANGE"),
        ('{"bad":NaN}', "REJECTED_NON_FINITE_NUMBER"),
        ('{"bad":-NaN}', "REJECTED_NON_FINITE_NUMBER"),
        ('{"bad":Infinity}', "REJECTED_NON_FINITE_NUMBER"),
        ('{"bad":-Infinity}', "REJECTED_NON_FINITE_NUMBER"),
        ('{"a":1,"a":2}', "REJECTED_DUPLICATE_KEY"),
        ('{"a":1,"\\u0061":2}', "REJECTED_DUPLICATE_KEY"),
        ('{"s":"\\ud800"}', "REJECTED_LONE_SURROGATE"),
        ('{"s":"\\udc00"}', "REJECTED_LONE_SURROGATE"),
        ('{"s":"e\\u0301"}', "REJECTED_NON_NFC_STRING"),
        ('{"s":"\\u212b"}', "REJECTED_NON_NFC_STRING"),
        ('{"s":"\\u05c9\\u05c8"}', "REJECTED_NON_NFC_STRING"),
        ('{"cou_digest":"' + "0" * 64 + '"}', "REJECTED_ENVELOPE_FIELD_IN_PAYLOAD"),
        ('{"biomedical_signature_envelope":{}}', "REJECTED_ENVELOPE_FIELD_IN_PAYLOAD"),
        ('{"signature":"deadbeef"}', "REJECTED_ENVELOPE_FIELD_IN_PAYLOAD"),
        ("[1,2,3]", "REJECTED_ROOT_MUST_BE_OBJECT"),
    ],
)
def test_fail_closed_rejections_for_forbidden_inputs(raw_json: str, expected_code: str) -> None:
    """Rejeita fail-closed floats, negativos, non-NFC, duplicatas e campos de envelope."""
    with pytest.raises(BioC14nRejectionError) as exc_info:
        canonicalize_biomedical_json(raw_json.encode("utf-8"))
    assert exc_info.value.code == expected_code


def test_v04_negative_non_nfc_probe_rejected_without_auto_normalization() -> None:
    """Sonda negativa de BIO-C14N-V04 (texto clínico em NFD) falha fechado com REJECTED_NON_NFC_STRING."""
    contract = load_contract()
    v04 = contract["reference_vectors"]["BIO-C14N-V04"]
    with pytest.raises(BioC14nRejectionError) as exc_info:
        canonicalize_biomedical_json(v04["invalid_non_nfc_input_escaped"].encode("utf-8"))
    assert exc_info.value.code == v04["expected_invalid_error"]


def test_utf8_bom_and_invalid_utf8_rejected() -> None:
    """Rejeita BOM UTF-8 e sequências UTF-8 inválidas."""
    with pytest.raises(BioC14nRejectionError) as bom_err:
        canonicalize_biomedical_json(b'\xef\xbb\xbf{"cou_id":"cou-bom"}')
    assert bom_err.value.code == "REJECTED_UTF8_BOM"

    with pytest.raises(BioC14nRejectionError) as utf8_err:
        canonicalize_biomedical_json(b'{"cou_id":"\xff\xfe"}')
    assert utf8_err.value.code == "REJECTED_INVALID_UTF8"


def test_biomedical_ratio_reconciliation_validators_positive_and_negative() -> None:
    """Valida as 4 codificações inteiras de ratios biomédicos e suas rejeições fail-closed."""
    assert validate_scaled_uint_ppm(0) == 0
    assert validate_scaled_uint_ppm(42_500) == 42_500
    assert validate_scaled_uint_ppm(1_000_000) == 1_000_000
    with pytest.raises(BioC14nRejectionError) as ppm_hi:
        validate_scaled_uint_ppm(1_000_001)
    assert ppm_hi.value.code == "REJECTED_RATIO_OUT_OF_BOUNDS"
    with pytest.raises(BioC14nRejectionError) as ppm_float:
        validate_scaled_uint_ppm(0.425)
    assert ppm_float.value.code == "REJECTED_FLOAT_OR_EXPONENT"

    assert validate_scaled_uint_ppb(0) == 0
    assert validate_scaled_uint_ppb(1_000_000_000) == 1_000_000_000
    with pytest.raises(BioC14nRejectionError) as ppb_hi:
        validate_scaled_uint_ppb(1_000_000_001)
    assert ppb_hi.value.code == "REJECTED_RATIO_OUT_OF_BOUNDS"

    assert validate_rational_uint_pair({"numerator": 0, "denominator": 1}) == (0, 1)
    assert validate_rational_uint_pair({"numerator": 17, "denominator": 400}) == (17, 400)
    with pytest.raises(BioC14nRejectionError) as zero_den:
        validate_rational_uint_pair({"numerator": 1, "denominator": 0})
    assert zero_den.value.code == "REJECTED_ZERO_DENOMINATOR"
    with pytest.raises(BioC14nRejectionError) as unreduced:
        validate_rational_uint_pair({"numerator": 2, "denominator": 4})
    assert unreduced.value.code == "REJECTED_UNREDUCED_RATIONAL"
    with pytest.raises(BioC14nRejectionError) as non_canonical_zero:
        validate_rational_uint_pair({"numerator": 0, "denominator": 5})
    assert non_canonical_zero.value.code == "REJECTED_UNREDUCED_RATIONAL"

    assert validate_signed_decimal_scaled_uint(
        {"sign": "NEG", "magnitude_scaled": 1_250_000, "scale_power10": 6}
    ) == ("NEG", 1_250_000, 6)
    assert validate_signed_decimal_scaled_uint(
        {"sign": "POS", "magnitude_scaled": 0, "scale_power10": 6}
    ) == ("POS", 0, 6)
    with pytest.raises(BioC14nRejectionError) as neg_zero:
        validate_signed_decimal_scaled_uint(
            {"sign": "NEG", "magnitude_scaled": 0, "scale_power10": 6}
        )
    assert neg_zero.value.code == "REJECTED_NEGATIVE_OR_NEG_ZERO"
    with pytest.raises(BioC14nRejectionError) as bad_scale:
        validate_signed_decimal_scaled_uint(
            {"sign": "POS", "magnitude_scaled": 1, "scale_power10": 13}
        )
    assert bad_scale.value.code == "REJECTED_RATIO_SCALE_OUT_OF_BOUNDS"


# ---------------------------------------------------------------------------
# Camada S3 Integrity: *_bps, *_dec, 6 domínios S3, LENGTH_PREFIX e Ed25519
# ---------------------------------------------------------------------------

BPS_MAX = 10_000
MAX_DECIMAL_FRAC_DIGITS = 12
MAX_LENGTH_PREFIX_BYTES = 65_535
CANONICAL_DECIMAL_RE = re.compile(r"^(0|[1-9][0-9]*)(\.[0-9]*[1-9])?$")

COU_EXCLUDED_FIELDS: tuple[str, ...] = (
    "cou_digest",
    "signature_refs",
    "signature_envelope",
)

EXPECTED_S3_DIGEST_DOMAINS: dict[str, str] = {
    "cou_digest": "ARKHE:BIOMEDICAL:COU:V1",
    "artifact_digest": "ARKHE:BIOMEDICAL:ARTIFACT:V1",
    "dataset_manifest_digest": "ARKHE:BIOMEDICAL:DATASET_MANIFEST:V1",
    "model_digest": "ARKHE:BIOMEDICAL:MODEL:V1",
    "protocol_digest": "ARKHE:BIOMEDICAL:PROTOCOL:V1",
    "report_digest": "ARKHE:BIOMEDICAL:REPORT:V1",
}

SIG_MAGIC_NULL_TERMINATED = b"ARKHE:BIOMEDICAL:SIG:V1\x00"

# Parâmetros RFC 8032 Ed25519 (Python puro, zero dependências externas além de stdlib)
_ED25519_P = 2**255 - 19
_ED25519_L = 2**252 + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


def validate_biomedical_numeric_fields(node: Any, path: str = "$") -> None:
    """Valida regras biomédicas `*_ppm`, `*_bps` e `*_dec` recursivamente (zero floats)."""
    if isinstance(node, dict):
        for key, value in node.items():
            child_path = f"{path}.{key}"
            if isinstance(value, float):
                raise BioC14nRejectionError(
                    "REJECTED_FLOAT_OR_EXPONENT", f"float proibido em {child_path}"
                )
            if key.endswith("_ppm"):
                if (
                    not isinstance(value, int)
                    or isinstance(value, bool)
                    or not (0 <= value <= PPM_MAX)
                ):
                    raise BioC14nRejectionError(
                        "REJECTED_BIOMEDICAL_RATIO_OUT_OF_RANGE",
                        f"{child_path}={value!r} fora de [0, {PPM_MAX}]",
                    )
            elif key.endswith("_bps"):
                if (
                    not isinstance(value, int)
                    or isinstance(value, bool)
                    or not (0 <= value <= BPS_MAX)
                ):
                    raise BioC14nRejectionError(
                        "REJECTED_BIOMEDICAL_RATIO_OUT_OF_RANGE",
                        f"{child_path}={value!r} fora de [0, {BPS_MAX}]",
                    )
            elif key.endswith("_dec"):
                if not isinstance(value, str) or not CANONICAL_DECIMAL_RE.match(value):
                    raise BioC14nRejectionError(
                        "REJECTED_NON_CANONICAL_DECIMAL_STRING",
                        f"{child_path}={value!r} viola regex decimal canônica",
                    )
                if "." in value and len(value.split(".", 1)[1]) > MAX_DECIMAL_FRAC_DIGITS:
                    raise BioC14nRejectionError(
                        "REJECTED_NON_CANONICAL_DECIMAL_STRING",
                        f"{child_path} excede {MAX_DECIMAL_FRAC_DIGITS} casas decimais",
                    )
            else:
                validate_biomedical_numeric_fields(value, child_path)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            validate_biomedical_numeric_fields(item, f"{path}[{idx}]")


def parse_and_validate_s3_biomedical_json(raw_bytes: bytes) -> dict[str, Any]:
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise BioC14nRejectionError("REJECTED_UTF8_BOM", "BOM UTF-8 proibido")
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as err:
        raise BioC14nRejectionError("REJECTED_INVALID_UTF8", str(err)) from err
    parsed = StrictBiomedicalJsonParser(text, get_nfc_checker()).parse()
    validate_biomedical_numeric_fields(parsed)
    return parsed


def compute_s3_domain_digest(domain_ascii: str, payload_bytes: bytes) -> str:
    return hashlib.sha256(domain_ascii.encode("ascii") + b"\x00" + payload_bytes).hexdigest()


def compute_s3_cou_digest(
    raw_cou_bytes: bytes,
    *,
    strip_excluded_fields: bool = True,
) -> tuple[bytes, str]:
    """Calcula `SHA-256("ARKHE:BIOMEDICAL:COU:V1" || 0x00 || JCS(COU_DIGEST_INPUT))`."""
    parsed = parse_and_validate_s3_biomedical_json(raw_cou_bytes)
    if strip_excluded_fields:
        digest_input = {k: v for k, v in parsed.items() if k not in COU_EXCLUDED_FIELDS}
    else:
        for field in COU_EXCLUDED_FIELDS:
            if field in parsed:
                raise BioC14nRejectionError(
                    "REJECTED_EXCLUDED_FIELD_IN_COU_DIGEST_INPUT",
                    f"campo excluído '{field}' presente em COU_DIGEST_INPUT",
                )
        digest_input = parsed
    canon_bytes = serialize_jcs(digest_input).encode("utf-8")
    digest_hex = compute_s3_domain_digest(EXPECTED_S3_DIGEST_DOMAINS["cou_digest"], canon_bytes)
    return canon_bytes, digest_hex


def encode_length_prefix_u32be(field_bytes: bytes) -> bytes:
    if len(field_bytes) > MAX_LENGTH_PREFIX_BYTES:
        raise BioC14nRejectionError(
            "REJECTED_LENGTH_PREFIX_OVERFLOW",
            f"campo excede limite máximo de {MAX_LENGTH_PREFIX_BYTES} bytes",
        )
    return len(field_bytes).to_bytes(4, "big") + field_bytes


def build_biomedical_signing_preimage(
    *,
    signer_role: str,
    key_id: str,
    signature_profile: str,
    digest_domain: str,
    cou_digest_hex: str,
) -> bytes:
    nfc = get_nfc_checker()
    if not nfc.is_nfc(signer_role):
        raise BioC14nRejectionError("REJECTED_NON_NFC_STRING", "signer_role fora de NFC")
    if not nfc.is_nfc(key_id):
        raise BioC14nRejectionError("REJECTED_NON_NFC_STRING", "key_id fora de NFC")
    if digest_domain != EXPECTED_S3_DIGEST_DOMAINS["cou_digest"]:
        raise BioC14nRejectionError(
            "REJECTED_DIGEST_DOMAIN_CONFUSION",
            f"domínio '{digest_domain}' inválido para BIOMEDICAL_SIGNATURE_ENVELOPE de COU",
        )
    if not SHA256_HEX_RE.match(cou_digest_hex):
        raise BioC14nRejectionError("REJECTED_INVALID_DIGEST", "cou_digest deve ser hex SHA-256")
    return (
        SIG_MAGIC_NULL_TERMINATED
        + encode_length_prefix_u32be(signer_role.encode("utf-8"))
        + encode_length_prefix_u32be(key_id.encode("utf-8"))
        + encode_length_prefix_u32be(signature_profile.encode("ascii"))
        + encode_length_prefix_u32be(digest_domain.encode("ascii"))
        + encode_length_prefix_u32be(bytes.fromhex(cou_digest_hex))
    )


def _ed25519_recover_x(y: int, sign: int) -> int:
    if y >= _ED25519_P:
        raise BioC14nRejectionError("REJECTED_ED25519_INVALID_KEY", "coordenada y >= p")
    y2 = (y * y) % _ED25519_P
    u = (y2 - 1) % _ED25519_P
    v = (_ED25519_D * y2 + 1) % _ED25519_P
    x2 = (u * pow(v, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    if x2 == 0:
        if sign == 1:
            raise BioC14nRejectionError("REJECTED_ED25519_INVALID_KEY", "x=0 com sinal 1")
        return 0
    x = pow(x2, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - x2) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if (x * x - x2) % _ED25519_P != 0:
        raise BioC14nRejectionError("REJECTED_ED25519_INVALID_KEY", "ponto fora de Edwards25519")
    if (x & 1) != sign:
        x = _ED25519_P - x
    return x


def _ed25519_decode_point(raw: bytes) -> tuple[int, int, int, int]:
    if len(raw) != 32:
        raise BioC14nRejectionError("REJECTED_ED25519_INVALID_KEY", "ponto deve ter 32 bytes")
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
        raise BioC14nRejectionError(
            "REJECTED_ED25519_INVALID_KEY", "chave pública deve ter 32 bytes"
        )
    if len(signature) != 64:
        raise BioC14nRejectionError(
            "REJECTED_ED25519_INVALID_SIGNATURE", "assinatura deve ter 64 bytes"
        )
    s_scalar = int.from_bytes(signature[32:], "little")
    if s_scalar >= _ED25519_L:
        raise BioC14nRejectionError(
            "REJECTED_ED25519_MALLEABLE_SIGNATURE", "escalar S fora do intervalo canônico [0, L)"
        )
    point_a = _ed25519_decode_point(public_key)
    r_bytes = signature[:32]
    point_r = _ed25519_decode_point(r_bytes)
    h_digest = hashlib.sha512(r_bytes + public_key + message).digest()
    k_scalar = int.from_bytes(h_digest, "little") % _ED25519_L
    lhs = _ed25519_scalar_mult(s_scalar, _ED25519_BASE_POINT)
    rhs = _ed25519_point_add(point_r, _ed25519_scalar_mult(k_scalar, point_a))
    if not _ed25519_point_equal(lhs, rhs):
        raise BioC14nRejectionError(
            "REJECTED_ED25519_SIGNATURE_MISMATCH", "verificação Ed25519 falhou sobre preimage S3"
        )


def test_positive_vectors_jcs_cou_digest_length_prefix_and_ed25519() -> None:
    """Reproduz bit-a-bit BIO-V01 e BIO-V02: JCS, cou_digest, LENGTH_PREFIX e Ed25519."""
    contract = load_contract()
    pos = contract["test_vectors"]["positive_vectors"]

    for vec_id in ("BIO-V01", "BIO-V02"):
        vec = pos[vec_id]
        raw_bytes = vec["full_cou_input_json"].encode("utf-8")
        canon_bytes, cou_digest = compute_s3_cou_digest(raw_bytes, strip_excluded_fields=True)

        assert canon_bytes.decode("utf-8") == vec["canonical_jcs_utf8"]
        assert canon_bytes.hex() == vec["canonical_jcs_hex"]
        assert cou_digest == vec["cou_digest_sha256"]

        canon_obj = json.loads(canon_bytes.decode("utf-8"))
        for excluded in COU_EXCLUDED_FIELDS:
            assert excluded not in canon_obj

        env = vec["biomedical_signature_envelope"]
        assert env["cou_digest"] == cou_digest
        preimage = build_biomedical_signing_preimage(
            signer_role=env["signer_role"],
            key_id=env["key_id"],
            signature_profile=env["signature_profile"],
            digest_domain=env["digest_domain"],
            cou_digest_hex=env["cou_digest"],
        )
        assert len(preimage) == vec["signing_preimage_byte_length"]
        assert preimage.hex() == vec["signing_preimage_hex"]
        assert hashlib.sha256(preimage).hexdigest() == vec["signing_preimage_sha256"]

        verify_ed25519_pure(
            public_key=bytes.fromhex(env["public_key_hex"]),
            message=preimage,
            signature=bytes.fromhex(env["signature_hex"]),
        )


def test_six_digest_domain_separation_and_bio_v03() -> None:
    """Garante separação criptográfica estrita entre os 6 digests S3 biomédicos (BIO-V03)."""
    contract = load_contract()
    sep = contract["digest_domain_separation"]
    domains = sep["domains"]

    assert sep["required_digest_count"] == 6
    assert set(domains.keys()) == set(EXPECTED_S3_DIGEST_DOMAINS.keys())

    prefixes = [domains[name]["domain_separator_ascii"] for name in EXPECTED_S3_DIGEST_DOMAINS]
    assert len(set(prefixes)) == 6
    for name, expected_prefix in EXPECTED_S3_DIGEST_DOMAINS.items():
        assert domains[name]["domain_separator_ascii"] == expected_prefix
        assert domains[name]["domain_separator_hex"] == expected_prefix.encode("ascii").hex()

    v03 = contract["test_vectors"]["positive_vectors"]["BIO-V03"]
    payload_bytes = v03["canonical_payload_utf8"].encode("utf-8")
    assert payload_bytes.hex() == v03["canonical_payload_hex"]

    computed: dict[str, str] = {}
    for name, prefix in EXPECTED_S3_DIGEST_DOMAINS.items():
        digest_hex = compute_s3_domain_digest(prefix, payload_bytes)
        assert digest_hex == v03["expected_digests"][name]
        computed[name] = digest_hex

    assert len(set(computed.values())) == 6


def test_negative_vectors_lexical_numeric_nfc_and_excluded_fields() -> None:
    """Valida rejeição fail-closed de BIO-NEG-01..BIO-NEG-12 (floats, NFC, limites e excluídos)."""
    contract = load_contract()
    neg_vectors = {item["id"]: item for item in contract["test_vectors"]["negative_vectors"]}

    parse_cases = (
        "BIO-NEG-01",
        "BIO-NEG-02",
        "BIO-NEG-03",
        "BIO-NEG-04",
        "BIO-NEG-05",
        "BIO-NEG-06",
        "BIO-NEG-07",
        "BIO-NEG-08",
        "BIO-NEG-09",
        "BIO-NEG-10",
        "BIO-NEG-11",
    )
    for vec_id in parse_cases:
        vec = neg_vectors[vec_id]
        raw_text = vec.get("input_json") or vec["input_json_escaped"]
        with pytest.raises(BioC14nRejectionError) as exc_info:
            compute_s3_cou_digest(raw_text.encode("utf-8"), strip_excluded_fields=True)
        assert exc_info.value.code == vec["expected_error"], (
            f"{vec_id}: esperado {vec['expected_error']}, obtido {exc_info.value.code}"
        )

    neg12 = neg_vectors["BIO-NEG-12"]
    with pytest.raises(BioC14nRejectionError) as exc_info:
        compute_s3_cou_digest(neg12["input_json"].encode("utf-8"), strip_excluded_fields=False)
    assert exc_info.value.code == neg12["expected_error"]


def test_negative_vectors_domain_confusion_length_prefix_and_malleable_ed25519() -> None:
    """Valida rejeição de confusão de domínio, shift de LENGTH_PREFIX e S maleável Ed25519."""
    contract = load_contract()
    v01 = contract["test_vectors"]["positive_vectors"]["BIO-V01"]
    env = v01["biomedical_signature_envelope"]
    neg_vectors = {item["id"]: item for item in contract["test_vectors"]["negative_vectors"]}

    neg13 = neg_vectors["BIO-NEG-13"]
    with pytest.raises(BioC14nRejectionError) as exc_info:
        build_biomedical_signing_preimage(
            signer_role=env["signer_role"],
            key_id=env["key_id"],
            signature_profile=env["signature_profile"],
            digest_domain=neg13["substituted_domain"],
            cou_digest_hex=env["cou_digest"],
        )
    assert exc_info.value.code == neg13["expected_error"]

    neg14 = neg_vectors["BIO-NEG-14"]
    shifted_preimage = build_biomedical_signing_preimage(
        signer_role=neg14["shifted_signer_role"],
        key_id=neg14["shifted_key_id"],
        signature_profile=env["signature_profile"],
        digest_domain=env["digest_domain"],
        cou_digest_hex=env["cou_digest"],
    )
    assert shifted_preimage.hex() != v01["signing_preimage_hex"]
    with pytest.raises(BioC14nRejectionError) as exc_info:
        verify_ed25519_pure(
            public_key=bytes.fromhex(env["public_key_hex"]),
            message=shifted_preimage,
            signature=bytes.fromhex(env["signature_hex"]),
        )
    assert exc_info.value.code == neg14["expected_error"]

    neg15 = neg_vectors["BIO-NEG-15"]
    sig_bytes = bytearray(bytes.fromhex(env["signature_hex"]))
    malleable_s = int.from_bytes(sig_bytes[32:], "little") + _ED25519_L
    sig_bytes[32:] = malleable_s.to_bytes(32, "little")
    with pytest.raises(BioC14nRejectionError) as exc_info:
        verify_ed25519_pure(
            public_key=bytes.fromhex(env["public_key_hex"]),
            message=bytes.fromhex(v01["signing_preimage_hex"]),
            signature=bytes(sig_bytes),
        )
    assert exc_info.value.code == neg15["expected_error"]


def test_excluded_fields_do_not_mutate_cou_digest() -> None:
    """Alterar cou_digest, signature_refs ou signature_envelope no documento não muda cou_digest."""
    contract = load_contract()
    v01 = contract["test_vectors"]["positive_vectors"]["BIO-V01"]
    base_obj = json.loads(v01["full_cou_input_json"])

    mutated = copy.deepcopy(base_obj)
    mutated["cou_digest"] = "f" * 64
    mutated["signature_refs"] = ["sig-ref-99", "sig-ref-100"]
    mutated["signature_envelope"] = {"envelope_version": "v1", "key_id": "mutated"}

    _, digest_base = compute_s3_cou_digest(
        json.dumps(base_obj, ensure_ascii=False).encode("utf-8"), strip_excluded_fields=True
    )
    _, digest_mutated = compute_s3_cou_digest(
        json.dumps(mutated, ensure_ascii=False).encode("utf-8"), strip_excluded_fields=True
    )
    assert digest_base == digest_mutated == v01["cou_digest_sha256"]


# ---------------------------------------------------------------------------
# F05: 4 estados independentes de verificação de digest e depreciação legada
# ---------------------------------------------------------------------------

EXPECTED_F05_DIGEST_STATES: tuple[str, ...] = (
    "DIGEST_FORMAT_VALID",
    "DIGEST_MATCH",
    "DIGEST_MISMATCH",
    "DIGEST_NOT_VERIFIED",
)
DEPRECATED_LEGACY_CONTRACT_TARGET = "ARKHE-BIOMEDICAL-CRYPTOGRAPHIC-VECTORS-v0.1"


def evaluate_f05_digest_verification_state(
    declared_digest: str,
    raw_cou_bytes: bytes | None = None,
    *,
    domain_ascii: str = EXPECTED_S3_DIGEST_DOMAINS["cou_digest"],
    execute_cryptographic_check: bool = True,
) -> dict[str, Any]:
    """Avalia fail-closed os 4 estados independentes F05 sem usar `assert`.

    Separa estritamente a validade sintática (`DIGEST_FORMAT_VALID`, camada L1) da
    recomputação criptográfica S3 (`DIGEST_MATCH`, `DIGEST_MISMATCH`,
    `DIGEST_NOT_VERIFIED`, camada L4) e rejeita domínios legados delimitados por barra.
    """
    if DOMAIN_ASCII_RE.match(domain_ascii):
        raise BioC14nRejectionError(
            "REJECTED_DEPRECATED_LEGACY_DOMAIN_ALIAS",
            f"domínio legado por barra '{domain_ascii}' é proibido em verificações S3/F05",
        )
    if domain_ascii not in EXPECTED_S3_DIGEST_DOMAINS.values():
        raise BioC14nRejectionError(
            "REJECTED_DIGEST_DOMAIN_CONFUSION",
            f"domínio S3 desconhecido para verificação F05: {domain_ascii!r}",
        )
    if not isinstance(declared_digest, str) or not SHA256_HEX_RE.match(declared_digest):
        raise BioC14nRejectionError(
            "REJECTED_INVALID_DIGEST_FORMAT",
            "digest declarado não satisfaz ^[0-9a-f]{64}$",
        )

    format_state = "DIGEST_FORMAT_VALID"
    if raw_cou_bytes is None or not execute_cryptographic_check:
        return {
            "format_state": format_state,
            "verification_state": "DIGEST_NOT_VERIFIED",
            "authorizes_integrity_claim": False,
        }

    if domain_ascii == EXPECTED_S3_DIGEST_DOMAINS["cou_digest"]:
        _, computed_digest = compute_s3_cou_digest(raw_cou_bytes, strip_excluded_fields=True)
    else:
        parsed = parse_and_validate_s3_biomedical_json(raw_cou_bytes)
        canon_bytes = serialize_jcs(parsed).encode("utf-8")
        computed_digest = compute_s3_domain_digest(domain_ascii, canon_bytes)

    if computed_digest == declared_digest:
        return {
            "format_state": format_state,
            "verification_state": "DIGEST_MATCH",
            "authorizes_integrity_claim": True,
        }
    return {
        "format_state": format_state,
        "verification_state": "DIGEST_MISMATCH",
        "authorizes_integrity_claim": False,
    }


def test_f05_four_independent_digest_verification_states() -> None:
    """Valida o bloco normativo F05 (4 estados independentes) e a depreciação legada."""
    contract = load_contract()

    assert "F05_INDEPENDENT_DIGEST_VERIFICATION_STATES" in contract["scope"]["included_layers"]

    f05 = contract["f05_digest_verification_states"]
    assert f05["requirement_id"] == "F05"
    assert f05["states_are_independent"] is True
    assert f05["format_valid_never_implies_match"] is True
    assert f05["not_verified_never_implies_match"] is True
    assert f05["mismatch_is_fail_closed"] is True
    assert f05["canonical_digest_spec_ref"] == "s3_cou_digest_spec"
    assert f05["canonical_domain_separation_ref"] == "digest_domain_separation"
    assert tuple(f05["required_states"]) == EXPECTED_F05_DIGEST_STATES

    states_spec = f05["states"]
    assert set(states_spec.keys()) == set(EXPECTED_F05_DIGEST_STATES)
    assert states_spec["DIGEST_FORMAT_VALID"]["verification_layer"] == "L1_STRUCTURAL_FORMAT"
    assert states_spec["DIGEST_FORMAT_VALID"]["implies_cryptographic_match"] is False
    assert states_spec["DIGEST_FORMAT_VALID"]["authorizes_integrity_claim"] is False

    assert states_spec["DIGEST_MATCH"]["verification_layer"] == "L4_EVIDENCE_INTEGRITY_VERIFIER"
    assert states_spec["DIGEST_MATCH"]["implies_cryptographic_match"] is True
    assert states_spec["DIGEST_MATCH"]["authorizes_integrity_claim"] is True

    assert states_spec["DIGEST_MISMATCH"]["verification_layer"] == "L4_EVIDENCE_INTEGRITY_VERIFIER"
    assert states_spec["DIGEST_MISMATCH"]["implies_cryptographic_match"] is False
    assert states_spec["DIGEST_MISMATCH"]["authorizes_integrity_claim"] is False
    assert (
        states_spec["DIGEST_MISMATCH"]["fail_closed_rejection_code"] == "REJECTED_DIGEST_MISMATCH"
    )

    assert (
        states_spec["DIGEST_NOT_VERIFIED"]["verification_layer"] == "L4_EVIDENCE_INTEGRITY_VERIFIER"
    )
    assert states_spec["DIGEST_NOT_VERIFIED"]["implies_cryptographic_match"] is False
    assert states_spec["DIGEST_NOT_VERIFIED"]["authorizes_integrity_claim"] is False

    state_schema = f05["state_schema"]
    assert state_schema["additionalProperties"] is False
    assert state_schema["properties"]["format_state"]["const"] == "DIGEST_FORMAT_VALID"
    assert set(state_schema["properties"]["verification_state"]["enum"]) == {
        "DIGEST_MATCH",
        "DIGEST_MISMATCH",
        "DIGEST_NOT_VERIFIED",
    }

    invariant_ids = {inv["id"] for inv in contract["s3_invariants"]}
    assert "BIO-C14N-I07" in invariant_ids

    # Verifica resolução de split-brain: seções legadas marcadas como DEPRECATED_LEGACY_ALIAS
    dep_policy = contract["legacy_deprecation_policy"]
    assert dep_policy["status"] == "DEPRECATED_LEGACY_ALIAS"
    assert dep_policy["deprecated_sections"] == [
        "domain_separators",
        "cou_digest_spec",
        "reference_vectors",
    ]
    assert DEPRECATED_LEGACY_CONTRACT_TARGET in dep_policy["forbidden_for_contracts"]
    assert dep_policy["removal_target_version"] == "0.2.0"
    assert "s3_cou_digest_spec" in dep_policy["canonical_authority_sections"]
    assert "digest_domain_separation" in dep_policy["canonical_authority_sections"]
    assert "f05_digest_verification_states" in dep_policy["canonical_authority_sections"]

    for section_name in ("domain_separators", "cou_digest_spec"):
        section = contract[section_name]
        assert section["lifecycle_status"] == "DEPRECATED_LEGACY_ALIAS"
        assert DEPRECATED_LEGACY_CONTRACT_TARGET in section["forbidden_for_contracts"]
        assert section["removal_target_version"] == "0.2.0"

    for vec_id, vec in contract["reference_vectors"].items():
        assert vec["lifecycle_status"] == "DEPRECATED_LEGACY_ALIAS", vec_id
        assert DEPRECATED_LEGACY_CONTRACT_TARGET in vec["forbidden_for_contracts"], vec_id
        assert vec["removal_target_version"] == "0.2.0", vec_id

    # Verificação comportamental dos 4 estados independentes sobre BIO-V01
    v01 = contract["test_vectors"]["positive_vectors"]["BIO-V01"]
    raw_v01 = v01["full_cou_input_json"].encode("utf-8")
    expected_digest = v01["cou_digest_sha256"]

    # 1. DIGEST_FORMAT_VALID + DIGEST_NOT_VERIFIED (sem payload ou sem checagem L4)
    not_verified_no_payload = evaluate_f05_digest_verification_state(expected_digest, None)
    assert not_verified_no_payload == {
        "format_state": "DIGEST_FORMAT_VALID",
        "verification_state": "DIGEST_NOT_VERIFIED",
        "authorizes_integrity_claim": False,
    }
    not_verified_l1_only = evaluate_f05_digest_verification_state(
        expected_digest, raw_v01, execute_cryptographic_check=False
    )
    assert not_verified_l1_only == {
        "format_state": "DIGEST_FORMAT_VALID",
        "verification_state": "DIGEST_NOT_VERIFIED",
        "authorizes_integrity_claim": False,
    }

    # 2. DIGEST_FORMAT_VALID + DIGEST_MATCH (correspondência criptográfica S3)
    matched = evaluate_f05_digest_verification_state(expected_digest, raw_v01)
    assert matched == {
        "format_state": "DIGEST_FORMAT_VALID",
        "verification_state": "DIGEST_MATCH",
        "authorizes_integrity_claim": True,
    }

    # 3. DIGEST_FORMAT_VALID + DIGEST_MISMATCH (formato válido, porém digest divergente)
    mismatched_zero = evaluate_f05_digest_verification_state("0" * 64, raw_v01)
    assert mismatched_zero == {
        "format_state": "DIGEST_FORMAT_VALID",
        "verification_state": "DIGEST_MISMATCH",
        "authorizes_integrity_claim": False,
    }

    # Digest calculado sob o separador legado por barra deve resultar em DIGEST_MISMATCH sob S3
    legacy_slash_domain = contract["cou_digest_spec"]["domain_separator_ascii"]
    legacy_digest = compute_s3_domain_digest(
        legacy_slash_domain, v01["canonical_jcs_utf8"].encode("utf-8")
    )
    assert legacy_digest != expected_digest
    mismatched_legacy = evaluate_f05_digest_verification_state(legacy_digest, raw_v01)
    assert mismatched_legacy == {
        "format_state": "DIGEST_FORMAT_VALID",
        "verification_state": "DIGEST_MISMATCH",
        "authorizes_integrity_claim": False,
    }

    # 4. Formato inválido e domínio legado por barra falham fechados
    with pytest.raises(BioC14nRejectionError) as fmt_err:
        evaluate_f05_digest_verification_state("A" * 64, raw_v01)
    assert fmt_err.value.code == "REJECTED_INVALID_DIGEST_FORMAT"

    with pytest.raises(BioC14nRejectionError) as legacy_dom_err:
        evaluate_f05_digest_verification_state(
            expected_digest, raw_v01, domain_ascii=legacy_slash_domain
        )
    assert legacy_dom_err.value.code == "REJECTED_DEPRECATED_LEGACY_DOMAIN_ALIAS"
