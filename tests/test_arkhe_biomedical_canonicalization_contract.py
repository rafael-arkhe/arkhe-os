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


def test_deferred_signature_envelope_and_gate_g01_g10_honesty() -> None:
    """Garante adiamento explícito de BIOMEDICAL_SIGNATURE_ENVELOPE (Ed25519 + LENGTH_PREFIX)."""
    contract = load_contract()
    deferred = contract["scope"]["deferred_signature_envelope"]
    epistemic = contract["epistemic_state"]

    assert deferred["status"] == "DEFERRED_TO_FOLLOWUP_PR"
    assert deferred["target_contract_id"] == "ARKHE-BIOMEDICAL-CRYPTOGRAPHIC-VECTORS-v0.1"
    assert set(deferred["deferred_components"]) == {
        "BIOMEDICAL_SIGNATURE_ENVELOPE",
        "ED25519_SIGNATURE_VECTORS",
        "LENGTH_PREFIX_BINARY_FRAMING",
    }
    assert deferred["ed25519_vectors_included"] is False
    assert deferred["length_prefix_framing_included"] is False
    assert deferred["gate_g01_g10_status"] == "PENDING_BIOMEDICAL_SIGNATURE_ENVELOPE"

    assert epistemic["gate_g01_g10_closure"] == "BLOCKED_PENDING_BIOMEDICAL_SIGNATURE_ENVELOPE"
    assert epistemic["freeze"] == "NOT_AUTHORIZED"
    assert "cryptographic_vectors" not in contract
    assert "signature_profiles" not in contract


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
