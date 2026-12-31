"""Suíte consumidora fail-closed para `ARKHE-BIOMEDICAL-CANONICALIZATION-v0.1` (Camada S3).

Valida o perfil normativo em `docs/contracts/ARKHE-BIOMEDICAL-CANONICALIZATION-v0.1.json`
e verifica de forma determinística, sem dependências externas além de stdlib + `pytest`:
1. Reconciliação numérica com `docs/contracts/AOS-JSON-C14N-1-PROFILE.json@8e2acc2`
   (`NON_NEGATIVE_SAFE_INTEGER_ONLY`, `forbid_floats=true`, `*_ppm`, `*_bps`, `*_dec`);
2. Normalização estrita Unicode 18.0.0 NFC sobre a tabela UCD verificada por SHA-256
   (sem auto-normalização);
3. Fórmula de `cou_digest`: `SHA-256("ARKHE:BIOMEDICAL:COU:V1" || 0x00 || JCS(COU_DIGEST_INPUT))`,
   excluindo `cou_digest`, `signature_refs` e `signature_envelope`;
4. Separação criptográfica dos 6 digests biomédicos (`cou_digest`, `artifact_digest`,
   `dataset_manifest_digest`, `model_digest`, `protocol_digest`, `report_digest`);
5. Framing `LENGTH_PREFIX` (`uint32` big-endian) em `BIOMEDICAL_SIGNATURE_ENVELOPE`
   e verificação PureEdDSA Ed25519 (RFC 8032, S canônico);
6. Preservação epistêmica de `CANONICALIZATION_PROFILE=SPECIFIED_DRAFT` e
   `IMPLEMENTATION=NOT_AUTHORIZED`.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = REPO_ROOT / "docs/contracts/ARKHE-BIOMEDICAL-CANONICALIZATION-v0.1.json"
AOS_C14N_PROFILE_PATH = REPO_ROOT / "docs/contracts/AOS-JSON-C14N-1-PROFILE.json"
UCD_18_TABLE_PATH = REPO_ROOT / "docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json"
UCD_18_TABLE_SHA256 = "110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9"

SAFE_UINT_MAX = 9_007_199_254_740_991
PPM_MAX = 1_000_000
BPS_MAX = 10_000
MAX_DECIMAL_FRAC_DIGITS = 12
CANONICAL_DECIMAL_RE = re.compile(r"^(0|[1-9][0-9]*)(\.[0-9]*[1-9])?$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

COU_EXCLUDED_FIELDS = ("cou_digest", "signature_refs", "signature_envelope")
SIG_MAGIC_NULL_TERMINATED = b"ARKHE:BIOMEDICAL:SIG:V1\x00"
MAX_LENGTH_PREFIX_BYTES = 65_535

EXPECTED_DIGEST_DOMAINS: dict[str, str] = {
    "cou_digest": "ARKHE:BIOMEDICAL:COU:V1",
    "artifact_digest": "ARKHE:BIOMEDICAL:ARTIFACT:V1",
    "dataset_manifest_digest": "ARKHE:BIOMEDICAL:DATASET_MANIFEST:V1",
    "model_digest": "ARKHE:BIOMEDICAL:MODEL:V1",
    "protocol_digest": "ARKHE:BIOMEDICAL:PROTOCOL:V1",
    "report_digest": "ARKHE:BIOMEDICAL:REPORT:V1",
}

HANGUL_S_BASE = 0xAC00
HANGUL_L_BASE = 0x1100
HANGUL_V_BASE = 0x1161
HANGUL_T_BASE = 0x11A7
HANGUL_L_COUNT = 19
HANGUL_V_COUNT = 21
HANGUL_T_COUNT = 28
HANGUL_N_COUNT = HANGUL_V_COUNT * HANGUL_T_COUNT
HANGUL_S_COUNT = HANGUL_L_COUNT * HANGUL_N_COUNT

_ED25519_P: int = (1 << 255) - 19
_ED25519_L: int = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D: int = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I: int = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


class BiomedicalC14nError(ValueError):
    """Erro fail-closed com código normativo de rejeição S3."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


# ---------------------------------------------------------------------------
# Motor Unicode 18.0.0 NFC (UAX #15) — fail-closed, sem auto-normalização
# ---------------------------------------------------------------------------


class Ucd18NfcChecker:
    """Validador estrito de Unicode 18.0.0 NFC carregado da tabela UCD verificada."""

    def __init__(
        self,
        ccc: dict[int, int],
        decomp: dict[int, tuple[int, ...]],
        comp: dict[tuple[int, int], int],
    ) -> None:
        self._ccc = ccc
        self._decomp = decomp
        self._comp = comp

    @classmethod
    def load_verified(cls, table_path: Path = UCD_18_TABLE_PATH) -> Ucd18NfcChecker:
        if not table_path.is_file():
            raise RuntimeError(f"FAIL_CLOSED: tabela UCD 18.0.0 ausente em {table_path}")
        raw = table_path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != UCD_18_TABLE_SHA256:
            raise RuntimeError(f"FAIL_CLOSED: SHA-256 divergente da tabela UCD 18.0.0: {digest}")
        doc = json.loads(raw.decode("utf-8"))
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
            s_idx = cp - HANGUL_S_BASE
            if 0 <= s_idx < HANGUL_S_COUNT:
                l_cp = HANGUL_L_BASE + s_idx // HANGUL_N_COUNT
                v_cp = HANGUL_V_BASE + (s_idx % HANGUL_N_COUNT) // HANGUL_T_COUNT
                t_cp = HANGUL_T_BASE + s_idx % HANGUL_T_COUNT
                decomposed.extend((l_cp, v_cp))
                if t_cp != HANGUL_T_BASE:
                    decomposed.append(t_cp)
            elif cp in self._decomp:
                decomposed.extend(self._decomp[cp])
            else:
                decomposed.append(cp)

        idx = 0
        total = len(decomposed)
        while idx < total:
            if self._ccc.get(decomposed[idx], 0) == 0:
                idx += 1
                continue
            end = idx + 1
            while end < total and self._ccc.get(decomposed[end], 0) != 0:
                end += 1
            if end - idx > 1:
                decomposed[idx:end] = sorted(decomposed[idx:end], key=lambda c: self._ccc.get(c, 0))
            idx = end

        out: list[int] = []
        starter_idx = -1
        last_ccc = -1
        for cp in decomposed:
            ccc = self._ccc.get(cp, 0)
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
                composed = self._comp.get((starter, cp))
                if composed is not None:
                    out[starter_idx] = composed
                    continue
            if ccc == 0:
                starter_idx = len(out)
            last_ccc = ccc
            out.append(cp)
        return "".join(chr(c) for c in out)

    def require_nfc(self, text: str, path: str) -> None:
        if not text.isascii() and self.normalize_nfc(text) != text:
            raise BiomedicalC14nError(
                "REJECTED_NON_NFC_STRING",
                f"string fora de Unicode 18.0.0 NFC em {path}",
            )


_NFC_CHECKER: Ucd18NfcChecker | None = None


def get_nfc_checker() -> Ucd18NfcChecker:
    global _NFC_CHECKER
    if _NFC_CHECKER is None:
        _NFC_CHECKER = Ucd18NfcChecker.load_verified()
    return _NFC_CHECKER


# ---------------------------------------------------------------------------
# Parser lexical JSON estrito + Serializador RFC 8785 JCS
# ---------------------------------------------------------------------------


class StrictBiomedicalJsonParser:
    """Parser JSON lexical estrito compatível com `AOS-JSON-C14N-1`."""

    def __init__(self, text: str, nfc: Ucd18NfcChecker) -> None:
        self._text = text
        self._len = len(text)
        self._pos = 0
        self._nfc = nfc

    def parse(self) -> dict[str, Any]:
        self._skip_ws()
        val = self._parse_value("$")
        self._skip_ws()
        if self._pos != self._len:
            raise BiomedicalC14nError("REJECTED_SYNTAX_ERROR", "caracteres residuais após JSON")
        if not isinstance(val, dict):
            raise BiomedicalC14nError("REJECTED_ROOT_NOT_OBJECT", "raiz deve ser objeto JSON")
        return val

    def _skip_ws(self) -> None:
        while self._pos < self._len and self._text[self._pos] in " \t\r\n":
            self._pos += 1

    def _parse_value(self, path: str) -> Any:
        self._skip_ws()
        if self._pos >= self._len:
            raise BiomedicalC14nError("REJECTED_SYNTAX_ERROR", f"EOF inesperado em {path}")
        ch = self._text[self._pos]
        if ch == "{":
            return self._parse_object(path)
        if ch == "[":
            return self._parse_array(path)
        if ch == '"':
            return self._parse_string(path)
        if ch == "t":
            return self._expect_literal("true", True, path)
        if ch == "f":
            return self._expect_literal("false", False, path)
        if ch == "n":
            return self._expect_literal("null", None, path)
        if ch in "-0123456789":
            return self._parse_number(path)
        for bad in ("NaN", "Infinity"):
            if self._text.startswith(bad, self._pos):
                raise BiomedicalC14nError("REJECTED_NON_FINITE_NUMBER", f"{bad} em {path}")
        raise BiomedicalC14nError("REJECTED_SYNTAX_ERROR", f"token inesperado {ch!r} em {path}")

    def _expect_literal(self, lit: str, result: Any, path: str) -> Any:
        if not self._text.startswith(lit, self._pos):
            raise BiomedicalC14nError("REJECTED_SYNTAX_ERROR", f"esperado {lit} em {path}")
        self._pos += len(lit)
        return result

    def _parse_object(self, path: str) -> dict[str, Any]:
        self._pos += 1
        self._skip_ws()
        out: dict[str, Any] = {}
        if self._pos < self._len and self._text[self._pos] == "}":
            self._pos += 1
            return out
        while True:
            self._skip_ws()
            if self._pos >= self._len or self._text[self._pos] != '"':
                raise BiomedicalC14nError("REJECTED_SYNTAX_ERROR", f"esperada chave em {path}")
            key = self._parse_string(f"{path}.<key>")
            if key in out:
                raise BiomedicalC14nError(
                    "REJECTED_DUPLICATE_KEY", f"chave duplicada {key!r} em {path}"
                )
            self._skip_ws()
            if self._pos >= self._len or self._text[self._pos] != ":":
                raise BiomedicalC14nError("REJECTED_SYNTAX_ERROR", f"esperado ':' em {path}.{key}")
            self._pos += 1
            out[key] = self._parse_value(f"{path}.{key}")
            self._skip_ws()
            if self._pos >= self._len:
                raise BiomedicalC14nError("REJECTED_SYNTAX_ERROR", f"objeto não fechado em {path}")
            sep = self._text[self._pos]
            if sep == "}":
                self._pos += 1
                return out
            if sep != ",":
                raise BiomedicalC14nError(
                    "REJECTED_SYNTAX_ERROR", f"esperado ',' ou '}}' em {path}"
                )
            self._pos += 1

    def _parse_array(self, path: str) -> list[Any]:
        self._pos += 1
        self._skip_ws()
        out: list[Any] = []
        if self._pos < self._len and self._text[self._pos] == "]":
            self._pos += 1
            return out
        idx = 0
        while True:
            out.append(self._parse_value(f"{path}[{idx}]"))
            idx += 1
            self._skip_ws()
            if self._pos >= self._len:
                raise BiomedicalC14nError("REJECTED_SYNTAX_ERROR", f"array não fechado em {path}")
            sep = self._text[self._pos]
            if sep == "]":
                self._pos += 1
                return out
            if sep != ",":
                raise BiomedicalC14nError("REJECTED_SYNTAX_ERROR", f"esperado ',' ou ']' em {path}")
            self._pos += 1

    def _parse_string(self, path: str) -> str:
        self._pos += 1
        chars: list[str] = []
        while self._pos < self._len:
            ch = self._text[self._pos]
            if ch == '"':
                self._pos += 1
                value = "".join(chars)
                self._nfc.require_nfc(value, path)
                return value
            if ord(ch) < 0x20:
                raise BiomedicalC14nError(
                    "REJECTED_SYNTAX_ERROR", f"controle não escapado em {path}"
                )
            if ch == "\\":
                self._pos += 1
                if self._pos >= self._len:
                    raise BiomedicalC14nError("REJECTED_SYNTAX_ERROR", f"escape truncado em {path}")
                esc = self._text[self._pos]
                self._pos += 1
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
                    code = self._read_hex4(path)
                    if 0xD800 <= code <= 0xDBFF:
                        if not self._text.startswith("\\u", self._pos):
                            raise BiomedicalC14nError(
                                "REJECTED_LONE_SURROGATE", f"surrogate alto isolado em {path}"
                            )
                        self._pos += 2
                        low = self._read_hex4(path)
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise BiomedicalC14nError(
                                "REJECTED_LONE_SURROGATE", f"par surrogate inválido em {path}"
                            )
                        code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                    elif 0xDC00 <= code <= 0xDFFF:
                        raise BiomedicalC14nError(
                            "REJECTED_LONE_SURROGATE", f"surrogate baixo isolado em {path}"
                        )
                    chars.append(chr(code))
                else:
                    raise BiomedicalC14nError(
                        "REJECTED_SYNTAX_ERROR", f"escape inválido \\{esc} em {path}"
                    )
            else:
                if 0xD800 <= ord(ch) <= 0xDFFF:
                    raise BiomedicalC14nError(
                        "REJECTED_LONE_SURROGATE", f"surrogate isolado em {path}"
                    )
                chars.append(ch)
                self._pos += 1
        raise BiomedicalC14nError("REJECTED_SYNTAX_ERROR", f"string não fechada em {path}")

    def _read_hex4(self, path: str) -> int:
        if self._pos + 4 > self._len:
            raise BiomedicalC14nError("REJECTED_SYNTAX_ERROR", f"escape \\u truncado em {path}")
        chunk = self._text[self._pos : self._pos + 4]
        try:
            code = int(chunk, 16)
        except ValueError as err:
            raise BiomedicalC14nError(
                "REJECTED_SYNTAX_ERROR", f"escape \\u inválido {chunk!r} em {path}"
            ) from err
        self._pos += 4
        return code

    def _parse_number(self, path: str) -> int:
        start = self._pos
        if self._text.startswith("-NaN", start) or self._text.startswith("-Infinity", start):
            raise BiomedicalC14nError("REJECTED_NON_FINITE_NUMBER", f"não finito em {path}")
        while self._pos < self._len and self._text[self._pos] not in " \t\r\n,]}":
            self._pos += 1
        raw = self._text[start : self._pos]
        if raw.startswith("-"):
            raise BiomedicalC14nError(
                "REJECTED_NEGATIVE_OR_NEG_ZERO", f"número negativo ou -0 '{raw}' em {path}"
            )
        if "." in raw or "e" in raw or "E" in raw:
            raise BiomedicalC14nError(
                "REJECTED_FLOAT_OR_EXPONENT", f"float ou expoente '{raw}' em {path}"
            )
        if len(raw) > 1 and raw.startswith("0"):
            raise BiomedicalC14nError(
                "REJECTED_LEADING_ZERO_NUMBER", f"zero à esquerda '{raw}' em {path}"
            )
        if not raw.isdigit():
            raise BiomedicalC14nError("REJECTED_SYNTAX_ERROR", f"número inválido '{raw}' em {path}")
        value = int(raw)
        if value > SAFE_UINT_MAX:
            raise BiomedicalC14nError(
                "REJECTED_INTEGER_OUT_OF_SAFE_RANGE", f"inteiro fora de [0, 2^53-1]: {raw}"
            )
        return value


def utf16_code_unit_key(text: str) -> tuple[int, ...]:
    raw = text.encode("utf-16-be")
    return tuple(int.from_bytes(raw[i : i + 2], "big") for i in range(0, len(raw), 2))


def serialize_jcs_string(value: str) -> str:
    out = ['"']
    for ch in value:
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
        return serialize_jcs_string(value)
    if isinstance(value, list):
        return "[" + ",".join(serialize_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=utf16_code_unit_key)
        return (
            "{"
            + ",".join(f"{serialize_jcs_string(k)}:{serialize_jcs(value[k])}" for k in keys)
            + "}"
        )
    raise BiomedicalC14nError("REJECTED_FLOAT_OR_EXPONENT", f"tipo não permitido: {type(value)}")


def validate_biomedical_numeric_fields(node: Any, path: str = "$") -> None:
    """Valida regras biomédicas `*_ppm`, `*_bps` e `*_dec` recursivamente (zero floats)."""
    if isinstance(node, dict):
        for key, value in node.items():
            child_path = f"{path}.{key}"
            if isinstance(value, float):
                raise BiomedicalC14nError(
                    "REJECTED_FLOAT_OR_EXPONENT", f"float proibido em {child_path}"
                )
            if key.endswith("_ppm"):
                if (
                    not isinstance(value, int)
                    or isinstance(value, bool)
                    or not (0 <= value <= PPM_MAX)
                ):
                    raise BiomedicalC14nError(
                        "REJECTED_BIOMEDICAL_RATIO_OUT_OF_RANGE",
                        f"{child_path}={value!r} fora de [0, {PPM_MAX}]",
                    )
            elif key.endswith("_bps"):
                if (
                    not isinstance(value, int)
                    or isinstance(value, bool)
                    or not (0 <= value <= BPS_MAX)
                ):
                    raise BiomedicalC14nError(
                        "REJECTED_BIOMEDICAL_RATIO_OUT_OF_RANGE",
                        f"{child_path}={value!r} fora de [0, {BPS_MAX}]",
                    )
            elif key.endswith("_dec"):
                if not isinstance(value, str) or not CANONICAL_DECIMAL_RE.match(value):
                    raise BiomedicalC14nError(
                        "REJECTED_NON_CANONICAL_DECIMAL_STRING",
                        f"{child_path}={value!r} viola regex decimal canônica",
                    )
                if "." in value and len(value.split(".", 1)[1]) > MAX_DECIMAL_FRAC_DIGITS:
                    raise BiomedicalC14nError(
                        "REJECTED_NON_CANONICAL_DECIMAL_STRING",
                        f"{child_path} excede {MAX_DECIMAL_FRAC_DIGITS} casas decimais",
                    )
            else:
                validate_biomedical_numeric_fields(value, child_path)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            validate_biomedical_numeric_fields(item, f"{path}[{idx}]")


def parse_and_validate_biomedical_json(raw_bytes: bytes) -> dict[str, Any]:
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as err:
        raise BiomedicalC14nError("REJECTED_INVALID_UTF8", str(err)) from err
    if text.startswith("\ufeff"):
        raise BiomedicalC14nError("REJECTED_UTF8_BOM", "BOM UTF-8 proibido")
    parsed = StrictBiomedicalJsonParser(text, get_nfc_checker()).parse()
    validate_biomedical_numeric_fields(parsed)
    return parsed


def compute_domain_digest(domain_ascii: str, payload_bytes: bytes) -> str:
    return hashlib.sha256(domain_ascii.encode("ascii") + b"\x00" + payload_bytes).hexdigest()


def compute_cou_digest(
    raw_cou_bytes: bytes,
    *,
    strip_excluded_fields: bool = True,
) -> tuple[bytes, str]:
    """Calcula `SHA-256("ARKHE:BIOMEDICAL:COU:V1" || 0x00 || JCS(COU_DIGEST_INPUT))`."""
    parsed = parse_and_validate_biomedical_json(raw_cou_bytes)
    if strip_excluded_fields:
        digest_input = {k: v for k, v in parsed.items() if k not in COU_EXCLUDED_FIELDS}
    else:
        for field in COU_EXCLUDED_FIELDS:
            if field in parsed:
                raise BiomedicalC14nError(
                    "REJECTED_EXCLUDED_FIELD_IN_COU_DIGEST_INPUT",
                    f"campo excluído '{field}' presente em COU_DIGEST_INPUT",
                )
        digest_input = parsed
    canon_bytes = serialize_jcs(digest_input).encode("utf-8")
    digest_hex = compute_domain_digest(EXPECTED_DIGEST_DOMAINS["cou_digest"], canon_bytes)
    return canon_bytes, digest_hex


# ---------------------------------------------------------------------------
# Framing LENGTH_PREFIX (UINT32_BE) + Verificação PureEdDSA Ed25519 (RFC 8032)
# ---------------------------------------------------------------------------


def encode_length_prefix_u32be(field_bytes: bytes) -> bytes:
    if len(field_bytes) > MAX_LENGTH_PREFIX_BYTES:
        raise BiomedicalC14nError(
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
    nfc.require_nfc(signer_role, "$.signer_role")
    nfc.require_nfc(key_id, "$.key_id")
    if digest_domain != EXPECTED_DIGEST_DOMAINS["cou_digest"]:
        raise BiomedicalC14nError(
            "REJECTED_DIGEST_DOMAIN_CONFUSION",
            f"domínio '{digest_domain}' inválido para BIOMEDICAL_SIGNATURE_ENVELOPE de COU",
        )
    if not SHA256_HEX_RE.match(cou_digest_hex):
        raise BiomedicalC14nError("REJECTED_INVALID_DIGEST", "cou_digest deve ser hex SHA-256")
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
        raise BiomedicalC14nError("REJECTED_ED25519_INVALID_KEY", "coordenada y >= p")
    y2 = (y * y) % _ED25519_P
    u = (y2 - 1) % _ED25519_P
    v = (_ED25519_D * y2 + 1) % _ED25519_P
    x2 = (u * pow(v, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    if x2 == 0:
        if sign == 1:
            raise BiomedicalC14nError("REJECTED_ED25519_INVALID_KEY", "x=0 com sinal 1")
        return 0
    x = pow(x2, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - x2) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if (x * x - x2) % _ED25519_P != 0:
        raise BiomedicalC14nError("REJECTED_ED25519_INVALID_KEY", "ponto fora de Edwards25519")
    if (x & 1) != sign:
        x = _ED25519_P - x
    return x


def _ed25519_decode_point(raw: bytes) -> tuple[int, int, int, int]:
    if len(raw) != 32:
        raise BiomedicalC14nError("REJECTED_ED25519_INVALID_KEY", "ponto deve ter 32 bytes")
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
        raise BiomedicalC14nError("REJECTED_ED25519_INVALID_KEY", "chave pública deve ter 32 bytes")
    if len(signature) != 64:
        raise BiomedicalC14nError(
            "REJECTED_ED25519_INVALID_SIGNATURE", "assinatura deve ter 64 bytes"
        )
    s_scalar = int.from_bytes(signature[32:], "little")
    if s_scalar >= _ED25519_L:
        raise BiomedicalC14nError(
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
        raise BiomedicalC14nError(
            "REJECTED_ED25519_SIGNATURE_MISMATCH", "verificação Ed25519 falhou sobre preimage S3"
        )


def load_contract() -> dict[str, Any]:
    if not CONTRACT_PATH.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: contrato ausente em {CONTRACT_PATH}")
    return json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Testes consumidores fail-closed
# ---------------------------------------------------------------------------


def test_contract_structure_epistemic_locks_and_aos_c14n_reconciliation() -> None:
    """Valida metadados, travas epistêmicas e paridade estrita com AOS-JSON-C14N-1."""
    contract = load_contract()
    aos_profile = json.loads(AOS_C14N_PROFILE_PATH.read_text(encoding="utf-8"))

    assert contract["profile_id"] == "ARKHE-BIOMEDICAL-CANONICALIZATION-v0.1"
    assert contract["layer"] == "S3_INTEGRITY"

    epistemic = contract["epistemic_state"]
    assert epistemic["CANONICALIZATION_PROFILE"] == "SPECIFIED_DRAFT"
    assert epistemic["IMPLEMENTATION"] == "NOT_AUTHORIZED"
    assert epistemic["FIXTURE_GENERATION"] == "NOT_AUTHORIZED"
    assert epistemic["FREEZE"] == "NOT_AUTHORIZED"

    # Reconciliação exata com AOS-JSON-C14N-1-PROFILE.json (linhas 90-113)
    aos_num = aos_profile["numeric_domain"]
    bio_num = contract["numeric_domain_reconciliation"]
    assert bio_num["allowed_kind"] == aos_num["allowed_kind"] == "NON_NEGATIVE_SAFE_INTEGER_ONLY"
    assert bio_num["min_value"] == aos_num["min_value"] == 0
    assert bio_num["max_value"] == aos_num["max_value"] == SAFE_UINT_MAX
    assert bio_num["lexical_grammar"] == aos_num["lexical_grammar"]
    assert bio_num["forbid_floats"] is True and aos_num["forbid_floats"] is True
    assert bio_num["forbid_negative"] is True
    assert bio_num["forbid_negative_zero"] is True
    assert bio_num["forbid_exponents"] is True
    assert bio_num["forbid_json_number_floats_in_biomedical_payloads"] is True

    # Representações biomédicas sem ponto flutuante
    ratios = bio_num["biomedical_ratio_representations"]
    assert ratios["scaled_ppm"]["min_value"] == 0
    assert ratios["scaled_ppm"]["max_value"] == PPM_MAX
    assert ratios["scaled_bps"]["min_value"] == 0
    assert ratios["scaled_bps"]["max_value"] == BPS_MAX
    assert ratios["canonical_decimal_string"]["regex"] == CANONICAL_DECIMAL_RE.pattern

    # Unicode 18.0.0 NFC estrito
    assert contract["unicode_policy"]["pinned_version"] == "18.0.0"
    assert contract["unicode_policy"]["enforcement_mode"] == "REJECT_NON_NFC_NEVER_AUTO_NORMALIZE"
    assert contract["unicode_policy"]["ucd_nfc_table_sha256"] == UCD_18_TABLE_SHA256

    # Fórmula cou_digest e exclusão obrigatória
    cou_spec = contract["cou_digest_spec"]
    assert cou_spec["domain_separator_ascii"] == "ARKHE:BIOMEDICAL:COU:V1"
    assert cou_spec["delimiter_byte_hex"] == "00"
    assert tuple(cou_spec["excluded_fields"]) == COU_EXCLUDED_FIELDS

    # LENGTH_PREFIX explícito uint32 big-endian
    lp = contract["biomedical_signature_envelope"]["length_prefix"]
    assert lp["name"] == "LENGTH_PREFIX"
    assert lp["encoding"] == "UINT32_BE"
    assert lp["byte_length"] == 4
    assert lp["endianness"] == "big-endian"
    assert (
        contract["biomedical_signature_envelope"]["envelope_schema"]["additionalProperties"]
        is False
    )


def test_positive_vectors_jcs_cou_digest_length_prefix_and_ed25519() -> None:
    """Reproduz bit-a-bit BIO-V01 e BIO-V02: JCS, cou_digest, LENGTH_PREFIX e Ed25519."""
    contract = load_contract()
    pos = contract["test_vectors"]["positive_vectors"]

    for vec_id in ("BIO-V01", "BIO-V02"):
        vec = pos[vec_id]
        raw_bytes = vec["full_cou_input_json"].encode("utf-8")
        canon_bytes, cou_digest = compute_cou_digest(raw_bytes, strip_excluded_fields=True)

        assert canon_bytes.decode("utf-8") == vec["canonical_jcs_utf8"]
        assert canon_bytes.hex() == vec["canonical_jcs_hex"]
        assert cou_digest == vec["cou_digest_sha256"]

        # Garante que cou_digest, signature_refs e signature_envelope foram excluídos do JCS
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

        # Verificação criptográfica Ed25519 pura (RFC 8032)
        verify_ed25519_pure(
            public_key=bytes.fromhex(env["public_key_hex"]),
            message=preimage,
            signature=bytes.fromhex(env["signature_hex"]),
        )


def test_six_digest_domain_separation_and_bio_v03() -> None:
    """Garante separação criptográfica estrita entre os 6 digests biomédicos."""
    contract = load_contract()
    sep = contract["digest_domain_separation"]
    domains = sep["domains"]

    assert sep["required_digest_count"] == 6
    assert set(domains.keys()) == set(EXPECTED_DIGEST_DOMAINS.keys())

    prefixes = [domains[name]["domain_separator_ascii"] for name in EXPECTED_DIGEST_DOMAINS]
    assert len(set(prefixes)) == 6
    for name, expected_prefix in EXPECTED_DIGEST_DOMAINS.items():
        assert domains[name]["domain_separator_ascii"] == expected_prefix
        assert domains[name]["domain_separator_hex"] == expected_prefix.encode("ascii").hex()

    # BIO-V03: payload idêntico deve gerar 6 digests SHA-256 distintos
    v03 = contract["test_vectors"]["positive_vectors"]["BIO-V03"]
    payload_bytes = v03["canonical_payload_utf8"].encode("utf-8")
    assert payload_bytes.hex() == v03["canonical_payload_hex"]

    computed: dict[str, str] = {}
    for name, prefix in EXPECTED_DIGEST_DOMAINS.items():
        digest_hex = compute_domain_digest(prefix, payload_bytes)
        assert digest_hex == v03["expected_digests"][name]
        computed[name] = digest_hex

    assert len(set(computed.values())) == 6


def test_negative_vectors_lexical_numeric_nfc_and_excluded_fields() -> None:
    """Valida rejeição fail-closed de floats, expoentes, não-NFC, limites e campos excluídos."""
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
        with pytest.raises(BiomedicalC14nError) as exc_info:
            compute_cou_digest(raw_text.encode("utf-8"), strip_excluded_fields=True)
        assert exc_info.value.code == vec["expected_error"], (
            f"{vec_id}: esperado {vec['expected_error']}, obtido {exc_info.value.code}"
        )

    # BIO-NEG-12: campo excluído presente diretamente em COU_DIGEST_INPUT
    neg12 = neg_vectors["BIO-NEG-12"]
    with pytest.raises(BiomedicalC14nError) as exc_info:
        compute_cou_digest(neg12["input_json"].encode("utf-8"), strip_excluded_fields=False)
    assert exc_info.value.code == neg12["expected_error"]


def test_negative_vectors_domain_confusion_length_prefix_and_malleable_ed25519() -> None:
    """Valida rejeição de confusão de domínio, shift de LENGTH_PREFIX e S maleável Ed25519."""
    contract = load_contract()
    v01 = contract["test_vectors"]["positive_vectors"]["BIO-V01"]
    env = v01["biomedical_signature_envelope"]
    neg_vectors = {item["id"]: item for item in contract["test_vectors"]["negative_vectors"]}

    # BIO-NEG-13: confusão de domínio de digest (artifact_digest no lugar de cou_digest)
    neg13 = neg_vectors["BIO-NEG-13"]
    with pytest.raises(BiomedicalC14nError) as exc_info:
        build_biomedical_signing_preimage(
            signer_role=env["signer_role"],
            key_id=env["key_id"],
            signature_profile=env["signature_profile"],
            digest_domain=neg13["substituted_domain"],
            cou_digest_hex=env["cou_digest"],
        )
    assert exc_info.value.code == neg13["expected_error"]

    # BIO-NEG-14: deslocamento de fronteira entre signer_role e key_id altera LENGTH_PREFIX
    neg14 = neg_vectors["BIO-NEG-14"]
    shifted_preimage = build_biomedical_signing_preimage(
        signer_role=neg14["shifted_signer_role"],
        key_id=neg14["shifted_key_id"],
        signature_profile=env["signature_profile"],
        digest_domain=env["digest_domain"],
        cou_digest_hex=env["cou_digest"],
    )
    assert shifted_preimage.hex() != v01["signing_preimage_hex"]
    with pytest.raises(BiomedicalC14nError) as exc_info:
        verify_ed25519_pure(
            public_key=bytes.fromhex(env["public_key_hex"]),
            message=shifted_preimage,
            signature=bytes.fromhex(env["signature_hex"]),
        )
    assert exc_info.value.code == neg14["expected_error"]

    # BIO-NEG-15: escalar S >= L (assinatura Ed25519 maleável)
    neg15 = neg_vectors["BIO-NEG-15"]
    sig_bytes = bytearray(bytes.fromhex(env["signature_hex"]))
    malleable_s = int.from_bytes(sig_bytes[32:], "little") + _ED25519_L
    sig_bytes[32:] = malleable_s.to_bytes(32, "little")
    with pytest.raises(BiomedicalC14nError) as exc_info:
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

    _, digest_base = compute_cou_digest(
        json.dumps(base_obj, ensure_ascii=False).encode("utf-8"), strip_excluded_fields=True
    )
    _, digest_mutated = compute_cou_digest(
        json.dumps(mutated, ensure_ascii=False).encode("utf-8"), strip_excluded_fields=True
    )
    assert digest_base == digest_mutated == v01["cou_digest_sha256"]
