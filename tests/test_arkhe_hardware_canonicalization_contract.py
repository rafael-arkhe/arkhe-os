"""Suíte consumidora fail-closed para ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1.

Valida o contrato normativo `docs/contracts/ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1.json`:
1. Composição somente leitura sobre `docs/contracts/AOS-JSON-C14N-1-PROFILE.json` e travas
   epistêmicas (`CANONICALIZATION_PROFILE=SPECIFIED_DRAFT`, `CRYPTO_IMPLEMENTATION=NOT_SELECTED`,
   `IMPLEMENTATION=NOT_AUTHORIZED`, `FIXTURE_GENERATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`);
2. UTF-8 estrito (sem BOM, sem surrogates isolados), Unicode 15.1.0 NFC sem normalização
   silenciosa, rejeição de chaves duplicadas, ordenação RFC 8785 (unidades UTF-16), preservação
   de ordem em arrays e ordenação por bytes UTF-8 para campos-conjunto (`set_fields`);
3. Inteiros seguros `[-(2^53-1), 2^53-1]` sem `-0`, strings decimais canônicas para grandezas
   físicas (`*_qty_dec`), timestamps UTC `YYYY-MM-DDTHH:mm:ss.fffffffffZ` sem leap seconds nem
   offsets não-UTC, e limites estruturais (`16 MiB`, profundidade `32`, `4.096` propriedades,
   `65.536` itens, string `1 MiB`, chave `256 B`);
4. Separação entre `document_digest` (`SHA256("ARKHE:HARDWARE:DOCUMENT:DIGEST:V1\\x00" || JCS)`)
   e `binary_artifact_digest` (`SHA256(ORIGINAL_FILE_BYTES)`), e assinatura PureEdDSA Ed25519
   sobre `ARKHE:HARDWARE:SIGNATURE:V1\\x00 || LP32(purpose, schema_id, schema_version) || document_digest`
   cobrindo os 9 domínios fechados;
5. Catálogos normativos `CAN-I01..I14`, `CAN-T01..T12`, `CAN-E001..E027` e execução integral dos
   32 vetores de conformidade `CAN-T001..CAN-T032`.

Nota de segurança: nenhuma instrução `assert` é utilizada nas funções verificadoras/parser,
garantindo comportamento fail-closed inclusive sob `python3 -O`.
"""

from __future__ import annotations

import copy
import datetime
import hashlib
import json
import re
import unicodedata
from pathlib import Path
from typing import Any

import jsonschema
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1.json")
PARENT_PROFILE_REL_PATH = Path("docs/contracts/AOS-JSON-C14N-1-PROFILE.json")

SAFE_INT_MIN = -9_007_199_254_740_991
SAFE_INT_MAX = 9_007_199_254_740_991

MAX_DOCUMENT_BYTES = 16_777_216  # 16 MiB
MAX_NESTING_DEPTH = 32
MAX_OBJECT_PROPERTIES = 4_096
MAX_ARRAY_ITEMS = 65_536
MAX_STRING_BYTES = 1_048_576  # 1 MiB
MAX_KEY_BYTES = 256  # 256 B
MAX_LP32_FIELD_BYTES = 65_535
MAX_DECIMAL_FRAC_DIGITS = 18

DOC_DIGEST_PREFIX = b"ARKHE:HARDWARE:DOCUMENT:DIGEST:V1\x00"
SIG_MAGIC_PREFIX = b"ARKHE:HARDWARE:SIGNATURE:V1\x00"

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
PHYSICAL_DECIMAL_RE = re.compile(r"^(0|-?(0\.[0-9]*[1-9]|[1-9][0-9]*(\.[0-9]*[1-9])?))$")
UTC_TIMESTAMP_RE = re.compile(
    r"^([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])\.[0-9]{9}Z$"
)
LEAP_SECOND_TIMESTAMP_RE = re.compile(
    r"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:60\.[0-9]{9}Z$"
)

EXCLUDED_ENVELOPE_FIELDS: tuple[str, ...] = (
    "document_digest",
    "signature",
    "signature_envelope",
    "signatures",
    "integrity",
)

DEFAULT_SET_FIELDS: frozenset[str] = frozenset(
    {
        "calibration_standard_refs",
        "domain_ids",
        "hbom_supplier_ids",
        "hse_interlock_ids",
        "invariant_ids",
        "required_evidence_types",
        "tags",
        "threat_ids",
        "verification_tracks",
    }
)

# Parâmetros RFC 8032 Ed25519 (Python puro, zero dependências externas além de stdlib)
_ED25519_P = 2**255 - 19
_ED25519_L = 2**252 + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


class HardwareC14nRejectionError(ValueError):
    """Erro fail-closed explícito com código normativo CAN-E001..CAN-E027."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def is_unicode_nfc(text: str) -> bool:
    """Verifica estritamente forma NFC sem auto-normalização."""
    return text.isascii() or unicodedata.is_normalized("NFC", text)


def utf16_code_unit_key(text: str) -> tuple[int, ...]:
    """Chave de ordenação RFC 8785 §3.2.3 por unidades UTF-16 unsigned (big-endian)."""
    raw = text.encode("utf-16-be")
    return tuple(int.from_bytes(raw[i : i + 2], "big") for i in range(0, len(raw), 2))


def validate_utc_timestamp(value: str, path: str) -> None:
    """Valida timestamp UTC estrito YYYY-MM-DDTHH:mm:ss.fffffffffZ sem leap seconds."""
    if LEAP_SECOND_TIMESTAMP_RE.match(value):
        raise HardwareC14nRejectionError(
            "CAN-E015", f"segundo intercalar (:60) proibido em {path}: {value!r}"
        )
    match = UTC_TIMESTAMP_RE.match(value)
    if not match:
        raise HardwareC14nRejectionError(
            "CAN-E014",
            f"timestamp fora de YYYY-MM-DDTHH:mm:ss.fffffffffZ em {path}: {value!r}",
        )
    year, month, day = int(match.group(1)), int(match.group(2)), int(match.group(3))
    try:
        datetime.date(year, month, day)
    except ValueError as err:
        raise HardwareC14nRejectionError(
            "CAN-E014", f"data de calendário inválida em {path}: {value!r}"
        ) from err


def validate_physical_decimal_string(value: str, path: str) -> None:
    """Valida string decimal canônica (*_qty_dec) sem -0, sem '+' e sem zeros finais."""
    if not PHYSICAL_DECIMAL_RE.match(value):
        raise HardwareC14nRejectionError(
            "CAN-E013", f"string decimal não-canônica em {path}: {value!r}"
        )
    if "." in value and len(value.split(".", 1)[1]) > MAX_DECIMAL_FRAC_DIGITS:
        raise HardwareC14nRejectionError(
            "CAN-E013",
            f"string decimal excede {MAX_DECIMAL_FRAC_DIGITS} casas decimais em {path}",
        )


class StrictHardwareJsonParser:
    """Parser JSON lexical estrito fail-closed com limites estruturais e validação NFC."""

    def __init__(self, src: str) -> None:
        self.src = src
        self.length = len(src)
        self.pos = 0

    def skip_ws(self) -> None:
        while self.pos < self.length and self.src[self.pos] in " \t\r\n":
            self.pos += 1

    def parse(self, *, require_root_object: bool = True) -> Any:
        self.skip_ws()
        if self.pos >= self.length:
            raise HardwareC14nRejectionError("CAN-E005", "entrada JSON vazia")
        val = self._parse_value("$", 0)
        self.skip_ws()
        if self.pos < self.length:
            raise HardwareC14nRejectionError("CAN-E005", f"dados excedentes na posição {self.pos}")
        if require_root_object and not isinstance(val, dict):
            raise HardwareC14nRejectionError("CAN-E007", "raiz documental deve ser objeto JSON")
        return val

    def _parse_value(self, path: str, depth: int) -> Any:
        self.skip_ws()
        if self.pos >= self.length:
            raise HardwareC14nRejectionError("CAN-E005", "fim inesperado da entrada JSON")
        ch = self.src[self.pos]
        if ch == "{":
            if depth + 1 > MAX_NESTING_DEPTH:
                raise HardwareC14nRejectionError(
                    "CAN-E018", f"profundidade > {MAX_NESTING_DEPTH} em {path}"
                )
            return self._parse_object(path, depth + 1)
        if ch == "[":
            if depth + 1 > MAX_NESTING_DEPTH:
                raise HardwareC14nRejectionError(
                    "CAN-E018", f"profundidade > {MAX_NESTING_DEPTH} em {path}"
                )
            return self._parse_array(path, depth + 1)
        if ch == '"':
            return self._parse_string(path, is_key=False)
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
            raise HardwareC14nRejectionError("CAN-E012", f"literal não-finito em {path}")
        if ch == "-" or ("0" <= ch <= "9"):
            return self._parse_number(path)
        raise HardwareC14nRejectionError("CAN-E005", f"caractere inesperado '{ch}' em {path}")

    def _parse_object(self, path: str, depth: int) -> dict[str, Any]:
        self.pos += 1
        self.skip_ws()
        out: dict[str, Any] = {}
        if self.pos < self.length and self.src[self.pos] == "}":
            self.pos += 1
            return out
        prop_count = 0
        while True:
            self.skip_ws()
            if self.pos >= self.length or self.src[self.pos] != '"':
                raise HardwareC14nRejectionError("CAN-E005", f"esperada chave string em {path}")
            key = self._parse_string(path, is_key=True)
            if key in out:
                raise HardwareC14nRejectionError("CAN-E006", f"chave duplicada '{key}' em {path}")
            prop_count += 1
            if prop_count > MAX_OBJECT_PROPERTIES:
                raise HardwareC14nRejectionError(
                    "CAN-E019",
                    f"objeto excede limite de {MAX_OBJECT_PROPERTIES} propriedades em {path}",
                )
            self.skip_ws()
            if self.pos >= self.length or self.src[self.pos] != ":":
                raise HardwareC14nRejectionError("CAN-E005", f"esperado ':' em {path}")
            self.pos += 1
            child_path = f"$.{key}" if path == "$" else f"{path}.{key}"
            out[key] = self._parse_value(child_path, depth)
            self.skip_ws()
            if self.pos >= self.length:
                raise HardwareC14nRejectionError("CAN-E005", f"objeto não terminado em {path}")
            if self.src[self.pos] == ",":
                self.pos += 1
                continue
            if self.src[self.pos] == "}":
                self.pos += 1
                return out
            raise HardwareC14nRejectionError("CAN-E005", f"esperado ',' ou '}}' em {path}")

    def _parse_array(self, path: str, depth: int) -> list[Any]:
        self.pos += 1
        self.skip_ws()
        out: list[Any] = []
        if self.pos < self.length and self.src[self.pos] == "]":
            self.pos += 1
            return out
        idx = 0
        while True:
            if idx + 1 > MAX_ARRAY_ITEMS:
                raise HardwareC14nRejectionError(
                    "CAN-E020", f"array excede limite de {MAX_ARRAY_ITEMS} itens em {path}"
                )
            out.append(self._parse_value(f"{path}[{idx}]", depth))
            idx += 1
            self.skip_ws()
            if self.pos >= self.length:
                raise HardwareC14nRejectionError("CAN-E005", f"array não terminado em {path}")
            if self.src[self.pos] == ",":
                self.pos += 1
                continue
            if self.src[self.pos] == "]":
                self.pos += 1
                return out
            raise HardwareC14nRejectionError("CAN-E005", f"esperado ',' ou ']' em {path}")

    def _parse_string(self, path: str, *, is_key: bool) -> str:
        self.pos += 1
        chars: list[str] = []
        while self.pos < self.length:
            ch = self.src[self.pos]
            if ch == '"':
                self.pos += 1
                result = "".join(chars)
                byte_len = len(result.encode("utf-8"))
                if is_key and byte_len > MAX_KEY_BYTES:
                    raise HardwareC14nRejectionError(
                        "CAN-E022", f"chave excede {MAX_KEY_BYTES} bytes UTF-8 em {path}"
                    )
                if not is_key and byte_len > MAX_STRING_BYTES:
                    raise HardwareC14nRejectionError(
                        "CAN-E021", f"string excede {MAX_STRING_BYTES} bytes UTF-8 em {path}"
                    )
                if not is_unicode_nfc(result):
                    raise HardwareC14nRejectionError(
                        "CAN-E004", f"string fora de Unicode 15.1.0 NFC em {path}"
                    )
                return result
            if ch == "\\":
                self.pos += 1
                if self.pos >= self.length:
                    raise HardwareC14nRejectionError("CAN-E005", "escape JSON truncado")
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
                                "CAN-E003", f"high surrogate isolado U+{unit:04X}"
                            )
                        self.pos += 2
                        low = self._parse_hex4()
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise HardwareC14nRejectionError(
                                "CAN-E003", f"low surrogate inválido U+{low:04X}"
                            )
                        scalar = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                        chars.append(chr(scalar))
                    elif 0xDC00 <= unit <= 0xDFFF:
                        raise HardwareC14nRejectionError(
                            "CAN-E003", f"low surrogate isolado U+{unit:04X}"
                        )
                    else:
                        chars.append(chr(unit))
                else:
                    raise HardwareC14nRejectionError("CAN-E005", f"escape inválido '\\{esc}'")
            elif ord(ch) <= 0x1F:
                raise HardwareC14nRejectionError(
                    "CAN-E005", f"caractere de controle sem escape U+{ord(ch):04X}"
                )
            else:
                if 0xD800 <= ord(ch) <= 0xDFFF:
                    raise HardwareC14nRejectionError(
                        "CAN-E003", f"surrogate isolado literal U+{ord(ch):04X}"
                    )
                chars.append(ch)
                self.pos += 1
        raise HardwareC14nRejectionError("CAN-E005", f"string não terminada em {path}")

    def _parse_hex4(self) -> int:
        if self.pos + 4 > self.length:
            raise HardwareC14nRejectionError("CAN-E005", "escape \\uXXXX truncado")
        chunk = self.src[self.pos : self.pos + 4]
        try:
            val = int(chunk, 16)
        except ValueError as err:
            raise HardwareC14nRejectionError("CAN-E005", f"hex inválido '{chunk}'") from err
        self.pos += 4
        return val

    def _parse_number(self, path: str) -> int:
        start = self.pos
        if self.src.startswith("-NaN", start) or self.src.startswith("-Infinity", start):
            raise HardwareC14nRejectionError("CAN-E012", f"literal não-finito em {path}")
        while self.pos < self.length and self.src[self.pos] in "-+0123456789.eE":
            self.pos += 1
        token = self.src[start : self.pos]
        if (
            token == "-0"
            or token.startswith("-0.")
            or token.startswith("-0e")
            or token.startswith("-0E")
        ):
            raise HardwareC14nRejectionError("CAN-E008", f"zero negativo proibido em {path}")
        if "." in token or "e" in token or "E" in token:
            raise HardwareC14nRejectionError(
                "CAN-E009", f"ponto flutuante/expoente proibido em {path}: {token}"
            )
        digits = token[1:] if token.startswith("-") else token
        if not digits or not digits.isdigit():
            raise HardwareC14nRejectionError(
                "CAN-E005", f"token numérico inválido em {path}: {token!r}"
            )
        if len(digits) > 1 and digits.startswith("0"):
            raise HardwareC14nRejectionError(
                "CAN-E011", f"zero à esquerda proibido em {path}: {token}"
            )
        val = int(token)
        if val < SAFE_INT_MIN or val > SAFE_INT_MAX:
            raise HardwareC14nRejectionError(
                "CAN-E010", f"inteiro fora de [-(2^53-1), 2^53-1] em {path}: {token}"
            )
        return val


def validate_hardware_semantic_fields(
    node: Any,
    *,
    set_fields: frozenset[str] = DEFAULT_SET_FIELDS,
    path: str = "$",
) -> None:
    """Valida grandezas físicas (*_qty_dec), timestamps (*_at_utc) e campos-conjunto."""
    if isinstance(node, dict):
        for key, value in node.items():
            child_path = f"{path}.{key}"
            if key.endswith("_qty_dec"):
                if not isinstance(value, str):
                    raise HardwareC14nRejectionError(
                        "CAN-E013", f"{child_path} deve ser string decimal canônica"
                    )
                validate_physical_decimal_string(value, child_path)
            elif key.endswith("_at_utc"):
                if not isinstance(value, str):
                    raise HardwareC14nRejectionError(
                        "CAN-E014", f"{child_path} deve ser string timestamp UTC"
                    )
                validate_utc_timestamp(value, child_path)
            elif key in set_fields:
                if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
                    raise HardwareC14nRejectionError(
                        "CAN-E005", f"campo-conjunto {child_path} deve ser array de strings"
                    )
                if len(set(value)) != len(value):
                    raise HardwareC14nRejectionError(
                        "CAN-E016", f"elemento duplicado em campo-conjunto {child_path}"
                    )
            else:
                validate_hardware_semantic_fields(value, set_fields=set_fields, path=child_path)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            validate_hardware_semantic_fields(item, set_fields=set_fields, path=f"{path}[{idx}]")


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


def serialize_hardware_jcs(
    value: Any,
    *,
    set_fields: frozenset[str] = DEFAULT_SET_FIELDS,
    field_name: str | None = None,
) -> str:
    """Serializa para RFC 8785 JCS (chaves UTF-16, arrays preservados, set_fields por UTF-8)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if value < SAFE_INT_MIN or value > SAFE_INT_MAX:
            raise HardwareC14nRejectionError(
                "CAN-E010", f"inteiro fora de [-(2^53-1), 2^53-1]: {value}"
            )
        return str(value)
    if isinstance(value, str):
        return serialize_jcs_string(value)
    if isinstance(value, list):
        items = value
        if field_name in set_fields:
            items = sorted(value, key=lambda item: item.encode("utf-8"))
        return (
            "["
            + ",".join(serialize_hardware_jcs(item, set_fields=set_fields) for item in items)
            + "]"
        )
    if isinstance(value, dict):
        sorted_keys = sorted(value.keys(), key=utf16_code_unit_key)
        parts = [
            f"{serialize_jcs_string(k)}:{serialize_hardware_jcs(value[k], set_fields=set_fields, field_name=k)}"
            for k in sorted_keys
        ]
        return "{" + ",".join(parts) + "}"
    raise HardwareC14nRejectionError("CAN-E009", f"tipo numérico não permitido: {type(value)}")


def canonicalize_hardware_document(
    raw_bytes: bytes,
    *,
    strip_envelope_fields: bool = False,
    set_fields: frozenset[str] = DEFAULT_SET_FIELDS,
) -> tuple[bytes, str, str]:
    """Executa canonicalização fail-closed e retorna (canon_bytes, jcs_sha256, document_digest)."""
    if len(raw_bytes) > MAX_DOCUMENT_BYTES:
        raise HardwareC14nRejectionError(
            "CAN-E017", f"documento com {len(raw_bytes)} bytes excede {MAX_DOCUMENT_BYTES}"
        )
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise HardwareC14nRejectionError("CAN-E002", "BOM UTF-8 proibido")
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as err:
        raise HardwareC14nRejectionError("CAN-E001", str(err)) from err

    parsed = StrictHardwareJsonParser(text).parse(require_root_object=True)
    if strip_envelope_fields:
        digest_input = {k: v for k, v in parsed.items() if k not in EXCLUDED_ENVELOPE_FIELDS}
    else:
        for field in EXCLUDED_ENVELOPE_FIELDS:
            if field in parsed:
                raise HardwareC14nRejectionError(
                    "CAN-E023",
                    f"campo de envelope '{field}' proibido na entrada de digest documental",
                )
        digest_input = parsed

    validate_hardware_semantic_fields(digest_input, set_fields=set_fields)
    canon_bytes = serialize_hardware_jcs(digest_input, set_fields=set_fields).encode("utf-8")
    jcs_sha256 = hashlib.sha256(canon_bytes).hexdigest()
    document_digest = hashlib.sha256(DOC_DIGEST_PREFIX + canon_bytes).hexdigest()
    return canon_bytes, jcs_sha256, document_digest


def compute_binary_artifact_digest(original_file_bytes: bytes) -> str:
    """Calcula SHA256(ORIGINAL_FILE_BYTES) para artefatos binários brutos."""
    return hashlib.sha256(original_file_bytes).hexdigest()


def encode_lp32(text: str, field_name: str) -> bytes:
    """Codifica LP32(x) = UINT32_BE(len(UTF8(x))) || UTF8(x)."""
    if not text:
        raise HardwareC14nRejectionError(
            "CAN-E025", f"campo LP32 '{field_name}' não pode ser vazio"
        )
    if not is_unicode_nfc(text):
        raise HardwareC14nRejectionError("CAN-E004", f"campo LP32 '{field_name}' fora de NFC")
    raw = text.encode("utf-8")
    if len(raw) > MAX_LP32_FIELD_BYTES:
        raise HardwareC14nRejectionError(
            "CAN-E025", f"campo LP32 '{field_name}' excede {MAX_LP32_FIELD_BYTES} bytes"
        )
    return len(raw).to_bytes(4, "big") + raw


def build_hardware_signing_preimage(
    *,
    purpose: str,
    schema_id: str,
    schema_version: str,
    document_digest_hex: str,
    allowed_domains: set[tuple[str, str, str]],
) -> bytes:
    """Monta ARKHE:HARDWARE:SIGNATURE:V1\\x00 || LP32(purpose, schema_id, schema_version) || document_digest."""
    lp_purpose = encode_lp32(purpose, "purpose")
    lp_schema_id = encode_lp32(schema_id, "schema_id")
    lp_schema_version = encode_lp32(schema_version, "schema_version")
    if (purpose, schema_id, schema_version) not in allowed_domains:
        raise HardwareC14nRejectionError(
            "CAN-E024",
            f"domínio de assinatura não autorizado: ({purpose!r}, {schema_id!r}, {schema_version!r})",
        )
    if not SHA256_HEX_RE.match(document_digest_hex):
        raise HardwareC14nRejectionError(
            "CAN-E027", "document_digest deve ser SHA-256 em hex minúsculo de 64 caracteres"
        )
    return (
        SIG_MAGIC_PREFIX
        + lp_purpose
        + lp_schema_id
        + lp_schema_version
        + bytes.fromhex(document_digest_hex)
    )


def _ed25519_recover_x(y: int, sign: int) -> int:
    if y >= _ED25519_P:
        raise HardwareC14nRejectionError("CAN-E026", "coordenada y >= p em chave/ponto Ed25519")
    y2 = (y * y) % _ED25519_P
    u = (y2 - 1) % _ED25519_P
    v = (_ED25519_D * y2 + 1) % _ED25519_P
    x2 = (u * pow(v, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    if x2 == 0:
        if sign == 1:
            raise HardwareC14nRejectionError("CAN-E026", "ponto Ed25519 inválido (x=0, sinal=1)")
        return 0
    x = pow(x2, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - x2) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if (x * x - x2) % _ED25519_P != 0:
        raise HardwareC14nRejectionError("CAN-E026", "ponto fora da curva Edwards25519")
    if (x & 1) != sign:
        x = _ED25519_P - x
    return x


def _ed25519_decode_point(raw: bytes) -> tuple[int, int, int, int]:
    if len(raw) != 32:
        raise HardwareC14nRejectionError("CAN-E026", "ponto Ed25519 deve ter 32 bytes")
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


_ED25519_BY = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_BX = _ed25519_recover_x(_ED25519_BY, 0)
_ED25519_BASE_POINT: tuple[int, int, int, int] = (
    _ED25519_BX,
    _ED25519_BY,
    1,
    (_ED25519_BX * _ED25519_BY) % _ED25519_P,
)


def verify_ed25519_pure(public_key: bytes, message: bytes, signature: bytes) -> None:
    """Verifica assinatura PureEdDSA Ed25519 (RFC 8032, S canônico < L) em Python puro."""
    if len(public_key) != 32:
        raise HardwareC14nRejectionError("CAN-E026", "chave pública Ed25519 deve ter 32 bytes")
    if len(signature) != 64:
        raise HardwareC14nRejectionError("CAN-E026", "assinatura Ed25519 deve ter 64 bytes")
    s_scalar = int.from_bytes(signature[32:], "little")
    if s_scalar >= _ED25519_L:
        raise HardwareC14nRejectionError("CAN-E026", "assinatura Ed25519 maleável: escalar S >= L")
    point_a = _ed25519_decode_point(public_key)
    r_bytes = signature[:32]
    point_r = _ed25519_decode_point(r_bytes)
    h_digest = hashlib.sha512(r_bytes + public_key + message).digest()
    k_scalar = int.from_bytes(h_digest, "little") % _ED25519_L
    lhs = _ed25519_scalar_mult(s_scalar, _ED25519_BASE_POINT)
    rhs = _ed25519_point_add(point_r, _ed25519_scalar_mult(k_scalar, point_a))
    if not _ed25519_point_equal(lhs, rhs):
        raise HardwareC14nRejectionError(
            "CAN-E027", "verificação Ed25519 falhou sobre preimage LP32"
        )


def materialize_limit_payload(generator: dict[str, Any]) -> bytes:
    """Constrói deterministicamente payloads sintéticos de violação de limites estruturais."""
    gen_type = generator["type"]
    if gen_type == "exceed_document_bytes":
        target = int(generator["target_bytes"])
        prefix = b'{"pad":"'
        suffix = b'"}'
        fill_len = target - len(prefix) - len(suffix)
        return prefix + (b"a" * fill_len) + suffix
    if gen_type == "exceed_nesting_depth":
        depth = int(generator["depth"])
        return (('{"n":' * depth) + "1" + ("}" * depth)).encode("utf-8")
    if gen_type == "exceed_object_properties":
        count = int(generator["property_count"])
        body = ",".join(f'"k{i}":1' for i in range(count))
        return ("{" + body + "}").encode("utf-8")
    if gen_type == "exceed_array_items":
        count = int(generator["item_count"])
        body = ",".join("0" for _ in range(count))
        return ('{"arr":[' + body + "]}").encode("utf-8")
    if gen_type == "exceed_string_bytes":
        size = int(generator["string_bytes"])
        return ('{"s":"' + ("x" * size) + '"}').encode("utf-8")
    if gen_type == "exceed_key_bytes":
        size = int(generator["key_bytes"])
        return ('{"' + ("k" * size) + '":1}').encode("utf-8")
    raise ValueError(f"FAIL_CLOSED: gerador desconhecido: {gen_type!r}")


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


def get_allowed_signing_domains(contract: dict[str, Any]) -> set[tuple[str, str, str]]:
    return {
        (dom["purpose"], dom["schema_id"], dom["schema_version"])
        for dom in contract["hardware_signature_envelope"]["signing_domains"]
    }


# ---------------------------------------------------------------------------
# Teste consumidor obrigatório: CAN-T001..CAN-T032 (fail-closed)
# ---------------------------------------------------------------------------


def test_canonicalization_vectors_can_t001_t032_fail_closed() -> None:
    """Recalcula SHA-256/Ed25519 e valida rejeição fail-closed de todos os 32 vetores CAN-T001..T032."""
    contract = load_contract()
    set_fields = frozenset(contract["array_semantics"]["set_fields"])
    allowed_domains = get_allowed_signing_domains(contract)
    envelope_validator = jsonschema.Draft202012Validator(
        contract["hardware_signature_envelope"]["envelope_schema"]
    )

    vectors_block = contract["test_vectors"]
    vectors = vectors_block["vectors"]
    expected_ids = [f"CAN-T{i:03d}" for i in range(1, 33)]
    assert vectors_block["total_vectors"] == 32
    assert [v["id"] for v in vectors] == expected_ids

    by_id = {v["id"]: v for v in vectors}

    for vec in vectors:
        vec_id = vec["id"]
        kind = vec["kind"]
        if kind == "positive":
            strip_env = bool(vec.get("strip_envelope_fields", False))
            canon_bytes, jcs_sha256, doc_digest = canonicalize_hardware_document(
                vec["input_json"].encode("utf-8"),
                strip_envelope_fields=strip_env,
                set_fields=set_fields,
            )
            assert canon_bytes.decode("utf-8") == vec["canonical_jcs_utf8"], vec_id
            assert canon_bytes.hex() == vec["canonical_jcs_hex"], vec_id
            assert jcs_sha256 == vec["jcs_sha256"], vec_id
            assert doc_digest == vec["document_digest_sha256"], vec_id
            assert SHA256_HEX_RE.match(doc_digest), vec_id
            assert doc_digest != jcs_sha256, vec_id

            # Idempotência obrigatória
            recanon, rejcs, redoc = canonicalize_hardware_document(
                canon_bytes,
                strip_envelope_fields=False,
                set_fields=set_fields,
            )
            assert recanon == canon_bytes, vec_id
            assert rejcs == jcs_sha256, vec_id
            assert redoc == doc_digest, vec_id

            if "binary_artifact_sample_hex" in vec:
                bin_bytes = bytes.fromhex(vec["binary_artifact_sample_hex"])
                bin_digest = compute_binary_artifact_digest(bin_bytes)
                assert bin_digest == vec["binary_artifact_sha256"], vec_id
                assert bin_digest != doc_digest, vec_id

            if "hardware_signature_envelope" in vec:
                env = vec["hardware_signature_envelope"]
                envelope_validator.validate(env)
                assert env["document_digest"] == doc_digest, vec_id
                preimage = build_hardware_signing_preimage(
                    purpose=env["purpose"],
                    schema_id=env["schema_id"],
                    schema_version=env["schema_version"],
                    document_digest_hex=env["document_digest"],
                    allowed_domains=allowed_domains,
                )
                assert len(preimage) == vec["signing_preimage_byte_length"], vec_id
                assert preimage.hex() == vec["signing_preimage_hex"], vec_id
                assert hashlib.sha256(preimage).hexdigest() == vec["signing_preimage_sha256"], (
                    vec_id
                )
                verify_ed25519_pure(
                    public_key=bytes.fromhex(env["public_key_hex"]),
                    message=preimage,
                    signature=bytes.fromhex(env["signature_hex"]),
                )

            if "nine_domain_signatures" in vec:
                nine = vec["nine_domain_signatures"]
                assert len(nine) == 9, vec_id
                pub_bytes = bytes.fromhex(vec["ed25519_public_key_hex"])
                seen_preimage_hashes: set[str] = set()
                seen_signatures: set[str] = set()
                for dom_id, entry in nine.items():
                    preimage = build_hardware_signing_preimage(
                        purpose=entry["purpose"],
                        schema_id=entry["schema_id"],
                        schema_version=entry["schema_version"],
                        document_digest_hex=doc_digest,
                        allowed_domains=allowed_domains,
                    )
                    assert len(preimage) == entry["preimage_byte_length"], dom_id
                    pre_sha = hashlib.sha256(preimage).hexdigest()
                    assert pre_sha == entry["preimage_sha256"], dom_id
                    verify_ed25519_pure(
                        public_key=pub_bytes,
                        message=preimage,
                        signature=bytes.fromhex(entry["signature_hex"]),
                    )
                    seen_preimage_hashes.add(pre_sha)
                    seen_signatures.add(entry["signature_hex"])
                assert len(seen_preimage_hashes) == 9, vec_id
                assert len(seen_signatures) == 9, vec_id
        else:
            expected_err = vec["expected_error"]
            if vec["category"] == "ed25519_malleable_s_scalar":
                src = by_id[vec["source_vector_ref"]]
                env = src["hardware_signature_envelope"]
                sig_bytes = bytearray(bytes.fromhex(env["signature_hex"]))
                malleable_s = int.from_bytes(sig_bytes[32:], "little") + _ED25519_L
                sig_bytes[32:] = malleable_s.to_bytes(32, "little")
                with pytest.raises(HardwareC14nRejectionError) as exc_info:
                    verify_ed25519_pure(
                        public_key=bytes.fromhex(env["public_key_hex"]),
                        message=bytes.fromhex(src["signing_preimage_hex"]),
                        signature=bytes(sig_bytes),
                    )
                assert exc_info.value.code == expected_err, vec_id
            else:
                if "input_raw_hex" in vec:
                    raw_payload = bytes.fromhex(vec["input_raw_hex"])
                elif "generator" in vec:
                    raw_payload = materialize_limit_payload(vec["generator"])
                else:
                    raw_text = vec.get("input_json") or vec["input_json_escaped"]
                    raw_payload = raw_text.encode("utf-8")

                with pytest.raises(HardwareC14nRejectionError) as exc_info:
                    canonicalize_hardware_document(
                        raw_payload,
                        strip_envelope_fields=False,
                        set_fields=set_fields,
                    )
                assert exc_info.value.code == expected_err, (
                    f"{vec_id}: esperado {expected_err}, obtido {exc_info.value.code}"
                )


# ---------------------------------------------------------------------------
# Testes de contrato, travas epistêmicas, catálogos e 9 domínios
# ---------------------------------------------------------------------------


def test_epistemic_locks_and_readonly_composition_over_aos_json_c14n_1() -> None:
    """Garante interface antes da implementação e composição somente leitura sobre AOS-JSON-C14N-1."""
    contract = load_contract()
    parent = load_parent_profile()

    assert contract["contract_id"] == "ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1"
    assert contract["profile_id"] == "ARKHE-HARDWARE-C14N-1"

    parent_ref = contract["parent_profile_ref"]
    assert parent_ref["profile_id"] == parent["profile_id"] == "AOS-JSON-C14N-1"
    assert parent_ref["path"] == PARENT_PROFILE_REL_PATH.as_posix()
    assert parent_ref["composition_mode"] == "READ_ONLY"

    epistemic = contract["epistemic_state"]
    assert epistemic["CANONICALIZATION_PROFILE"] == "SPECIFIED_DRAFT"
    assert epistemic["CRYPTO_IMPLEMENTATION"] == "NOT_SELECTED"
    assert epistemic["IMPLEMENTATION"] == "NOT_AUTHORIZED"
    assert epistemic["FIXTURE_GENERATION"] == "NOT_AUTHORIZED"
    assert epistemic["FREEZE"] == "NOT_AUTHORIZED"

    assert contract["unicode_policy"]["pinned_version"] == "15.1.0"
    assert contract["unicode_policy"]["normalization_form"] == "NFC"
    assert contract["unicode_policy"]["silent_normalization_forbidden"] is True

    limits = contract["resource_limits"]
    assert limits["max_document_bytes"] == MAX_DOCUMENT_BYTES
    assert limits["max_nesting_depth"] == MAX_NESTING_DEPTH
    assert limits["max_object_properties"] == MAX_OBJECT_PROPERTIES
    assert limits["max_array_items"] == MAX_ARRAY_ITEMS
    assert limits["max_string_bytes"] == MAX_STRING_BYTES
    assert limits["max_key_bytes"] == MAX_KEY_BYTES


def test_catalogs_can_i01_i14_t01_t12_e001_e027_and_nine_domains() -> None:
    """Valida completude fechada de CAN-I01..I14, CAN-T01..T12, CAN-E001..E027 e 9 domínios."""
    contract = load_contract()

    invariants = contract["invariants"]
    assert [i["id"] for i in invariants] == [f"CAN-I{n:02d}" for n in range(1, 15)]

    threats = contract["threats"]
    assert [t["id"] for t in threats] == [f"CAN-T{n:02d}" for n in range(1, 13)]

    error_codes = contract["error_codes"]
    assert [e["code"] for e in error_codes] == [f"CAN-E{n:03d}" for n in range(1, 28)]
    assert len({e["name"] for e in error_codes}) == 27

    inv_ids = {i["id"] for i in invariants}
    err_ids = {e["code"] for e in error_codes}
    for threat in threats:
        assert threat["mitigated_by"]
        assert set(threat["mitigated_by"]).issubset(inv_ids)
        assert threat["error_codes"]
        assert set(threat["error_codes"]).issubset(err_ids)

    sig_env = contract["hardware_signature_envelope"]
    domains = sig_env["signing_domains"]
    assert sig_env["signing_domains_count"] == 9
    assert len(domains) == 9
    assert [d["id"] for d in domains] == [f"HW-SIG-DOM-{n:02d}" for n in range(1, 10)]
    assert len({d["purpose"] for d in domains}) == 9
    assert sig_env["envelope_schema"]["additionalProperties"] is False


def test_signature_domain_confusion_lp32_boundary_shift_and_envelope_schema() -> None:
    """Rejeita confusão de domínio, shift de fronteira LP32, campos extras e envelope na entrada."""
    contract = load_contract()
    allowed_domains = get_allowed_signing_domains(contract)
    by_id = {v["id"]: v for v in contract["test_vectors"]["vectors"]}
    t009 = by_id["CAN-T009"]
    env = t009["hardware_signature_envelope"]

    # CAN-E024: domínio desconhecido
    with pytest.raises(HardwareC14nRejectionError) as dom_err:
        build_hardware_signing_preimage(
            purpose="HARDWARE_UNKNOWN_DOMAIN",
            schema_id=env["schema_id"],
            schema_version=env["schema_version"],
            document_digest_hex=env["document_digest"],
            allowed_domains=allowed_domains,
        )
    assert dom_err.value.code == "CAN-E024"

    # CAN-E025: campo LP32 vazio
    with pytest.raises(HardwareC14nRejectionError) as lp_err:
        build_hardware_signing_preimage(
            purpose="",
            schema_id=env["schema_id"],
            schema_version=env["schema_version"],
            document_digest_hex=env["document_digest"],
            allowed_domains=allowed_domains,
        )
    assert lp_err.value.code == "CAN-E025"

    # CAN-E027: assinatura de DOM-01 rejeitada contra preimage de DOM-02 (cross-domain replay)
    dom02 = contract["hardware_signature_envelope"]["signing_domains"][1]
    preimage_dom02 = build_hardware_signing_preimage(
        purpose=dom02["purpose"],
        schema_id=dom02["schema_id"],
        schema_version=dom02["schema_version"],
        document_digest_hex=env["document_digest"],
        allowed_domains=allowed_domains,
    )
    assert preimage_dom02.hex() != t009["signing_preimage_hex"]
    with pytest.raises(HardwareC14nRejectionError) as mismatch_err:
        verify_ed25519_pure(
            public_key=bytes.fromhex(env["public_key_hex"]),
            message=preimage_dom02,
            signature=bytes.fromhex(env["signature_hex"]),
        )
    assert mismatch_err.value.code == "CAN-E027"

    # CAN-E023: campo de envelope presente quando strip_envelope_fields=False
    with pytest.raises(HardwareC14nRejectionError) as env_err:
        canonicalize_hardware_document(
            b'{"artifact_id":"x","document_digest":"' + b"0" * 64 + b'"}',
            strip_envelope_fields=False,
        )
    assert env_err.value.code == "CAN-E023"

    # additionalProperties: false no envelope_schema
    envelope_validator = jsonschema.Draft202012Validator(
        contract["hardware_signature_envelope"]["envelope_schema"]
    )
    mutated_env = copy.deepcopy(env)
    mutated_env["unexpected_extra_field"] = "forbidden"
    with pytest.raises(jsonschema.ValidationError):
        envelope_validator.validate(mutated_env)


@pytest.mark.parametrize(
    ("raw_json", "expected_code"),
    [
        ('{"x":NaN}', "CAN-E012"),
        ('{"x":Infinity}', "CAN-E012"),
        ('{"x":-Infinity}', "CAN-E012"),
        ('{"x":1e5}', "CAN-E009"),
        ('{"x":-9007199254740992}', "CAN-E010"),
        ('{"a":1,"a":2}', "CAN-E006"),
        ('{"v_qty_dec":"-0"}', "CAN-E013"),
        ('{"v_qty_dec":"+1.5"}', "CAN-E013"),
        ('{"v_qty_dec":"01.5"}', "CAN-E013"),
        ('{"v_qty_dec":"1e3"}', "CAN-E013"),
        ('{"recorded_at_utc":"2026-02-29T00:00:00.000000000Z"}', "CAN-E014"),
        ('{"recorded_at_utc":"2026-06-15T12:00:00Z"}', "CAN-E014"),
        ('{"recorded_at_utc":"2026-06-15T12:00:00.000000000+00:00"}', "CAN-E014"),
        ('{"s":"a\x01b"}', "CAN-E005"),
    ],
)
def test_additional_fail_closed_edge_cases(raw_json: str, expected_code: str) -> None:
    """Cobre bordas extras de sintaxe, não-finitos, decimais físicos e datas de calendário."""
    with pytest.raises(HardwareC14nRejectionError) as exc_info:
        canonicalize_hardware_document(raw_json.encode("utf-8"))
    assert exc_info.value.code == expected_code
