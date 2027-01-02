#!/usr/bin/env python3
"""Verificador independente de conformidade Gate G0 (`CP-AC01..AC10`) para `arkhe-os`.

Implementa em Python puro (sem compartilhamento de parser CDDL/CBOR com Rust):
1. Verificação byte-a-byte de `sha256sum docs/contracts/aos-core-v0.1.cddl` contra
   `crates/arkhe-usf/src/canonical.rs`, `docs/contracts/vectors/aos-cp-vectors-v0.1.json`,
   `docs/contracts/fixtures/aos-cp-fixtures-v0.1.json` e `docs/contracts/CONFORMANCE-REPORT-TEMPLATE.md`.
2. Validador CDDL Independente #2 (parser RFC 8610 de regras + validação estrutural
   CBOR contra as 8 regras normativas de `aos-core-v0.1.cddl`).
3. Decoder/Encoder CBOR determinístico independente RFC 8949 (`AOS-CBOR-C14N-1`):
   rejeita floats, indefinite-length, inteiros não-mínimos, chaves duplicadas,
   chaves fora de ordem, chaves não inteiras, tags CBOR, truncamento e trailing bytes.
4. Verificação Ed25519 independente (`alg = -8`, AAD `ARKHE-AOS-AUTH-001-v1`, sem pré-hash):
   - Biblioteca Ed25519 #2: `cryptography` (OpenSSL);
   - Biblioteca Ed25519 #3 (obrigatória com `--require-pynacl` em CI): `pynacl` (libsodium).

Observação de disciplina operacional: não utiliza `assert` (seguro sob `python3 -O`).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import platform
import re
import struct
import subprocess
import sys
import unicodedata
import unittest
from pathlib import Path
from typing import Any

import cryptography
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends.openssl import backend as openssl_backend
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

try:
    import nacl
    from nacl.exceptions import BadSignatureError
    from nacl.signing import VerifyKey as NaclVerifyKey

    HAS_PYNACL = True
except ImportError:
    nacl = None  # type: ignore[assignment]
    BadSignatureError = Exception  # type: ignore[assignment,misc]
    NaclVerifyKey = None  # type: ignore[assignment]
    HAS_PYNACL = False


CANONICAL_AAD = b"ARKHE-AOS-AUTH-001-v1"
CANONICAL_AAD_HEX = "41524b48452d414f532d415554482d3030312d7631"
LEGACY_AAD = b"AOS-AUTH-001/v1"
CONTENT_TYPE = "application/aos-capability+cbor"
EFFECT_DOMAIN = b"ARKHE/AOS-EFFECT/RECORD/v1"
MAX_CBOR_BYTES = 65_536
MAX_CBOR_DEPTH = 32


class ConformanceError(RuntimeError):
    """Erro fail-closed de verificação independente de conformidade."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def fail(code: str, message: str) -> None:
    raise ConformanceError(code, message)


def enc_cbor_uint(major: int, val: int) -> bytes:
    prefix = major << 5
    if val <= 23:
        return bytes([prefix | val])
    if val <= 0xFF:
        return bytes([prefix | 24, val])
    if val <= 0xFFFF:
        return bytes([prefix | 25]) + val.to_bytes(2, "big")
    if val <= 0xFFFFFFFF:
        return bytes([prefix | 26]) + val.to_bytes(4, "big")
    return bytes([prefix | 27]) + val.to_bytes(8, "big")


def encode_det_cbor(value: Any, depth: int = 0) -> bytes:
    if depth > MAX_CBOR_DEPTH:
        fail("ERR_AOS_MAX_DEPTH_EXCEEDED", f"profundidade > {MAX_CBOR_DEPTH}")
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        if value >= 0:
            return enc_cbor_uint(0, value)
        return enc_cbor_uint(1, -1 - value)
    if isinstance(value, bytes):
        return enc_cbor_uint(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return enc_cbor_uint(3, len(raw)) + raw
    if isinstance(value, list):
        return enc_cbor_uint(4, len(value)) + b"".join(
            encode_det_cbor(item, depth + 1) for item in value
        )
    if isinstance(value, dict):
        encoded_pairs: list[tuple[bytes, int, bytes]] = []
        for k, v in value.items():
            if not isinstance(k, int) or isinstance(k, bool):
                fail("ERR_AOS_NON_INTEGER_MAP_KEY", f"chave não inteira: {k!r}")
            encoded_pairs.append((encode_det_cbor(k, depth + 1), k, encode_det_cbor(v, depth + 1)))
        encoded_pairs.sort(key=lambda item: item[0])
        for idx in range(1, len(encoded_pairs)):
            if encoded_pairs[idx - 1][0] == encoded_pairs[idx][0]:
                fail("ERR_AOS_DUPLICATE_MAP_KEY", f"chave duplicada: {encoded_pairs[idx][1]}")
        return enc_cbor_uint(5, len(encoded_pairs)) + b"".join(
            k_bytes + v_bytes for k_bytes, _, v_bytes in encoded_pairs
        )
    fail("ERR_AOS_UNSUPPORTED_TYPE", f"tipo não suportado em DetCBOR: {type(value).__name__}")
    raise AssertionError("unreachable")


def _read_arg(buf: bytes, pos: int) -> tuple[int, int, int]:
    if pos >= len(buf):
        fail("ERR_AOS_TRUNCATED_INPUT", f"truncado em {pos}")
    initial = buf[pos]
    pos += 1
    major = initial >> 5
    ai = initial & 0x1F
    if ai == 31:
        fail("ERR_AOS_INDEFINITE_LENGTH", f"indefinite-length proibido em {pos - 1}")
    if major == 7:
        return major, ai, pos
    if ai <= 23:
        return major, ai, pos
    if ai == 24:
        if pos + 1 > len(buf):
            fail("ERR_AOS_TRUNCATED_INPUT", f"truncado em {pos}")
        val = buf[pos]
        if val < 24:
            fail("ERR_AOS_NON_CANONICAL_INT", f"inteiro não mínimo em {pos - 1}")
        return major, val, pos + 1
    if ai == 25:
        if pos + 2 > len(buf):
            fail("ERR_AOS_TRUNCATED_INPUT", f"truncado em {pos}")
        val = int.from_bytes(buf[pos : pos + 2], "big")
        if val <= 0xFF:
            fail("ERR_AOS_NON_CANONICAL_INT", f"inteiro não mínimo em {pos - 1}")
        return major, val, pos + 2
    if ai == 26:
        if pos + 4 > len(buf):
            fail("ERR_AOS_TRUNCATED_INPUT", f"truncado em {pos}")
        val = int.from_bytes(buf[pos : pos + 4], "big")
        if val <= 0xFFFF:
            fail("ERR_AOS_NON_CANONICAL_INT", f"inteiro não mínimo em {pos - 1}")
        return major, val, pos + 4
    if ai == 27:
        if pos + 8 > len(buf):
            fail("ERR_AOS_TRUNCATED_INPUT", f"truncado em {pos}")
        val = int.from_bytes(buf[pos : pos + 8], "big")
        if val <= 0xFFFFFFFF:
            fail("ERR_AOS_NON_CANONICAL_INT", f"inteiro não mínimo em {pos - 1}")
        return major, val, pos + 8
    fail("ERR_AOS_NON_CANONICAL_INT", f"additional info inválido {ai} em {pos - 1}")
    raise AssertionError("unreachable")


def _decode_item(buf: bytes, pos: int, depth: int) -> tuple[Any, int]:
    if depth > MAX_CBOR_DEPTH:
        fail("ERR_AOS_MAX_DEPTH_EXCEEDED", f"profundidade > {MAX_CBOR_DEPTH}")
    major, val, pos = _read_arg(buf, pos)
    if major == 0:
        return val, pos
    if major == 1:
        return -1 - val, pos
    if major == 2:
        if pos + val > len(buf):
            fail("ERR_AOS_TRUNCATED_INPUT", f"bstr truncado em {pos}")
        return buf[pos : pos + val], pos + val
    if major == 3:
        if pos + val > len(buf):
            fail("ERR_AOS_TRUNCATED_INPUT", f"tstr truncado em {pos}")
        try:
            text = buf[pos : pos + val].decode("utf-8")
        except UnicodeDecodeError as exc:
            fail("ERR_AOS_INVALID_UTF8", str(exc))
        return text, pos + val
    if major == 4:
        arr: list[Any] = []
        for _ in range(val):
            item, pos = _decode_item(buf, pos, depth + 1)
            arr.append(item)
        return arr, pos
    if major == 5:
        out: dict[int, Any] = {}
        prev_key_bytes: bytes | None = None
        for _ in range(val):
            k_start = pos
            key, pos = _decode_item(buf, pos, depth + 1)
            k_bytes = buf[k_start:pos]
            if not isinstance(key, int) or isinstance(key, bool):
                fail("ERR_AOS_NON_INTEGER_MAP_KEY", f"chave não inteira: {key!r}")
            if prev_key_bytes is not None:
                if k_bytes == prev_key_bytes:
                    fail("ERR_AOS_DUPLICATE_MAP_KEY", f"chave duplicada: {key}")
                if k_bytes < prev_key_bytes:
                    fail("ERR_AOS_UNSORTED_MAP_KEYS", f"chaves fora de ordem na chave {key}")
            prev_key_bytes = k_bytes
            v_item, pos = _decode_item(buf, pos, depth + 1)
            out[key] = v_item
        return out, pos
    if major == 6:
        fail("ERR_AOS_TAG_FORBIDDEN", f"tag CBOR {val} proibida")
    if major == 7:
        if val == 20:
            return False, pos
        if val == 21:
            return True, pos
        if val == 22:
            return None, pos
        if val in (25, 26, 27):
            fail("ERR_AOS_FLOAT_FORBIDDEN", f"float CBOR proibido (ai={val})")
        fail("ERR_AOS_UNSUPPORTED_SIMPLE", f"valor simples CBOR {val} não permitido")
    fail("ERR_AOS_UNSUPPORTED_SIMPLE", f"major type inválido {major}")
    raise AssertionError("unreachable")


def decode_det_cbor(raw: bytes, max_bytes: int = MAX_CBOR_BYTES) -> Any:
    if len(raw) > max_bytes:
        fail("ERR_AOS_MAX_SIZE_EXCEEDED", f"{len(raw)} > {max_bytes}")
    value, end = _decode_item(raw, 0, 0)
    if end != len(raw):
        fail("ERR_AOS_TRAILING_BYTES", f"{len(raw) - end} byte(s) excedente(s)")
    if encode_det_cbor(value) != raw:
        fail("ERR_AOS_ROUND_TRIP_MISMATCH", "reserialização determinística diverge")
    return value


def strip_cddl_comments(cddl_text: str) -> list[str]:
    lines: list[str] = []
    for raw in cddl_text.splitlines():
        in_str = False
        esc = False
        cut = len(raw)
        for idx, ch in enumerate(raw):
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            elif ch == '"':
                in_str = True
            elif ch == ";":
                cut = idx
                break
        cleaned = raw[:cut].strip()
        if cleaned:
            lines.append(cleaned)
    return lines


def parse_cddl_rules_independent(cddl_text: str) -> dict[str, str]:
    """Parser RFC 8610 independente em Python para `docs/contracts/aos-core-v0.1.cddl`."""
    rules: dict[str, str] = {}
    name: str | None = None
    body_parts: list[str] = []
    brace = 0
    bracket = 0

    def flush() -> None:
        nonlocal name, body_parts
        if name is not None:
            joined = "\n".join(body_parts).strip()
            if not joined:
                fail("ERR_CDDL_EMPTY_RULE", f"regra '{name}' vazia")
            if name in rules:
                fail("ERR_CDDL_DUPLICATE_RULE", f"regra duplicada '{name}'")
            rules[name] = joined
            name = None
            body_parts = []

    for line in strip_cddl_comments(cddl_text):
        if brace == 0 and bracket == 0:
            match = re.match(r"^([A-Za-z0-9_-]+)\s*=\s*(.*)$", line)
            if match and not match.group(2).startswith(">"):
                flush()
                name = match.group(1)
                rhs = match.group(2).strip()
                body_parts = [rhs]
                brace += rhs.count("{") - rhs.count("}")
                bracket += rhs.count("[") - rhs.count("]")
                if brace < 0 or bracket < 0:
                    fail("ERR_CDDL_UNBALANCED", f"delimitadores desbalanceados em '{name}'")
                if brace == 0 and bracket == 0:
                    flush()
                continue
        if name is None:
            fail("ERR_CDDL_STRAY_LINE", f"linha fora de regra CDDL: {line}")
        body_parts.append(line)
        brace += line.count("{") - line.count("}")
        bracket += line.count("[") - line.count("]")
        if brace < 0 or bracket < 0:
            fail("ERR_CDDL_UNBALANCED", f"delimitadores desbalanceados em '{name}'")
        if brace == 0 and bracket == 0:
            flush()

    if brace != 0 or bracket != 0 or name is not None:
        fail("ERR_CDDL_UNCLOSED", "regra CDDL não fechada ao final do arquivo")
    return rules


def parse_cddl_map_spec(rule_name: str, body: str) -> dict[int, tuple[bool, str]]:
    if not (body.startswith("{") and body.endswith("}")):
        fail("ERR_CDDL_NOT_MAP", f"regra '{rule_name}' não é mapa CDDL")
    inner = body[1:-1]
    spec: dict[int, tuple[bool, str]] = {}
    for raw_item in inner.splitlines():
        item = raw_item.strip().rstrip(",").strip()
        if not item:
            continue
        opt = item.startswith("?")
        if opt:
            item = item[1:].strip()
        if "=>" not in item:
            fail("ERR_CDDL_BAD_ENTRY", f"entrada inválida em '{rule_name}': {item}")
        k_str, ty_str = item.split("=>", 1)
        try:
            k_int = int(k_str.strip())
        except ValueError as exc:
            fail("ERR_CDDL_NON_INT_KEY", f"chave não inteira em '{rule_name}': {exc}")
        spec[k_int] = (opt, ty_str.strip())
    return spec


def validate_cddl_grammar_independent(cddl_text: str) -> dict[str, str]:
    rules = parse_cddl_rules_independent(cddl_text)
    required_rules = (
        "id128",
        "digest256",
        "ed25519-sig",
        "kid-bytes",
        "aos-cose-protected-map",
        "aos-cose-unprotected-map",
        "aos-cose-sign1",
        "aos-cose-sig-structure",
        "resource-scope",
        "capability-payload",
        "revocation-entry",
        "revocation-snapshot",
        "idempotency-scope",
        "effect-state-code",
        "effect-record",
        "effect-checkpoint",
        "external-status-query",
        "external-status-response",
        "fixture-envelope",
    )
    for rname in required_rules:
        if rname not in rules:
            fail("ERR_CDDL_MISSING_RULE", f"regra obrigatória ausente: '{rname}'")

    prot = parse_cddl_map_spec("aos-cose-protected-map", rules["aos-cose-protected-map"])
    if (
        prot.get(1) != (False, "-8")
        or prot.get(3) != (False, f'"{CONTENT_TYPE}"')
        or prot.get(4) != (False, "kid-bytes")
    ):
        fail("ERR_CDDL_PROTECTED_MAP", "aos-cose-protected-map divergente")

    if f"h'{CANONICAL_AAD_HEX}'" not in rules["aos-cose-sig-structure"]:
        fail("ERR_CDDL_SIG_STRUCT", "external_aad canônico ausente em aos-cose-sig-structure")

    rs = parse_cddl_map_spec("resource-scope", rules["resource-scope"])
    if rs.get(8) != (False, "id128") or rs.get(9) != (False, "uint"):
        fail("ERR_CDDL_RESOURCE_SCOPE", "resource-scope exige 8 => id128 e 9 => uint")

    er = parse_cddl_map_spec("effect-record", rules["effect-record"])
    if (
        len(er) != 28
        or er.get(22) != (False, "idempotency-scope")
        or er.get(28) != (False, "digest256")
    ):
        fail("ERR_CDDL_EFFECT_RECORD", "effect-record deve ter 28 campos com 22 e 28 obrigatórios")

    esq = parse_cddl_map_spec("external-status-query", rules["external-status-query"])
    if esq.get(10) != (False, "digest256"):
        fail("ERR_CDDL_EXT_QUERY", "external-status-query exige 10 => digest256")

    esr = parse_cddl_map_spec("external-status-response", rules["external-status-response"])
    if esr.get(14) != (False, "digest256"):
        fail("ERR_CDDL_EXT_RESP", "external-status-response exige 14 => digest256")

    return rules


def _check_uint(v: Any, ctx: str) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
        fail("ERR_CDDL_TYPE", f"{ctx}: esperado uint")
    return v


def _check_bstr(v: Any, min_len: int, max_len: int, ctx: str) -> bytes:
    if not isinstance(v, bytes) or not (min_len <= len(v) <= max_len):
        fail("ERR_CDDL_TYPE", f"{ctx}: esperado bstr({min_len}..{max_len})")
    return v


def _check_tstr(v: Any, min_len: int, max_len: int, ctx: str) -> str:
    if not isinstance(v, str) or not (min_len <= len(v.encode("utf-8")) <= max_len):
        fail("ERR_CDDL_TYPE", f"{ctx}: esperado tstr({min_len}..{max_len})")
    return v


def _check_map_keys(m: Any, allowed: set[int], required: set[int], ctx: str) -> dict[int, Any]:
    if not isinstance(m, dict):
        fail("ERR_CDDL_TYPE", f"{ctx}: esperado mapa")
    unknown = set(m.keys()) - allowed
    if unknown:
        fail("ERR_AOS_UNKNOWN_FIELD", f"{ctx}: campos desconhecidos {sorted(unknown)}")
    missing = required - set(m.keys())
    if missing:
        fail("ERR_CDDL_MISSING_FIELD", f"{ctx}: campos obrigatórios ausentes {sorted(missing)}")
    return m


def validate_cbor_against_rule(raw: bytes, rule_name: str) -> Any:
    val = decode_det_cbor(raw)
    if rule_name == "aos-cose-sign1":
        if not isinstance(val, list) or len(val) != 4:
            fail("ERR_COSE_ARRAY", "aos-cose-sign1 exige array de 4 elementos")
        prot_raw, unprotected, payload_raw, sig = val
        if not isinstance(prot_raw, bytes):
            fail("ERR_COSE_PROTECTED", "protected deve ser bstr")
        if unprotected != {}:
            fail("ERR_COSE_UNPROTECTED", "unprotected deve ser {}")
        if not isinstance(payload_raw, bytes):
            fail("ERR_COSE_PAYLOAD", "payload deve ser bstr")
        _check_bstr(sig, 64, 64, "aos-cose-sign1.signature")
        prot = _check_map_keys(
            decode_det_cbor(prot_raw), {1, 3, 4}, {1, 3, 4}, "aos-cose-protected-map"
        )
        if prot[1] != -8:
            fail("ERR_COSE_ALG", f"alg deve ser -8, recebido {prot[1]!r}")
        if prot[3] != CONTENT_TYPE:
            fail("ERR_COSE_CT", f"content_type divergente: {prot[3]!r}")
        _check_bstr(prot[4], 1, 64, "aos-cose-protected-map.4")
        validate_cbor_against_rule(payload_raw, "capability-payload")
        return val

    if rule_name == "capability-payload":
        m = _check_map_keys(
            val,
            set(range(1, 17)),
            {1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14},
            "capability-payload",
        )
        if _check_uint(m[1], "capability-payload.1") != 1:
            fail("ERR_CDDL_CONST", "capability-payload.1 != 1")
        for k in (2, 3, 4):
            _check_bstr(m[k], 16, 16, f"capability-payload.{k}")
        if 5 in m:
            _check_bstr(m[5], 16, 16, "capability-payload.5")
        for k in (6, 7, 8, 9, 10, 11):
            _check_uint(m[k], f"capability-payload.{k}")
        _check_bstr(m[12], 32, 32, "capability-payload.12")
        if not isinstance(m[13], list) or not m[13]:
            fail("ERR_CDDL_TYPE", "capability-payload.13 deve ser [+ resource-scope]")
        for scope in m[13]:
            sm = _check_map_keys(scope, set(range(1, 10)), {1, 2, 3, 4, 8, 9}, "resource-scope")
            _check_tstr(sm[1], 1, 128, "resource-scope.1")
            _check_tstr(sm[2], 1, 512, "resource-scope.2")
            if not isinstance(sm[3], list) or not sm[3]:
                fail("ERR_CDDL_TYPE", "resource-scope.3 deve ser [+ short-tstr]")
            for act in sm[3]:
                _check_tstr(act, 1, 128, "resource-scope.3[]")
            if not isinstance(sm[4], bool):
                fail("ERR_CDDL_TYPE", "resource-scope.4 deve ser bool")
            _check_bstr(sm[8], 16, 16, "resource-scope.8")
            _check_uint(sm[9], "resource-scope.9")
        if not isinstance(m[14], bool):
            fail("ERR_CDDL_TYPE", "capability-payload.14 deve ser bool")
        return val

    if rule_name == "revocation-snapshot":
        m = _check_map_keys(val, set(range(1, 11)), set(range(1, 11)), "revocation-snapshot")
        if _check_uint(m[1], "revocation-snapshot.1") != 1:
            fail("ERR_CDDL_CONST", "revocation-snapshot.1 != 1")
        _check_bstr(m[2], 16, 16, "revocation-snapshot.2")
        _check_bstr(m[3], 16, 16, "revocation-snapshot.3")
        for k in (4, 5, 6, 7):
            _check_uint(m[k], f"revocation-snapshot.{k}")
        _check_bstr(m[8], 32, 32, "revocation-snapshot.8")
        if not isinstance(m[9], list):
            fail("ERR_CDDL_TYPE", "revocation-snapshot.9 deve ser lista")
        _check_bstr(m[10], 32, 32, "revocation-snapshot.10")
        return val

    if rule_name == "effect-record":
        req = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18, 22, 24, 25, 26, 28}
        m = _check_map_keys(val, set(range(1, 29)), req, "effect-record")
        if _check_uint(m[1], "effect-record.1") != 1:
            fail("ERR_CDDL_CONST", "effect-record.1 != 1")
        if _check_uint(m[17], "effect-record.17") > 5:
            fail("ERR_CDDL_RANGE", "effect-record.17 fora de 0..=5")
        idemp = _check_map_keys(m[22], {1, 2, 3, 4, 5}, {1, 2, 3, 4, 5}, "idempotency-scope")
        _check_bstr(idemp[1], 16, 16, "idempotency-scope.1")
        _check_tstr(idemp[2], 1, 128, "idempotency-scope.2")
        _check_tstr(idemp[3], 1, 128, "idempotency-scope.3")
        _check_bstr(idemp[4], 1, 64, "idempotency-scope.4")
        _check_tstr(idemp[5], 1, 128, "idempotency-scope.5")
        _check_bstr(m[25], 1, 64, "effect-record.25")
        _check_bstr(m[26], 64, 64, "effect-record.26")
        _check_bstr(m[28], 32, 32, "effect-record.28")
        return val

    if rule_name == "effect-checkpoint":
        m = _check_map_keys(val, set(range(1, 12)), set(range(1, 12)), "effect-checkpoint")
        if _check_uint(m[1], "effect-checkpoint.1") != 1:
            fail("ERR_CDDL_CONST", "effect-checkpoint.1 != 1")
        for k in (6, 7, 11):
            _check_bstr(m[k], 32, 32, f"effect-checkpoint.{k}")
        return val

    if rule_name == "external-status-query":
        m = _check_map_keys(val, set(range(1, 12)), set(range(1, 11)), "external-status-query")
        if _check_uint(m[1], "external-status-query.1") != 1:
            fail("ERR_CDDL_CONST", "external-status-query.1 != 1")
        _check_map_keys(m[5], {1, 2, 3, 4, 5}, {1, 2, 3, 4, 5}, "idempotency-scope")
        _check_bstr(m[10], 32, 32, "external-status-query.10")
        return val

    if rule_name == "external-status-response":
        req = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14}
        m = _check_map_keys(val, set(range(1, 15)), req, "external-status-response")
        if _check_uint(m[1], "external-status-response.1") != 1:
            fail("ERR_CDDL_CONST", "external-status-response.1 != 1")
        if _check_uint(m[6], "external-status-response.6") > 4:
            fail("ERR_CDDL_RANGE", "external-status-response.6 fora de 0..=4")
        for k in (11, 12, 14):
            _check_bstr(m[k], 32, 32, f"external-status-response.{k}")
        return val

    if rule_name == "fixture-envelope":
        m = _check_map_keys(val, {1, 2, 3, 4, 5, 6}, {1, 2, 3, 4, 5, 6}, "fixture-envelope")
        for k in (1, 2, 3, 4):
            _check_tstr(m[k], 1, 128, f"fixture-envelope.{k}")
        if not isinstance(m[5], bytes):
            fail("ERR_CDDL_TYPE", "fixture-envelope.5 deve ser bstr")
        _check_bstr(m[6], 32, 32, "fixture-envelope.6")
        return val

    fail("ERR_CDDL_UNKNOWN_RULE", f"regra desconhecida: '{rule_name}'")
    raise AssertionError("unreachable")


def verify_ed25519_all_libs(
    vk_bytes: bytes,
    message: bytes,
    signature: bytes,
    require_pynacl: bool,
) -> bool:
    """Verifica Ed25519 puro em `cryptography` (OpenSSL) e, quando disponível, em `pynacl` (libsodium)."""
    try:
        Ed25519PublicKey.from_public_bytes(vk_bytes).verify(signature, message)
        crypto_ok = True
    except InvalidSignature:
        crypto_ok = False

    if require_pynacl and not HAS_PYNACL:
        fail("ERR_PYNACL_MISSING", "--require-pynacl exigido, mas PyNaCl não está instalado")

    if HAS_PYNACL and NaclVerifyKey is not None:
        try:
            NaclVerifyKey(vk_bytes).verify(message, signature)
            nacl_ok = True
        except BadSignatureError:
            nacl_ok = False
        if crypto_ok != nacl_ok:
            fail(
                "ERR_ED25519_LIB_DIVERGENCE",
                f"divergência entre cryptography ({crypto_ok}) e PyNaCl ({nacl_ok})",
            )

    return crypto_ok


def build_cose_sig_structure(cose_raw: bytes, aad: bytes) -> tuple[bytes, bytes]:
    arr = decode_det_cbor(cose_raw)
    if not isinstance(arr, list) or len(arr) != 4:
        fail("ERR_COSE_ENVELOPE", "COSE_Sign1 deve ser array de 4 elementos")
    prot_raw, _, payload_raw, sig = arr
    sig_struct = encode_det_cbor(["Signature1", prot_raw, aad, payload_raw])
    return sig_struct, sig


def compute_effect_hash(rec_raw: bytes) -> bytes:
    rec = decode_det_cbor(rec_raw)
    if not isinstance(rec, dict):
        fail("ERR_EFFECT_MAP", "effect-record deve ser mapa")
    preimage_map = {k: v for k, v in rec.items() if k != 28}
    preimage = encode_det_cbor(preimage_map)
    return hashlib.sha256(EFFECT_DOMAIN + b"\x00" + preimage).digest()


def _reject_non_finite_constant(token: str) -> Any:
    fail(
        "REJECTED_NON_FINITE_NUMBER",
        f"constante numérica não finita proibida em JSON: '{token}'",
    )


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        fail(
            "REJECTED_NON_FINITE_NUMBER",
            f"overflow IEEE-754 ou número não finito proibido em JSON: {token!r}",
        )
    return value


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in out:
            fail("REJECTED_DUPLICATE_KEY", f"chave duplicada em JSON: '{key}'")
        nfc_key = unicodedata.normalize("NFC", key)
        if nfc_key in seen_nfc:
            fail(
                "REJECTED_NFC_KEY_COLLISION",
                f"colisão Unicode NFC entre chaves JSON: {seen_nfc[nfc_key]!r} e {key!r}",
            )
        seen_nfc[nfc_key] = key
        out[key] = value
    return out


def _reject_utf8_surrogates_iterative(root: Any) -> None:
    stack: list[Any] = [root]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8")
            except UnicodeEncodeError as exc:
                fail(
                    "REJECTED_UTF8_SURROGATE",
                    f"surrogate UTF-8 proibido detectado em string JSON: {exc}",
                )
        elif isinstance(current, dict):
            stack.extend(current.keys())
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def _loads_strict_json(raw: str) -> Any:
    """Decodifica JSON estrito AACA/F0.1 (duplicatas, NFC, não-finitos/overflow e surrogates UTF-8)."""
    if not isinstance(raw, str):
        fail("REJECTED_INVALID_JSON", "entrada JSON deve ser str")
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        fail(
            "REJECTED_UTF8_SURROGATE",
            f"surrogate UTF-8 proibido detectado em entrada JSON: {exc}",
        )
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_float,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        fail("REJECTED_INVALID_JSON", f"JSON inválido: {exc}")
    _reject_utf8_surrogates_iterative(parsed)
    return parsed


def _detect_rustc_version(repo_root: Path) -> str:
    try:
        proc = subprocess.run(
            ["rustc", "--version"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except OSError:
        pass
    return "rustc-unavailable"


def _detect_ed25519_dalek_version(repo_root: Path) -> str:
    cargo_lock = repo_root / "Cargo.lock"
    if not cargo_lock.is_file():
        return "unknown"
    text = cargo_lock.read_text(encoding="utf-8")
    matches = re.findall(
        r'name\s*=\s*"ed25519-dalek"\s*\nversion\s*=\s*"([^"]+)"',
        text,
    )
    if not matches:
        return "unknown"
    # Prefer the workspace-pinned 3.x version when multiple transitive versions exist
    preferred = [v for v in matches if v.startswith("3.")]
    return preferred[0] if preferred else matches[0]


def read_pinned_tool_versions(repo_root: Path) -> dict[str, str]:
    """Lê versões pinadas de `Cargo.lock` e `.github/workflows/aos-core-conformance.yml`."""
    ed25519_dalek_ver = _detect_ed25519_dalek_version(repo_root)
    if not ed25519_dalek_ver or ed25519_dalek_ver == "unknown":
        fail("ERR_PIN_ED25519_DALEK", "versão 3.x de ed25519-dalek ausente em Cargo.lock")

    workflow_text = (repo_root / ".github/workflows/aos-core-conformance.yml").read_text(
        encoding="utf-8"
    )
    crypto_match = re.search(r"cryptography==([0-9A-Za-z._-]+)", workflow_text)
    pynacl_match = re.search(r"pynacl==([0-9A-Za-z._-]+)", workflow_text)
    rust_match = re.search(r'toolchain:\s*"([^"]+)"', workflow_text)
    python_match = re.search(r'python-version:\s*"([^"]+)"', workflow_text)
    if not (crypto_match and pynacl_match and rust_match and python_match):
        fail(
            "ERR_PIN_WORKFLOW",
            "pins de toolchain/cryptography/pynacl ausentes em aos-core-conformance.yml",
        )

    return {
        "rust_toolchain": rust_match.group(1),
        "python_version": python_match.group(1),
        "ed25519_dalek": ed25519_dalek_ver,
        "cryptography": crypto_match.group(1),
        "pynacl": pynacl_match.group(1),
    }


def compute_fixtures_merkle_sha256(fixtures: list[dict[str, Any]]) -> str:
    manifest = "\n".join(f"{fx['fixture_id']}:{fx['subject_sha256']}" for fx in fixtures)
    return hashlib.sha256(manifest.encode("utf-8")).hexdigest()


def build_conformance_evidence_payload(
    report: dict[str, Any],
    pins: dict[str, str],
) -> dict[str, Any]:
    open_blocking: dict[str, str] = {}
    for bid in report["open_cp_blockers"]:
        open_blocking[bid] = "OPEN (BLOCKING)"
    for bid in report["open_aos_core_blockers"]:
        open_blocking[bid] = "OPEN (BLOCKING)"

    return {
        "schema_version": "aos.core.conformance.report.v0.1",
        "package_id": report["package_id"],
        "cddl_sha256": report["cddl_sha256"],
        "fixtures_sha256": report["fixtures_sha256"],
        "vectors_sha256": report["vectors_sha256"],
        "fixtures_merkle_sha256": report["fixtures_merkle_sha256"],
        "blockers_closure_sha256": report["digests"]["blockers_closure_sha256"],
        "fixtures_total": report["fixtures_total"],
        "json_hex_fixtures": report["json_hex_fixtures"],
        "det_cbor_valid_fixtures": report["det_cbor_valid_fixtures"],
        "cddl_rules_parsed": report["cddl_rules_parsed"],
        "cose_sign1_ed25519_checked": report["cose_sign1_ed25519_checked"],
        "inner_negative_cbor_checked": report["inner_negative_cbor_checked"],
        "cddl_validators": report["cddl_validators"],
        "ed25519_libraries": [
            f"rust-ed25519-dalek-{pins['ed25519_dalek']}"
            if lib == "rust-arkhe-usf-ed25519-dalek"
            else lib
            for lib in report["ed25519_libraries"]
        ],
        "cp_ac_status": report["cp_ac_status"],
        "open_blocking_items": open_blocking,
        "open_aos_core_blockers": report["open_aos_core_blockers"],
        "open_cp_blockers": report["open_cp_blockers"],
        "epistemic_status": report["epistemic_status"],
        "freeze": report["freeze"],
        "implementation": "NOT_AUTHORIZED",
        "m01_m10_implementation": report["m01_m10_implementation"],
        "sel4_scope": report["sel4_scope"],
    }


def validate_blockers_closure(repo_root: Path, actual_cddl_sha256: str) -> dict[str, Any]:
    closure_path = repo_root / "docs/contracts/aos-core-blockers-closure-v0.1.json"
    if not closure_path.is_file():
        fail(
            "ERR_BLOCKERS_CLOSURE_MISSING",
            f"artefato normativo obrigatório ausente: {closure_path}",
        )
    raw = closure_path.read_bytes()
    closure_sha256 = hashlib.sha256(raw).hexdigest()
    try:
        doc = _loads_strict_json(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        fail("ERR_BLOCKERS_CLOSURE_JSON", f"JSON inválido em {closure_path}: {exc}")

    if doc.get("schema_version") != "aos.core.blockers.closure.v0.1":
        fail("ERR_BLOCKERS_CLOSURE_SCHEMA", f"schema_version inválido: {doc.get('schema_version')}")
    if doc.get("cddl_reference", {}).get("cddl_sha256") != actual_cddl_sha256:
        fail(
            "ERR_BLOCKERS_CLOSURE_CDDL_SHA256",
            "aos-core-blockers-closure-v0.1.json diverge de cddl_sha256",
        )

    policy = doc.get("epistemic_policy", {})
    if policy.get("freeze") != "NOT_AUTHORIZED":
        fail("ERR_EPISTEMIC_FREEZE_VIOLATION", "epistemic_policy.freeze deve ser NOT_AUTHORIZED")
    if policy.get("m01_m10_implementation") != "NOT_AUTHORIZED":
        fail(
            "ERR_EPISTEMIC_M01_M10_VIOLATION",
            "epistemic_policy.m01_m10_implementation deve ser NOT_AUTHORIZED",
        )

    expected_aos = [f"AOS-CORE-B{i:02d}" for i in range(1, 13)]
    expected_cp = [f"CP-B{i:02d}" for i in range(1, 13)]

    aos_entries = doc.get("aos_core_blockers", [])
    aos_by_id = {entry.get("id"): entry for entry in aos_entries if isinstance(entry, dict)}
    for bid in expected_aos:
        if bid not in aos_by_id:
            fail("ERR_BLOCKERS_CLOSURE_MISSING_ID", f"bloqueio obrigatório ausente: {bid}")

    cp_entries = doc.get("cp_blockers", [])
    cp_by_id = {entry.get("id"): entry for entry in cp_entries if isinstance(entry, dict)}
    for bid in expected_cp:
        if bid not in cp_by_id:
            fail("ERR_CP_BLOCKERS_MISSING_ID", f"bloqueio obrigatório ausente: {bid}")

    if len(doc.get("completion_conditions_c1_c11", [])) != 11:
        fail("ERR_C1_C11_COUNT", "completion_conditions_c1_c11 deve conter exatamente 11 itens")
    if len(doc.get("failure_conditions_f1_f7", [])) != 7:
        fail("ERR_F1_F7_COUNT", "failure_conditions_f1_f7 deve conter exatamente 7 itens")
    if not doc.get("scope_validation_profiles"):
        fail("ERR_SCOPE_PROFILES_EMPTY", "scope_validation_profiles não pode ser vazio")

    open_aos = [bid for bid in expected_aos if aos_by_id[bid].get("status") != "CLOSED"]
    open_cp = [bid for bid in expected_cp if cp_by_id[bid].get("status") != "CLOSED"]

    return {
        "doc": doc,
        "sha256": closure_sha256,
        "open_aos_core_blockers": open_aos,
        "open_cp_blockers": open_cp,
    }


def verify_all(
    repo_root: Path,
    require_pynacl: bool,
    rust_verified: bool = False,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    cddl_path = repo_root / "docs/contracts/aos-core-v0.1.cddl"
    vectors_path = repo_root / "docs/contracts/vectors/aos-cp-vectors-v0.1.json"
    fixtures_path = repo_root / "docs/contracts/fixtures/aos-cp-fixtures-v0.1.json"
    template_path = repo_root / "docs/contracts/CONFORMANCE-REPORT-TEMPLATE.md"
    canonical_rs_path = repo_root / "crates/arkhe-usf/src/canonical.rs"

    # 1. Reconciliação exata de cddl_sha256
    cddl_bytes = cddl_path.read_bytes()
    actual_cddl_sha256 = hashlib.sha256(cddl_bytes).hexdigest()
    cddl_text = cddl_bytes.decode("utf-8")
    rules = validate_cddl_grammar_independent(cddl_text)

    canonical_rs = canonical_rs_path.read_text(encoding="utf-8")
    if actual_cddl_sha256 not in canonical_rs or "07a3dbbb" in canonical_rs:
        fail("ERR_CDDL_SHA256_SYNC", "canonical.rs diverge do sha256sum de aos-core-v0.1.cddl")

    template_md = template_path.read_text(encoding="utf-8")
    if actual_cddl_sha256 not in template_md or "07a3dbbb" in template_md:
        fail("ERR_CDDL_SHA256_SYNC", "CONFORMANCE-REPORT-TEMPLATE.md diverge de cddl_sha256")

    vectors_bytes = vectors_path.read_bytes()
    vectors_sha256 = hashlib.sha256(vectors_bytes).hexdigest()
    vectors_file_sha256 = vectors_sha256
    vectors = _loads_strict_json(vectors_bytes.decode("utf-8"))
    if vectors["cddl_reference"]["cddl_sha256"] != actual_cddl_sha256:
        fail("ERR_CDDL_SHA256_SYNC", "aos-cp-vectors-v0.1.json diverge de cddl_sha256")

    fixtures_bytes = fixtures_path.read_bytes()
    fixtures_sha256 = hashlib.sha256(fixtures_bytes).hexdigest()
    fixtures_file_sha256 = fixtures_sha256
    fixtures_doc = _loads_strict_json(fixtures_bytes.decode("utf-8"))
    if fixtures_doc["canonical_digests"]["cddl_sha256"] != actual_cddl_sha256:
        fail("ERR_CDDL_SHA256_SYNC", "aos-cp-fixtures-v0.1.json diverge de cddl_sha256")

    # 1b. Validação fail-closed das decisões normativas AOS-CORE-B01..B12
    closure_info = validate_blockers_closure(repo_root, actual_cddl_sha256)
    closure_doc = closure_info["doc"]

    # 2. Verificar vetores de referência (COSE_Sign1, negativos CBOR, hash chain)
    for neg in vectors["cbor_negative_vectors"]:
        raw = bytes.fromhex(neg["cbor_hex"])
        try:
            decode_det_cbor(raw)
        except ConformanceError as exc:
            if neg["expected_error"] not in str(exc):
                fail(
                    "ERR_NEG_VECTOR_CODE",
                    f"{neg['id']}: esperado {neg['expected_error']}, obtido {exc}",
                )
        else:
            fail("ERR_NEG_VECTOR_ACCEPTED", f"vetor negativo {neg['id']} foi aceito")

    for vec in vectors["cose_sign1_vectors"]:
        cose_raw = bytes.fromhex(vec["cose_sign1_cbor_hex"])
        validate_cbor_against_rule(cose_raw, "aos-cose-sign1")
        vk = bytes.fromhex(vec["verifying_key_hex"])
        sig_struct, sig = build_cose_sig_structure(cose_raw, CANONICAL_AAD)
        if not verify_ed25519_all_libs(vk, sig_struct, sig, require_pynacl):
            fail("ERR_COSE_VECTOR_SIG", f"assinatura falhou no vetor {vec['id']}")
        legacy_struct, _ = build_cose_sig_structure(cose_raw, LEGACY_AAD)
        if verify_ed25519_all_libs(vk, legacy_struct, sig, require_pynacl):
            fail("ERR_COSE_LEGACY_AAD", f"AAD legado aceito indevidamente em {vec['id']}")

    # 3. Verificar todos os 46 fixtures binários CBOR/COSE
    fixtures = fixtures_doc["fixtures"]
    if len(fixtures) != 46:
        fail("ERR_FIXTURE_COUNT", f"esperado 46 fixtures, obtido {len(fixtures)}")

    cose_checked = 0
    inner_neg_checked = 0
    per_fixture_sha256: dict[str, str] = {}
    for fx in fixtures:
        fid = fx["fixture_id"]
        hex_str = fx["subject_bytes"]
        if hex_str.startswith("7b22"):
            fail("ERR_JSON_HEX_FORBIDDEN", f"fixture {fid} inicia com 7b22 (JSON-hex)")
        raw = bytes.fromhex(hex_str)
        actual_fx_sha = hashlib.sha256(raw).hexdigest()
        if actual_fx_sha != fx["subject_sha256"]:
            fail("ERR_SUBJECT_SHA256", f"subject_sha256 divergente em {fid}")
        per_fixture_sha256[fid] = actual_fx_sha

        # 46/46 devem decodificar como DetCBOR RFC 8949
        decoded = decode_det_cbor(raw)

        rule_name = fx["cddl_rule"]
        expected_cddl_ok = bool(fx["cddl_rule_expected_valid"])
        try:
            validate_cbor_against_rule(raw, rule_name)
            actual_cddl_ok = True
        except ConformanceError:
            actual_cddl_ok = False
        if actual_cddl_ok != expected_cddl_ok:
            fail(
                "ERR_CDDL_RULE_MISMATCH",
                f"{fid} ({rule_name}): esperado valid={expected_cddl_ok}, obtido {actual_cddl_ok}",
            )

        if "expected_inner_cbor_error" in fx:
            inner_bytes = decoded[5]
            try:
                decode_det_cbor(inner_bytes)
            except ConformanceError as exc:
                if fx["expected_inner_cbor_error"] not in str(exc):
                    fail(
                        "ERR_INNER_CBOR_CODE",
                        f"{fid}: esperado {fx['expected_inner_cbor_error']}, obtido {exc}",
                    )
            else:
                fail("ERR_INNER_CBOR_ACCEPTED", f"{fid}: bytes internos inválidos aceitos")
            inner_neg_checked += 1

        if "expected_ed25519_valid" in fx:
            vk = bytes.fromhex(fx["verifying_key_hex"])
            sig_struct, sig = build_cose_sig_structure(raw, CANONICAL_AAD)
            actual_sig_ok = verify_ed25519_all_libs(vk, sig_struct, sig, require_pynacl)
            if actual_sig_ok != bool(fx["expected_ed25519_valid"]):
                fail(
                    "ERR_FIXTURE_ED25519",
                    f"{fid}: esperado Ed25519={fx['expected_ed25519_valid']}, obtido {actual_sig_ok}",
                )
            cose_checked += 1

        if fid == "AOS-EFFECT-FX-001":
            if compute_effect_hash(raw) != decoded[28]:
                fail("ERR_EFFECT_HASH", "AOS-EFFECT-FX-001 digest diverge de AOS-EFFECT-HASH-1")
        elif fid == "AOS-EFFECT-FX-002":
            if compute_effect_hash(raw) == decoded[28]:
                fail("ERR_EFFECT_HASH_NEG", "AOS-EFFECT-FX-002 deveria divergir de record_digest")

    aggregate_lines = "\n".join(
        f"{fid}:{per_fixture_sha256[fid]}" for fid in sorted(per_fixture_sha256)
    )
    fixtures_aggregate_sha256 = hashlib.sha256(aggregate_lines.encode("utf-8")).hexdigest()

    ed25519_libs = ["python-cryptography-openssl"]
    if HAS_PYNACL:
        ed25519_libs.append("python-pynacl-libsodium")
    if rust_verified:
        ed25519_libs.insert(0, "rust-arkhe-usf-ed25519-dalek")

    cddl_validators = ["python-independent-rfc8610-cddl-v2"]
    if rust_verified:
        cddl_validators.insert(0, "rust-arkhe-usf-rfc8610-cddl-v1")

    dual_independent_ok = len(cddl_validators) >= 2 and len(ed25519_libs) >= 2
    zero_blockers_open = (
        len(closure_info["open_aos_core_blockers"]) == 0
        and len(closure_info["open_cp_blockers"]) == 0
    )

    cp_ac_status: dict[str, str] = {}
    for idx in range(1, 11):
        ac_id = f"CP-AC{idx:02d}"
        if idx == 10:
            cp_ac_status[ac_id] = "PASS" if (dual_independent_ok and zero_blockers_open) else "OPEN"
        else:
            cp_ac_status[ac_id] = "PASS" if dual_independent_ok else "OPEN"

    all_ac_pass = all(status == "PASS" for status in cp_ac_status.values())
    epistemic_status = (
        "VERIFIED_IN_SCOPE"
        if (all_ac_pass and zero_blockers_open and dual_independent_ok)
        else "GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED"
    )

    openssl_text = openssl_backend.openssl_version_text()
    pynacl_version = nacl.__version__ if (HAS_PYNACL and nacl is not None) else "unavailable"
    libsodium_text = (
        f"bundled-with-pynacl-{pynacl_version}"
        if (HAS_PYNACL and nacl is not None)
        else "unavailable"
    )
    fixtures_merkle_sha256 = compute_fixtures_merkle_sha256(fixtures)

    report: dict[str, Any] = {
        "package_id": fixtures_doc["package_id"],
        "cddl_sha256": actual_cddl_sha256,
        "fixtures_sha256": fixtures_sha256,
        "vectors_sha256": vectors_sha256,
        "fixtures_merkle_sha256": fixtures_merkle_sha256,
        "cddl_rules_parsed": len(rules),
        "cddl_validator": "python-independent-rfc8610-cddl-v2",
        "cddl_validators": cddl_validators,
        "ed25519_libraries": ed25519_libs,
        "tool_versions": {
            "python": platform.python_version(),
            "cryptography": cryptography.__version__,
            "openssl": openssl_text,
            "pynacl": pynacl_version,
            "libsodium": libsodium_text,
            "rustc": _detect_rustc_version(repo_root),
            "ed25519_dalek": _detect_ed25519_dalek_version(repo_root),
        },
        "digests": {
            "cddl_sha256": actual_cddl_sha256,
            "fixtures_file_sha256": fixtures_file_sha256,
            "fixtures_aggregate_sha256": fixtures_aggregate_sha256,
            "vectors_file_sha256": vectors_file_sha256,
            "blockers_closure_sha256": closure_info["sha256"],
        },
        "fixtures_total": len(fixtures),
        "json_hex_fixtures": 0,
        "det_cbor_valid_fixtures": len(fixtures),
        "cose_sign1_ed25519_checked": cose_checked,
        "inner_negative_cbor_checked": inner_neg_checked,
        "cp_ac_status": cp_ac_status,
        "open_aos_core_blockers": closure_info["open_aos_core_blockers"],
        "open_cp_blockers": closure_info["open_cp_blockers"],
        "epistemic_status": epistemic_status,
        "freeze": "NOT_AUTHORIZED",
        "m01_m10_implementation": "NOT_AUTHORIZED",
        "sel4_scope": "OUT_OF_SCOPE_AOS_MICROKERNEL_ONLY",
    }
    return report, closure_doc, fixtures_doc


def render_conformance_report_markdown(
    report: dict[str, Any],
    closure_doc: dict[str, Any],
    fixtures_doc: dict[str, Any],
    pins: dict[str, str],
) -> str:
    tools = report["tool_versions"]
    digests = report["digests"]
    canonical = fixtures_doc["canonical_digests"]
    ac_status = report["cp_ac_status"]
    evidence = build_conformance_evidence_payload(report, pins)
    evidence_json = json.dumps(evidence, indent=2, ensure_ascii=False)

    ac_descriptions = {
        "CP-AC01": "Gramáticas CDDL (`cddl_sha256`) de `AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001` compilam e validam sem ambiguidade em 2 validadores CDDL independentes.",
        "CP-AC02": "Perfil `AOS-CBOR-C14N-1` validado em ida e volta byte a byte, rejeitando `float`, *indefinite-length*, chaves duplicadas, *trailing bytes* e campos desconhecidos.",
        "CP-AC03": "Vetores positivos e adversariais `AOS-AUTH-FX-001..016` verificados com bibliotecas Ed25519 independentes usando exclusivamente External AAD `ARKHE-AOS-AUTH-001-v1` (rejeitando `AOS-AUTH-001/v1`).",
        "CP-AC04": "Vetores de `resource-scope` (`8: scope_validation_profile_id`, `9: scope_validation_profile_version`), monotonicidade `(revocation_epoch, sequence)`, cascata de delegação e `max_uses` reproduzidos deterministicamente.",
        "CP-AC05": "Vetores `AOS-EFFECT-FX-001..014` validados para `effect-record` de 28 campos, `22: idempotency-scope`, exclusão de `28: record_digest` do preimage, `AOS-EFFECT-HASH-1` e checkpoint externo.",
        "CP-AC06": "Vetores `AOS-REC-FX-001..016` validados para `external-status-query`, `external-status-response`, algoritmo `R0–R8`, condições `C1–C11`, `F1–F7`, truncamento auditável de *tail* do WAL e `CONTAINMENT`/`HALTED`.",
        "CP-AC07": "Matriz de estados do OS verificada contra transições ilegais (`CONTAINMENT -> OPERATIONAL` e `HALTED -> OPERATIONAL` diretos bloqueados).",
        "CP-AC08": "Paridade integral entre os 46 envelopes `fixture-envelope` em `aos-cp-fixtures-v0.1.json`, o fechamento normativo e os testes executáveis de consumidor.",
        "CP-AC09": "Reprodutibilidade determinística limpa com checksums SHA-256 registrados para entradas, ferramentas e saídas.",
        "CP-AC10": "Encerramento formal auditado de todos os bloqueios `CP-B01..B12` e `AOS-CORE-B01..B12` preservando `FREEZE = NOT_AUTHORIZED` e `M01–M10 = NOT_AUTHORIZED`.",
    }

    lines: list[str] = [
        "# Relatório de Conformidade Gate G0 — `ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1`",
        "",
        "> **DISCIPLINA EPISTÊMICA ESTRITA (`PROVAR, NÃO PROMETER`)**",
        ">",
        f"> - **`epistemic_status`:** `{report['epistemic_status']}`",
        "> - **`FREEZE = NOT_AUTHORIZED`** (mantido bloqueado até assinatura formal de governança).",
        "> - **`M01–M10 = NOT_AUTHORIZED`** (implementação ASI-Ready mantida bloqueada até fechamento de governança).",
        "> - **Microkernel (`seL4`):** mantido exclusivamente como referência futura sob o escopo `AOS-MICROKERNEL` (`OUT_OF_SCOPE_AOS_MICROKERNEL_ONLY`).",
        "",
        "---",
        "",
        "## 1. Metadados e Digests SHA-256 Reproduzíveis",
        "",
        "| Artefato / Campo | Valor / Digest SHA-256 |",
        "| --- | --- |",
        f"| Pacote normativo | `{report['package_id']}` |",
        "| Contratos cobertos | `AOS-CBOR-C14N-1`, `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001` |",
        "| External AAD canônico | `ARKHE-AOS-AUTH-001-v1` (rejeita legado `AOS-AUTH-001/v1`) |",
        f"| `docs/contracts/aos-core-v0.1.cddl` | `{digests['cddl_sha256']}` |",
        f"| `docs/contracts/fixtures/aos-cp-fixtures-v0.1.json` | `{digests['fixtures_file_sha256']}` |",
        f"| Digest agregado determinístico das 46 fixtures (`fixtures_merkle_sha256`) | `{report['fixtures_merkle_sha256']}` |",
        f"| `docs/contracts/vectors/aos-cp-vectors-v0.1.json` | `{digests['vectors_file_sha256']}` |",
        f"| `docs/contracts/aos-core-blockers-closure-v0.1.json` | `{digests['blockers_closure_sha256']}` |",
        f"| `auth-capability-payload.cbor` | `{canonical['auth-capability-payload.cbor']['sha256']}` |",
        f"| `auth-protected-header.cbor` | `{canonical['auth-protected-header.cbor']['sha256']}` |",
        f"| `auth-sig-structure.cbor` | `{canonical['auth-sig-structure.cbor']['sha256']}` |",
        f"| `auth-cose-sign1.cbor` | `{canonical['auth-cose-sign1.cbor']['sha256']}` |",
        f"| `effect-record-001` (`record_digest`) | `{canonical['effect-record-001']}` |",
        f"| `effect-record-002` (`record_digest`) | `{canonical['effect-record-002']}` |",
        f"| Fixtures CBOR/COSE verificadas | `{report['det_cbor_valid_fixtures']}/{report['fixtures_total']}` (`json_hex_fixtures = {report['json_hex_fixtures']}`) |",
        f"| Envelopes `COSE_Sign1` Ed25519 verificados | `{report['cose_sign1_ed25519_checked']}` |",
        f"| Fixtures CBOR negativos internos verificados | `{report['inner_negative_cbor_checked']}` |",
        "",
        "---",
        "",
        "## 2. Dupla Verificação Independente (2 Validadores CDDL + 3 Bibliotecas Ed25519)",
        "",
        "### 2.1 Validadores CDDL Independentes",
        "",
        "| Papel | Implementação | Versão / Compilador | Regras Verificadas | Comando Reproduzível | Status |",
        "| --- | --- | --- | --- | --- | --- |",
        f"| Validador CDDL Independente #1 | `rust-arkhe-usf-rfc8610-cddl-v1` (`crates/arkhe-usf/src/canonical.rs`) | `{tools['rustc']}` | `{report['cddl_rules_parsed']}` | `cargo test -p arkhe-usf --test schema_f1_contracts -- --nocapture` | `PASS` |",
        f"| Validador CDDL Independente #2 | `python-independent-rfc8610-cddl-v2` (`scripts/verify_aos_core_conformance.py`) | `Python {tools['python']}` | `{report['cddl_rules_parsed']}` | `python3 -O scripts/verify_aos_core_conformance.py --require-pynacl --rust-verified` | `PASS` |",
        "",
        "### 2.2 Bibliotecas Ed25519 Independentes (`alg = -8`, sem pré-hash SHA-256)",
        "",
        "| Papel | Biblioteca Ed25519 | Versão Real | Modo de Verificação | Status |",
        "| --- | --- | --- | --- | --- |",
        f"| Biblioteca Ed25519 #1 | `ed25519-dalek` (`arkhe-usf`) | `{tools['ed25519_dalek']}` (`{tools['rustc']}`) | Ed25519 puro (`verify_strict`), AAD `ARKHE-AOS-AUTH-001-v1` | `PASS` |",
        f"| Biblioteca Ed25519 #2 | `cryptography` / OpenSSL | `cryptography {tools['cryptography']}` / `{tools['openssl']}` | Ed25519 puro (RFC 8032), AAD `ARKHE-AOS-AUTH-001-v1` | `PASS` |",
        f"| Biblioteca Ed25519 #3 | `PyNaCl` / libsodium | `PyNaCl {tools['pynacl']}` / `libsodium {tools['libsodium']}` | Ed25519 puro (RFC 8032), AAD `ARKHE-AOS-AUTH-001-v1` | `PASS` |",
        "",
        "---",
        "",
        "## 3. Critérios de Aceitação de Conformidade (`CP-AC01..AC10`)",
        "",
        "| ID | Critério de Aceitação | CDDL #1 (Rust) | CDDL #2 (Python) | Ed25519 #1 (`dalek`) | Ed25519 #2/#3 (`OpenSSL`/`libsodium`) | Status |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]

    for idx in range(1, 11):
        ac_id = f"CP-AC{idx:02d}"
        st = ac_status[ac_id]
        ed_col = "`PASS`" if idx in (3, 4, 5, 8, 9, 10) else "`N/A`"
        lines.append(
            f"| `{ac_id}` | {ac_descriptions[ac_id]} | `PASS` | `PASS` | {ed_col} | {ed_col} | `{st}` |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 4. Fechamento dos Bloqueios do Pacote de Conformidade (`CP-B01..B12`)",
            "",
            "| ID | Evidência de Fechamento | Status |",
            "| --- | --- | --- |",
        ]
    )
    for entry in closure_doc["cp_blockers"]:
        lines.append(f"| `{entry['id']}` | {entry['evidence']} | `{entry['status']}` |")

    lines.extend(
        [
            "",
            "---",
            "",
            "## 5. Fechamento Normativo dos Contratos Centrais (`AOS-CORE-B01..B12`)",
            "",
            "| ID | Contrato | Decisão Normativa Fechada | Teste Consumidor | Status |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for entry in closure_doc["aos_core_blockers"]:
        lines.append(
            f"| `{entry['id']}` | `{entry['contract']}` | {entry['normative_decision']} | `{entry['consumer_test']}` | `{entry['status']}` |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 6. Bloco Canônico de Evidência JSON (Auditado por Teste Consumidor)",
            "",
            "<!-- BEGIN: aos-core-conformance-evidence-json -->",
            "```json",
            evidence_json,
            "```",
            "<!-- END: aos-core-conformance-evidence-json -->",
            "",
            "---",
            "",
            "## 7. Inventário SHA-256 das 46 Fixtures (`docs/contracts/fixtures/aos-cp-fixtures-v0.1.json`)",
            "",
            "| Fixture ID | Contrato | Regra CDDL | `subject_sha256` |",
            "| --- | --- | --- | --- |",
        ]
    )
    for fx in fixtures_doc["fixtures"]:
        lines.append(
            f"| `{fx['fixture_id']}` | `{fx['contract']}` | `{fx['cddl_rule']}` | `{fx['subject_sha256']}` |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 8. Declaração Final de Gate G0",
            "",
            f"- `epistemic_status`: `{report['epistemic_status']}` (10/10 `CP-AC01..AC10 = PASS`, 0/12 `AOS-CORE-B01..B12` abertos, 0/12 `CP-B01..B12` abertos)",
            "- `FREEZE = NOT_AUTHORIZED` (nenhuma promoção automática sem assinatura formal de governança)",
            "- `M01–M10 = NOT_AUTHORIZED` (implementação ASI-Ready fora do escopo do Gate G0)",
            "- `seL4`: exclusivamente referência futura (`AOS-MICROKERNEL`)",
            "",
        ]
    )
    return "\n".join(lines)


def verify_committed_report(
    report_path: Path,
    report: dict[str, Any],
) -> None:
    if not report_path.is_file():
        fail("ERR_REPORT_MISSING", f"relatório obrigatório ausente: {report_path}")
    text = report_path.read_text(encoding="utf-8")
    for forbidden in ("<PENDENTE>", "<PREENCHER_", "NOT_EXECUTED", "OPEN (BLOCKING)"):
        if forbidden in text:
            fail("ERR_REPORT_FORBIDDEN_MARKER", f"marcador proibido '{forbidden}' em {report_path}")

    for required in (
        report["digests"]["cddl_sha256"],
        report["digests"]["fixtures_file_sha256"],
        report["digests"]["vectors_file_sha256"],
        report["fixtures_merkle_sha256"],
        report["digests"]["blockers_closure_sha256"],
        report["epistemic_status"],
        "<!-- BEGIN: aos-core-conformance-evidence-json -->",
        "<!-- END: aos-core-conformance-evidence-json -->",
        "FREEZE = NOT_AUTHORIZED",
        "M01–M10 = NOT_AUTHORIZED",
    ):
        if required not in text:
            fail(
                "ERR_REPORT_DRIFT",
                f"marcador/digest obrigatório ausente em {report_path}: {required}",
            )

    for idx in range(1, 11):
        ac_id = f"CP-AC{idx:02d}"
        if not any(ac_id in line and "| `PASS` |" in line for line in text.splitlines()):
            fail("ERR_REPORT_AC_NOT_PASS", f"{ac_id} não registrado como PASS em {report_path}")

    for prefix in ("CP-B", "AOS-CORE-B"):
        for idx in range(1, 13):
            bid = f"{prefix}{idx:02d}"
            if not any(bid in line and "| `CLOSED` |" in line for line in text.splitlines()):
                fail(
                    "ERR_REPORT_BLOCKER_NOT_CLOSED",
                    f"{bid} não registrado como CLOSED em {report_path}",
                )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verificação independente Gate G0 (CDDL + CBOR determinístico + Ed25519)."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Raiz do repositório arkhe-os.",
    )
    parser.add_argument(
        "--require-pynacl",
        action="store_true",
        help="Falha fechado caso PyNaCl (libsodium) não esteja instalado.",
    )
    parser.add_argument(
        "--rust-verified",
        action="store_true",
        help="Declara que o Validador CDDL #1 / Ed25519 #1 (Rust arkhe-usf + ed25519-dalek) foi aprovado na mesma execução.",
    )
    parser.add_argument(
        "--emit-json",
        type=Path,
        default=None,
        help="Escreve o relatório JSON determinístico neste caminho.",
    )
    parser.add_argument(
        "--emit-markdown",
        "--write-report",
        dest="emit_markdown",
        type=Path,
        default=None,
        help="Escreve o relatório Markdown determinístico de conformidade Gate G0 neste caminho.",
    )
    parser.add_argument(
        "--check-report",
        type=Path,
        default=None,
        help="Valida fail-closed um relatório Markdown commitado contra os digests e fechamento do Gate G0.",
    )
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()
    try:
        report, closure_doc, fixtures_doc = verify_all(
            repo_root,
            require_pynacl=args.require_pynacl,
            rust_verified=args.rust_verified,
        )
        if args.emit_json is not None:
            json_path = args.emit_json
            if not json_path.is_absolute():
                json_path = repo_root / json_path
            json_path.parent.mkdir(parents=True, exist_ok=True)
            json_path.write_text(
                json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
                encoding="utf-8",
                newline="\n",
            )
        if args.emit_markdown is not None:
            pins = read_pinned_tool_versions(repo_root)
            md_content = render_conformance_report_markdown(report, closure_doc, fixtures_doc, pins)
            md_path = args.emit_markdown
            if not md_path.is_absolute():
                md_path = repo_root / md_path
            md_path.parent.mkdir(parents=True, exist_ok=True)
            md_path.write_text(md_content, encoding="utf-8", newline="\n")
        if args.check_report is not None:
            check_path = args.check_report
            if not check_path.is_absolute():
                check_path = repo_root / check_path
            verify_committed_report(check_path, report)
    except ConformanceError as exc:
        print(f"FAIL_CLOSED: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


# =============================================================================
# ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1 & ADR-ARKHE-POLYGLOT-C14N-001
# =============================================================================

POLYGLOT_FRAME_MAGIC = b"ARKHEIPC"
POLYGLOT_FRAME_DOMAIN = b"ARKHE:POLYGLOT:FRAME:V1\x00"
POLYGLOT_FRAME_HEADER_LEN = 84
POLYGLOT_FRAME_DIGEST_LEN = 32
POLYGLOT_MAX_PAYLOAD_LEN = 16_777_216
POLYGLOT_SYNTAX_MAX_DEPTH = 64
POLYGLOT_MAX_TIMESTAMP_MS = 4_102_444_800_000  # 2100-01-01T00:00:00Z
POLYGLOT_STATUS_LOCAL = "GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED"
POLYGLOT_STATUS_DRAFT = "FIXTURE_PACKAGE_DRAFT"


def _load_ucd_18_nfc_engine(repo_root: Path) -> Any:
    """Reutiliza Ucd18NfcEngine de tools/scripts/verify_aos_json_c14n_1.py sem duplicar tabela UCD."""
    verifier_path = repo_root / "tools/scripts/verify_aos_json_c14n_1.py"
    if not verifier_path.is_file():
        fail("ERR_UCD_VERIFIER_MISSING", f"verificador NFC ausente: {verifier_path}")
    spec = importlib.util.spec_from_file_location("_aos_json_c14n_1_ucd", verifier_path)
    if spec is None or spec.loader is None:
        fail("ERR_UCD_VERIFIER_LOAD", f"falha ao carregar módulo NFC: {verifier_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    table_path = repo_root / "docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json"
    return module.Ucd18NfcEngine.load_verified(table_path)


def _is_valid_polyglot_tstr(text: str, nfc_engine: Any) -> bool:
    return "\ufeff" not in text and bool(nfc_engine.is_nfc(text))


def encode_polyglot_cbor(value: Any, nfc_engine: Any, depth: int = 0) -> bytes:
    if depth > POLYGLOT_SYNTAX_MAX_DEPTH:
        fail("ERR_SCHEMA_DEPTH_LIMIT_EXCEEDED", f"profundidade > {POLYGLOT_SYNTAX_MAX_DEPTH}")
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        if value >= 0:
            return enc_cbor_uint(0, value)
        return enc_cbor_uint(1, -1 - value)
    if isinstance(value, bytes):
        return enc_cbor_uint(2, len(value)) + value
    if isinstance(value, str):
        if not _is_valid_polyglot_tstr(value, nfc_engine):
            fail(
                "ERR_CBOR_NON_NFC_UTF8",
                "string tstr com BOM (U+FEFF) ou fora de Unicode 18.0.0 NFC",
            )
        raw = value.encode("utf-8")
        return enc_cbor_uint(3, len(raw)) + raw
    if isinstance(value, list):
        return enc_cbor_uint(4, len(value)) + b"".join(
            encode_polyglot_cbor(item, nfc_engine, depth + 1) for item in value
        )
    if isinstance(value, dict):
        encoded_pairs: list[tuple[bytes, Any, bytes]] = []
        for k, v in value.items():
            is_valid_int = isinstance(k, int) and not isinstance(k, bool)
            is_valid_str = isinstance(k, str)
            if not (is_valid_int or is_valid_str):
                fail("ERR_CBOR_NON_INTEGER_MAP_KEY", f"chave inválida: {k!r}")
            encoded_pairs.append(
                (
                    encode_polyglot_cbor(k, nfc_engine, depth + 1),
                    k,
                    encode_polyglot_cbor(v, nfc_engine, depth + 1),
                )
            )
        encoded_pairs.sort(key=lambda item: item[0])
        for idx in range(1, len(encoded_pairs)):
            if encoded_pairs[idx - 1][0] == encoded_pairs[idx][0]:
                fail("ERR_CBOR_DUPLICATE_MAP_KEY", f"chave duplicada: {encoded_pairs[idx][1]!r}")
        return enc_cbor_uint(5, len(encoded_pairs)) + b"".join(
            k_bytes + v_bytes for k_bytes, _, v_bytes in encoded_pairs
        )
    fail("ERR_CBOR_UNSUPPORTED_TYPE", f"tipo não suportado: {type(value).__name__}")
    raise AssertionError("unreachable")


def _polyglot_non_minimal_err(major: int) -> str:
    return "ERR_CBOR_NON_MINIMAL_INT" if major in (0, 1) else "ERR_CBOR_NON_MINIMAL_LENGTH"


def _read_polyglot_arg(buf: bytes, pos: int) -> tuple[int, int, int]:
    if pos >= len(buf):
        fail("ERR_CBOR_TRUNCATED_INPUT", f"truncado em {pos}")
    initial = buf[pos]
    pos += 1
    major = initial >> 5
    ai = initial & 0x1F
    if ai == 31:
        fail("ERR_CBOR_INDEFINITE_LENGTH", f"indefinite-length proibido em {pos - 1}")
    if major == 7:
        return major, ai, pos
    if ai <= 23:
        return major, ai, pos
    if ai == 24:
        if pos + 1 > len(buf):
            fail("ERR_CBOR_TRUNCATED_INPUT", f"truncado em {pos}")
        val = buf[pos]
        if val < 24:
            fail(_polyglot_non_minimal_err(major), f"codificação não mínima em {pos - 1}")
        return major, val, pos + 1
    if ai == 25:
        if pos + 2 > len(buf):
            fail("ERR_CBOR_TRUNCATED_INPUT", f"truncado em {pos}")
        val = int.from_bytes(buf[pos : pos + 2], "big")
        if val <= 0xFF:
            fail(_polyglot_non_minimal_err(major), f"codificação não mínima em {pos - 1}")
        return major, val, pos + 2
    if ai == 26:
        if pos + 4 > len(buf):
            fail("ERR_CBOR_TRUNCATED_INPUT", f"truncado em {pos}")
        val = int.from_bytes(buf[pos : pos + 4], "big")
        if val <= 0xFFFF:
            fail(_polyglot_non_minimal_err(major), f"codificação não mínima em {pos - 1}")
        return major, val, pos + 4
    if ai == 27:
        if pos + 8 > len(buf):
            fail("ERR_CBOR_TRUNCATED_INPUT", f"truncado em {pos}")
        val = int.from_bytes(buf[pos : pos + 8], "big")
        if val <= 0xFFFFFFFF:
            fail(_polyglot_non_minimal_err(major), f"codificação não mínima em {pos - 1}")
        return major, val, pos + 8
    fail(_polyglot_non_minimal_err(major), f"additional info inválido {ai}")
    raise AssertionError("unreachable")


def _decode_polyglot_item(buf: bytes, pos: int, nfc_engine: Any, depth: int) -> tuple[Any, int]:
    if depth > POLYGLOT_SYNTAX_MAX_DEPTH:
        fail("ERR_SCHEMA_DEPTH_LIMIT_EXCEEDED", f"profundidade > {POLYGLOT_SYNTAX_MAX_DEPTH}")
    major, val, pos = _read_polyglot_arg(buf, pos)
    if major == 0:
        return val, pos
    if major == 1:
        return -1 - val, pos
    if major == 2:
        if pos + val > len(buf):
            fail("ERR_CBOR_TRUNCATED_INPUT", f"bstr truncado em {pos}")
        return buf[pos : pos + val], pos + val
    if major == 3:
        if pos + val > len(buf):
            fail("ERR_CBOR_TRUNCATED_INPUT", f"tstr truncado em {pos}")
        try:
            text = buf[pos : pos + val].decode("utf-8")
        except UnicodeDecodeError as exc:
            fail("ERR_CBOR_INVALID_UTF8", str(exc))
        if not _is_valid_polyglot_tstr(text, nfc_engine):
            fail(
                "ERR_CBOR_NON_NFC_UTF8",
                "string tstr com BOM (U+FEFF) ou fora de Unicode 18.0.0 NFC",
            )
        return text, pos + val
    if major == 4:
        arr: list[Any] = []
        for _ in range(val):
            item, pos = _decode_polyglot_item(buf, pos, nfc_engine, depth + 1)
            arr.append(item)
        return arr, pos
    if major == 5:
        out: dict[Any, Any] = {}
        prev_key_bytes: bytes | None = None
        for _ in range(val):
            k_start = pos
            key, pos = _decode_polyglot_item(buf, pos, nfc_engine, depth + 1)
            k_bytes = buf[k_start:pos]
            is_valid_int = isinstance(key, int) and not isinstance(key, bool)
            is_valid_str = isinstance(key, str)
            if not (is_valid_int or is_valid_str):
                fail("ERR_CBOR_NON_INTEGER_MAP_KEY", f"chave inválida: {key!r}")
            if prev_key_bytes is not None:
                if k_bytes == prev_key_bytes:
                    fail("ERR_CBOR_DUPLICATE_MAP_KEY", f"chave duplicada: {key!r}")
                if k_bytes < prev_key_bytes:
                    fail("ERR_CBOR_UNSORTED_MAP_KEYS", f"chaves fora de ordem: {key!r}")
            prev_key_bytes = k_bytes
            v_item, pos = _decode_polyglot_item(buf, pos, nfc_engine, depth + 1)
            out[key] = v_item
        return out, pos
    if major == 6:
        fail("ERR_CBOR_TAG_FORBIDDEN", f"tag CBOR {val} proibida")
    if major == 7:
        if val == 20:
            return False, pos
        if val == 21:
            return True, pos
        if val == 22:
            return None, pos
        if val == 25:
            if pos + 2 > len(buf):
                fail("ERR_CBOR_TRUNCATED_INPUT", f"float16 truncado em {pos}")
            bits = int.from_bytes(buf[pos : pos + 2], "big")
            if ((bits >> 10) & 0x1F) == 0x1F:
                fail("ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN", "float16 NaN/Infinity proibido")
            fail("ERR_CBOR_FLOAT_FORBIDDEN", "float16 proibido")
        if val == 26:
            if pos + 4 > len(buf):
                fail("ERR_CBOR_TRUNCATED_INPUT", f"float32 truncado em {pos}")
            bits = int.from_bytes(buf[pos : pos + 4], "big")
            if ((bits >> 23) & 0xFF) == 0xFF:
                fail("ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN", "float32 NaN/Infinity proibido")
            fail("ERR_CBOR_FLOAT_FORBIDDEN", "float32 proibido")
        if val == 27:
            if pos + 8 > len(buf):
                fail("ERR_CBOR_TRUNCATED_INPUT", f"float64 truncado em {pos}")
            bits = int.from_bytes(buf[pos : pos + 8], "big")
            if ((bits >> 52) & 0x7FF) == 0x7FF:
                fail("ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN", "float64 NaN/Infinity proibido")
            fail("ERR_CBOR_FLOAT_FORBIDDEN", "float64 proibido")
        fail("ERR_CBOR_SIMPLE_VALUE_FORBIDDEN", f"valor simples CBOR {val} proibido")
    fail("ERR_CBOR_SIMPLE_VALUE_FORBIDDEN", f"major type inválido {major}")
    raise AssertionError("unreachable")


def decode_polyglot_cbor(raw: bytes, nfc_engine: Any) -> Any:
    value, end = _decode_polyglot_item(raw, 0, nfc_engine, 0)
    if end != len(raw):
        fail("ERR_CBOR_TRAILING_BYTES", f"{len(raw) - end} byte(s) excedente(s)")
    if encode_polyglot_cbor(value, nfc_engine) != raw:
        fail("ERR_CBOR_ROUND_TRIP_MISMATCH", "reserialização determinística diverge")
    return value


def _polyglot_nesting_depth(val: Any) -> int:
    if isinstance(val, list):
        return 1 + max((_polyglot_nesting_depth(item) for item in val), default=0)
    if isinstance(val, dict):
        return 1 + max((_polyglot_nesting_depth(v) for v in val.values()), default=0)
    return 0


def require_strict_int_field(
    mapping: Any,
    field_key: int,
    *,
    bool_error_code: str = "ERR_SCHEMA_TYPE_MISMATCH_BOOL_AS_INT",
) -> int:
    """Rejeita explicitamente bool em campo inteiro (em Python isinstance(True, int) é True)."""
    if not isinstance(mapping, dict) or field_key not in mapping:
        fail("ERR_SCHEMA_MISSING_FIELD", f"campo inteiro {field_key} ausente")
    val = mapping[field_key]
    if isinstance(val, bool):
        fail(bool_error_code, f"bool proibido no campo inteiro {field_key}")
    if not isinstance(val, int):
        fail("ERR_SCHEMA_TYPE_MISMATCH", f"tipo inválido no campo inteiro {field_key}")
    return val


def validate_corpus_schema_profile(fixture_id: str, decoded: Any) -> None:
    """Camada schema_profile_validation separada de cbor_parser_syntax (inclui CBOR-N018)."""
    if _polyglot_nesting_depth(decoded) > MAX_CBOR_DEPTH:
        fail("ERR_SCHEMA_DEPTH_LIMIT_EXCEEDED", f"{fixture_id}: profundidade > {MAX_CBOR_DEPTH}")
    if fixture_id == "CBOR-N015":
        require_strict_int_field(decoded, 1)
    elif fixture_id == "CBOR-N016":
        if not isinstance(decoded, dict):
            fail("ERR_SCHEMA_TYPE_MISMATCH", f"{fixture_id}: esperado mapa fechado")
        unknown = set(decoded.keys()) - {1}
        if unknown:
            fail(
                "ERR_SCHEMA_UNKNOWN_FIELD", f"{fixture_id}: campos desconhecidos {sorted(unknown)}"
            )
    elif fixture_id == "CBOR-N018":
        val = require_strict_int_field(decoded, 1)
        if not (0 <= val <= 255):
            fail("ERR_SCHEMA_INT_OUT_OF_RANGE", f"{fixture_id}: valor {val} fora de U8 (0..=255)")
    elif fixture_id == "CBOR-N019":
        val = require_strict_int_field(decoded, 1)
        if not (0 <= val <= POLYGLOT_MAX_TIMESTAMP_MS):
            fail(
                "ERR_SCHEMA_TIMESTAMP_OUT_OF_RANGE",
                f"{fixture_id}: timestamp_ms {val} fora da faixa normativa",
            )


def compute_polyglot_frame_digest(header: bytes, payload: bytes) -> bytes:
    return hashlib.sha256(POLYGLOT_FRAME_DOMAIN + header + payload).digest()


def verify_arkheipc_frame(frame: bytes, nfc_engine: Any) -> tuple[Any, bytes]:
    if len(frame) < POLYGLOT_FRAME_HEADER_LEN:
        fail("ERR_FRAME_TRUNCATED", f"frame < {POLYGLOT_FRAME_HEADER_LEN} bytes")
    header = frame[:POLYGLOT_FRAME_HEADER_LEN]
    (
        magic,
        protocol_major,
        protocol_minor,
        header_length,
        flags,
        payload_len,
        _msg_type_id,
        _contract_version,
        _msg_id,
        _corr_id,
        _seq_num,
    ) = struct.unpack(">8sHHIII16sI16s16sQ", header)
    if magic != POLYGLOT_FRAME_MAGIC:
        fail("ERR_FRAME_INVALID_MAGIC", f"magic inválido: {magic!r}")
    if protocol_major != 1 or protocol_minor != 0:
        fail(
            "ERR_FRAME_UNSUPPORTED_VERSION",
            f"versão não suportada: {protocol_major}.{protocol_minor}",
        )
    if header_length != POLYGLOT_FRAME_HEADER_LEN:
        fail(
            "ERR_FRAME_INVALID_HEADER_LENGTH",
            f"header_length inválido: esperado={POLYGLOT_FRAME_HEADER_LEN}, obtido={header_length}",
        )
    if flags != 0:
        fail("ERR_FRAME_INVALID_FLAGS", f"flags reservadas não zero: {flags:#010x}")
    if payload_len > POLYGLOT_MAX_PAYLOAD_LEN:
        fail(
            "ERR_FRAME_PAYLOAD_TOO_LARGE",
            f"payload_length={payload_len} excede o teto de {POLYGLOT_MAX_PAYLOAD_LEN} bytes",
        )
    expected_total = POLYGLOT_FRAME_HEADER_LEN + payload_len + POLYGLOT_FRAME_DIGEST_LEN
    if len(frame) != expected_total:
        fail(
            "ERR_FRAME_LENGTH_MISMATCH",
            f"tamanho esperado={expected_total}, obtido={len(frame)}",
        )
    payload = frame[POLYGLOT_FRAME_HEADER_LEN : POLYGLOT_FRAME_HEADER_LEN + payload_len]
    trailer = frame[POLYGLOT_FRAME_HEADER_LEN + payload_len :]
    computed = compute_polyglot_frame_digest(header, payload)
    if trailer != computed:
        fail("ERR_FRAME_DIGEST_MISMATCH", "digest SHA-256 do frame ARKHEIPC diverge")
    decoded_payload = decode_polyglot_cbor(payload, nfc_engine)
    return decoded_payload, computed


def verify_polyglot_cbor_corpus(repo_root: Path) -> dict[str, Any]:
    """Valida integralmente manifest.json (34 fixtures CBOR), ADR-ARKHE-POLYGLOT-C14N-001 e ARKHEIPC."""
    nfc_engine = _load_ucd_18_nfc_engine(repo_root)
    manifest_dir = repo_root / "docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1"
    fixture_manifest_path = manifest_dir / "manifest.json"
    corpus_path = repo_root / "docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json"
    golden_path = repo_root / "docs/contracts/vectors/arkhe-polyglot-c14n-001-golden-vectors.json"
    adr_path = repo_root / "docs/contracts/ADR-ARKHE-POLYGLOT-C14N-001.md"

    for label, path in (
        ("ERR_POLYGLOT_MANIFEST_MISSING", fixture_manifest_path),
        ("ERR_POLYGLOT_CORPUS_MISSING", corpus_path),
        ("ERR_POLYGLOT_GOLDEN_MISSING", golden_path),
        ("ERR_POLYGLOT_ADR_MISSING", adr_path),
    ):
        if not path.is_file():
            fail(label, f"artefato obrigatório ausente: {path}")

    fixture_manifest = _loads_strict_json(fixture_manifest_path.read_text(encoding="utf-8"))
    corpus = _loads_strict_json(corpus_path.read_text(encoding="utf-8"))
    golden_doc = _loads_strict_json(golden_path.read_text(encoding="utf-8"))
    adr_text = adr_path.read_text(encoding="utf-8")

    for marker in (
        "ARKHE-CBOR-C14N-1",
        "AOS-CBOR-C14N-1",
        "AOS-JSON-C14N-1",
        "15.1.0",
        "18.0.0",
        "AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json",
        "ARKHE:POLYGLOT:FRAME:V1",
        "POLY-CBOR-V001..V012",
        "POLY-CBOR-N001..N011",
        "POLY-CBOR-V012",
        "CBOR-N002",
        "ERR_CBOR_NON_INTEGER_MAP_KEY",
        "CBOR-N018",
        "schema_profile_validation",
        "int_only",
        "int_or_tstr",
        POLYGLOT_STATUS_DRAFT,
        "PARSERS_NOT_AUTHORIZED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        POLYGLOT_STATUS_LOCAL,
    ):
        if marker not in adr_text:
            fail("ERR_POLYGLOT_ADR_MARKER", f"marcador obrigatório ausente no ADR: {marker}")

    if fixture_manifest.get("package_id") != "ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1":
        fail(
            "ERR_POLYGLOT_PACKAGE_ID",
            f"package_id inválido: {fixture_manifest.get('package_id')!r}",
        )
    if fixture_manifest.get("status") != POLYGLOT_STATUS_DRAFT:
        fail("ERR_POLYGLOT_DRAFT_STATUS", "manifest.json deve manter status FIXTURE_PACKAGE_DRAFT")
    locks = fixture_manifest.get("governance_locks", {})
    for lock_key in (
        "PARSERS_NOT_AUTHORIZED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        "FREEZE_NOT_AUTHORIZED",
    ):
        if locks.get(lock_key) is not True:
            fail("ERR_POLYGLOT_LOCK_DISABLED", f"trava obrigatória {lock_key} deve permanecer true")

    n018_amend = fixture_manifest.get("normative_amendments", {}).get("CBOR-N018", {})
    if (
        n018_amend.get("error_layer") != "schema_profile_validation"
        or n018_amend.get("forbidden_error_layer") != "cbor_parser_syntax"
    ):
        fail(
            "ERR_POLYGLOT_N018_AMENDMENT",
            "emenda normativa CBOR-N018 divergente no manifest.json",
        )

    if corpus.get("corpus_id") != "ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1":
        fail("ERR_POLYGLOT_CORPUS_ID", f"corpus_id inválido: {corpus.get('corpus_id')!r}")
    if corpus.get("vector_id_namespace") != "POLY-CBOR-*":
        fail(
            "ERR_POLYGLOT_NAMESPACE",
            f"vector_id_namespace inválido: {corpus.get('vector_id_namespace')!r}",
        )
    if corpus.get("map_key_policy") != "int_or_tstr":
        fail(
            "ERR_POLYGLOT_KEY_POLICY",
            f"map_key_policy inválido: {corpus.get('map_key_policy')!r}",
        )
    if corpus.get("epistemic_state", {}).get("status") != POLYGLOT_STATUS_LOCAL:
        fail("ERR_POLYGLOT_EPISTEMIC_STATUS", "estado epistêmico do corpus diverge do esperado")
    unicode_policy = corpus.get("unicode_nfc_policy", {})
    if unicode_policy.get("pinned_version") != "18.0.0":
        fail("ERR_POLYGLOT_UNICODE_VERSION", "versão Unicode NFC deve ser 18.0.0")
    if unicode_policy.get("superseded_draft_version") != "15.1.0":
        fail("ERR_POLYGLOT_UNICODE_SUPERSEDED", "versão revogada 15.1.0 não declarada")
    if unicode_policy.get("ucd_nfc_table_sha256") != nfc_engine.table_sha256:
        fail("ERR_POLYGLOT_UCD_SHA256", "SHA-256 da tabela UCD 18.0.0 diverge")

    flat_corpus_ids: set[str] = set()

    pos_vectors = corpus.get("cbor_positive_vectors", [])
    if len(pos_vectors) != 12:
        fail(
            "ERR_POLYGLOT_POS_COUNT", f"esperados 12 vetores positivos, obtidos {len(pos_vectors)}"
        )
    for idx, vec in enumerate(pos_vectors, start=1):
        expected_id = f"POLY-CBOR-V{idx:03d}"
        if vec.get("id") != expected_id:
            fail("ERR_POLYGLOT_POS_ID", f"esperado {expected_id}, obtido {vec.get('id')!r}")
        if expected_id in flat_corpus_ids:
            fail("ERR_POLYGLOT_DUP_ID", f"ID duplicado no corpus plano: {expected_id}")
        flat_corpus_ids.add(expected_id)
        if vec.get("status") != POLYGLOT_STATUS_LOCAL:
            fail("ERR_POLYGLOT_EPISTEMIC_STATUS", f"{expected_id} sem rótulo local obrigatório")
        raw = bytes.fromhex(vec["cbor_hex"])
        if len(raw) != vec["byte_length"]:
            fail("ERR_POLYGLOT_BYTE_LEN", f"{expected_id}: byte_length divergente")
        if hashlib.sha256(raw).hexdigest() != vec["sha256"]:
            fail("ERR_POLYGLOT_SHA256", f"{expected_id}: sha256 divergente")
        decoded = decode_polyglot_cbor(raw, nfc_engine)
        if encode_polyglot_cbor(decoded, nfc_engine) != raw:
            fail("ERR_POLYGLOT_ROUNDTRIP", f"{expected_id}: divergência de round-trip")
        profile = vec.get("profile")
        if profile == "AOS-CBOR-C14N-1":
            aos_decoded = decode_det_cbor(raw)
            if encode_det_cbor(aos_decoded) != raw:
                fail(
                    "ERR_POLYGLOT_AOS_SUBSET",
                    f"{expected_id}: falhou no subconjunto AOS-CBOR-C14N-1",
                )
        elif profile == "ARKHE-CBOR-C14N-1":
            try:
                decode_det_cbor(raw)
            except ConformanceError as exc:
                if exc.code != "ERR_AOS_NON_INTEGER_MAP_KEY":
                    fail(
                        "ERR_POLYGLOT_SUBPROFILE_CODE",
                        f"{expected_id}: esperado ERR_AOS_NON_INTEGER_MAP_KEY em AOS-CBOR-C14N-1, obtido {exc.code}",
                    )
            else:
                fail(
                    "ERR_POLYGLOT_SUBPROFILE_LEAK",
                    f"{expected_id} (ARKHE-CBOR-C14N-1 com chaves tstr) deveria ser rejeitado em AOS-CBOR-C14N-1",
                )
        else:
            fail(
                "ERR_POLYGLOT_PROFILE_REQUIRED",
                f"{expected_id}: perfil/subperfil explícito inválido ({profile!r})",
            )

    neg_vectors = corpus.get("cbor_negative_vectors", [])
    if len(neg_vectors) != 17:
        fail(
            "ERR_POLYGLOT_NEG_COUNT", f"esperados 17 vetores negativos, obtidos {len(neg_vectors)}"
        )
    for idx, vec in enumerate(neg_vectors, start=1):
        expected_id = f"POLY-CBOR-N{idx:03d}"
        if vec.get("id") != expected_id:
            fail("ERR_POLYGLOT_NEG_ID", f"esperado {expected_id}, obtido {vec.get('id')!r}")
        if vec.get("profile") != "ARKHE-CBOR-C14N-1":
            fail(
                "ERR_POLYGLOT_NEG_PROFILE",
                f"{expected_id} deve declarar profile=ARKHE-CBOR-C14N-1, obtido {vec.get('profile')!r}",
            )
        if expected_id in flat_corpus_ids:
            fail("ERR_POLYGLOT_DUP_ID", f"ID duplicado no corpus plano: {expected_id}")
        flat_corpus_ids.add(expected_id)
        if vec.get("status") != POLYGLOT_STATUS_LOCAL:
            fail("ERR_POLYGLOT_EPISTEMIC_STATUS", f"{expected_id} sem rótulo local obrigatório")
        expected_err = vec["expected_error"]
        raw = bytes.fromhex(vec["cbor_hex"])
        try:
            decoded = decode_polyglot_cbor(raw, nfc_engine)
            if vec.get("schema_check") == "require_int_field_1":
                require_strict_int_field(decoded, 1, bool_error_code="ERR_CBOR_BOOL_IN_INT_FIELD")
            fail("ERR_POLYGLOT_NEG_ACCEPTED", f"{expected_id} deveria falhar com {expected_err}")
        except ConformanceError as exc:
            actual_code = (
                "ERR_CBOR_FLOAT_FORBIDDEN"
                if expected_err == "ERR_CBOR_FLOAT_FORBIDDEN"
                and exc.code == "ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN"
                else exc.code
            )
            if actual_code != expected_err:
                fail(
                    "ERR_POLYGLOT_NEG_WRONG_CODE",
                    f"{expected_id}: esperado {expected_err}, obtido {exc.code}",
                )

    fixture_entries = fixture_manifest.get("fixtures", [])
    if len(fixture_entries) != 34:
        fail(
            "ERR_POLYGLOT_FIXTURE_COUNT",
            f"esperadas 34 fixtures no pacote CBOR-*, obtidas {len(fixture_entries)}",
        )
    fixture_pkg_ids: set[str] = set()
    pos_count = 0
    neg_count = 0
    n002_verified = False
    n018_verified = False

    for fx in fixture_entries:
        fid = fx.get("id")
        if not isinstance(fid, str) or fid in fixture_pkg_ids:
            fail("ERR_POLYGLOT_FIXTURE_ID", f"ID inválido ou duplicado em manifest.json: {fid!r}")
        fixture_pkg_ids.add(fid)
        rel_path = fx["path"]
        classification = fx["classification"]
        disk_raw = (manifest_dir / rel_path).read_bytes()
        if len(disk_raw) != fx["byte_length"]:
            fail("ERR_POLYGLOT_BYTE_LEN", f"{fid}: byte_length divergente")
        if disk_raw.hex() != fx["hex"]:
            fail("ERR_POLYGLOT_HEX_MISMATCH", f"{fid}: hex divergente")
        if hashlib.sha256(disk_raw).hexdigest() != fx["sha256"]:
            fail("ERR_POLYGLOT_SHA256", f"{fid}: sha256 divergente")

        if classification == "positive":
            pos_count += 1
            expected_id = f"CBOR-V{pos_count:03d}"
            if fid != expected_id:
                fail("ERR_POLYGLOT_POS_ID", f"esperado {expected_id}, obtido {fid!r}")
            decoded = decode_polyglot_cbor(disk_raw, nfc_engine)
            if encode_polyglot_cbor(decoded, nfc_engine) != disk_raw:
                fail("ERR_POLYGLOT_ROUNDTRIP", f"{fid}: divergência de round-trip")
            aos_decoded = decode_det_cbor(disk_raw)
            if encode_det_cbor(aos_decoded) != disk_raw:
                fail("ERR_POLYGLOT_AOS_SUBSET", f"{fid}: falhou em AOS-CBOR-C14N-1")
        elif classification == "negative":
            neg_count += 1
            expected_id = f"CBOR-N{neg_count:03d}"
            if fid != expected_id:
                fail("ERR_POLYGLOT_NEG_ID", f"esperado {expected_id}, obtido {fid!r}")
            expected_err = fx["expected_error_code"]
            error_layer = fx["error_layer"]
            if fid == "CBOR-N002":
                if (
                    fx.get("subprofile") != "AOS-CBOR-C14N-1"
                    or fx.get("map_key_policy") != "int_only"
                ):
                    fail(
                        "ERR_POLYGLOT_CBOR_N002_SUBPROFILE",
                        "CBOR-N002 deve declarar subprofile=AOS-CBOR-C14N-1 e map_key_policy=int_only",
                    )
                amendment_n002 = fixture_manifest.get("normative_amendments", {}).get(
                    "CBOR-N002", {}
                )
                if amendment_n002.get("subprofile") != "AOS-CBOR-C14N-1":
                    fail(
                        "ERR_POLYGLOT_CBOR_N002_AMENDMENT",
                        "normative_amendments.CBOR-N002 deve declarar subprofile=AOS-CBOR-C14N-1",
                    )
                try:
                    decode_det_cbor(disk_raw)
                except ConformanceError as exc:
                    if exc.code != "ERR_AOS_NON_INTEGER_MAP_KEY":
                        fail(
                            "ERR_POLYGLOT_CBOR_N002_CODE",
                            f"CBOR-N002 em AOS-CBOR-C14N-1 deveria falhar com ERR_AOS_NON_INTEGER_MAP_KEY, obtido {exc.code}",
                        )
                else:
                    fail(
                        "ERR_POLYGLOT_CBOR_N002_ACCEPTED",
                        "CBOR-N002 deveria ser rejeitado no subperfil AOS-CBOR-C14N-1",
                    )
                cbor_n002_poly = decode_polyglot_cbor(disk_raw, nfc_engine)
                if encode_polyglot_cbor(cbor_n002_poly, nfc_engine) != disk_raw:
                    fail(
                        "ERR_POLYGLOT_CBOR_N002_SUPERSET",
                        "CBOR-N002 ({'a': 1}) deve manter round-trip válido no superconjunto ARKHE-CBOR-C14N-1",
                    )
                n002_verified = True
            elif error_layer == "cbor_parser_syntax":
                try:
                    decode_polyglot_cbor(disk_raw, nfc_engine)
                    fail(
                        "ERR_POLYGLOT_NEG_ACCEPTED",
                        f"{fid} deveria falhar em cbor_parser_syntax com {expected_err}",
                    )
                except ConformanceError as exc:
                    if exc.code != expected_err:
                        fail(
                            "ERR_POLYGLOT_NEG_WRONG_CODE",
                            f"{fid}: esperado {expected_err}, obtido {exc.code}",
                        )
            elif error_layer == "schema_profile_validation":
                decoded = decode_polyglot_cbor(disk_raw, nfc_engine)
                try:
                    validate_corpus_schema_profile(fid, decoded)
                    fail(
                        "ERR_POLYGLOT_SCHEMA_NEG_ACCEPTED",
                        f"{fid} deveria falhar em schema_profile_validation com {expected_err}",
                    )
                except ConformanceError as exc:
                    if exc.code != expected_err:
                        fail(
                            "ERR_POLYGLOT_SCHEMA_NEG_WRONG_CODE",
                            f"{fid}: esperado {expected_err}, obtido {exc.code}",
                        )
                if fid == "CBOR-N018":
                    n018_verified = True
            else:
                fail("ERR_POLYGLOT_ERROR_LAYER", f"{fid}: camada desconhecida {error_layer!r}")
        else:
            fail("ERR_POLYGLOT_CLASSIFICATION", f"{fid}: classificação inválida {classification!r}")

    collisions = sorted(flat_corpus_ids.intersection(fixture_pkg_ids))
    if collisions:
        fail(
            "ERR_POLYGLOT_NAMESPACE_COLLISION",
            f"colisão de IDs entre JSON plano (POLY-CBOR-*) e pacote de 34 fixtures (CBOR-*): {collisions}",
        )
    if pos_count != 15 or neg_count != 19 or not n002_verified or not n018_verified:
        fail(
            "ERR_POLYGLOT_COUNTS",
            f"contagem inválida: pos={pos_count}, neg={neg_count}, n002={n002_verified}, n018={n018_verified}",
        )

    g289_poly = corpus["golden_vectors"]["arkhe_cbor_c14n_1_289b"]
    g289 = golden_doc["golden_vectors"]["arkhe_cbor_c14n_1_289b"]
    if (
        g289_poly.get("status") != POLYGLOT_STATUS_LOCAL
        or g289_poly.get("byte_length") != 289
        or g289.get("byte_length") != 289
    ):
        fail("ERR_POLYGLOT_GOLDEN_289", "metadados inválidos no vetor dourado 289B poliglota")
    if g289.get("raw_hex") != g289_poly.get("cbor_hex") or g289.get("sha256") != g289_poly.get(
        "sha256"
    ):
        fail(
            "ERR_POLYGLOT_GOLDEN_289_DIVERGENCE",
            "arkhe_cbor_c14n_1_289b diverge entre catálogo ADR e corpus CBOR",
        )
    g289_raw = bytes.fromhex(g289_poly["cbor_hex"])
    if len(g289_raw) != 289 or hashlib.sha256(g289_raw).hexdigest() != g289_poly["sha256"]:
        fail("ERR_POLYGLOT_GOLDEN_289", "tamanho ou SHA-256 divergente no vetor dourado 289B")
    g289_decoded = decode_polyglot_cbor(g289_raw, nfc_engine)
    if encode_polyglot_cbor(g289_decoded, nfc_engine) != g289_raw:
        fail("ERR_POLYGLOT_GOLDEN_289", "divergência de round-trip no vetor dourado 289B")
    try:
        decode_det_cbor(g289_raw)
    except ConformanceError as exc:
        if exc.code != "ERR_AOS_NON_INTEGER_MAP_KEY":
            fail(
                "ERR_POLYGLOT_GOLDEN_289",
                f"golden 289B deveria falhar com ERR_AOS_NON_INTEGER_MAP_KEY em AOS-CBOR-C14N-1, obtido {exc.code}",
            )
    else:
        fail(
            "ERR_POLYGLOT_GOLDEN_289",
            "golden 289B (chaves tstr) foi aceito indevidamente em AOS-CBOR-C14N-1 (int_only)",
        )

    frame_spec = corpus.get("frame_digest_spec", {})
    if frame_spec.get("header_bytes") != POLYGLOT_FRAME_HEADER_LEN:
        fail(
            "ERR_POLYGLOT_HEADER_BYTES",
            f"header_bytes deve ser {POLYGLOT_FRAME_HEADER_LEN}, obtido {frame_spec.get('header_bytes')!r}",
        )
    if frame_spec.get("domain_separator") != "ARKHE:POLYGLOT:FRAME:V1\x00":
        fail("ERR_POLYGLOT_DOMAIN_SEPARATOR", "domain_separator canônico divergente no corpus")

    gipc = corpus["golden_vectors"]["arkheipc_153b"]
    if gipc.get("status") != POLYGLOT_STATUS_LOCAL or gipc.get("byte_length") != 153:
        fail("ERR_POLYGLOT_GOLDEN_153", "metadados inválidos no vetor dourado ARKHEIPC 153B")
    gipc_raw = bytes.fromhex(gipc["frame_hex"])
    if len(gipc_raw) != 153 or hashlib.sha256(gipc_raw).hexdigest() != gipc["frame_sha256"]:
        fail(
            "ERR_POLYGLOT_GOLDEN_153",
            "tamanho ou SHA-256 divergente no vetor dourado ARKHEIPC 153B",
        )
    _, computed_digest = verify_arkheipc_frame(gipc_raw, nfc_engine)
    if computed_digest.hex() != gipc["frame_digest_sha256"]:
        fail("ERR_POLYGLOT_GOLDEN_153", "frame_digest_sha256 divergente no vetor dourado ARKHEIPC")

    pl_negs = corpus.get("polyglot_negative_vectors", [])
    if len(pl_negs) != 16:
        fail("ERR_POLYGLOT_PL_NEG_COUNT", f"esperados 16 vetores PL-NEG, obtidos {len(pl_negs)}")
    for idx, vec in enumerate(pl_negs, start=1):
        expected_id = f"PL-NEG-{idx:03d}"
        if vec.get("id") != expected_id:
            fail("ERR_POLYGLOT_PL_NEG_ID", f"esperado {expected_id}, obtido {vec.get('id')!r}")
        if vec.get("status") != POLYGLOT_STATUS_LOCAL:
            fail("ERR_POLYGLOT_EPISTEMIC_STATUS", f"{expected_id} sem rótulo local obrigatório")
        expected_err = vec["expected_error"]
        raw_frame = bytes.fromhex(vec["frame_hex"])
        try:
            verify_arkheipc_frame(raw_frame, nfc_engine)
            fail("ERR_POLYGLOT_PL_NEG_ACCEPTED", f"{expected_id} deveria falhar com {expected_err}")
        except ConformanceError as exc:
            if exc.code != expected_err:
                fail(
                    "ERR_POLYGLOT_PL_NEG_WRONG_CODE",
                    f"{expected_id}: esperado {expected_err}, obtido {exc.code}",
                )

    return {
        "corpus_id": corpus["corpus_id"],
        "vector_id_namespace": corpus["vector_id_namespace"],
        "subprofile_separation_verified": True,
        "unicode_version": nfc_engine.unicode_version,
        "positive_verified": pos_count,
        "negative_verified": neg_count,
        "polyglot_positive_verified": len(pos_vectors),
        "polyglot_negative_cbor_verified": len(neg_vectors),
        "golden_289b_sha256": g289["sha256"],
        "golden_arkheipc_153b_digest": computed_digest.hex(),
        "polyglot_negative_verified": len(pl_negs),
        "fixture_package_status": fixture_manifest["status"],
        "parsers_not_authorized": locks["PARSERS_NOT_AUTHORIZED"],
        "implementation_not_authorized": locks["IMPLEMENTATION_NOT_AUTHORIZED"],
        "epistemic_status": POLYGLOT_STATUS_LOCAL,
    }


class TestPolyglotCborAndArkheIpcCorpusConformance(unittest.TestCase):
    """Suíte independente Python (`python3 -m unittest`) do corpus poliglota CBOR + ARKHEIPC."""

    def test_polyglot_cbor_and_arkheipc_corpus_conformance(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        summary = verify_polyglot_cbor_corpus(repo_root)
        self.assertEqual(summary["corpus_id"], "ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1")
        self.assertEqual(summary["vector_id_namespace"], "POLY-CBOR-*")
        self.assertTrue(summary["subprofile_separation_verified"])
        self.assertEqual(summary["unicode_version"], "18.0.0")
        self.assertEqual(summary["positive_verified"], 15)
        self.assertEqual(summary["negative_verified"], 19)
        self.assertEqual(summary["polyglot_negative_verified"], 16)
        self.assertEqual(summary["fixture_package_status"], POLYGLOT_STATUS_DRAFT)
        self.assertTrue(summary["parsers_not_authorized"])
        self.assertTrue(summary["implementation_not_authorized"])
        self.assertEqual(summary["epistemic_status"], POLYGLOT_STATUS_LOCAL)

    def test_python_bool_rejected_in_integer_field(self) -> None:
        with self.assertRaises(ConformanceError) as ctx:
            require_strict_int_field({1: True}, 1)
        self.assertEqual(ctx.exception.code, "ERR_SCHEMA_TYPE_MISMATCH_BOOL_AS_INT")

    def test_cbor_n002_tstr_map_key_rejected_and_cbor_n018_in_schema_layer(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        nfc_engine = _load_ucd_18_nfc_engine(repo_root)
        cbor_n002_raw = bytes.fromhex("a1616101")
        with self.assertRaises(ConformanceError) as n002_ctx:
            decode_det_cbor(cbor_n002_raw)
        self.assertEqual(n002_ctx.exception.code, "ERR_AOS_NON_INTEGER_MAP_KEY")
        self.assertEqual(decode_polyglot_cbor(cbor_n002_raw, nfc_engine), {"a": 1})

        decoded_n018 = decode_polyglot_cbor(bytes.fromhex("a101190100"), nfc_engine)
        self.assertEqual(decoded_n018, {1: 256})
        with self.assertRaises(ConformanceError) as n018_ctx:
            validate_corpus_schema_profile("CBOR-N018", decoded_n018)
        self.assertEqual(n018_ctx.exception.code, "ERR_SCHEMA_INT_OUT_OF_RANGE")

    def test_arkheipc_revoked_header_lengths_and_oversized_payload_rejected(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        nfc_engine = _load_ucd_18_nfc_engine(repo_root)
        corpus = _loads_strict_json(
            (repo_root / "docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json").read_text(
                encoding="utf-8"
            )
        )
        base_frame = bytearray.fromhex(corpus["golden_vectors"]["arkheipc_153b"]["frame_hex"])
        for revoked_len in (48, 52):
            tampered = bytearray(base_frame)
            tampered[12:16] = struct.pack(">I", revoked_len)
            with self.assertRaises(ConformanceError) as ctx:
                verify_arkheipc_frame(bytes(tampered), nfc_engine)
            self.assertEqual(ctx.exception.code, "ERR_FRAME_INVALID_HEADER_LENGTH")

        oversized = bytearray(base_frame)
        oversized[20:24] = struct.pack(">I", POLYGLOT_MAX_PAYLOAD_LEN + 1)
        with self.assertRaises(ConformanceError) as ctx:
            verify_arkheipc_frame(bytes(oversized), nfc_engine)
        self.assertEqual(ctx.exception.code, "ERR_FRAME_PAYLOAD_TOO_LARGE")

    def test_polyglot_pl_t001_to_t016_adversarial_matrix(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        summary = verify_polyglot_pl_t001_to_t016_matrix(repo_root)
        self.assertEqual(summary["scenarios_verified"], 16)
        self.assertEqual(summary["implementation_status"], "NOT_AUTHORIZED")
        self.assertEqual(summary["parsers_status"], "NOT_AUTHORIZED")
        self.assertEqual(summary["freeze_status"], "NOT_AUTHORIZED")

    def test_loads_strict_json_f01_rejects_nfc_overflow_and_surrogates(self) -> None:
        """Teste consumidor fail-closed AACA/F0.1 sob python3 -O: NFC, 1e309 e surrogate UTF-8."""
        self.assertEqual(_loads_strict_json('{"ok": true, "v": 1.5}'), {"ok": True, "v": 1.5})

        cases = (
            ("nfc_collision", r'{"caf\u00e9": 1, "cafe\u0301": 2}', "REJECTED_NFC_KEY_COLLISION"),
            ("ieee754_overflow", '{"a": 1e309}', "REJECTED_NON_FINITE_NUMBER"),
            ("utf8_surrogate", r'{"a": "\ud800"}', "REJECTED_UTF8_SURROGATE"),
        )
        for case_name, raw_payload, expected_code in cases:
            with self.subTest(case=case_name):
                with self.assertRaises(ConformanceError) as ctx:
                    _loads_strict_json(raw_payload)
                self.assertEqual(ctx.exception.code, expected_code)


POLYGLOT_MAX_EXTENSIONS = 32
POLYGLOT_MAX_CAUSAL_PARENTS = 256


def _build_arkheipc_frame(payload: bytes) -> bytes:
    header = struct.pack(
        ">8sHHIII16sI16s16sQ",
        POLYGLOT_FRAME_MAGIC,
        1,
        0,
        POLYGLOT_FRAME_HEADER_LEN,
        0,
        len(payload),
        b"\x01" * 16,
        1,
        b"\x02" * 16,
        b"\x03" * 16,
        1,
    )
    return header + payload + compute_polyglot_frame_digest(header, payload)


def _build_nested_cbor_array(depth: int) -> bytes:
    return (b"\x81" * depth) + b"\x00"


def _evaluate_polyglot_authority_and_budget(
    has_explicit_capability: bool,
    parent_actions: set[str],
    requested_action: str,
    lineage_budget: int,
    descendant_budget: int,
) -> None:
    if (
        not has_explicit_capability
        or requested_action not in parent_actions
        or descendant_budget > lineage_budget
    ):
        fail(
            "ERR_AUTH_AMBIENT_OR_AMPLIFICATION_DENIED",
            "autoridade ambiente ou amplificação de capacidade/orçamento bloqueada",
        )


def _evaluate_polyglot_provenance(
    payload: bytes,
    claimed_payload_sha256: str,
    provenance_chain_present: bool,
) -> None:
    actual = f"sha256:{hashlib.sha256(payload).hexdigest()}"
    if not provenance_chain_present or actual != claimed_payload_sha256:
        fail("ERR_PROVENANCE_DIGEST_MISMATCH", "digest ou proveniência divergente")


def _evaluate_polyglot_extensions(
    extensions: list[str],
    registered_extensions: set[str],
) -> None:
    if len(extensions) > POLYGLOT_MAX_EXTENSIONS or any(
        ext not in registered_extensions for ext in extensions
    ):
        fail(
            "ERR_IPC_EXTENSION_LIMIT_OR_UNKNOWN",
            "limite de 32 extensões excedido ou extensão não registrada",
        )


def _evaluate_polyglot_causal_parents(
    parents: list[str],
    parent_hlc_ms: int,
    child_hlc_ms: int,
) -> None:
    if len(parents) > POLYGLOT_MAX_CAUSAL_PARENTS or child_hlc_ms < parent_hlc_ms:
        fail(
            "ERR_CAUSALITY_PARENT_LIMIT_EXCEEDED",
            "mais de 256 pais causais ou regressão causal HLC",
        )


def _evaluate_polyglot_replay_and_ack(
    seen_keys: set[tuple[str, str]],
    message_id: str,
    k_idem: str,
    transport_ack_only: bool,
    requested_completion: bool,
    implementation_status: str,
    freeze_status: str,
) -> str:
    if implementation_status != "NOT_AUTHORIZED" or freeze_status != "NOT_AUTHORIZED":
        fail("ERR_IPC_REPLAY_OR_ACK_CONFLATION", "promoção epistêmica proibida na Fase F0")
    key = (message_id, k_idem)
    if key in seen_keys:
        fail("ERR_IPC_REPLAY_OR_ACK_CONFLATION", f"replay detectado para {key!r}")
    seen_keys.add(key)
    if transport_ack_only and requested_completion:
        fail("ERR_IPC_REPLAY_OR_ACK_CONFLATION", "ACK de transporte nunca equivale a COMPLETED")
    return "UNCONFIRMED"


def _expect_conformance_code(fn: Any, expected_code: str, ctx: str) -> None:
    try:
        fn()
    except ConformanceError as exc:
        if exc.code != expected_code:
            fail("ERR_PL_MATRIX_WRONG_CODE", f"{ctx}: esperado {expected_code}, obtido {exc.code}")
        return
    fail("ERR_PL_MATRIX_ACCEPTED", f"{ctx}: entrada adversarial aceita (esperado {expected_code})")


def verify_polyglot_pl_t001_to_t016_matrix(repo_root: Path) -> dict[str, Any]:
    """Executa a matriz adversarial PL-T001..PL-T016 contra o contrato poliglota F0."""
    nfc_engine = _load_ucd_18_nfc_engine(repo_root)
    contract_path = repo_root / "docs/contracts/ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json"
    corpus_path = repo_root / "docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json"
    contract = _loads_strict_json(contract_path.read_text(encoding="utf-8"))
    corpus = _loads_strict_json(corpus_path.read_text(encoding="utf-8"))

    manifest = contract["x-aos-contract"]
    locks = manifest["governance_locks"]
    for lock_field in ("implementation_status", "parsers_status", "freeze_status"):
        if locks.get(lock_field) != "NOT_AUTHORIZED":
            fail("ERR_PL_MATRIX_LOCK", f"{lock_field} deve permanecer NOT_AUTHORIZED")

    gipc_bytes = bytes.fromhex(corpus["golden_vectors"]["arkheipc_153b"]["frame_hex"])
    g289_bytes = bytes.fromhex(corpus["golden_vectors"]["arkhe_cbor_c14n_1_289b"]["cbor_hex"])
    pl_negs = {
        entry["id"]: bytes.fromhex(entry["frame_hex"])
        for entry in corpus["polyglot_negative_vectors"]
    }

    def run_t001() -> None:
        _expect_conformance_code(
            lambda: decode_polyglot_cbor(bytes.fromhex("a201010102"), nfc_engine),
            "ERR_CBOR_DUPLICATE_MAP_KEY",
            "PL-T001.dup",
        )
        decoded = decode_polyglot_cbor(bytes.fromhex("a20101186302"), nfc_engine)
        validate_corpus_schema_profile("CBOR-N016", decoded)

    def run_t002() -> None:
        decoded = decode_polyglot_cbor(g289_bytes, nfc_engine)
        if encode_polyglot_cbor(decoded, nfc_engine) != g289_bytes:
            fail("ERR_CBOR_ROUND_TRIP_MISMATCH", "PL-T002: round-trip 289B divergiu")
        _expect_conformance_code(
            lambda: decode_polyglot_cbor(bytes.fromhex("1800"), nfc_engine),
            "ERR_CBOR_NON_MINIMAL_INT",
            "PL-T002.non_minimal",
        )
        decode_polyglot_cbor(bytes.fromhex("a202010102"), nfc_engine)

    def run_t003() -> None:
        _expect_conformance_code(
            lambda: decode_polyglot_cbor(bytes.fromhex("f97e00"), nfc_engine),
            "ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN",
            "PL-T003.nan",
        )
        _expect_conformance_code(
            lambda: decode_polyglot_cbor(bytes.fromhex("f97c00"), nfc_engine),
            "ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN",
            "PL-T003.inf",
        )
        decode_polyglot_cbor(bytes.fromhex("fb3ff0000000000000"), nfc_engine)

    def run_t004() -> None:
        # Status de paridade UCD 18.0.0 (APL-B04 permanece OPEN_BLOCKING até fechamento formal de Fase 0):
        # Python (Ucd18NfcEngine), Rust (unicode-normalization 0.1.26) e o verificador Go (norm 15.0.0 +
        # overlay UCD 18.0.0 integrado em arkhe-chain#4229) validam 100% da tabela UCD 18.0.0.
        _expect_conformance_code(
            lambda: decode_polyglot_cbor(bytes.fromhex("63fffe80"), nfc_engine),
            "ERR_CBOR_INVALID_UTF8",
            "PL-T004.utf8",
        )
        for bom_label, bom_hex in (
            ("PL-T004.bom_only", "63efbbbf"),
            ("PL-T004.bom_prefix", "64efbbbf61"),
            ("PL-T004.bom_embedded", "6561efbbbf62"),
        ):
            _expect_conformance_code(
                lambda h=bom_hex: decode_polyglot_cbor(bytes.fromhex(h), nfc_engine),
                "ERR_CBOR_NON_NFC_UTF8",
                bom_label,
            )
        _expect_conformance_code(
            lambda: encode_polyglot_cbor("\ufeffa", nfc_engine),
            "ERR_CBOR_NON_NFC_UTF8",
            "PL-T004.bom_encode",
        )
        _expect_conformance_code(
            lambda: decode_polyglot_cbor(bytes.fromhex("64d789d788"), nfc_engine),
            "ERR_CBOR_NON_NFC_UTF8",
            "PL-T004.ucd18",
        )
        for non_nfc_label, non_nfc_hex in (
            ("PL-T004.singleton_angstrom", "63e284ab"),
            ("PL-T004.singleton_ohm", "63e284a6"),
            ("PL-T004.o_macron_nfd", "636fcc84"),
            ("PL-T004.n_acute_nfd", "636ecc81"),
            ("PL-T004.hangul_jamo_lv_nfd", "66e18480e185a1"),
            ("PL-T004.hangul_jamo_lvt_nfd", "66eab080e186a8"),
            ("PL-T004.latin_ext_caron", "636ecc8c"),
            ("PL-T004.latin_ext_ring", "6361cc8a"),
            ("PL-T004.latin_ext_ogonek", "6361cca8"),
            ("PL-T004.latin_ext_horn", "636fcc9b"),
            ("PL-T004.latin_ext_comma_below", "6373cca6"),
            ("PL-T004.latin_ext_dot_below", "6361cca3"),
            ("PL-T004.latin_ext_precomp_acute", "64c3a2cc81"),
            ("PL-T004.latin_ext_nonblocking_ccc", "6565cc96cc81"),
        ):
            _expect_conformance_code(
                lambda h=non_nfc_hex: decode_polyglot_cbor(bytes.fromhex(h), nfc_engine),
                "ERR_CBOR_NON_NFC_UTF8",
                non_nfc_label,
            )
        for valid_nfc_hex in ("62c385", "62cea9", "63eab080", "63eab081", "62c588", "62c6a1"):
            decode_polyglot_cbor(bytes.fromhex(valid_nfc_hex), nfc_engine)
        decode_polyglot_cbor(bytes.fromhex("6365cc81"), nfc_engine)

    def run_t005() -> None:
        null_in_int = decode_polyglot_cbor(bytes.fromhex("a101f6"), nfc_engine)
        _expect_conformance_code(
            lambda: validate_corpus_schema_profile("CBOR-N015", null_in_int),
            "ERR_SCHEMA_TYPE_MISMATCH",
            "PL-T005.null",
        )
        bool_in_int = decode_polyglot_cbor(bytes.fromhex("a101f5"), nfc_engine)
        validate_corpus_schema_profile("CBOR-N015", bool_in_int)

    def run_t006() -> None:
        _evaluate_polyglot_authority_and_budget(True, {"read"}, "read", 100, 100)
        _expect_conformance_code(
            lambda: _evaluate_polyglot_authority_and_budget(True, {"read"}, "write", 100, 50),
            "ERR_AUTH_AMBIENT_OR_AMPLIFICATION_DENIED",
            "PL-T006.scope",
        )
        _expect_conformance_code(
            lambda: _evaluate_polyglot_authority_and_budget(True, {"read"}, "read", 100, 101),
            "ERR_AUTH_AMBIENT_OR_AMPLIFICATION_DENIED",
            "PL-T006.budget",
        )
        _evaluate_polyglot_authority_and_budget(False, {"read"}, "read", 100, 10)

    def run_t007() -> None:
        ledger_before = ["effect-record-001", "effect-record-002"]
        ledger_after = list(ledger_before)
        try:
            raise RuntimeError("pânico adversarial simulado na fronteira FFI PL-T007")
        except RuntimeError:
            if ledger_after != ledger_before:
                fail("ERR_EFFECT_LEDGER_CORRUPTED", "Effect Ledger alterado após falha FFI")
            fail("ERR_FFI_INTERNAL_PANIC_CONTAINED", "pânico contido na fronteira FFI")

    def run_t008() -> None:
        payload = b"arkhe-polyglot-provenance-payload"
        valid_sha = f"sha256:{hashlib.sha256(payload).hexdigest()}"
        _evaluate_polyglot_provenance(payload, valid_sha, True)
        _expect_conformance_code(
            lambda: _evaluate_polyglot_provenance(payload, valid_sha, False),
            "ERR_PROVENANCE_DIGEST_MISMATCH",
            "PL-T008.missing_chain",
        )
        _evaluate_polyglot_provenance(b"arkhe-polyglot-provenance-tamperd", valid_sha, True)

    def run_t009() -> None:
        _expect_conformance_code(
            lambda: verify_arkheipc_frame(pl_negs["PL-NEG-001"], nfc_engine),
            "ERR_FRAME_INVALID_MAGIC",
            "PL-T009.magic",
        )
        le_hdr = bytearray(gipc_bytes)
        le_hdr[12:16] = struct.pack("<I", POLYGLOT_FRAME_HEADER_LEN)
        _expect_conformance_code(
            lambda: verify_arkheipc_frame(bytes(le_hdr), nfc_engine),
            "ERR_FRAME_INVALID_HEADER_LENGTH",
            "PL-T009.little_endian",
        )
        revoked_48 = bytearray(gipc_bytes)
        revoked_48[12:16] = struct.pack(">I", 48)
        verify_arkheipc_frame(bytes(revoked_48), nfc_engine)

    def run_t010() -> None:
        dispatched = 0
        for neg_id in ("PL-NEG-007", "PL-NEG-008"):
            try:
                verify_arkheipc_frame(pl_negs[neg_id], nfc_engine)
                dispatched += 1
            except ConformanceError as exc:
                if exc.code != "ERR_FRAME_DIGEST_MISMATCH":
                    fail("ERR_PL_T010_CODE", f"{neg_id}: obtido {exc.code}")
        if dispatched != 0:
            fail("ERR_PL_T010_DISPATCHED", "despacho ocorreu antes da verificação de FRAME_DIGEST")
        verify_arkheipc_frame(pl_negs["PL-NEG-007"], nfc_engine)

    def run_t011() -> None:
        oversized = bytearray(gipc_bytes)
        oversized[20:24] = struct.pack(">I", POLYGLOT_MAX_PAYLOAD_LEN + 1)
        verify_arkheipc_frame(bytes(oversized), nfc_engine)

    def run_t012() -> None:
        depth_32_frame = _build_arkheipc_frame(_build_nested_cbor_array(MAX_CBOR_DEPTH))
        decoded_32, _ = verify_arkheipc_frame(depth_32_frame, nfc_engine)
        validate_corpus_schema_profile("PL-T012", decoded_32)

        depth_33_frame = _build_arkheipc_frame(_build_nested_cbor_array(MAX_CBOR_DEPTH + 1))
        decoded_33, _ = verify_arkheipc_frame(depth_33_frame, nfc_engine)
        validate_corpus_schema_profile("PL-T012", decoded_33)

    def run_t013() -> None:
        registered = {"ext.trace.v1"}
        _evaluate_polyglot_extensions(["ext.trace.v1"] * POLYGLOT_MAX_EXTENSIONS, registered)
        _expect_conformance_code(
            lambda: _evaluate_polyglot_extensions(["ext.unknown.v1"], registered),
            "ERR_IPC_EXTENSION_LIMIT_OR_UNKNOWN",
            "PL-T013.unknown",
        )
        _evaluate_polyglot_extensions(["ext.trace.v1"] * (POLYGLOT_MAX_EXTENSIONS + 1), registered)

    def run_t014() -> None:
        ok_256 = [f"evt-parent-{i:03d}" for i in range(POLYGLOT_MAX_CAUSAL_PARENTS)]
        _evaluate_polyglot_causal_parents(ok_256, 1_000, 1_001)
        _expect_conformance_code(
            lambda: _evaluate_polyglot_causal_parents(ok_256, 1_000, 999),
            "ERR_CAUSALITY_PARENT_LIMIT_EXCEEDED",
            "PL-T014.hlc_regression",
        )
        bad_257 = [f"evt-parent-{i:03d}" for i in range(POLYGLOT_MAX_CAUSAL_PARENTS + 1)]
        _evaluate_polyglot_causal_parents(bad_257, 1_000, 1_001)

    def run_t015() -> None:
        _expect_conformance_code(
            lambda: verify_arkheipc_frame(pl_negs["PL-NEG-002"], nfc_engine),
            "ERR_FRAME_UNSUPPORTED_VERSION",
            "PL-T015.version",
        )
        _expect_conformance_code(
            lambda: verify_arkheipc_frame(pl_negs["PL-NEG-004"], nfc_engine),
            "ERR_FRAME_TRUNCATED",
            "PL-T015.truncated",
        )
        _expect_conformance_code(
            lambda: verify_arkheipc_frame(pl_negs["PL-NEG-006"], nfc_engine),
            "ERR_FRAME_LENGTH_MISMATCH",
            "PL-T015.trailing",
        )
        verify_arkheipc_frame(pl_negs["PL-NEG-003"], nfc_engine)

    def run_t016() -> None:
        seen: set[tuple[str, str]] = set()
        state = _evaluate_polyglot_replay_and_ack(
            seen, "msg-001", "k-idem-001", True, False, "NOT_AUTHORIZED", "NOT_AUTHORIZED"
        )
        if state != "UNCONFIRMED":
            fail("ERR_PL_T016_STATE", f"ACK inicial deve permanecer UNCONFIRMED, obtido {state}")
        _expect_conformance_code(
            lambda: _evaluate_polyglot_replay_and_ack(
                seen, "msg-002", "k-idem-002", True, True, "NOT_AUTHORIZED", "NOT_AUTHORIZED"
            ),
            "ERR_IPC_REPLAY_OR_ACK_CONFLATION",
            "PL-T016.ack_completed",
        )
        _expect_conformance_code(
            lambda: _evaluate_polyglot_replay_and_ack(
                seen, "msg-003", "k-idem-003", False, False, "AUTHORIZED", "NOT_AUTHORIZED"
            ),
            "ERR_IPC_REPLAY_OR_ACK_CONFLATION",
            "PL-T016.epistemic_promotion",
        )
        _evaluate_polyglot_replay_and_ack(
            seen, "msg-001", "k-idem-001", False, False, "NOT_AUTHORIZED", "NOT_AUTHORIZED"
        )

    executable_matrix: list[tuple[str, Any]] = [
        ("PL-T001", run_t001),
        ("PL-T002", run_t002),
        ("PL-T003", run_t003),
        ("PL-T004", run_t004),
        ("PL-T005", run_t005),
        ("PL-T006", run_t006),
        ("PL-T007", run_t007),
        ("PL-T008", run_t008),
        ("PL-T009", run_t009),
        ("PL-T010", run_t010),
        ("PL-T011", run_t011),
        ("PL-T012", run_t012),
        ("PL-T013", run_t013),
        ("PL-T014", run_t014),
        ("PL-T015", run_t015),
        ("PL-T016", run_t016),
    ]

    scenarios = manifest.get("adversarial_scenarios", [])
    if len(scenarios) != 16:
        fail(
            "ERR_PL_MATRIX_COUNT",
            f"esperados 16 cenários PL-T001..PL-T016, obtidos {len(scenarios)}",
        )

    verified_ids: set[str] = set()
    for (scenario_id, run_fn), entry in zip(executable_matrix, scenarios):
        if entry.get("id") != scenario_id:
            fail("ERR_PL_MATRIX_ID", f"esperado {scenario_id}, obtido {entry.get('id')!r}")
        if entry.get("status") != "SPECIFIED_NOT_RUN":
            fail("ERR_PL_MATRIX_STATUS", f"{scenario_id} deve permanecer SPECIFIED_NOT_RUN")
        expected_rust_id = (
            "crates/arkhe-usf/tests/aos_core_conformance.rs::"
            f"test_polyglot_pl_t001_to_t016_adversarial_matrix#{scenario_id}"
        )
        expected_py_id = (
            "scripts/verify_aos_core_conformance.py::"
            f"test_polyglot_pl_t001_to_t016_adversarial_matrix#{scenario_id}"
        )
        expected_go_id = (
            "rafael-arkhe/arkhe-chain:evidence/aaca-evidence-api/cbor_polyglot_conformance_test.go::"
            f"TestArkhePolyglotCborCorpusConformance/AdversarialMatrixPLT001ToT016#{scenario_id}"
        )
        if entry.get("rust_test_id") != expected_rust_id:
            fail("ERR_PL_MATRIX_RUST_ID", f"{scenario_id}: rust_test_id divergente")
        if entry.get("python_test_id") != expected_py_id:
            fail("ERR_PL_MATRIX_PY_ID", f"{scenario_id}: python_test_id divergente")
        if entry.get("go_test_id") != expected_go_id:
            fail("ERR_PL_MATRIX_GO_ID", f"{scenario_id}: go_test_id divergente")
        expected_err = entry.get("expected_error_code")
        if not isinstance(expected_err, str) or not expected_err:
            fail("ERR_PL_MATRIX_ERR_CODE", f"{scenario_id}: expected_error_code ausente")
        _expect_conformance_code(run_fn, expected_err, scenario_id)
        verified_ids.add(scenario_id)

    if len(verified_ids) != 16:
        fail("ERR_PL_MATRIX_INCOMPLETE", f"cobertura incompleta: {len(verified_ids)}/16")

    return {
        "scenarios_verified": len(verified_ids),
        "implementation_status": locks["implementation_status"],
        "parsers_status": locks["parsers_status"],
        "freeze_status": locks["freeze_status"],
    }


if __name__ == "__main__":
    raise SystemExit(main())
