"""Helper SSOT 100% stdlib para decodificação JSON estrita sob semântica AACA/F0.1.

Interface pública fail-closed compatível com `python3 -O` (zero `assert`):
- `StrictJsonF01Error`: exceção tipada com código canônico e mensagem determinística;
- `loads_strict_json_f01(raw: str) -> Any`: decodifica JSON rejeitando duplicata
  literal de chave, colisão Unicode NFC entre chaves, constantes não finitas
  (`NaN`, `Infinity`, `-Infinity`), overflow IEEE-754 via `parse_float` + `math.isfinite`
  e surrogates UTF-8 em varredura iterativa `O(N)`.
"""

from __future__ import annotations

import json
import math
import unicodedata
from typing import Any

CODE_JSON_INVALID = "JSON_INVALID"
CODE_JSON_DUPLICATE_KEY = "JSON_DUPLICATE_KEY"
CODE_JSON_NFC_KEY_COLLISION = "JSON_NFC_KEY_COLLISION"
CODE_JSON_NON_FINITE = "JSON_NON_FINITE"
CODE_JSON_UTF8_SURROGATE = "JSON_UTF8_SURROGATE"


class StrictJsonF01Error(ValueError):
    """Erro fail-closed lançado quando um payload JSON viola a semântica AACA/F0.1."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _reject_non_finite_constant(token: str) -> Any:
    """Rejeita constantes JSON não finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise StrictJsonF01Error(
        CODE_JSON_NON_FINITE,
        f"constante numérica não finita proibida em JSON: {token!r}",
    )


def _parse_finite_float(token: str) -> float:
    """Converte literal numérico para `float` rejeitando overflow IEEE-754 não finito."""
    value = float(token)
    if not math.isfinite(value):
        raise StrictJsonF01Error(
            CODE_JSON_NON_FINITE,
            f"overflow IEEE-754 ou número não finito proibido em JSON: {token!r}",
        )
    return value


def _reject_duplicate_or_nfc_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves duplicadas literais e colisões Unicode NFC no mesmo objeto JSON."""
    out: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in out:
            raise StrictJsonF01Error(
                CODE_JSON_DUPLICATE_KEY,
                f"chave JSON duplicada detectada (fail-closed): {key!r}",
            )
        nfc_key = unicodedata.normalize("NFC", key)
        if nfc_key in seen_nfc:
            raise StrictJsonF01Error(
                CODE_JSON_NFC_KEY_COLLISION,
                f"colisão Unicode NFC entre chaves JSON detectada (fail-closed): "
                f"{seen_nfc[nfc_key]!r} e {key!r}",
            )
        seen_nfc[nfc_key] = key
        out[key] = value
    return out


def _reject_utf8_surrogates_iterative(root: Any) -> None:
    """Rejeita surrogates UTF-8 (U+D800..U+DFFF) em toda a árvore JSON em O(N) iterativo."""
    stack: list[Any] = [root]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise StrictJsonF01Error(
                    CODE_JSON_UTF8_SURROGATE,
                    f"surrogate UTF-8 proibido detectado em string JSON (fail-closed): {exc}",
                ) from exc
        elif isinstance(current, dict):
            stack.extend(current.keys())
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def loads_strict_json_f01(raw: str) -> Any:
    """Decodifica JSON estrito conforme a semântica fechada AACA/F0.1."""
    if not isinstance(raw, str):
        raise StrictJsonF01Error(CODE_JSON_INVALID, "entrada JSON deve ser str")
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise StrictJsonF01Error(
            CODE_JSON_UTF8_SURROGATE,
            f"surrogate UTF-8 proibido detectado em entrada JSON (fail-closed): {exc}",
        ) from exc
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_or_nfc_keys,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_float,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise StrictJsonF01Error(CODE_JSON_INVALID, f"JSON inválido: {exc}") from exc

    _reject_utf8_surrogates_iterative(parsed)
    return parsed
