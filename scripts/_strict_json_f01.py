"""Helper SSOT 100% stdlib para decodificação JSON estrita sob semântica AACA/F0.1.

Interface pública fail-closed compatível com `python3 -O` (zero `assert`):
- `StrictJsonF01Error`: exceção tipada com código canônico e mensagem determinística;
- `loads_strict_json_f01(raw: str) -> Any`: decodifica JSON rejeitando duplicata
  literal de chave, colisão Unicode NFC entre chaves, constantes não finitas
  (`NaN`, `Infinity`, `-Infinity`), overflow IEEE-754 via `parse_float` + `math.isfinite`
  e surrogates UTF-8 em varredura iterativa `O(N)`.
"""

from __future__ import annotations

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


def loads_strict_json_f01(raw: str) -> Any:
    """Decodifica JSON estrito conforme a semântica fechada AACA/F0.1."""
    raise NotImplementedError("AACA/F0.1 loads_strict_json_f01 ainda não implementado")
