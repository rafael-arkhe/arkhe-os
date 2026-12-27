"""Lab 01 — Password Strength Checker (fail-closed, 100% em memória).

Invariantes fail-closed:
- Zero persistência em disco (nenhum arquivo aberto ou gravado).
- Zero log ou eco da senha em stdout, stderr ou no objeto de retorno.
- Rejeição determinística de entradas acima do teto de bytes (MAX_PASSWORD_BYTES).
"""

from __future__ import annotations

import math
import string

from contracts.errors import InputLimitError
from contracts.schemas import PasswordAssessment, PasswordStrength

MAX_PASSWORD_BYTES = 1024

_COMMON_WEAK_PASSWORDS: frozenset[str] = frozenset(
    {
        "123456",
        "12345678",
        "123456789",
        "password",
        "senha123",
        "qwerty",
        "admin",
        "letmein",
        "welcome",
        "abc123",
        "iloveyou",
        "mudar123",
        "root",
        "toor",
    }
)

_SEQUENCES: tuple[str, ...] = (
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)


def _has_simple_sequence(secret: str, min_run: int = 4) -> bool:
    lowered = secret.lower()
    for seq in _SEQUENCES:
        for idx in range(len(seq) - min_run + 1):
            chunk = seq[idx : idx + min_run]
            if chunk in lowered or chunk[::-1] in lowered:
                return True
    return False


def _has_repeated_run(secret: str, min_run: int = 4) -> bool:
    if len(secret) < min_run:
        return False
    run = 1
    for idx in range(1, len(secret)):
        if secret[idx] == secret[idx - 1]:
            run += 1
            if run >= min_run:
                return True
        else:
            run = 1
    return False


class PasswordStrengthChecker:
    """Avalia força e entropia de senhas estritamente em memória."""

    def __init__(self, *, max_bytes: int = MAX_PASSWORD_BYTES) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes deve ser positivo.")
        self._max_bytes = max_bytes

    def evaluate(self, password: str) -> PasswordAssessment:
        if not isinstance(password, str):
            raise InputLimitError("Senha deve ser fornecida como string.")

        encoded = password.encode("utf-8")
        if len(encoded) > self._max_bytes:
            raise InputLimitError(
                f"Entrada excede o teto de {self._max_bytes} bytes (fail-closed)."
            )

        length = len(password)
        has_lower = any(ch.islower() for ch in password)
        has_upper = any(ch.isupper() for ch in password)
        has_digit = any(ch.isdigit() for ch in password)
        has_symbol = any(ch in string.punctuation or (not ch.isalnum()) for ch in password)

        charset_size = 0
        if has_lower:
            charset_size += 26
        if has_upper:
            charset_size += 26
        if has_digit:
            charset_size += 10
        if has_symbol:
            charset_size += 33

        pool_entropy = length * math.log2(charset_size) if charset_size > 0 and length > 0 else 0.0
        # Entropia de Shannon por caractere para penalizar baixa diversidade
        shannon_bits = 0.0
        if length > 0:
            counts: dict[str, int] = {}
            for ch in password:
                counts[ch] = counts.get(ch, 0) + 1
            shannon_per_char = -sum(
                (cnt / length) * math.log2(cnt / length) for cnt in counts.values()
            )
            shannon_bits = shannon_per_char * length

        entropy_bits = round(min(pool_entropy, max(shannon_bits * 1.5, 0.0)), 2)

        feedback: list[str] = []
        penalty = 0

        if length < 12:
            feedback.append("Use pelo menos 12 caracteres para reduzir risco de força bruta.")
            penalty += 25 if length < 8 else 10
        if not has_lower:
            feedback.append("Adicione letras minúsculas.")
        if not has_upper:
            feedback.append("Adicione letras maiúsculas.")
        if not has_digit:
            feedback.append("Adicione dígitos numéricos.")
        if not has_symbol:
            feedback.append("Adicione símbolos especiais.")

        if password.strip().lower() in _COMMON_WEAK_PASSWORDS:
            feedback.append("Senha corresponde a padrão comum facilmente comprometido.")
            penalty += 60
        if _has_simple_sequence(password):
            feedback.append("Evite sequências previsíveis de teclado ou alfabeto.")
            penalty += 15
        if _has_repeated_run(password):
            feedback.append("Evite repetições consecutivas do mesmo caractere.")
            penalty += 15

        diversity_bonus = sum((has_lower, has_upper, has_digit, has_symbol)) * 10
        raw_score = int(min(60.0, entropy_bits * 0.75)) + diversity_bonus - penalty
        score = max(0, min(100, raw_score))

        if length == 0 or score < 25:
            strength = PasswordStrength.VERY_WEAK
        elif score < 45:
            strength = PasswordStrength.WEAK
        elif score < 65:
            strength = PasswordStrength.FAIR
        elif score < 85:
            strength = PasswordStrength.STRONG
        else:
            strength = PasswordStrength.VERY_STRONG

        return PasswordAssessment(
            length=length,
            entropy_bits=entropy_bits,
            score=score,
            strength=strength,
            has_lower=has_lower,
            has_upper=has_upper,
            has_digit=has_digit,
            has_symbol=has_symbol,
            feedback=tuple(feedback),
        )
