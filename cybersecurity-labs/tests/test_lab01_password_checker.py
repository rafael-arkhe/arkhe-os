"""Testes unitários e negativos fail-closed do Lab 01 — Password Strength Checker."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest
from contracts.errors import InputLimitError
from contracts.schemas import PasswordStrength
from labs.lab01_password_checker.checker import MAX_PASSWORD_BYTES, PasswordStrengthChecker


def test_lab01_evaluates_weak_and_strong_passwords() -> None:
    checker = PasswordStrengthChecker()
    weak = checker.evaluate("123456")
    assert weak.strength == PasswordStrength.VERY_WEAK
    assert weak.score < 25

    strong = checker.evaluate("Tr0ub4d0r!K9#mQz2@Vx")
    assert strong.strength in {PasswordStrength.STRONG, PasswordStrength.VERY_STRONG}
    assert strong.entropy_bits > 60
    assert strong.has_lower and strong.has_upper and strong.has_digit and strong.has_symbol


def test_lab01_negative_zero_persistence_zero_echo_and_byte_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Teste negativo fail-closed: zero gravação em disco, zero eco em stdout/stderr e teto de bytes."""
    monkeypatch.chdir(tmp_path)
    secret = "S3gr3d0#Nunc4Vaz4d0!2026"

    checker = PasswordStrengthChecker()
    result = checker.evaluate(secret)

    # Zero arquivos criados no diretório de trabalho
    assert list(tmp_path.iterdir()) == []

    # Zero eco em stdout/stderr ou no objeto retornado
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err
    assert secret not in str(dataclasses.asdict(result))

    # Rejeição fail-closed acima do teto de bytes
    oversized = "A" * (MAX_PASSWORD_BYTES + 1)
    with pytest.raises(InputLimitError, match="excede o teto"):
        checker.evaluate(oversized)
