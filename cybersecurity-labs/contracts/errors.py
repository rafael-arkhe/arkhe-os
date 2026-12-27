"""Hierarquia fechada de exceções fail-closed para os 10 laboratórios defensivos."""

from __future__ import annotations


class FailClosedError(Exception):
    """Erro base fail-closed indicando bloqueio de operação por violação de invariante."""


class InputLimitError(FailClosedError):
    """Entrada excede o teto permitido de bytes, linhas ou tamanho."""


class PathTraversalError(FailClosedError):
    """Caminho ou symlink tenta escapar do diretório raiz autorizado."""


class BaselineCorruptedError(FailClosedError):
    """Base de baseline ausente, ilegível, inválida ou corrompida."""


class ScopeViolationError(FailClosedError):
    """Alvo de rede fora da sub-rede ou interface explicitamente autorizada."""


class SsrfBlockedError(FailClosedError, ValueError):
    """Requisição HTTP bloqueada pela política anti-SSRF ou esquema inválido."""


class SchemaValidationError(FailClosedError):
    """Payload viola o schema fechado (campo desconhecido, tipo ou valor inválido)."""


class InvalidStateTransitionError(FailClosedError):
    """Transição de estado proibida pela máquina de estados auditada."""


class IntegrityViolationError(FailClosedError):
    """Falha de integridade SHA-256 ou violação de separação evidência/relatório."""


class ReadOnlyViolationError(FailClosedError):
    """Tentativa de escrita ou modificação em modo somente leitura."""
