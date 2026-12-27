"""Contratos e interface pública do pacote LedgerV0616 (`ocrh-policy-v0.6.16`).

Este módulo define os protocolos públicos (`Protocol`), constantes de política e
a superfície exportada para consumidores do ledger M1/M4 endurecido (`v0.6.16`).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any, Protocol, runtime_checkable

POLICY_VERSION = "ocrh-policy-v0.6.16"
ANCHOR_SCHEMA = "aaca-anchor-registry-v0.6.16"
MANIFEST_SCHEMA = "aaca-recovery-manifest-v0.6.16"
APPROVAL_SCHEMA = "aaca-recovery-approval-v0.6.16"
RECOVERY_OP_SCHEMA = "aaca-recovery-op-journal-v0.6.16"
APPROVAL_OP_SCHEMA = "aaca-approval-op-journal-v0.6.16"
TX_INTENT_SCHEMA = "aaca-tx-intent-journal-v0.6.16"


@runtime_checkable
class PrincipalSignerProtocol(Protocol):
    """Contrato de assinador Ed25519 por principal (chave privada isolada)."""

    principal_id: str
    role: str

    def public_key_hex(self) -> str: ...

    def sign_obj(self, domain_tag: str, obj: dict[str, Any]) -> str: ...


@runtime_checkable
class AuthorityTrustStoreProtocol(Protocol):
    """Contrato do repositório local de chaves públicas e papéis autorizados."""

    def register_principal(
        self,
        principal_id: str,
        public_key_hex: str,
        roles: Iterable[str],
        active: bool = True,
    ) -> None: ...

    def revoke_principal(self, principal_id: str) -> None: ...

    def trust_store_digest(self) -> str: ...

    def verify_action_signature(
        self,
        operation: str,
        principal_id: str,
        claimed_role: str,
        domain_tag: str,
        signed_payload: dict[str, Any],
        signature_hex: str,
    ) -> None: ...


@runtime_checkable
class AnchorAuthorityProtocol(Protocol):
    """Contrato do serviço de registro de ancoragem assinado com Ed25519."""

    registry_path: str
    allowed_root: str | None

    def initialize_empty_registry(self) -> dict[str, Any]: ...

    def get_entry(self, ledger_path: str) -> dict[str, Any] | None: ...


@runtime_checkable
class LedgerV0616Protocol(Protocol):
    """Contrato operacional público do LedgerV0616 (H-165..H-172)."""

    persist_path: str

    def verify_ledger_integrity(self) -> dict[str, Any]: ...

    def resume_from_recovery(
        self,
        approver_signer: PrincipalSignerProtocol,
        approved: bool,
        fault_at: str | None = None,
    ) -> dict[str, Any]: ...

    def reconcile_in_flight_tx(self) -> dict[str, Any]: ...

    def register_evidence(
        self,
        eid: str,
        h_id: str,
        polarity: str,
        raw_content: str,
        signer: PrincipalSignerProtocol,
        evidence_namespace: str = "EMPIRICAL_UNVERIFIED",
        event_id: str | None = None,
        fault_at: str | None = None,
    ) -> dict[str, Any]: ...

    def adjudicate_evidence(
        self,
        event_id: str,
        eid: str,
        qualification_status: str,
        adjudication_status: str,
        signer: PrincipalSignerProtocol,
        superseded_by_evidence_id: str | None = None,
        fault_at: str | None = None,
    ) -> dict[str, Any]: ...

    def issue_m4_receipt(
        self,
        receipt_id: str,
        h_id: str,
        signer: PrincipalSignerProtocol,
        event_id: str | None = None,
        fault_at: str | None = None,
    ) -> dict[str, Any]: ...

    def transition(
        self,
        event_id: str,
        h_id: str,
        ttype: str,
        reason_code: str,
        signer: PrincipalSignerProtocol,
        receipt_id: str | None = None,
        fault_at: str | None = None,
    ) -> dict[str, Any]: ...


__all__ = [
    "ANCHOR_SCHEMA",
    "APPROVAL_OP_SCHEMA",
    "APPROVAL_SCHEMA",
    "AnchorAuthorityProtocol",
    "AuthorityTrustStoreProtocol",
    "LedgerV0616Protocol",
    "MANIFEST_SCHEMA",
    "POLICY_VERSION",
    "PrincipalSignerProtocol",
    "RECOVERY_OP_SCHEMA",
    "TX_INTENT_SCHEMA",
]
