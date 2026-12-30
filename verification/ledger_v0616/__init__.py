"""Contratos e interface pública do pacote LedgerV0616 (`ocrh-policy-v0.6.16`).

Este módulo define os protocolos públicos (`Protocol`), constantes de política e
a superfície exportada para consumidores do ledger M1/M4 endurecido (`v0.6.16`).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any, Protocol, runtime_checkable

from .crypto_and_locks_v0616 import (
    ANCHOR_DEPLOYMENT_SCOPE,
    AUTHORITY_SCOPE,
    HEX64_RE,
    HEX128_RE,
    AdjudicationError,
    AuthorityTrustStore,
    FaultInjectedError,
    IntegrityError,
    KernelFileLock,
    MultiKernelFileLock,
    PrincipalSigner,
    canonical_bytes,
    canonical_json,
    is_hex64,
    sha256_bytes,
    sha256_file,
    sha256_json,
    strict_json_load_v0616,
    strict_json_loads_v0616,
    write_append_fsync,
    write_atomic_replace,
)
from .domain_semantics_v0616 import (
    ProjectionV0616,
    apply_event_semantic,
    compute_m4_pass,
    replay_v0616,
    sign_and_finalize_event,
)
from .ledger_v0616 import (
    AnchorAuthorityService,
    LedgerV0616,
    activate_reserved_ledger,
    approval_op_journal_path,
    approval_record_path,
    manifest_sidecar_path,
    pending_marker_path,
    quarantine_and_recover_segment,
    recovery_op_journal_path,
    register_new_ledger,
    reserve_new_ledger,
    tx_intent_journal_path,
    validate_anchor_entry_v0616,
    validate_approval_v0616,
    validate_manifest_v0616,
)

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
    "ANCHOR_DEPLOYMENT_SCOPE",
    "ANCHOR_SCHEMA",
    "APPROVAL_OP_SCHEMA",
    "APPROVAL_SCHEMA",
    "AUTHORITY_SCOPE",
    "AdjudicationError",
    "AnchorAuthorityProtocol",
    "AnchorAuthorityService",
    "AuthorityTrustStore",
    "AuthorityTrustStoreProtocol",
    "FaultInjectedError",
    "HEX64_RE",
    "HEX128_RE",
    "IntegrityError",
    "KernelFileLock",
    "LedgerV0616",
    "LedgerV0616Protocol",
    "MANIFEST_SCHEMA",
    "MultiKernelFileLock",
    "POLICY_VERSION",
    "PrincipalSigner",
    "PrincipalSignerProtocol",
    "ProjectionV0616",
    "RECOVERY_OP_SCHEMA",
    "TX_INTENT_SCHEMA",
    "activate_reserved_ledger",
    "apply_event_semantic",
    "approval_op_journal_path",
    "approval_record_path",
    "canonical_bytes",
    "canonical_json",
    "compute_m4_pass",
    "is_hex64",
    "manifest_sidecar_path",
    "pending_marker_path",
    "quarantine_and_recover_segment",
    "recovery_op_journal_path",
    "register_new_ledger",
    "replay_v0616",
    "reserve_new_ledger",
    "sha256_bytes",
    "sha256_file",
    "sha256_json",
    "sign_and_finalize_event",
    "strict_json_load_v0616",
    "strict_json_loads_v0616",
    "tx_intent_journal_path",
    "validate_anchor_entry_v0616",
    "validate_approval_v0616",
    "validate_manifest_v0616",
    "write_append_fsync",
    "write_atomic_replace",
]
