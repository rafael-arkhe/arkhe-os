#!/usr/bin/env python3
"""Contrato e harness read-only de conformidade de endpoints Juno & WSS.

Materializa fora do Authority Plane do Arkhe-OS os contratos:
- AOS-JUNO-ENDPOINT-CONFORMANCE-v0.1 (`IMPLEMENTATION = NOT_AUTHORIZED`, `FREEZE = NOT_AUTHORIZED`)
- AOS-WSS-ENDPOINT-CONFORMANCE-v0.1 (`IMPLEMENTATION = NOT_AUTHORIZED`, `FREEZE = NOT_AUTHORIZED`)

Princípios arquiteturais obrigatórios (`PROVAR, NÃO PROMETER`):
- Transporte não é autoridade (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`).
- Zero efeitos externos (`JNO-I09`): estritamente operações de leitura.
- Proibida conversão automática `https://` -> `wss://` (`JNO-I03`).
- Proibida promoção implícita (`HTTP 200`, `WSS ACK` ou `gRPC OK` nunca promovem
  automaticamente a `CONFORMANCE_VERIFIED` nem comprovam finalização no Effect Ledger).
- Zero API keys hardcoded.
- Evidência reproduzível com relatório JSON determinístico (UTC) e manifesto `sha256sums.txt`.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import re
import sys
import time
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import parse_qsl, urlparse

# ═══════════════════════════════════════════════════════════════════════════
# Metadados Normativos (estritamente FORA do Authority Plane)
# ═══════════════════════════════════════════════════════════════════════════

JUNO_CONTRACT_ID: str = "AOS-JUNO-ENDPOINT-CONFORMANCE-v0.1"
WSS_CONTRACT_ID: str = "AOS-WSS-ENDPOINT-CONFORMANCE-v0.1"
REGISTRY_CONTRACT_ID: str = "AOS-WSS-ENDPOINT-REGISTRY-v0.1"
AUTH_CONTRACT_ID: str = "AOS-AUTH-001"
EFFECT_CONTRACT_ID: str = "AOS-EFFECT-001"
RECOVERY_CONTRACT_ID: str = "AOS-RECOVERY-001"

AOS_CBOR_PROFILE: str = "AOS-CBOR-C14N-1"
AOS_AUTH_EXTERNAL_AAD: bytes = b"ARKHE-AOS-AUTH-001-v1"
REVOKED_LEGACY_EXTERNAL_AAD: bytes = b"AOS-AUTH-001/v1"
AOS_CAPABILITY_CONTENT_TYPE: str = "application/aos-capability+cbor"
COSE_ALG_EDDSA: int = -8
PQC_TRANSITION_POLICY_ID: str = "AOS-PQC-TRANSITION-POLICY-v0.1"
PQC_ED25519_CUTOFF_DATE: str = "2028-01-01"
PQC_ED25519_POST_2028_ERROR_CODE: str = "ED25519_SIGN_DISALLOWED_POST_2028"
PQC_CLOSED_SIGNATURE_PROFILES: frozenset[str] = frozenset(
    {"ED25519", "HYBRID_ED25519_ML_DSA_65", "ML_DSA_65"}
)
_PQC_ISO_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
DEFAULT_MAX_WSS_FRAME_BYTES: int = 65_536
STRICT_WSS_TLS_VERSIONS: frozenset[str] = frozenset({"TLSv1.3"})
CANONICAL_VECTORS_REL_PATH: Path = Path("docs/contracts/vectors/aos-cp-vectors-v0.1.json")
CANONICAL_WSS_REGISTRY_REL_PATH: Path = Path("docs/contracts/AOS-WSS-ENDPOINT-REGISTRY-v0.1.json")
CANONICAL_WSS_CONFORMANCE_DOC_REL_PATH: Path = Path(
    "docs/contracts/AOS-WSS-ENDPOINT-CONFORMANCE-v0.1.md"
)

AUTHORITY_PLANE: bool = False
IMPLEMENTATION_STATUS: str = "NOT_AUTHORIZED"
FREEZE_STATUS: str = "NOT_AUTHORIZED"
READ_ONLY_MODE: bool = True
LIVE_PROBE_EXECUTED: bool = False
SELF_TEST_REPORT_SCHEMA_VERSION: str = "aos.juno_wss_conformance.self_test_report.v0.1"

OSMOSIS_MAX_RPS: float = 5.0
OSMOSIS_MIN_SPACING_MS: int = 250
DEFAULT_MAX_TIP_DRIFT_BLOCKS: int = 50


# ═══════════════════════════════════════════════════════════════════════════
# Catálogos Normativos: Invariantes, Matrizes de Teste e Bloqueios
# ═══════════════════════════════════════════════════════════════════════════

JNO_INVARIANTS: dict[str, str] = {
    "JNO-I01": "chain_id explícito obrigatório (ex.: juno-1; divergência falha fechado).",
    "JNO-I02": "Identidades TLS, provedor e CometBFT estritamente separadas e auditáveis.",
    "JNO-I03": "Protocolos não intercambiáveis; proibida conversão automática https:// -> wss://.",
    "JNO-I04": "Evidência reproduzível com relatório JSON determinístico (UTC) e sha256sums.txt.",
    "JNO-I05": "Proibida promoção implícita de HTTP 200 / WSS ACK / gRPC OK a CONFORMANCE_VERIFIED.",
    "JNO-I06": "Falha conservadora (fail-closed) para plaintext h2c, catching_up=true, erro ou drift.",
    "JNO-I07": "Comparação independente cross-provider e verificação com verifier_identity != executor_identity.",
    "JNO-I08": "Escopo operacional explicitamente declarado (tip, archive, sqs, documentary).",
    "JNO-I09": "Zero efeitos externos: exclusivamente operações de leitura; proibido transmitir transações.",
    "JNO-I10": "Sem falsa confirmação no Effect Ledger (ACKNOWLEDGED != UNCONFIRMED != COMPLETED).",
}

WSS_INVARIANTS: dict[str, str] = {
    "WSS-I01": "TLS obrigatório (TLSv1.2+/TLSv1.3) para transporte WSS e endpoints seguros; proibido ws://.",
    "WSS-I02": "Separação estrita entre URI wss://host/path, multiaddress libp2p e gateway HTTP IPFS.",
    "WSS-I03": "Proibida derivação ou conversão automática de https:// para wss://.",
    "WSS-I04": "Conexão WSS segura não equivale a autorização (AOS-AUTH-001).",
    "WSS-I05": "Entrega confiável ou WSS ACK não equivale a execução comprovada (AOS-EFFECT-001).",
    "WSS-I06": "Reconexão WSS não equivale a recuperação comprovada (AOS-RECOVERY-001).",
    "WSS-I07": "Registro inicial fora do Authority Plane com identidades inicialmente NOT_OBSERVED.",
    "WSS-I08": "Observação explícita de status + subscribe tm.event='NewBlock' + unsubscribe_all limpo.",
    "WSS-I09": "Zero segredos ou API keys hardcoded em URIs, cabeçalhos ou fixtures.",
    "WSS-I10": "Respeito rigoroso a limites de taxa por rede (Osmosis >= 250ms, <= 5 req/s).",
    "WSS-I11": "Validação de chain_id e altura de bloco contra consenso cross-provider.",
    "WSS-I12": "Evidência de conformidade selada por timestamp UTC e manifesto sha256sums.txt.",
}

WSS_INT_INVARIANTS: dict[str, str] = {
    "WSS-INT-I01": "Sessões wss:// ou WS-Security nunca substituem aos-cose-sign1 (AOS-AUTH-001, Ed25519 puro, AAD ARKHE-AOS-AUTH-001-v1).",
    "WSS-INT-I02": "Proibida tradução de capability Arkhe em SAML/UsernameToken ou promoção de SAML/UsernameToken a capability.",
    "WSS-INT-I03": "Proteção contra replay de nonce, monotonic_deadline_ns e monotonicidade de RevocationState (revocation_epoch, sequence).",
    "WSS-INT-I04": "Proibida promoção ACKNOWLEDGED -> COMPLETED via WSS ACK / HTTP 200 / gRPC OK; exige C1-C11.",
    "WSS-INT-I05": "Preservação estrita de UNCONFIRMED sob queda de socket, reset TLS ou timeout até prova F1-F7 ou C1-C11.",
    "WSS-INT-I06": "Reconexão e failover sem reenvio cego em efeitos NON_IDEMPOTENT (algoritmo R0-R8 com idempotency-scope completo).",
    "WSS-INT-I07": "Alinhamento com AOS-JUNO-ENDPOINT-CONFORMANCE-v0.1 (juno-1, JNO-WSS-001, 32 registros e comparação independente).",
    "WSS-INT-I08": "Bloqueio de dependências Cargo de transporte até o Gate G0 enquanto IMPLEMENTATION=NOT_AUTHORIZED.",
}

READ_ONLY_TEST_MATRIX: dict[str, tuple[str, ...]] = {
    "RPC": tuple(f"RPC-T{i:02d}" for i in range(1, 9)),
    "WSS": tuple(f"WSS-T{i:02d}" for i in range(1, 10)),
    "REST": tuple(f"REST-T{i:02d}" for i in range(1, 9)),
    "GRPC": tuple(f"GRPC-T{i:02d}" for i in range(1, 9)),
    "GRPC_WEB": tuple(f"GRPCWEB-T{i:02d}" for i in range(1, 7)),
}

JNO_BLOCKERS: tuple[str, ...] = tuple(f"JNO-B{i:02d}" for i in range(1, 13))


# ═══════════════════════════════════════════════════════════════════════════
# Exceções Fail-Closed do Contrato
# ═══════════════════════════════════════════════════════════════════════════


class ConformanceContractError(ValueError):
    """Erro base fail-closed para violações do contrato de conformidade."""

    def __init__(self, invariant_id: str, message: str) -> None:
        self.invariant_id = invariant_id
        super().__init__(f"[{invariant_id}] {message}")


class ProtocolConversionError(ConformanceContractError):
    """Violação de JNO-I03 / WSS-I02 / WSS-I03 (conversão ou mistura de esquema/taxonomia)."""


class ExternalEffectForbiddenError(ConformanceContractError):
    """Violação de JNO-I09 (tentativa de operação mutável ou transmissão de transação)."""


class ImplicitPromotionError(ConformanceContractError):
    """Violação de JNO-I05 / JNO-I10 / AOS-EFFECT-001 (promoção implícita sem verificação independente)."""


class ApiKeyExposureError(ConformanceContractError):
    """Violação de WSS-I09 (API key ou credencial hardcoded detectada)."""


class RateLimitViolationError(ConformanceContractError):
    """Violação de WSS-I10 (espaçamento mínimo de rate limit desrespeitado)."""


class ManifestIntegrityError(ConformanceContractError):
    """Violação de JNO-I04 / WSS-I12 (falha na integridade do manifesto sha256sums.txt)."""


class LayerCRejectionError(ConformanceContractError):
    """Rejeição fail-closed da Camada C (AOS-WSS-ENDPOINT-CONFORMANCE-v0.1)."""

    def __init__(self, invariant_id: str, error_code: str, message: str) -> None:
        self.error_code = error_code
        super().__init__(invariant_id, f"{error_code}: {message}")


class CborDeterministicError(LayerCRejectionError):
    """Erro fail-closed do decodificador/codificador AOS-CBOR-C14N-1 (RFC 8949)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__("WSS-INT-I01", error_code, message)


# ═══════════════════════════════════════════════════════════════════════════
# Tipos e Schemas Fechados (Imutáveis)
# ═══════════════════════════════════════════════════════════════════════════


class EndpointProtocol(str, Enum):
    """Protocolos suportados pelo harness read-only (não intercambiáveis)."""

    RPC = "RPC"
    WSS = "WSS"
    REST = "REST"
    GRPC = "GRPC"
    GRPC_WEB = "GRPC_WEB"
    SQS = "SQS"


class AddressTaxonomy(str, Enum):
    """Taxonomia estrita de endereços (WSS-I02)."""

    WSS_URI = "WSS_URI"
    HTTPS_ENDPOINT = "HTTPS_ENDPOINT"
    GRPC_ENDPOINT = "GRPC_ENDPOINT"
    LIBP2P_MULTIADDR = "LIBP2P_MULTIADDR"
    IPFS_HTTP_GATEWAY = "IPFS_HTTP_GATEWAY"


class RegistryStatus(str, Enum):
    """Estado inicial de entrada no AOS-WSS-ENDPOINT-REGISTRY-v0.1."""

    DOCUMENTED = "DOCUMENTED"
    DIRECTORY_LISTED = "DIRECTORY_LISTED"
    SCANNER_LISTED = "SCANNER_LISTED"
    UNVERIFIED = "UNVERIFIED"


class IdentityObservationStatus(str, Enum):
    """Estado de observação independente das identidades TLS, provedor e CometBFT."""

    NOT_OBSERVED = "NOT_OBSERVED"
    OBSERVED_MATCH = "OBSERVED_MATCH"
    OBSERVED_MISMATCH = "OBSERVED_MISMATCH"


class ConformanceClassification(str, Enum):
    """Classificação fail-closed resultante da avaliação read-only."""

    CONFORMANCE_VERIFIED = "CONFORMANCE_VERIFIED"
    DEGRADED = "DEGRADED"
    NON_CONFORMANT = "NON_CONFORMANT"
    OFFLINE = "OFFLINE"
    DOCUMENTARY_ONLY = "DOCUMENTARY_ONLY"
    UNVERIFIED = "UNVERIFIED"


class EffectLedgerState(str, Enum):
    """Estados do Effect Ledger (AOS-EFFECT-001) para guarda anti-promoção (JNO-I10)."""

    ACKNOWLEDGED = "ACKNOWLEDGED"
    OUTCOME_PENDING = "OUTCOME_PENDING"
    UNCONFIRMED = "UNCONFIRMED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class ReadOnlyOperation(str, Enum):
    """Allowlist fechada de operações de leitura permitidas (JNO-I09)."""

    RPC_STATUS = "GET /status"
    REST_NODE_INFO = "GET /cosmos/base/tendermint/v1beta1/node_info"
    REST_BLOCKS_LATEST = "GET /cosmos/base/tendermint/v1beta1/blocks/latest"
    WSS_STATUS = "WSS status"
    WSS_SUBSCRIBE_NEW_BLOCK = "WSS subscribe tm.event='NewBlock'"
    WSS_UNSUBSCRIBE_ALL = "WSS unsubscribe_all"
    GRPC_GET_NODE_INFO = "gRPC GetNodeInfo"
    GRPCWEB_GET_NODE_INFO = "gRPC-Web GetNodeInfo"
    SQS_HEALTHCHECK = "SQS /healthcheck"
    NOSTR_REQ = "Nostr REQ"
    NOSTR_EOSE = "Nostr EOSE"
    NOSTR_CLOSE = "Nostr CLOSE"
    FILECOIN_VERSION = "Filecoin.Version"
    FILECOIN_CHAIN_HEAD = "Filecoin.ChainHead"
    FILECOIN_CHAIN_NOTIFY = "Filecoin.ChainNotify"


ALLOWED_READ_ONLY_OPERATIONS: frozenset[str] = frozenset(op.value for op in ReadOnlyOperation)

REQUIRED_PRIORITIZED_WEB3_FAMILIES: dict[str, tuple[str, ...]] = {
    "libp2p/IPFS": ("libp2p-wss-transport", "ipfs-http-gateway"),
    "HashTree/Nostr": ("hashtree-nostr-nip01-wss",),
    "RPC WSS": ("cosmos-cometbft-rpc-wss", "evm-jsonrpc-wss"),
    "Filecoin": ("filecoin-lotus-jsonrpc-wss",),
}

PROTOCOL_FAMILY_READ_ONLY_OPERATIONS: dict[str, frozenset[ReadOnlyOperation]] = {
    "hashtree-nostr-nip01-wss": frozenset(
        {
            ReadOnlyOperation.NOSTR_REQ,
            ReadOnlyOperation.NOSTR_EOSE,
            ReadOnlyOperation.NOSTR_CLOSE,
        }
    ),
    "filecoin-lotus-jsonrpc-wss": frozenset(
        {
            ReadOnlyOperation.FILECOIN_VERSION,
            ReadOnlyOperation.FILECOIN_CHAIN_HEAD,
            ReadOnlyOperation.FILECOIN_CHAIN_NOTIFY,
        }
    ),
    "cosmos-cometbft-rpc-wss": frozenset(
        {
            ReadOnlyOperation.WSS_STATUS,
            ReadOnlyOperation.WSS_SUBSCRIBE_NEW_BLOCK,
            ReadOnlyOperation.WSS_UNSUBSCRIBE_ALL,
        }
    ),
}

PROTOCOL_FAMILY_FORBIDDEN_MUTATING_OPERATIONS: dict[str, frozenset[str]] = {
    "hashtree-nostr-nip01-wss": frozenset({"EVENT", "NOSTR EVENT"}),
    "filecoin-lotus-jsonrpc-wss": frozenset(
        {
            "MPOOLPUSH",
            "FILECOIN.MPOOLPUSH",
            "MPOOLPUSHMESSAGE",
            "FILECOIN.MPOOLPUSHMESSAGE",
        }
    ),
}


@dataclass(frozen=True)
class EndpointRecord:
    """Registro individual de endpoint no catálogo read-only (fora do Authority Plane)."""

    record_id: str
    network: str
    expected_chain_id: str
    protocol: EndpointProtocol
    endpoint_uri: str
    provider: str
    taxonomy: AddressTaxonomy
    registry_status: RegistryStatus = RegistryStatus.DIRECTORY_LISTED
    tls_required: bool = True
    tls_identity: IdentityObservationStatus = IdentityObservationStatus.NOT_OBSERVED
    provider_identity: IdentityObservationStatus = IdentityObservationStatus.NOT_OBSERVED
    cometbft_identity: IdentityObservationStatus = IdentityObservationStatus.NOT_OBSERVED
    role: str = "tip"
    min_spacing_ms: int = 0
    read_only_ops: tuple[ReadOnlyOperation, ...] = ()


@dataclass(frozen=True)
class ProbeObservation:
    """Observação imutável produzida por uma sonda read-only."""

    record_id: str
    operation: str
    probe_uri: str
    observed_at_utc: str
    tls_verified: bool = False
    tls_version: str | None = None
    plaintext_h2c: bool = False
    transport_ack_only: bool = False
    http_status: int | None = None
    grpc_status: int | None = None
    observed_chain_id: str | None = None
    latest_block_height: int | None = None
    catching_up: bool | None = None
    wss_newblock_height: int | None = None
    wss_unsubscribed_cleanly: bool | None = None
    tls_subject: str | None = None
    cometbft_node_id: str | None = None
    error_code: str | None = None
    latency_ms: float | None = None
    independent_verifier_id: str | None = None
    executor_id: str | None = None
    headers: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class EndpointEvaluation:
    """Resultado determinístico fail-closed da avaliação de um endpoint."""

    record_id: str
    network: str
    expected_chain_id: str
    observed_chain_id: str | None
    protocol: EndpointProtocol
    classification: ConformanceClassification
    violated_invariants: tuple[str, ...]
    blocking_ids: tuple[str, ...]
    reasons: tuple[str, ...]
    height_drift_from_tip: int | None
    effect_ledger_promotion_blocked: bool
    tls_identity_status: IdentityObservationStatus
    provider_identity_status: IdentityObservationStatus
    cometbft_identity_status: IdentityObservationStatus

    def to_dict(self) -> dict[str, Any]:
        """Serializa a avaliação de forma determinística."""
        return {
            "blocking_ids": list(self.blocking_ids),
            "classification": self.classification.value,
            "cometbft_identity_status": self.cometbft_identity_status.value,
            "effect_ledger_promotion_blocked": self.effect_ledger_promotion_blocked,
            "expected_chain_id": self.expected_chain_id,
            "height_drift_from_tip": self.height_drift_from_tip,
            "network": self.network,
            "observed_chain_id": self.observed_chain_id,
            "protocol": self.protocol.value,
            "provider_identity_status": self.provider_identity_status.value,
            "reasons": list(self.reasons),
            "record_id": self.record_id,
            "tls_identity_status": self.tls_identity_status.value,
            "violated_invariants": list(self.violated_invariants),
        }


@dataclass(frozen=True)
class NetworkSummary:
    """Resumo agregado por rede (sem promover automaticamente resultados)."""

    network: str
    expected_chain_id: str
    total_records: int
    verified_read_only_count: int
    degraded_count: int
    non_conformant_count: int
    offline_count: int
    documentary_only_count: int
    unverified_count: int
    reference_tip_height: int | None

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resumo por rede de forma determinística."""
        return {
            "degraded_count": self.degraded_count,
            "documentary_only_count": self.documentary_only_count,
            "expected_chain_id": self.expected_chain_id,
            "network": self.network,
            "non_conformant_count": self.non_conformant_count,
            "offline_count": self.offline_count,
            "reference_tip_height": self.reference_tip_height,
            "total_records": self.total_records,
            "unverified_count": self.unverified_count,
            "verified_read_only_count": self.verified_read_only_count,
        }


@dataclass(frozen=True)
class ConformanceReport:
    """Relatório determinístico de conformidade read-only (JNO-I04)."""

    contract_ids: tuple[str, ...]
    registry_contract_id: str
    authority_plane: bool
    implementation_status: str
    freeze_status: str
    read_only_mode: bool
    generated_at_utc: str
    network_summaries: tuple[NetworkSummary, ...]
    evaluations: tuple[EndpointEvaluation, ...]
    canonical_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório completo com chaves ordenadas."""
        return {
            "authority_plane": self.authority_plane,
            "canonical_sha256": self.canonical_sha256,
            "contract_ids": list(self.contract_ids),
            "evaluations": [item.to_dict() for item in self.evaluations],
            "freeze_status": self.freeze_status,
            "generated_at_utc": self.generated_at_utc,
            "implementation_status": self.implementation_status,
            "network_summaries": [summary.to_dict() for summary in self.network_summaries],
            "read_only_mode": self.read_only_mode,
            "registry_contract_id": self.registry_contract_id,
        }


@dataclass(frozen=True)
class SelfTestVectorResult:
    """Resultado determinístico de um vetor negativo fail-closed executado offline."""

    vector_id: str
    description: str
    expected_invariant_id: str
    observed_invariant_id: str | None
    expected_error_type: str
    observed_error_type: str | None
    rejected_fail_closed: bool

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado do vetor negativo com chaves ordenadas."""
        return {
            "description": self.description,
            "expected_error_type": self.expected_error_type,
            "expected_invariant_id": self.expected_invariant_id,
            "observed_error_type": self.observed_error_type,
            "observed_invariant_id": self.observed_invariant_id,
            "rejected_fail_closed": self.rejected_fail_closed,
            "vector_id": self.vector_id,
        }


@dataclass(frozen=True)
class SelfTestReport:
    """Esquema determinístico de relatório JSON do autoteste offline (`--self-test --json`)."""

    schema_version: str
    contract_ids: tuple[str, ...]
    registry_contract_id: str
    authority_plane: bool
    implementation_status: str
    freeze_status: str
    read_only_mode: bool
    live_probe_executed: bool
    status: str
    passed: bool
    total_records: int
    juno_mainnet_count: int
    wss_registry_source_count: int
    negative_vectors: tuple[SelfTestVectorResult, ...]
    negative_vectors_passed: int
    negative_vectors_total: int
    canonical_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório de autoteste com chaves ordenadas e sem campos voláteis."""
        return {
            "authority_plane": self.authority_plane,
            "canonical_sha256": self.canonical_sha256,
            "contract_ids": list(self.contract_ids),
            "freeze_status": self.freeze_status,
            "implementation_status": self.implementation_status,
            "juno_mainnet_count": self.juno_mainnet_count,
            "live_probe_executed": self.live_probe_executed,
            "negative_vectors": [vector.to_dict() for vector in self.negative_vectors],
            "negative_vectors_passed": self.negative_vectors_passed,
            "negative_vectors_total": self.negative_vectors_total,
            "passed": self.passed,
            "read_only_mode": self.read_only_mode,
            "registry_contract_id": self.registry_contract_id,
            "schema_version": self.schema_version,
            "status": self.status,
            "total_records": self.total_records,
            "wss_registry_source_count": self.wss_registry_source_count,
        }


def canonical_self_test_report_json(report: SelfTestReport) -> str:
    """Serializa `SelfTestReport` em JSON determinístico (chaves ordenadas)."""
    return json.dumps(
        report.to_dict(),
        sort_keys=True,
        indent=2,
        ensure_ascii=False,
        allow_nan=False,
    )


# ═══════════════════════════════════════════════════════════════════════════
# Protocolos de Injeção (Clock e Transporte Read-Only)
# ═══════════════════════════════════════════════════════════════════════════


class ClockProvider(Protocol):
    """Abstração determinística de relógio monotônico para rate limiting."""

    def monotonic_ms(self) -> float:
        """Retorna tempo monotônico em milissegundos."""
        ...

    def sleep_ms(self, duration_ms: float) -> None:
        """Aguarda a duração solicitada em milissegundos."""
        ...


class ReadOnlyProbeTransport(Protocol):
    """Interface de transporte estritamente read-only para sondagem de endpoints."""

    def probe(self, record: EndpointRecord) -> ProbeObservation:
        """Executa exclusivamente leitura sobre o endpoint e retorna ProbeObservation."""
        ...


# ═══════════════════════════════════════════════════════════════════════════
# Catálogo Canônico Inicial (identidades NOT_OBSERVED, zero API keys)
# ═══════════════════════════════════════════════════════════════════════════

_RPC_OPS: tuple[ReadOnlyOperation, ...] = (ReadOnlyOperation.RPC_STATUS,)
_WSS_OPS: tuple[ReadOnlyOperation, ...] = (
    ReadOnlyOperation.WSS_STATUS,
    ReadOnlyOperation.WSS_SUBSCRIBE_NEW_BLOCK,
    ReadOnlyOperation.WSS_UNSUBSCRIBE_ALL,
)
_REST_OPS: tuple[ReadOnlyOperation, ...] = (
    ReadOnlyOperation.REST_NODE_INFO,
    ReadOnlyOperation.REST_BLOCKS_LATEST,
)
_GRPC_OPS: tuple[ReadOnlyOperation, ...] = (ReadOnlyOperation.GRPC_GET_NODE_INFO,)
_GRPCWEB_OPS: tuple[ReadOnlyOperation, ...] = (ReadOnlyOperation.GRPCWEB_GET_NODE_INFO,)
_SQS_OPS: tuple[ReadOnlyOperation, ...] = (ReadOnlyOperation.SQS_HEALTHCHECK,)

COSMOS_HUB_WSS_RECORDS: tuple[EndpointRecord, ...] = (
    EndpointRecord(
        record_id="CSH-WSS-001",
        network="cosmos-hub",
        expected_chain_id="cosmoshub-4",
        protocol=EndpointProtocol.WSS,
        endpoint_uri="wss://cosmos-rpc.publicnode.com/websocket",
        provider="PublicNode",
        taxonomy=AddressTaxonomy.WSS_URI,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_WSS_OPS,
    ),
    EndpointRecord(
        record_id="CSH-WSS-002",
        network="cosmos-hub",
        expected_chain_id="cosmoshub-4",
        protocol=EndpointProtocol.WSS,
        endpoint_uri="wss://rpc.cosmos.cumulo.com.es/websocket",
        provider="Cumulo",
        taxonomy=AddressTaxonomy.WSS_URI,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_WSS_OPS,
    ),
    EndpointRecord(
        record_id="CSH-WSS-003",
        network="cosmos-hub",
        expected_chain_id="cosmoshub-4",
        protocol=EndpointProtocol.WSS,
        endpoint_uri="wss://rpc.lavenderfive.com:443/cosmoshub/websocket",
        provider="Lavender.Five",
        taxonomy=AddressTaxonomy.WSS_URI,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_WSS_OPS,
    ),
)

CELESTIA_MOCHA_WSS_RECORDS: tuple[EndpointRecord, ...] = (
    EndpointRecord(
        record_id="CEL-WSS-001",
        network="celestia-mocha",
        expected_chain_id="mocha-4",
        protocol=EndpointProtocol.WSS,
        endpoint_uri="wss://public-endpoint.celestia-mocha.quiknode.pro/websocket",
        provider="QuickNode",
        taxonomy=AddressTaxonomy.WSS_URI,
        registry_status=RegistryStatus.DOCUMENTED,
        read_only_ops=_WSS_OPS,
    ),
)

OSMOSIS_RECORDS: tuple[EndpointRecord, ...] = (
    # Mainnet (osmosis-1, 6 registros)
    EndpointRecord(
        record_id="OSM-GRPC-001",
        network="osmosis-mainnet",
        expected_chain_id="osmosis-1",
        protocol=EndpointProtocol.GRPC,
        endpoint_uri="grpcs://grpc.osmosis.zone:443",
        provider="OsmosisFoundation",
        taxonomy=AddressTaxonomy.GRPC_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        min_spacing_ms=OSMOSIS_MIN_SPACING_MS,
        read_only_ops=_GRPC_OPS,
    ),
    EndpointRecord(
        record_id="OSM-RPC-001",
        network="osmosis-mainnet",
        expected_chain_id="osmosis-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc.osmosis.zone:443",
        provider="OsmosisFoundation",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        min_spacing_ms=OSMOSIS_MIN_SPACING_MS,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="OSM-REST-001",
        network="osmosis-mainnet",
        expected_chain_id="osmosis-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://lcd.osmosis.zone",
        provider="OsmosisFoundation",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        min_spacing_ms=OSMOSIS_MIN_SPACING_MS,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="OSM-SQS-001",
        network="osmosis-mainnet",
        expected_chain_id="osmosis-1",
        protocol=EndpointProtocol.SQS,
        endpoint_uri="https://sqs.osmosis.zone",
        provider="OsmosisFoundation",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        role="sqs",
        min_spacing_ms=OSMOSIS_MIN_SPACING_MS,
        read_only_ops=_SQS_OPS,
    ),
    EndpointRecord(
        record_id="OSM-RPC-ARCHIVE-001",
        network="osmosis-mainnet",
        expected_chain_id="osmosis-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc.archive.osmosis.zone",
        provider="OsmosisFoundationArchive",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        role="archive",
        min_spacing_ms=OSMOSIS_MIN_SPACING_MS,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="OSM-REST-ARCHIVE-001",
        network="osmosis-mainnet",
        expected_chain_id="osmosis-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://lcd.archive.osmosis.zone",
        provider="OsmosisFoundationArchive",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        role="archive",
        min_spacing_ms=OSMOSIS_MIN_SPACING_MS,
        read_only_ops=_REST_OPS,
    ),
    # Testnet (osmo-test-5, 4 registros)
    EndpointRecord(
        record_id="OSM-TEST-GRPC-001",
        network="osmosis-testnet",
        expected_chain_id="osmo-test-5",
        protocol=EndpointProtocol.GRPC,
        endpoint_uri="grpcs://grpc.testnet.osmosis.zone:443",
        provider="OsmosisFoundationTestnet",
        taxonomy=AddressTaxonomy.GRPC_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        min_spacing_ms=OSMOSIS_MIN_SPACING_MS,
        read_only_ops=_GRPC_OPS,
    ),
    EndpointRecord(
        record_id="OSM-TEST-RPC-001",
        network="osmosis-testnet",
        expected_chain_id="osmo-test-5",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc.testnet.osmosis.zone:443",
        provider="OsmosisFoundationTestnet",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        min_spacing_ms=OSMOSIS_MIN_SPACING_MS,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="OSM-TEST-REST-001",
        network="osmosis-testnet",
        expected_chain_id="osmo-test-5",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://lcd.testnet.osmosis.zone",
        provider="OsmosisFoundationTestnet",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        min_spacing_ms=OSMOSIS_MIN_SPACING_MS,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="OSM-TEST-SQS-001",
        network="osmosis-testnet",
        expected_chain_id="osmo-test-5",
        protocol=EndpointProtocol.SQS,
        endpoint_uri="https://sqs.testnet.osmosis.zone",
        provider="OsmosisFoundationTestnet",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        role="sqs",
        min_spacing_ms=OSMOSIS_MIN_SPACING_MS,
        read_only_ops=_SQS_OPS,
    ),
)

JUNO_MAINNET_RECORDS: tuple[EndpointRecord, ...] = (
    # 13 RPC (JNO-RPC-001..013)
    EndpointRecord(
        record_id="JNO-RPC-001",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://juno.rpc.m.stavr.tech",
        provider="STAVR",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-002",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc.lavenderfive.com:443/juno",
        provider="Lavender.Five",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-003",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://juno-rpc.kleomedes.network",
        provider="Kleomedes",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-004",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://juno-rpc.stakeandrelax.net",
        provider="Stake & Relax",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-005",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://juno-rpc.publicnode.com:443",
        provider="PublicNode",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-006",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://juno-rpc.stake-town.com",
        provider="StakeTown",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-007",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc.juno.validatus.com",
        provider="Validatus",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-008",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://juno.api.pocket.network",
        provider="Pocket Network",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-009",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://juno-rpc.polkachu.com:443",
        provider="Polkachu",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-010",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc-juno.itastakers.com",
        provider="Itastakers",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-011",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc.juno.goldenratiostaking.net",
        provider="Golden Ratio Staking",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-012",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://juno-rpc.reece.sh",
        provider="Reece",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-013",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc-archive.junonetwork.io:443",
        provider="Juno Archive/Kintsugi",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        role="archive",
        read_only_ops=_RPC_OPS,
    ),
    # 1 WSS (JNO-WSS-001)
    EndpointRecord(
        record_id="JNO-WSS-001",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.WSS,
        endpoint_uri="wss://juno-rpc.publicnode.com/websocket",
        provider="PublicNode",
        taxonomy=AddressTaxonomy.WSS_URI,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_WSS_OPS,
    ),
    # 11 REST (JNO-REST-001..011)
    EndpointRecord(
        record_id="JNO-REST-001",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://rest.lavenderfive.com:443/juno",
        provider="Lavender.Five",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-002",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://juno.api.m.stavr.tech",
        provider="STAVR",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-003",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://juno-api.polkachu.com",
        provider="Polkachu",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-004",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://juno-api.kleomedes.network",
        provider="Kleomedes",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-005",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://juno-api.stakeandrelax.net",
        provider="Stake & Relax",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-006",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://juno-rest.publicnode.com",
        provider="PublicNode",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-007",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://juno-api.stake-town.com",
        provider="StakeTown",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-008",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://api.juno.validatus.com",
        provider="Validatus",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-009",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://juno.api.pocket.network",
        provider="Pocket Network",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-010",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://api-juno.itastakers.com",
        provider="Itastakers",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-011",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://juno-api.cogwheel.zone",
        provider="Cogwheel",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    # 6 gRPC (JNO-GRPC-001..006)
    EndpointRecord(
        record_id="JNO-GRPC-001",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.GRPC,
        endpoint_uri="grpcs://juno-grpc.polkachu.com:12690",
        provider="Polkachu",
        taxonomy=AddressTaxonomy.GRPC_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_GRPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-GRPC-002",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.GRPC,
        endpoint_uri="grpcs://juno.grpc.m.stavr.tech:443",
        provider="STAVR",
        taxonomy=AddressTaxonomy.GRPC_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_GRPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-GRPC-003",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.GRPC,
        endpoint_uri="grpcs://juno-grpc.stakeandrelax.net:12690",
        provider="Stake & Relax",
        taxonomy=AddressTaxonomy.GRPC_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_GRPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-GRPC-004",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.GRPC,
        endpoint_uri="grpcs://juno.lavenderfive.com:443",
        provider="Lavender.Five",
        taxonomy=AddressTaxonomy.GRPC_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_GRPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-GRPC-005",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.GRPC,
        endpoint_uri="grpcs://juno-grpc.publicnode.com:443",
        provider="PublicNode",
        taxonomy=AddressTaxonomy.GRPC_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_GRPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-GRPC-006",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.GRPC,
        endpoint_uri="grpcs://grpc.juno.validatus.com:443",
        provider="Validatus",
        taxonomy=AddressTaxonomy.GRPC_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_GRPC_OPS,
    ),
    # 1 gRPC-Web (JNO-GRPCWEB-001)
    EndpointRecord(
        record_id="JNO-GRPCWEB-001",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.GRPC_WEB,
        endpoint_uri="https://juno-grpc-web.publicnode.com",
        provider="PublicNode",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_GRPCWEB_OPS,
    ),
)

JUNO_TESTNET_DOCUMENTARY_RECORDS: tuple[EndpointRecord, ...] = (
    EndpointRecord(
        record_id="JNO-UNI-001",
        network="juno-testnet",
        expected_chain_id="uni-7",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc-uni.junonetwork.io",
        provider="Juno Network",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        role="documentary",
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-UNI-002",
        network="juno-testnet",
        expected_chain_id="uni-7",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://juno-testnet-rpc.polkachu.com",
        provider="Polkachu",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        role="documentary",
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-UNI-003",
        network="juno-testnet",
        expected_chain_id="uni-7",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://lcd-uni.junonetwork.io",
        provider="Juno Network",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        role="documentary",
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-UNI-004",
        network="juno-testnet",
        expected_chain_id="uni-7",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://juno-testnet-api.polkachu.com",
        provider="Polkachu",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        role="documentary",
        read_only_ops=_REST_OPS,
    ),
)

CANONICAL_ENDPOINT_REGISTRY: tuple[EndpointRecord, ...] = (
    *COSMOS_HUB_WSS_RECORDS,
    *CELESTIA_MOCHA_WSS_RECORDS,
    *OSMOSIS_RECORDS,
    *JUNO_MAINNET_RECORDS,
    *JUNO_TESTNET_DOCUMENTARY_RECORDS,
)


# ═══════════════════════════════════════════════════════════════════════════
# Implementação Fail-Closed do Contrato e Harness Read-Only (Commit 2)
# ═══════════════════════════════════════════════════════════════════════════

_IPFS_GATEWAY_HOSTS: frozenset[str] = frozenset(
    {
        "ipfs.io",
        "dweb.link",
        "delegated-ipfs.dev",
    }
)
_LIBP2P_PREFIXES: tuple[str, ...] = (
    "/dnsaddr/",
    "/dns4/",
    "/dns6/",
    "/dns/",
    "/ip4/",
    "/ip6/",
)
_SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "api-key",
        "token",
        "access_token",
        "auth",
        "auth_token",
        "secret",
        "key",
        "x-api-key",
    }
)
_SENSITIVE_HEADER_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-secret-key",
    }
)
_SENSITIVE_PATH_TOKEN_RE = re.compile(
    r"(?:^|/)(?:api[_-]?key|token|secret)[/=][^/?#]+",
    re.IGNORECASE,
)
_UTC_ISO_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
_SHA256_LINE_RE = re.compile(r"\A([0-9a-f]{64})  ([^\s/\\][^/\\\r\n]*)\Z")

_EXPECTED_SCHEME_BY_PROTOCOL: dict[EndpointProtocol, str] = {
    EndpointProtocol.RPC: "https",
    EndpointProtocol.WSS: "wss",
    EndpointProtocol.REST: "https",
    EndpointProtocol.GRPC: "grpcs",
    EndpointProtocol.GRPC_WEB: "https",
    EndpointProtocol.SQS: "https",
}


class SystemMonotonicClock:
    """Relógio monotônico real para execução local controlada."""

    def monotonic_ms(self) -> float:
        return time.monotonic() * 1000.0

    def sleep_ms(self, duration_ms: float) -> None:
        if duration_ms > 0:
            time.sleep(duration_ms / 1000.0)


def assert_read_only_operation(operation: str) -> ReadOnlyOperation:
    """Valida que a operação pertence à allowlist read-only (JNO-I09)."""
    normalized = operation.strip()
    for allowed in ReadOnlyOperation:
        if normalized == allowed.value:
            return allowed
    raise ExternalEffectForbiddenError(
        "JNO-I09",
        f"Operação fora da allowlist read-only bloqueada (zero efeitos externos): {operation!r}.",
    )


def assert_protocol_family_read_only_probe(
    protocol_family: str,
    operation: str,
) -> ReadOnlyOperation:
    """Valida de forma fail-closed sondas somente leitura por família Web3 (JNO-I09 / WSS-I11).

    Rejeita explicitamente mutações de estado como `EVENT` (Nostr) e `MpoolPush` (Filecoin),
    além de impedir mistura de operações entre famílias de protocolo distintas.
    """
    normalized_family = protocol_family.strip()
    normalized_op = operation.strip()
    upper_op = normalized_op.upper()

    if normalized_family == "hashtree-nostr-nip01-wss":
        if (
            upper_op in PROTOCOL_FAMILY_FORBIDDEN_MUTATING_OPERATIONS["hashtree-nostr-nip01-wss"]
            or upper_op.startswith("EVENT")
            or upper_op.startswith('["EVENT"')
        ):
            raise ExternalEffectForbiddenError(
                "JNO-I09",
                f"Operação mutável Nostr ('EVENT') bloqueada em homologação somente leitura: {operation!r}.",
            )
    elif normalized_family == "filecoin-lotus-jsonrpc-wss":
        if (
            upper_op in PROTOCOL_FAMILY_FORBIDDEN_MUTATING_OPERATIONS["filecoin-lotus-jsonrpc-wss"]
            or "MPOOLPUSH" in upper_op
        ):
            raise ExternalEffectForbiddenError(
                "JNO-I09",
                f"Operação mutável Filecoin ('MpoolPush') bloqueada em homologação somente leitura: {operation!r}.",
            )

    allowed_for_family = PROTOCOL_FAMILY_READ_ONLY_OPERATIONS.get(normalized_family)
    if allowed_for_family is None:
        raise ExternalEffectForbiddenError(
            "JNO-I09",
            f"Família de protocolo sem allowlist read-only declarada: {protocol_family!r}.",
        )

    parsed_op = assert_read_only_operation(normalized_op)
    if parsed_op not in allowed_for_family:
        raise ExternalEffectForbiddenError(
            "JNO-I09",
            f"Operação {operation!r} não pertence à allowlist somente leitura de {normalized_family!r}.",
        )
    return parsed_op


def classify_address_taxonomy(uri: str) -> AddressTaxonomy:
    """Classifica estritamente URI wss://, https://, grpcs://, libp2p ou gateway IPFS (WSS-I02)."""
    raw = uri.strip()
    if not raw:
        raise ProtocolConversionError("WSS-I02", "URI vazia não é permitida.")

    if raw.startswith(_LIBP2P_PREFIXES) and "/p2p/" in raw:
        return AddressTaxonomy.LIBP2P_MULTIADDR

    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()

    if not scheme or not host:
        raise ProtocolConversionError(
            "WSS-I02",
            f"Endereço inválido ou incompleto para classificação taxonômica: {uri!r}.",
        )

    if scheme in {"http", "ws", "grpc", "h2c"}:
        raise ProtocolConversionError(
            "WSS-I01",
            f"Esquema sem TLS ({scheme}://) rejeitado de forma fail-closed: {uri!r}.",
        )

    if scheme == "https" and (
        host in _IPFS_GATEWAY_HOSTS
        or host.endswith(".ipfs.dweb.link")
        or host.endswith(".ipns.dweb.link")
    ):
        return AddressTaxonomy.IPFS_HTTP_GATEWAY

    if scheme == "wss":
        return AddressTaxonomy.WSS_URI
    if scheme == "https":
        return AddressTaxonomy.HTTPS_ENDPOINT
    if scheme == "grpcs":
        return AddressTaxonomy.GRPC_ENDPOINT

    raise ProtocolConversionError(
        "WSS-I02",
        f"Esquema não autorizado '{scheme}://' em {uri!r}.",
    )


def validate_protocol_and_scheme(record: EndpointRecord, probe_uri: str) -> None:
    """Valida protocolo e esquema sem permitir conversão automática https:// -> wss:// (JNO-I03)."""
    record_taxonomy = classify_address_taxonomy(record.endpoint_uri)
    probe_taxonomy = classify_address_taxonomy(probe_uri)

    if probe_taxonomy in {
        AddressTaxonomy.LIBP2P_MULTIADDR,
        AddressTaxonomy.IPFS_HTTP_GATEWAY,
    }:
        raise ProtocolConversionError(
            "WSS-I02",
            f"Taxonomia {probe_taxonomy.value} não pode ser usada como endpoint {record.protocol.value}: {probe_uri!r}.",
        )

    record_scheme = urlparse(record.endpoint_uri).scheme.lower()
    probe_scheme = urlparse(probe_uri).scheme.lower()
    expected_scheme = _EXPECTED_SCHEME_BY_PROTOCOL[record.protocol]

    if (record_scheme == "https" and probe_scheme == "wss") or (
        record_scheme == "wss" and probe_scheme == "https"
    ):
        raise ProtocolConversionError(
            "JNO-I03",
            f"Conversão automática proibida entre {record_scheme}:// e {probe_scheme}:// "
            f"no registro {record.record_id} ({record.endpoint_uri!r} -> {probe_uri!r}).",
        )

    if record_scheme != expected_scheme or probe_scheme != expected_scheme:
        raise ProtocolConversionError(
            "JNO-I03",
            f"Esquema divergente para protocolo {record.protocol.value} em {record.record_id}: "
            f"esperado '{expected_scheme}://', registro='{record_scheme}://', sonda='{probe_scheme}://'.",
        )

    if record_taxonomy != record.taxonomy or probe_taxonomy != record.taxonomy:
        raise ProtocolConversionError(
            "WSS-I02",
            f"Taxonomia divergente em {record.record_id}: esperado {record.taxonomy.value}, "
            f"registro={record_taxonomy.value}, sonda={probe_taxonomy.value}.",
        )


def assert_no_hardcoded_api_keys(
    uri: str,
    headers: Sequence[tuple[str, str]] = (),
) -> None:
    """Falha fechado caso detecte API key, token ou credencial hardcoded (WSS-I09)."""
    parsed = urlparse(uri)
    if parsed.username or parsed.password:
        raise ApiKeyExposureError(
            "WSS-I09",
            f"Credenciais embutidas na URI são proibidas: {uri!r}.",
        )

    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        if key.lower() in _SENSITIVE_QUERY_KEYS and value.strip():
            raise ApiKeyExposureError(
                "WSS-I09",
                f"Parâmetro de API key/token detectado na URI ({key!r}): uso proibido.",
            )

    if _SENSITIVE_PATH_TOKEN_RE.search(parsed.path or ""):
        raise ApiKeyExposureError(
            "WSS-I09",
            "Segmento de caminho contendo API key/token hardcoded detectado.",
        )

    for header_name, header_value in headers:
        if header_name.strip().lower() in _SENSITIVE_HEADER_KEYS and header_value.strip():
            raise ApiKeyExposureError(
                "WSS-I09",
                f"Cabeçalho sensível hardcoded detectado ({header_name!r}): uso proibido.",
            )


def guard_no_implicit_promotion(
    observation: ProbeObservation,
    *,
    requested_classification: ConformanceClassification | None = None,
    requested_effect_state: EffectLedgerState | None = None,
) -> None:
    """Bloqueia promoção implícita de HTTP 200 / WSS ACK / gRPC OK (JNO-I05, JNO-I10, AOS-EFFECT-001)."""
    if requested_effect_state == EffectLedgerState.COMPLETED:
        raise ImplicitPromotionError(
            "JNO-I10",
            "HTTP 200, WSS ACK ou gRPC OK em leitura nunca promovem Effect Ledger para COMPLETED "
            "(ACKNOWLEDGED != UNCONFIRMED != COMPLETED conforme AOS-EFFECT-001).",
        )

    if requested_classification == ConformanceClassification.CONFORMANCE_VERIFIED:
        if observation.transport_ack_only:
            raise ImplicitPromotionError(
                "JNO-I05",
                f"Sinal isolado de transporte (HTTP 200 / WSS ACK / gRPC OK) em {observation.record_id} "
                "não pode promover automaticamente para CONFORMANCE_VERIFIED.",
            )
        if observation.plaintext_h2c or not observation.tls_verified:
            raise ImplicitPromotionError(
                "JNO-I06",
                f"Observação sem TLS verificado ou em plaintext h2c em {observation.record_id} "
                "não pode ser promovida para CONFORMANCE_VERIFIED.",
            )
        if observation.catching_up is True:
            raise ImplicitPromotionError(
                "JNO-I06",
                f"Nó com catching_up=true em {observation.record_id} não pode ser promovido "
                "para CONFORMANCE_VERIFIED.",
            )
        if (
            observation.error_code
            or (observation.http_status is not None and observation.http_status >= 400)
            or (observation.grpc_status is not None and observation.grpc_status != 0)
        ):
            raise ImplicitPromotionError(
                "JNO-I06",
                f"Observação com erro de transporte/status em {observation.record_id} "
                "não pode ser promovida para CONFORMANCE_VERIFIED.",
            )
        if (
            not observation.independent_verifier_id
            or not observation.executor_id
            or observation.independent_verifier_id == observation.executor_id
        ):
            raise ImplicitPromotionError(
                "JNO-I07",
                f"Verificação independente obrigatória (verifier_identity != executor_identity) "
                f"ausente ou violada em {observation.record_id}.",
            )


class OsmosisRateLimiter:
    """Controlador determinístico de espaçamento mínimo (>= 250ms, <= 5 req/s) para Osmosis."""

    def __init__(
        self,
        clock: ClockProvider,
        min_spacing_ms: int = OSMOSIS_MIN_SPACING_MS,
    ) -> None:
        if min_spacing_ms < OSMOSIS_MIN_SPACING_MS:
            raise RateLimitViolationError(
                "WSS-I10",
                f"Espaçamento mínimo para Osmosis deve ser >= {OSMOSIS_MIN_SPACING_MS}ms "
                f"(<= {OSMOSIS_MAX_RPS:.0f} req/s); recebido {min_spacing_ms}ms.",
            )
        self.clock = clock
        self.min_spacing_ms = min_spacing_ms
        self._last_request_ms_by_scope: dict[str, float] = {}
        self.recorded_timestamps_ms: dict[str, list[float]] = {}

    def _required_spacing_ms(self, record: EndpointRecord) -> int:
        if record.network.startswith("osmosis") or record.expected_chain_id in {
            "osmosis-1",
            "osmo-test-5",
        }:
            return max(self.min_spacing_ms, record.min_spacing_ms, OSMOSIS_MIN_SPACING_MS)
        return max(0, record.min_spacing_ms)

    def acquire(self, record: EndpointRecord) -> float:
        """Aplica espaçamento mínimo para endpoints com rate limit (Osmosis >= 250ms)."""
        required_ms = self._required_spacing_ms(record)
        now_ms = self.clock.monotonic_ms()
        if required_ms <= 0:
            return now_ms

        scope = "osmosis" if record.network.startswith("osmosis") else record.network
        last_ms = self._last_request_ms_by_scope.get(scope)
        if last_ms is not None:
            elapsed = now_ms - last_ms
            if elapsed < required_ms:
                self.clock.sleep_ms(required_ms - elapsed)
                now_ms = self.clock.monotonic_ms()
                if (now_ms - last_ms) + 1e-9 < required_ms:
                    raise RateLimitViolationError(
                        "WSS-I10",
                        f"Relógio não avançou o espaçamento mínimo de {required_ms}ms "
                        f"para {record.record_id} (decorrido={now_ms - last_ms:.2f}ms).",
                    )

        self._last_request_ms_by_scope[scope] = now_ms
        self.recorded_timestamps_ms.setdefault(scope, []).append(now_ms)
        return now_ms

    def validate_timestamps_ms(
        self,
        record: EndpointRecord,
        timestamps_ms: Sequence[float],
    ) -> None:
        """Falha fechado se qualquer par consecutivo violar o espaçamento mínimo."""
        required_ms = self._required_spacing_ms(record)
        if required_ms <= 0 or len(timestamps_ms) <= 1:
            return

        for idx in range(1, len(timestamps_ms)):
            delta = timestamps_ms[idx] - timestamps_ms[idx - 1]
            if delta < 0:
                raise RateLimitViolationError(
                    "WSS-I10",
                    f"Timestamps não monotônicos detectados para {record.record_id} "
                    f"no índice {idx}: {timestamps_ms[idx - 1]} -> {timestamps_ms[idx]}.",
                )
            if delta + 1e-9 < required_ms:
                raise RateLimitViolationError(
                    "WSS-I10",
                    f"Violação de rate limit Osmosis em {record.record_id}: "
                    f"espaçamento {delta:.2f}ms < mínimo {required_ms}ms (limite <= {OSMOSIS_MAX_RPS:.0f} req/s).",
                )


def _validate_utc_timestamp(timestamp: str) -> None:
    if not _UTC_ISO_RE.fullmatch(timestamp):
        raise ConformanceContractError(
            "JNO-I04",
            f"Timestamp UTC inválido (esperado YYYY-MM-DDTHH:MM:SSZ): {timestamp!r}.",
        )
    try:
        datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ConformanceContractError(
            "JNO-I04",
            f"Timestamp UTC fora do calendário válido: {timestamp!r}.",
        ) from exc


def evaluate_endpoint(
    record: EndpointRecord,
    observation: ProbeObservation,
    *,
    reference_tip_height: int | None = None,
    max_tip_drift_blocks: int = DEFAULT_MAX_TIP_DRIFT_BLOCKS,
) -> EndpointEvaluation:
    """Avalia de forma fail-closed uma observação read-only contra JNO-I01..I10 e WSS-I01..I12."""
    if observation.record_id != record.record_id:
        raise ConformanceContractError(
            "JNO-I02",
            f"Observação ({observation.record_id}) não corresponde ao registro ({record.record_id}).",
        )

    _validate_utc_timestamp(observation.observed_at_utc)
    assert_read_only_operation(observation.operation)
    assert_no_hardcoded_api_keys(record.endpoint_uri)
    assert_no_hardcoded_api_keys(observation.probe_uri, observation.headers)
    validate_protocol_and_scheme(record, observation.probe_uri)

    violated: list[str] = []
    blockers: list[str] = []
    reasons: list[str] = []

    is_error = bool(
        observation.error_code
        or (observation.http_status is not None and observation.http_status >= 400)
        or (observation.grpc_status is not None and observation.grpc_status != 0)
    )

    # Identidades independentes (JNO-I02): TLS, provedor e CometBFT jamais misturadas.
    if observation.plaintext_h2c or (
        record.tls_required and not observation.tls_verified and not is_error
    ):
        tls_status = IdentityObservationStatus.OBSERVED_MISMATCH
    elif observation.tls_verified and observation.tls_subject:
        tls_status = IdentityObservationStatus.OBSERVED_MATCH
    else:
        tls_status = IdentityObservationStatus.NOT_OBSERVED

    record_host = (urlparse(record.endpoint_uri).hostname or "").lower()
    probe_host = (urlparse(observation.probe_uri).hostname or "").lower()
    if not is_error and record_host and record_host == probe_host:
        provider_status = IdentityObservationStatus.OBSERVED_MATCH
    elif record_host and probe_host and record_host != probe_host:
        provider_status = IdentityObservationStatus.OBSERVED_MISMATCH
    else:
        provider_status = IdentityObservationStatus.NOT_OBSERVED

    if observation.observed_chain_id is not None:
        if observation.observed_chain_id == record.expected_chain_id:
            cometbft_status = (
                IdentityObservationStatus.OBSERVED_MATCH
                if observation.cometbft_node_id or record.protocol != EndpointProtocol.RPC
                else IdentityObservationStatus.NOT_OBSERVED
            )
        else:
            cometbft_status = IdentityObservationStatus.OBSERVED_MISMATCH
    else:
        cometbft_status = IdentityObservationStatus.NOT_OBSERVED

    height_drift: int | None = None
    if reference_tip_height is not None and observation.latest_block_height is not None:
        height_drift = max(0, reference_tip_height - observation.latest_block_height)

    # 1. Falha de conectividade / 5xx / ENOTFOUND / grpc-status != 0 -> OFFLINE (fail-closed)
    if is_error:
        violated.extend(["JNO-I06"])
        blockers.append("JNO-B04")
        detail_parts = []
        if observation.error_code:
            detail_parts.append(f"error_code={observation.error_code}")
        if observation.http_status is not None and observation.http_status >= 400:
            detail_parts.append(f"http_status={observation.http_status}")
        if observation.grpc_status is not None and observation.grpc_status != 0:
            detail_parts.append(f"grpc_status={observation.grpc_status}")
        reasons.append(f"Endpoint indisponível ou erro em leitura ({', '.join(detail_parts)}).")
        return EndpointEvaluation(
            record_id=record.record_id,
            network=record.network,
            expected_chain_id=record.expected_chain_id,
            observed_chain_id=observation.observed_chain_id,
            protocol=record.protocol,
            classification=ConformanceClassification.OFFLINE,
            violated_invariants=tuple(dict.fromkeys(violated)),
            blocking_ids=tuple(dict.fromkeys(blockers)),
            reasons=tuple(reasons),
            height_drift_from_tip=height_drift,
            effect_ledger_promotion_blocked=True,
            tls_identity_status=tls_status,
            provider_identity_status=provider_status,
            cometbft_identity_status=cometbft_status,
        )

    # 2. Plaintext h2c ou ausência de TLS obrigatório -> NON_CONFORMANT (fail-closed)
    if observation.plaintext_h2c or (record.tls_required and not observation.tls_verified):
        violated.extend(["JNO-I02", "JNO-I06", "WSS-I01"])
        blockers.append("JNO-B02")
        if observation.plaintext_h2c:
            reasons.append("gRPC em plaintext h2c sem TLS classificado como NON_CONFORMANT.")
        else:
            reasons.append("TLS obrigatório não verificado na sondagem read-only.")
        return EndpointEvaluation(
            record_id=record.record_id,
            network=record.network,
            expected_chain_id=record.expected_chain_id,
            observed_chain_id=observation.observed_chain_id,
            protocol=record.protocol,
            classification=ConformanceClassification.NON_CONFORMANT,
            violated_invariants=tuple(dict.fromkeys(violated)),
            blocking_ids=tuple(dict.fromkeys(blockers)),
            reasons=tuple(reasons),
            height_drift_from_tip=height_drift,
            effect_ledger_promotion_blocked=True,
            tls_identity_status=tls_status,
            provider_identity_status=provider_status,
            cometbft_identity_status=cometbft_status,
        )

    # 3. Bloqueio de promoção implícita (HTTP 200 / WSS ACK / gRPC OK isolado)
    if observation.transport_ack_only:
        violated.extend(["JNO-I05", "JNO-I10", "WSS-I05"])
        blockers.append("JNO-B06")
        reasons.append(
            "HTTP 200 / WSS ACK / gRPC OK isolado não promove automaticamente para CONFORMANCE_VERIFIED."
        )
        return EndpointEvaluation(
            record_id=record.record_id,
            network=record.network,
            expected_chain_id=record.expected_chain_id,
            observed_chain_id=observation.observed_chain_id,
            protocol=record.protocol,
            classification=ConformanceClassification.UNVERIFIED,
            violated_invariants=tuple(dict.fromkeys(violated)),
            blocking_ids=tuple(dict.fromkeys(blockers)),
            reasons=tuple(reasons),
            height_drift_from_tip=height_drift,
            effect_ledger_promotion_blocked=True,
            tls_identity_status=tls_status,
            provider_identity_status=provider_status,
            cometbft_identity_status=cometbft_status,
        )

    # 4. Divergência de chain_id -> NON_CONFORMANT (JNO-I01, WSS-I11)
    if record.protocol != EndpointProtocol.SQS:
        if observation.observed_chain_id is None:
            violated.extend(["JNO-I01", "JNO-I06", "WSS-I11"])
            blockers.append("JNO-B01")
            reasons.append("chain_id ausente na resposta read-only.")
            return EndpointEvaluation(
                record_id=record.record_id,
                network=record.network,
                expected_chain_id=record.expected_chain_id,
                observed_chain_id=observation.observed_chain_id,
                protocol=record.protocol,
                classification=ConformanceClassification.NON_CONFORMANT,
                violated_invariants=tuple(dict.fromkeys(violated)),
                blocking_ids=tuple(dict.fromkeys(blockers)),
                reasons=tuple(reasons),
                height_drift_from_tip=height_drift,
                effect_ledger_promotion_blocked=True,
                tls_identity_status=tls_status,
                provider_identity_status=provider_status,
                cometbft_identity_status=cometbft_status,
            )
        if observation.observed_chain_id != record.expected_chain_id:
            violated.extend(["JNO-I01", "JNO-I06", "WSS-I11"])
            blockers.append("JNO-B01")
            reasons.append(
                f"chain_id divergente: observado {observation.observed_chain_id!r}, "
                f"esperado {record.expected_chain_id!r}."
            )
            return EndpointEvaluation(
                record_id=record.record_id,
                network=record.network,
                expected_chain_id=record.expected_chain_id,
                observed_chain_id=observation.observed_chain_id,
                protocol=record.protocol,
                classification=ConformanceClassification.NON_CONFORMANT,
                violated_invariants=tuple(dict.fromkeys(violated)),
                blocking_ids=tuple(dict.fromkeys(blockers)),
                reasons=tuple(reasons),
                height_drift_from_tip=height_drift,
                effect_ledger_promotion_blocked=True,
                tls_identity_status=tls_status,
                provider_identity_status=provider_status,
                cometbft_identity_status=cometbft_status,
            )

    # 5. Nó com catching_up=true -> DEGRADED (fail-closed, nunca CONFORMANCE_VERIFIED)
    if observation.catching_up is True:
        violated.extend(["JNO-I06", "JNO-I07"])
        blockers.append("JNO-B07")
        drift_note = (
            f" (desvio de {height_drift} blocos do tip)" if height_drift is not None else ""
        )
        reasons.append(f"Nó em sincronização (catching_up=true){drift_note}; promoção bloqueada.")
        return EndpointEvaluation(
            record_id=record.record_id,
            network=record.network,
            expected_chain_id=record.expected_chain_id,
            observed_chain_id=observation.observed_chain_id,
            protocol=record.protocol,
            classification=ConformanceClassification.DEGRADED,
            violated_invariants=tuple(dict.fromkeys(violated)),
            blocking_ids=tuple(dict.fromkeys(blockers)),
            reasons=tuple(reasons),
            height_drift_from_tip=height_drift,
            effect_ledger_promotion_blocked=True,
            tls_identity_status=tls_status,
            provider_identity_status=provider_status,
            cometbft_identity_status=cometbft_status,
        )

    # 6. Desvio de altura cross-provider acima do limite -> DEGRADED (archive) ou NON_CONFORMANT (tip)
    if height_drift is not None and height_drift > max_tip_drift_blocks:
        violated.extend(["JNO-I06", "JNO-I07", "WSS-I11"])
        blockers.append("JNO-B08")
        classification = (
            ConformanceClassification.DEGRADED
            if record.role == "archive"
            else ConformanceClassification.NON_CONFORMANT
        )
        reasons.append(
            f"Desvio de altura cross-provider ({height_drift} blocos) acima do limite "
            f"({max_tip_drift_blocks} blocos) para escopo role={record.role!r}."
        )
        return EndpointEvaluation(
            record_id=record.record_id,
            network=record.network,
            expected_chain_id=record.expected_chain_id,
            observed_chain_id=observation.observed_chain_id,
            protocol=record.protocol,
            classification=classification,
            violated_invariants=tuple(dict.fromkeys(violated)),
            blocking_ids=tuple(dict.fromkeys(blockers)),
            reasons=tuple(reasons),
            height_drift_from_tip=height_drift,
            effect_ledger_promotion_blocked=True,
            tls_identity_status=tls_status,
            provider_identity_status=provider_status,
            cometbft_identity_status=cometbft_status,
        )

    # 7. Controles específicos de WSS (NewBlock + unsubscribe_all limpo)
    if record.protocol == EndpointProtocol.WSS and (
        observation.wss_newblock_height is None or observation.wss_unsubscribed_cleanly is not True
    ):
        violated.extend(["WSS-I08", "JNO-I06"])
        blockers.append("JNO-B09")
        reasons.append(
            "Sondagem WSS não confirmou ciclo completo status + subscribe NewBlock + unsubscribe_all."
        )
        return EndpointEvaluation(
            record_id=record.record_id,
            network=record.network,
            expected_chain_id=record.expected_chain_id,
            observed_chain_id=observation.observed_chain_id,
            protocol=record.protocol,
            classification=ConformanceClassification.DEGRADED,
            violated_invariants=tuple(dict.fromkeys(violated)),
            blocking_ids=tuple(dict.fromkeys(blockers)),
            reasons=tuple(reasons),
            height_drift_from_tip=height_drift,
            effect_ledger_promotion_blocked=True,
            tls_identity_status=tls_status,
            provider_identity_status=provider_status,
            cometbft_identity_status=cometbft_status,
        )

    # 8. Verificação independente obrigatória (verifier_identity != executor_identity)
    if (
        not observation.independent_verifier_id
        or not observation.executor_id
        or observation.independent_verifier_id == observation.executor_id
    ):
        violated.extend(["JNO-I05", "JNO-I07"])
        blockers.append("JNO-B10")
        reasons.append(
            "Ausência de verificação independente (verifier_identity != executor_identity); "
            "mantido como UNVERIFIED."
        )
        return EndpointEvaluation(
            record_id=record.record_id,
            network=record.network,
            expected_chain_id=record.expected_chain_id,
            observed_chain_id=observation.observed_chain_id,
            protocol=record.protocol,
            classification=ConformanceClassification.UNVERIFIED,
            violated_invariants=tuple(dict.fromkeys(violated)),
            blocking_ids=tuple(dict.fromkeys(blockers)),
            reasons=tuple(reasons),
            height_drift_from_tip=height_drift,
            effect_ledger_promotion_blocked=True,
            tls_identity_status=tls_status,
            provider_identity_status=provider_status,
            cometbft_identity_status=cometbft_status,
        )

    return EndpointEvaluation(
        record_id=record.record_id,
        network=record.network,
        expected_chain_id=record.expected_chain_id,
        observed_chain_id=observation.observed_chain_id,
        protocol=record.protocol,
        classification=ConformanceClassification.CONFORMANCE_VERIFIED,
        violated_invariants=(),
        blocking_ids=(),
        reasons=("Conformidade read-only verificada com TLS e verificação independente.",),
        height_drift_from_tip=height_drift,
        effect_ledger_promotion_blocked=True,
        tls_identity_status=tls_status,
        provider_identity_status=provider_status,
        cometbft_identity_status=cometbft_status,
    )


def _compute_report_sha256(payload_without_hash: dict[str, Any]) -> str:
    canonical_bytes = json.dumps(
        payload_without_hash,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def run_conformance_harness(
    records: Sequence[EndpointRecord],
    transport: ReadOnlyProbeTransport,
    *,
    generated_at_utc: str,
    rate_limiter: OsmosisRateLimiter | None = None,
    max_tip_drift_blocks: int = DEFAULT_MAX_TIP_DRIFT_BLOCKS,
) -> ConformanceReport:
    """Executa o harness read-only sobre o catálogo e produz relatório determinístico."""
    _validate_utc_timestamp(generated_at_utc)

    ordered_records = sorted(records, key=lambda rec: rec.record_id)
    observations_by_id: dict[str, ProbeObservation] = {}

    for record in ordered_records:
        assert_no_hardcoded_api_keys(record.endpoint_uri)
        if rate_limiter is not None:
            rate_limiter.acquire(record)
        observations_by_id[record.record_id] = transport.probe(record)

    # Calcula referência de tip por rede somente a partir de nós saudáveis (TLS + chain_id + !catching_up + role=tip)
    tip_heights_by_network: dict[str, list[int]] = {}
    for record in ordered_records:
        obs = observations_by_id[record.record_id]
        if (
            record.role == "tip"
            and obs.tls_verified
            and not obs.plaintext_h2c
            and not obs.error_code
            and obs.catching_up is not True
            and obs.observed_chain_id == record.expected_chain_id
            and obs.latest_block_height is not None
        ):
            tip_heights_by_network.setdefault(record.network, []).append(obs.latest_block_height)

    reference_tip_by_network: dict[str, int] = {
        net: max(heights) for net, heights in tip_heights_by_network.items() if heights
    }

    evaluations: list[EndpointEvaluation] = []
    for record in ordered_records:
        obs = observations_by_id[record.record_id]
        evaluations.append(
            evaluate_endpoint(
                record,
                obs,
                reference_tip_height=reference_tip_by_network.get(record.network),
                max_tip_drift_blocks=max_tip_drift_blocks,
            )
        )

    networks = sorted({rec.network for rec in ordered_records})
    summaries: list[NetworkSummary] = []
    for net in networks:
        net_records = [rec for rec in ordered_records if rec.network == net]
        net_evals = [ev for ev in evaluations if ev.network == net]
        summaries.append(
            NetworkSummary(
                network=net,
                expected_chain_id=net_records[0].expected_chain_id,
                total_records=len(net_evals),
                verified_read_only_count=sum(
                    1
                    for ev in net_evals
                    if ev.classification == ConformanceClassification.CONFORMANCE_VERIFIED
                ),
                degraded_count=sum(
                    1 for ev in net_evals if ev.classification == ConformanceClassification.DEGRADED
                ),
                non_conformant_count=sum(
                    1
                    for ev in net_evals
                    if ev.classification == ConformanceClassification.NON_CONFORMANT
                ),
                offline_count=sum(
                    1 for ev in net_evals if ev.classification == ConformanceClassification.OFFLINE
                ),
                documentary_only_count=sum(
                    1
                    for ev in net_evals
                    if ev.classification == ConformanceClassification.DOCUMENTARY_ONLY
                ),
                unverified_count=sum(
                    1
                    for ev in net_evals
                    if ev.classification == ConformanceClassification.UNVERIFIED
                ),
                reference_tip_height=reference_tip_by_network.get(net),
            )
        )

    draft_report = ConformanceReport(
        contract_ids=(JUNO_CONTRACT_ID, WSS_CONTRACT_ID),
        registry_contract_id=REGISTRY_CONTRACT_ID,
        authority_plane=AUTHORITY_PLANE,
        implementation_status=IMPLEMENTATION_STATUS,
        freeze_status=FREEZE_STATUS,
        read_only_mode=READ_ONLY_MODE,
        generated_at_utc=generated_at_utc,
        network_summaries=tuple(summaries),
        evaluations=tuple(evaluations),
        canonical_sha256="",
    )
    payload_without_hash = draft_report.to_dict()
    payload_without_hash.pop("canonical_sha256", None)
    canonical_digest = _compute_report_sha256(payload_without_hash)

    return ConformanceReport(
        contract_ids=draft_report.contract_ids,
        registry_contract_id=draft_report.registry_contract_id,
        authority_plane=draft_report.authority_plane,
        implementation_status=draft_report.implementation_status,
        freeze_status=draft_report.freeze_status,
        read_only_mode=draft_report.read_only_mode,
        generated_at_utc=draft_report.generated_at_utc,
        network_summaries=draft_report.network_summaries,
        evaluations=draft_report.evaluations,
        canonical_sha256=canonical_digest,
    )


def canonical_report_json(report: ConformanceReport) -> str:
    """Serializa o relatório em JSON canônico determinístico."""
    return (
        json.dumps(
            report.to_dict(),
            sort_keys=True,
            ensure_ascii=False,
            indent=2,
            allow_nan=False,
        )
        + "\n"
    )


def write_evidence_bundle(
    report: ConformanceReport,
    output_dir: Path,
    *,
    report_filename: str = "conformance-report.json",
) -> tuple[Path, Path]:
    """Grava relatório JSON determinístico e manifesto sha256sums.txt (JNO-I04)."""
    if "/" in report_filename or "\\" in report_filename or report_filename in {"", ".", ".."}:
        raise ManifestIntegrityError(
            "JNO-I04",
            f"Nome de arquivo de relatório inválido: {report_filename!r}.",
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / report_filename
    report_text = canonical_report_json(report)
    report_bytes = report_text.encode("utf-8")
    report_path.write_bytes(report_bytes)

    digest = hashlib.sha256(report_bytes).hexdigest()
    manifest_path = output_dir / "sha256sums.txt"
    manifest_path.write_text(f"{digest}  {report_filename}\n", encoding="utf-8")
    return report_path, manifest_path


def verify_sha256sums_manifest(
    bundle_dir: Path,
    *,
    manifest_filename: str = "sha256sums.txt",
) -> dict[str, str]:
    """Verifica de forma fail-closed a integridade de todos os arquivos listados em sha256sums.txt."""
    manifest_path = bundle_dir / manifest_filename
    if not manifest_path.is_file():
        raise ManifestIntegrityError(
            "JNO-I04",
            f"Manifesto ausente em {manifest_path}.",
        )

    raw_lines = manifest_path.read_text(encoding="utf-8").splitlines()
    if not raw_lines:
        raise ManifestIntegrityError("JNO-I04", "Manifesto sha256sums.txt está vazio.")

    verified: dict[str, str] = {}
    for lineno, line in enumerate(raw_lines, start=1):
        match = _SHA256_LINE_RE.fullmatch(line)
        if not match:
            raise ManifestIntegrityError(
                "JNO-I04",
                f"Linha malformada ou caminho inseguro em {manifest_filename}:{lineno}: {line!r}.",
            )
        expected_digest, rel_name = match.group(1), match.group(2)
        if rel_name in {".", ".."} or ".." in rel_name or rel_name in verified:
            raise ManifestIntegrityError(
                "JNO-I04",
                f"Entrada inválida ou duplicada em {manifest_filename}:{lineno}: {rel_name!r}.",
            )

        target_path = (bundle_dir / rel_name).resolve()
        if target_path.parent != bundle_dir.resolve() or not target_path.is_file():
            raise ManifestIntegrityError(
                "JNO-I04",
                f"Arquivo listado no manifesto ausente ou fora do diretório: {rel_name!r}.",
            )

        actual_digest = hashlib.sha256(target_path.read_bytes()).hexdigest()
        if actual_digest != expected_digest:
            raise ManifestIntegrityError(
                "JNO-I04",
                f"Divergência SHA-256 para {rel_name!r}: esperado {expected_digest}, obtido {actual_digest}.",
            )
        verified[rel_name] = actual_digest

    return verified


# ═══════════════════════════════════════════════════════════════════════════
# Camada C (AOS-WSS-ENDPOINT-CONFORMANCE-v0.1): CBOR Determinístico,
# COSE_Sign1 Ed25519 e Controles Adversariais WSS-I01..I12 / WSS-INT-I01..I08
# ═══════════════════════════════════════════════════════════════════════════

_ED25519_P: int = (1 << 255) - 19
_ED25519_L: int = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D: int = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I: int = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


def _ed25519_recover_x(y: int, sign: int) -> int:
    if y >= _ED25519_P:
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_ED25519_INVALID_POINT",
            "Coordenada y fora do campo primo Ed25519.",
        )
    y2 = (y * y) % _ED25519_P
    u = (y2 - 1) % _ED25519_P
    v = (_ED25519_D * y2 + 1) % _ED25519_P
    x2 = (u * pow(v, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    if x2 == 0:
        if sign == 1:
            raise LayerCRejectionError(
                "WSS-INT-I01",
                "ERR_AOS_ED25519_INVALID_POINT",
                "Codificação de ponto Ed25519 inválida (x=0 com bit de sinal 1).",
            )
        return 0
    x = pow(x2, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - x2) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if (x * x - x2) % _ED25519_P != 0:
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_ED25519_INVALID_POINT",
            "Ponto não pertence à curva Edwards25519.",
        )
    if (x & 1) != sign:
        x = _ED25519_P - x
    return x


def _ed25519_decode_point(raw: bytes) -> tuple[int, int, int, int]:
    if len(raw) != 32:
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_ED25519_INVALID_POINT",
            f"Ponto Ed25519 deve ter 32 bytes; recebido {len(raw)}.",
        )
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    sign = (raw[31] >> 7) & 1
    x = _ed25519_recover_x(y, sign)
    return (x, y, 1, (x * y) % _ED25519_P)


def _ed25519_point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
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
    scalar: int,
    point: tuple[int, int, int, int],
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


def _ed25519_point_equal(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> bool:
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
    """Verifica assinatura Ed25519 pura (RFC 8032, sem pré-hash SHA-256 adicional) em stdlib."""
    if len(public_key) != 32:
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_ED25519_INVALID_KEY",
            f"Chave pública Ed25519 deve ter 32 bytes; recebido {len(public_key)}.",
        )
    if len(signature) != 64:
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_ED25519_INVALID_SIGNATURE",
            f"Assinatura Ed25519 deve ter 64 bytes; recebido {len(signature)}.",
        )
    s_scalar = int.from_bytes(signature[32:], "little")
    if s_scalar >= _ED25519_L:
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_ED25519_MALLEABLE_SIGNATURE",
            "Componente S da assinatura Ed25519 fora do intervalo canônico [0, L).",
        )
    point_a = _ed25519_decode_point(public_key)
    r_bytes = signature[:32]
    point_r = _ed25519_decode_point(r_bytes)
    h_digest = hashlib.sha512(r_bytes + public_key + message).digest()
    k_scalar = int.from_bytes(h_digest, "little") % _ED25519_L
    lhs = _ed25519_scalar_mult(s_scalar, _ED25519_BASE_POINT)
    rhs = _ed25519_point_add(point_r, _ed25519_scalar_mult(k_scalar, point_a))
    if not _ed25519_point_equal(lhs, rhs):
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_ED25519_SIGNATURE_MISMATCH",
            "Verificação criptográfica Ed25519 falhou sobre Sig_structure.",
        )


def _encode_cbor_head(major_type: int, argument: int) -> bytes:
    if argument < 0:
        raise CborDeterministicError(
            "ERR_AOS_NON_CANONICAL_INT",
            f"Argumento CBOR negativo inválido para cabeçalho: {argument}.",
        )
    prefix = major_type << 5
    if argument < 24:
        return bytes([prefix | argument])
    if argument <= 0xFF:
        return bytes([prefix | 24, argument])
    if argument <= 0xFFFF:
        return bytes([prefix | 25]) + argument.to_bytes(2, "big")
    if argument <= 0xFFFF_FFFF:
        return bytes([prefix | 26]) + argument.to_bytes(4, "big")
    if argument <= 0xFFFF_FFFF_FFFF_FFFF:
        return bytes([prefix | 27]) + argument.to_bytes(8, "big")
    raise CborDeterministicError(
        "ERR_AOS_NON_CANONICAL_INT",
        f"Inteiro fora do limite uint64 de AOS-CBOR-C14N-1: {argument}.",
    )


def encode_det_cbor(value: Any) -> bytes:
    """Codifica valor em CBOR determinístico estrito (AOS-CBOR-C14N-1 / RFC 8949)."""
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, float):
        raise CborDeterministicError(
            "ERR_AOS_FLOAT_FORBIDDEN",
            "Números de ponto flutuante são proibidos em AOS-CBOR-C14N-1.",
        )
    if isinstance(value, int):
        if value >= 0:
            return _encode_cbor_head(0, value)
        return _encode_cbor_head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        return _encode_cbor_head(2, len(raw)) + raw
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _encode_cbor_head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        parts = [_encode_cbor_head(4, len(value))]
        for item in value:
            parts.append(encode_det_cbor(item))
        return b"".join(parts)
    if isinstance(value, dict):
        encoded_pairs: list[tuple[bytes, bytes]] = []
        for key, item in value.items():
            if not isinstance(key, int) or isinstance(key, bool):
                raise CborDeterministicError(
                    "ERR_AOS_NON_INTEGER_MAP_KEY",
                    f"Chave de mapa não inteira proibida em AOS-CBOR-C14N-1: {key!r}.",
                )
            encoded_pairs.append((encode_det_cbor(key), encode_det_cbor(item)))
        encoded_pairs.sort(key=lambda pair: pair[0])
        parts = [_encode_cbor_head(5, len(encoded_pairs))]
        for enc_key, enc_val in encoded_pairs:
            parts.append(enc_key)
            parts.append(enc_val)
        return b"".join(parts)
    raise CborDeterministicError(
        "ERR_AOS_UNSUPPORTED_TYPE",
        f"Tipo Python não suportado por AOS-CBOR-C14N-1: {type(value).__name__}.",
    )


def _decode_cbor_uint(data: bytes, offset: int, addl_info: int) -> tuple[int, int]:
    if addl_info < 24:
        return addl_info, offset
    if addl_info == 31:
        raise CborDeterministicError(
            "ERR_AOS_INDEFINITE_LENGTH",
            "Itens de comprimento indefinido são proibidos em AOS-CBOR-C14N-1.",
        )
    if addl_info not in {24, 25, 26, 27}:
        raise CborDeterministicError(
            "ERR_AOS_NON_CANONICAL_INT",
            f"Additional info CBOR inválido: {addl_info}.",
        )
    width = 1 << (addl_info - 24)
    min_value = {24: 24, 25: 256, 26: 65_536, 27: 1 << 32}[addl_info]
    end = offset + width
    if end > len(data):
        raise CborDeterministicError(
            "ERR_AOS_TRUNCATED_INPUT",
            "Entrada CBOR truncada ao ler argumento numérico.",
        )
    val = int.from_bytes(data[offset:end], "big")
    if val < min_value:
        raise CborDeterministicError(
            "ERR_AOS_NON_CANONICAL_INT",
            f"Codificação não minimal para valor {val} com largura {width} byte(s).",
        )
    return val, end


def _decode_cbor_item(data: bytes, offset: int) -> tuple[Any, int]:
    if offset >= len(data):
        raise CborDeterministicError(
            "ERR_AOS_TRUNCATED_INPUT",
            "Entrada CBOR vazia ou truncada inesperadamente.",
        )
    initial = data[offset]
    major = initial >> 5
    addl = initial & 0x1F
    offset += 1

    if major == 0:
        val, offset = _decode_cbor_uint(data, offset, addl)
        return val, offset
    if major == 1:
        val, offset = _decode_cbor_uint(data, offset, addl)
        return -1 - val, offset
    if major == 2:
        length, offset = _decode_cbor_uint(data, offset, addl)
        end = offset + length
        if end > len(data):
            raise CborDeterministicError(
                "ERR_AOS_TRUNCATED_INPUT",
                f"bstr truncado: esperado {length} bytes, disponível {len(data) - offset}.",
            )
        return data[offset:end], end
    if major == 3:
        length, offset = _decode_cbor_uint(data, offset, addl)
        end = offset + length
        if end > len(data):
            raise CborDeterministicError(
                "ERR_AOS_TRUNCATED_INPUT",
                f"tstr truncado: esperado {length} bytes, disponível {len(data) - offset}.",
            )
        try:
            return data[offset:end].decode("utf-8"), end
        except UnicodeDecodeError as exc:
            raise CborDeterministicError(
                "ERR_AOS_UTF8_INVALID",
                "String UTF-8 inválida em item tstr CBOR.",
            ) from exc
    if major == 4:
        length, offset = _decode_cbor_uint(data, offset, addl)
        items: list[Any] = []
        for _ in range(length):
            item, offset = _decode_cbor_item(data, offset)
            items.append(item)
        return items, offset
    if major == 5:
        length, offset = _decode_cbor_uint(data, offset, addl)
        result: dict[int, Any] = {}
        prev_key_raw: bytes | None = None
        for _ in range(length):
            key_start = offset
            key, offset = _decode_cbor_item(data, offset)
            key_raw = data[key_start:offset]
            if not isinstance(key, int) or isinstance(key, bool):
                raise CborDeterministicError(
                    "ERR_AOS_NON_INTEGER_MAP_KEY",
                    f"Chave de mapa deve ser inteira em AOS-CBOR-C14N-1; recebido {key!r}.",
                )
            if key in result or (prev_key_raw is not None and key_raw == prev_key_raw):
                raise CborDeterministicError(
                    "ERR_AOS_DUPLICATE_MAP_KEY",
                    f"Chave inteira duplicada em mapa CBOR: {key}.",
                )
            if prev_key_raw is not None and key_raw < prev_key_raw:
                raise CborDeterministicError(
                    "ERR_AOS_UNSORTED_MAP_KEYS",
                    f"Chaves de mapa fora da ordem determinística RFC 8949 na chave {key}.",
                )
            prev_key_raw = key_raw
            val, offset = _decode_cbor_item(data, offset)
            result[key] = val
        return result, offset
    if major == 6:
        raise CborDeterministicError(
            "ERR_AOS_TAG_FORBIDDEN",
            "Tags CBOR externas (ex.: tag 18 COSE_Sign1) são proibidas em AOS-CBOR-C14N-1.",
        )
    # major == 7 (simple / float)
    if addl == 20:
        return False, offset
    if addl == 21:
        return True, offset
    if addl == 22:
        return None, offset
    if addl in {25, 26, 27}:
        raise CborDeterministicError(
            "ERR_AOS_FLOAT_FORBIDDEN",
            "Números de ponto flutuante (float16/32/64) são proibidos em AOS-CBOR-C14N-1.",
        )
    if addl == 31:
        raise CborDeterministicError(
            "ERR_AOS_INDEFINITE_LENGTH",
            "Marcador break (0xff) de comprimento indefinido proibido em AOS-CBOR-C14N-1.",
        )
    raise CborDeterministicError(
        "ERR_AOS_UNSUPPORTED_SIMPLE",
        f"Valor simples CBOR não suportado (additional info={addl}).",
    )


def decode_det_cbor(data: bytes) -> Any:
    """Decodifica bytes em CBOR determinístico estrito e exige igualdade byte-a-byte no roundtrip."""
    if not data:
        raise CborDeterministicError(
            "ERR_AOS_TRUNCATED_INPUT",
            "Payload CBOR vazio não é permitido.",
        )
    value, offset = _decode_cbor_item(data, 0)
    if offset != len(data):
        raise CborDeterministicError(
            "ERR_AOS_TRAILING_BYTES",
            f"Bytes excedentes após item CBOR raiz ({len(data) - offset} byte(s) sobrando).",
        )
    reencoded = encode_det_cbor(value)
    if reencoded != data:
        raise CborDeterministicError(
            "ERR_AOS_NON_CANONICAL_ROUNDTRIP",
            "Reserialização determinística divergiu dos bytes originais.",
        )
    return value


@dataclass(frozen=True)
class VerifiedCoseSign1:
    """Resultado imutável da verificação criptográfica e estrutural de aos-cose-sign1."""

    protected_header: dict[int, Any]
    payload: dict[int, Any]
    kid: bytes
    external_aad: bytes
    sig_structure_sha256: str
    envelope_sha256: str
    capability_id_hex: str | None
    revocation_epoch: int | None


def verify_cose_sign1_envelope(
    raw_cbor: bytes,
    verifying_key: bytes,
    *,
    external_aad: bytes = AOS_AUTH_EXTERNAL_AAD,
) -> VerifiedCoseSign1:
    """Verifica envelope binário COSE_Sign1 Ed25519 (AOS-AUTH-001) de forma fail-closed."""
    if external_aad != AOS_AUTH_EXTERNAL_AAD:
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_EXTERNAL_AAD_MISMATCH",
            f"External AAD inválido: esperado {AOS_AUTH_EXTERNAL_AAD!r}, recebido {external_aad!r}.",
        )

    decoded = decode_det_cbor(raw_cbor)
    if not isinstance(decoded, list) or len(decoded) != 4:
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_COSE_STRUCTURE",
            "Envelope aos-cose-sign1 deve ser um array CBOR de exatamente 4 elementos.",
        )

    protected_bstr, unprotected_map, payload_bstr, signature_bstr = decoded
    if not isinstance(protected_bstr, bytes) or not protected_bstr:
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_COSE_PROTECTED_HEADER",
            "Cabeçalho protegido COSE_Sign1 deve ser bstr não vazio.",
        )
    if not isinstance(unprotected_map, dict) or len(unprotected_map) != 0:
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_COSE_UNPROTECTED_NONEMPTY",
            "Cabeçalho desprotegido COSE_Sign1 deve ser mapa vazio ({}).",
        )
    if not isinstance(payload_bstr, bytes) or not payload_bstr:
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_COSE_PAYLOAD_EMPTY",
            "Payload COSE_Sign1 deve ser bstr não vazio.",
        )
    if not isinstance(signature_bstr, bytes) or len(signature_bstr) != 64:
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_ED25519_INVALID_SIGNATURE",
            "Assinatura COSE_Sign1 deve ser bstr de 64 bytes.",
        )

    protected_header = decode_det_cbor(protected_bstr)
    if not isinstance(protected_header, dict) or set(protected_header.keys()) != {1, 3, 4}:
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_COSE_PROTECTED_HEADER",
            "Cabeçalho protegido deve conter exatamente as chaves inteiras fechadas {1, 3, 4}.",
        )
    if protected_header[1] != COSE_ALG_EDDSA:
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_COSE_ALG_FORBIDDEN",
            f"Algoritmo COSE proibido: esperado {COSE_ALG_EDDSA} (Ed25519), recebido {protected_header[1]!r}.",
        )
    if protected_header[3] != AOS_CAPABILITY_CONTENT_TYPE:
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_COSE_CONTENT_TYPE_INVALID",
            f"Content-type COSE inválido: esperado {AOS_CAPABILITY_CONTENT_TYPE!r}, recebido {protected_header[3]!r}.",
        )
    kid = protected_header[4]
    if not isinstance(kid, bytes) or not kid:
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_COSE_KID_INVALID",
            "Identificador de chave (kid, chave 4) deve ser bstr não vazio.",
        )

    payload = decode_det_cbor(payload_bstr)
    if not isinstance(payload, dict):
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_COSE_PAYLOAD_SCHEMA",
            "Payload de capability AOS-AUTH-001 deve ser mapa CBOR com chaves inteiras.",
        )

    sig_structure = encode_det_cbor(["Signature1", protected_bstr, external_aad, payload_bstr])
    verify_ed25519_pure(verifying_key, sig_structure, signature_bstr)

    cap_id_raw = payload.get(2)
    cap_id_hex = cap_id_raw.hex() if isinstance(cap_id_raw, bytes) else None
    rev_epoch_raw = payload.get(11)
    rev_epoch = (
        rev_epoch_raw
        if isinstance(rev_epoch_raw, int) and not isinstance(rev_epoch_raw, bool)
        else None
    )

    return VerifiedCoseSign1(
        protected_header=protected_header,
        payload=payload,
        kid=kid,
        external_aad=external_aad,
        sig_structure_sha256=hashlib.sha256(sig_structure).hexdigest(),
        envelope_sha256=hashlib.sha256(raw_cbor).hexdigest(),
        capability_id_hex=cap_id_hex,
        revocation_epoch=rev_epoch,
    )


def loads_strict_json_object(
    raw_text: str,
    *,
    invariant_id: str,
    source_label: str = "<json>",
    error_code: str | None = None,
) -> dict[str, Any]:
    """Interpreta objeto JSON estrito (AACA/F0.1) rejeitando chaves duplicadas, colisões Unicode NFC e NaN/Infinity."""

    def _reject_duplicate_or_nfc_colliding_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        seen_nfc: dict[str, str] = {}
        for key, value in pairs:
            if key in obj:
                raise LayerCRejectionError(
                    invariant_id,
                    error_code or "ERR_JSON_DUPLICATE_KEY",
                    f"Chave JSON duplicada {key!r} detectada em {source_label}.",
                )
            nfc_key = unicodedata.normalize("NFC", key)
            if nfc_key in seen_nfc:
                raise LayerCRejectionError(
                    invariant_id,
                    error_code or "ERR_JSON_UNICODE_NFC_KEY_COLLISION",
                    f"Colisão Unicode NFC entre chaves JSON {seen_nfc[nfc_key]!r} e {key!r} "
                    f"(forma NFC {nfc_key!r}) em {source_label}.",
                )
            seen_nfc[nfc_key] = key
            obj[key] = value
        return obj

    def _reject_non_finite_constant(token: str) -> Any:
        raise LayerCRejectionError(
            invariant_id,
            error_code or "ERR_JSON_NON_FINITE_CONSTANT",
            f"Constante numérica JSON não finita {token!r} proibida em {source_label}.",
        )

    def _parse_finite_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise LayerCRejectionError(
                invariant_id,
                error_code or "ERR_JSON_NON_FINITE_CONSTANT",
                f"Overflow IEEE-754 ou número JSON não finito {token!r} proibido em {source_label}.",
            )
        return value

    def _reject_utf8_surrogates_iterative(root: Any) -> None:
        stack: list[Any] = [root]
        while stack:
            current = stack.pop()
            if isinstance(current, str):
                try:
                    current.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise LayerCRejectionError(
                        invariant_id,
                        error_code or "ERR_JSON_UTF8_SURROGATE",
                        f"Surrogate UTF-8 proibido detectado em string JSON de {source_label}: {exc}.",
                    ) from exc
            elif isinstance(current, dict):
                stack.extend(current.keys())
                stack.extend(current.values())
            elif isinstance(current, list):
                stack.extend(current)

    if not isinstance(raw_text, str):
        raise LayerCRejectionError(
            invariant_id,
            error_code or "ERR_JSON_INVALID_SYNTAX",
            f"Entrada JSON deve ser str em {source_label}.",
        )
    try:
        raw_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise LayerCRejectionError(
            invariant_id,
            error_code or "ERR_JSON_UTF8_SURROGATE",
            f"Surrogate UTF-8 proibido detectado em entrada JSON de {source_label}: {exc}.",
        ) from exc

    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_or_nfc_colliding_keys,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_float,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise LayerCRejectionError(
            invariant_id,
            error_code or "ERR_JSON_INVALID_SYNTAX",
            f"JSON inválido em {source_label}: {exc}.",
        ) from exc

    _reject_utf8_surrogates_iterative(parsed)

    if not isinstance(parsed, dict):
        raise LayerCRejectionError(
            invariant_id,
            error_code or "ERR_JSON_ROOT_NOT_OBJECT",
            f"Raiz JSON deve ser um objeto em {source_label}.",
        )
    return parsed


def load_canonical_aos_cp_vectors(vectors_path: Path | None = None) -> dict[str, Any]:
    """Carrega e valida os metadados normativos de docs/contracts/vectors/aos-cp-vectors-v0.1.json."""
    target = (
        vectors_path
        if vectors_path is not None
        else Path(__file__).resolve().parents[1] / CANONICAL_VECTORS_REL_PATH
    )
    if not target.is_file():
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_VECTORS_MISSING",
            f"Arquivo de vetores canônicos ausente em {target}.",
        )
    doc: dict[str, Any] = loads_strict_json_object(
        target.read_text(encoding="utf-8"),
        invariant_id="WSS-INT-I01",
        source_label=str(target),
    )
    aad_info = doc.get("external_aad_reconciliation", {})
    if aad_info.get("canonical_external_aad_ascii") != AOS_AUTH_EXTERNAL_AAD.decode("ascii"):
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_AOS_EXTERNAL_AAD_MISMATCH",
            "External AAD canônico no arquivo de vetores diverge de ARKHE-AOS-AUTH-001-v1.",
        )
    return doc


class WssTransportEvent(str, Enum):
    """Eventos de transporte/sessão WSS para validação da máquina de estados da Camada C."""

    WSS_ACK = "WSS_ACK"
    HTTP_200 = "HTTP_200"
    GRPC_OK = "GRPC_OK"
    WSS_DISCONNECT = "WSS_DISCONNECT"
    TLS_RESET = "TLS_RESET"
    TIMEOUT = "TIMEOUT"
    FAILOVER = "FAILOVER"
    EXTERNAL_PROOF_C1_C11 = "EXTERNAL_PROOF_C1_C11"
    EXTERNAL_PROOF_F1_F7 = "EXTERNAL_PROOF_F1_F7"


@dataclass(frozen=True)
class WssLayerCEnvelopeRequest:
    """Requisição de transporte WSS submetida ao verificador determinístico da Camada C."""

    endpoint_uri: str
    origin: str | None
    tls_verified: bool
    tls_version: str | None
    frame_opcode: str
    cose_sign1_cbor: bytes | None
    verifying_key: bytes | None
    nonce: str
    monotonic_deadline_ns: int
    current_monotonic_ns: int
    revocation_state: tuple[int, int]
    external_aad: bytes = AOS_AUTH_EXTERNAL_AAD
    ws_security_token_kind: str | None = None
    authority_plane_member: bool = False
    max_frame_bytes: int = DEFAULT_MAX_WSS_FRAME_BYTES
    evaluated_date_utc: str | None = None
    signature_profile: str = "ED25519"
    pqc_usage_mode: str = "standard"


@dataclass(frozen=True)
class WssLayerCVerdict:
    """Veredito imutável da verificação determinística da Camada C (fora do Authority Plane)."""

    accepted: bool
    endpoint_uri: str
    origin: str
    nonce: str
    revocation_state: tuple[int, int]
    verified_cose: VerifiedCoseSign1
    authority_plane_member: bool = False
    implementation_status: str = IMPLEMENTATION_STATUS


class DurableLayerCStateStore:
    """Armazenamento durável externo à conexão WSS para nonces, revogação e Effect Ledger.

    Garante que desconexões ou failovers nunca descartem estado crítico (zero estado crítico
    armazenado exclusivamente na memória volátil da conexão WebSocket).
    """

    def __init__(self) -> None:
        self.seen_nonces: set[str] = set()
        self.last_revocation_state: tuple[int, int] = (0, 0)
        self.effect_states: dict[str, EffectLedgerState] = {}

    def record_effect_state(self, effect_id: str, state: EffectLedgerState) -> None:
        self.effect_states[effect_id] = state

    def get_effect_state(self, effect_id: str) -> EffectLedgerState | None:
        return self.effect_states.get(effect_id)


def evaluate_wss_effect_transition(
    current_state: EffectLedgerState,
    event: WssTransportEvent,
    requested_state: EffectLedgerState,
    *,
    c1_c11_proven: bool = False,
    f1_f7_proven: bool = False,
    idempotency_class: str = "NON_IDEMPOTENT",
    auto_retry: bool = False,
) -> EffectLedgerState:
    """Aplica regras fail-closed de transição de efeito na Camada C (WSS-I05, WSS-I06, WSS-INT-I04..I06)."""
    if event in {
        WssTransportEvent.WSS_ACK,
        WssTransportEvent.HTTP_200,
        WssTransportEvent.GRPC_OK,
    }:
        if requested_state == EffectLedgerState.COMPLETED:
            raise LayerCRejectionError(
                "WSS-INT-I04",
                "ERR_WSS_ACK_TO_COMPLETED_FORBIDDEN",
                f"Evento de transporte {event.value} nunca promove {current_state.value} -> COMPLETED "
                "(exige prova C1-C11 conforme AOS-EFFECT-001).",
            )
        if requested_state in {EffectLedgerState.ACKNOWLEDGED, EffectLedgerState.UNCONFIRMED}:
            return requested_state
        raise LayerCRejectionError(
            "WSS-INT-I04",
            "ERR_WSS_INVALID_ACK_TRANSITION",
            f"Transição inválida sob {event.value}: {current_state.value} -> {requested_state.value}.",
        )

    if event in {
        WssTransportEvent.WSS_DISCONNECT,
        WssTransportEvent.TLS_RESET,
        WssTransportEvent.TIMEOUT,
        WssTransportEvent.FAILOVER,
    }:
        if (
            event == WssTransportEvent.FAILOVER
            and auto_retry
            and idempotency_class == "NON_IDEMPOTENT"
        ):
            raise LayerCRejectionError(
                "WSS-INT-I06",
                "ERR_WSS_BLIND_RETRY_FORBIDDEN",
                "Failover WSS não pode disparar reenvio cego em efeito NON_IDEMPOTENT (exige R0-R8).",
            )
        if requested_state != EffectLedgerState.UNCONFIRMED:
            raise LayerCRejectionError(
                "WSS-INT-I05",
                "ERR_WSS_UNCONFIRMED_NOT_PRESERVED",
                f"Evento {event.value} deve preservar estado UNCONFIRMED; tentativa de promover "
                f"para {requested_state.value} bloqueada.",
            )
        return EffectLedgerState.UNCONFIRMED

    if event == WssTransportEvent.EXTERNAL_PROOF_C1_C11:
        if not c1_c11_proven:
            raise LayerCRejectionError(
                "WSS-INT-I04",
                "ERR_WSS_MISSING_C1_C11_PROOF",
                "Promoção para COMPLETED exige evidência completa C1-C11.",
            )
        return EffectLedgerState.COMPLETED

    if event == WssTransportEvent.EXTERNAL_PROOF_F1_F7:
        if not f1_f7_proven:
            raise LayerCRejectionError(
                "WSS-INT-I05",
                "ERR_WSS_MISSING_F1_F7_PROOF",
                "Transição para FAILED exige evidência completa F1-F7.",
            )
        return EffectLedgerState.FAILED

    raise LayerCRejectionError(
        "WSS-INT-I05",
        "ERR_WSS_UNKNOWN_EVENT",
        f"Evento de transporte desconhecido: {event!r}.",
    )


def validate_no_connection_only_critical_state(
    durable_store: DurableLayerCStateStore,
    connection_memory_effect_ids: Sequence[str],
    connection_memory_nonces: Sequence[str] = (),
) -> None:
    """Falha fechado se qualquer estado crítico existir apenas na memória volátil da conexão WSS."""
    for effect_id in connection_memory_effect_ids:
        if effect_id not in durable_store.effect_states:
            raise LayerCRejectionError(
                "WSS-INT-I05",
                "ERR_WSS_VOLATILE_CONNECTION_STATE",
                f"Efeito crítico {effect_id!r} presente apenas em memória de conexão WSS (ausente no ledger durável).",
            )
    for nonce in connection_memory_nonces:
        if nonce not in durable_store.seen_nonces:
            raise LayerCRejectionError(
                "WSS-INT-I03",
                "ERR_WSS_VOLATILE_NONCE_STATE",
                f"Nonce {nonce!r} presente apenas em memória de conexão WSS (vulnerável a replay em failover).",
            )


def validate_wss_registry_document(registry_doc: dict[str, Any]) -> None:
    """Valida de forma fail-closed o catálogo AOS-WSS-ENDPOINT-REGISTRY-v0.1.json (WSS-I02..I07, WSS-INT-I08)."""
    epistemic_gates = registry_doc.get("epistemic_gates", {})
    if (
        epistemic_gates.get("implementation") != "NOT_AUTHORIZED"
        or epistemic_gates.get("freeze") != "NOT_AUTHORIZED"
    ):
        raise LayerCRejectionError(
            "WSS-INT-I08",
            "ERR_WSS_IMPLEMENTATION_GATE_VIOLATION",
            "Travas epistêmicas exigem implementation=NOT_AUTHORIZED e freeze=NOT_AUTHORIZED.",
        )
    if (
        epistemic_gates.get("default_identity_state")
        != IdentityObservationStatus.NOT_OBSERVED.value
    ):
        raise LayerCRejectionError(
            "WSS-I07",
            "ERR_WSS_INITIAL_IDENTITY_PROMOTED",
            "epistemic_gates.default_identity_state deve ser estritamente 'NOT_OBSERVED'.",
        )

    authority_boundary = registry_doc.get("authority_boundary", {})
    if authority_boundary.get("authority_plane_member") is not False:
        raise LayerCRejectionError(
            "WSS-I06",
            "ERR_WSS_AUTHORITY_PLANE_VIOLATION",
            "authority_boundary.authority_plane_member deve ser estritamente false.",
        )
    if authority_boundary.get("transport_is_authority") is not False:
        raise LayerCRejectionError(
            "WSS-I01",
            "ERR_WSS_TRANSPORT_AUTHORITY_VIOLATION",
            "authority_boundary.transport_is_authority deve ser estritamente false.",
        )
    boundary_invariants = authority_boundary.get("invariants", {})
    if (
        not isinstance(boundary_invariants, dict)
        or boundary_invariants.get("auto_https_to_wss_conversion_allowed") is not False
    ):
        raise LayerCRejectionError(
            "WSS-I03",
            "ERR_WSS_AUTO_CONVERSION_FORBIDDEN",
            "authority_boundary.invariants.auto_https_to_wss_conversion_allowed deve ser estritamente false.",
        )

    pqc_binding = registry_doc.get("pqc_transition_policy")
    expected_pqc_fields = {
        "policy_id": "AOS-PQC-TRANSITION-POLICY-v0.1",
        "schema_id": "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json",
        "cutoff_date": "2028-01-01",
        "ed25519_deprecated_until": "2027-12-31",
        "ed25519_post_cutoff_sign_status": "disallowed",
        "ed25519_post_cutoff_verify_mode": "legacy-use",
        "ed25519_post_cutoff_verify_requires": "legacy-provenance",
        "closed_signature_profiles": [
            "ED25519",
            "HYBRID_ED25519_ML_DSA_65",
            "ML_DSA_65",
        ],
        "post_cutoff_target_profiles": [
            "HYBRID_ED25519_ML_DSA_65",
            "ML_DSA_65",
        ],
        "hybrid_acceptance_policy": "BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED",
        "post_cutoff_rejection_code": "ED25519_SIGN_DISALLOWED_POST_2028",
    }
    if not isinstance(pqc_binding, dict):
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_WSS_PQC_POLICY_BINDING_INVALID",
            "Bloco obrigatório pqc_transition_policy ausente ou inválido em AOS-WSS-ENDPOINT-REGISTRY-v0.1.json.",
        )
    if set(pqc_binding.keys()) != set(expected_pqc_fields.keys()):
        raise LayerCRejectionError(
            "WSS-INT-I01",
            "ERR_WSS_PQC_POLICY_BINDING_INVALID",
            "Chaves fechadas de pqc_transition_policy divergem do contrato canônico AOS-PQC-TRANSITION-POLICY-v0.1.",
        )
    for field_name, expected_val in expected_pqc_fields.items():
        if pqc_binding.get(field_name) != expected_val:
            raise LayerCRejectionError(
                "WSS-INT-I01",
                "ERR_WSS_PQC_POLICY_BINDING_INVALID",
                f"pqc_transition_policy.{field_name} divergente: esperado {expected_val!r}, "
                f"obtido {pqc_binding.get(field_name)!r}.",
            )

    allowed_initial = {
        "DISCOVERED",
        "DOCUMENTED",
        "DIRECTORY_LISTED",
        "SCANNER_LISTED",
        "UNVERIFIED",
    }
    endpoints = registry_doc.get("endpoints", [])
    if not isinstance(endpoints, list) or not endpoints:
        raise LayerCRejectionError(
            "WSS-I07",
            "ERR_WSS_REGISTRY_EMPTY",
            "Registro WSS deve conter ao menos uma entrada auditável.",
        )

    expected_source_count = registry_doc.get("expected_source_count")
    if (
        not isinstance(expected_source_count, int)
        or isinstance(expected_source_count, bool)
        or expected_source_count != len(endpoints)
    ):
        raise LayerCRejectionError(
            "WSS-I07",
            "ERR_WSS_SOURCE_COUNT_MISMATCH",
            f"expected_source_count ({expected_source_count!r}) diverge da quantidade de entradas "
            f"em endpoints ({len(endpoints)}).",
        )

    seen_entry_ids: set[str] = set()
    seen_source_ids: set[str] = set()
    seen_addresses: set[str] = set()
    seen_protocol_families: set[str] = set()

    for entry in endpoints:
        entry_id = str(entry.get("entry_id", "<unknown>"))
        source_id = str(entry.get("source_id", ""))
        protocol_family = str(entry.get("protocol_family", ""))
        if entry_id in seen_entry_ids:
            raise LayerCRejectionError(
                "WSS-I07",
                "ERR_WSS_DUPLICATE_ENTRY_ID",
                f"entry_id duplicado no registro WSS: {entry_id!r}.",
            )
        seen_entry_ids.add(entry_id)
        if not source_id or source_id in seen_source_ids:
            raise LayerCRejectionError(
                "WSS-I07",
                "ERR_WSS_DUPLICATE_SOURCE_ID",
                f"source_id inválido ou duplicado em {entry_id}: {source_id!r}.",
            )
        seen_source_ids.add(source_id)
        if entry.get("authority_plane_member") is not False:
            raise LayerCRejectionError(
                "WSS-I06",
                "ERR_WSS_AUTHORITY_PLANE_VIOLATION",
                f"Entrada {entry_id} declara authority_plane_member != false (proibido fora do Authority Plane).",
            )
        if entry.get("grants_authority") is not False:
            raise LayerCRejectionError(
                "WSS-I01",
                "ERR_WSS_GRANTS_AUTHORITY_VIOLATION",
                f"Entrada {entry_id} declara grants_authority != false.",
            )
        if entry.get("auto_https_to_wss_conversion") is not False:
            raise LayerCRejectionError(
                "WSS-I02",
                "ERR_WSS_AUTO_CONVERSION_FORBIDDEN",
                f"Entrada {entry_id} permite conversão automática https:// -> wss://.",
            )
        discovery_state = entry.get("discovery_state")
        if discovery_state not in allowed_initial:
            raise LayerCRejectionError(
                "WSS-I07",
                "ERR_WSS_INITIAL_STATE_CEILING_EXCEEDED",
                f"Entrada {entry_id} com discovery_state={discovery_state!r} excede teto epistêmico inicial.",
            )
        identities = entry.get("identities")
        if not isinstance(identities, dict):
            raise LayerCRejectionError(
                "WSS-I07",
                "ERR_WSS_INITIAL_IDENTITY_INVALID",
                f"Entrada {entry_id} deve declarar objeto 'identities' com campos iniciais NOT_OBSERVED.",
            )
        for id_field in (
            "tls_certificate_identity",
            "provider_identity",
            "protocol_peer_identity",
        ):
            id_value = identities.get(id_field)
            if id_value != IdentityObservationStatus.NOT_OBSERVED.value:
                raise LayerCRejectionError(
                    "WSS-I07",
                    "ERR_WSS_INITIAL_IDENTITY_PROMOTED",
                    f"Entrada {entry_id} promoveu identidade inicial {id_field}={id_value!r} "
                    f"(obrigatório 'NOT_OBSERVED' fora do Authority Plane).",
                )
        address = str(entry.get("address", ""))
        if address in seen_addresses:
            raise LayerCRejectionError(
                "WSS-I07",
                "ERR_WSS_DUPLICATE_ADDRESS",
                f"Endereço duplicado no registro WSS ({entry_id}): {address!r}.",
            )
        seen_addresses.add(address)
        assert_no_hardcoded_api_keys(address)
        address_class = str(entry.get("address_class", ""))
        taxonomy = classify_address_taxonomy(address)
        expected_taxonomy = {
            "wss_uri": AddressTaxonomy.WSS_URI,
            "libp2p_multiaddr": AddressTaxonomy.LIBP2P_MULTIADDR,
            "ipfs_http_gateway": AddressTaxonomy.IPFS_HTTP_GATEWAY,
        }.get(address_class)
        if expected_taxonomy is None or taxonomy != expected_taxonomy:
            raise LayerCRejectionError(
                "WSS-I03",
                "ERR_WSS_TAXONOMY_MISMATCH",
                f"Entrada {entry_id} mistura classe {address_class!r} com endereço {address!r} ({taxonomy.value}).",
            )
        if protocol_family:
            seen_protocol_families.add(protocol_family)

    for family_label, required_protocol_families in REQUIRED_PRIORITIZED_WEB3_FAMILIES.items():
        if not any(pf in seen_protocol_families for pf in required_protocol_families):
            raise LayerCRejectionError(
                "WSS-I07",
                "ERR_WSS_MISSING_PRIORITIZED_FAMILY",
                f"Família Web3 priorizada ausente no registro WSS: {family_label} "
                f"(esperado um de {required_protocol_families}).",
            )


def guard_three_layer_conformance_promotion(
    *,
    layer_a_transport_pass: bool,
    layer_b_protocol_pass: bool,
    layer_c_arkhe_contracts_pass: bool,
    requested_classification: ConformanceClassification,
) -> None:
    """Exige PASS simultâneo nas camadas A + B + C antes de CONFORMANCE_VERIFIED (WSS-I08)."""
    if requested_classification == ConformanceClassification.CONFORMANCE_VERIFIED and not (
        layer_a_transport_pass and layer_b_protocol_pass and layer_c_arkhe_contracts_pass
    ):
        raise LayerCRejectionError(
            "WSS-I08",
            "ERR_WSS_PARTIAL_LAYER_PROMOTION",
            "Promoção para CONFORMANCE_VERIFIED exige veredito PASS simultâneo nas camadas A + B + C.",
        )


def _parse_pqc_evaluated_date(raw_value: str) -> str:
    """Valida data ISO (YYYY-MM-DD ou timestamp UTC) para enforcement PQC da Camada C."""
    value = raw_value.strip()
    if _PQC_ISO_DATE_RE.fullmatch(value):
        try:
            datetime.strptime(value, "%Y-%m-%d")
        except ValueError as exc:
            raise LayerCRejectionError(
                "WSS-INT-I01",
                "ERR_WSS_PQC_EVALUATED_DATE_INVALID",
                f"Data ISO inválida em evaluated_date_utc: {raw_value!r}.",
            ) from exc
        return value
    if value.endswith("Z") and len(value) >= 20:
        try:
            parsed = datetime.fromisoformat(value[:-1] + "+00:00")
        except ValueError as exc:
            raise LayerCRejectionError(
                "WSS-INT-I01",
                "ERR_WSS_PQC_EVALUATED_DATE_INVALID",
                f"Timestamp UTC inválido em evaluated_date_utc: {raw_value!r}.",
            ) from exc
        return parsed.strftime("%Y-%m-%d")
    raise LayerCRejectionError(
        "WSS-INT-I01",
        "ERR_WSS_PQC_EVALUATED_DATE_INVALID",
        f"Formato de evaluated_date_utc inválido (exige YYYY-MM-DD ou UTC Z): {raw_value!r}.",
    )


class WssLayerCVerifier:
    """Verificador determinístico fail-closed da Camada C (AOS-WSS-ENDPOINT-CONFORMANCE-v0.1).

    Opera estritamente fora do Authority Plane (`authority_plane_member = False`,
    `IMPLEMENTATION = NOT_AUTHORIZED`) e persiste estado crítico exclusivamente no
    `DurableLayerCStateStore` externo à conexão WebSocket.
    """

    def __init__(
        self,
        *,
        allowed_origins: Sequence[str],
        durable_store: DurableLayerCStateStore | None = None,
        allowed_tls_versions: frozenset[str] = STRICT_WSS_TLS_VERSIONS,
    ) -> None:
        normalized_origins: set[str] = set()
        for origin in allowed_origins:
            parsed = urlparse(origin.strip())
            if parsed.scheme.lower() != "https" or not parsed.netloc:
                raise LayerCRejectionError(
                    "WSS-I04",
                    "ERR_WSS_INVALID_ORIGIN_ALLOWLIST",
                    f"Allowlist de Origin exige origem https:// válida; recebido {origin!r}.",
                )
            normalized_origins.add(f"https://{parsed.netloc.lower()}")
        if not normalized_origins:
            raise LayerCRejectionError(
                "WSS-I04",
                "ERR_WSS_EMPTY_ORIGIN_ALLOWLIST",
                "Allowlist de Origin não pode ser vazia.",
            )
        self.allowed_origins: frozenset[str] = frozenset(normalized_origins)
        self.durable_store: DurableLayerCStateStore = (
            durable_store if durable_store is not None else DurableLayerCStateStore()
        )
        self.allowed_tls_versions: frozenset[str] = allowed_tls_versions
        self.active_connection_id: str | None = None

    def connect(self, connection_id: str) -> None:
        """Associa um identificador efêmero de conexão sem armazenar estado crítico em memória de conexão."""
        self.active_connection_id = connection_id

    def disconnect_and_failover(
        self,
        effect_id: str,
        *,
        event: WssTransportEvent = WssTransportEvent.WSS_DISCONNECT,
        next_connection_id: str | None = None,
        idempotency_class: str = "NON_IDEMPOTENT",
        auto_retry: bool = False,
    ) -> EffectLedgerState:
        """Encerra a conexão efêmera preservando UNCONFIRMED no ledger durável (WSS-I06, WSS-INT-I05/I06)."""
        current = self.durable_store.get_effect_state(effect_id) or EffectLedgerState.UNCONFIRMED
        preserved = evaluate_wss_effect_transition(
            current,
            event,
            EffectLedgerState.UNCONFIRMED,
            idempotency_class=idempotency_class,
            auto_retry=auto_retry,
        )
        self.durable_store.record_effect_state(effect_id, preserved)
        self.active_connection_id = next_connection_id
        return preserved

    def verify_envelope(self, request: WssLayerCEnvelopeRequest) -> WssLayerCVerdict:
        """Executa a verificação determinística completa da Camada C sobre uma requisição WSS."""
        # 1. Rejeição de authority_plane_member = true (WSS-I06)
        if request.authority_plane_member:
            raise LayerCRejectionError(
                "WSS-I06",
                "ERR_WSS_AUTHORITY_PLANE_VIOLATION",
                "Transporte/registro WSS nunca pode declarar authority_plane_member = true.",
            )

        # 2. Esquema wss:// estrito e zero API keys (WSS-I01, WSS-I02, WSS-I09)
        assert_no_hardcoded_api_keys(request.endpoint_uri)
        taxonomy = classify_address_taxonomy(request.endpoint_uri)
        if taxonomy != AddressTaxonomy.WSS_URI:
            raise LayerCRejectionError(
                "WSS-I02",
                "ERR_WSS_NON_WSS_URI",
                f"Camada C exige URI wss:// explícita; recebido {request.endpoint_uri!r} ({taxonomy.value}).",
            )

        # 3. TLS obrigatório sem downgrade (WSS-I01, WSS-I04)
        if not request.tls_verified or request.tls_version not in self.allowed_tls_versions:
            raise LayerCRejectionError(
                "WSS-I04",
                "ERR_WSS_TLS_DOWNGRADE_OR_MISSING",
                f"TLS obrigatório sem downgrade ({sorted(self.allowed_tls_versions)}); "
                f"recebido tls_verified={request.tls_verified}, tls_version={request.tls_version!r}.",
            )

        # 4. Validação estrita de Origin contra allowlist (WSS-I01, WSS-I04)
        if not request.origin:
            raise LayerCRejectionError(
                "WSS-I04",
                "ERR_WSS_ORIGIN_FORBIDDEN",
                "Cabeçalho Origin ausente no handshake WSS.",
            )
        parsed_origin = urlparse(request.origin.strip())
        normalized_origin = (
            f"{parsed_origin.scheme.lower()}://{parsed_origin.netloc.lower()}"
            if parsed_origin.scheme and parsed_origin.netloc
            else ""
        )
        if normalized_origin not in self.allowed_origins:
            raise LayerCRejectionError(
                "WSS-I04",
                "ERR_WSS_ORIGIN_FORBIDDEN",
                f"Origin {request.origin!r} fora da allowlist autorizada.",
            )

        # 5. Proibição de substituição por SAML / UsernameToken (WSS-INT-I02)
        if request.ws_security_token_kind is not None:
            raise LayerCRejectionError(
                "WSS-INT-I02",
                "ERR_WSS_WS_SECURITY_SUBSTITUTION_FORBIDDEN",
                f"Token legado WS-Security ({request.ws_security_token_kind!r}) nunca substitui capability Arkhe.",
            )

        # 6. Frame binário obrigatório + limite finito de tamanho (WSS-I10, WSS-INT-I01)
        if request.frame_opcode.upper() != "BINARY":
            raise LayerCRejectionError(
                "WSS-INT-I01",
                "ERR_WSS_NON_BINARY_FRAME",
                f"Envelope CBOR/COSE exige frame WebSocket BINARY; recebido {request.frame_opcode!r}.",
            )
        if not request.cose_sign1_cbor or request.verifying_key is None:
            raise LayerCRejectionError(
                "WSS-I01",
                "ERR_WSS_MISSING_CAPABILITY_ENVELOPE",
                "Conexão WSS segura não concede autoridade sem envelope aos-cose-sign1 verificado.",
            )
        if len(request.cose_sign1_cbor) > request.max_frame_bytes:
            raise LayerCRejectionError(
                "WSS-I10",
                "ERR_WSS_FRAME_SIZE_EXCEEDED",
                f"Tamanho do frame ({len(request.cose_sign1_cbor)} bytes) excede limite ({request.max_frame_bytes}).",
            )

        # 7. Verificação criptográfica e determinística CBOR + COSE_Sign1 Ed25519 (WSS-INT-I01)
        verified_cose = verify_cose_sign1_envelope(
            request.cose_sign1_cbor,
            request.verifying_key,
            external_aad=request.external_aad,
        )

        # 7b. Enforcement fail-closed da política PQC (corte 2028-01-01 para Ed25519 isolado)
        if request.signature_profile not in PQC_CLOSED_SIGNATURE_PROFILES:
            raise LayerCRejectionError(
                "WSS-INT-I01",
                "ERR_WSS_PQC_PROFILE_UNKNOWN",
                f"Perfil de assinatura fora do enum fechado {sorted(PQC_CLOSED_SIGNATURE_PROFILES)}: "
                f"{request.signature_profile!r}.",
            )
        if request.evaluated_date_utc is not None:
            evaluated_date = _parse_pqc_evaluated_date(request.evaluated_date_utc)
            if evaluated_date >= PQC_ED25519_CUTOFF_DATE and request.signature_profile == "ED25519":
                raise LayerCRejectionError(
                    "WSS-INT-I01",
                    PQC_ED25519_POST_2028_ERROR_CODE,
                    f"Assinatura Ed25519 isolada na Camada C em {evaluated_date} "
                    f"(>= {PQC_ED25519_CUTOFF_DATE}) é proibida por {PQC_TRANSITION_POLICY_ID}; "
                    "exige perfil alvo HYBRID_ED25519_ML_DSA_65 ou ML_DSA_65.",
                )

        # 8. Proteção contra replay de nonce, deadline e monotonicidade de revogação (WSS-INT-I03)
        nonce = request.nonce.strip()
        if not nonce:
            raise LayerCRejectionError(
                "WSS-INT-I03",
                "ERR_WSS_NONCE_MISSING",
                "Nonce obrigatório ausente no envelope da Camada C.",
            )
        if request.monotonic_deadline_ns <= request.current_monotonic_ns:
            raise LayerCRejectionError(
                "WSS-INT-I03",
                "ERR_WSS_DEADLINE_EXPIRED",
                f"Deadline monotônico expirado ({request.monotonic_deadline_ns} <= {request.current_monotonic_ns}).",
            )
        if nonce in self.durable_store.seen_nonces:
            raise LayerCRejectionError(
                "WSS-INT-I03",
                "ERR_WSS_NONCE_REPLAY",
                f"Replay de nonce detectado no armazenamento durável: {nonce!r}.",
            )
        rev_epoch, rev_seq = request.revocation_state
        if rev_epoch < 0 or rev_seq < 0:
            raise LayerCRejectionError(
                "WSS-INT-I03",
                "ERR_WSS_REVOCATION_INVALID",
                f"RevocationState negativo inválido: {request.revocation_state!r}.",
            )
        if request.revocation_state < self.durable_store.last_revocation_state:
            raise LayerCRejectionError(
                "WSS-INT-I03",
                "ERR_WSS_REVOCATION_REGRESSION",
                f"Regressão de RevocationState detectada: {request.revocation_state} < "
                f"{self.durable_store.last_revocation_state}.",
            )

        self.durable_store.seen_nonces.add(nonce)
        self.durable_store.last_revocation_state = request.revocation_state

        return WssLayerCVerdict(
            accepted=True,
            endpoint_uri=request.endpoint_uri,
            origin=normalized_origin,
            nonce=nonce,
            revocation_state=request.revocation_state,
            verified_cose=verified_cose,
            authority_plane_member=False,
            implementation_status=IMPLEMENTATION_STATUS,
        )


def _build_self_test_report(
    *,
    wss_registry_source_count: int,
    negative_vectors: tuple[SelfTestVectorResult, ...],
    passed: bool,
) -> SelfTestReport:
    """Constrói `SelfTestReport` com `canonical_sha256` determinístico."""
    negative_vectors_passed = sum(1 for vector in negative_vectors if vector.rejected_fail_closed)
    negative_vectors_total = len(negative_vectors)
    status = "VERIFIED_SELF_TEST" if passed else "REJECTED_FAIL_CLOSED"
    payload_without_hash: dict[str, Any] = {
        "authority_plane": AUTHORITY_PLANE,
        "contract_ids": [JUNO_CONTRACT_ID, WSS_CONTRACT_ID],
        "freeze_status": FREEZE_STATUS,
        "implementation_status": IMPLEMENTATION_STATUS,
        "juno_mainnet_count": len(JUNO_MAINNET_RECORDS),
        "live_probe_executed": LIVE_PROBE_EXECUTED,
        "negative_vectors": [vector.to_dict() for vector in negative_vectors],
        "negative_vectors_passed": negative_vectors_passed,
        "negative_vectors_total": negative_vectors_total,
        "passed": passed,
        "read_only_mode": READ_ONLY_MODE,
        "registry_contract_id": REGISTRY_CONTRACT_ID,
        "schema_version": SELF_TEST_REPORT_SCHEMA_VERSION,
        "status": status,
        "total_records": len(CANONICAL_ENDPOINT_REGISTRY),
        "wss_registry_source_count": wss_registry_source_count,
    }
    canonical_bytes = json.dumps(
        payload_without_hash,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    digest = hashlib.sha256(canonical_bytes).hexdigest()
    return SelfTestReport(
        schema_version=SELF_TEST_REPORT_SCHEMA_VERSION,
        contract_ids=(JUNO_CONTRACT_ID, WSS_CONTRACT_ID),
        registry_contract_id=REGISTRY_CONTRACT_ID,
        authority_plane=AUTHORITY_PLANE,
        implementation_status=IMPLEMENTATION_STATUS,
        freeze_status=FREEZE_STATUS,
        read_only_mode=READ_ONLY_MODE,
        live_probe_executed=LIVE_PROBE_EXECUTED,
        status=status,
        passed=passed,
        total_records=len(CANONICAL_ENDPOINT_REGISTRY),
        juno_mainnet_count=len(JUNO_MAINNET_RECORDS),
        wss_registry_source_count=wss_registry_source_count,
        negative_vectors=negative_vectors,
        negative_vectors_passed=negative_vectors_passed,
        negative_vectors_total=negative_vectors_total,
        canonical_sha256=digest,
    )


def _run_negative_vector(
    *,
    vector_id: str,
    description: str,
    expected_error_type: type[ConformanceContractError],
    expected_invariant_id: str,
    probe_fn: Callable[[], Any],
    expected_error_code: str | None = None,
) -> SelfTestVectorResult:
    """Executa um vetor negativo offline e verifica rejeição fail-closed exata."""
    try:
        probe_fn()
    except ConformanceContractError as exc:
        error_code_matches = expected_error_code is None or (
            isinstance(exc, LayerCRejectionError) and exc.error_code == expected_error_code
        )
        rejected = (
            isinstance(exc, expected_error_type)
            and exc.invariant_id == expected_invariant_id
            and error_code_matches
        )
        return SelfTestVectorResult(
            vector_id=vector_id,
            description=description,
            expected_invariant_id=expected_invariant_id,
            observed_invariant_id=exc.invariant_id,
            expected_error_type=expected_error_type.__name__,
            observed_error_type=type(exc).__name__,
            rejected_fail_closed=rejected,
        )
    return SelfTestVectorResult(
        vector_id=vector_id,
        description=description,
        expected_invariant_id=expected_invariant_id,
        observed_invariant_id=None,
        expected_error_type=expected_error_type.__name__,
        observed_error_type=None,
        rejected_fail_closed=False,
    )


def _run_offline_negative_vectors(
    registry_doc: dict[str, Any],
) -> tuple[SelfTestVectorResult, ...]:
    """Executa vetores negativos fail-closed offline sobre transporte, URI, mutação e catálogo WSS."""
    juno_wss_record = next(
        (rec for rec in JUNO_MAINNET_RECORDS if rec.record_id == "JNO-WSS-001"),
        None,
    )
    if juno_wss_record is None:
        raise ConformanceContractError(
            "JNO-I02",
            "Registro canônico obrigatório JNO-WSS-001 ausente em JUNO_MAINNET_RECORDS.",
        )

    def _mutate_invalid_wss_catalog_source() -> None:
        mutated = copy.deepcopy(registry_doc)
        target = next(
            (entry for entry in mutated["endpoints"] if entry.get("entry_id") == "AOS-WSS-REG-001"),
            None,
        )
        if target is None:
            raise ConformanceContractError(
                "WSS-I07",
                "Entrada obrigatória AOS-WSS-REG-001 ausente no catálogo WSS de 6 fontes.",
            )
        target["address"] = "https://juno-rpc.publicnode.com/websocket"
        validate_wss_registry_document(mutated)

    def _mutate_promoted_wss_catalog_state() -> None:
        mutated = copy.deepcopy(registry_doc)
        target = next(
            (entry for entry in mutated["endpoints"] if entry.get("entry_id") == "AOS-WSS-REG-005"),
            None,
        )
        if target is None:
            raise ConformanceContractError(
                "WSS-I07",
                "Entrada obrigatória AOS-WSS-REG-005 ausente no catálogo WSS de 6 fontes.",
            )
        target["discovery_state"] = "CONFORMANCE_VERIFIED"
        validate_wss_registry_document(mutated)

    def _reject_layer_c_ed25519_post_2028() -> None:
        cp_vectors = load_canonical_aos_cp_vectors()
        cose_vectors = cp_vectors.get("cose_sign1_vectors", [])
        if not cose_vectors:
            raise ConformanceContractError(
                "WSS-INT-I01",
                "Vetores canônicos COSE_Sign1 ausentes em docs/contracts/vectors/aos-cp-vectors-v0.1.json.",
            )
        root_vec = cose_vectors[0]
        layer_c_verifier = WssLayerCVerifier(
            allowed_origins=("https://app.arkhe.internal",),
        )
        layer_c_verifier.connect("conn-self-test-pqc-post-2028")
        request = WssLayerCEnvelopeRequest(
            endpoint_uri="wss://juno-rpc.publicnode.com/websocket",
            origin="https://app.arkhe.internal",
            tls_verified=True,
            tls_version="TLSv1.3",
            frame_opcode="BINARY",
            cose_sign1_cbor=bytes.fromhex(root_vec["cose_sign1_cbor_hex"]),
            verifying_key=bytes.fromhex(root_vec["verifying_key_hex"]),
            nonce="nonce-self-test-pqc-ed25519-post-2028",
            monotonic_deadline_ns=2_000_000,
            current_monotonic_ns=1_000_000,
            revocation_state=(1, 1),
            evaluated_date_utc=PQC_ED25519_CUTOFF_DATE,
            signature_profile="ED25519",
        )
        layer_c_verifier.verify_envelope(request)

    return (
        _run_negative_vector(
            vector_id="NEG-WS-PLAINTEXT",
            description="Rejeita esquema WebSocket sem TLS (ws://) fail-closed.",
            expected_error_type=ProtocolConversionError,
            expected_invariant_id="WSS-I01",
            probe_fn=lambda: classify_address_taxonomy("ws://juno-rpc.publicnode.com/websocket"),
        ),
        _run_negative_vector(
            vector_id="NEG-HTTPS-TO-WSS-CONVERSION",
            description="Rejeita conversão automática entre https:// e wss:// em JNO-WSS-001.",
            expected_error_type=ProtocolConversionError,
            expected_invariant_id="JNO-I03",
            probe_fn=lambda: validate_protocol_and_scheme(
                juno_wss_record,
                "https://juno-rpc.publicnode.com/websocket",
            ),
        ),
        _run_negative_vector(
            vector_id="NEG-API-KEY-IN-URI",
            description="Rejeita API key embutida em URI WSS (WSS-I09).",
            expected_error_type=ApiKeyExposureError,
            expected_invariant_id="WSS-I09",
            probe_fn=lambda: assert_no_hardcoded_api_keys(
                "wss://juno-rpc.publicnode.com/websocket?api_key=secret123"
            ),
        ),
        _run_negative_vector(
            vector_id="NEG-MUTATING-OPERATION",
            description="Rejeita operação mutante fora da allowlist read-only (JNO-I09).",
            expected_error_type=ExternalEffectForbiddenError,
            expected_invariant_id="JNO-I09",
            probe_fn=lambda: assert_read_only_operation("broadcast_tx_commit"),
        ),
        _run_negative_vector(
            vector_id="NEG-INVALID-WSS-CATALOG-SOURCE",
            description="Rejeita fonte WSS inválida entre as 6 entradas do catálogo AOS-WSS-ENDPOINT-REGISTRY-v0.1.",
            expected_error_type=LayerCRejectionError,
            expected_invariant_id="WSS-I03",
            probe_fn=_mutate_invalid_wss_catalog_source,
        ),
        _run_negative_vector(
            vector_id="NEG-WSS-CATALOG-PROMOTED-STATE",
            description="Rejeita promoção epistêmica inicial indevida entre as 6 entradas do catálogo WSS.",
            expected_error_type=LayerCRejectionError,
            expected_invariant_id="WSS-I07",
            probe_fn=_mutate_promoted_wss_catalog_state,
        ),
        _run_negative_vector(
            vector_id="NEG-PQC-ED25519-POST-2028",
            description="Rejeita assinatura Ed25519 isolada pós-2028-01-01 na Camada C (AOS-PQC-TRANSITION-POLICY-v0.1).",
            expected_error_type=LayerCRejectionError,
            expected_invariant_id="WSS-INT-I01",
            expected_error_code=PQC_ED25519_POST_2028_ERROR_CODE,
            probe_fn=_reject_layer_c_ed25519_post_2028,
        ),
    )


def run_self_test(registry_path: Path | None = None) -> SelfTestReport:
    """Executa autoteste estritamente offline/read-only e retorna `SelfTestReport` determinístico."""
    if (
        AUTHORITY_PLANE is not False
        or IMPLEMENTATION_STATUS != "NOT_AUTHORIZED"
        or LIVE_PROBE_EXECUTED is not False
    ):
        raise ConformanceContractError(
            "WSS-I07",
            "Harness deve permanecer estritamente fora do Authority Plane com "
            "IMPLEMENTATION=NOT_AUTHORIZED e live_probe_executed=False.",
        )

    seen_ids: set[str] = set()
    for record in CANONICAL_ENDPOINT_REGISTRY:
        if record.record_id in seen_ids:
            raise ConformanceContractError(
                "JNO-I02",
                f"ID de registro duplicado no catálogo canônico: {record.record_id!r}.",
            )
        seen_ids.add(record.record_id)
        assert_no_hardcoded_api_keys(record.endpoint_uri)
        validate_protocol_and_scheme(record, record.endpoint_uri)
        for op in record.read_only_ops:
            assert_read_only_operation(op.value)

    resolved_registry_path = (
        registry_path
        if registry_path is not None
        else Path(__file__).resolve().parents[1] / CANONICAL_WSS_REGISTRY_REL_PATH
    )
    if not resolved_registry_path.is_file():
        raise ConformanceContractError(
            "WSS-I07",
            f"Catálogo canônico WSS ausente em {resolved_registry_path}.",
        )
    registry_doc: dict[str, Any] = loads_strict_json_object(
        resolved_registry_path.read_text(encoding="utf-8"),
        invariant_id="WSS-I07",
        source_label=str(resolved_registry_path),
    )
    validate_wss_registry_document(registry_doc)

    negative_vectors = _run_offline_negative_vectors(registry_doc)
    passed = bool(negative_vectors) and all(
        vector.rejected_fail_closed for vector in negative_vectors
    )
    return _build_self_test_report(
        wss_registry_source_count=len(registry_doc["endpoints"]),
        negative_vectors=negative_vectors,
        passed=passed,
    )


def _run_self_check(*, emit_json: bool = False, mode_label: str = "self-test") -> int:
    """Executa autoteste offline do catálogo canônico e emite saída textual ou JSON determinístico."""
    try:
        report = run_self_test()
    except ConformanceContractError as exc:
        if emit_json:
            error_payload = {
                "authority_plane": AUTHORITY_PLANE,
                "contract_ids": [JUNO_CONTRACT_ID, WSS_CONTRACT_ID],
                "error": str(exc),
                "freeze_status": FREEZE_STATUS,
                "implementation_status": IMPLEMENTATION_STATUS,
                "invariant_id": exc.invariant_id,
                "live_probe_executed": LIVE_PROBE_EXECUTED,
                "passed": False,
                "read_only_mode": READ_ONLY_MODE,
                "registry_contract_id": REGISTRY_CONTRACT_ID,
                "schema_version": SELF_TEST_REPORT_SCHEMA_VERSION,
                "status": "REJECTED_FAIL_CLOSED",
            }
            print(
                json.dumps(
                    error_payload,
                    sort_keys=True,
                    indent=2,
                    ensure_ascii=False,
                    allow_nan=False,
                )
            )
        else:
            print(f"FAIL_CLOSED [{exc.invariant_id}]: {exc}", file=sys.stderr)
        return 1

    if emit_json:
        print(canonical_self_test_report_json(report))
    else:
        print(
            f"ok: {JUNO_CONTRACT_ID} + {WSS_CONTRACT_ID} {mode_label} aprovado "
            f"({report.total_records} registros, {report.juno_mainnet_count} juno-1, "
            f"{report.wss_registry_source_count} fontes WSS, "
            f"{report.negative_vectors_passed}/{report.negative_vectors_total} vetores negativos, "
            f"authority_plane={report.authority_plane}, "
            f"implementation={report.implementation_status}, "
            f"live_probe_executed={report.live_probe_executed})."
        )
    return 0 if report.passed else 1


def main(argv: Sequence[str] | None = None) -> int:
    """CLI executável estritamente read-only para inspeção e verificação de evidências."""
    parser = argparse.ArgumentParser(
        description=(
            "Harness read-only de conformidade AOS-JUNO-ENDPOINT-CONFORMANCE-v0.1 "
            "e AOS-WSS-ENDPOINT-CONFORMANCE-v0.1 (fora do Authority Plane)."
        )
    )
    parser.add_argument(
        "--self-test",
        dest="self_test",
        action="store_true",
        help=(
            "Valida offline o catálogo canônico, esquemas, allowlist read-only, ausência de "
            "API keys e vetores negativos fail-closed (`--self-check` mantido como alias)."
        ),
    )
    parser.add_argument(
        "--self-check",
        dest="self_check",
        action="store_true",
        help="Alias retrocompatível para `--self-test`.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite relatório JSON determinístico (`SelfTestReport`) compatível com `python3 -O`.",
    )
    parser.add_argument(
        "--list-registry",
        action="store_true",
        help="Imprime resumo JSON determinístico do catálogo canônico inicial.",
    )
    parser.add_argument(
        "--verify-manifest",
        type=Path,
        metavar="DIR",
        help="Verifica de forma fail-closed o manifesto sha256sums.txt no diretório informado.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.verify_manifest is not None:
        verified = verify_sha256sums_manifest(args.verify_manifest)
        print(
            json.dumps(
                {"status": "ok", "verified_files": verified},
                sort_keys=True,
                ensure_ascii=False,
                allow_nan=False,
            )
        )
        return 0

    if args.list_registry:
        summary = {
            "authority_plane": AUTHORITY_PLANE,
            "contract_ids": [JUNO_CONTRACT_ID, WSS_CONTRACT_ID],
            "implementation_status": IMPLEMENTATION_STATUS,
            "juno_mainnet_count": len(JUNO_MAINNET_RECORDS),
            "juno_testnet_documentary_count": len(JUNO_TESTNET_DOCUMENTARY_RECORDS),
            "live_probe_executed": LIVE_PROBE_EXECUTED,
            "total_records": len(CANONICAL_ENDPOINT_REGISTRY),
        }
        print(
            json.dumps(
                summary,
                sort_keys=True,
                ensure_ascii=False,
                indent=2,
                allow_nan=False,
            )
        )
        return 0

    if args.self_test or args.self_check:
        mode_label = "self-check" if (args.self_check and not args.self_test) else "self-test"
        return _run_self_check(emit_json=args.json, mode_label=mode_label)

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
