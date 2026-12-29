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

from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

# ═══════════════════════════════════════════════════════════════════════════
# Metadados Normativos (estritamente FORA do Authority Plane)
# ═══════════════════════════════════════════════════════════════════════════

JUNO_CONTRACT_ID: str = "AOS-JUNO-ENDPOINT-CONFORMANCE-v0.1"
WSS_CONTRACT_ID: str = "AOS-WSS-ENDPOINT-CONFORMANCE-v0.1"
REGISTRY_CONTRACT_ID: str = "AOS-WSS-ENDPOINT-REGISTRY-v0.1"
EFFECT_CONTRACT_ID: str = "AOS-EFFECT-001"

AUTHORITY_PLANE: bool = False
IMPLEMENTATION_STATUS: str = "NOT_AUTHORIZED"
FREEZE_STATUS: str = "NOT_AUTHORIZED"
READ_ONLY_MODE: bool = True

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


ALLOWED_READ_ONLY_OPERATIONS: frozenset[str] = frozenset(op.value for op in ReadOnlyOperation)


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
        endpoint_uri="wss://cosmos-rpc.publicnode.com:443/websocket",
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
        endpoint_uri="wss://cosmos-rpc.polkachu.com/websocket",
        provider="Polkachu",
        taxonomy=AddressTaxonomy.WSS_URI,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_WSS_OPS,
    ),
    EndpointRecord(
        record_id="CSH-WSS-003",
        network="cosmos-hub",
        expected_chain_id="cosmoshub-4",
        protocol=EndpointProtocol.WSS,
        endpoint_uri="wss://rpc.cosmos.directory/cosmoshub/websocket",
        provider="CosmosDirectory",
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
        endpoint_uri="wss://celestia-mocha-rpc.publicnode.com:443/websocket",
        provider="PublicNode",
        taxonomy=AddressTaxonomy.WSS_URI,
        registry_status=RegistryStatus.DOCUMENTED,
        read_only_ops=_WSS_OPS,
    ),
)

OSMOSIS_RECORDS: tuple[EndpointRecord, ...] = (
    EndpointRecord(
        record_id="OSM-RPC-001",
        network="osmosis-mainnet",
        expected_chain_id="osmosis-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc.osmosis.zone",
        provider="OsmosisFoundation",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        min_spacing_ms=OSMOSIS_MIN_SPACING_MS,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="OSM-RPC-002",
        network="osmosis-mainnet",
        expected_chain_id="osmosis-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://osmosis-rpc.publicnode.com:443",
        provider="PublicNode",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        min_spacing_ms=OSMOSIS_MIN_SPACING_MS,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="OSM-WSS-001",
        network="osmosis-mainnet",
        expected_chain_id="osmosis-1",
        protocol=EndpointProtocol.WSS,
        endpoint_uri="wss://rpc.osmosis.zone/websocket",
        provider="OsmosisFoundation",
        taxonomy=AddressTaxonomy.WSS_URI,
        registry_status=RegistryStatus.DOCUMENTED,
        min_spacing_ms=OSMOSIS_MIN_SPACING_MS,
        read_only_ops=_WSS_OPS,
    ),
    EndpointRecord(
        record_id="OSM-WSS-002",
        network="osmosis-mainnet",
        expected_chain_id="osmosis-1",
        protocol=EndpointProtocol.WSS,
        endpoint_uri="wss://osmosis-rpc.publicnode.com:443/websocket",
        provider="PublicNode",
        taxonomy=AddressTaxonomy.WSS_URI,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        min_spacing_ms=OSMOSIS_MIN_SPACING_MS,
        read_only_ops=_WSS_OPS,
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
        record_id="OSM-REST-002",
        network="osmosis-mainnet",
        expected_chain_id="osmosis-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://osmosis-rest.publicnode.com",
        provider="PublicNode",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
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
        record_id="OSM-ARCHIVE-001",
        network="osmosis-mainnet",
        expected_chain_id="osmosis-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc-archive.osmosis.zone",
        provider="OsmosisArchive",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        role="archive",
        min_spacing_ms=OSMOSIS_MIN_SPACING_MS,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="OSM-TEST-RPC-001",
        network="osmosis-testnet",
        expected_chain_id="osmo-test-5",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc.testnet.osmosis.zone",
        provider="OsmosisTestnet",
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
        provider="OsmosisTestnet",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        min_spacing_ms=OSMOSIS_MIN_SPACING_MS,
        read_only_ops=_REST_OPS,
    ),
)

JUNO_MAINNET_RECORDS: tuple[EndpointRecord, ...] = (
    # 13 RPC (JNO-RPC-001..013)
    EndpointRecord(
        record_id="JNO-RPC-001",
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
        record_id="JNO-RPC-002",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://juno-rpc.polkachu.com",
        provider="Polkachu",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-003",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc-juno.itastakers.com",
        provider="ITAStakers",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-004",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc-juno.whispernode.com:443",
        provider="WhisperNode",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-005",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://juno-rpc.lavenderfive.com:443",
        provider="LavenderFive",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-006",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc-juno.goldenratiostaking.net",
        provider="GoldenRatioStaking",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-007",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc.juno.bh.rocks",
        provider="BlockHunters",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-008",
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
        record_id="JNO-RPC-009",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc-juno.pupmos.network",
        provider="Pupmos",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-010",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://juno.rpc.m.stavr.tech:443",
        provider="Stavr",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-011",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://juno-rpc.stakeandrelax.net",
        provider="StakeAndRelax",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-012",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc.juno.bronbro.io:443",
        provider="BroNBro",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-RPC-013",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://juno-rpc.bluestake.net:443",
        provider="BlueStake",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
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
        endpoint_uri="https://juno-rest.publicnode.com",
        provider="PublicNode",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-002",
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
        record_id="JNO-REST-003",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://lcd-juno.itastakers.com",
        provider="ITAStakers",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-004",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://juno-api.lavenderfive.com:443",
        provider="LavenderFive",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-005",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://api.juno.bh.rocks",
        provider="BlockHunters",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-006",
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
        record_id="JNO-REST-007",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://api-juno.pupmos.network",
        provider="Pupmos",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-008",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://juno.api.m.stavr.tech",
        provider="Stavr",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-009",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://juno-api.stakeandrelax.net",
        provider="StakeAndRelax",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-010",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://lcd.juno.bronbro.io:443",
        provider="BroNBro",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-REST-011",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://juno-api.bluestake.net",
        provider="BlueStake",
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
        endpoint_uri="grpcs://juno-grpc.publicnode.com:443",
        provider="PublicNode",
        taxonomy=AddressTaxonomy.GRPC_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_GRPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-GRPC-003",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.GRPC,
        endpoint_uri="grpcs://juno-grpc.lavenderfive.com:443",
        provider="LavenderFive",
        taxonomy=AddressTaxonomy.GRPC_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_GRPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-GRPC-004",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.GRPC,
        endpoint_uri="grpcs://grpc-juno.itastakers.com:443",
        provider="ITAStakers",
        taxonomy=AddressTaxonomy.GRPC_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_GRPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-GRPC-005",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.GRPC,
        endpoint_uri="grpcs://juno-grpc.stakeandrelax.net:12690",
        provider="StakeAndRelax",
        taxonomy=AddressTaxonomy.GRPC_ENDPOINT,
        registry_status=RegistryStatus.DIRECTORY_LISTED,
        read_only_ops=_GRPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-GRPC-006",
        network="juno-mainnet",
        expected_chain_id="juno-1",
        protocol=EndpointProtocol.GRPC,
        endpoint_uri="grpcs://grpc.juno.bronbro.io:443",
        provider="BroNBro",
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
        endpoint_uri="https://grpcweb.juno.bronbro.io:443",
        provider="BroNBro",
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
        endpoint_uri="https://uni-rpc.reece.sh",
        provider="JunoUniDocs",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        role="documentary",
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-UNI-002",
        network="juno-testnet",
        expected_chain_id="uni-7",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://uni-api.reece.sh",
        provider="JunoUniDocs",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        role="documentary",
        read_only_ops=_REST_OPS,
    ),
    EndpointRecord(
        record_id="JNO-UNI-003",
        network="juno-testnet",
        expected_chain_id="uni-7",
        protocol=EndpointProtocol.RPC,
        endpoint_uri="https://rpc.uni.junonetwork.io",
        provider="JunoNetwork",
        taxonomy=AddressTaxonomy.HTTPS_ENDPOINT,
        registry_status=RegistryStatus.DOCUMENTED,
        role="documentary",
        read_only_ops=_RPC_OPS,
    ),
    EndpointRecord(
        record_id="JNO-UNI-004",
        network="juno-testnet",
        expected_chain_id="uni-7",
        protocol=EndpointProtocol.REST,
        endpoint_uri="https://api.uni.junonetwork.io",
        provider="JunoNetwork",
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
# Assinaturas de Interface (Commit 1 — Implementação no Commit 2)
# ═══════════════════════════════════════════════════════════════════════════


def assert_read_only_operation(operation: str) -> ReadOnlyOperation:
    """Valida que a operação pertence à allowlist read-only (JNO-I09)."""
    raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


def classify_address_taxonomy(uri: str) -> AddressTaxonomy:
    """Classifica estritamente URI wss://, https://, grpcs://, libp2p ou gateway IPFS (WSS-I02)."""
    raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


def validate_protocol_and_scheme(record: EndpointRecord, probe_uri: str) -> None:
    """Valida protocolo e esquema sem permitir conversão automática https:// -> wss:// (JNO-I03)."""
    raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


def assert_no_hardcoded_api_keys(
    uri: str,
    headers: Sequence[tuple[str, str]] = (),
) -> None:
    """Falha fechado caso detecte API key, token ou credencial hardcoded (WSS-I09)."""
    raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


def guard_no_implicit_promotion(
    observation: ProbeObservation,
    *,
    requested_classification: ConformanceClassification | None = None,
    requested_effect_state: EffectLedgerState | None = None,
) -> None:
    """Bloqueia promoção implícita de HTTP 200 / WSS ACK / gRPC OK (JNO-I05, JNO-I10, AOS-EFFECT-001)."""
    raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


class OsmosisRateLimiter:
    """Controlador determinístico de espaçamento mínimo (>= 250ms, <= 5 req/s) para Osmosis."""

    def __init__(
        self,
        clock: ClockProvider,
        min_spacing_ms: int = OSMOSIS_MIN_SPACING_MS,
    ) -> None:
        self.clock = clock
        self.min_spacing_ms = min_spacing_ms

    def acquire(self, record: EndpointRecord) -> float:
        """Aplica ou valida espaçamento mínimo para endpoints Osmosis."""
        raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")

    def validate_timestamps_ms(
        self,
        record: EndpointRecord,
        timestamps_ms: Sequence[float],
    ) -> None:
        """Falha fechado se qualquer par consecutivo violar o espaçamento mínimo."""
        raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


def evaluate_endpoint(
    record: EndpointRecord,
    observation: ProbeObservation,
    *,
    reference_tip_height: int | None = None,
    max_tip_drift_blocks: int = DEFAULT_MAX_TIP_DRIFT_BLOCKS,
) -> EndpointEvaluation:
    """Avalia de forma fail-closed uma observação read-only contra JNO-I01..I10 e WSS-I01..I12."""
    raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


def run_conformance_harness(
    records: Sequence[EndpointRecord],
    transport: ReadOnlyProbeTransport,
    *,
    generated_at_utc: str,
    rate_limiter: OsmosisRateLimiter | None = None,
    max_tip_drift_blocks: int = DEFAULT_MAX_TIP_DRIFT_BLOCKS,
) -> ConformanceReport:
    """Executa o harness read-only sobre o catálogo e produz relatório determinístico."""
    raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


def canonical_report_json(report: ConformanceReport) -> str:
    """Serializa o relatório em JSON canônico determinístico."""
    raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


def write_evidence_bundle(
    report: ConformanceReport,
    output_dir: Path,
    *,
    report_filename: str = "conformance-report.json",
) -> tuple[Path, Path]:
    """Grava relatório JSON determinístico e manifesto sha256sums.txt (JNO-I04)."""
    raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


def verify_sha256sums_manifest(
    bundle_dir: Path,
    *,
    manifest_filename: str = "sha256sums.txt",
) -> dict[str, str]:
    """Verifica de forma fail-closed a integridade de todos os arquivos listados em sha256sums.txt."""
    raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")
