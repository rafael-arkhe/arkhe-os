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
import hashlib
import json
import re
import time
from collections.abc import Sequence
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
_UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([^\s/\\][^/\\]*)$")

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
    if not _UTC_ISO_RE.match(timestamp):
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
    return json.dumps(report.to_dict(), sort_keys=True, ensure_ascii=False, indent=2) + "\n"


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
        match = _SHA256_LINE_RE.match(line)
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


def _run_self_check() -> int:
    """Executa autoverificação estática e offline do catálogo canônico (sem rede)."""
    if AUTHORITY_PLANE is not False or IMPLEMENTATION_STATUS != "NOT_AUTHORIZED":
        raise ConformanceContractError(
            "WSS-I07",
            "Harness deve permanecer estritamente fora do Authority Plane com IMPLEMENTATION=NOT_AUTHORIZED.",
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

    print(
        f"ok: {JUNO_CONTRACT_ID} + {WSS_CONTRACT_ID} self-check aprovado "
        f"({len(CANONICAL_ENDPOINT_REGISTRY)} registros, {len(JUNO_MAINNET_RECORDS)} juno-1, "
        f"authority_plane={AUTHORITY_PLANE}, implementation={IMPLEMENTATION_STATUS})."
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI executável estritamente read-only para inspeção e verificação de evidências."""
    parser = argparse.ArgumentParser(
        description=(
            "Harness read-only de conformidade AOS-JUNO-ENDPOINT-CONFORMANCE-v0.1 "
            "e AOS-WSS-ENDPOINT-CONFORMANCE-v0.1 (fora do Authority Plane)."
        )
    )
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="Valida offline o catálogo canônico, esquemas, allowlist read-only e ausência de API keys.",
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
            "total_records": len(CANONICAL_ENDPOINT_REGISTRY),
        }
        print(json.dumps(summary, sort_keys=True, ensure_ascii=False, indent=2))
        return 0

    if args.self_check:
        return _run_self_check()

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
