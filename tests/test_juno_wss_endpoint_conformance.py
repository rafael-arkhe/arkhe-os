"""Suíte consumidora determinística (offline) para AOS-JUNO-ENDPOINT-CONFORMANCE-v0.1 e AOS-WSS-ENDPOINT-CONFORMANCE-v0.1.

Executa sem dependência de rede externa e falha imediatamente se qualquer guarda
fail-closed (`JNO-I01..I10`, `WSS-I01..I12`, `AOS-EFFECT-001`) for removida ou enfraquecida.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.juno_wss_conformance import (  # noqa: E402
    _PQC_ISO_DATE_RE,
    _SHA256_LINE_RE,
    _UTC_ISO_RE,
    AOS_AUTH_EXTERNAL_AAD,
    AUTHORITY_PLANE,
    CANONICAL_ENDPOINT_REGISTRY,
    CANONICAL_WSS_CONFORMANCE_DOC_REL_PATH,
    CANONICAL_WSS_REGISTRY_REL_PATH,
    CELESTIA_MOCHA_WSS_RECORDS,
    COSMOS_HUB_WSS_RECORDS,
    FREEZE_STATUS,
    IMPLEMENTATION_STATUS,
    JNO_BLOCKERS,
    JNO_INVARIANTS,
    JUNO_MAINNET_RECORDS,
    JUNO_TESTNET_DOCUMENTARY_RECORDS,
    OSMOSIS_MIN_SPACING_MS,
    OSMOSIS_RECORDS,
    READ_ONLY_MODE,
    READ_ONLY_TEST_MATRIX,
    REQUIRED_PRIORITIZED_WEB3_FAMILIES,
    REVOKED_LEGACY_EXTERNAL_AAD,
    WSS_INT_INVARIANTS,
    WSS_INVARIANTS,
    AddressTaxonomy,
    ApiKeyExposureError,
    CborDeterministicError,
    ConformanceClassification,
    ConformanceContractError,
    DurableLayerCStateStore,
    EffectLedgerState,
    EndpointProtocol,
    EndpointRecord,
    ExternalEffectForbiddenError,
    IdentityObservationStatus,
    ImplicitPromotionError,
    LayerCRejectionError,
    ManifestIntegrityError,
    OsmosisRateLimiter,
    ProbeObservation,
    ProtocolConversionError,
    RateLimitViolationError,
    ReadOnlyOperation,
    WssLayerCEnvelopeRequest,
    WssLayerCVerifier,
    WssTransportEvent,
    _validate_utc_timestamp,
    assert_no_hardcoded_api_keys,
    assert_protocol_family_read_only_probe,
    assert_read_only_operation,
    canonical_report_json,
    classify_address_taxonomy,
    decode_det_cbor,
    encode_det_cbor,
    evaluate_endpoint,
    evaluate_wss_effect_transition,
    guard_no_implicit_promotion,
    guard_three_layer_conformance_promotion,
    load_canonical_aos_cp_vectors,
    loads_strict_json_object,
    main,
    run_conformance_harness,
    run_self_test,
    validate_no_connection_only_critical_state,
    validate_protocol_and_scheme,
    validate_wss_registry_document,
    verify_cose_sign1_envelope,
    verify_sha256sums_manifest,
    write_evidence_bundle,
)

SNAPSHOT_UTC = "2026-12-29T14:32:53Z"
REFERENCE_EVIDENCE_SHA256 = "29527a70fc30e13b59894294257541325a8e969761b6cd338fe172f8eee8d4bf"


class FakeMonotonicClock:
    """Relógio monotônico determinístico para testes offline de rate limiting."""

    def __init__(self, start_ms: float = 1000.0) -> None:
        self._now_ms = start_ms
        self.sleeps_ms: list[float] = []

    def monotonic_ms(self) -> float:
        return self._now_ms

    def sleep_ms(self, duration_ms: float) -> None:
        self.sleeps_ms.append(duration_ms)
        self._now_ms += duration_ms


class FixtureProbeTransport:
    """Transporte read-only determinístico alimentado por fixtures offline."""

    def __init__(self, observations_by_id: dict[str, ProbeObservation]) -> None:
        self._observations_by_id = observations_by_id

    def probe(self, record: EndpointRecord) -> ProbeObservation:
        return self._observations_by_id[record.record_id]


def _default_op_for_protocol(protocol: EndpointProtocol) -> str:
    mapping = {
        EndpointProtocol.RPC: ReadOnlyOperation.RPC_STATUS.value,
        EndpointProtocol.WSS: ReadOnlyOperation.WSS_SUBSCRIBE_NEW_BLOCK.value,
        EndpointProtocol.REST: ReadOnlyOperation.REST_BLOCKS_LATEST.value,
        EndpointProtocol.GRPC: ReadOnlyOperation.GRPC_GET_NODE_INFO.value,
        EndpointProtocol.GRPC_WEB: ReadOnlyOperation.GRPCWEB_GET_NODE_INFO.value,
        EndpointProtocol.SQS: ReadOnlyOperation.SQS_HEALTHCHECK.value,
    }
    return mapping[protocol]


def _build_reference_snapshot_observations() -> dict[str, ProbeObservation]:
    """Constrói fixture determinística modelada sobre os dados reais observados em 2026-12-29T14:32:53Z.

    Não representa estado permanente em produção: serve exclusivamente para validar
    a classificação fail-closed do harness de forma reproduzível e offline.
    """
    obs: dict[str, ProbeObservation] = {}

    # Cosmos Hub WSS: 3/3 OK (cosmoshub-4, TLSv1.3, NewBlock h=34557550)
    for rec in COSMOS_HUB_WSS_RECORDS:
        obs[rec.record_id] = ProbeObservation(
            record_id=rec.record_id,
            operation=ReadOnlyOperation.WSS_SUBSCRIBE_NEW_BLOCK.value,
            probe_uri=rec.endpoint_uri,
            observed_at_utc=SNAPSHOT_UTC,
            tls_verified=True,
            tls_version="TLSv1.3",
            http_status=101,
            observed_chain_id="cosmoshub-4",
            latest_block_height=34557550,
            catching_up=False,
            wss_newblock_height=34557550,
            wss_unsubscribed_cleanly=True,
            tls_subject=f"CN={rec.provider}",
            cometbft_node_id=f"node-{rec.record_id.lower()}",
            independent_verifier_id="verifier-offline-01",
            executor_id="probe-harness-01",
        )

    # Celestia Mocha WSS: TLSv1.3 + NewBlock h=3973723, porém chain_id observado = mocha-5 (divergente de mocha-4)
    for rec in CELESTIA_MOCHA_WSS_RECORDS:
        obs[rec.record_id] = ProbeObservation(
            record_id=rec.record_id,
            operation=ReadOnlyOperation.WSS_SUBSCRIBE_NEW_BLOCK.value,
            probe_uri=rec.endpoint_uri,
            observed_at_utc=SNAPSHOT_UTC,
            tls_verified=True,
            tls_version="TLSv1.3",
            http_status=101,
            observed_chain_id="mocha-5",
            latest_block_height=3973723,
            catching_up=False,
            wss_newblock_height=3973723,
            wss_unsubscribed_cleanly=True,
            tls_subject="CN=public-endpoint.celestia-mocha.quiknode.pro",
            cometbft_node_id="node-cel-mocha",
            independent_verifier_id="verifier-offline-01",
            executor_id="probe-harness-01",
        )

    # Osmosis: 6 mainnet + 4 testnet respondendo com TLSv1.3, archive ~785 blocos atrás do tip
    osmosis_tip = 28900000
    osmo_test_tip = 14200000
    for rec in OSMOSIS_RECORDS:
        if rec.expected_chain_id == "osmo-test-5":
            height = osmo_test_tip
        elif rec.role == "archive":
            height = osmosis_tip - 785
        else:
            height = osmosis_tip
        obs[rec.record_id] = ProbeObservation(
            record_id=rec.record_id,
            operation=_default_op_for_protocol(rec.protocol),
            probe_uri=rec.endpoint_uri,
            observed_at_utc=SNAPSHOT_UTC,
            tls_verified=True,
            tls_version="TLSv1.3",
            http_status=None
            if rec.protocol == EndpointProtocol.GRPC
            else (101 if rec.protocol == EndpointProtocol.WSS else 200),
            grpc_status=0 if rec.protocol == EndpointProtocol.GRPC else None,
            observed_chain_id=None
            if rec.protocol == EndpointProtocol.SQS
            else rec.expected_chain_id,
            latest_block_height=None if rec.protocol == EndpointProtocol.SQS else height,
            catching_up=False,
            wss_newblock_height=height if rec.protocol == EndpointProtocol.WSS else None,
            wss_unsubscribed_cleanly=True if rec.protocol == EndpointProtocol.WSS else None,
            tls_subject=f"CN={rec.provider}",
            cometbft_node_id=f"node-{rec.record_id.lower()}",
            independent_verifier_id="verifier-offline-01",
            executor_id="probe-harness-01",
        )

    # Juno juno-1 (32 registros):
    # - 16 saudáveis (6 RPC, 1 WSS, 7 REST, 2 gRPC TLS) no tip 45189815..45189830
    # - 1 RPC catching_up=true (JNO-RPC-004 Stake & Relax, atraso de 324.263 blocos)
    # - 1 gRPC plaintext h2c sem TLS (JNO-GRPC-001 Polkachu)
    # - 14 offline/5xx/ENOTFOUND/grpc-status-2 (incl. JNO-GRPCWEB-001 PublicNode grpc_status=2)
    healthy_juno_ids = {
        "JNO-RPC-003": 45189830,
        "JNO-RPC-005": 45189828,
        "JNO-RPC-007": 45189825,
        "JNO-RPC-008": 45189822,
        "JNO-RPC-009": 45189819,
        "JNO-RPC-013": 45189815,
        "JNO-WSS-001": 45189830,
        "JNO-REST-002": 45189830,
        "JNO-REST-003": 45189827,
        "JNO-REST-004": 45189824,
        "JNO-REST-006": 45189821,
        "JNO-REST-008": 45189818,
        "JNO-REST-009": 45189816,
        "JNO-REST-011": 45189815,
        "JNO-GRPC-002": 45189829,
        "JNO-GRPC-006": 45189826,
    }
    for rec in JUNO_MAINNET_RECORDS:
        if rec.record_id in healthy_juno_ids:
            height = healthy_juno_ids[rec.record_id]
            obs[rec.record_id] = ProbeObservation(
                record_id=rec.record_id,
                operation=_default_op_for_protocol(rec.protocol),
                probe_uri=rec.endpoint_uri,
                observed_at_utc=SNAPSHOT_UTC,
                tls_verified=True,
                tls_version="TLSv1.3",
                http_status=None
                if rec.protocol == EndpointProtocol.GRPC
                else (101 if rec.protocol == EndpointProtocol.WSS else 200),
                grpc_status=0 if rec.protocol == EndpointProtocol.GRPC else None,
                observed_chain_id="juno-1",
                latest_block_height=height,
                catching_up=False,
                wss_newblock_height=height if rec.protocol == EndpointProtocol.WSS else None,
                wss_unsubscribed_cleanly=True if rec.protocol == EndpointProtocol.WSS else None,
                tls_subject=f"CN={rec.provider}",
                cometbft_node_id=f"node-{rec.record_id.lower()}",
                independent_verifier_id="verifier-offline-01",
                executor_id="probe-harness-01",
            )
        elif rec.record_id == "JNO-RPC-004":
            obs[rec.record_id] = ProbeObservation(
                record_id=rec.record_id,
                operation=ReadOnlyOperation.RPC_STATUS.value,
                probe_uri=rec.endpoint_uri,
                observed_at_utc=SNAPSHOT_UTC,
                tls_verified=True,
                tls_version="TLSv1.3",
                http_status=200,
                observed_chain_id="juno-1",
                latest_block_height=45189830 - 324263,
                catching_up=True,
                tls_subject="CN=Stake & Relax",
                cometbft_node_id="node-jno-rpc-004",
                independent_verifier_id="verifier-offline-01",
                executor_id="probe-harness-01",
            )
        elif rec.record_id == "JNO-GRPC-001":
            obs[rec.record_id] = ProbeObservation(
                record_id=rec.record_id,
                operation=ReadOnlyOperation.GRPC_GET_NODE_INFO.value,
                probe_uri=rec.endpoint_uri,
                observed_at_utc=SNAPSHOT_UTC,
                tls_verified=False,
                plaintext_h2c=True,
                grpc_status=0,
                observed_chain_id="juno-1",
                latest_block_height=45189830,
                catching_up=False,
                cometbft_node_id="node-jno-grpc-001",
                independent_verifier_id="verifier-offline-01",
                executor_id="probe-harness-01",
            )
        elif rec.record_id == "JNO-GRPCWEB-001":
            obs[rec.record_id] = ProbeObservation(
                record_id=rec.record_id,
                operation=ReadOnlyOperation.GRPCWEB_GET_NODE_INFO.value,
                probe_uri=rec.endpoint_uri,
                observed_at_utc=SNAPSHOT_UTC,
                tls_verified=True,
                tls_version="TLSv1.3",
                http_status=200,
                grpc_status=2,
                error_code="GRPC_STATUS_2_UNKNOWN",
                independent_verifier_id="verifier-offline-01",
                executor_id="probe-harness-01",
            )
        else:
            obs[rec.record_id] = ProbeObservation(
                record_id=rec.record_id,
                operation=_default_op_for_protocol(rec.protocol),
                probe_uri=rec.endpoint_uri,
                observed_at_utc=SNAPSHOT_UTC,
                tls_verified=False,
                http_status=502
                if rec.protocol in {EndpointProtocol.RPC, EndpointProtocol.REST}
                else None,
                error_code="ENOTFOUND_OR_5XX",
                independent_verifier_id="verifier-offline-01",
                executor_id="probe-harness-01",
            )

    # Juno testnet uni-7 (documental): 0/4 operacionais
    for rec in JUNO_TESTNET_DOCUMENTARY_RECORDS:
        obs[rec.record_id] = ProbeObservation(
            record_id=rec.record_id,
            operation=_default_op_for_protocol(rec.protocol),
            probe_uri=rec.endpoint_uri,
            observed_at_utc=SNAPSHOT_UTC,
            tls_verified=False,
            error_code="ENOTFOUND",
            independent_verifier_id="verifier-offline-01",
            executor_id="probe-harness-01",
        )

    return obs


def test_rejects_automatic_https_to_wss_conversion_jno_i03() -> None:
    """Falha fechado ao tentar converter https:// <-> wss:// ou misturar taxonomias (JNO-I03, WSS-I02)."""
    rpc_record = JUNO_MAINNET_RECORDS[0]
    wss_record = next(rec for rec in JUNO_MAINNET_RECORDS if rec.record_id == "JNO-WSS-001")

    with pytest.raises(ProtocolConversionError) as exc_info:
        validate_protocol_and_scheme(rpc_record, "wss://juno-rpc.publicnode.com:443/websocket")
    assert exc_info.value.invariant_id == "JNO-I03"

    with pytest.raises(ProtocolConversionError) as exc_info_rev:
        validate_protocol_and_scheme(wss_record, "https://juno-rpc.publicnode.com/websocket")
    assert exc_info_rev.value.invariant_id == "JNO-I03"

    # Esquemas sem TLS são rejeitados fail-closed
    with pytest.raises(ProtocolConversionError) as exc_ws:
        classify_address_taxonomy("ws://juno-rpc.publicnode.com/websocket")
    assert exc_ws.value.invariant_id == "WSS-I01"

    # Separação estrita de taxonomia: wss:// vs libp2p multiaddr vs gateway HTTP IPFS
    assert (
        classify_address_taxonomy("wss://juno-rpc.publicnode.com/websocket")
        == AddressTaxonomy.WSS_URI
    )
    assert (
        classify_address_taxonomy(
            "/dnsaddr/bootstrap.libp2p.io/tcp/443/wss/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"
        )
        == AddressTaxonomy.LIBP2P_MULTIADDR
    )
    assert (
        classify_address_taxonomy(
            "https://dweb.link/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
        )
        == AddressTaxonomy.IPFS_HTTP_GATEWAY
    )
    with pytest.raises(ProtocolConversionError) as exc_ipfs:
        validate_protocol_and_scheme(wss_record, "https://ipfs.io/ipfs/bafybeiexample")
    assert exc_ipfs.value.invariant_id == "WSS-I02"


def test_rejects_implicit_promotion_from_http200_wss_ack_grpc_ok_jno_i05_jno_i10() -> None:
    """HTTP 200 / WSS ACK / gRPC OK nunca promovem a CONFORMANCE_VERIFIED nem COMPLETED (JNO-I05, JNO-I10)."""
    rpc_record = JUNO_MAINNET_RECORDS[0]
    ack_only_obs = ProbeObservation(
        record_id=rpc_record.record_id,
        operation=ReadOnlyOperation.RPC_STATUS.value,
        probe_uri=rpc_record.endpoint_uri,
        observed_at_utc=SNAPSHOT_UTC,
        tls_verified=True,
        tls_version="TLSv1.3",
        transport_ack_only=True,
        http_status=200,
        independent_verifier_id="verifier-offline-01",
        executor_id="probe-harness-01",
    )

    with pytest.raises(ImplicitPromotionError) as exc_conformance:
        guard_no_implicit_promotion(
            ack_only_obs,
            requested_classification=ConformanceClassification.CONFORMANCE_VERIFIED,
        )
    assert exc_conformance.value.invariant_id == "JNO-I05"

    with pytest.raises(ImplicitPromotionError) as exc_effect:
        guard_no_implicit_promotion(
            ack_only_obs,
            requested_effect_state=EffectLedgerState.COMPLETED,
        )
    assert exc_effect.value.invariant_id == "JNO-I10"

    evaluation = evaluate_endpoint(rpc_record, ack_only_obs, reference_tip_height=45189830)
    assert evaluation.classification == ConformanceClassification.UNVERIFIED
    assert evaluation.classification != ConformanceClassification.CONFORMANCE_VERIFIED
    assert "JNO-I05" in evaluation.violated_invariants
    assert "JNO-I10" in evaluation.violated_invariants
    assert evaluation.effect_ledger_promotion_blocked is True

    # Mesmo com TLS e chain_id, verifier_identity == executor_identity bloqueia promoção (JNO-I07)
    self_attested_obs = ProbeObservation(
        record_id=rpc_record.record_id,
        operation=ReadOnlyOperation.RPC_STATUS.value,
        probe_uri=rpc_record.endpoint_uri,
        observed_at_utc=SNAPSHOT_UTC,
        tls_verified=True,
        tls_version="TLSv1.3",
        http_status=200,
        observed_chain_id="juno-1",
        latest_block_height=45189830,
        catching_up=False,
        tls_subject="CN=PublicNode",
        cometbft_node_id="node-001",
        independent_verifier_id="same-actor",
        executor_id="same-actor",
    )
    with pytest.raises(ImplicitPromotionError) as exc_indep:
        guard_no_implicit_promotion(
            self_attested_obs,
            requested_classification=ConformanceClassification.CONFORMANCE_VERIFIED,
        )
    assert exc_indep.value.invariant_id == "JNO-I07"
    self_eval = evaluate_endpoint(rpc_record, self_attested_obs, reference_tip_height=45189830)
    assert self_eval.classification == ConformanceClassification.UNVERIFIED


def test_rejects_external_effects_and_hardcoded_api_keys_jno_i09() -> None:
    """Bloqueia qualquer operação mutável/transação (JNO-I09) e API keys hardcoded (WSS-I09)."""
    for forbidden_op in (
        "POST /cosmos/tx/v1beta1/txs",
        "broadcast_tx_sync",
        "broadcast_tx_commit",
        "gRPC BroadcastTx",
        "DELETE /status",
    ):
        with pytest.raises(ExternalEffectForbiddenError) as exc_op:
            assert_read_only_operation(forbidden_op)
        assert exc_op.value.invariant_id == "JNO-I09"

    with pytest.raises(ApiKeyExposureError):
        assert_no_hardcoded_api_keys("https://juno-rpc.publicnode.com/?api_key=secret123")
    with pytest.raises(ApiKeyExposureError):
        assert_no_hardcoded_api_keys("https://user:pass@juno-rpc.publicnode.com")
    with pytest.raises(ApiKeyExposureError):
        assert_no_hardcoded_api_keys(
            "https://juno-rpc.publicnode.com",
            headers=(("Authorization", "Bearer tok_12345"),),
        )


def test_fail_closed_catching_up_divergent_chain_id_and_plaintext_h2c_grpc() -> None:
    """Classifica fail-closed catching_up=true (JNO-RPC-004), mocha-5 vs mocha-4 e h2c (JNO-GRPC-001)."""
    observations = _build_reference_snapshot_observations()

    # 1. catching_up=true (JNO-RPC-004 Stake & Relax atrasado 324.263 blocos)
    rpc004 = next(rec for rec in JUNO_MAINNET_RECORDS if rec.record_id == "JNO-RPC-004")
    assert rpc004.provider == "Stake & Relax"
    assert rpc004.endpoint_uri == "https://juno-rpc.stakeandrelax.net"
    eval_rpc004 = evaluate_endpoint(
        rpc004,
        observations["JNO-RPC-004"],
        reference_tip_height=45189830,
    )
    assert eval_rpc004.classification == ConformanceClassification.DEGRADED
    assert eval_rpc004.height_drift_from_tip == 324263
    assert "JNO-I06" in eval_rpc004.violated_invariants

    # 2. chain_id divergente (Celestia QuickNode mocha-5 observado vs mocha-4 esperado)
    cel001 = CELESTIA_MOCHA_WSS_RECORDS[0]
    assert cel001.provider == "QuickNode"
    assert cel001.endpoint_uri == "wss://public-endpoint.celestia-mocha.quiknode.pro/websocket"
    eval_cel001 = evaluate_endpoint(
        cel001,
        observations["CEL-WSS-001"],
        reference_tip_height=3973723,
    )
    assert eval_cel001.classification == ConformanceClassification.NON_CONFORMANT
    assert eval_cel001.observed_chain_id == "mocha-5"
    assert eval_cel001.expected_chain_id == "mocha-4"
    assert "JNO-I01" in eval_cel001.violated_invariants
    assert eval_cel001.cometbft_identity_status == IdentityObservationStatus.OBSERVED_MISMATCH

    # 3. gRPC sem TLS h2c (JNO-GRPC-001 Polkachu:12690)
    grpc001 = next(rec for rec in JUNO_MAINNET_RECORDS if rec.record_id == "JNO-GRPC-001")
    assert grpc001.provider == "Polkachu"
    assert grpc001.endpoint_uri == "grpcs://juno-grpc.polkachu.com:12690"
    eval_grpc001 = evaluate_endpoint(
        grpc001,
        observations["JNO-GRPC-001"],
        reference_tip_height=45189830,
    )
    assert eval_grpc001.classification == ConformanceClassification.NON_CONFORMANT
    assert "JNO-I02" in eval_grpc001.violated_invariants
    assert "WSS-I01" in eval_grpc001.violated_invariants
    assert eval_grpc001.tls_identity_status == IdentityObservationStatus.OBSERVED_MISMATCH

    # 4. gRPC-Web com grpc_status=2 (JNO-GRPCWEB-001 PublicNode)
    grpcweb001 = next(rec for rec in JUNO_MAINNET_RECORDS if rec.record_id == "JNO-GRPCWEB-001")
    assert grpcweb001.provider == "PublicNode"
    assert grpcweb001.endpoint_uri == "https://juno-grpc-web.publicnode.com"
    eval_grpcweb001 = evaluate_endpoint(
        grpcweb001,
        observations["JNO-GRPCWEB-001"],
        reference_tip_height=45189830,
    )
    assert eval_grpcweb001.classification == ConformanceClassification.OFFLINE
    assert "JNO-I06" in eval_grpcweb001.violated_invariants


def test_deterministic_sandbox_snapshot_fixture_reproduces_network_counts() -> None:
    """Valida execução end-to-end offline do harness sobre o catálogo completo (50 registros)."""
    clock = FakeMonotonicClock()
    limiter = OsmosisRateLimiter(clock=clock, min_spacing_ms=OSMOSIS_MIN_SPACING_MS)
    transport = FixtureProbeTransport(_build_reference_snapshot_observations())

    report = run_conformance_harness(
        CANONICAL_ENDPOINT_REGISTRY,
        transport,
        generated_at_utc=SNAPSHOT_UTC,
        rate_limiter=limiter,
    )

    assert report.authority_plane is False
    assert report.implementation_status == "NOT_AUTHORIZED"
    assert report.read_only_mode is True
    assert len(report.evaluations) == 50

    summaries = {summary.network: summary for summary in report.network_summaries}

    assert summaries["cosmos-hub"].verified_read_only_count == 3
    assert summaries["cosmos-hub"].total_records == 3

    assert summaries["celestia-mocha"].verified_read_only_count == 0
    assert summaries["celestia-mocha"].non_conformant_count == 1

    assert summaries["osmosis-mainnet"].total_records == 6
    assert summaries["osmosis-mainnet"].verified_read_only_count == 4
    assert summaries["osmosis-mainnet"].degraded_count == 2
    assert summaries["osmosis-testnet"].total_records == 4
    assert summaries["osmosis-testnet"].verified_read_only_count == 4

    assert summaries["juno-mainnet"].total_records == 32
    assert summaries["juno-mainnet"].verified_read_only_count == 16
    assert summaries["juno-mainnet"].degraded_count == 1
    assert summaries["juno-mainnet"].non_conformant_count == 1
    assert summaries["juno-mainnet"].offline_count == 14

    assert summaries["juno-testnet"].total_records == 4
    assert summaries["juno-testnet"].verified_read_only_count == 0
    assert summaries["juno-testnet"].offline_count == 4

    # Verifica que todas as 10 chamadas Osmosis respeitaram espaçamento >= 250ms
    limiter.validate_timestamps_ms(OSMOSIS_RECORDS[0], limiter.recorded_timestamps_ms["osmosis"])
    assert len(limiter.recorded_timestamps_ms["osmosis"]) == 10


def test_sha256sums_manifest_integrity_and_tamper_detection_jno_i04(tmp_path: Path) -> None:
    """Valida geração determinística do relatório JSON e integridade fail-closed de sha256sums.txt (JNO-I04)."""
    transport = FixtureProbeTransport(_build_reference_snapshot_observations())
    report_a = run_conformance_harness(
        CANONICAL_ENDPOINT_REGISTRY,
        transport,
        generated_at_utc=SNAPSHOT_UTC,
    )
    report_b = run_conformance_harness(
        tuple(reversed(CANONICAL_ENDPOINT_REGISTRY)),
        transport,
        generated_at_utc=SNAPSHOT_UTC,
    )

    assert report_a.canonical_sha256 == report_b.canonical_sha256
    assert canonical_report_json(report_a) == canonical_report_json(report_b)

    report_path, manifest_path = write_evidence_bundle(report_a, tmp_path)
    verified = verify_sha256sums_manifest(tmp_path)
    assert report_path.name in verified
    assert verified[report_path.name] == hashlib.sha256(report_path.read_bytes()).hexdigest()

    # Adulteração de 1 byte no relatório deve falhar fechado
    tampered = report_path.read_text(encoding="utf-8").replace("juno-1", "juno-2", 1)
    report_path.write_text(tampered, encoding="utf-8")
    with pytest.raises(ManifestIntegrityError) as exc_tamper:
        verify_sha256sums_manifest(tmp_path)
    assert exc_tamper.value.invariant_id == "JNO-I04"

    # Path traversal no manifesto deve falhar fechado
    manifest_path.write_text(f"{REFERENCE_EVIDENCE_SHA256}  ../escape.json\n", encoding="utf-8")
    with pytest.raises(ManifestIntegrityError) as exc_path:
        verify_sha256sums_manifest(tmp_path)
    assert exc_path.value.invariant_id == "JNO-I04"


def test_canonical_registry_32_juno_records_and_authority_plane_isolation() -> None:
    """Valida integridade dos 32 registros individuais JNO-*, invariantes e isolamento do Authority Plane."""
    assert AUTHORITY_PLANE is False
    assert IMPLEMENTATION_STATUS == "NOT_AUTHORIZED"
    assert FREEZE_STATUS == "NOT_AUTHORIZED"
    assert READ_ONLY_MODE is True

    assert len(JNO_INVARIANTS) == 10
    assert len(WSS_INVARIANTS) == 12
    assert len(JNO_BLOCKERS) == 12
    assert len(READ_ONLY_TEST_MATRIX["RPC"]) == 8
    assert len(READ_ONLY_TEST_MATRIX["WSS"]) == 9
    assert len(READ_ONLY_TEST_MATRIX["REST"]) == 8
    assert len(READ_ONLY_TEST_MATRIX["GRPC"]) == 8
    assert len(READ_ONLY_TEST_MATRIX["GRPC_WEB"]) == 6

    assert len(COSMOS_HUB_WSS_RECORDS) == 3
    assert [(rec.record_id, rec.provider, rec.endpoint_uri) for rec in COSMOS_HUB_WSS_RECORDS] == [
        ("CSH-WSS-001", "PublicNode", "wss://cosmos-rpc.publicnode.com/websocket"),
        ("CSH-WSS-002", "Cumulo", "wss://rpc.cosmos.cumulo.com.es/websocket"),
        ("CSH-WSS-003", "Lavender.Five", "wss://rpc.lavenderfive.com:443/cosmoshub/websocket"),
    ]

    assert len(CELESTIA_MOCHA_WSS_RECORDS) == 1
    assert [
        (rec.record_id, rec.provider, rec.endpoint_uri) for rec in CELESTIA_MOCHA_WSS_RECORDS
    ] == [
        (
            "CEL-WSS-001",
            "QuickNode",
            "wss://public-endpoint.celestia-mocha.quiknode.pro/websocket",
        ),
    ]

    assert len(OSMOSIS_RECORDS) == 10
    assert [
        (
            rec.record_id,
            rec.expected_chain_id,
            rec.protocol,
            rec.provider,
            rec.endpoint_uri,
            rec.role,
        )
        for rec in OSMOSIS_RECORDS
    ] == [
        (
            "OSM-GRPC-001",
            "osmosis-1",
            EndpointProtocol.GRPC,
            "OsmosisFoundation",
            "grpcs://grpc.osmosis.zone:443",
            "tip",
        ),
        (
            "OSM-RPC-001",
            "osmosis-1",
            EndpointProtocol.RPC,
            "OsmosisFoundation",
            "https://rpc.osmosis.zone:443",
            "tip",
        ),
        (
            "OSM-REST-001",
            "osmosis-1",
            EndpointProtocol.REST,
            "OsmosisFoundation",
            "https://lcd.osmosis.zone",
            "tip",
        ),
        (
            "OSM-SQS-001",
            "osmosis-1",
            EndpointProtocol.SQS,
            "OsmosisFoundation",
            "https://sqs.osmosis.zone",
            "sqs",
        ),
        (
            "OSM-RPC-ARCHIVE-001",
            "osmosis-1",
            EndpointProtocol.RPC,
            "OsmosisFoundationArchive",
            "https://rpc.archive.osmosis.zone",
            "archive",
        ),
        (
            "OSM-REST-ARCHIVE-001",
            "osmosis-1",
            EndpointProtocol.REST,
            "OsmosisFoundationArchive",
            "https://lcd.archive.osmosis.zone",
            "archive",
        ),
        (
            "OSM-TEST-GRPC-001",
            "osmo-test-5",
            EndpointProtocol.GRPC,
            "OsmosisFoundationTestnet",
            "grpcs://grpc.testnet.osmosis.zone:443",
            "tip",
        ),
        (
            "OSM-TEST-RPC-001",
            "osmo-test-5",
            EndpointProtocol.RPC,
            "OsmosisFoundationTestnet",
            "https://rpc.testnet.osmosis.zone:443",
            "tip",
        ),
        (
            "OSM-TEST-REST-001",
            "osmo-test-5",
            EndpointProtocol.REST,
            "OsmosisFoundationTestnet",
            "https://lcd.testnet.osmosis.zone",
            "tip",
        ),
        (
            "OSM-TEST-SQS-001",
            "osmo-test-5",
            EndpointProtocol.SQS,
            "OsmosisFoundationTestnet",
            "https://sqs.testnet.osmosis.zone",
            "sqs",
        ),
    ]

    assert len(JUNO_MAINNET_RECORDS) == 32
    expected_ids = (
        [f"JNO-RPC-{i:03d}" for i in range(1, 14)]
        + ["JNO-WSS-001"]
        + [f"JNO-REST-{i:03d}" for i in range(1, 12)]
        + [f"JNO-GRPC-{i:03d}" for i in range(1, 7)]
        + ["JNO-GRPCWEB-001"]
    )
    assert [rec.record_id for rec in JUNO_MAINNET_RECORDS] == expected_ids
    juno_by_id = {rec.record_id: rec for rec in JUNO_MAINNET_RECORDS}
    assert juno_by_id["JNO-RPC-001"].provider == "STAVR"
    assert juno_by_id["JNO-RPC-001"].endpoint_uri == "https://juno.rpc.m.stavr.tech"
    assert juno_by_id["JNO-RPC-013"].provider == "Juno Archive/Kintsugi"
    assert juno_by_id["JNO-RPC-013"].endpoint_uri == "https://rpc-archive.junonetwork.io:443"
    assert juno_by_id["JNO-RPC-013"].role == "archive"
    assert juno_by_id["JNO-WSS-001"].endpoint_uri == "wss://juno-rpc.publicnode.com/websocket"
    assert juno_by_id["JNO-REST-011"].provider == "Cogwheel"
    assert juno_by_id["JNO-REST-011"].endpoint_uri == "https://juno-api.cogwheel.zone"
    assert juno_by_id["JNO-GRPC-006"].provider == "Validatus"
    assert juno_by_id["JNO-GRPC-006"].endpoint_uri == "grpcs://grpc.juno.validatus.com:443"
    assert juno_by_id["JNO-GRPCWEB-001"].provider == "PublicNode"
    assert juno_by_id["JNO-GRPCWEB-001"].endpoint_uri == "https://juno-grpc-web.publicnode.com"

    assert len(JUNO_TESTNET_DOCUMENTARY_RECORDS) == 4
    assert [
        (rec.record_id, rec.protocol, rec.provider, rec.endpoint_uri)
        for rec in JUNO_TESTNET_DOCUMENTARY_RECORDS
    ] == [
        ("JNO-UNI-001", EndpointProtocol.RPC, "Juno Network", "https://rpc-uni.junonetwork.io"),
        (
            "JNO-UNI-002",
            EndpointProtocol.RPC,
            "Polkachu",
            "https://juno-testnet-rpc.polkachu.com",
        ),
        ("JNO-UNI-003", EndpointProtocol.REST, "Juno Network", "https://lcd-uni.junonetwork.io"),
        (
            "JNO-UNI-004",
            EndpointProtocol.REST,
            "Polkachu",
            "https://juno-testnet-api.polkachu.com",
        ),
    ]

    for record in CANONICAL_ENDPOINT_REGISTRY:
        assert record.tls_identity == IdentityObservationStatus.NOT_OBSERVED
        assert record.provider_identity == IdentityObservationStatus.NOT_OBSERVED
        assert record.cometbft_identity == IdentityObservationStatus.NOT_OBSERVED
        assert_no_hardcoded_api_keys(record.endpoint_uri)
        validate_protocol_and_scheme(record, record.endpoint_uri)

    assert main(["--self-check"]) == 0


def test_osmosis_rate_limiter_enforces_250ms_spacing_max_5_rps() -> None:
    """Valida rate limiter Osmosis (>= 250ms, <= 5 req/s) e rejeição de rajadas."""
    clock = FakeMonotonicClock(start_ms=0.0)
    with pytest.raises(RateLimitViolationError) as exc_init:
        OsmosisRateLimiter(clock=clock, min_spacing_ms=100)
    assert exc_init.value.invariant_id == "WSS-I10"

    limiter = OsmosisRateLimiter(clock=clock, min_spacing_ms=250)
    timestamps = [limiter.acquire(rec) for rec in OSMOSIS_RECORDS]
    assert timestamps == [0.0, 250.0, 500.0, 750.0, 1000.0, 1250.0, 1500.0, 1750.0, 2000.0, 2250.0]
    limiter.validate_timestamps_ms(OSMOSIS_RECORDS[0], timestamps)

    # Rajada com espaçamento < 250ms (ex.: 150ms -> 6.67 req/s > 5 req/s) deve falhar fechado
    with pytest.raises(RateLimitViolationError) as exc_burst:
        limiter.validate_timestamps_ms(OSMOSIS_RECORDS[0], [0.0, 150.0, 400.0])
    assert exc_burst.value.invariant_id == "WSS-I10"


def _extract_contracts_guard_patterns(workflow_text: str) -> tuple[str, ...]:
    """Extrai a tupla `patterns` do script Python em `.github/workflows/contracts-guard.yml`."""
    match = re.search(r"patterns\s*=\s*(\([^)]*\))", workflow_text, flags=re.DOTALL)
    assert match is not None, (
        "FAIL_CLOSED: tupla `patterns` não encontrada em .github/workflows/contracts-guard.yml."
    )
    parsed = ast.literal_eval(match.group(1))
    assert isinstance(parsed, tuple) and parsed, (
        "FAIL_CLOSED: `patterns` em contracts-guard.yml deve ser uma tupla não vazia."
    )
    assert all(isinstance(item, str) and item.strip() for item in parsed), (
        f"FAIL_CLOSED: entradas inválidas em `patterns`: {parsed!r}"
    )
    return parsed


def _extract_workflow_trigger_paths(workflow_text: str, trigger: str) -> tuple[str, ...]:
    """Extrai a lista `paths:` sob `on.<trigger>:` sem depender de `PyYAML`."""
    in_on = False
    in_trigger = False
    in_paths = False
    trigger_indent = -1
    paths_indent = -1
    collected: list[str] = []

    for raw_line in workflow_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if not in_on:
            if indent == 0 and stripped == "on:":
                in_on = True
            continue

        if indent == 0:
            break

        if not in_trigger:
            if stripped == f"{trigger}:":
                in_trigger = True
                trigger_indent = indent
            continue

        if indent <= trigger_indent:
            break

        if not in_paths:
            if stripped == "paths:":
                in_paths = True
                paths_indent = indent
            continue

        if indent <= paths_indent:
            break

        if stripped.startswith("- "):
            entry = stripped[2:].strip().strip("'\"")
            if entry:
                collected.append(entry)

    return tuple(collected)


def _extract_job_run_commands(workflow_text: str, job_name: str) -> tuple[str, ...]:
    """Extrai comandos `run:` ativos (não comentados) de um job específico sem depender de `PyYAML`."""
    in_jobs = False
    in_target_job = False
    job_indent = -1
    in_run_block = False
    run_block_indent = -1
    collected: list[str] = []

    for raw_line in workflow_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if in_run_block:
            if indent > run_block_indent:
                collected.append(stripped)
                continue
            in_run_block = False
            run_block_indent = -1

        if not in_jobs:
            if indent == 0 and stripped == "jobs:":
                in_jobs = True
            continue

        if indent == 0:
            break

        if not in_target_job:
            if stripped == f"{job_name}:":
                in_target_job = True
                job_indent = indent
            continue

        if indent <= job_indent:
            break

        run_line = stripped[2:].lstrip() if stripped.startswith("- ") else stripped
        if run_line.startswith("run:"):
            cmd = run_line[len("run:") :].strip().strip("'\"")
            if cmd in {"|", "|-", "|+", ">", ">-", ">+"}:
                in_run_block = True
                run_block_indent = indent + 2 if stripped.startswith("- ") else indent
            elif cmd:
                collected.append(cmd)

    return tuple(collected)


def test_contracts_guard_covers_wss_conformance_suite() -> None:
    """Falha fechado se `.github/workflows/contracts-guard.yml` deixar de selecionar a suíte WSS."""
    workflow_path = REPO_ROOT / ".github/workflows/contracts-guard.yml"
    workflow_text = workflow_path.read_text(encoding="utf-8")
    tests_dir = REPO_ROOT / "tests"

    wss_pattern = "test_*wss*.py"
    wss_trigger_glob = f"tests/{wss_pattern}"
    this_suite = f"tests/{Path(__file__).name}"

    for trigger in ("push", "pull_request"):
        trigger_paths = _extract_workflow_trigger_paths(workflow_text, trigger)
        assert wss_trigger_glob in trigger_paths, (
            f"FAIL_CLOSED: gatilho `on.{trigger}.paths` de contracts-guard.yml não inclui "
            f"`{wss_trigger_glob}`: {trigger_paths!r}"
        )

    patterns = _extract_contracts_guard_patterns(workflow_text)
    assert wss_pattern in patterns, (
        f"FAIL_CLOSED: padrão `{wss_pattern}` ausente em `patterns` de "
        f"{workflow_path.relative_to(REPO_ROOT)}: {patterns!r}"
    )

    wss_suites_on_disk = sorted(
        p.relative_to(REPO_ROOT).as_posix() for p in tests_dir.glob(wss_pattern)
    )
    assert this_suite in wss_suites_on_disk

    selected = {
        p.relative_to(REPO_ROOT).as_posix() for pat in patterns for p in tests_dir.glob(pat)
    }
    missing = sorted(set(wss_suites_on_disk) - selected)
    assert not missing, (
        "FAIL_CLOSED: suíte(s) WSS em disco não selecionada(s) por `contracts-guard.yml`: "
        f"{missing}"
    )

    # Anti-vacuidade: remover `test_*wss*.py` deve deixar esta suíte descoberta
    without_wss = tuple(pat for pat in patterns if pat != wss_pattern)
    selected_without_wss = {
        p.relative_to(REPO_ROOT).as_posix() for pat in without_wss for p in tests_dir.glob(pat)
    }
    assert this_suite not in selected_without_wss, (
        "FAIL_CLOSED: mutação negativa inválida — remover `test_*wss*.py` de "
        "contracts-guard.yml deveria deixar a suíte WSS descoberta."
    )


def test_contracts_guard_runs_juno_wss_self_check_under_python_dash_o() -> None:
    """Falha fechado se `contracts-guard.yml` não executar unicamente `python3 -O tools/juno_wss_conformance.py --self-test --json` (sem `--self-check` duplicado)."""
    workflow_path = REPO_ROOT / ".github/workflows/contracts-guard.yml"
    cli_rel_path = "tools/juno_wss_conformance.py"
    expected_cmd = f"python3 -O {cli_rel_path} --self-test --json"
    duplicate_legacy_cmd = f"python3 -O {cli_rel_path} --self-check"

    assert (REPO_ROOT / cli_rel_path).is_file(), (
        f"FAIL_CLOSED: CLI de conformidade Juno/WSS ausente em disco: {cli_rel_path}"
    )

    workflow_text = workflow_path.read_text(encoding="utf-8")
    for trigger in ("push", "pull_request"):
        trigger_paths = _extract_workflow_trigger_paths(workflow_text, trigger)
        assert cli_rel_path in trigger_paths, (
            f"FAIL_CLOSED: gatilho `on.{trigger}.paths` de contracts-guard.yml não inclui "
            f"`{cli_rel_path}`: {trigger_paths!r}"
        )

    run_commands = _extract_job_run_commands(workflow_text, "contracts-guard")
    assert run_commands, (
        "FAIL_CLOSED: nenhum comando `run:` ativo encontrado no job `contracts-guard` de "
        "contracts-guard.yml."
    )
    assert run_commands.count(expected_cmd) == 1, (
        "FAIL_CLOSED: step único obrigatório sob `python3 -O` ausente ou duplicado no job "
        f"`contracts-guard` de contracts-guard.yml: `{expected_cmd}` "
        f"(ocorrências={run_commands.count(expected_cmd)}, encontrados: {run_commands!r})"
    )
    assert duplicate_legacy_cmd not in run_commands, (
        "FAIL_CLOSED: execução duplicada proibida em contracts-guard.yml — "
        f"`{duplicate_legacy_cmd}` já está integralmente coberto por `{expected_cmd}`."
    )

    # Anti-vacuidade: comentar o step deve removê-lo dos comandos ativos do job `contracts-guard`.
    commented_out = workflow_text.replace(
        f"run: {expected_cmd}",
        f"# run: {expected_cmd}",
    )
    assert commented_out != workflow_text, (
        "FAIL_CLOSED: formato esperado "
        f"`run: {expected_cmd}` não encontrado para teste negativo anti-vacuidade."
    )
    assert expected_cmd not in _extract_job_run_commands(commented_out, "contracts-guard"), (
        "FAIL_CLOSED: mutação negativa inválida — comentar o step `python3 -O` deveria "
        "removê-lo dos comandos ativos do job `contracts-guard`."
    )

    # Validação empírica da retrocompatibilidade do alias `--self-check` sob `python3 -O` (sem rede, fail-closed).
    result = subprocess.run(
        [sys.executable, "-O", str(REPO_ROOT / cli_rel_path), "--self-check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, (
        f"FAIL_CLOSED: `{duplicate_legacy_cmd}` falhou sob `python3 -O`: "
        f"rc={result.returncode}, stdout={result.stdout!r}, stderr={result.stderr!r}"
    )
    assert "self-check aprovado" in result.stdout, (
        f"FAIL_CLOSED: saída inesperada de `{duplicate_legacy_cmd}`: {result.stdout!r}"
    )


def test_wss_layer_c_cbor_cose_adversarial_controls() -> None:
    """Teste consumidor fail-closed da Camada C (AOS-WSS-ENDPOINT-CONFORMANCE-v0.1).

    Valida:
    1. CBOR determinístico (AOS-CBOR-C14N-1) e COSE_Sign1 Ed25519 sobre os vetores canônicos
       de docs/contracts/vectors/aos-cp-vectors-v0.1.json com External AAD ARKHE-AOS-AUTH-001-v1.
    2. Casos adversariais WSS-I01..WSS-I12 e WSS-INT-I01..WSS-INT-I08: TLS ausente/downgrade,
       Origin fora da allowlist, replay de nonce (inclusive após failover), rejeição de promoção
       ACK -> COMPLETED, preservação de UNCONFIRMED sob desconexão/failover (zero estado crítico
       apenas em memória de conexão) e rejeição de authority_plane_member = true.
    """
    assert AUTHORITY_PLANE is False
    assert IMPLEMENTATION_STATUS == "NOT_AUTHORIZED"
    assert FREEZE_STATUS == "NOT_AUTHORIZED"
    assert AOS_AUTH_EXTERNAL_AAD == b"ARKHE-AOS-AUTH-001-v1"
    assert len(WSS_INT_INVARIANTS) == 8

    # 1. Vetores canônicos CBOR determinísticos (positivos e negativos)
    vectors = load_canonical_aos_cp_vectors()
    for primitive in vectors["cbor_primitives"]:
        raw = bytes.fromhex(primitive["cbor_hex"])
        decoded = decode_det_cbor(raw)
        assert encode_det_cbor(decoded) == raw

    for negative in vectors["cbor_negative_vectors"]:
        raw = bytes.fromhex(negative["cbor_hex"])
        with pytest.raises(CborDeterministicError) as exc_neg:
            decode_det_cbor(raw)
        assert exc_neg.value.error_code == negative["expected_error"]

    # 2. Vetores canônicos COSE_Sign1 Ed25519 com External AAD ARKHE-AOS-AUTH-001-v1
    cose_vectors = vectors["cose_sign1_vectors"]
    assert len(cose_vectors) == 3
    for vec in cose_vectors:
        cose_bytes = bytes.fromhex(vec["cose_sign1_cbor_hex"])
        vk_bytes = bytes.fromhex(vec["verifying_key_hex"])
        verified = verify_cose_sign1_envelope(
            cose_bytes,
            vk_bytes,
            external_aad=AOS_AUTH_EXTERNAL_AAD,
        )
        assert verified.sig_structure_sha256 == vec["sig_structure_sha256_hex"]
        assert verified.envelope_sha256 == vec["cose_sign1_sha256_hex"]
        assert verified.kid.hex() == vec["kid_hex"]

    root_vec = cose_vectors[0]
    root_cose = bytes.fromhex(root_vec["cose_sign1_cbor_hex"])
    root_vk = bytes.fromhex(root_vec["verifying_key_hex"])
    other_vk = bytes.fromhex(cose_vectors[1]["verifying_key_hex"])

    # External AAD legado revogado (AOS-AUTH-001/v1) falha fechado
    with pytest.raises(LayerCRejectionError) as exc_aad:
        verify_cose_sign1_envelope(
            root_cose,
            root_vk,
            external_aad=REVOKED_LEGACY_EXTERNAL_AAD,
        )
    assert exc_aad.value.invariant_id == "WSS-INT-I01"
    assert exc_aad.value.error_code == "ERR_AOS_EXTERNAL_AAD_MISMATCH"

    # Assinatura adulterada (1 bit invertido) e chave incorreta falham fechadas
    tampered_cose = root_cose[:-1] + bytes([root_cose[-1] ^ 0x01])
    with pytest.raises(LayerCRejectionError) as exc_sig:
        verify_cose_sign1_envelope(tampered_cose, root_vk)
    assert exc_sig.value.error_code == "ERR_AOS_ED25519_SIGNATURE_MISMATCH"

    with pytest.raises(LayerCRejectionError) as exc_vk:
        verify_cose_sign1_envelope(root_cose, other_vk)
    assert exc_vk.value.error_code == "ERR_AOS_ED25519_SIGNATURE_MISMATCH"

    # Cabeçalho desprotegido não vazio e tag CBOR externa 18 falham fechados
    decoded_root = decode_det_cbor(root_cose)
    non_empty_unprotected = encode_det_cbor(
        [decoded_root[0], {4: b"bad"}, decoded_root[2], decoded_root[3]]
    )
    with pytest.raises(LayerCRejectionError) as exc_unprot:
        verify_cose_sign1_envelope(non_empty_unprotected, root_vk)
    assert exc_unprot.value.error_code == "ERR_AOS_COSE_UNPROTECTED_NONEMPTY"

    tagged_cose = b"\xd2" + root_cose
    with pytest.raises(CborDeterministicError) as exc_tag:
        verify_cose_sign1_envelope(tagged_cose, root_vk)
    assert exc_tag.value.error_code == "ERR_AOS_TAG_FORBIDDEN"

    # 3. Verificador da Camada C com armazenamento durável externo à conexão WSS
    durable_store = DurableLayerCStateStore()
    verifier = WssLayerCVerifier(
        allowed_origins=("https://app.arkhe.internal", "https://console.arkhe.internal"),
        durable_store=durable_store,
    )
    verifier.connect("wss-conn-01")

    def _valid_request(**overrides: object) -> WssLayerCEnvelopeRequest:
        base: dict[str, object] = {
            "endpoint_uri": "wss://juno-rpc.publicnode.com/websocket",
            "origin": "https://app.arkhe.internal",
            "tls_verified": True,
            "tls_version": "TLSv1.3",
            "frame_opcode": "BINARY",
            "cose_sign1_cbor": root_cose,
            "verifying_key": root_vk,
            "nonce": "nonce-0001",
            "monotonic_deadline_ns": 2_000_000_000,
            "current_monotonic_ns": 1_000_000_000,
            "revocation_state": (2, 1),
            "external_aad": AOS_AUTH_EXTERNAL_AAD,
            "ws_security_token_kind": None,
            "authority_plane_member": False,
        }
        base.update(overrides)
        return WssLayerCEnvelopeRequest(**base)  # type: ignore[arg-type]

    # Fluxo válido da Camada C
    verdict = verifier.verify_envelope(_valid_request())
    assert verdict.accepted is True
    assert verdict.authority_plane_member is False
    assert verdict.implementation_status == "NOT_AUTHORIZED"
    assert verdict.verified_cose.envelope_sha256 == root_vec["cose_sign1_sha256_hex"]

    # 3a. TLS ausente / downgrade / ws:// (WSS-I01, WSS-I04)
    with pytest.raises(LayerCRejectionError) as exc_no_tls:
        verifier.verify_envelope(_valid_request(nonce="nonce-tls-01", tls_verified=False))
    assert exc_no_tls.value.invariant_id == "WSS-I04"
    assert exc_no_tls.value.error_code == "ERR_WSS_TLS_DOWNGRADE_OR_MISSING"

    with pytest.raises(LayerCRejectionError) as exc_downgrade:
        verifier.verify_envelope(_valid_request(nonce="nonce-tls-02", tls_version="TLSv1.2"))
    assert exc_downgrade.value.invariant_id == "WSS-I04"
    assert exc_downgrade.value.error_code == "ERR_WSS_TLS_DOWNGRADE_OR_MISSING"

    with pytest.raises(ProtocolConversionError) as exc_ws_plain:
        verifier.verify_envelope(
            _valid_request(
                nonce="nonce-tls-03",
                endpoint_uri="ws://juno-rpc.publicnode.com/websocket",
            )
        )
    assert exc_ws_plain.value.invariant_id == "WSS-I01"

    # 3b. Origin ausente ou fora da allowlist (WSS-I04)
    with pytest.raises(LayerCRejectionError) as exc_origin_missing:
        verifier.verify_envelope(_valid_request(nonce="nonce-orig-01", origin=None))
    assert exc_origin_missing.value.error_code == "ERR_WSS_ORIGIN_FORBIDDEN"

    with pytest.raises(LayerCRejectionError) as exc_origin_evil:
        verifier.verify_envelope(
            _valid_request(nonce="nonce-orig-02", origin="https://evil.example.net")
        )
    assert exc_origin_evil.value.error_code == "ERR_WSS_ORIGIN_FORBIDDEN"

    # 3c. Conexão segura sem capability, frame TEXT, overflow e SAML/UsernameToken (WSS-I01, WSS-I10, WSS-INT-I01/I02)
    with pytest.raises(LayerCRejectionError) as exc_no_cap:
        verifier.verify_envelope(_valid_request(nonce="nonce-cap-01", cose_sign1_cbor=None))
    assert exc_no_cap.value.invariant_id == "WSS-I01"
    assert exc_no_cap.value.error_code == "ERR_WSS_MISSING_CAPABILITY_ENVELOPE"

    with pytest.raises(LayerCRejectionError) as exc_text:
        verifier.verify_envelope(_valid_request(nonce="nonce-cap-02", frame_opcode="TEXT"))
    assert exc_text.value.error_code == "ERR_WSS_NON_BINARY_FRAME"

    with pytest.raises(LayerCRejectionError) as exc_size:
        verifier.verify_envelope(_valid_request(nonce="nonce-cap-03", max_frame_bytes=64))
    assert exc_size.value.invariant_id == "WSS-I10"
    assert exc_size.value.error_code == "ERR_WSS_FRAME_SIZE_EXCEEDED"

    with pytest.raises(LayerCRejectionError) as exc_saml:
        verifier.verify_envelope(
            _valid_request(nonce="nonce-cap-04", ws_security_token_kind="SAML")
        )
    assert exc_saml.value.invariant_id == "WSS-INT-I02"
    assert exc_saml.value.error_code == "ERR_WSS_WS_SECURITY_SUBSTITUTION_FORBIDDEN"

    # 3d. Replay de nonce, deadline expirado e regressão de RevocationState (WSS-INT-I03)
    with pytest.raises(LayerCRejectionError) as exc_replay:
        verifier.verify_envelope(_valid_request(nonce="nonce-0001"))
    assert exc_replay.value.invariant_id == "WSS-INT-I03"
    assert exc_replay.value.error_code == "ERR_WSS_NONCE_REPLAY"

    with pytest.raises(LayerCRejectionError) as exc_deadline:
        verifier.verify_envelope(
            _valid_request(
                nonce="nonce-exp-01",
                monotonic_deadline_ns=1_000_000_000,
                current_monotonic_ns=1_000_000_000,
            )
        )
    assert exc_deadline.value.error_code == "ERR_WSS_DEADLINE_EXPIRED"

    with pytest.raises(LayerCRejectionError) as exc_rev:
        verifier.verify_envelope(_valid_request(nonce="nonce-rev-01", revocation_state=(2, 0)))
    assert exc_rev.value.error_code == "ERR_WSS_REVOCATION_REGRESSION"

    # 3e. Rejeição de authority_plane_member = true no envelope (WSS-I06)
    with pytest.raises(LayerCRejectionError) as exc_auth_plane:
        verifier.verify_envelope(_valid_request(nonce="nonce-ap-01", authority_plane_member=True))
    assert exc_auth_plane.value.invariant_id == "WSS-I06"
    assert exc_auth_plane.value.error_code == "ERR_WSS_AUTHORITY_PLANE_VIOLATION"

    # 4. Rejeição de promoção ACK -> COMPLETED (WSS-I05, WSS-INT-I04)
    for ack_event in (
        WssTransportEvent.WSS_ACK,
        WssTransportEvent.HTTP_200,
        WssTransportEvent.GRPC_OK,
    ):
        with pytest.raises(LayerCRejectionError) as exc_ack:
            evaluate_wss_effect_transition(
                EffectLedgerState.ACKNOWLEDGED,
                ack_event,
                EffectLedgerState.COMPLETED,
            )
        assert exc_ack.value.invariant_id == "WSS-INT-I04"
        assert exc_ack.value.error_code == "ERR_WSS_ACK_TO_COMPLETED_FORBIDDEN"

    assert (
        evaluate_wss_effect_transition(
            EffectLedgerState.OUTCOME_PENDING,
            WssTransportEvent.WSS_ACK,
            EffectLedgerState.ACKNOWLEDGED,
        )
        == EffectLedgerState.ACKNOWLEDGED
    )
    assert (
        evaluate_wss_effect_transition(
            EffectLedgerState.UNCONFIRMED,
            WssTransportEvent.EXTERNAL_PROOF_C1_C11,
            EffectLedgerState.COMPLETED,
            c1_c11_proven=True,
        )
        == EffectLedgerState.COMPLETED
    )

    # 5. Preservação de UNCONFIRMED sob desconexão/timeout/failover e zero estado só em memória de conexão
    effect_id = "eff-wss-0001"
    durable_store.record_effect_state(effect_id, EffectLedgerState.ACKNOWLEDGED)

    for drop_event in (
        WssTransportEvent.WSS_DISCONNECT,
        WssTransportEvent.TLS_RESET,
        WssTransportEvent.TIMEOUT,
        WssTransportEvent.FAILOVER,
    ):
        for forbidden_target in (EffectLedgerState.COMPLETED, EffectLedgerState.FAILED):
            with pytest.raises(LayerCRejectionError) as exc_drop:
                evaluate_wss_effect_transition(
                    EffectLedgerState.UNCONFIRMED,
                    drop_event,
                    forbidden_target,
                )
            assert exc_drop.value.invariant_id == "WSS-INT-I05"
            assert exc_drop.value.error_code == "ERR_WSS_UNCONFIRMED_NOT_PRESERVED"

    # Failover sem reenvio cego em efeito NON_IDEMPOTENT (WSS-INT-I06)
    with pytest.raises(LayerCRejectionError) as exc_retry:
        verifier.disconnect_and_failover(
            effect_id,
            event=WssTransportEvent.FAILOVER,
            next_connection_id="wss-conn-02",
            idempotency_class="NON_IDEMPOTENT",
            auto_retry=True,
        )
    assert exc_retry.value.invariant_id == "WSS-INT-I06"
    assert exc_retry.value.error_code == "ERR_WSS_BLIND_RETRY_FORBIDDEN"

    # Desconexão + failover preserva UNCONFIRMED no ledger durável e bloqueia replay de nonce na nova conexão
    preserved = verifier.disconnect_and_failover(
        effect_id,
        event=WssTransportEvent.FAILOVER,
        next_connection_id="wss-conn-02",
        idempotency_class="NON_IDEMPOTENT",
        auto_retry=False,
    )
    assert preserved == EffectLedgerState.UNCONFIRMED
    assert durable_store.get_effect_state(effect_id) == EffectLedgerState.UNCONFIRMED
    assert verifier.active_connection_id == "wss-conn-02"

    with pytest.raises(LayerCRejectionError) as exc_replay_after_failover:
        verifier.verify_envelope(_valid_request(nonce="nonce-0001"))
    assert exc_replay_after_failover.value.error_code == "ERR_WSS_NONCE_REPLAY"

    # Zero estado crítico somente em memória de conexão
    validate_no_connection_only_critical_state(durable_store, [effect_id], ["nonce-0001"])
    with pytest.raises(LayerCRejectionError) as exc_volatile_eff:
        validate_no_connection_only_critical_state(durable_store, ["eff-only-in-socket-ram"])
    assert exc_volatile_eff.value.error_code == "ERR_WSS_VOLATILE_CONNECTION_STATE"

    with pytest.raises(LayerCRejectionError) as exc_volatile_nonce:
        validate_no_connection_only_critical_state(
            durable_store,
            [effect_id],
            ["nonce-only-in-socket-ram"],
        )
    assert exc_volatile_nonce.value.error_code == "ERR_WSS_VOLATILE_NONCE_STATE"

    # 6. Validação do registro AOS-WSS-ENDPOINT-REGISTRY-v0.1.json e rejeição de authority_plane_member = true
    registry_path = REPO_ROOT / CANONICAL_WSS_REGISTRY_REL_PATH
    registry_doc = json.loads(registry_path.read_text(encoding="utf-8"))
    validate_wss_registry_document(registry_doc)

    bad_boundary = copy.deepcopy(registry_doc)
    bad_boundary["authority_boundary"]["authority_plane_member"] = True
    with pytest.raises(LayerCRejectionError) as exc_reg_boundary:
        validate_wss_registry_document(bad_boundary)
    assert exc_reg_boundary.value.invariant_id == "WSS-I06"
    assert exc_reg_boundary.value.error_code == "ERR_WSS_AUTHORITY_PLANE_VIOLATION"

    bad_entry = copy.deepcopy(registry_doc)
    bad_entry["endpoints"][0]["authority_plane_member"] = True
    with pytest.raises(LayerCRejectionError) as exc_reg_entry:
        validate_wss_registry_document(bad_entry)
    assert exc_reg_entry.value.invariant_id == "WSS-I06"
    assert exc_reg_entry.value.error_code == "ERR_WSS_AUTHORITY_PLANE_VIOLATION"

    # 7. Homologação em 3 camadas obrigatórias A + B + C (WSS-I08)
    with pytest.raises(LayerCRejectionError) as exc_partial:
        guard_three_layer_conformance_promotion(
            layer_a_transport_pass=True,
            layer_b_protocol_pass=True,
            layer_c_arkhe_contracts_pass=False,
            requested_classification=ConformanceClassification.CONFORMANCE_VERIFIED,
        )
    assert exc_partial.value.invariant_id == "WSS-I08"
    assert exc_partial.value.error_code == "ERR_WSS_PARTIAL_LAYER_PROMOTION"

    guard_three_layer_conformance_promotion(
        layer_a_transport_pass=True,
        layer_b_protocol_pass=True,
        layer_c_arkhe_contracts_pass=True,
        requested_classification=ConformanceClassification.CONFORMANCE_VERIFIED,
    )


def test_wss_i03_rejects_automatic_https_to_wss_conversion() -> None:
    """WSS-I03: rejeita fail-closed qualquer conversão automática https:// -> wss:// (e vice-versa)."""
    rpc_record = next(rec for rec in JUNO_MAINNET_RECORDS if rec.record_id == "JNO-RPC-005")
    wss_record = next(rec for rec in JUNO_MAINNET_RECORDS if rec.record_id == "JNO-WSS-001")

    # 1. Conversão automática https:// -> wss:// e wss:// -> https:// falha fechado no validador de esquema
    with pytest.raises(ProtocolConversionError) as exc_https_to_wss:
        validate_protocol_and_scheme(rpc_record, "wss://juno-rpc.publicnode.com:443/websocket")
    assert exc_https_to_wss.value.invariant_id == "JNO-I03"

    with pytest.raises(ProtocolConversionError) as exc_wss_to_https:
        validate_protocol_and_scheme(wss_record, "https://juno-rpc.publicnode.com/websocket")
    assert exc_wss_to_https.value.invariant_id == "JNO-I03"

    # 2. Registro que habilite conversão automática https:// -> wss:// ou injete https:// em wss_uri falha fechado
    registry_path = REPO_ROOT / CANONICAL_WSS_REGISTRY_REL_PATH
    registry_doc = json.loads(registry_path.read_text(encoding="utf-8"))

    bad_boundary_conv = copy.deepcopy(registry_doc)
    bad_boundary_conv["authority_boundary"]["invariants"][
        "auto_https_to_wss_conversion_allowed"
    ] = True
    with pytest.raises(LayerCRejectionError) as exc_boundary_conv:
        validate_wss_registry_document(bad_boundary_conv)
    assert exc_boundary_conv.value.invariant_id == "WSS-I03"
    assert exc_boundary_conv.value.error_code == "ERR_WSS_AUTO_CONVERSION_FORBIDDEN"

    bad_entry_conv = copy.deepcopy(registry_doc)
    bad_entry_conv["endpoints"][0]["auto_https_to_wss_conversion"] = True
    with pytest.raises(LayerCRejectionError) as exc_entry_conv:
        validate_wss_registry_document(bad_entry_conv)
    assert exc_entry_conv.value.error_code == "ERR_WSS_AUTO_CONVERSION_FORBIDDEN"

    bad_https_in_wss_slot = copy.deepcopy(registry_doc)
    bad_https_in_wss_slot["endpoints"][0]["address_class"] = "wss_uri"
    bad_https_in_wss_slot["endpoints"][0]["address"] = "https://juno-rpc.publicnode.com/websocket"
    with pytest.raises(LayerCRejectionError) as exc_slot_conv:
        validate_wss_registry_document(bad_https_in_wss_slot)
    assert exc_slot_conv.value.invariant_id == "WSS-I03"
    assert exc_slot_conv.value.error_code == "ERR_WSS_TAXONOMY_MISMATCH"

    # 3. Camada C rejeita URI https:// onde se exige wss:// explícita
    vectors = load_canonical_aos_cp_vectors()
    root_vec = vectors["cose_sign1_vectors"][0]
    verifier = WssLayerCVerifier(allowed_origins=("https://app.arkhe.internal",))
    with pytest.raises(LayerCRejectionError) as exc_layer_c_https:
        verifier.verify_envelope(
            WssLayerCEnvelopeRequest(
                endpoint_uri="https://juno-rpc.publicnode.com/websocket",
                origin="https://app.arkhe.internal",
                tls_verified=True,
                tls_version="TLSv1.3",
                frame_opcode="BINARY",
                cose_sign1_cbor=bytes.fromhex(root_vec["cose_sign1_cbor_hex"]),
                verifying_key=bytes.fromhex(root_vec["verifying_key_hex"]),
                nonce="nonce-wss-i03-01",
                monotonic_deadline_ns=2_000_000_000,
                current_monotonic_ns=1_000_000_000,
                revocation_state=(1, 1),
                external_aad=AOS_AUTH_EXTERNAL_AAD,
            )
        )
    assert exc_layer_c_https.value.error_code == "ERR_WSS_NON_WSS_URI"


def test_wss_i07_rejects_authority_plane_membership_and_promoted_initial_identities() -> None:
    """WSS-I07: rejeita registro com authority_plane_member != false ou identidade inicial promovida de NOT_OBSERVED."""
    registry_path = REPO_ROOT / CANONICAL_WSS_REGISTRY_REL_PATH
    registry_doc = json.loads(registry_path.read_text(encoding="utf-8"))
    validate_wss_registry_document(registry_doc)

    # 1. authority_plane_member != false no boundary ou em qualquer entrada falha fechado
    for invalid_flag in (True, None, "false"):
        bad_boundary = copy.deepcopy(registry_doc)
        bad_boundary["authority_boundary"]["authority_plane_member"] = invalid_flag
        with pytest.raises(LayerCRejectionError) as exc_boundary:
            validate_wss_registry_document(bad_boundary)
        assert exc_boundary.value.error_code == "ERR_WSS_AUTHORITY_PLANE_VIOLATION"

        bad_entry = copy.deepcopy(registry_doc)
        bad_entry["endpoints"][0]["authority_plane_member"] = invalid_flag
        with pytest.raises(LayerCRejectionError) as exc_entry:
            validate_wss_registry_document(bad_entry)
        assert exc_entry.value.error_code == "ERR_WSS_AUTHORITY_PLANE_VIOLATION"

    # 2. epistemic_gates.default_identity_state promovido de NOT_OBSERVED falha fechado
    bad_default_id = copy.deepcopy(registry_doc)
    bad_default_id["epistemic_gates"]["default_identity_state"] = "OBSERVED_UNVERIFIED"
    with pytest.raises(LayerCRejectionError) as exc_default_id:
        validate_wss_registry_document(bad_default_id)
    assert exc_default_id.value.invariant_id == "WSS-I07"
    assert exc_default_id.value.error_code == "ERR_WSS_INITIAL_IDENTITY_PROMOTED"

    # 3. Qualquer identidade inicial promovida de NOT_OBSERVED (ou bloco ausente) falha fechado
    for id_field in (
        "tls_certificate_identity",
        "provider_identity",
        "protocol_peer_identity",
    ):
        for promoted_state in ("OBSERVED_UNVERIFIED", "VERIFIED_IN_SCOPE", "OBSERVED_MATCH"):
            bad_identity = copy.deepcopy(registry_doc)
            bad_identity["endpoints"][0]["identities"][id_field] = promoted_state
            with pytest.raises(LayerCRejectionError) as exc_id:
                validate_wss_registry_document(bad_identity)
            assert exc_id.value.invariant_id == "WSS-I07"
            assert exc_id.value.error_code == "ERR_WSS_INITIAL_IDENTITY_PROMOTED"

    missing_identities = copy.deepcopy(registry_doc)
    missing_identities["endpoints"][0]["identities"] = None
    with pytest.raises(LayerCRejectionError) as exc_missing_id:
        validate_wss_registry_document(missing_identities)
    assert exc_missing_id.value.invariant_id == "WSS-I07"
    assert exc_missing_id.value.error_code == "ERR_WSS_INITIAL_IDENTITY_INVALID"

    # 4. Estado inicial acima do teto epistêmico (ex.: CONFORMANCE_VERIFIED) falha fechado
    bad_ceiling = copy.deepcopy(registry_doc)
    bad_ceiling["endpoints"][0]["discovery_state"] = "CONFORMANCE_VERIFIED"
    with pytest.raises(LayerCRejectionError) as exc_ceiling:
        validate_wss_registry_document(bad_ceiling)
    assert exc_ceiling.value.invariant_id == "WSS-I07"
    assert exc_ceiling.value.error_code == "ERR_WSS_INITIAL_STATE_CEILING_EXCEEDED"


def test_wss_i11_rejects_cross_provider_chain_id_and_height_divergence() -> None:
    """WSS-I11: rejeita divergência de chain_id e divergência de altura de bloco cross-provider."""
    wss_juno = next(rec for rec in JUNO_MAINNET_RECORDS if rec.record_id == "JNO-WSS-001")

    # 1. Divergência explícita de chain_id em endpoint WSS -> NON_CONFORMANT com WSS-I11
    divergent_chain_obs = ProbeObservation(
        record_id=wss_juno.record_id,
        operation=ReadOnlyOperation.WSS_SUBSCRIBE_NEW_BLOCK.value,
        probe_uri=wss_juno.endpoint_uri,
        observed_at_utc=SNAPSHOT_UTC,
        tls_verified=True,
        tls_version="TLSv1.3",
        http_status=101,
        observed_chain_id="juno-2",
        latest_block_height=45189830,
        catching_up=False,
        wss_newblock_height=45189830,
        wss_unsubscribed_cleanly=True,
        tls_subject="CN=PublicNode",
        cometbft_node_id="node-jno-wss-001",
        independent_verifier_id="verifier-offline-01",
        executor_id="probe-harness-01",
    )
    eval_chain_div = evaluate_endpoint(wss_juno, divergent_chain_obs, reference_tip_height=45189830)
    assert eval_chain_div.classification == ConformanceClassification.NON_CONFORMANT
    assert "WSS-I11" in eval_chain_div.violated_invariants
    assert eval_chain_div.cometbft_identity_status == IdentityObservationStatus.OBSERVED_MISMATCH

    # 2. Ausência de chain_id em endpoint WSS -> NON_CONFORMANT com WSS-I11
    missing_chain_obs = ProbeObservation(
        record_id=wss_juno.record_id,
        operation=ReadOnlyOperation.WSS_SUBSCRIBE_NEW_BLOCK.value,
        probe_uri=wss_juno.endpoint_uri,
        observed_at_utc=SNAPSHOT_UTC,
        tls_verified=True,
        tls_version="TLSv1.3",
        http_status=101,
        observed_chain_id=None,
        latest_block_height=45189830,
        catching_up=False,
        wss_newblock_height=45189830,
        wss_unsubscribed_cleanly=True,
        tls_subject="CN=PublicNode",
        cometbft_node_id="node-jno-wss-001",
        independent_verifier_id="verifier-offline-01",
        executor_id="probe-harness-01",
    )
    eval_chain_missing = evaluate_endpoint(
        wss_juno, missing_chain_obs, reference_tip_height=45189830
    )
    assert eval_chain_missing.classification == ConformanceClassification.NON_CONFORMANT
    assert "WSS-I11" in eval_chain_missing.violated_invariants

    # 3. Divergência de altura cross-provider entre 3 provedores Cosmos Hub WSS no harness
    cross_provider_obs: dict[str, ProbeObservation] = {}
    for rec in COSMOS_HUB_WSS_RECORDS:
        height = 34557400 if rec.record_id == "CSH-WSS-003" else 34557550
        cross_provider_obs[rec.record_id] = ProbeObservation(
            record_id=rec.record_id,
            operation=ReadOnlyOperation.WSS_SUBSCRIBE_NEW_BLOCK.value,
            probe_uri=rec.endpoint_uri,
            observed_at_utc=SNAPSHOT_UTC,
            tls_verified=True,
            tls_version="TLSv1.3",
            http_status=101,
            observed_chain_id="cosmoshub-4",
            latest_block_height=height,
            catching_up=False,
            wss_newblock_height=height,
            wss_unsubscribed_cleanly=True,
            tls_subject=f"CN={rec.provider}",
            cometbft_node_id=f"node-{rec.record_id.lower()}",
            independent_verifier_id="verifier-offline-01",
            executor_id="probe-harness-01",
        )

    report = run_conformance_harness(
        COSMOS_HUB_WSS_RECORDS,
        FixtureProbeTransport(cross_provider_obs),
        generated_at_utc=SNAPSHOT_UTC,
    )
    evals_by_id = {ev.record_id: ev for ev in report.evaluations}
    assert (
        evals_by_id["CSH-WSS-001"].classification == ConformanceClassification.CONFORMANCE_VERIFIED
    )
    assert (
        evals_by_id["CSH-WSS-002"].classification == ConformanceClassification.CONFORMANCE_VERIFIED
    )
    assert evals_by_id["CSH-WSS-003"].classification == ConformanceClassification.NON_CONFORMANT
    assert evals_by_id["CSH-WSS-003"].height_drift_from_tip == 150
    assert "WSS-I11" in evals_by_id["CSH-WSS-003"].violated_invariants
    assert report.network_summaries[0].verified_read_only_count == 2
    assert report.network_summaries[0].non_conformant_count == 1

    # 4. Endpoint archive com desvio cross-provider acima do limite -> DEGRADED com WSS-I11
    archive_rec = next(rec for rec in JUNO_MAINNET_RECORDS if rec.record_id == "JNO-RPC-013")
    archive_lag_obs = ProbeObservation(
        record_id=archive_rec.record_id,
        operation=ReadOnlyOperation.RPC_STATUS.value,
        probe_uri=archive_rec.endpoint_uri,
        observed_at_utc=SNAPSHOT_UTC,
        tls_verified=True,
        tls_version="TLSv1.3",
        http_status=200,
        observed_chain_id="juno-1",
        latest_block_height=45189000,
        catching_up=False,
        tls_subject="CN=Juno Archive/Kintsugi",
        cometbft_node_id="node-jno-rpc-013",
        independent_verifier_id="verifier-offline-01",
        executor_id="probe-harness-01",
    )
    eval_archive = evaluate_endpoint(archive_rec, archive_lag_obs, reference_tip_height=45189830)
    assert eval_archive.classification == ConformanceClassification.DEGRADED
    assert eval_archive.height_drift_from_tip == 830
    assert "WSS-I11" in eval_archive.violated_invariants


def test_wss_endpoint_conformance_contract_doc_present_and_complete() -> None:
    """Falha fechado se docs/contracts/AOS-WSS-ENDPOINT-CONFORMANCE-v0.1.md for removido ou mutilado."""
    contract_path = REPO_ROOT / CANONICAL_WSS_CONFORMANCE_DOC_REL_PATH
    assert contract_path.is_file(), (
        f"FAIL_CLOSED: contrato normativo obrigatório ausente em {CANONICAL_WSS_CONFORMANCE_DOC_REL_PATH}."
    )
    content = contract_path.read_text(encoding="utf-8")

    # Travas epistêmicas, referência ao registro e trava arquitetural obrigatória
    required_clauses = (
        "AOS-WSS-ENDPOINT-CONFORMANCE-v0.1",
        "AOS-WSS-ENDPOINT-REGISTRY-v0.1.json",
        "ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md",
        "IMPLEMENTATION = NOT_AUTHORIZED",
        "FREEZE = NOT_AUTHORIZED",
        "Authority Plane",
        "Conexão segura ≠ autorização",
        "Entrega confiável ≠ execução comprovada",
        "Reconexão ≠ recuperação comprovada",
        # Camada A: Transporte
        "layer_a_transport",
        "TLS",
        "handshake",
        "Peer ID",
        # Camada B: Protocolo (7 famílias)
        "layer_b_protocol",
        "libp2p",
        "Nostr",
        "EVM",
        "Solana",
        "Substrate",
        "Filecoin",
        "Cosmos",
        # Camada C: Contratos Arkhe
        "layer_c_arkhe_contracts",
        "CBOR",
        "COSE_Sign1",
        "replay",
        "ACK != COMPLETED",
        "UNCONFIRMED",
        "AOS-CBOR-C14N-1",
        "ARKHE-AOS-AUTH-001-v1",
        # Vínculo normativo PQC (corte 2028-01-01)
        "pqc_transition_policy",
        "AOS-PQC-TRANSITION-POLICY-v0.1",
        "2028-01-01",
        "ML-DSA-65",
        "ED25519_SIGN_DISALLOWED_POST_2028",
        "NEG-PQC-ED25519-POST-2028",
    )
    for clause in required_clauses:
        assert clause in content, (
            f"FAIL_CLOSED: cláusula normativa obrigatória ausente em "
            f"{CANONICAL_WSS_CONFORMANCE_DOC_REL_PATH}: {clause!r}"
        )

    # Cobertura 12/12 de WSS-I01..WSS-I12 no documento normativo
    for idx in range(1, 13):
        inv = f"WSS-I{idx:02d}"
        assert inv in content, (
            f"FAIL_CLOSED: invariante {inv} ausente em {CANONICAL_WSS_CONFORMANCE_DOC_REL_PATH}."
        )


def test_rejects_address_taxonomy_mixing_wss_i03() -> None:
    """Rejeita mistura de taxonomia entre wss_uri, libp2p_multiaddr e ipfs_http_gateway (WSS-I03)."""
    registry_path = REPO_ROOT / CANONICAL_WSS_REGISTRY_REL_PATH
    registry_doc = json.loads(registry_path.read_text(encoding="utf-8"))

    # 1. Multiaddress libp2p ou gateway HTTP IPFS inseridos em slot wss_uri falham fechados
    for forbidden_address in (
        "/dnsaddr/bootstrap.libp2p.io/tcp/443/wss/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
        "https://delegated-ipfs.dev",
        "https://ipfs.io/ipfs/bafybeiexample",
    ):
        mixed_wss = copy.deepcopy(registry_doc)
        mixed_wss["endpoints"][0]["address_class"] = "wss_uri"
        mixed_wss["endpoints"][0]["address"] = forbidden_address
        with pytest.raises(LayerCRejectionError) as exc_wss:
            validate_wss_registry_document(mixed_wss)
        assert exc_wss.value.invariant_id == "WSS-I03"
        assert exc_wss.value.error_code == "ERR_WSS_TAXONOMY_MISMATCH"

    # 2. URI wss:// inserida em slots libp2p_multiaddr ou ipfs_http_gateway falha fechada
    for mismatched_class in ("libp2p_multiaddr", "ipfs_http_gateway", "unknown_class"):
        mixed_slot = copy.deepcopy(registry_doc)
        mixed_slot["endpoints"][0]["address_class"] = mismatched_class
        mixed_slot["endpoints"][0]["address"] = "wss://juno-rpc.publicnode.com/websocket"
        with pytest.raises(LayerCRejectionError) as exc_slot:
            validate_wss_registry_document(mixed_slot)
        assert exc_slot.value.invariant_id == "WSS-I03"
        assert exc_slot.value.error_code == "ERR_WSS_TAXONOMY_MISMATCH"


def test_rejects_initial_epistemic_ceiling_violation_and_empty_registry_wss_i07() -> None:
    """Rejeita registro vazio ou discovery_state acima do teto epistêmico inicial (WSS-I07)."""
    registry_path = REPO_ROOT / CANONICAL_WSS_REGISTRY_REL_PATH
    registry_doc = json.loads(registry_path.read_text(encoding="utf-8"))

    # 1. Registro vazio ou inválido falha fechado
    for invalid_endpoints in ([], None):
        empty_registry = copy.deepcopy(registry_doc)
        empty_registry["endpoints"] = invalid_endpoints
        with pytest.raises(LayerCRejectionError) as exc_empty:
            validate_wss_registry_document(empty_registry)
        assert exc_empty.value.invariant_id == "WSS-I07"
        assert exc_empty.value.error_code == "ERR_WSS_REGISTRY_EMPTY"

    # 2. Entradas iniciais acima do teto epistêmico falham fechadas
    for forbidden_state in (
        "TRANSPORT_VERIFIED",
        "PROTOCOL_VERIFIED",
        "CHAIN_ID_VERIFIED",
        "CONFORMANCE_VERIFIED",
        "VERIFIED",
        "AUTHORIZED",
        "TRUSTED",
        "PRODUCTION_APPROVED",
    ):
        elevated_registry = copy.deepcopy(registry_doc)
        elevated_registry["endpoints"][0]["discovery_state"] = forbidden_state
        with pytest.raises(LayerCRejectionError) as exc_ceiling:
            validate_wss_registry_document(elevated_registry)
        assert exc_ceiling.value.invariant_id == "WSS-I07"
        assert exc_ceiling.value.error_code == "ERR_WSS_INITIAL_STATE_CEILING_EXCEEDED"


def test_rejects_chain_id_drift_and_mutating_probes_wss_i11() -> None:
    """Rejeita chain_id ausente/divergente, desvio cross-provider de altura e sondas mutáveis (WSS-I11)."""
    wss_record = next(rec for rec in JUNO_MAINNET_RECORDS if rec.record_id == "JNO-WSS-001")
    archive_record = next(rec for rec in OSMOSIS_RECORDS if rec.record_id == "OSM-RPC-ARCHIVE-001")

    # 1. chain_id ausente em sonda WSS -> NON_CONFORMANT com WSS-I11
    missing_chain_obs = ProbeObservation(
        record_id=wss_record.record_id,
        operation=ReadOnlyOperation.WSS_SUBSCRIBE_NEW_BLOCK.value,
        probe_uri=wss_record.endpoint_uri,
        observed_at_utc=SNAPSHOT_UTC,
        tls_verified=True,
        tls_version="TLSv1.3",
        http_status=101,
        observed_chain_id=None,
        latest_block_height=45189830,
        catching_up=False,
        wss_newblock_height=45189830,
        wss_unsubscribed_cleanly=True,
        tls_subject="CN=PublicNode",
        cometbft_node_id="node-jno-wss-001",
        independent_verifier_id="verifier-offline-01",
        executor_id="probe-harness-01",
    )
    eval_missing_chain = evaluate_endpoint(
        wss_record,
        missing_chain_obs,
        reference_tip_height=45189830,
    )
    assert eval_missing_chain.classification == ConformanceClassification.NON_CONFORMANT
    assert "WSS-I11" in eval_missing_chain.violated_invariants
    assert "JNO-B01" in eval_missing_chain.blocking_ids
    assert eval_missing_chain.effect_ledger_promotion_blocked is True

    # 2. chain_id divergente em sonda WSS -> NON_CONFORMANT com WSS-I11
    divergent_chain_obs = ProbeObservation(
        record_id=wss_record.record_id,
        operation=ReadOnlyOperation.WSS_SUBSCRIBE_NEW_BLOCK.value,
        probe_uri=wss_record.endpoint_uri,
        observed_at_utc=SNAPSHOT_UTC,
        tls_verified=True,
        tls_version="TLSv1.3",
        http_status=101,
        observed_chain_id="juno-2",
        latest_block_height=45189830,
        catching_up=False,
        wss_newblock_height=45189830,
        wss_unsubscribed_cleanly=True,
        tls_subject="CN=PublicNode",
        cometbft_node_id="node-jno-wss-001",
        independent_verifier_id="verifier-offline-01",
        executor_id="probe-harness-01",
    )
    eval_divergent_chain = evaluate_endpoint(
        wss_record,
        divergent_chain_obs,
        reference_tip_height=45189830,
    )
    assert eval_divergent_chain.classification == ConformanceClassification.NON_CONFORMANT
    assert "WSS-I11" in eval_divergent_chain.violated_invariants
    assert "JNO-B01" in eval_divergent_chain.blocking_ids
    assert (
        eval_divergent_chain.cometbft_identity_status == IdentityObservationStatus.OBSERVED_MISMATCH
    )
    assert eval_divergent_chain.effect_ledger_promotion_blocked is True

    # 3. Desvio de altura cross-provider acima do limite em nó tip -> NON_CONFORMANT com WSS-I11
    drifted_tip_obs = ProbeObservation(
        record_id=wss_record.record_id,
        operation=ReadOnlyOperation.WSS_SUBSCRIBE_NEW_BLOCK.value,
        probe_uri=wss_record.endpoint_uri,
        observed_at_utc=SNAPSHOT_UTC,
        tls_verified=True,
        tls_version="TLSv1.3",
        http_status=101,
        observed_chain_id="juno-1",
        latest_block_height=45189700,
        catching_up=False,
        wss_newblock_height=45189700,
        wss_unsubscribed_cleanly=True,
        tls_subject="CN=PublicNode",
        cometbft_node_id="node-jno-wss-001",
        independent_verifier_id="verifier-offline-01",
        executor_id="probe-harness-01",
    )
    eval_drifted_tip = evaluate_endpoint(
        wss_record,
        drifted_tip_obs,
        reference_tip_height=45189830,
    )
    assert eval_drifted_tip.classification == ConformanceClassification.NON_CONFORMANT
    assert eval_drifted_tip.height_drift_from_tip == 130
    assert "WSS-I11" in eval_drifted_tip.violated_invariants
    assert "JNO-B08" in eval_drifted_tip.blocking_ids
    assert eval_drifted_tip.effect_ledger_promotion_blocked is True

    # 4. Desvio de altura cross-provider acima do limite em nó archive -> DEGRADED com WSS-I11
    drifted_archive_obs = ProbeObservation(
        record_id=archive_record.record_id,
        operation=ReadOnlyOperation.RPC_STATUS.value,
        probe_uri=archive_record.endpoint_uri,
        observed_at_utc=SNAPSHOT_UTC,
        tls_verified=True,
        tls_version="TLSv1.3",
        http_status=200,
        observed_chain_id="osmosis-1",
        latest_block_height=28899215,
        catching_up=False,
        tls_subject="CN=OsmosisFoundationArchive",
        cometbft_node_id="node-osm-archive-001",
        independent_verifier_id="verifier-offline-01",
        executor_id="probe-harness-01",
    )
    eval_drifted_archive = evaluate_endpoint(
        archive_record,
        drifted_archive_obs,
        reference_tip_height=28900000,
    )
    assert eval_drifted_archive.classification == ConformanceClassification.DEGRADED
    assert eval_drifted_archive.height_drift_from_tip == 785
    assert "WSS-I11" in eval_drifted_archive.violated_invariants
    assert "JNO-B08" in eval_drifted_archive.blocking_ids
    assert eval_drifted_archive.effect_ledger_promotion_blocked is True

    # 5. Sondas mutáveis / envio de transação durante homologação WSS falham fechadas (JNO-I09 / WSS-I11)
    for forbidden_tx_op in ("broadcast_tx_sync", "POST /cosmos/tx/v1beta1/txs"):
        mutating_obs = ProbeObservation(
            record_id=wss_record.record_id,
            operation=forbidden_tx_op,
            probe_uri=wss_record.endpoint_uri,
            observed_at_utc=SNAPSHOT_UTC,
            tls_verified=True,
            tls_version="TLSv1.3",
            http_status=101,
            observed_chain_id="juno-1",
            latest_block_height=45189830,
            catching_up=False,
            wss_newblock_height=45189830,
            wss_unsubscribed_cleanly=True,
            independent_verifier_id="verifier-offline-01",
            executor_id="probe-harness-01",
        )
        with pytest.raises(ExternalEffectForbiddenError) as exc_mut:
            evaluate_endpoint(wss_record, mutating_obs, reference_tip_height=45189830)
        assert exc_mut.value.invariant_id == "JNO-I09"


def test_wss_registry_covers_four_prioritized_web3_families_and_authority_isolation() -> None:
    """Falha fechado se qualquer das 4 famílias Web3 priorizadas (libp2p/IPFS, HashTree/Nostr, RPC WSS, Filecoin) for removida ou promovida."""
    registry_path = REPO_ROOT / CANONICAL_WSS_REGISTRY_REL_PATH
    registry_doc = json.loads(registry_path.read_text(encoding="utf-8"))
    validate_wss_registry_document(registry_doc)

    assert registry_doc["expected_source_count"] == 6
    endpoints = registry_doc["endpoints"]
    assert len(endpoints) == 6
    by_entry_id = {entry["entry_id"]: entry for entry in endpoints}

    # Cobertura obrigatória das 4 famílias priorizadas
    observed_families = {entry["protocol_family"] for entry in endpoints}
    for family_label, expected_protocol_families in REQUIRED_PRIORITIZED_WEB3_FAMILIES.items():
        assert any(pf in observed_families for pf in expected_protocol_families), (
            f"FAIL_CLOSED: família priorizada {family_label} ausente em {CANONICAL_WSS_REGISTRY_REL_PATH}."
        )

    # 1. HashTree/Nostr (AOS-WSS-REG-005)
    nostr_entry = by_entry_id["AOS-WSS-REG-005"]
    assert nostr_entry["protocol_family"] == "hashtree-nostr-nip01-wss"
    assert nostr_entry["address_class"] == "wss_uri"
    assert nostr_entry["address"].startswith("wss://")
    assert nostr_entry["discovery_state"] == "DOCUMENTED"
    assert nostr_entry["authority_plane_member"] is False
    assert nostr_entry["grants_authority"] is False
    assert nostr_entry["auto_https_to_wss_conversion"] is False
    assert nostr_entry["identities"] == {
        "tls_certificate_identity": "NOT_OBSERVED",
        "provider_identity": "NOT_OBSERVED",
        "protocol_peer_identity": "NOT_OBSERVED",
    }

    # 2. Filecoin (AOS-WSS-REG-006)
    filecoin_entry = by_entry_id["AOS-WSS-REG-006"]
    assert filecoin_entry["protocol_family"] == "filecoin-lotus-jsonrpc-wss"
    assert filecoin_entry["address_class"] == "wss_uri"
    assert filecoin_entry["network"] == "filecoin-mainnet"
    assert filecoin_entry["address"] == "wss://api.node.glif.io/rpc/v1"
    assert filecoin_entry["discovery_state"] == "DOCUMENTED"
    assert filecoin_entry["authority_plane_member"] is False
    assert filecoin_entry["grants_authority"] is False
    assert filecoin_entry["auto_https_to_wss_conversion"] is False
    assert filecoin_entry["identities"] == {
        "tls_certificate_identity": "NOT_OBSERVED",
        "provider_identity": "NOT_OBSERVED",
        "protocol_peer_identity": "NOT_OBSERVED",
    }

    # 3. Anti-vacuidade: deletar HashTree/Nostr (AOS-WSS-REG-005) ou Filecoin (AOS-WSS-REG-006) falha fechado
    for removed_id in ("AOS-WSS-REG-005", "AOS-WSS-REG-006"):
        reduced_doc = copy.deepcopy(registry_doc)
        reduced_doc["endpoints"] = [
            entry for entry in reduced_doc["endpoints"] if entry["entry_id"] != removed_id
        ]
        reduced_doc["expected_source_count"] = len(reduced_doc["endpoints"])
        with pytest.raises(LayerCRejectionError) as exc_missing_family:
            validate_wss_registry_document(reduced_doc)
        assert exc_missing_family.value.invariant_id == "WSS-I07"
        assert exc_missing_family.value.error_code == "ERR_WSS_MISSING_PRIORITIZED_FAMILY"

    # 4. Divergência de expected_source_count falha fechado
    wrong_count_doc = copy.deepcopy(registry_doc)
    wrong_count_doc["expected_source_count"] = 4
    with pytest.raises(LayerCRejectionError) as exc_count:
        validate_wss_registry_document(wrong_count_doc)
    assert exc_count.value.invariant_id == "WSS-I07"
    assert exc_count.value.error_code == "ERR_WSS_SOURCE_COUNT_MISMATCH"

    # 5. Isolamento do Authority Plane, identidades NOT_OBSERVED e proibição https:// -> wss:// nas novas entradas
    for target_idx in (4, 5):
        ap_doc = copy.deepcopy(registry_doc)
        ap_doc["endpoints"][target_idx]["authority_plane_member"] = True
        with pytest.raises(LayerCRejectionError) as exc_ap:
            validate_wss_registry_document(ap_doc)
        assert exc_ap.value.error_code == "ERR_WSS_AUTHORITY_PLANE_VIOLATION"

        id_doc = copy.deepcopy(registry_doc)
        id_doc["endpoints"][target_idx]["identities"]["protocol_peer_identity"] = (
            "OBSERVED_UNVERIFIED"
        )
        with pytest.raises(LayerCRejectionError) as exc_id:
            validate_wss_registry_document(id_doc)
        assert exc_id.value.error_code == "ERR_WSS_INITIAL_IDENTITY_PROMOTED"

        https_doc = copy.deepcopy(registry_doc)
        https_doc["endpoints"][target_idx]["address"] = https_doc["endpoints"][target_idx][
            "address"
        ].replace("wss://", "https://", 1)
        with pytest.raises(LayerCRejectionError) as exc_https:
            validate_wss_registry_document(https_doc)
        assert exc_https.value.invariant_id == "WSS-I03"
        assert exc_https.value.error_code == "ERR_WSS_TAXONOMY_MISMATCH"


def test_nostr_and_filecoin_read_only_probes_and_mutating_rejections() -> None:
    """Valida sondas somente leitura Nostr (REQ/EOSE/CLOSE) e Filecoin (Version/ChainHead/ChainNotify) e rejeição fail-closed de EVENT e MpoolPush."""
    # 1. HashTree/Nostr: sondas somente leitura permitidas
    for nostr_op in (
        ReadOnlyOperation.NOSTR_REQ,
        ReadOnlyOperation.NOSTR_EOSE,
        ReadOnlyOperation.NOSTR_CLOSE,
    ):
        assert assert_read_only_operation(nostr_op.value) == nostr_op
        assert (
            assert_protocol_family_read_only_probe("hashtree-nostr-nip01-wss", nostr_op.value)
            == nostr_op
        )

    # 2. HashTree/Nostr: rejeição fail-closed de EVENT mutável
    for forbidden_nostr_op in ("EVENT", "Nostr EVENT", '["EVENT",{"kind":1,"content":"tx"}]'):
        with pytest.raises(ExternalEffectForbiddenError) as exc_global_nostr:
            assert_read_only_operation(forbidden_nostr_op)
        assert exc_global_nostr.value.invariant_id == "JNO-I09"

        with pytest.raises(ExternalEffectForbiddenError) as exc_family_nostr:
            assert_protocol_family_read_only_probe("hashtree-nostr-nip01-wss", forbidden_nostr_op)
        assert exc_family_nostr.value.invariant_id == "JNO-I09"

    # 3. Filecoin: sondas somente leitura permitidas
    for fil_op in (
        ReadOnlyOperation.FILECOIN_VERSION,
        ReadOnlyOperation.FILECOIN_CHAIN_HEAD,
        ReadOnlyOperation.FILECOIN_CHAIN_NOTIFY,
    ):
        assert assert_read_only_operation(fil_op.value) == fil_op
        assert (
            assert_protocol_family_read_only_probe("filecoin-lotus-jsonrpc-wss", fil_op.value)
            == fil_op
        )

    # 4. Filecoin: rejeição fail-closed de MpoolPush mutável
    for forbidden_fil_op in (
        "MpoolPush",
        "Filecoin.MpoolPush",
        "MpoolPushMessage",
        "Filecoin.MpoolPushMessage",
    ):
        with pytest.raises(ExternalEffectForbiddenError) as exc_global_fil:
            assert_read_only_operation(forbidden_fil_op)
        assert exc_global_fil.value.invariant_id == "JNO-I09"

        with pytest.raises(ExternalEffectForbiddenError) as exc_family_fil:
            assert_protocol_family_read_only_probe("filecoin-lotus-jsonrpc-wss", forbidden_fil_op)
        assert exc_family_fil.value.invariant_id == "JNO-I09"

    # 5. Mistura de sonda entre famílias distintas falha fechado
    with pytest.raises(ExternalEffectForbiddenError) as exc_cross_1:
        assert_protocol_family_read_only_probe("hashtree-nostr-nip01-wss", "Filecoin.ChainHead")
    assert exc_cross_1.value.invariant_id == "JNO-I09"

    with pytest.raises(ExternalEffectForbiddenError) as exc_cross_2:
        assert_protocol_family_read_only_probe("filecoin-lotus-jsonrpc-wss", "Nostr REQ")
    assert exc_cross_2.value.invariant_id == "JNO-I09"


def _assert_prioritized_web3_sources_inventory(registry_doc: dict[str, object]) -> None:
    """Valida completude das 4 fontes Web3 priorizadas no catálogo WSS fechado (fail-closed)."""
    validate_wss_registry_document(registry_doc)

    endpoints = registry_doc.get("endpoints")
    assert isinstance(endpoints, list)
    assert registry_doc.get("expected_source_count") == 6
    assert len(endpoints) == 6

    by_id = {entry["entry_id"]: entry for entry in endpoints}
    expected_ids = {
        "AOS-WSS-REG-001",
        "AOS-WSS-REG-002",
        "AOS-WSS-REG-003",
        "AOS-WSS-REG-004",
        "AOS-WSS-REG-005",
        "AOS-WSS-REG-006",
    }
    assert set(by_id) == expected_ids, (
        f"FAIL_CLOSED: inventário de entradas WSS divergente: esperado={sorted(expected_ids)}, "
        f"atual={sorted(by_id)}"
    )

    # 1. RPC WSS (juno-1 + EVM)
    juno = by_id["AOS-WSS-REG-001"]
    assert juno["network"] == "juno-1"
    assert juno["address_class"] == "wss_uri"
    assert juno["address"] == "wss://juno-rpc.publicnode.com/websocket"

    evm = by_id["AOS-WSS-REG-002"]
    assert evm["network"] == "ethereum-mainnet"
    assert evm["address_class"] == "wss_uri"

    # 2. libp2p/IPFS (multiaddr + gateway HTTP IPFS estritamente separados de wss_uri)
    libp2p = by_id["AOS-WSS-REG-003"]
    assert libp2p["address_class"] == "libp2p_multiaddr"

    ipfs_gw = by_id["AOS-WSS-REG-004"]
    assert ipfs_gw["address_class"] == "ipfs_http_gateway"

    # 3. HashTree/Nostr (AOS-WSS-REG-005) — teto DOCUMENTED e identidades NOT_OBSERVED
    nostr = by_id["AOS-WSS-REG-005"]
    assert nostr["source_id"] == "hashtree-nostr-relay-wss"
    assert nostr["network"] == "nostr-mainnet"
    assert nostr["protocol_family"] == "hashtree-nostr-nip01-wss"
    assert nostr["address_class"] == "wss_uri"
    assert str(nostr["address"]).startswith("wss://")
    assert nostr["discovery_state"] == "DOCUMENTED"
    assert nostr["authority_plane_member"] is False
    assert nostr["grants_authority"] is False
    assert nostr["auto_https_to_wss_conversion"] is False
    for id_field in (
        "tls_certificate_identity",
        "provider_identity",
        "protocol_peer_identity",
    ):
        assert nostr["identities"][id_field] == IdentityObservationStatus.NOT_OBSERVED.value

    # 4. Filecoin (AOS-WSS-REG-006) — teto DOCUMENTED e identidades NOT_OBSERVED
    filecoin = by_id["AOS-WSS-REG-006"]
    assert filecoin["source_id"] == "filecoin-glif-lotus-wss"
    assert filecoin["network"] == "filecoin-mainnet"
    assert filecoin["protocol_family"] == "filecoin-lotus-jsonrpc-wss"
    assert filecoin["address_class"] == "wss_uri"
    assert filecoin["address"] == "wss://api.node.glif.io/rpc/v1"
    assert filecoin["discovery_state"] == "DOCUMENTED"
    assert filecoin["authority_plane_member"] is False
    assert filecoin["grants_authority"] is False
    assert filecoin["auto_https_to_wss_conversion"] is False
    for id_field in (
        "tls_certificate_identity",
        "provider_identity",
        "protocol_peer_identity",
    ):
        assert filecoin["identities"][id_field] == IdentityObservationStatus.NOT_OBSERVED.value


def test_wss_registry_covers_four_prioritized_web3_sources_fail_closed() -> None:
    """Falha fechado se HashTree/Nostr ou Filecoin forem removidos ou promovidos acima de DOCUMENTED/NOT_OBSERVED."""
    registry_path = REPO_ROOT / CANONICAL_WSS_REGISTRY_REL_PATH
    registry_doc = json.loads(registry_path.read_text(encoding="utf-8"))

    # Inventário canônico completo das 4 fontes Web3 priorizadas
    _assert_prioritized_web3_sources_inventory(registry_doc)

    # Mutação negativa 1: remover HashTree/Nostr (AOS-WSS-REG-005) ou Filecoin (AOS-WSS-REG-006) falha
    for removed_id in ("AOS-WSS-REG-005", "AOS-WSS-REG-006"):
        missing_source = copy.deepcopy(registry_doc)
        missing_source["endpoints"] = [
            entry for entry in missing_source["endpoints"] if entry["entry_id"] != removed_id
        ]
        with pytest.raises((AssertionError, LayerCRejectionError)):
            _assert_prioritized_web3_sources_inventory(missing_source)

    # Mutação negativa 2: promover discovery_state acima de DOCUMENTED em HashTree/Nostr ou Filecoin falha fechado
    for entry_id in ("AOS-WSS-REG-005", "AOS-WSS-REG-006"):
        for promoted_state in ("TRANSPORT_VERIFIED", "CONFORMANCE_VERIFIED", "VERIFIED"):
            promoted_doc = copy.deepcopy(registry_doc)
            target = next(e for e in promoted_doc["endpoints"] if e["entry_id"] == entry_id)
            target["discovery_state"] = promoted_state
            with pytest.raises(LayerCRejectionError) as exc_state:
                validate_wss_registry_document(promoted_doc)
            assert exc_state.value.invariant_id == "WSS-I07"
            assert exc_state.value.error_code == "ERR_WSS_INITIAL_STATE_CEILING_EXCEEDED"

    # Mutação negativa 3: promover qualquer identidade acima de NOT_OBSERVED em HashTree/Nostr ou Filecoin falha fechado
    for entry_id in ("AOS-WSS-REG-005", "AOS-WSS-REG-006"):
        for id_field in (
            "tls_certificate_identity",
            "provider_identity",
            "protocol_peer_identity",
        ):
            promoted_id_doc = copy.deepcopy(registry_doc)
            target = next(e for e in promoted_id_doc["endpoints"] if e["entry_id"] == entry_id)
            target["identities"][id_field] = "OBSERVED_UNVERIFIED"
            with pytest.raises(LayerCRejectionError) as exc_id:
                validate_wss_registry_document(promoted_id_doc)
            assert exc_id.value.invariant_id == "WSS-I07"
            assert exc_id.value.error_code == "ERR_WSS_INITIAL_IDENTITY_PROMOTED"


def test_wss_registry_declares_pqc_transition_policy_binding() -> None:
    """Teste consumidor fail-closed: exige vínculo AOS-PQC-TRANSITION-POLICY-v0.1 no registro e contrato WSS."""
    registry_path = REPO_ROOT / CANONICAL_WSS_REGISTRY_REL_PATH
    registry_doc = json.loads(registry_path.read_text(encoding="utf-8"))
    validate_wss_registry_document(registry_doc)

    pqc_binding = registry_doc.get("pqc_transition_policy")
    assert isinstance(pqc_binding, dict)
    assert pqc_binding["policy_id"] == "AOS-PQC-TRANSITION-POLICY-v0.1"
    assert (
        pqc_binding["schema_id"]
        == "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
    )
    assert pqc_binding["cutoff_date"] == "2028-01-01"
    assert pqc_binding["ed25519_deprecated_until"] == "2027-12-31"
    assert pqc_binding["ed25519_post_cutoff_sign_status"] == "disallowed"
    assert pqc_binding["ed25519_post_cutoff_verify_mode"] == "legacy-use"
    assert pqc_binding["ed25519_post_cutoff_verify_requires"] == "legacy-provenance"
    assert pqc_binding["closed_signature_profiles"] == [
        "ED25519",
        "HYBRID_ED25519_ML_DSA_65",
        "ML_DSA_65",
    ]
    assert pqc_binding["post_cutoff_target_profiles"] == [
        "HYBRID_ED25519_ML_DSA_65",
        "ML_DSA_65",
    ]
    assert pqc_binding["hybrid_acceptance_policy"] == "BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED"
    assert pqc_binding["post_cutoff_rejection_code"] == "ED25519_SIGN_DISALLOWED_POST_2028"

    # Mutação negativa 1: remover bloco pqc_transition_policy falha fechado.
    missing_pqc = copy.deepcopy(registry_doc)
    missing_pqc.pop("pqc_transition_policy", None)
    with pytest.raises(LayerCRejectionError) as exc_missing:
        validate_wss_registry_document(missing_pqc)
    assert exc_missing.value.error_code == "ERR_WSS_PQC_POLICY_BINDING_INVALID"

    # Mutação negativa 2: adulterar data de corte 2028-01-01 falha fechado.
    drifted_cutoff = copy.deepcopy(registry_doc)
    drifted_cutoff["pqc_transition_policy"]["cutoff_date"] = "2029-01-01"
    with pytest.raises(LayerCRejectionError) as exc_cutoff:
        validate_wss_registry_document(drifted_cutoff)
    assert exc_cutoff.value.error_code == "ERR_WSS_PQC_POLICY_BINDING_INVALID"

    # Mutação negativa 3: remover perfil ML_DSA_65 do enum fechado falha fechado.
    drifted_profiles = copy.deepcopy(registry_doc)
    drifted_profiles["pqc_transition_policy"]["closed_signature_profiles"] = ["ED25519"]
    with pytest.raises(LayerCRejectionError) as exc_profiles:
        validate_wss_registry_document(drifted_profiles)
    assert exc_profiles.value.error_code == "ERR_WSS_PQC_POLICY_BINDING_INVALID"

    # Contrato normativo ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md referencia política, corte e perfis.
    wss_contract_path = REPO_ROOT / "docs/contracts/ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md"
    wss_contract_md = wss_contract_path.read_text(encoding="utf-8")
    for token in (
        "AOS-PQC-TRANSITION-POLICY-v0.1",
        "2028-01-01",
        "ED25519",
        "HYBRID_ED25519_ML_DSA_65",
        "ML_DSA_65",
        "ML-DSA-65",
        "ED25519_SIGN_DISALLOWED_POST_2028",
        "SPECIFIED_DRAFT",
        "FREEZE_NOT_AUTHORIZED",
    ):
        assert token in wss_contract_md, (
            f"FAIL_CLOSED: token PQC obrigatório ausente em "
            f"ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md: {token!r}"
        )


def test_cli_self_test_json_runs_under_python_dash_o_and_wired_in_contracts_guard() -> None:
    """Teste consumidor fail-closed: valida CLI --self-test --json sob python3 -O, ausência de assert via AST e wiring no contracts-guard.yml."""
    harness_path = REPO_ROOT / "tools/juno_wss_conformance.py"
    workflow_path = REPO_ROOT / ".github/workflows/contracts-guard.yml"

    # 1. Ausência estrita de instruções `assert` nus via AST em tools/juno_wss_conformance.py
    tree = ast.parse(harness_path.read_text(encoding="utf-8"), filename=str(harness_path))
    bare_assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert bare_assert_lines == [], (
        "FAIL_CLOSED: tools/juno_wss_conformance.py não pode conter `assert` nus "
        f"(linhas encontradas: {bare_assert_lines})."
    )

    # 2. Execução em subprocesso com `python3 -O --self-test --json` e determinismo byte-a-byte
    cmd_self_test = [sys.executable, "-O", str(harness_path), "--self-test", "--json"]
    run_a = subprocess.run(
        cmd_self_test,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    run_b = subprocess.run(
        cmd_self_test,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run_a.returncode == 0, f"stderr={run_a.stderr}\nstdout={run_a.stdout}"
    assert run_b.returncode == 0, f"stderr={run_b.stderr}\nstdout={run_b.stdout}"
    assert run_a.stdout == run_b.stdout, (
        "FAIL_CLOSED: saída JSON de `--self-test --json` deve ser determinística byte-a-byte."
    )

    payload = json.loads(run_a.stdout)
    assert payload["authority_plane"] is False
    assert payload["implementation_status"] == "NOT_AUTHORIZED"
    assert payload["freeze_status"] == "NOT_AUTHORIZED"
    assert payload["read_only_mode"] is True
    assert payload["live_probe_executed"] is False
    assert payload["passed"] is True
    assert payload["status"] == "VERIFIED_SELF_TEST"
    assert payload["total_records"] == 50
    assert payload["juno_mainnet_count"] == 32
    assert payload["wss_registry_source_count"] == 6
    assert isinstance(payload["canonical_sha256"], str) and len(payload["canonical_sha256"]) == 64

    vectors_by_id = {entry["vector_id"]: entry for entry in payload["negative_vectors"]}
    required_vector_ids = {
        "NEG-WS-PLAINTEXT",
        "NEG-HTTPS-TO-WSS-CONVERSION",
        "NEG-API-KEY-IN-URI",
        "NEG-MUTATING-OPERATION",
        "NEG-INVALID-WSS-CATALOG-SOURCE",
        "NEG-WSS-CATALOG-PROMOTED-STATE",
        "NEG-PQC-ED25519-POST-2028",
    }
    assert required_vector_ids.issubset(set(vectors_by_id)), (
        f"FAIL_CLOSED: vetores negativos obrigatórios ausentes: "
        f"{sorted(required_vector_ids - set(vectors_by_id))}"
    )
    assert payload["negative_vectors_total"] == len(payload["negative_vectors"])
    assert payload["negative_vectors_passed"] == payload["negative_vectors_total"]
    for vector_id in required_vector_ids:
        assert vectors_by_id[vector_id]["rejected_fail_closed"] is True

    # 3. Retrocompatibilidade do alias `--self-check` sob `python3 -O` (com e sem `--json`)
    run_alias_json = subprocess.run(
        [sys.executable, "-O", str(harness_path), "--self-check", "--json"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run_alias_json.returncode == 0, (
        f"stderr={run_alias_json.stderr}\nstdout={run_alias_json.stdout}"
    )
    assert run_alias_json.stdout == run_a.stdout

    run_alias_text = subprocess.run(
        [sys.executable, "-O", str(harness_path), "--self-check"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run_alias_text.returncode == 0, (
        f"stderr={run_alias_text.stderr}\nstdout={run_alias_text.stdout}"
    )
    assert "authority_plane=False" in run_alias_text.stdout
    assert "implementation=NOT_AUTHORIZED" in run_alias_text.stdout
    assert "live_probe_executed=False" in run_alias_text.stdout

    # 4. Wiring único obrigatório no workflow `.github/workflows/contracts-guard.yml` (sem `--self-check` duplicado)
    workflow_text = workflow_path.read_text(encoding="utf-8")
    expected_ci_command = "python3 -O tools/juno_wss_conformance.py --self-test --json"
    duplicate_self_check_command = "python3 -O tools/juno_wss_conformance.py --self-check"
    run_commands = _extract_job_run_commands(workflow_text, "contracts-guard")
    assert run_commands.count(expected_ci_command) == 1, (
        f"FAIL_CLOSED: comando único obrigatório `{expected_ci_command}` ausente ou duplicado "
        f"em {workflow_path}."
    )
    assert duplicate_self_check_command not in run_commands, (
        f"FAIL_CLOSED: step duplicado `{duplicate_self_check_command}` não pode coexistir "
        f"com `{expected_ci_command}` em {workflow_path}."
    )


def test_self_test_rejects_ed25519_post_2028_layer_c() -> None:
    """Teste consumidor fail-closed: exige vetor NEG-PQC-ED25519-POST-2028 em --self-test --json e corte 2028-01-01 na Camada C."""
    harness_path = REPO_ROOT / "tools/juno_wss_conformance.py"

    # 1. CLI --self-test --json sob python3 -O exercita NEG-PQC-ED25519-POST-2028 fail-closed.
    proc = subprocess.run(
        [sys.executable, "-O", str(harness_path), "--self-test", "--json"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    payload = json.loads(proc.stdout)
    assert payload["passed"] is True
    assert payload["status"] == "VERIFIED_SELF_TEST"

    vectors_by_id = {entry["vector_id"]: entry for entry in payload["negative_vectors"]}
    assert "NEG-PQC-ED25519-POST-2028" in vectors_by_id, (
        "FAIL_CLOSED: vetor negativo obrigatório NEG-PQC-ED25519-POST-2028 ausente em --self-test --json."
    )
    pqc_vector = vectors_by_id["NEG-PQC-ED25519-POST-2028"]
    assert pqc_vector["rejected_fail_closed"] is True
    assert pqc_vector["expected_error_type"] == "LayerCRejectionError"
    assert pqc_vector["observed_error_type"] == "LayerCRejectionError"
    assert pqc_vector["expected_invariant_id"] == "WSS-INT-I01"
    assert pqc_vector["observed_invariant_id"] == "WSS-INT-I01"

    # 2. Verificação direta na Camada C: Ed25519 pré-corte (2027-12-31) aceito; >= 2028-01-01 rejeitado fail-closed.
    vectors = load_canonical_aos_cp_vectors()
    root_vec = vectors["cose_sign1_vectors"][0]
    root_cose = bytes.fromhex(root_vec["cose_sign1_cbor_hex"])
    root_vk = bytes.fromhex(root_vec["verifying_key_hex"])

    durable_store = DurableLayerCStateStore()
    layer_c_verifier = WssLayerCVerifier(
        allowed_origins=("https://app.arkhe.internal",),
        durable_store=durable_store,
    )
    layer_c_verifier.connect("conn-pqc-cutoff-test")

    pre_cutoff_req = WssLayerCEnvelopeRequest(
        endpoint_uri="wss://juno-rpc.publicnode.com/websocket",
        origin="https://app.arkhe.internal",
        tls_verified=True,
        tls_version="TLSv1.3",
        frame_opcode="BINARY",
        cose_sign1_cbor=root_cose,
        verifying_key=root_vk,
        nonce="nonce-pqc-pre-cutoff-2027",
        monotonic_deadline_ns=2_000_000,
        current_monotonic_ns=1_000_000,
        revocation_state=(1, 1),
        evaluated_date_utc="2027-12-31",
        signature_profile="ED25519",
    )
    pre_verdict = layer_c_verifier.verify_envelope(pre_cutoff_req)
    assert pre_verdict.accepted is True

    for post_cutoff_date, nonce in (
        ("2028-01-01", "nonce-pqc-at-cutoff-2028"),
        ("2028-06-15T12:00:00Z", "nonce-pqc-after-cutoff-2028"),
    ):
        post_cutoff_req = WssLayerCEnvelopeRequest(
            endpoint_uri="wss://juno-rpc.publicnode.com/websocket",
            origin="https://app.arkhe.internal",
            tls_verified=True,
            tls_version="TLSv1.3",
            frame_opcode="BINARY",
            cose_sign1_cbor=root_cose,
            verifying_key=root_vk,
            nonce=nonce,
            monotonic_deadline_ns=2_000_000,
            current_monotonic_ns=1_000_000,
            revocation_state=(1, 2),
            evaluated_date_utc=post_cutoff_date,
            signature_profile="ED25519",
        )
        with pytest.raises(LayerCRejectionError) as exc_post:
            layer_c_verifier.verify_envelope(post_cutoff_req)
        assert exc_post.value.invariant_id == "WSS-INT-I01"
        assert exc_post.value.error_code == "ED25519_SIGN_DISALLOWED_POST_2028"
        assert nonce not in durable_store.seen_nonces


def test_regex_hardening_rejects_trailing_newline_in_juno_wss_conformance() -> None:
    """Teste fail-closed: exige âncoras \\A...\\Z + .fullmatch() em _PQC_ISO_DATE_RE, _UTC_ISO_RE e _SHA256_LINE_RE."""
    regex_cases = (
        ("_PQC_ISO_DATE_RE", _PQC_ISO_DATE_RE, "2028-01-01"),
        ("_UTC_ISO_RE", _UTC_ISO_RE, "2026-12-29T14:32:53Z"),
        ("_SHA256_LINE_RE", _SHA256_LINE_RE, f"{'a' * 64}  report.json"),
    )

    for name, compiled, valid_sample in regex_cases:
        assert compiled.pattern.startswith(r"\A") and compiled.pattern.endswith(r"\Z"), (
            f"FAIL_CLOSED: {name} deve usar âncoras estritas \\A...\\Z, obtido {compiled.pattern!r}"
        )
        assert compiled.fullmatch(valid_sample) is not None, (
            f"FAIL_CLOSED: {name}.fullmatch() rejeitou entrada válida {valid_sample!r}"
        )
        assert compiled.match(f"{valid_sample}\n") is None, (
            f"FAIL_CLOSED: {name}.match() aceitou trailing newline em {valid_sample!r}"
        )
        assert compiled.fullmatch(f"{valid_sample}\n") is None, (
            f"FAIL_CLOSED: {name}.fullmatch() aceitou trailing newline em {valid_sample!r}"
        )

    # Comportamento fail-closed no validador de timestamp UTC com trailing newline
    with pytest.raises(ConformanceContractError, match="Timestamp UTC inválido"):
        _validate_utc_timestamp("2026-12-29T14:32:53Z\n")

    # Exige chamadas exclusivas a .fullmatch() (zero .match()) no módulo tools/juno_wss_conformance.py
    harness_path = REPO_ROOT / "tools/juno_wss_conformance.py"
    tree = ast.parse(harness_path.read_text(encoding="utf-8"), filename=str(harness_path))
    target_names = {"_PQC_ISO_DATE_RE", "_UTC_ISO_RE", "_SHA256_LINE_RE"}
    method_calls: dict[str, list[str]] = {name: [] for name in target_names}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in method_calls
        ):
            method_calls[node.func.value.id].append(node.func.attr)

    for name, methods in method_calls.items():
        assert "fullmatch" in methods, (
            f"FAIL_CLOSED: {name}.fullmatch() não encontrado em {harness_path}"
        )
        assert "match" not in methods, (
            f"FAIL_CLOSED: uso legado {name}.match() proibido em {harness_path} (use .fullmatch())"
        )


def test_strict_json_rejects_duplicate_keys_nfc_collisions_and_non_finite_constants(
    tmp_path: Path,
) -> None:
    """Teste consumidor fail-closed (AACA/F0.1): rejeita chaves duplicadas, colisão Unicode NFC e NaN/Infinity."""
    # 1. Helper loads_strict_json_object: aceita objeto válido e rejeita duplicatas, NFC, NaN/Infinity e raiz inválida.
    assert loads_strict_json_object(
        '{"ok": true, "valor": 1}',
        invariant_id="WSS-INT-I01",
        error_code="ERR_TEST_STRICT_JSON",
    ) == {"ok": True, "valor": 1}

    invalid_helper_payloads = (
        ('{"chave": 1, "chave": 2}', "ERR_JSON_DUPLICATE_KEY"),
        ('{"revis\u00e3o": 1, "revisa\u0303o": 2}', "ERR_JSON_UNICODE_NFC_KEY_COLLISION"),
        ('{"valor": NaN}', "ERR_JSON_NON_FINITE_CONSTANT"),
        ('{"valor": Infinity}', "ERR_JSON_NON_FINITE_CONSTANT"),
        ('{"valor": -Infinity}', "ERR_JSON_NON_FINITE_CONSTANT"),
        ('["nao_eh_objeto"]', "ERR_JSON_ROOT_NOT_OBJECT"),
        ('{"incompleto": ', "ERR_JSON_INVALID_SYNTAX"),
    )
    for raw_payload, expected_default_code in invalid_helper_payloads:
        with pytest.raises(LayerCRejectionError) as exc_helper:
            loads_strict_json_object(
                raw_payload,
                invariant_id="WSS-INT-I01",
                error_code="ERR_TEST_STRICT_JSON",
            )
        assert exc_helper.value.invariant_id == "WSS-INT-I01"
        assert exc_helper.value.error_code == "ERR_TEST_STRICT_JSON"

        with pytest.raises(LayerCRejectionError) as exc_default:
            loads_strict_json_object(
                raw_payload,
                invariant_id="WSS-INT-I01",
                source_label="memory:test",
            )
        assert exc_default.value.invariant_id == "WSS-INT-I01"
        assert exc_default.value.error_code == expected_default_code

    # 2. load_canonical_aos_cp_vectors(vectors_path=...): rejeita chaves duplicadas, colisão NFC e NaN/Infinity.
    valid_vectors_prefix = '{"external_aad_reconciliation": {"canonical_external_aad_ascii": "ARKHE-AOS-AUTH-001-v1"}, '
    vector_negative_cases = (
        ("dup_key", valid_vectors_prefix + '"dup": 1, "dup": 2}', "ERR_JSON_DUPLICATE_KEY"),
        (
            "nfc_collision",
            valid_vectors_prefix + '"revis\u00e3o": 1, "revisa\u0303o": 2}',
            "ERR_JSON_UNICODE_NFC_KEY_COLLISION",
        ),
        ("nan_value", valid_vectors_prefix + '"metric": NaN}', "ERR_JSON_NON_FINITE_CONSTANT"),
        (
            "pos_infinity",
            valid_vectors_prefix + '"metric": Infinity}',
            "ERR_JSON_NON_FINITE_CONSTANT",
        ),
        (
            "neg_infinity",
            valid_vectors_prefix + '"metric": -Infinity}',
            "ERR_JSON_NON_FINITE_CONSTANT",
        ),
    )
    for case_name, raw_json, expected_code in vector_negative_cases:
        vectors_file = tmp_path / f"vectors_{case_name}.json"
        vectors_file.write_text(raw_json, encoding="utf-8")
        with pytest.raises(LayerCRejectionError) as exc_vec:
            load_canonical_aos_cp_vectors(vectors_path=vectors_file)
        assert exc_vec.value.invariant_id == "WSS-INT-I01"
        assert exc_vec.value.error_code == expected_code

    # 3. run_self_test(registry_path=...): rejeita chaves duplicadas, colisão NFC e NaN/Infinity.
    canonical_registry_text = (REPO_ROOT / CANONICAL_WSS_REGISTRY_REL_PATH).read_text(
        encoding="utf-8"
    )
    closing_brace_idx = canonical_registry_text.rfind("}")
    assert closing_brace_idx > 0
    registry_prefix = canonical_registry_text[:closing_brace_idx].rstrip()

    registry_negative_cases = (
        (
            "dup_key",
            canonical_registry_text.replace(
                '"registry_id": "AOS-WSS-ENDPOINT-REGISTRY-v0.1",',
                '"registry_id": "AOS-WSS-ENDPOINT-REGISTRY-v0.1",\n  "registry_id": "AOS-WSS-ENDPOINT-REGISTRY-v0.1",',
                1,
            ),
            "ERR_JSON_DUPLICATE_KEY",
        ),
        (
            "nfc_collision",
            registry_prefix + ',\n  "revis\u00e3o": 1,\n  "revisa\u0303o": 2\n}\n',
            "ERR_JSON_UNICODE_NFC_KEY_COLLISION",
        ),
        (
            "nan_value",
            registry_prefix + ',\n  "metric": NaN\n}\n',
            "ERR_JSON_NON_FINITE_CONSTANT",
        ),
        (
            "pos_infinity",
            registry_prefix + ',\n  "metric": Infinity\n}\n',
            "ERR_JSON_NON_FINITE_CONSTANT",
        ),
        (
            "neg_infinity",
            registry_prefix + ',\n  "metric": -Infinity\n}\n',
            "ERR_JSON_NON_FINITE_CONSTANT",
        ),
    )
    for case_name, raw_json, expected_code in registry_negative_cases:
        registry_file = tmp_path / f"registry_{case_name}.json"
        registry_file.write_text(raw_json, encoding="utf-8")
        with pytest.raises(LayerCRejectionError) as exc_reg:
            run_self_test(registry_path=registry_file)
        assert exc_reg.value.invariant_id == "WSS-I07"
        assert exc_reg.value.error_code == expected_code


def test_ast_guard_forbids_bare_json_loads_and_json_dumps_without_allow_nan_false() -> None:
    """Guarda AST fail-closed: proíbe json.loads nu e json.dumps sem allow_nan=False em tools/juno_wss_conformance.py."""
    harness_path = REPO_ROOT / "tools/juno_wss_conformance.py"
    tree = ast.parse(harness_path.read_text(encoding="utf-8"), filename=str(harness_path))

    # Proíbe `from json import ...` para impedir contorno da auditoria AST.
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "json":
            pytest.fail(
                f"FAIL_CLOSED: import direto `from json import ...` proibido em {harness_path}:{node.lineno}."
            )

    loads_calls: list[tuple[str | None, int, dict[str, ast.expr]]] = []
    ssot_loads_calls: list[tuple[str | None, int]] = []
    dumps_calls: list[tuple[str | None, int, dict[str, ast.expr]]] = []

    class _JsonCallVisitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self._func_stack: list[str] = []

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self._func_stack.append(node.name)
            self.generic_visit(node)
            self._func_stack.pop()

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self._func_stack.append(node.name)
            self.generic_visit(node)
            self._func_stack.pop()

        def visit_Call(self, node: ast.Call) -> None:
            enclosing = self._func_stack[-1] if self._func_stack else None
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "json"
            ):
                kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}
                if node.func.attr == "loads":
                    loads_calls.append((enclosing, node.lineno, kw_map))
                elif node.func.attr == "dumps":
                    dumps_calls.append((enclosing, node.lineno, kw_map))
            elif isinstance(node.func, ast.Name) and node.func.id == "loads_strict_json_f01":
                ssot_loads_calls.append((enclosing, node.lineno))
            self.generic_visit(node)

    _JsonCallVisitor().visit(tree)

    assert len(loads_calls) == 0, (
        f"FAIL_CLOSED: json.loads direto proibido em tools/juno_wss_conformance.py "
        f"(deve delegar ao SSOT scripts/_strict_json_f01.loads_strict_json_f01), "
        f"encontrado {len(loads_calls)}: {[(fn, ln) for fn, ln, _ in loads_calls]}"
    )
    assert len(ssot_loads_calls) == 1 and ssot_loads_calls[0][0] == "loads_strict_json_object", (
        f"FAIL_CLOSED: esperado exatamente 1 chamada a loads_strict_json_f01 dentro de "
        f"loads_strict_json_object, encontrado {ssot_loads_calls!r}."
    )

    assert len(dumps_calls) >= 7, (
        f"FAIL_CLOSED: esperado ao menos 7 chamadas json.dumps auditadas, encontrado {len(dumps_calls)}."
    )
    for dumps_fn, dumps_lineno, dumps_kwargs in dumps_calls:
        assert "allow_nan" in dumps_kwargs, (
            f"FAIL_CLOSED: json.dumps em {dumps_fn!r} linha {dumps_lineno} deve passar allow_nan=False."
        )
        allow_nan_val = dumps_kwargs["allow_nan"]
        assert isinstance(allow_nan_val, ast.Constant) and allow_nan_val.value is False, (
            f"FAIL_CLOSED: json.dumps em {dumps_fn!r} linha {dumps_lineno} deve passar allow_nan=False literal."
        )


@pytest.mark.parametrize(
    ("case_id", "injected_snippet", "expected_error_code"),
    [
        (
            "duplicate_key",
            '    "canonical_external_aad_ascii": "ARKHE-AOS-AUTH-001-v1",\n'
            '    "canonical_external_aad_ascii": "ARKHE-AOS-AUTH-001-v1",',
            "ERR_JSON_DUPLICATE_KEY",
        ),
        (
            "unicode_nfc_collision",
            '    "canonical_external_aad_ascii": "ARKHE-AOS-AUTH-001-v1",\n'
            '    "caf\\u00e9": "nfc",\n'
            '    "cafe\\u0301": "nfd",',
            "ERR_JSON_UNICODE_NFC_KEY_COLLISION",
        ),
        (
            "nan_constant",
            '    "canonical_external_aad_ascii": "ARKHE-AOS-AUTH-001-v1",\n'
            '    "non_finite_probe": NaN,',
            "ERR_JSON_NON_FINITE_CONSTANT",
        ),
        (
            "infinity_constant",
            '    "canonical_external_aad_ascii": "ARKHE-AOS-AUTH-001-v1",\n'
            '    "non_finite_probe": Infinity,',
            "ERR_JSON_NON_FINITE_CONSTANT",
        ),
        (
            "neg_infinity_constant",
            '    "canonical_external_aad_ascii": "ARKHE-AOS-AUTH-001-v1",\n'
            '    "non_finite_probe": -Infinity,',
            "ERR_JSON_NON_FINITE_CONSTANT",
        ),
    ],
)
def test_load_canonical_aos_cp_vectors_rejects_non_strict_json(
    tmp_path: Path,
    case_id: str,
    injected_snippet: str,
    expected_error_code: str,
) -> None:
    """Teste consumidor fail-closed: load_canonical_aos_cp_vectors rejeita chaves duplicadas, colisões NFC e NaN/Infinity."""
    canonical_text = (REPO_ROOT / "docs/contracts/vectors/aos-cp-vectors-v0.1.json").read_text(
        encoding="utf-8"
    )
    anchor = '    "canonical_external_aad_ascii": "ARKHE-AOS-AUTH-001-v1",'
    assert anchor in canonical_text, "Âncora canônica ausente em aos-cp-vectors-v0.1.json."
    mutated_text = canonical_text.replace(anchor, injected_snippet, 1)

    vectors_file = tmp_path / f"aos-cp-vectors-{case_id}.json"
    vectors_file.write_text(mutated_text, encoding="utf-8")

    with pytest.raises(LayerCRejectionError) as exc_info:
        load_canonical_aos_cp_vectors(vectors_path=vectors_file)
    assert exc_info.value.invariant_id == "WSS-INT-I01"
    assert exc_info.value.error_code == expected_error_code


@pytest.mark.parametrize(
    ("case_id", "injected_snippet", "expected_error_code"),
    [
        (
            "duplicate_key",
            '  "registry_id": "AOS-WSS-ENDPOINT-REGISTRY-v0.1",\n'
            '  "registry_id": "AOS-WSS-ENDPOINT-REGISTRY-v0.1",',
            "ERR_JSON_DUPLICATE_KEY",
        ),
        (
            "unicode_nfc_collision",
            '  "registry_id": "AOS-WSS-ENDPOINT-REGISTRY-v0.1",\n'
            '  "caf\\u00e9": "nfc",\n'
            '  "cafe\\u0301": "nfd",',
            "ERR_JSON_UNICODE_NFC_KEY_COLLISION",
        ),
        (
            "nan_constant",
            '  "registry_id": "AOS-WSS-ENDPOINT-REGISTRY-v0.1",\n  "non_finite_probe": NaN,',
            "ERR_JSON_NON_FINITE_CONSTANT",
        ),
        (
            "infinity_constant",
            '  "registry_id": "AOS-WSS-ENDPOINT-REGISTRY-v0.1",\n  "non_finite_probe": Infinity,',
            "ERR_JSON_NON_FINITE_CONSTANT",
        ),
        (
            "neg_infinity_constant",
            '  "registry_id": "AOS-WSS-ENDPOINT-REGISTRY-v0.1",\n  "non_finite_probe": -Infinity,',
            "ERR_JSON_NON_FINITE_CONSTANT",
        ),
    ],
)
def test_run_self_test_rejects_non_strict_registry_json(
    tmp_path: Path,
    case_id: str,
    injected_snippet: str,
    expected_error_code: str,
) -> None:
    """Teste consumidor fail-closed: run_self_test rejeita chaves duplicadas, colisões NFC e NaN/Infinity no catálogo WSS."""
    canonical_text = (REPO_ROOT / CANONICAL_WSS_REGISTRY_REL_PATH).read_text(encoding="utf-8")
    anchor = '  "registry_id": "AOS-WSS-ENDPOINT-REGISTRY-v0.1",'
    assert anchor in canonical_text, (
        "Âncora canônica ausente em AOS-WSS-ENDPOINT-REGISTRY-v0.1.json."
    )
    mutated_text = canonical_text.replace(anchor, injected_snippet, 1)

    registry_file = tmp_path / f"wss-registry-{case_id}.json"
    registry_file.write_text(mutated_text, encoding="utf-8")

    with pytest.raises(LayerCRejectionError) as exc_info:
        run_self_test(registry_path=registry_file)
    assert exc_info.value.invariant_id == "WSS-I07"
    assert exc_info.value.error_code == expected_error_code


JUNO_WSS_STRICT_JSON_F01_EXPECTED_CODES: dict[str, str] = {
    "nfc_collision": "ERR_JSON_UNICODE_NFC_KEY_COLLISION",
    "ieee754_overflow": "ERR_JSON_NON_FINITE_CONSTANT",
    "utf8_surrogate": "ERR_JSON_UTF8_SURROGATE",
}


@pytest.mark.parametrize(
    ("case_name", "raw_payload", "expected_error_code"),
    [
        (
            "nfc_collision",
            r'{"caf\u00e9": 1, "cafe\u0301": 2}',
            JUNO_WSS_STRICT_JSON_F01_EXPECTED_CODES["nfc_collision"],
        ),
        (
            "ieee754_overflow",
            '{"a": 1e309}',
            JUNO_WSS_STRICT_JSON_F01_EXPECTED_CODES["ieee754_overflow"],
        ),
        (
            "utf8_surrogate",
            r'{"a": "\ud800"}',
            JUNO_WSS_STRICT_JSON_F01_EXPECTED_CODES["utf8_surrogate"],
        ),
    ],
)
def test_juno_wss_rejects_strict_json_f01_violations_fail_closed(
    tmp_path: Path,
    case_name: str,
    raw_payload: str,
    expected_error_code: str,
) -> None:
    """Teste consumidor fail-closed AACA/F0.1 sob python3 -O: colisão NFC, overflow 1e309 e surrogate."""
    with pytest.raises(LayerCRejectionError) as exc_info:
        loads_strict_json_object(
            raw_payload,
            invariant_id="WSS-INT-I01",
            source_label=f"{case_name}.json",
        )
    if exc_info.value.invariant_id != "WSS-INT-I01":
        raise AssertionError(
            f"{case_name}: invariant_id esperado 'WSS-INT-I01', obtido {exc_info.value.invariant_id!r}"
        )
    if exc_info.value.error_code != expected_error_code:
        raise AssertionError(
            f"{case_name}: error_code esperado {expected_error_code!r}, "
            f"obtido {exc_info.value.error_code!r}"
        )

    with pytest.raises(LayerCRejectionError) as exc_custom:
        loads_strict_json_object(
            raw_payload,
            invariant_id="WSS-INT-I01",
            source_label=f"{case_name}.json",
            error_code="ERR_TEST_F01_OVERRIDE",
        )
    if exc_custom.value.error_code != "ERR_TEST_F01_OVERRIDE":
        raise AssertionError(
            f"{case_name} (override): esperado 'ERR_TEST_F01_OVERRIDE', "
            f"obtido {exc_custom.value.error_code!r}"
        )

    vectors_file = tmp_path / f"aos-cp-vectors-f01-{case_name}.json"
    vectors_file.write_text(raw_payload, encoding="utf-8")
    with pytest.raises(LayerCRejectionError) as vec_exc:
        load_canonical_aos_cp_vectors(vectors_path=vectors_file)
    if vec_exc.value.invariant_id != "WSS-INT-I01":
        raise AssertionError(
            f"{case_name} (vectors): invariant_id esperado 'WSS-INT-I01', "
            f"obtido {vec_exc.value.invariant_id!r}"
        )
    if vec_exc.value.error_code != expected_error_code:
        raise AssertionError(
            f"{case_name} (vectors): esperado {expected_error_code!r}, "
            f"obtido {vec_exc.value.error_code!r}"
        )

    registry_file = tmp_path / f"wss-registry-f01-{case_name}.json"
    registry_file.write_text(raw_payload, encoding="utf-8")
    with pytest.raises(LayerCRejectionError) as reg_exc:
        run_self_test(registry_path=registry_file)
    if reg_exc.value.invariant_id != "WSS-I07":
        raise AssertionError(
            f"{case_name} (registry): invariant_id esperado 'WSS-I07', "
            f"obtido {reg_exc.value.invariant_id!r}"
        )
    if reg_exc.value.error_code != expected_error_code:
        raise AssertionError(
            f"{case_name} (registry): esperado {expected_error_code!r}, "
            f"obtido {reg_exc.value.error_code!r}"
        )
