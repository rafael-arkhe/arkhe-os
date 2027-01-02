"""Suíte consumidora fail-closed da camada de Arbitragem Semântica UCF (PSDL + ArbitrationRecord).

Valida:
- `docs/contracts/ARKHE-OS-PSDL-SCHEMA-v0.1.schema.json` (Draft 2020-12, fechado);
- `docs/contracts/ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1.schema.json` (Draft 2020-12, fechado);
- `docs/contracts/ARKHE-OS-PSDL-FIXTURES-v0.1.json` (139 PSDs positivas PSDL-T001..T139,
  4 negativas PSDL-N001..N004 e 3 ArbitrationRecords: ED25519 pré-2028, ML_DSA_65 e HYBRID_ED25519_ML_DSA_65);
- verificação cruzada determinística de `declaration_digest` entre `ARKHE-OS-PSDL-FIXTURES-v0.1.json`
  e `docs/contracts/ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json` (Ondas 1 + 2 + 3 + 4 + 5 = 138/138 em H0 + C2PA);
- recomputação determinística de `declaration_digest` e `record_digest` sob `AOS-JSON-C14N-1`
  excluindo estritamente os campos declarados em `digest_canonicalization.excluded_fields`;
- verificação criptográfica Ed25519 (RFC 8032 puro em Python + paridade com `cryptography`
  e `tools/scripts/verify_aos_json_c14n_1.py` quando disponível);
- guarda fail-closed de todos os invariantes `H-SA-I01..I12` e travas epistêmicas
  `IMPLEMENTATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED`.

Nota de segurança: nenhuma instrução `assert` é utilizada neste módulo, garantindo
execução estritamente fail-closed tanto sob `pytest` padrão quanto sob `python3 -O`
em `.github/workflows/contracts-guard.yml`.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker

REPO_ROOT = Path(__file__).resolve().parents[1]
PSDL_SCHEMA_PATH = REPO_ROOT / "docs/contracts/ARKHE-OS-PSDL-SCHEMA-v0.1.schema.json"
ARB_SCHEMA_PATH = REPO_ROOT / "docs/contracts/ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1.schema.json"
FIXTURES_PATH = REPO_ROOT / "docs/contracts/ARKHE-OS-PSDL-FIXTURES-v0.1.json"
CATALOG_PATH = REPO_ROOT / "docs/contracts/ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json"
ARCH_PATH = REPO_ROOT / "docs/contracts/ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0.json"
C14N_PROFILE_PATH = REPO_ROOT / "docs/contracts/AOS-JSON-C14N-1-PROFILE.json"
CONTRACTS_GUARD_WORKFLOW = REPO_ROOT / ".github/workflows/contracts-guard.yml"
FORMAL_WORKFLOW = REPO_ROOT / ".github/workflows/formal.yml"
REQUIRED_PQC_STANDARD_ID_KEYS = ("oid", "iana", "cyclonedx")
REQUIRED_PQC_SIGNATURE_PROFILES = ("ED25519", "ML_DSA_65", "HYBRID_ED25519_ML_DSA_65")
REQUIRED_OPTIMIZED_PYTEST_CMD = (
    "python3 -O -m pytest tests/test_ucf_semantic_arbitration_contract.py -q"
)


def _require(condition: bool, message: str) -> None:
    """Asserção explícita imune a `python3 -O` (fail-closed)."""
    if not condition:
        raise AssertionError(message)


EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
PREIMAGE_MAGIC = b"AOS-SIG-PREIMAGE-V1\x00"
EXPECTED_POSITIVE_PROTOCOLS = (
    ("PSDL-T001", "TCP"),
    ("PSDL-T002", "UDP"),
    ("PSDL-T003", "QUIC"),
    ("PSDL-T004", "MQTT"),
    ("PSDL-T005", "NATS"),
    ("PSDL-T006", "AMQP"),
    ("PSDL-T007", "IBC"),
    ("PSDL-T008", "SPIFFE"),
    ("PSDL-T009", "UCAN"),
    ("PSDL-T010", "LIBP2P"),
    ("PSDL-T011", "NOSTR"),
    ("PSDL-T012", "C2PA"),
    ("PSDL-T013", "CoAP"),
    ("PSDL-T014", "Matter"),
    ("PSDL-T015", "Thread"),
    ("PSDL-T016", "LoRaWAN"),
    ("PSDL-T017", "OPC UA"),
    ("PSDL-T018", "OpenTelemetry Protocol (OTLP)"),
    ("PSDL-T019", "CAN"),
    ("PSDL-T020", "J1939"),
    ("PSDL-T021", "gRPC"),
    ("PSDL-T022", "ISO 20022"),
    ("PSDL-T023", "RDMA"),
    ("PSDL-T024", "RoCEv2"),
    ("PSDL-T025", "NVMe-oF"),
    ("PSDL-T026", "Diameter"),
    ("PSDL-T027", "BGP"),
    ("PSDL-T028", "SSH"),
    ("PSDL-T029", "RDP"),
    ("PSDL-T030", "VNC"),
    ("PSDL-T031", "iSCSI"),
    ("PSDL-T032", "Modbus TCP"),
    ("PSDL-T033", "Modbus RTU"),
    ("PSDL-T034", "BLE"),
    ("PSDL-T035", "BACnet"),
    ("PSDL-T036", "KNX"),
    ("PSDL-T037", "iWARP"),
    ("PSDL-T038", "InfiniBand"),
    ("PSDL-T039", "NVLink"),
    ("PSDL-T040", "CXL"),
    ("PSDL-T041", "FIX"),
    ("PSDL-T042", "SWIFT"),
    ("PSDL-T043", "SS7"),
    ("PSDL-T044", "MPI"),
    ("PSDL-T045", "SPIRE"),
    ("PSDL-T046", "DIDComm"),
    ("PSDL-T047", "Noise"),
    ("PSDL-T048", "X.509"),
    ("PSDL-T049", "OAuth 2.1"),
    ("PSDL-T050", "WS-Security"),
    ("PSDL-T051", "HTTPS"),
    ("PSDL-T052", "REST"),
    ("PSDL-T053", "WS-Trust"),
    ("PSDL-T054", "WS-SecureConversation"),
    ("PSDL-T055", "OpenID Connect"),
    ("PSDL-T056", "ACME"),
    ("PSDL-T057", "WebAuthn"),
    ("PSDL-T058", "FIDO2"),
    ("PSDL-T059", "Kerberos"),
    ("PSDL-T060", "LDAP"),
    ("PSDL-T061", "SAML"),
    ("PSDL-T062", "MQ"),
    ("PSDL-T063", "TLS"),
    ("PSDL-T064", "WireGuard"),
    ("PSDL-T065", "WebSocket"),
    ("PSDL-T066", "WebSocket Secure (WSS)"),
    ("PSDL-T067", "WebRTC"),
    ("PSDL-T068", "WebTransport"),
    ("PSDL-T069", "HTTP"),
    ("PSDL-T070", "HTTP/2"),
    ("PSDL-T071", "HTTP/3"),
    ("PSDL-T072", "JSON-RPC"),
    ("PSDL-T073", "GraphQL"),
    ("PSDL-T074", "SOAP"),
    ("PSDL-T075", "WS-AtomicTransaction"),
    ("PSDL-T076", "Arweave"),
    ("PSDL-T077", "Swarm"),
    ("PSDL-T078", "WalletConnect v2"),
    ("PSDL-T079", "Chainlink CCIP"),
    ("PSDL-T080", "LayerZero v2"),
    ("PSDL-T081", "Wormhole"),
    ("PSDL-T082", "Hyperlane"),
    ("PSDL-T083", "Axelar"),
    ("PSDL-T084", "Ethereum JSON-RPC"),
    # Onda 5A — 14 R3 (PSDL-T085..T098) + 29 R2 (PSDL-T099..T127)
    ("PSDL-T085", "OpenVPN"),
    ("PSDL-T086", "SIP"),
    ("PSDL-T087", "XML-RPC"),
    ("PSDL-T088", "WS-ReliableMessaging"),
    ("PSDL-T089", "WS-BusinessActivity"),
    ("PSDL-T090", "STOMP"),
    ("PSDL-T091", "SFTP"),
    ("PSDL-T092", "FTP"),
    ("PSDL-T093", "FTPS"),
    ("PSDL-T094", "SMB/CIFS"),
    ("PSDL-T095", "NFS"),
    ("PSDL-T096", "SMTP"),
    ("PSDL-T097", "OpAMP"),
    ("PSDL-T098", "SNMPv3"),
    ("PSDL-T099", "DNS"),
    ("PSDL-T100", "DoH"),
    ("PSDL-T101", "DoT"),
    ("PSDL-T102", "NTP"),
    ("PSDL-T103", "Media over QUIC (MoQ)"),
    ("PSDL-T104", "RTP"),
    ("PSDL-T105", "SRTP"),
    ("PSDL-T106", "SRT"),
    ("PSDL-T107", "RTMP"),
    ("PSDL-T108", "SSE"),
    ("PSDL-T109", "XMPP"),
    ("PSDL-T110", "Matrix"),
    ("PSDL-T111", "ActivityPub"),
    ("PSDL-T112", "Gossip"),
    ("PSDL-T113", "devp2p"),
    ("PSDL-T114", "Kademlia"),
    ("PSDL-T115", "Gossipsub"),
    ("PSDL-T116", "IPFS"),
    ("PSDL-T117", "Bitswap"),
    ("PSDL-T118", "Hypercore"),
    ("PSDL-T119", "Holepunch"),
    ("PSDL-T120", "Waku"),
    ("PSDL-T121", "XMTP"),
    ("PSDL-T122", "Push Protocol"),
    ("PSDL-T123", "Whisper (legacy)"),
    ("PSDL-T124", "GraphQL / The Graph"),
    ("PSDL-T125", "IMAP"),
    ("PSDL-T126", "POP3"),
    ("PSDL-T127", "Syslog RFC 5424"),
    # Onda 5 — 12 R1 restantes (PSDL-T128..T139)
    ("PSDL-T128", "Syslog RFC 5424"),
    ("PSDL-T129", "BitTorrent tracker"),
    ("PSDL-T130", "BitTorrent PEX"),
    ("PSDL-T131", "Magnet URI"),
    ("PSDL-T132", "ICMP"),
    ("PSDL-T133", "HLS"),
    ("PSDL-T134", "MPEG-DASH"),
    ("PSDL-T135", "NetFlow"),
    ("PSDL-T136", "IPFIX"),
    ("PSDL-T137", "sFlow"),
    ("PSDL-T138", "Discv4"),
    ("PSDL-T139", "Discv5"),
)
EXPECTED_WAVE3_R4_PSDS = tuple(f"PSDL-T{i:03d}" for i in range(27, 44))
EXPECTED_WAVE4_P8_PSDS = tuple(f"PSDL-T{i:03d}" for i in range(53, 62))
EXPECTED_WAVE4_P2P_PSDS = tuple(f"PSDL-T{i:03d}" for i in range(76, 85))
EXPECTED_WAVE5A_R3_PSDS = tuple(f"PSDL-T{i:03d}" for i in range(85, 99))
EXPECTED_WAVE5A_P2P_R2_PSDS = tuple(f"PSDL-T{i:03d}" for i in range(113, 125))
EXPECTED_WAVE2_IOT_TELEMETRY_BINDINGS = (
    ("UCF-MSG-003", "PSDL-T013"),
    ("UCF-OT-006", "PSDL-T014"),
    ("UCF-OT-007", "PSDL-T015"),
    ("UCF-OT-008", "PSDL-T016"),
    ("UCF-OT-001", "PSDL-T017"),
    ("UCF-OBS-001", "PSDL-T018"),
)
EXPECTED_NEGATIVE_IDS = ("PSDL-N001", "PSDL-N002", "PSDL-N003", "PSDL-N004")

# Constantes Curve25519 / Ed25519 (RFC 8032 §5.1)
_ED25519_P = 2**255 - 19
_ED25519_L = 2**252 + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_ED25519_D * y * y + 1, _ED25519_P - 2, _ED25519_P) % _ED25519_P
    x = pow(xx, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - xx) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if x % 2 != 0:
        x = _ED25519_P - x
    return x


_ED25519_BY = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_BX = _ed_xrecover(_ED25519_BY)
_ED25519_B = (_ED25519_BX % _ED25519_P, _ED25519_BY % _ED25519_P)


def _ed_add(p1: tuple[int, int], p2: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = p1
    x2, y2 = p2
    dx = (_ED25519_D * x1 * x2 * y1 * y2) % _ED25519_P
    x3 = ((x1 * y2 + x2 * y1) * pow(1 + dx, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    y3 = ((y1 * y2 + x1 * x2) * pow(1 - dx, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    return (x3, y3)


def _ed_scalarmult(point: tuple[int, int], scalar: int) -> tuple[int, int]:
    result = (0, 1)
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            result = _ed_add(result, addend)
        addend = _ed_add(addend, addend)
        k >>= 1
    return result


def _ed_decode_point(raw: bytes) -> tuple[int, int] | None:
    if len(raw) != 32:
        return None
    val = int.from_bytes(raw, "little")
    y = val & ((1 << 255) - 1)
    sign = (val >> 255) & 1
    if y >= _ED25519_P:
        return None
    xx = (y * y - 1) * pow(_ED25519_D * y * y + 1, _ED25519_P - 2, _ED25519_P) % _ED25519_P
    x = pow(xx, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - xx) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if (x * x - xx) % _ED25519_P != 0:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _ED25519_P - x
    return (x, y)


def verify_ed25519_rfc8032(public_key_bytes: bytes, signature_bytes: bytes, message: bytes) -> bool:
    """Verifica assinatura PureEdDSA Ed25519 (RFC 8032 §5.1.7) sem dependências externas."""
    if len(public_key_bytes) != 32 or len(signature_bytes) != 64:
        return False
    r_bytes = signature_bytes[:32]
    s = int.from_bytes(signature_bytes[32:], "little")
    if s >= _ED25519_L:
        return False
    point_a = _ed_decode_point(public_key_bytes)
    point_r = _ed_decode_point(r_bytes)
    if point_a is None or point_r is None:
        return False
    h = int.from_bytes(hashlib.sha512(r_bytes + public_key_bytes + message).digest(), "little")
    lhs = _ed_scalarmult(_ED25519_B, (8 * s) % _ED25519_L)
    rhs = _ed_add(
        _ed_scalarmult(point_r, 8),
        _ed_scalarmult(point_a, (8 * h) % _ED25519_L),
    )
    return lhs == rhs


def _utf16_code_unit_key(text: str) -> tuple[int, ...]:
    raw = text.encode("utf-16-be")
    return tuple(int.from_bytes(raw[i : i + 2], "big") for i in range(0, len(raw), 2))


def _serialize_jcs_string(value: str) -> str:
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x09:
            out.append("\\t")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0D:
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _serialize_jcs(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return _serialize_jcs_string(value)
    if isinstance(value, list):
        return "[" + ",".join(_serialize_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        sorted_keys = sorted(value.keys(), key=_utf16_code_unit_key)
        parts = [f"{_serialize_jcs_string(k)}:{_serialize_jcs(value[k])}" for k in sorted_keys]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"tipo JSON não suportado em AOS-JSON-C14N-1: {type(value)}")


def _assert_psdl_architecture_range_parity(
    psdl_schema: dict[str, Any],
    arch: dict[str, Any],
) -> None:
    """Exige paridade exata entre deferred_fragments.range (PSDL) e reconciled_fixture_coverage.range (Arquitetura)."""
    deferred = psdl_schema["x-aos-contract"]["deferred_fragments"]
    cov = arch["reconciled_fixture_coverage"]
    _require(
        deferred["range"] == "PSDL-T001..T139",
        f"deferred_fragments.range esperado 'PSDL-T001..T139', obtido {deferred['range']!r}",
    )
    _require(
        deferred["status"] == "EXECUTED_VERIFIED_IN_CI",
        f"deferred_fragments.status esperado 'EXECUTED_VERIFIED_IN_CI', obtido {deferred['status']!r}",
    )
    _require(
        deferred["status"] != "NOT_RUN",
        "deferred_fragments.status não pode declarar flag obsoleta NOT_RUN",
    )
    _require(
        deferred["range"] == cov["range"],
        f"FAIL_CLOSED: divergência entre deferred_fragments.range ({deferred['range']!r}) "
        f"e reconciled_fixture_coverage.range ({cov['range']!r})",
    )


def compute_aos_c14n_digest(doc: dict[str, Any], excluded_fields: list[str]) -> str:
    """Calcula SHA-256 sobre AOS-JSON-C14N-1 excluindo estritamente `excluded_fields`."""
    stripped = {k: v for k, v in doc.items() if k not in excluded_fields}
    canon_bytes = _serialize_jcs(stripped).encode("utf-8")
    digest_hex = hashlib.sha256(canon_bytes).hexdigest()

    # Quando `cryptography` está instalada, exige paridade bit-a-bit com verify_aos_json_c14n_1.py
    try:
        tools_dir = str((REPO_ROOT / "tools/scripts").resolve())
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        from verify_aos_json_c14n_1 import (
            canonicalize_aos_json_c14n_1,
            get_default_nfc_engine,
        )

        raw = json.dumps(stripped, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ref_bytes, ref_digest = canonicalize_aos_json_c14n_1(
            raw,
            require_root_object=True,
            reject_envelope_fields=True,
            nfc_engine=get_default_nfc_engine(REPO_ROOT),
        )
        _require(
            canon_bytes == ref_bytes,
            "divergência de canonicalização com verify_aos_json_c14n_1",
        )
        _require(
            digest_hex == ref_digest,
            "divergência de digest com verify_aos_json_c14n_1",
        )
    except ImportError:
        pass

    return digest_hex


def build_signature_preimage(
    domain: bytes,
    profile: str,
    contract_version: bytes,
    payload_digest: bytes,
) -> bytes:
    """Constrói preimage binário `AOS-SIG-PREIMAGE-V1` compatível com `AOS-JSON-C14N-1`."""
    profile_bytes = profile.encode("ascii")
    return (
        PREIMAGE_MAGIC
        + len(domain).to_bytes(2, "big")
        + domain
        + len(profile_bytes).to_bytes(2, "big")
        + profile_bytes
        + len(contract_version).to_bytes(2, "big")
        + contract_version
        + payload_digest
    )


def _build_validator(schema: dict[str, Any]) -> Draft202012Validator:
    Draft202012Validator.check_schema(schema)
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_strict_rfc3339(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not value.endswith("Z"):
            raise ValueError("timestamp UTC deve terminar com 'Z'")
        datetime.fromisoformat(value[:-1] + "+00:00")
        return True

    return Draft202012Validator(schema, format_checker=checker)


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            errors.append(f"{path}: objeto estrutural sem additionalProperties: false")
        for key, value in node.items():
            if key in ("if", "then", "else", "not", "x-aos-contract"):
                continue
            _check_closed_objects(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", errors)


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def test_schemas_are_valid_draft_2020_12_and_closed() -> None:
    """Valida ambos os schemas contra o meta-schema Draft 2020-12 e fechamento recursivo."""
    expected_envelope = {
        "integrity",
        "signature",
        "payload_digest",
        "homologation_state",
        "registry_internal_state",
    }
    for schema_path, digest_field in (
        (PSDL_SCHEMA_PATH, "declaration_digest"),
        (ARB_SCHEMA_PATH, "record_digest"),
    ):
        _require(schema_path.is_file(), f"schema ausente: {schema_path}")
        schema = _load_json(schema_path)
        _require(
            schema.get("$schema") == EXPECTED_DRAFT,
            f"$schema inesperado em {schema_path.name}: {schema.get('$schema')!r}",
        )
        Draft202012Validator.check_schema(schema)

        closure_errors: list[str] = []
        _check_closed_objects(schema, "$", closure_errors)
        _require(not closure_errors, f"objetos abertos em {schema_path.name}: {closure_errors}")

        contract_meta = schema["x-aos-contract"]
        _require(
            contract_meta["implementation_lock"] == "IMPLEMENTATION_NOT_AUTHORIZED",
            f"implementation_lock inválido em {schema_path.name}: {contract_meta['implementation_lock']!r}",
        )
        _require(
            contract_meta["freeze_lock"] == "FREEZE_NOT_AUTHORIZED",
            f"freeze_lock inválido em {schema_path.name}: {contract_meta['freeze_lock']!r}",
        )
        digest_contract = contract_meta["digest_contract"]
        _require(
            digest_contract["digest_field"] == digest_field,
            f"digest_field inesperado em {schema_path.name}: {digest_contract['digest_field']!r}",
        )
        _require(
            digest_contract["canonicalization_profile"] == "AOS-JSON-C14N-1",
            f"canonicalization_profile inesperado em {schema_path.name}: {digest_contract['canonicalization_profile']!r}",
        )
        _require(
            digest_contract["algorithm"] == "SHA-256",
            f"algorithm inesperado em {schema_path.name}: {digest_contract['algorithm']!r}",
        )
        excluded_fields = set(digest_contract["excluded_fields"])
        _require(
            digest_field in excluded_fields,
            f"{digest_field} ausente em excluded_fields de {schema_path.name}",
        )
        _require(
            expected_envelope.issubset(excluded_fields),
            f"campos de envelope ausentes em excluded_fields de {schema_path.name}: "
            f"{sorted(expected_envelope - excluded_fields)}",
        )

    psdl_schema = _load_json(PSDL_SCHEMA_PATH)
    arch = _load_json(ARCH_PATH)
    _assert_psdl_architecture_range_parity(psdl_schema, arch)

    arb_schema = _load_json(ARB_SCHEMA_PATH)
    res_enum = arb_schema["$defs"]["ContradictionEntry"]["properties"]["resolution_state"]["enum"]
    _require("CONSENSUS" not in res_enum, "CONSENSUS deve ser proibido em resolution_state")
    arb_meta = arb_schema["x-aos-contract"]
    pqc_policy = arb_meta["pqc_transition_policy"]
    _require(
        pqc_policy["policy_id"] == "AOS-PQC-TRANSITION-POLICY-v0.1",
        f"pqc_transition_policy.policy_id inesperado: {pqc_policy['policy_id']!r}",
    )
    _require(
        pqc_policy["cutoff_timestamp_utc"] == "2028-01-01T00:00:00Z",
        f"pqc_transition_policy.cutoff_timestamp_utc inesperado: {pqc_policy['cutoff_timestamp_utc']!r}",
    )
    _require(
        arb_meta["immutable_contract_refs"]["pqc_transition_policy_ref"]
        == "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json",
        "immutable_contract_refs.pqc_transition_policy_ref inesperado: "
        f"{arb_meta['immutable_contract_refs']['pqc_transition_policy_ref']!r}",
    )


def _flip_last_hex_char(digest: str) -> str:
    return digest[:-1] + ("1" if digest[-1] == "0" else "0")


def validate_catalog_psdl_cross_refs(catalog: dict[str, Any], fixtures: dict[str, Any]) -> None:
    """Guarda cruzada fail-closed: todo psd_ref concreto no catálogo UCF deve existir nas fixtures PSDL com digest idêntico."""
    positives = fixtures.get("positive_psds")
    if not isinstance(positives, list) or len(positives) != 139:
        raise ValueError(
            "FAIL_CLOSED: esperadas 139 PSDs positivas em ARKHE-OS-PSDL-FIXTURES-v0.1.json"
        )

    fixture_map: dict[str, tuple[str, str]] = {}
    for psd in positives:
        psd_id = psd["psd_id"]
        if psd_id in fixture_map:
            raise ValueError(f"FAIL_CLOSED: psd_id duplicado nas fixtures: {psd_id}")
        fixture_map[psd_id] = (psd["protocol_id"], psd["declaration_digest"])

    matched: set[str] = set()

    for rec in catalog.get("protocols", []):
        psd_ref = rec.get("psd_ref", {})
        if psd_ref.get("status") == "PENDING_PSD":
            continue
        pid = rec["protocol_id"]
        psd_id = psd_ref.get("psd_id")
        cat_digest = psd_ref.get("declaration_digest")
        if psd_id not in fixture_map:
            raise ValueError(
                f"FAIL_CLOSED: psd_ref '{psd_id}' em '{pid}' ausente em ARKHE-OS-PSDL-FIXTURES-v0.1.json"
            )
        fix_pid, fix_digest = fixture_map[psd_id]
        if fix_pid != pid:
            raise ValueError(
                f"FAIL_CLOSED: divergência de protocol_id em '{psd_id}': catálogo='{pid}', fixture='{fix_pid}'"
            )
        if cat_digest != fix_digest:
            raise ValueError(
                f"FAIL_CLOSED: divergência de declaration_digest em '{psd_id}' ('{pid}')"
            )
        if psd_id in matched:
            raise ValueError(f"FAIL_CLOSED: psd_id duplicado no catálogo: {psd_id}")
        matched.add(psd_id)

    for corr in catalog.get("taxonomic_corrections", []):
        psd_ref = corr.get("psd_ref")
        if not psd_ref:
            continue
        cid = corr["correction_id"]
        psd_id = psd_ref.get("psd_id")
        cat_digest = psd_ref.get("declaration_digest")
        if psd_id not in fixture_map:
            raise ValueError(
                f"FAIL_CLOSED: psd_ref '{psd_id}' em '{cid}' ausente em ARKHE-OS-PSDL-FIXTURES-v0.1.json"
            )
        fix_pid, fix_digest = fixture_map[psd_id]
        if cid == "TAX-CORR-16" and fix_pid != "UCF-PROV-C2PA":
            raise ValueError(
                f"FAIL_CLOSED: TAX-CORR-16 esperava 'UCF-PROV-C2PA', obtido '{fix_pid}'"
            )
        if cat_digest != fix_digest:
            raise ValueError(
                f"FAIL_CLOSED: divergência de declaration_digest em '{psd_id}' ('{cid}')"
            )
        if psd_id in matched:
            raise ValueError(f"FAIL_CLOSED: psd_id duplicado no catálogo: {psd_id}")
        matched.add(psd_id)

    if len(matched) != len(fixture_map):
        raise ValueError(
            f"FAIL_CLOSED: cobertura cruzada incompleta: {len(matched)}/{len(fixture_map)}"
        )


def test_psdl_fixtures_positive_and_negative_and_digests() -> None:
    """Valida PSDL-T001..T139, rejeição fail-closed de PSDL-N001..N004, digests AOS-JSON-C14N-1 e paridade 100% com o Catálogo UCF."""
    psdl_schema = _load_json(PSDL_SCHEMA_PATH)
    psdl_validator = _build_validator(psdl_schema)
    excluded = psdl_schema["x-aos-contract"]["digest_contract"]["excluded_fields"]
    fixtures = _load_json(FIXTURES_PATH)
    catalog = _load_json(CATALOG_PATH)

    _require(
        fixtures["epistemic_locks"]["implementation"] == "IMPLEMENTATION_NOT_AUTHORIZED",
        f"epistemic_locks.implementation inválido: {fixtures['epistemic_locks']['implementation']!r}",
    )
    _require(
        fixtures["epistemic_locks"]["freeze"] == "FREEZE_NOT_AUTHORIZED",
        f"epistemic_locks.freeze inválido: {fixtures['epistemic_locks']['freeze']!r}",
    )

    positives = fixtures["positive_psds"]
    _require(len(positives) == 139, f"esperadas 139 PSDs positivas, obtidas {len(positives)}")
    observed_pairs = tuple((p["psd_id"], p["protocol_name"]) for p in positives)
    _require(
        observed_pairs == EXPECTED_POSITIVE_PROTOCOLS,
        f"sequência de PSDs positivas divergente: {observed_pairs!r}",
    )

    fixture_digests_by_psd_id: dict[str, tuple[str, str]] = {}
    for psd in positives:
        errors = list(psdl_validator.iter_errors(psd))
        _require(not errors, f"{psd['psd_id']} inválido: {[e.message for e in errors]}")
        recomputed = f"sha256:{compute_aos_c14n_digest(psd, excluded)}"
        _require(
            psd["declaration_digest"] == recomputed,
            f"declaration_digest divergente em {psd['psd_id']}",
        )
        fixture_digests_by_psd_id[psd["psd_id"]] = (psd["protocol_id"], recomputed)

    # Paridade 100% de digest entre as 139 PSDs positivas e o Catálogo UCF (138 protocolos H0 + C2PA em TAX-CORR-16)
    h0_protocols = [p for p in catalog["protocols"] if p["conformance_state"] == "DISCOVERED"]
    _require(
        len(h0_protocols) == 138,
        f"esperados 138 protocolos H0 (DISCOVERED) no catálogo UCF, obtidos {len(h0_protocols)}",
    )
    matched_psd_ids: set[str] = set()
    for rec in h0_protocols:
        psd_ref = rec["psd_ref"]
        psd_id = psd_ref["psd_id"]
        _require(psd_id in fixture_digests_by_psd_id, f"psd_id ausente nas fixtures: {psd_id}")
        exp_pid, exp_digest = fixture_digests_by_psd_id[psd_id]
        _require(
            rec["protocol_id"] == exp_pid,
            f"protocol_id divergente para {psd_id}: obtido {rec['protocol_id']!r}, esperado {exp_pid!r}",
        )
        _require(
            psd_ref["declaration_digest"] == exp_digest,
            f"declaration_digest divergente no catálogo para {psd_id} ({exp_pid})",
        )
        _require(
            rec["homologation_evidence"]["achieved_stage"] == "H0",
            f"achieved_stage inesperado para {exp_pid}: {rec['homologation_evidence']['achieved_stage']!r}",
        )
        _require(
            rec["homologation_evidence"]["artifact_digest"] == exp_digest,
            f"artifact_digest divergente no catálogo para {psd_id} ({exp_pid})",
        )
        matched_psd_ids.add(psd_id)

    c2pa_corr = next(
        (c for c in catalog["taxonomic_corrections"] if c["correction_id"] == "TAX-CORR-16"),
        None,
    )
    _require(c2pa_corr is not None, "TAX-CORR-16 (C2PA) ausente no catálogo UCF")
    c2pa_psd_id = c2pa_corr["psd_ref"]["psd_id"]
    _require(
        c2pa_psd_id == "PSDL-T012",
        f"TAX-CORR-16 deve vincular PSDL-T012, obtido {c2pa_psd_id!r}",
    )
    _require(
        c2pa_corr["psd_ref"]["declaration_digest"] == fixture_digests_by_psd_id["PSDL-T012"][1],
        "declaration_digest divergente em TAX-CORR-16 (PSDL-T012)",
    )
    matched_psd_ids.add(c2pa_psd_id)

    _require(
        matched_psd_ids == set(fixture_digests_by_psd_id.keys()),
        "todas as 139 PSDs positivas devem ter correspondência 100% no catálogo UCF",
    )

    negatives = fixtures["negative_psds"]
    _require(len(negatives) == 4, f"esperadas 4 PSDs negativas, obtidas {len(negatives)}")
    _require(
        tuple(n["fixture_id"] for n in negatives) == EXPECTED_NEGATIVE_IDS,
        f"IDs de fixtures negativas divergentes: {tuple(n['fixture_id'] for n in negatives)!r}",
    )
    for neg in negatives:
        errors = list(psdl_validator.iter_errors(neg["payload"]))
        _require(bool(errors), f"fixture negativa {neg['fixture_id']} foi aceita indevidamente")

    # Guarda cruzada fail-closed 139/139 Catálogo UCF <-> Fixtures PSDL + teste de adulteração de 1 caractere
    validate_catalog_psdl_cross_refs(catalog, fixtures)

    tampered_count = 0
    for idx, rec in enumerate(catalog["protocols"]):
        if "declaration_digest" in rec.get("psd_ref", {}):
            mutated = copy.deepcopy(catalog)
            mutated["protocols"][idx]["psd_ref"]["declaration_digest"] = _flip_last_hex_char(
                rec["psd_ref"]["declaration_digest"]
            )
            with pytest.raises(ValueError, match="divergência de declaration_digest"):
                validate_catalog_psdl_cross_refs(mutated, fixtures)
            tampered_count += 1
    _require(
        tampered_count == 138,
        f"esperados 138 protocolos adulterados na guarda cruzada, obtidos {tampered_count}",
    )

    c2pa_idx = next(
        i
        for i, c in enumerate(catalog["taxonomic_corrections"])
        if c["correction_id"] == "TAX-CORR-16"
    )
    mutated_c2pa = copy.deepcopy(catalog)
    mutated_c2pa["taxonomic_corrections"][c2pa_idx]["psd_ref"]["declaration_digest"] = (
        _flip_last_hex_char(
            catalog["taxonomic_corrections"][c2pa_idx]["psd_ref"]["declaration_digest"]
        )
    )
    with pytest.raises(ValueError, match="divergência de declaration_digest"):
        validate_catalog_psdl_cross_refs(mutated_c2pa, fixtures)


def test_semantic_arbitration_architecture_v1_0_contract() -> None:
    """Valida ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0.json (4 Planos, H-SA-I01..I12 e travas)."""
    _require(ARCH_PATH.is_file(), f"arquitetura normativa ausente: {ARCH_PATH}")
    arch = _load_json(ARCH_PATH)
    fixtures = _load_json(FIXTURES_PATH)
    psdl_schema = _load_json(PSDL_SCHEMA_PATH)

    _require(
        arch["architecture_id"] == "ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0",
        f"architecture_id inesperado: {arch['architecture_id']!r}",
    )
    _require(
        arch["architecture_id"] == fixtures["architecture_ref"],
        f"architecture_ref divergente nas fixtures: {fixtures['architecture_ref']!r}",
    )
    _require(
        arch["canonicalization_profile"] == "AOS-JSON-C14N-1",
        f"canonicalization_profile inesperado: {arch['canonicalization_profile']!r}",
    )

    header = arch["epistemic_header"]
    _require(
        header["epistemic_status"] == "SPECIFIED_DRAFT",
        f"epistemic_status inesperado: {header['epistemic_status']!r}",
    )
    _require(
        header["implementation_lock"] == "IMPLEMENTATION_NOT_AUTHORIZED",
        f"implementation_lock inválido: {header['implementation_lock']!r}",
    )
    _require(
        header["freeze_lock"] == "FREEZE_NOT_AUTHORIZED",
        f"freeze_lock inválido: {header['freeze_lock']!r}",
    )
    _require(header["promoted_to_verified"] is False, "promoted_to_verified deve ser False")
    _require(header["grants_arkhe_authority"] is False, "grants_arkhe_authority deve ser False")
    _require(header["ack_implies_verified"] is False, "ack_implies_verified deve ser False")

    refs = arch["immutable_contract_refs"]
    _require(
        refs["auth"] == "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
        f"immutable_contract_refs.auth inesperado: {refs['auth']!r}",
    )
    _require(
        refs["effect"] == "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
        f"immutable_contract_refs.effect inesperado: {refs['effect']!r}",
    )
    _require(
        refs["recovery"] == "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json",
        f"immutable_contract_refs.recovery inesperado: {refs['recovery']!r}",
    )

    _require(
        [p["plane_id"] for p in arch["planes"]] == ["0", "A", "B", "C"],
        f"planos inesperados na arquitetura: {[p['plane_id'] for p in arch['planes']]!r}",
    )
    expected_invs = [f"H-SA-I{i:02d}" for i in range(1, 13)]
    _require(
        [inv["id"] for inv in arch["invariants"]] == expected_invs,
        f"invariantes inesperados na arquitetura: {[inv['id'] for inv in arch['invariants']]!r}",
    )
    _require(
        all(inv["fail_closed_behavior"] == "FAIL_CLOSED_REJECT" for inv in arch["invariants"]),
        "todos os invariantes devem declarar fail_closed_behavior == FAIL_CLOSED_REJECT",
    )

    cov = arch["reconciled_fixture_coverage"]
    _require(
        cov["range"] == "PSDL-T001..T139",
        f"reconciled_fixture_coverage.range inesperado: {cov['range']!r}",
    )
    _require(
        cov["status"] == "EXECUTED_VERIFIED_IN_CI",
        f"reconciled_fixture_coverage.status inesperado: {cov['status']!r}",
    )
    _require(
        cov["positive_fixture_count"] == 139,
        f"positive_fixture_count inesperado: {cov['positive_fixture_count']!r}",
    )
    _require(
        cov["catalog_cross_reference_count"] == 139,
        f"catalog_cross_reference_count inesperado: {cov['catalog_cross_reference_count']!r}",
    )

    # Paridade normativa entre PSDL schema e arquitetura + guarda negativa contra divergência
    _assert_psdl_architecture_range_parity(psdl_schema, arch)
    drifted_psdl = copy.deepcopy(psdl_schema)
    drifted_psdl["x-aos-contract"]["deferred_fragments"]["range"] = "PSDL-T001..T012"
    with pytest.raises(AssertionError, match="PSDL-T001\\.\\.T139"):
        _assert_psdl_architecture_range_parity(drifted_psdl, arch)

    drifted_arch = copy.deepcopy(arch)
    drifted_arch["reconciled_fixture_coverage"]["range"] = "PSDL-T001..T012"
    with pytest.raises(AssertionError, match="divergência entre deferred_fragments\\.range"):
        _assert_psdl_architecture_range_parity(psdl_schema, drifted_arch)


def test_arbitration_record_fixture_digest_and_ed25519_signature() -> None:
    """Valida ArbitrationRecords (ED25519 pré-2028, ML_DSA_65 e HYBRID_ED25519_ML_DSA_65), record_digest e assinaturas."""
    arb_schema = _load_json(ARB_SCHEMA_PATH)
    arb_validator = _build_validator(arb_schema)
    excluded = arb_schema["x-aos-contract"]["digest_contract"]["excluded_fields"]
    fixtures = _load_json(FIXTURES_PATH)
    catalog = _load_json(CATALOG_PATH)

    psds_by_id = {p["psd_id"]: p for p in fixtures["positive_psds"]}
    catalog_by_pid = {p["protocol_id"]: p for p in catalog["protocols"]}
    records = fixtures["arbitration_record_fixtures"]
    _require(
        len(records) == 3,
        f"esperados 3 ArbitrationRecords de fixture, obtidos {len(records)}",
    )
    _require(
        tuple(r["arbitration_record_id"] for r in records)
        == (
            "ARB-T001",
            "ARB-T002",
            "ARB-T003",
        ),
        "IDs de ArbitrationRecords divergentes: "
        f"{tuple(r['arbitration_record_id'] for r in records)!r}",
    )

    observed_profiles: list[str] = []
    for record in records:
        rec_id = record["arbitration_record_id"]
        errors = list(arb_validator.iter_errors(record))
        _require(not errors, f"{rec_id} inválido: {[e.message for e in errors]}")

        # Referência imutável à PSD (H-SA-I02) incluindo psd_version alinhada ao Catálogo UCF
        ref = record["psd_ref"]
        target_psd = psds_by_id[ref["psd_id"]]
        target_catalog_rec = catalog_by_pid[ref["protocol_id"]]
        _require(
            ref["protocol_id"] == target_psd["protocol_id"],
            f"psd_ref.protocol_id divergente em {rec_id}: "
            f"{ref['protocol_id']!r} != {target_psd['protocol_id']!r}",
        )
        _require(
            ref["psd_version"] == target_catalog_rec["psd_ref"]["psd_version"],
            f"psd_ref.psd_version diverge do Catálogo UCF em {rec_id}",
        )
        _require(
            ref["declaration_digest"] == target_psd["declaration_digest"],
            f"psd_ref.declaration_digest divergente da PSD alvo em {rec_id}",
        )
        _require(
            isinstance(record["native_state"], str) and bool(record["native_state"].strip()),
            f"native_state obrigatório deve ser string não vazia em {rec_id}",
        )
        _require(
            record["telemetry_timeout"] is False,
            f"{rec_id} deve declarar telemetry_timeout=false",
        )
        _require(
            record["evaluation_complete"] is True,
            f"{rec_id} deve declarar evaluation_complete=true",
        )

        # Recomputação determinística de record_digest
        recomputed = f"sha256:{compute_aos_c14n_digest(record, excluded)}"
        _require(
            record["record_digest"] == recomputed,
            f"record_digest divergente em {rec_id}: "
            f"obtido {record['record_digest']!r}, recomputado {recomputed!r}",
        )

        sig = record["signature"]
        profile = sig["signature_profile"]
        observed_profiles.append(profile)
        digest_hex = record["record_digest"].removeprefix("sha256:")
        preimage = build_signature_preimage(
            sig["domain"].encode("ascii"),
            profile,
            sig["contract_version"].encode("ascii"),
            bytes.fromhex(digest_hex),
        )

        if profile == "ED25519":
            pk_bytes = bytes.fromhex(sig["public_key_hex"])
            sig_bytes = bytes.fromhex(sig["signature_hex"])
            _require(len(pk_bytes) == 32, f"public_key_hex Ed25519 inválida em {rec_id}")
            _require(len(sig_bytes) == 64, f"signature_hex Ed25519 inválida em {rec_id}")
            _require(
                verify_ed25519_rfc8032(pk_bytes, sig_bytes, preimage),
                f"assinatura Ed25519 (RFC 8032) inválida em {rec_id}",
            )

            # Adulteração de 1 bit na assinatura deve falhar fechado
            tampered_sig = bytearray(sig_bytes)
            tampered_sig[0] ^= 0x01
            _require(
                not verify_ed25519_rfc8032(pk_bytes, bytes(tampered_sig), preimage),
                f"assinatura Ed25519 adulterada foi aceita indevidamente em {rec_id}",
            )

            # Cross-check independente via cryptography quando instalado
            try:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

                Ed25519PublicKey.from_public_bytes(pk_bytes).verify(sig_bytes, preimage)
            except ImportError:
                pass
        elif profile == "ML_DSA_65":
            pk_bytes = bytes.fromhex(sig["public_key_hex"])
            sig_bytes = bytes.fromhex(sig["signature_hex"])
            _require(len(pk_bytes) == 1952, f"public_key_hex ML-DSA-65 inválida em {rec_id}")
            _require(len(sig_bytes) == 3309, f"signature_hex ML-DSA-65 inválida em {rec_id}")
            _require(len(preimage) > 32, f"preimage ML-DSA-65 inválido em {rec_id}")
        elif profile == "HYBRID_ED25519_ML_DSA_65":
            _require(
                sig["acceptance_policy"] == "BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED",
                f"acceptance_policy inesperada em {rec_id}: {sig['acceptance_policy']!r}",
            )
            ed_pk = bytes.fromhex(sig["ed25519_public_key_hex"])
            ed_sig = bytes.fromhex(sig["ed25519_signature_hex"])
            ml_pk = bytes.fromhex(sig["ml_dsa_65_public_key_hex"])
            ml_sig = bytes.fromhex(sig["ml_dsa_65_signature_hex"])
            _require(len(ed_pk) == 32, f"ed25519_public_key_hex inválida em {rec_id}")
            _require(len(ed_sig) == 64, f"ed25519_signature_hex inválida em {rec_id}")
            _require(len(ml_pk) == 1952, f"ml_dsa_65_public_key_hex inválida em {rec_id}")
            _require(len(ml_sig) == 3309, f"ml_dsa_65_signature_hex inválida em {rec_id}")
            _require(
                verify_ed25519_rfc8032(ed_pk, ed_sig, preimage),
                f"assinatura Ed25519 (RFC 8032) híbrida inválida em {rec_id}",
            )

            tampered_ed = bytearray(ed_sig)
            tampered_ed[0] ^= 0x01
            _require(
                not verify_ed25519_rfc8032(ed_pk, bytes(tampered_ed), preimage),
                f"assinatura Ed25519 híbrida adulterada foi aceita indevidamente em {rec_id}",
            )

            try:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

                Ed25519PublicKey.from_public_bytes(ed_pk).verify(ed_sig, preimage)
            except ImportError:
                pass
        else:
            pytest.fail(f"perfil de assinatura inesperado em {rec_id}: {profile}")

    _require(
        observed_profiles == ["ED25519", "ML_DSA_65", "HYBRID_ED25519_ML_DSA_65"],
        f"perfis de assinatura observados divergentes: {observed_profiles!r}",
    )


def test_arbitration_record_pqc_profiles_and_2028_cutoff_fail_closed() -> None:
    """Valida a regra de corte 2028-01-01 (AOS-PQC-TRANSITION-POLICY-v0.1) e rejeição fail-closed de envelopes inválidos."""
    arb_validator = _build_validator(_load_json(ARB_SCHEMA_PATH))
    fixtures = _load_json(FIXTURES_PATH)

    ed_record = copy.deepcopy(fixtures["arbitration_record_fixtures"][0])
    ml_record = copy.deepcopy(fixtures["arbitration_record_fixtures"][1])
    hybrid_record = copy.deepcopy(fixtures["arbitration_record_fixtures"][2])

    # ED25519 no último segundo antes do corte 2028-01-01 deve ser aceito
    ed_pre_cutoff = copy.deepcopy(ed_record)
    ed_pre_cutoff["recorded_at_utc"] = "2027-12-31T23:59:59Z"
    _require(
        not list(arb_validator.iter_errors(ed_pre_cutoff)),
        "ED25519 com recorded_at_utc em 2027-12-31T23:59:59Z (pré-corte) deve ser aceito",
    )

    # Negativo obrigatório: ED25519 com recorded_at_utc >= 2028-01-01T00:00:00Z deve falhar fechado
    for post_cutoff_ts in (
        "2028-01-01T00:00:00Z",
        "2028-01-01T00:00:00.000000001Z",
        "2028-06-15T12:00:00Z",
        "2030-01-01T00:00:00Z",
    ):
        ed_post_cutoff = copy.deepcopy(ed_record)
        ed_post_cutoff["recorded_at_utc"] = post_cutoff_ts
        _require(
            bool(list(arb_validator.iter_errors(ed_post_cutoff))),
            f"AOS-PQC-TRANSITION-POLICY-v0.1 deve rejeitar ED25519 com recorded_at_utc={post_cutoff_ts}",
        )

    # ML_DSA_65 e HYBRID_ED25519_ML_DSA_65 são aceitos em e após 2028-01-01T00:00:00Z
    for pqc_rec in (ml_record, hybrid_record):
        for post_ts in ("2028-01-01T00:00:00Z", "2029-05-01T08:30:00Z"):
            candidate = copy.deepcopy(pqc_rec)
            candidate["recorded_at_utc"] = post_ts
            _require(
                not list(arb_validator.iter_errors(candidate)),
                f"perfil {candidate['signature']['signature_profile']} deve ser aceito em {post_ts}",
            )

    # Perfil desconhecido deve falhar fechado
    bad_profile = copy.deepcopy(ed_record)
    bad_profile["signature"]["signature_profile"] = "RSA_2048"
    _require(
        bool(list(arb_validator.iter_errors(bad_profile))),
        "signature_profile fora do enum fechado deve ser rejeitado",
    )

    # ML_DSA_65 com chave/assinatura truncada deve falhar fechado
    bad_ml_pk = copy.deepcopy(ml_record)
    bad_ml_pk["signature"]["public_key_hex"] = "aa" * 32
    _require(
        bool(list(arb_validator.iter_errors(bad_ml_pk))),
        "ML_DSA_65 com public_key_hex fora de 1952 bytes (3904 hex) deve ser rejeitado",
    )
    bad_ml_sig = copy.deepcopy(ml_record)
    bad_ml_sig["signature"]["signature_hex"] = "bb" * 64
    _require(
        bool(list(arb_validator.iter_errors(bad_ml_sig))),
        "ML_DSA_65 com signature_hex fora de 3309 bytes (6618 hex) deve ser rejeitado",
    )

    # HYBRID_ED25519_ML_DSA_65 sem acceptance_policy ou com política relaxada deve falhar fechado
    bad_hybrid_policy = copy.deepcopy(hybrid_record)
    bad_hybrid_policy["signature"]["acceptance_policy"] = "EITHER_SIGNATURE_ALLOWED"
    _require(
        bool(list(arb_validator.iter_errors(bad_hybrid_policy))),
        "HYBRID_ED25519_ML_DSA_65 com acceptance_policy != BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED deve ser rejeitado",
    )
    missing_hybrid_ml = copy.deepcopy(hybrid_record)
    del missing_hybrid_ml["signature"]["ml_dsa_65_signature_hex"]
    _require(
        bool(list(arb_validator.iter_errors(missing_hybrid_ml))),
        "HYBRID_ED25519_ML_DSA_65 sem ml_dsa_65_signature_hex deve ser rejeitado",
    )


def test_psdl_and_arbitration_record_h_sa_i01_i12_fail_closed() -> None:
    """Guarda executável fail-closed cobrindo explicitamente H-SA-I01..I12."""
    psdl_validator = _build_validator(_load_json(PSDL_SCHEMA_PATH))
    arb_validator = _build_validator(_load_json(ARB_SCHEMA_PATH))
    fixtures = _load_json(FIXTURES_PATH)

    base_psd = copy.deepcopy(fixtures["positive_psds"][0])
    base_arb = copy.deepcopy(fixtures["arbitration_record_fixtures"][0])

    # H-SA-I01: declaração semântica nunca equivale a VERIFIED
    m_i01 = copy.deepcopy(base_psd)
    m_i01["epistemic_boundary"]["promoted_to_verified"] = True
    _require(
        bool(list(psdl_validator.iter_errors(m_i01))),
        "H-SA-I01 deve rejeitar promoted_to_verified=true em PSDL",
    )

    # H-SA-I02: psd_ref imutável obrigatório com declaration_digest e psd_version
    m_i02 = copy.deepcopy(base_arb)
    del m_i02["psd_ref"]["declaration_digest"]
    _require(
        bool(list(arb_validator.iter_errors(m_i02))),
        "H-SA-I02 deve exigir psd_ref.declaration_digest",
    )
    m_i02_ver = copy.deepcopy(base_arb)
    del m_i02_ver["psd_ref"]["psd_version"]
    _require(
        bool(list(arb_validator.iter_errors(m_i02_ver))),
        "H-SA-I02 deve exigir psd_ref.psd_version",
    )
    m_i02_bad_ver = copy.deepcopy(base_arb)
    m_i02_bad_ver["psd_ref"]["psd_version"] = "not-a-semver"
    _require(
        bool(list(arb_validator.iter_errors(m_i02_bad_ver))),
        "H-SA-I02 deve rejeitar psd_ref.psd_version fora do padrão SemVer",
    )

    # H-SA-I03: ausência ou esvaziamento de does_not_prove
    m_i03_missing = copy.deepcopy(base_psd)
    del m_i03_missing["epistemic_boundary"]["does_not_prove"]
    _require(
        bool(list(psdl_validator.iter_errors(m_i03_missing))),
        "H-SA-I03 deve exigir does_not_prove",
    )
    m_i03_empty = copy.deepcopy(base_psd)
    m_i03_empty["epistemic_boundary"]["does_not_prove"] = []
    _require(
        bool(list(psdl_validator.iter_errors(m_i03_empty))),
        "H-SA-I03 deve rejeitar does_not_prove vazio",
    )

    # H-SA-I04: timeout_state deve permanecer UNCONFIRMED, blind_retry_permitted=false e native_state obrigatório
    m_i04_timeout = copy.deepcopy(base_psd)
    m_i04_timeout["semantic_claims"]["timeout_state"] = "CONFIRMED"
    _require(
        bool(list(psdl_validator.iter_errors(m_i04_timeout))),
        "H-SA-I04 deve rejeitar timeout_state != UNCONFIRMED",
    )
    m_i04_retry = copy.deepcopy(base_psd)
    m_i04_retry["semantic_claims"]["blind_retry_permitted"] = True
    _require(
        bool(list(psdl_validator.iter_errors(m_i04_retry))),
        "H-SA-I04 deve rejeitar blind_retry_permitted=true",
    )
    m_i04_missing_native = copy.deepcopy(base_arb)
    del m_i04_missing_native["native_state"]
    _require(
        bool(list(arb_validator.iter_errors(m_i04_missing_native))),
        "H-SA-I04..I05 deve rejeitar ArbitrationRecord sem native_state",
    )
    m_i04_blank_native = copy.deepcopy(base_arb)
    m_i04_blank_native["native_state"] = "   "
    _require(
        bool(list(arb_validator.iter_errors(m_i04_blank_native))),
        "H-SA-I04..I05 deve rejeitar native_state vazio ou só espaços",
    )

    # H-SA-I05: promoted_to_verified: true proibido em ArbitrationRecord
    m_i05 = copy.deepcopy(base_arb)
    m_i05["promoted_to_verified"] = True
    _require(
        bool(list(arb_validator.iter_errors(m_i05))),
        "H-SA-I05 deve rejeitar promoted_to_verified=true",
    )

    # H-SA-I06 / H-SA-I09: CONSENSUS proibido com contradiction_ledger não vazio e em resolution_state
    m_i06_outcome = copy.deepcopy(base_arb)
    m_i06_outcome["arbitration_outcome"] = "CONSENSUS"
    _require(
        bool(list(arb_validator.iter_errors(m_i06_outcome))),
        "H-SA-I06 deve rejeitar arbitration_outcome=CONSENSUS com contradiction_ledger não vazio",
    )
    m_i06_state = copy.deepcopy(base_arb)
    m_i06_state["contradiction_ledger"][0]["resolution_state"] = "CONSENSUS"
    _require(
        bool(list(arb_validator.iter_errors(m_i06_state))),
        "H-SA-I06/H-SA-I09 deve rejeitar resolution_state=CONSENSUS",
    )

    # H-SA-I07: proibido campo capability ou grants_arkhe_authority=true
    m_i07_psd = copy.deepcopy(base_psd)
    m_i07_psd["epistemic_boundary"]["grants_arkhe_authority"] = True
    _require(
        bool(list(psdl_validator.iter_errors(m_i07_psd))),
        "H-SA-I07 deve rejeitar grants_arkhe_authority=true",
    )
    m_i07_arb = copy.deepcopy(base_arb)
    m_i07_arb["capability"] = "exec:*"
    _require(
        bool(list(arb_validator.iter_errors(m_i07_arb))),
        "H-SA-I07 deve rejeitar campo capability",
    )

    # H-SA-I08: proibido authority_grant ou ack_implies_verified=true
    m_i08_psd = copy.deepcopy(base_psd)
    m_i08_psd["epistemic_boundary"]["ack_implies_verified"] = True
    _require(
        bool(list(psdl_validator.iter_errors(m_i08_psd))),
        "H-SA-I08 deve rejeitar ack_implies_verified=true",
    )
    m_i08_arb = copy.deepcopy(base_arb)
    m_i08_arb["authority_grant"] = "root"
    _require(
        bool(list(arb_validator.iter_errors(m_i08_arb))),
        "H-SA-I08 deve rejeitar campo authority_grant",
    )

    # H-SA-I10: INSUFFICIENT_EVALUATION, telemetry_timeout=true e evaluation_complete=false impõem desfecho fail-closed
    m_i10_bad = copy.deepcopy(base_arb)
    m_i10_bad["evaluation_status"] = "INSUFFICIENT_EVALUATION"
    m_i10_bad["arbitration_outcome"] = "CONTESTED"
    _require(
        bool(list(arb_validator.iter_errors(m_i10_bad))),
        "H-SA-I10 deve rejeitar INSUFFICIENT_EVALUATION com arbitration_outcome=CONTESTED",
    )
    m_i10_valid = copy.deepcopy(base_arb)
    m_i10_valid["evaluation_status"] = "INSUFFICIENT_EVALUATION"
    m_i10_valid["arbitration_outcome"] = "INSUFFICIENT_EVALUATION"
    _require(
        not list(arb_validator.iter_errors(m_i10_valid)),
        "H-SA-I10 deve aceitar INSUFFICIENT_EVALUATION com desfecho fail-closed",
    )

    # Base sem contradições para provar que a rejeição decorre estritamente de telemetry_timeout/evaluation_complete
    clean_consensus = copy.deepcopy(base_arb)
    clean_consensus["contradiction_ledger"] = []
    clean_consensus["arbitration_outcome"] = "CONSENSUS"
    clean_consensus["evaluation_status"] = "SUFFICIENT_EVALUATION"
    clean_consensus["telemetry_timeout"] = False
    clean_consensus["evaluation_complete"] = True
    _require(
        not list(arb_validator.iter_errors(clean_consensus)),
        "baseline limpo com CONSENSUS, telemetry_timeout=false e evaluation_complete=true deve ser aceito",
    )

    m_timeout_consensus = copy.deepcopy(clean_consensus)
    m_timeout_consensus["telemetry_timeout"] = True
    _require(
        bool(list(arb_validator.iter_errors(m_timeout_consensus))),
        "telemetry_timeout=true com arbitration_outcome=CONSENSUS deve ser rejeitado fail-closed",
    )
    m_timeout_sufficient = copy.deepcopy(clean_consensus)
    m_timeout_sufficient["telemetry_timeout"] = True
    m_timeout_sufficient["arbitration_outcome"] = "INSUFFICIENT_EVALUATION"
    _require(
        bool(list(arb_validator.iter_errors(m_timeout_sufficient))),
        "telemetry_timeout=true com evaluation_status=SUFFICIENT_EVALUATION deve ser rejeitado fail-closed",
    )
    m_timeout_valid = copy.deepcopy(clean_consensus)
    m_timeout_valid["telemetry_timeout"] = True
    m_timeout_valid["evaluation_status"] = "INSUFFICIENT_EVALUATION"
    m_timeout_valid["arbitration_outcome"] = "INSUFFICIENT_EVALUATION"
    _require(
        not list(arb_validator.iter_errors(m_timeout_valid)),
        "telemetry_timeout=true com evaluation_status=INSUFFICIENT_EVALUATION e desfecho fail-closed deve ser aceito",
    )

    m_incomplete_consensus = copy.deepcopy(clean_consensus)
    m_incomplete_consensus["evaluation_complete"] = False
    _require(
        bool(list(arb_validator.iter_errors(m_incomplete_consensus))),
        "evaluation_complete=false com arbitration_outcome=CONSENSUS deve ser rejeitado fail-closed",
    )
    m_incomplete_sufficient = copy.deepcopy(clean_consensus)
    m_incomplete_sufficient["evaluation_complete"] = False
    m_incomplete_sufficient["arbitration_outcome"] = "REJECTED_FAIL_CLOSED"
    _require(
        bool(list(arb_validator.iter_errors(m_incomplete_sufficient))),
        "evaluation_complete=false com evaluation_status=SUFFICIENT_EVALUATION deve ser rejeitado fail-closed",
    )
    m_incomplete_valid = copy.deepcopy(clean_consensus)
    m_incomplete_valid["evaluation_complete"] = False
    m_incomplete_valid["evaluation_status"] = "INSUFFICIENT_EVALUATION"
    m_incomplete_valid["arbitration_outcome"] = "REJECTED_FAIL_CLOSED"
    _require(
        not list(arb_validator.iter_errors(m_incomplete_valid)),
        "evaluation_complete=false com evaluation_status=INSUFFICIENT_EVALUATION e REJECTED_FAIL_CLOSED deve ser aceito",
    )

    # H-SA-I11: política fail-closed de avaliação em PSDL não pode ser relaxada
    m_i11 = copy.deepcopy(base_psd)
    m_i11["evaluation_policy"]["unknown_claim_behavior"] = "ACCEPT_BY_DEFAULT"
    _require(
        bool(list(psdl_validator.iter_errors(m_i11))),
        "H-SA-I11 deve rejeitar unknown_claim_behavior != INSUFFICIENT_EVALUATION",
    )

    # H-SA-I12: proibido authorization, IMPLEMENTATION_AUTHORIZED e FREEZE_AUTHORIZED
    m_i12_authz = copy.deepcopy(base_arb)
    m_i12_authz["authorization"] = "allow"
    _require(
        bool(list(arb_validator.iter_errors(m_i12_authz))),
        "H-SA-I12 deve rejeitar campo authorization",
    )
    m_i12_impl = copy.deepcopy(base_psd)
    m_i12_impl["epistemic_boundary"]["implementation_lock"] = "IMPLEMENTATION_AUTHORIZED"
    _require(
        bool(list(psdl_validator.iter_errors(m_i12_impl))),
        "H-SA-I12 deve rejeitar IMPLEMENTATION_AUTHORIZED",
    )
    m_i12_freeze = copy.deepcopy(base_psd)
    m_i12_freeze["epistemic_boundary"]["freeze_lock"] = "FREEZE_AUTHORIZED"
    _require(
        bool(list(psdl_validator.iter_errors(m_i12_freeze))),
        "H-SA-I12 deve rejeitar FREEZE_AUTHORIZED",
    )


def evaluate_arbitration_record_pqc_policy(record: dict[str, Any]) -> None:
    """Avalia fail-closed a regra AOS-PQC-TRANSITION-POLICY-v0.1 sobre ArbitrationRecord."""
    recorded_at = record.get("recorded_at_utc", "")
    signature = record.get("signature")
    if (
        isinstance(recorded_at, str)
        and isinstance(signature, dict)
        and recorded_at >= "2028-01-01T00:00:00Z"
        and signature.get("signature_profile") == "ED25519"
    ):
        raise ValueError(
            "ED25519_SIGN_DISALLOWED_POST_2028: ED25519 isolado proibido em recorded_at_utc >= 2028-01-01T00:00:00Z"
        )


def _validate_arbitration_pqc_standard_identifiers_strict(
    arb_schema: dict[str, Any],
    c14n_profile: dict[str, Any],
) -> None:
    """Valida paridade fail-closed de x-aos-contract.standard_identifiers (oid/iana/cyclonedx)."""
    contract_meta = arb_schema.get("x-aos-contract")
    if not isinstance(contract_meta, dict):
        raise ValueError("FAIL_CLOSED: x-aos-contract ausente em ArbitrationRecord schema")

    std_ids = contract_meta.get("standard_identifiers")
    if not isinstance(std_ids, dict):
        raise ValueError(
            "FAIL_CLOSED: x-aos-contract.standard_identifiers obrigatório ausente em ArbitrationRecord schema"
        )

    expected_std_ids = c14n_profile.get("signature_profiles", {}).get("standard_identifiers")
    if not isinstance(expected_std_ids, dict):
        raise ValueError(
            "FAIL_CLOSED: signature_profiles.standard_identifiers ausente em AOS-JSON-C14N-1-PROFILE.json"
        )

    for profile in REQUIRED_PQC_SIGNATURE_PROFILES:
        entry = std_ids.get(profile)
        if not isinstance(entry, dict):
            raise ValueError(
                f"FAIL_CLOSED: perfil '{profile}' ausente em standard_identifiers de ArbitrationRecord"
            )
        expected_entry = expected_std_ids.get(profile)
        if not isinstance(expected_entry, dict):
            raise ValueError(
                f"FAIL_CLOSED: perfil '{profile}' ausente em standard_identifiers de AOS-JSON-C14N-1-PROFILE.json"
            )
        for key in REQUIRED_PQC_STANDARD_ID_KEYS:
            val = entry.get(key)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(
                    f"FAIL_CLOSED: identificador '{key}' ausente ou vazio em standard_identifiers.{profile}"
                )
            if val != expected_entry.get(key):
                raise ValueError(
                    f"FAIL_CLOSED: divergência em standard_identifiers.{profile}.{key}: "
                    f"obtido={val!r}, esperado={expected_entry.get(key)!r}"
                )


def test_arbitration_record_pqc_transition_policy_and_signature_envelope() -> None:
    """Valida SignatureEnvelope (3 perfis), standard_identifiers (oid/iana/cyclonedx), pqc_transition_policy_ref e corte fail-closed 2028-01-01."""
    arb_schema = _load_json(ARB_SCHEMA_PATH)
    c14n_profile = _load_json(C14N_PROFILE_PATH)
    arb_validator = _build_validator(arb_schema)
    fixtures = _load_json(FIXTURES_PATH)
    base_arb = copy.deepcopy(fixtures["arbitration_record_fixtures"][0])

    # 1. Referência imutável a AOS-PQC-TRANSITION-POLICY-v0.1, tabela standard_identifiers e substituição de Ed25519SignatureEnvelope
    refs = arb_schema["x-aos-contract"]["immutable_contract_refs"]
    _require(
        refs["pqc_transition_policy_ref"]
        == "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json",
        f"pqc_transition_policy_ref inesperado: {refs.get('pqc_transition_policy_ref')!r}",
    )
    _validate_arbitration_pqc_standard_identifiers_strict(arb_schema, c14n_profile)

    # Negativos fail-closed: remoção ou divergência de oid/iana/cyclonedx em standard_identifiers
    missing_std_ids = copy.deepcopy(arb_schema)
    missing_std_ids["x-aos-contract"].pop("standard_identifiers", None)
    with pytest.raises(ValueError, match="standard_identifiers obrigatório ausente"):
        _validate_arbitration_pqc_standard_identifiers_strict(missing_std_ids, c14n_profile)

    for profile in REQUIRED_PQC_SIGNATURE_PROFILES:
        for key in REQUIRED_PQC_STANDARD_ID_KEYS:
            tampered_missing = copy.deepcopy(arb_schema)
            tampered_missing["x-aos-contract"]["standard_identifiers"][profile].pop(key, None)
            with pytest.raises(ValueError, match=f"identificador '{key}' ausente"):
                _validate_arbitration_pqc_standard_identifiers_strict(
                    tampered_missing, c14n_profile
                )

    tampered_oid = copy.deepcopy(arb_schema)
    tampered_oid["x-aos-contract"]["standard_identifiers"]["ML_DSA_65"]["oid"] = (
        "2.16.840.1.101.3.4.3.99"
    )
    with pytest.raises(ValueError, match="divergência em standard_identifiers\\.ML_DSA_65\\.oid"):
        _validate_arbitration_pqc_standard_identifiers_strict(tampered_oid, c14n_profile)
    _require(
        "Ed25519SignatureEnvelope" not in arb_schema["$defs"],
        "Ed25519SignatureEnvelope não deve permanecer em $defs",
    )
    _require("SignatureEnvelope" in arb_schema["$defs"], "SignatureEnvelope ausente em $defs")
    _require(
        arb_schema["$defs"]["SignatureProfile"]["enum"]
        == [
            "ED25519",
            "ML_DSA_65",
            "HYBRID_ED25519_ML_DSA_65",
        ],
        f"SignatureProfile.enum inesperado: {arb_schema['$defs']['SignatureProfile']['enum']!r}",
    )

    # 2. Pré-corte (2027-12-31T23:59:59Z): ED25519 ainda permitido
    pre_cutoff = copy.deepcopy(base_arb)
    pre_cutoff["recorded_at_utc"] = "2027-12-31T23:59:59Z"
    _require(
        not list(arb_validator.iter_errors(pre_cutoff)),
        "ED25519 em 2027-12-31T23:59:59Z (pré-corte) deve ser aceito",
    )
    evaluate_arbitration_record_pqc_policy(pre_cutoff)

    # 3. Negativo obrigatório: ED25519 isolado em 2028-01-01T00:00:00Z deve falhar fechado no schema e no avaliador
    post_cutoff_ed25519 = copy.deepcopy(base_arb)
    post_cutoff_ed25519["recorded_at_utc"] = "2028-01-01T00:00:00Z"
    schema_errors = list(arb_validator.iter_errors(post_cutoff_ed25519))
    _require(
        bool(schema_errors),
        "ED25519_SIGN_DISALLOWED_POST_2028: schema deve rejeitar ED25519 isolado em 2028-01-01T00:00:00Z",
    )
    with pytest.raises(ValueError, match="ED25519_SIGN_DISALLOWED_POST_2028"):
        evaluate_arbitration_record_pqc_policy(post_cutoff_ed25519)

    # 4. Pós-corte (2028-01-01T00:00:00Z): ML_DSA_65 e HYBRID_ED25519_ML_DSA_65 aceitos
    post_mldsa = copy.deepcopy(base_arb)
    post_mldsa["recorded_at_utc"] = "2028-01-01T00:00:00Z"
    post_mldsa["signature"] = {
        "signature_profile": "ML_DSA_65",
        "signer_id": "arkhe:verifier:psdl-independent-01",
        "public_key_hex": "a" * 3904,
        "signature_hex": "b" * 6618,
        "domain": "ARKHE-OS:AOS-UCF-ARBITRATION-RECORD",
        "contract_version": "0.1.0",
    }
    _require(
        not list(arb_validator.iter_errors(post_mldsa)),
        "ML_DSA_65 deve ser aceito em 2028-01-01T00:00:00Z",
    )
    evaluate_arbitration_record_pqc_policy(post_mldsa)

    post_hybrid = copy.deepcopy(base_arb)
    post_hybrid["recorded_at_utc"] = "2028-01-01T00:00:00Z"
    post_hybrid["signature"] = {
        "signature_profile": "HYBRID_ED25519_ML_DSA_65",
        "signer_id": "arkhe:verifier:psdl-independent-01",
        "ed25519_public_key_hex": "c" * 64,
        "ed25519_signature_hex": "d" * 128,
        "ml_dsa_65_public_key_hex": "e" * 3904,
        "ml_dsa_65_signature_hex": "f" * 6618,
        "acceptance_policy": "BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED",
        "domain": "ARKHE-OS:AOS-UCF-ARBITRATION-RECORD",
        "contract_version": "0.1.0",
    }
    _require(
        not list(arb_validator.iter_errors(post_hybrid)),
        "HYBRID_ED25519_ML_DSA_65 deve ser aceito em 2028-01-01T00:00:00Z",
    )
    evaluate_arbitration_record_pqc_policy(post_hybrid)

    # 5. Proibição absoluta de capability/authorization dentro de SignatureEnvelope
    for field_name in ("capability", "authorization"):
        bad_sig_mldsa = copy.deepcopy(post_mldsa)
        bad_sig_mldsa["signature"][field_name] = "forbidden"
        _require(
            bool(list(arb_validator.iter_errors(bad_sig_mldsa))),
            f"SignatureEnvelope (ML_DSA_65) deve rejeitar campo '{field_name}'",
        )
        bad_sig_hybrid = copy.deepcopy(post_hybrid)
        bad_sig_hybrid["signature"][field_name] = "forbidden"
        _require(
            bool(list(arb_validator.iter_errors(bad_sig_hybrid))),
            f"SignatureEnvelope (HYBRID) deve rejeitar campo '{field_name}'",
        )


def _validate_catalog_psdl_cross_digests(
    catalog: dict[str, Any],
    fixtures: dict[str, Any],
    excluded_fields: list[str],
) -> tuple[int, int]:
    """Verifica paridade estrita de declaration_digest entre catálogo UCF e fixtures PSDL."""
    psds_by_id = {p["psd_id"]: p for p in fixtures["positive_psds"]}
    recomputed_by_id = {
        psd_id: f"sha256:{compute_aos_c14n_digest(psd, excluded_fields)}"
        for psd_id, psd in psds_by_id.items()
    }

    h0_by_protocol: dict[str, dict[str, Any]] = {}
    pending_count = 0
    matched_psd_ids: set[str] = set()

    for rec in catalog["protocols"]:
        pid = rec["protocol_id"]
        conf_state = rec["conformance_state"]
        psd_ref = rec["psd_ref"]
        if conf_state == "DISCOVERED":
            psd_id = psd_ref.get("psd_id")
            if psd_id not in psds_by_id:
                raise ValueError(f"psd_id '{psd_id}' de '{pid}' ausente nas fixtures PSDL")
            fixture_psd = psds_by_id[psd_id]
            if fixture_psd["protocol_id"] != pid:
                raise ValueError(
                    f"protocol_id divergente em '{psd_id}': catálogo={pid}, fixture={fixture_psd['protocol_id']}"
                )
            if psd_ref["declaration_digest"] != recomputed_by_id[psd_id]:
                raise ValueError(
                    f"declaration_digest divergente em '{psd_id}' ({pid}): "
                    f"catálogo={psd_ref['declaration_digest']}, recomputado={recomputed_by_id[psd_id]}"
                )
            ev = rec.get("homologation_evidence") or {}
            if ev.get("achieved_stage") != "H0":
                raise ValueError(f"registro '{pid}' em DISCOVERED deve declarar achieved_stage=H0")
            h0_by_protocol[pid] = rec
            matched_psd_ids.add(psd_id)
        elif conf_state == "NOT_ASSESSED":
            if psd_ref != {"status": "PENDING_PSD"}:
                raise ValueError(f"registro '{pid}' em NOT_ASSESSED deve manter PENDING_PSD")
            pending_count += 1
        else:
            raise ValueError(f"estado conformance_state não autorizado para '{pid}': {conf_state}")

    # Verifica TAX-CORR-16 (C2PA / PSDL-T012)
    c2pa_entries = [
        c for c in catalog["taxonomic_corrections"] if c.get("correction_id") == "TAX-CORR-16"
    ]
    if len(c2pa_entries) != 1:
        raise ValueError("TAX-CORR-16 (C2PA) ausente ou duplicado")
    c2pa_ref = c2pa_entries[0]["psd_ref"]
    c2pa_psd_id = c2pa_ref["psd_id"]
    if c2pa_psd_id != "PSDL-T012":
        raise ValueError(f"TAX-CORR-16 deve vincular PSDL-T012, obtido {c2pa_psd_id}")
    if c2pa_ref["declaration_digest"] != recomputed_by_id[c2pa_psd_id]:
        raise ValueError("declaration_digest divergente em TAX-CORR-16 (C2PA / PSDL-T012)")
    matched_psd_ids.add(c2pa_psd_id)

    if matched_psd_ids != set(psds_by_id.keys()):
        missing = sorted(set(psds_by_id.keys()) - matched_psd_ids)
        raise ValueError(f"PSDs positivas sem vínculo no catálogo UCF: {missing}")

    # Todos os 5 casos IoT & Telemetria devem estar 100% homologados em H0
    for case in catalog["iot_telemetry_cases"]:
        for pid in case["protocol_ids"]:
            if pid not in h0_by_protocol:
                raise ValueError(
                    f"caso {case['case_id']} referencia protocolo '{pid}' ainda não homologado em H0"
                )

    return len(h0_by_protocol), pending_count


def test_catalog_psdl_cross_digest_verification_and_iot_wave2_fail_closed() -> None:
    """Valida Ondas 1–5 H0 (138/138 = 100%, 0 NOT_ASSESSED, 0 R4/P8/UCF-FIN pendentes, 16/16 taxonomia) e verificação cruzada fail-closed de digests."""
    psdl_schema = _load_json(PSDL_SCHEMA_PATH)
    excluded = psdl_schema["x-aos-contract"]["digest_contract"]["excluded_fields"]
    fixtures = _load_json(FIXTURES_PATH)
    catalog = _load_json(CATALOG_PATH)

    h0_count, pending_count = _validate_catalog_psdl_cross_digests(catalog, fixtures, excluded)
    _require(h0_count == 138, f"esperados 138 protocolos H0, obtidos {h0_count}")
    _require(pending_count == 0, f"esperados 0 protocolos pendentes, obtidos {pending_count}")

    protocols_by_id = {p["protocol_id"]: p for p in catalog["protocols"]}
    psds_by_id = {p["psd_id"]: p for p in fixtures["positive_psds"]}

    for pid, expected_psd_id in EXPECTED_WAVE2_IOT_TELEMETRY_BINDINGS:
        rec = protocols_by_id[pid]
        _require(
            rec["documentary_state"] == "PROFILE_SPECIFIED",
            f"documentary_state inesperado para {pid}: {rec['documentary_state']!r}",
        )
        _require(
            rec["conformance_state"] == "DISCOVERED",
            f"conformance_state inesperado para {pid}: {rec['conformance_state']!r}",
        )
        _require(
            rec["psd_ref"]["psd_id"] == expected_psd_id,
            f"psd_id inesperado para {pid}: {rec['psd_ref']['psd_id']!r} != {expected_psd_id!r}",
        )
        _require(
            rec["homologation_evidence"]["achieved_stage"] == "H0",
            f"achieved_stage inesperado para {pid}: {rec['homologation_evidence']['achieved_stage']!r}",
        )

    # Onda 3: 0 protocolos R4 em NOT_ASSESSED (27/27 promovidos a H0)
    r4_protocols = [p for p in catalog["protocols"] if "R4" in p["operation_classes"]]
    _require(
        len(r4_protocols) == 27,
        f"esperados 27 protocolos R4 no catálogo UCF, obtidos {len(r4_protocols)}",
    )
    r4_not_assessed = [
        p["protocol_id"] for p in r4_protocols if p["conformance_state"] != "DISCOVERED"
    ]
    _require(not r4_not_assessed, f"protocolos R4 ainda em NOT_ASSESSED: {r4_not_assessed}")

    # Onda 3: PSDs R4 explicitam FINALIZED + confirmação independente (UCF-I30) e DENY_BY_OMISSION + quórum (UCF-I33..I34)
    for psd_id in EXPECTED_WAVE3_R4_PSDS:
        psd = psds_by_id[psd_id]
        finality = psd["semantic_claims"]["finality_semantics"]
        failure = psd["semantic_claims"]["failure_semantics"]
        _require(
            "FINALIZED" in finality and "UCF-I30" in finality,
            f"{psd_id} deve explicitar FINALIZED + confirmação independente (UCF-I30)",
        )
        _require(
            "DENY_BY_OMISSION" in failure and "quórum" in failure and "UCF-I33..I34" in failure,
            f"{psd_id} deve explicitar DENY_BY_OMISSION + quórum sob partição (UCF-I33..I34)",
        )

    # Onda 3: 16/16 correções taxonômicas (Seção 6) com PSD verificada
    verified_tax_corrs = 0
    for corr in catalog["taxonomic_corrections"]:
        cid = corr["correction_id"]
        if cid == "TAX-CORR-16":
            _require(
                corr["psd_ref"]["psd_id"] == "PSDL-T012",
                f"TAX-CORR-16 deve vincular PSDL-T012, obtido {corr['psd_ref']['psd_id']!r}",
            )
            _require(
                corr["psd_ref"]["declaration_digest"]
                == psds_by_id["PSDL-T012"]["declaration_digest"],
                "declaration_digest divergente em TAX-CORR-16 (PSDL-T012)",
            )
            verified_tax_corrs += 1
        else:
            pid = corr["catalog_protocol_id"]
            rec = protocols_by_id[pid]
            _require(rec["conformance_state"] == "DISCOVERED", f"{cid} ({pid}) não está em H0")
            psd_id = rec["psd_ref"]["psd_id"]
            _require(
                rec["psd_ref"]["declaration_digest"] == psds_by_id[psd_id]["declaration_digest"],
                f"declaration_digest divergente em {cid} ({pid}/{psd_id})",
            )
            verified_tax_corrs += 1
    _require(
        verified_tax_corrs == 16,
        f"esperadas 16 correções taxonômicas verificadas, obtidas {verified_tax_corrs}",
    )

    # Onda 3: DIDComm (PSDL-T046) explicita restrição authcrypt de UCF-I38
    didcomm_psd = psds_by_id["PSDL-T046"]
    _require(
        didcomm_psd["protocol_id"] == "UCF-ID-006",
        f"PSDL-T046 deve referenciar UCF-ID-006, obtido {didcomm_psd['protocol_id']!r}",
    )
    _require(
        "authcrypt" in didcomm_psd["semantic_claims"]["identity_semantics"],
        "PSDL-T046 (DIDComm) deve explicitar restrição authcrypt",
    )
    _require(
        "UCF-I38" in didcomm_psd["semantic_claims"]["identity_semantics"],
        "PSDL-T046 (DIDComm) deve referenciar UCF-I38 em identity_semantics",
    )

    # Negativo fail-closed: adulteração de digest em protocolo da Onda 2 (OTLP / PSDL-T018)
    tampered_catalog = copy.deepcopy(catalog)
    for rec in tampered_catalog["protocols"]:
        if rec["protocol_id"] == "UCF-OBS-001":
            rec["psd_ref"]["declaration_digest"] = "sha256:" + ("0" * 63) + "1"
            break
    with pytest.raises(ValueError, match="declaration_digest divergente"):
        _validate_catalog_psdl_cross_digests(tampered_catalog, fixtures, excluded)

    # Negativo fail-closed: adulteração de digest em TAX-CORR-16 (C2PA / PSDL-T012)
    tampered_c2pa = copy.deepcopy(catalog)
    for corr in tampered_c2pa["taxonomic_corrections"]:
        if corr["correction_id"] == "TAX-CORR-16":
            corr["psd_ref"]["declaration_digest"] = "sha256:" + ("f" * 64)
            break
    with pytest.raises(ValueError, match="TAX-CORR-16"):
        _validate_catalog_psdl_cross_digests(tampered_c2pa, fixtures, excluded)

    # Negativo fail-closed: adulteração de 1 caractere no declaration_digest de uma fixture PSDL
    drifted_fixture = copy.deepcopy(fixtures)
    drifted_fixture["positive_psds"][3]["declaration_digest"] = _flip_last_hex_char(
        fixtures["positive_psds"][3]["declaration_digest"]
    )
    with pytest.raises(ValueError, match="divergência de declaration_digest"):
        validate_catalog_psdl_cross_refs(catalog, drifted_fixture)


def test_catalog_psdl_cross_reference_and_digests() -> None:
    """Valida Onda 5 H0 (138/138 = 100% em H0, 0 NOT_ASSESSED, 139/139 self-digests AOS-JSON-C14N-1, EV-H-01/02/13 e desambiguação Syslog RFC 5424)."""
    psdl_schema = _load_json(PSDL_SCHEMA_PATH)
    excluded = psdl_schema["x-aos-contract"]["digest_contract"]["excluded_fields"]
    fixtures = _load_json(FIXTURES_PATH)
    catalog = _load_json(CATALOG_PATH)

    h0_count, pending_count = _validate_catalog_psdl_cross_digests(catalog, fixtures, excluded)
    _require(
        h0_count == 138,
        f"Onda 5 H0 deve conter exatamente 138/138 (100%) protocolos em H0, obtidos {h0_count}",
    )
    _require(
        pending_count == 0,
        f"Onda 5 H0 exige 0 protocolos em NOT_ASSESSED, obtidos {pending_count}",
    )

    # 100% de H-SA-I02 (R2–R4): 0 protocolos R4, R3 ou R2 em NOT_ASSESSED
    r2_r4_not_assessed = [
        p["protocol_id"]
        for p in catalog["protocols"]
        if any(r in p["operation_classes"] for r in ("R2", "R3", "R4"))
        and p["conformance_state"] != "DISCOVERED"
    ]
    _require(
        not r2_r4_not_assessed,
        f"Onda 5 H0 exige 0 protocolos R2–R4 em NOT_ASSESSED (100% H-SA-I02): {r2_r4_not_assessed}",
    )

    # 100% de P8 (17/17 P8/UCF-ID-*) e 100% de UCF-FIN (4/4) promovidos a H0 (0 em NOT_ASSESSED)
    p8_not_assessed = [
        p["protocol_id"]
        for p in catalog["protocols"]
        if (p["layer"] == "P8" or p["domain"] == "UCF-ID")
        and p["conformance_state"] != "DISCOVERED"
    ]
    _require(not p8_not_assessed, f"protocolos P8/UCF-ID ainda em NOT_ASSESSED: {p8_not_assessed}")

    fin_protocols = [p for p in catalog["protocols"] if p["domain"] == "UCF-FIN"]
    _require(
        len(fin_protocols) == 4, f"esperados 4 protocolos UCF-FIN, obtidos {len(fin_protocols)}"
    )
    fin_not_assessed = [
        p["protocol_id"] for p in fin_protocols if p["conformance_state"] != "DISCOVERED"
    ]
    _require(not fin_not_assessed, f"protocolos UCF-FIN ainda em NOT_ASSESSED: {fin_not_assessed}")

    # Evidências obrigatórias H0 (EV-H-01, EV-H-02, EV-H-13) e paridade de digest em todos os 83 protocolos H0
    required_h0_evidence = {"EV-H-01", "EV-H-02", "EV-H-13"}
    psds_by_id = {p["psd_id"]: p for p in fixtures["positive_psds"]}
    for rec in catalog["protocols"]:
        if rec["conformance_state"] != "DISCOVERED":
            continue
        pid = rec["protocol_id"]
        ev = rec.get("homologation_evidence") or {}
        ev_ids = set(ev.get("evidence_ids") or [])
        _require(
            required_h0_evidence.issubset(ev_ids),
            f"{pid} em H0 omite evidências obrigatórias {sorted(required_h0_evidence - ev_ids)}",
        )
        psd_id = rec["psd_ref"]["psd_id"]
        expected_digest = f"sha256:{compute_aos_c14n_digest(psds_by_id[psd_id], excluded)}"
        _require(
            rec["psd_ref"]["declaration_digest"] == expected_digest
            and ev.get("artifact_digest") == expected_digest,
            f"digest divergente sob AOS-JSON-C14N-1 em {pid}/{psd_id}",
        )

    # Onda 4 P8 (PSDL-T053..T061): vínculo AOS-PQC-TRANSITION-POLICY-v0.1 (2028-01-01), VERIFIED_IN_SCOPE (UCF-I29) e UCF-I38
    for psd_id in EXPECTED_WAVE4_P8_PSDS:
        psd = psds_by_id[psd_id]
        id_sem = psd["semantic_claims"]["identity_semantics"]
        _require(
            "AOS-PQC-TRANSITION-POLICY-v0.1" in id_sem and "2028-01-01" in id_sem,
            f"{psd_id} (P8) deve explicitar vínculo AOS-PQC-TRANSITION-POLICY-v0.1 (2028-01-01)",
        )
        _require(
            "VERIFIED_IN_SCOPE" in id_sem and "UCF-I29" in id_sem,
            f"{psd_id} (P8) deve explicitar VERIFIED_IN_SCOPE (UCF-I29)",
        )
        _require(
            "authcrypt" in id_sem and "DIDComm" in id_sem and "UCF-I38" in id_sem,
            f"{psd_id} (P8) deve explicitar proibição de authcrypt fora de DIDComm (UCF-I38)",
        )

    # Onda 4 UCF-P2P (PSDL-T076..T084): finality_profile explícito (UCF-I30) e safe_level_available sem invenção
    for psd_id in EXPECTED_WAVE4_P2P_PSDS:
        psd = psds_by_id[psd_id]
        finality = psd["semantic_claims"]["finality_semantics"]
        _require(
            "finality_profile" in finality and "UCF-I30" in finality and "FINALIZED" in finality,
            f"{psd_id} (UCF-P2P) deve explicitar finality_profile e FINALIZED (UCF-I30)",
        )
        expected_safe_flag = (
            "safe_level_available=true" if psd_id == "PSDL-T084" else "safe_level_available=false"
        )
        _require(
            expected_safe_flag in finality,
            f"{psd_id} (UCF-P2P) deve declarar explicitamente {expected_safe_flag} sem invenção",
        )

    # Onda 5A R3 (PSDL-T085..T098): FINALIZED + confirmação independente (UCF-I30)
    for psd_id in EXPECTED_WAVE5A_R3_PSDS:
        psd = psds_by_id[psd_id]
        finality = psd["semantic_claims"]["finality_semantics"]
        _require(
            "FINALIZED" in finality and "UCF-I30" in finality,
            f"{psd_id} (Onda 5A R3) deve explicitar FINALIZED e confirmação independente (UCF-I30)",
        )

    # Onda 5A UCF-P2P R2 (PSDL-T113..T124): finality_profile explícito (UCF-I30) e safe_level_available=false sem invenção
    for psd_id in EXPECTED_WAVE5A_P2P_R2_PSDS:
        psd = psds_by_id[psd_id]
        finality = psd["semantic_claims"]["finality_semantics"]
        _require(
            "finality_profile" in finality
            and "UCF-I30" in finality
            and "safe_level_available=false" in finality,
            f"{psd_id} (Onda 5A UCF-P2P R2) deve declarar finality_profile (UCF-I30) e safe_level_available=false",
        )

    # Onda 5: desambiguação explícita Syslog RFC 5424 entre UCF-OBS-004 (Logs / PSDL-T127)
    # e UCF-MSG-007 (Transporte de logs RFC 5425 / PSDL-T128)
    protocols_by_id = {p["protocol_id"]: p for p in catalog["protocols"]}
    obs_syslog = protocols_by_id["UCF-OBS-004"]
    msg_syslog = protocols_by_id["UCF-MSG-007"]
    _require(
        obs_syslog["name"] == "Syslog RFC 5424" and msg_syslog["name"] == "Syslog RFC 5424",
        "UCF-OBS-004 e UCF-MSG-007 devem manter o nome canônico 'Syslog RFC 5424'",
    )
    obs_psd_id = obs_syslog["psd_ref"]["psd_id"]
    msg_psd_id = msg_syslog["psd_ref"]["psd_id"]
    _require(
        obs_psd_id == "PSDL-T127" and msg_psd_id == "PSDL-T128" and obs_psd_id != msg_psd_id,
        f"Syslog RFC 5424 deve manter psd_id distintos (PSDL-T127 vs PSDL-T128), obtido {obs_psd_id!r} vs {msg_psd_id!r}",
    )
    obs_psd = psds_by_id[obs_psd_id]
    msg_psd = psds_by_id[msg_psd_id]
    _require(
        obs_psd["protocol_id"] == "UCF-OBS-004"
        and msg_psd["protocol_id"] == "UCF-MSG-007"
        and obs_psd["declaration_digest"] != msg_psd["declaration_digest"],
        "UCF-OBS-004 e UCF-MSG-007 devem possuir protocol_id e declaration_digest distintos",
    )
    _require(
        obs_psd["domain"] == "UCF-OBS"
        and msg_psd["domain"] == "UCF-MSG"
        and "RFC 5425" in msg_psd["version_profile"],
        "UCF-OBS-004 (Logs) e UCF-MSG-007 (Transporte RFC 5425) devem manter domínios e perfis distintos",
    )
    _require(
        "SYSLOG_OBS_EVENT_TRANSMISSION_DOES_NOT_PROVE_EXTERNAL_EFFECT_FINALITY"
        in obs_psd["epistemic_boundary"]["does_not_prove"]
        and "SYSLOG_OBSERVABILITY_LOG_IS_AUXILIARY_EVIDENCE_ONLY"
        in obs_psd["epistemic_boundary"]["does_not_prove"],
        "PSDL-T127 (UCF-OBS-004) deve explicitar em does_not_prove que log/telemetria jamais substitui confirmação de efeito",
    )
    _require(
        "SYSLOG_RFC5425_TLS_TRANSPORT_NEVER_SUBSTITUTES_EFFECT_CONFIRMATION"
        in msg_psd["epistemic_boundary"]["does_not_prove"],
        "PSDL-T128 (UCF-MSG-007) deve explicitar em does_not_prove que transporte de log jamais substitui confirmação de efeito",
    )


def _validate_modbus_audp_rtu_epistemic_lock(
    catalog: dict[str, Any],
    fixtures: dict[str, Any],
) -> None:
    """Valida fail-closed o perfil Modbus AUDP ↔ RTU e a trava epistêmica UCF-I30/UCF-I35."""
    protocols_by_id = {p["protocol_id"]: p for p in catalog["protocols"]}
    psds_by_id = {p["psd_id"]: p for p in fixtures["positive_psds"]}

    required_tokens = (
        "doi:10.3390/s25133861",
        "A_max = 2",
        "trust = NO_ANCHOR",
        "FINALIZED",
        "R3/R4",
        "UCF-I30",
        "UCF-I35",
    )

    for pid, psd_id in (("UCF-OT-002", "PSDL-T032"), ("UCF-OT-003", "PSDL-T033")):
        rec = protocols_by_id[pid]
        cat_blob = " ".join(
            [
                rec["finality_model"]["semantics"],
                rec["failure_semantics"]["behavior"],
                rec["known_limitations"],
            ]
        )
        for token in required_tokens:
            _require(
                token in cat_blob,
                f"FAIL_CLOSED: registro {pid} no Catálogo UCF omitiu trava Modbus AUDP-RTU '{token}'",
            )
        _require(
            "nem estado FINALIZED para efeitos R3/R4" in cat_blob,
            f"FAIL_CLOSED: registro {pid} no Catálogo UCF omitiu proibição explícita de FINALIZED para R3/R4",
        )

        psd = psds_by_id[psd_id]
        claims = psd["semantic_claims"]
        psd_blob = " ".join(
            [
                claims["delivery_semantics"],
                claims["finality_semantics"],
                claims["failure_semantics"],
            ]
        )
        for token in required_tokens:
            _require(
                token in psd_blob,
                f"FAIL_CLOSED: fixture {psd_id} ({pid}) omitiu trava Modbus AUDP-RTU '{token}'",
            )
        _require(
            "não confere estado FINALIZED" in claims["finality_semantics"]
            and "R3/R4" in claims["finality_semantics"],
            f"FAIL_CLOSED: fixture {psd_id} ({pid}) omitiu proibição explícita de FINALIZED para R3/R4",
        )
        does_not_prove = psd["epistemic_boundary"]["does_not_prove"]
        _require(
            "MODBUS_AUDP_RTU_DOES_NOT_CONFER_AUTHENTICITY_TRUST_NO_ANCHOR_UCF_I35"
            in does_not_prove,
            f"FAIL_CLOSED: fixture {psd_id} omitiu trava trust=NO_ANCHOR em does_not_prove",
        )
        _require(
            "MODBUS_AUDP_RTU_DOES_NOT_PREVENT_SPOOFING_OR_REPLAY_OR_GRANT_R3_R4_FINALIZED_UCF_I30"
            in does_not_prove,
            f"FAIL_CLOSED: fixture {psd_id} omitiu trava anti-spoofing/replay e R3/R4 FINALIZED em does_not_prove",
        )


def _validate_arbitration_pqc_standard_identifiers(
    arb_schema: dict[str, Any],
    c14n_profile: dict[str, Any],
    manifest_schema: dict[str, Any],
) -> None:
    """Valida paridade exata de oid/iana/cyclonedx entre ArbitrationRecord, C14N Profile e AdapterManifest."""
    arb_ids = arb_schema.get("x-aos-contract", {}).get("standard_identifiers")
    _require(
        isinstance(arb_ids, dict),
        "FAIL_CLOSED: x-aos-contract.standard_identifiers ausente em ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1.schema.json",
    )
    profile_ids = c14n_profile["signature_profiles"]["standard_identifiers"]
    manifest_ids = manifest_schema["x-aos-contract"]["standard_identifiers"]

    expected_profiles = ("ED25519", "ML_DSA_65", "HYBRID_ED25519_ML_DSA_65")
    for sig_profile in expected_profiles:
        _require(
            sig_profile in arb_ids,
            f"FAIL_CLOSED: perfil '{sig_profile}' ausente em ArbitrationRecord standard_identifiers",
        )
        entry = arb_ids[sig_profile]
        for field in ("oid", "iana", "cyclonedx"):
            _require(
                isinstance(entry.get(field), str) and bool(entry[field].strip()),
                f"FAIL_CLOSED: campo '{field}' ausente ou vazio para '{sig_profile}' em ArbitrationRecord",
            )
        _require(
            entry == profile_ids[sig_profile],
            f"FAIL_CLOSED: divergência de standard_identifiers[{sig_profile!r}] entre ArbitrationRecord e AOS-JSON-C14N-1-PROFILE.json",
        )
        _require(
            entry == manifest_ids[sig_profile],
            f"FAIL_CLOSED: divergência de standard_identifiers[{sig_profile!r}] entre ArbitrationRecord e AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json",
        )


def test_modbus_audp_rtu_epistemic_lock_and_arbitration_pqc_identifiers() -> None:
    """Guarda consumidora fail-closed (python3 -O): Modbus AUDP ↔ RTU em UCF-OT-002/003 e PSDL-T032/T033 + PQC oid/iana/cyclonedx."""
    catalog = _load_json(CATALOG_PATH)
    fixtures = _load_json(FIXTURES_PATH)
    arb_schema = _load_json(ARB_SCHEMA_PATH)
    c14n_profile = _load_json(REPO_ROOT / "docs/contracts/AOS-JSON-C14N-1-PROFILE.json")
    manifest_schema = _load_json(
        REPO_ROOT / "docs/contracts/AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json"
    )

    _validate_modbus_audp_rtu_epistemic_lock(catalog, fixtures)
    _validate_arbitration_pqc_standard_identifiers(arb_schema, c14n_profile, manifest_schema)

    # Negativos fail-closed: remover doi:10.3390/s25133861 ou trust = NO_ANCHOR deve falhar
    drifted_catalog = copy.deepcopy(catalog)
    for rec in drifted_catalog["protocols"]:
        if rec["protocol_id"] == "UCF-OT-002":
            rec["finality_model"]["semantics"] = "sem doi"
            rec["failure_semantics"]["behavior"] = "sem doi"
            rec["known_limitations"] = "sem doi"
            break
    with pytest.raises(AssertionError, match="doi:10\\.3390/s25133861"):
        _validate_modbus_audp_rtu_epistemic_lock(drifted_catalog, fixtures)

    drifted_fixtures = copy.deepcopy(fixtures)
    for psd in drifted_fixtures["positive_psds"]:
        if psd["psd_id"] == "PSDL-T033":
            psd["semantic_claims"]["delivery_semantics"] = "sem ancora"
            psd["semantic_claims"]["finality_semantics"] = "sem ancora"
            psd["semantic_claims"]["failure_semantics"] = "sem ancora"
            break
    with pytest.raises(AssertionError, match="doi:10\\.3390/s25133861"):
        _validate_modbus_audp_rtu_epistemic_lock(catalog, drifted_fixtures)

    # Negativo fail-closed: remover oid/iana/cyclonedx de ArbitrationRecord deve falhar
    drifted_arb = copy.deepcopy(arb_schema)
    del drifted_arb["x-aos-contract"]["standard_identifiers"]["ML_DSA_65"]["oid"]
    with pytest.raises(AssertionError, match="campo 'oid' ausente"):
        _validate_arbitration_pqc_standard_identifiers(drifted_arb, c14n_profile, manifest_schema)


def test_verify_aos_json_c14n_1_regex_hardening_and_formal_tla2tools_pin() -> None:
    """Guarda fail-closed (python3 -O): exige âncoras \\A...\\Z + .fullmatch() em verify_aos_json_c14n_1.py e pin SHA-256 de tla2tools.jar em formal.yml."""
    verifier_path = REPO_ROOT / "tools/scripts/verify_aos_json_c14n_1.py"
    _require(verifier_path.is_file(), f"FAIL_CLOSED: validador ausente: {verifier_path}")
    verifier_src = verifier_path.read_text(encoding="utf-8")
    tree = ast.parse(verifier_src, filename=str(verifier_path))

    # 1. Extrai padrões re.compile(...) atribuídos a NAMESPACE_RE e SHA256_HEX_RE via AST
    compiled_patterns: dict[str, str] = {}
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id in {"NAMESPACE_RE", "SHA256_HEX_RE"}
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Attribute)
            and node.value.func.attr == "compile"
            and node.value.args
            and isinstance(node.value.args[0], ast.Constant)
            and isinstance(node.value.args[0].value, str)
        ):
            compiled_patterns[node.targets[0].id] = node.value.args[0].value

    valid_samples = {
        "NAMESPACE_RE": "org.arkhe",
        "SHA256_HEX_RE": "a" * 64,
    }
    for regex_name, valid_value in valid_samples.items():
        _require(
            regex_name in compiled_patterns,
            f"FAIL_CLOSED: {regex_name} ausente em {verifier_path}",
        )
        pattern = compiled_patterns[regex_name]
        _require(
            pattern.startswith(r"\A") and pattern.endswith(r"\Z"),
            f"FAIL_CLOSED: {regex_name} deve usar âncoras estritas \\A...\\Z, obtido {pattern!r}",
        )
        compiled = re.compile(pattern)
        _require(
            compiled.fullmatch(valid_value) is not None,
            f"FAIL_CLOSED: {regex_name} rejeitou entrada válida {valid_value!r}",
        )
        _require(
            compiled.match(f"{valid_value}\n") is None,
            f"FAIL_CLOSED: {regex_name}.match() aceitou trailing newline em {valid_value!r}",
        )
        _require(
            compiled.fullmatch(f"{valid_value}\n") is None,
            f"FAIL_CLOSED: {regex_name}.fullmatch() aceitou trailing newline em {valid_value!r}",
        )

    # 2. Exige chamadas exclusivas a .fullmatch() (zero .match()) sobre NAMESPACE_RE e SHA256_HEX_RE
    method_calls: dict[str, list[str]] = {"NAMESPACE_RE": [], "SHA256_HEX_RE": []}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in method_calls
        ):
            method_calls[node.func.value.id].append(node.func.attr)

    for regex_name, methods in method_calls.items():
        _require(
            "fullmatch" in methods,
            f"FAIL_CLOSED: {regex_name}.fullmatch() não encontrado em {verifier_path}",
        )
        _require(
            "match" not in methods,
            f"FAIL_CLOSED: uso legado {regex_name}.match() proibido em {verifier_path} (use .fullmatch())",
        )

    # 3. Paridade direta com o módulo importado quando `cryptography` estiver instalada
    try:
        tools_dir = str((REPO_ROOT / "tools/scripts").resolve())
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        from verify_aos_json_c14n_1 import NAMESPACE_RE, SHA256_HEX_RE

        _require(
            NAMESPACE_RE.match("org.arkhe\n") is None
            and NAMESPACE_RE.fullmatch("org.arkhe\n") is None,
            "FAIL_CLOSED: NAMESPACE_RE importado aceitou trailing newline",
        )
        _require(
            SHA256_HEX_RE.match(("a" * 64) + "\n") is None
            and SHA256_HEX_RE.fullmatch(("a" * 64) + "\n") is None,
            "FAIL_CLOSED: SHA256_HEX_RE importado aceitou trailing newline",
        )
    except ImportError:
        pass

    # 4. Pin de versão + verificação SHA-256 de tla2tools.jar em .github/workflows/formal.yml
    formal_workflow = REPO_ROOT / ".github/workflows/formal.yml"
    _require(formal_workflow.is_file(), f"FAIL_CLOSED: workflow ausente: {formal_workflow}")
    formal_text = formal_workflow.read_text(encoding="utf-8")

    _require(
        "releases/latest/download/tla2tools.jar" not in formal_text,
        "FAIL_CLOSED: download mutável /releases/latest/download/tla2tools.jar proibido em formal.yml",
    )
    version_match = re.search(r"(?m)^\s*TLA_VERSION:\s*(v[0-9]+\.[0-9]+\.[0-9]+)\s*$", formal_text)
    _require(
        version_match is not None,
        "FAIL_CLOSED: TLA_VERSION pinado ausente em .github/workflows/formal.yml",
    )
    sha_match = re.search(r"(?m)^\s*TLA2TOOLS_SHA256:\s*([0-9a-f]{64})\s*$", formal_text)
    _require(
        sha_match is not None,
        "FAIL_CLOSED: TLA2TOOLS_SHA256 (64 hex minúsculos) ausente em .github/workflows/formal.yml",
    )
    _require(
        "https://github.com/tlaplus/tlaplus/releases/download/${TLA_VERSION}/tla2tools.jar"
        in formal_text,
        "FAIL_CLOSED: URL versionada de tla2tools.jar com ${TLA_VERSION} ausente em formal.yml",
    )
    _require(
        'echo "${TLA2TOOLS_SHA256}  /tmp/tla2tools.jar" | sha256sum -c -' in formal_text,
        "FAIL_CLOSED: verificação obrigatória `sha256sum -c -` para /tmp/tla2tools.jar ausente em formal.yml",
    )


def test_no_assert_statements_and_contracts_guard_python_o_wiring() -> None:
    """Garante ausência total de `assert` nesta suíte e execução sob `python3 -O` em `contracts-guard.yml`."""
    self_path = Path(__file__).resolve()
    tree = ast.parse(self_path.read_text(encoding="utf-8"), filename=str(self_path))
    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    _require(
        not assert_lines,
        f"FAIL_CLOSED: instruções `assert` proibidas sob python3 -O encontradas nas linhas {assert_lines}",
    )

    _require(
        CONTRACTS_GUARD_WORKFLOW.is_file(),
        f"FAIL_CLOSED: workflow ausente: {CONTRACTS_GUARD_WORKFLOW}",
    )
    active_run_lines = [
        line.strip()
        for line in CONTRACTS_GUARD_WORKFLOW.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    _require(
        any(f"run: {REQUIRED_OPTIMIZED_PYTEST_CMD}" == line for line in active_run_lines),
        "FAIL_CLOSED: passo obrigatório sob python3 -O ausente em .github/workflows/contracts-guard.yml: "
        f"`{REQUIRED_OPTIMIZED_PYTEST_CMD}`",
    )


def test_c14n_verifier_regexes_reject_trailing_newline_and_enforce_ascii() -> None:
    """Garante que NAMESPACE_RE e SHA256_HEX_RE rejeitem `\\n` final com âncoras `\\A...\\Z` e `re.ASCII`."""
    tools_dir = str((REPO_ROOT / "tools/scripts").resolve())
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    from verify_aos_json_c14n_1 import NAMESPACE_RE, SHA256_HEX_RE

    _require(
        NAMESPACE_RE.fullmatch("org.arkhe.test") is not None,
        "FAIL_CLOSED: NAMESPACE_RE deveria aceitar namespace reverso válido 'org.arkhe.test'",
    )
    _require(
        NAMESPACE_RE.fullmatch("org.arkhe.test\n") is None,
        "FAIL_CLOSED: NAMESPACE_RE.fullmatch deve rejeitar '\\n' final em 'org.arkhe.test\\n'",
    )
    _require(
        NAMESPACE_RE.match("org.arkhe.test\n") is None,
        "FAIL_CLOSED: NAMESPACE_RE.match deve rejeitar '\\n' final (exige âncora \\Z em vez de $)",
    )
    _require(
        bool(NAMESPACE_RE.flags & re.ASCII),
        "FAIL_CLOSED: NAMESPACE_RE deve ser compilada com re.ASCII",
    )

    valid_sha256 = "a" * 64
    _require(
        SHA256_HEX_RE.fullmatch(valid_sha256) is not None,
        "FAIL_CLOSED: SHA256_HEX_RE deveria aceitar digest SHA-256 hexadecimal válido",
    )
    _require(
        SHA256_HEX_RE.fullmatch(valid_sha256 + "\n") is None,
        "FAIL_CLOSED: SHA256_HEX_RE.fullmatch deve rejeitar '\\n' final em digest SHA-256",
    )
    _require(
        SHA256_HEX_RE.match(valid_sha256 + "\n") is None,
        "FAIL_CLOSED: SHA256_HEX_RE.match deve rejeitar '\\n' final (exige âncora \\Z em vez de $)",
    )
    _require(
        bool(SHA256_HEX_RE.flags & re.ASCII),
        "FAIL_CLOSED: SHA256_HEX_RE deve ser compilada com re.ASCII",
    )


def test_formal_workflow_pins_tla2tools_version_and_sha256() -> None:
    """Garante versão fixada e verificação `sha256sum -c` para `tla2tools.jar` em `.github/workflows/formal.yml`."""
    _require(
        FORMAL_WORKFLOW.is_file(),
        f"FAIL_CLOSED: workflow formal ausente: {FORMAL_WORKFLOW}",
    )
    content = FORMAL_WORKFLOW.read_text(encoding="utf-8")
    _require(
        "/releases/latest/" not in content,
        "FAIL_CLOSED: .github/workflows/formal.yml não pode usar URL mutável '/releases/latest/'",
    )
    _require(
        "TLA_VERSION:" in content and "TLA2TOOLS_SHA256:" in content,
        "FAIL_CLOSED: .github/workflows/formal.yml deve fixar TLA_VERSION e TLA2TOOLS_SHA256",
    )
    _require(
        'echo "${TLA2TOOLS_SHA256}  /tmp/tla2tools.jar" | sha256sum -c -' in content,
        "FAIL_CLOSED: .github/workflows/formal.yml deve verificar /tmp/tla2tools.jar com `sha256sum -c -`",
    )


def _find_direct_json_loads_calls(tree: ast.AST) -> list[tuple[int, str]]:
    """Detecta chamadas diretas a `json.loads` / `json.load` (incluindo aliases) via AST."""
    json_aliases: set[str] = set()
    loads_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "json":
                    json_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "json":
            for alias in node.names:
                if alias.name in {"loads", "load"}:
                    loads_aliases.add(alias.asname or alias.name)

    violations: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in json_aliases
            and node.func.attr in {"loads", "load"}
        ):
            violations.append((node.lineno, f"{node.func.value.id}.{node.func.attr}"))
        elif isinstance(node.func, ast.Name) and node.func.id in loads_aliases:
            violations.append((node.lineno, node.func.id))
    return violations


def _imports_strict_json_f01_ssot(tree: ast.AST) -> bool:
    """Verifica via AST se o módulo importa `loads_strict_json_f01` do helper SSOT."""
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.ImportFrom)
            and node.module in {"_strict_json_f01", "scripts._strict_json_f01"}
            and any(alias.name == "loads_strict_json_f01" for alias in node.names)
        ):
            return True
    return False


def test_aos_verifiers_ast_guard_forbids_direct_json_loads_outside_strict_json_f01() -> None:
    """Guarda AST fail-closed: proíbe `json.loads` direto fora de `_strict_json_f01` nos verificadores AOS."""
    helper_path = REPO_ROOT / "scripts/_strict_json_f01.py"
    _require(helper_path.is_file(), f"FAIL_CLOSED: helper SSOT ausente: {helper_path}")
    helper_tree = ast.parse(helper_path.read_text(encoding="utf-8"), filename=str(helper_path))
    helper_asserts = [node.lineno for node in ast.walk(helper_tree) if isinstance(node, ast.Assert)]
    _require(
        not helper_asserts,
        f"FAIL_CLOSED: scripts/_strict_json_f01.py contém instruções assert nas linhas {helper_asserts}",
    )

    target_rel_paths = (
        "scripts/verify_aos_core_conformance.py",
        "tools/scripts/verify_aos_json_c14n_1.py",
    )
    for rel_path in target_rel_paths:
        verifier_path = REPO_ROOT / rel_path
        _require(verifier_path.is_file(), f"FAIL_CLOSED: verificador ausente: {verifier_path}")
        tree = ast.parse(verifier_path.read_text(encoding="utf-8"), filename=str(verifier_path))
        direct_calls = _find_direct_json_loads_calls(tree)
        _require(
            not direct_calls,
            f"FAIL_CLOSED: {rel_path} chama json.loads diretamente fora de _strict_json_f01 "
            f"nas linhas {direct_calls}",
        )
        _require(
            _imports_strict_json_f01_ssot(tree),
            f"FAIL_CLOSED: {rel_path} deve importar loads_strict_json_f01 de scripts/_strict_json_f01.py",
        )


@pytest.mark.parametrize(
    ("case_name", "raw_payload", "expected_code"),
    [
        ("nfc_key_collision", r'{"caf\u00e9": 1, "cafe\u0301": 2}', "REJECTED_NFC_KEY_COLLISION"),
        (
            "nested_nfc_key_collision",
            r'{"outer": {"caf\u00e9": 1, "cafe\u0301": 2}}',
            "REJECTED_NFC_KEY_COLLISION",
        ),
        ("ieee754_overflow_pos", '{"a": 1e309}', "REJECTED_NON_FINITE_NUMBER"),
        ("ieee754_overflow_neg", '{"a": -1e309}', "REJECTED_NON_FINITE_NUMBER"),
        ("utf8_surrogate_value", r'{"a": "\ud800"}', "REJECTED_LONE_SURROGATE"),
        ("utf8_surrogate_key", r'{"\ud800": 1}', "REJECTED_LONE_SURROGATE"),
        ("duplicate_key", '{"a": 1, "a": 2}', "REJECTED_DUPLICATE_KEY"),
        ("non_finite_nan", '{"a": NaN}', "REJECTED_NON_FINITE_NUMBER"),
        ("non_finite_infinity", '{"a": Infinity}', "REJECTED_NON_FINITE_NUMBER"),
    ],
)
def test_aos_verifiers_reject_strict_json_f01_violations_fail_closed(
    case_name: str,
    raw_payload: str,
    expected_code: str,
) -> None:
    """Contrato F0.1 fail-closed: ambos os verificadores rejeitam colisão NFC, 1e309 e surrogate \\ud800."""
    scripts_dir = str((REPO_ROOT / "scripts").resolve())
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    tools_dir = str((REPO_ROOT / "tools/scripts").resolve())
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)

    import verify_aos_core_conformance as core_verifier
    import verify_aos_json_c14n_1 as c14n_verifier

    with pytest.raises(core_verifier.ConformanceError) as core_exc:
        core_verifier._loads_strict_json(raw_payload)
    _require(
        core_exc.value.code == expected_code,
        f"FAIL_CLOSED [{case_name}] verify_aos_core_conformance: esperado {expected_code!r}, "
        f"obtido {core_exc.value.code!r}",
    )

    with pytest.raises(c14n_verifier.C14nRejectionError) as c14n_exc:
        c14n_verifier._loads_strict_json(raw_payload, label=f"test:{case_name}")
    _require(
        c14n_exc.value.code == expected_code,
        f"FAIL_CLOSED [{case_name}] verify_aos_json_c14n_1: esperado {expected_code!r}, "
        f"obtido {c14n_exc.value.code!r}",
    )


@pytest.mark.parametrize(
    ("case_name", "raw_payload"),
    [
        ("nfc_collision", r'{"caf\u00e9": 1, "cafe\u0301": 2}'),
        ("ieee754_overflow", '{"a": 1e309}'),
        ("utf16_lone_surrogate", r'{"a": "\ud800"}'),
    ],
)
def test_c14n_verifier_loads_strict_json_rejects_f01_violations_fail_closed(
    case_name: str,
    raw_payload: str,
) -> None:
    """Garante rejeição fail-closed AACA/F0.1 em `_loads_strict_json` (NFC, overflow IEEE-754 e lone surrogate)."""
    tools_dir = str((REPO_ROOT / "tools/scripts").resolve())
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    from verify_aos_json_c14n_1 import C14nRejectionError, _loads_strict_json

    with pytest.raises(C14nRejectionError) as exc_info:
        _loads_strict_json(raw_payload, label=f"case:{case_name}")
    _require(
        bool(exc_info.value.code),
        f"FAIL_CLOSED [{case_name}]: C14nRejectionError deve carregar código normativo não vazio",
    )
    _require(
        f"case:{case_name}" in exc_info.value.detail,
        f"FAIL_CLOSED [{case_name}]: detalhe deve preservar o rótulo da origem",
    )


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
