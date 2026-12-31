"""Suíte consumidora fail-closed da camada de Arbitragem Semântica UCF (PSDL + ArbitrationRecord).

Valida:
- `docs/contracts/ARKHE-OS-PSDL-SCHEMA-v0.1.schema.json` (Draft 2020-12, fechado);
- `docs/contracts/ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1.schema.json` (Draft 2020-12, fechado);
- `docs/contracts/ARKHE-OS-PSDL-FIXTURES-v0.1.json` (12 PSDs positivas PSDL-T001..T012,
  4 negativas PSDL-N001..N004 e 1 ArbitrationRecord assinado com Ed25519);
- recomputação determinística de `declaration_digest` e `record_digest` sob `AOS-JSON-C14N-1`
  excluindo estritamente os campos declarados em `digest_canonicalization.excluded_fields`;
- verificação criptográfica Ed25519 (RFC 8032 puro em Python + paridade com `cryptography`
  e `tools/scripts/verify_aos_json_c14n_1.py` quando disponível);
- guarda fail-closed de todos os invariantes `H-SA-I01..I12` e travas epistêmicas
  `IMPLEMENTATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED`.
"""

from __future__ import annotations

import copy
import hashlib
import json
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
        assert canon_bytes == ref_bytes, "divergência de canonicalização com verify_aos_json_c14n_1"
        assert digest_hex == ref_digest, "divergência de digest com verify_aos_json_c14n_1"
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
    for schema_path, expected_excluded in (
        (PSDL_SCHEMA_PATH, ["declaration_digest", "signature"]),
        (ARB_SCHEMA_PATH, ["record_digest", "signature"]),
    ):
        assert schema_path.is_file(), f"schema ausente: {schema_path}"
        schema = _load_json(schema_path)
        assert schema.get("$schema") == EXPECTED_DRAFT
        Draft202012Validator.check_schema(schema)

        closure_errors: list[str] = []
        _check_closed_objects(schema, "$", closure_errors)
        assert not closure_errors, f"objetos abertos em {schema_path.name}: {closure_errors}"

        excluded_const = schema["properties"]["digest_canonicalization"]["properties"][
            "excluded_fields"
        ]["const"]
        assert excluded_const == expected_excluded

    arb_schema = _load_json(ARB_SCHEMA_PATH)
    res_enum = arb_schema["properties"]["contradiction_ledger"]["properties"]["entries"]["items"][
        "properties"
    ]["resolution_method"]["enum"]
    assert "CONSENSUS" not in res_enum, "CONSENSUS deve ser proibido em resolution_method"


def test_psdl_fixtures_positive_and_negative_and_digests() -> None:
    """Valida PSDL-T001..T012, rejeição fail-closed de PSDL-N001..N004 e digests AOS-JSON-C14N-1."""
    psdl_validator = _build_validator(_load_json(PSDL_SCHEMA_PATH))
    fixtures = _load_json(FIXTURES_PATH)

    assert fixtures["epistemic_locks"]["implementation"] == "IMPLEMENTATION_NOT_AUTHORIZED"
    assert fixtures["epistemic_locks"]["freeze"] == "FREEZE_NOT_AUTHORIZED"

    positives = fixtures["positive_psds"]
    assert len(positives) == 12
    observed_pairs = tuple((p["psd_id"], p["protocol_name"]) for p in positives)
    assert observed_pairs == EXPECTED_POSITIVE_PROTOCOLS

    for psd in positives:
        errors = list(psdl_validator.iter_errors(psd))
        assert not errors, f"{psd['psd_id']} inválido: {[e.message for e in errors]}"
        excluded = psd["digest_canonicalization"]["excluded_fields"]
        assert excluded == ["declaration_digest", "signature"]
        recomputed = compute_aos_c14n_digest(psd, excluded)
        assert psd["declaration_digest"] == recomputed, (
            f"declaration_digest divergente em {psd['psd_id']}"
        )

    negatives = fixtures["negative_psds"]
    assert len(negatives) == 4
    assert tuple(n["fixture_id"] for n in negatives) == EXPECTED_NEGATIVE_IDS
    for neg in negatives:
        errors = list(psdl_validator.iter_errors(neg["payload"]))
        assert errors, f"fixture negativa {neg['fixture_id']} foi aceita indevidamente"


def test_arbitration_record_fixture_digest_and_ed25519_signature() -> None:
    """Valida ArbitrationRecord, recomputação de record_digest e verificação Ed25519 (RFC 8032)."""
    arb_validator = _build_validator(_load_json(ARB_SCHEMA_PATH))
    fixtures = _load_json(FIXTURES_PATH)

    psds_by_id = {p["psd_id"]: p for p in fixtures["positive_psds"]}
    records = fixtures["arbitration_record_fixtures"]
    assert len(records) == 1
    record = records[0]

    errors = list(arb_validator.iter_errors(record))
    assert not errors, f"ARB-T001 inválido: {[e.message for e in errors]}"

    # Referência imutável à PSD (H-SA-I02)
    ref = record["psd_ref"]
    target_psd = psds_by_id[ref["psd_id"]]
    assert ref["psd_version"] == target_psd["psd_version"]
    assert ref["declaration_digest"] == target_psd["declaration_digest"]

    # Recomputação determinística de record_digest
    excluded = record["digest_canonicalization"]["excluded_fields"]
    assert excluded == ["record_digest", "signature"]
    recomputed = compute_aos_c14n_digest(record, excluded)
    assert record["record_digest"] == recomputed

    # Verificação criptográfica Ed25519 (puro Python RFC 8032 + cross-check cryptography se disponível)
    sig = record["signature"]
    preimage = build_signature_preimage(
        sig["domain"].encode("ascii"),
        sig["signature_profile"],
        sig["contract_version"].encode("ascii"),
        bytes.fromhex(record["record_digest"]),
    )
    pk_bytes = bytes.fromhex(sig["public_key_hex"])
    sig_bytes = bytes.fromhex(sig["signature_hex"])
    assert verify_ed25519_rfc8032(pk_bytes, sig_bytes, preimage)

    # Adulteração de 1 bit na assinatura deve falhar fechado
    tampered_sig = bytearray(sig_bytes)
    tampered_sig[0] ^= 0x01
    assert not verify_ed25519_rfc8032(pk_bytes, bytes(tampered_sig), preimage)

    # Cross-check independente via cryptography quando instalado
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        Ed25519PublicKey.from_public_bytes(pk_bytes).verify(sig_bytes, preimage)
    except ImportError:
        pass


def test_psdl_and_arbitration_record_h_sa_i01_i12_fail_closed() -> None:
    """Guarda executável fail-closed cobrindo explicitamente H-SA-I01..I12."""
    psdl_validator = _build_validator(_load_json(PSDL_SCHEMA_PATH))
    arb_validator = _build_validator(_load_json(ARB_SCHEMA_PATH))
    fixtures = _load_json(FIXTURES_PATH)

    base_psd = copy.deepcopy(fixtures["positive_psds"][0])
    base_ibc_psd = copy.deepcopy(fixtures["positive_psds"][6])
    base_arb = copy.deepcopy(fixtures["arbitration_record_fixtures"][0])

    # H-SA-I01: declaração semântica nunca é verdade
    m_i01 = copy.deepcopy(base_psd)
    m_i01["epistemic_locks"]["semantic_declaration_is_truth"] = True
    assert list(psdl_validator.iter_errors(m_i01)), (
        "H-SA-I01 deve rejeitar semantic_declaration_is_truth=true"
    )

    # H-SA-I02: psd_version imutável obrigatória e separada de protocol_version
    m_i02 = copy.deepcopy(base_psd)
    del m_i02["psd_version"]
    assert list(psdl_validator.iter_errors(m_i02)), "H-SA-I02 deve exigir psd_version"

    # H-SA-I03: ausência ou esvaziamento de does_not_prove na raiz
    m_i03_missing = copy.deepcopy(base_psd)
    del m_i03_missing["does_not_prove"]
    assert list(psdl_validator.iter_errors(m_i03_missing)), "H-SA-I03 deve exigir does_not_prove"
    m_i03_empty = copy.deepcopy(base_psd)
    m_i03_empty["does_not_prove"] = []
    assert list(psdl_validator.iter_errors(m_i03_empty)), (
        "H-SA-I03 deve rejeitar does_not_prove vazio"
    )

    # H-SA-I04: native_state preservado integralmente
    m_i04 = copy.deepcopy(base_arb)
    m_i04["native_state"]["preserved_verbatim"] = False
    assert list(arb_validator.iter_errors(m_i04)), "H-SA-I04 deve rejeitar preserved_verbatim=false"

    # H-SA-I05: promoted_to_verified: true proibido
    m_i05 = copy.deepcopy(base_arb)
    m_i05["promoted_to_verified"] = True
    assert list(arb_validator.iter_errors(m_i05)), (
        "H-SA-I05 deve rejeitar promoted_to_verified=true"
    )

    # H-SA-I06: resolution_method: "CONSENSUS" proibido
    m_i06 = copy.deepcopy(base_arb)
    m_i06["contradiction_ledger"]["entries"][0]["resolution_method"] = "CONSENSUS"
    assert list(arb_validator.iter_errors(m_i06)), (
        "H-SA-I06 deve rejeitar resolution_method=CONSENSUS"
    )

    # H-SA-I07: proibido campo capability ou grants_arkhe_authority=true
    m_i07_psd = copy.deepcopy(base_psd)
    m_i07_psd["identity_and_authority_boundary"]["grants_arkhe_authority"] = True
    assert list(psdl_validator.iter_errors(m_i07_psd)), (
        "H-SA-I07 deve rejeitar grants_arkhe_authority=true"
    )
    m_i07_arb = copy.deepcopy(base_arb)
    m_i07_arb["capability"] = "exec:*"
    assert list(arb_validator.iter_errors(m_i07_arb)), "H-SA-I07 deve rejeitar campo capability"

    # H-SA-I08: proibido authority_grant ou promoção de ProtocolIdentity a ArkheAuthority
    m_i08_psd = copy.deepcopy(base_psd)
    m_i08_psd["identity_and_authority_boundary"][
        "promotes_protocol_identity_to_arkhe_authority"
    ] = True
    assert list(psdl_validator.iter_errors(m_i08_psd)), (
        "H-SA-I08 deve rejeitar promoção de identidade"
    )
    m_i08_arb = copy.deepcopy(base_arb)
    m_i08_arb["authority_grant"] = "root"
    assert list(arb_validator.iter_errors(m_i08_arb)), (
        "H-SA-I08 deve rejeitar campo authority_grant"
    )

    # H-SA-I09: dissenso preservado obrigatoriamente
    m_i09 = copy.deepcopy(base_arb)
    m_i09["contradiction_ledger"]["preserve_dissent"] = False
    assert list(arb_validator.iter_errors(m_i09)), "H-SA-I09 deve rejeitar preserve_dissent=false"

    # H-SA-I10: telemetry_timeout=true ou evaluation_complete=false exige INSUFFICIENT_EVALUATION
    m_i10_timeout = copy.deepcopy(base_arb)
    m_i10_timeout["telemetry_timeout"] = True
    m_i10_timeout["outcome"] = "ALIGNED_WITH_DECLARATION"
    assert list(arb_validator.iter_errors(m_i10_timeout)), (
        "H-SA-I10 deve rejeitar telemetry_timeout=true com outcome != INSUFFICIENT_EVALUATION"
    )
    m_i10_incomplete = copy.deepcopy(base_arb)
    m_i10_incomplete["evaluation_complete"] = False
    m_i10_incomplete["outcome"] = "CONTRADICTION_RECORDED"
    assert list(arb_validator.iter_errors(m_i10_incomplete)), (
        "H-SA-I10 deve rejeitar evaluation_complete=false com outcome != INSUFFICIENT_EVALUATION"
    )
    m_i10_valid = copy.deepcopy(base_arb)
    m_i10_valid["telemetry_timeout"] = True
    m_i10_valid["outcome"] = "INSUFFICIENT_EVALUATION"
    assert not list(arb_validator.iter_errors(m_i10_valid)), (
        "H-SA-I10 deve aceitar telemetry_timeout=true quando outcome=INSUFFICIENT_EVALUATION"
    )

    # H-SA-I11: regras condicionais de semantics e ack_implies_finality
    m_i11_sem = copy.deepcopy(base_psd)
    m_i11_sem["delivery_and_finality"]["semantics"] = "PROTOCOL_SPECIFIC"
    assert list(psdl_validator.iter_errors(m_i11_sem)), (
        "H-SA-I11 deve exigir protocol_specific.description para PROTOCOL_SPECIFIC"
    )
    m_i11_ack = copy.deepcopy(base_ibc_psd)
    del m_i11_ack["delivery_and_finality"]["evidence_profile_ref"]
    assert list(psdl_validator.iter_errors(m_i11_ack)), (
        "H-SA-I11 deve exigir evidence_profile_ref quando ack_implies_finality=ALWAYS"
    )

    # H-SA-I12: proibido authorization, IMPLEMENTATION_AUTHORIZED e FREEZE_AUTHORIZED
    m_i12_authz = copy.deepcopy(base_arb)
    m_i12_authz["authorization"] = "allow"
    assert list(arb_validator.iter_errors(m_i12_authz)), (
        "H-SA-I12 deve rejeitar campo authorization"
    )
    m_i12_impl = copy.deepcopy(base_psd)
    m_i12_impl["epistemic_locks"]["implementation"] = "IMPLEMENTATION_AUTHORIZED"
    assert list(psdl_validator.iter_errors(m_i12_impl)), (
        "H-SA-I12 deve rejeitar IMPLEMENTATION_AUTHORIZED"
    )
    m_i12_freeze = copy.deepcopy(base_arb)
    m_i12_freeze["epistemic_locks"]["freeze"] = "FREEZE_AUTHORIZED"
    assert list(arb_validator.iter_errors(m_i12_freeze)), "H-SA-I12 deve rejeitar FREEZE_AUTHORIZED"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
