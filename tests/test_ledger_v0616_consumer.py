"""Testes consumidores e de integração para o pacote `verification.ledger_v0616`.

Valida o contrato ponta a ponta consumido por clientes do ledger M1/M4, os 3
ajustes da auditoria estática e a execução isolada da suíte completa de 45
verificações de homologação.
"""

from __future__ import annotations

import ast
import inspect
import json
import os
from pathlib import Path

import pytest

from verification.ledger_v0616 import (
    APPROVAL_OP_SCHEMA,
    HEX64_RE,
    HEX128_RE,
    AdjudicationError,
    AnchorAuthorityProtocol,
    AnchorAuthorityService,
    AuthorityTrustStore,
    AuthorityTrustStoreProtocol,
    IntegrityError,
    LedgerV0616,
    LedgerV0616Protocol,
    PrincipalSigner,
    PrincipalSignerProtocol,
    approval_op_journal_path,
    approval_record_path,
    canonical_bytes,
    canonical_json,
    is_hex64,
    manifest_sidecar_path,
    quarantine_and_recover_segment,
    register_new_ledger,
    replay_v0616,
    sha256_file,
    strict_json_load_v0616,
    strict_json_loads_v0616,
    tx_intent_journal_path,
    write_append_fsync,
    write_atomic_replace,
)
from verification.ledger_v0616.test_ledger_v0616 import (
    make_standard_pki,
    run_comprehensive_suite,
)


def test_consumer_end_to_end_lifecycle_and_recovery(tmp_path: Path) -> None:
    """Fluxo consumidor completo: registro, eventos, corrupção, quarentena, aprovação e continuidade."""
    signers, trust_store = make_standard_pki()
    assert isinstance(signers["orchestrator"], PrincipalSignerProtocol)
    assert isinstance(trust_store, AuthorityTrustStoreProtocol)

    root = str(tmp_path)
    anchor_path = str(tmp_path / "anchor.json")
    anchor = AnchorAuthorityService(
        anchor_path,
        trust_store,
        authority_signer=signers["anchor"],
        allowed_root=root,
    )
    assert isinstance(anchor, AnchorAuthorityProtocol)
    anchor.initialize_empty_registry()

    src_path = str(tmp_path / "primary.jsonl")
    register_new_ledger(src_path, anchor, ledger_id="led-consumer-src")
    ledger = LedgerV0616(src_path, anchor)
    assert isinstance(ledger, LedgerV0616Protocol)

    ledger.transition("ev-c1", "H-CONS", "CREATE", "INIT", signer=signers["orchestrator"])
    ledger.register_evidence(
        "e-c1", "H-CONS", "SUPPORT", "obs-consumidor", signer=signers["observer"]
    )
    write_append_fsync(src_path, b'{"corrupted_tail')

    quar_path = str(tmp_path / "primary.quarantine.jsonl")
    rec_path = str(tmp_path / "recovered.jsonl")
    manifest = quarantine_and_recover_segment(
        src_path,
        quar_path,
        rec_path,
        anchor,
        recovered_ledger_id="led-consumer-rec",
    )
    assert manifest["valid_events_recovered"] == 2
    assert manifest["tail_integrity_failed"] is True

    recovered = LedgerV0616(rec_path, anchor)
    recovered.resume_from_recovery(signers["approver"], True)
    recovered.adjudicate_evidence(
        "adj-c1", "e-c1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
    )
    receipt = recovered.issue_m4_receipt("rc-c1", "H-CONS", signer=signers["m4_gate"])
    assert receipt["all_pass"] is True
    recovered.transition(
        "res-c1", "H-CONS", "RESOLVE", "DONE", signer=signers["m4_gate"], receipt_id="rc-c1"
    )

    audit = recovered.verify_ledger_integrity()
    assert audit["verified"] is True
    assert audit["anchor_status"] == "APPROVED"
    assert audit["event_count"] == 5


def test_static_audit_canonical_json_rejects_nan_and_infinity() -> None:
    """Ajuste 1 da auditoria estática: `canonical_json` deve rejeitar NaN e ±Infinity (`allow_nan=False`)."""
    assert canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'
    for bad_value in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            canonical_json({"metric": bad_value})


def test_static_audit_resume_from_recovery_branch_b_accepts_journal_recorded_with_approval_file(
    tmp_path: Path,
) -> None:
    """Ajuste 2 da auditoria estática: Ramo B aceita crash entre publicação de ap_p e avanço de ap_op_p."""
    signers, trust_store = make_standard_pki()
    root = str(tmp_path)
    anchor = AnchorAuthorityService(
        str(tmp_path / "anchor.json"),
        trust_store,
        authority_signer=signers["anchor"],
        allowed_root=root,
    )
    anchor.initialize_empty_registry()

    src_path = str(tmp_path / "src_branch_b.jsonl")
    register_new_ledger(src_path, anchor, ledger_id="led-branch-b-src")
    LedgerV0616(src_path, anchor).transition(
        "c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(src_path, b'{"partial_tail')

    quar_path = str(tmp_path / "src_branch_b.quar")
    rec_path = str(tmp_path / "src_branch_b.rec")
    quarantine_and_recover_segment(src_path, quar_path, rec_path, anchor)

    ledger_rec = LedgerV0616(rec_path, anchor)
    # Simula crash após publicar `.recovery_approved.json` e `.approval_op.json`
    with pytest.raises(RuntimeError):
        ledger_rec.resume_from_recovery(
            signers["approver"], True, fault_at="AFTER_APPROVAL_PUBLISHED"
        )

    # Simula janela de crash exata: `ap_p` já existe, mas `ap_op_p` ainda está em `JOURNAL_RECORDED`
    ap_op_p = approval_op_journal_path(rec_path)
    assert Path(approval_record_path(rec_path)).is_file()
    jdoc = json.loads(Path(ap_op_p).read_text(encoding="utf-8"))
    assert jdoc["schema"] == APPROVAL_OP_SCHEMA
    jdoc["phase"] = "JOURNAL_RECORDED"
    write_atomic_replace(ap_op_p, canonical_bytes(jdoc))

    # Fases inválidas continuam bloqueadas em modo fail-closed
    bad_jdoc = dict(jdoc, phase="ANCHOR_APPROVED")
    write_atomic_replace(ap_op_p, canonical_bytes(bad_jdoc))
    with pytest.raises(IntegrityError, match="APPROVAL_JOURNAL_DIGEST_CONFLICT"):
        ledger_rec.resume_from_recovery(signers["approver"], True)

    # Restaura `JOURNAL_RECORDED` e confirma retomada idempotente bem-sucedida
    write_atomic_replace(ap_op_p, canonical_bytes(jdoc))
    resumed = ledger_rec.resume_from_recovery(signers["approver"], True)
    assert resumed["approved"] is True
    assert ledger_rec.verify_ledger_integrity()["verified"] is True


def test_static_audit_quarantine_and_recover_has_no_dead_if_true() -> None:
    """Ajuste 3 da auditoria estática: `quarantine_and_recover_segment` não contém `if True:` morto."""
    src = inspect.getsource(quarantine_and_recover_segment)
    tree = ast.parse(src)
    dead_if_true = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Constant)
        and node.test.value is True
    ]
    assert dead_if_true == []


def test_full_homologation_suite_passes_in_isolated_dir(tmp_path: Path) -> None:
    """Executa integralmente os 45 checks de homologação sem sujar a árvore do repositório."""
    report = run_comprehensive_suite(str(tmp_path / "evidence"))
    assert report["all_passed"] is True
    assert report["passed"] == report["total"] == 45
    assert report["persisted_sample_audit"]["verified"] is True


def _verify_sha256_manifest_dir(package_dir: Path) -> dict[str, str]:
    """Valida `MANIFEST.sha256` contra todos os arquivos do diretório em modo fail-closed."""
    manifest_path = package_dir / "MANIFEST.sha256"
    if not manifest_path.is_file():
        raise IntegrityError(f"MISSING_MANIFEST_SHA256: {manifest_path}")

    raw_text = manifest_path.read_text(encoding="utf-8")
    raw_lines = [line for line in raw_text.splitlines() if line.strip()]
    if not raw_lines:
        raise IntegrityError("EMPTY_MANIFEST_SHA256")

    manifest_entries: dict[str, str] = {}
    parsed_order: list[str] = []
    for lineno, line in enumerate(raw_lines, start=1):
        parts = line.split("  ", 1)
        if len(parts) != 2:
            raise IntegrityError(f"MALFORMED_MANIFEST_LINE line={lineno}")
        digest, rel_path = parts
        if not is_hex64(digest):
            raise IntegrityError(f"INVALID_MANIFEST_DIGEST line={lineno}")
        if not rel_path or rel_path.startswith("/") or ".." in Path(rel_path).parts:
            raise IntegrityError(f"UNSAFE_MANIFEST_PATH line={lineno}: {rel_path!r}")
        if rel_path in manifest_entries:
            raise IntegrityError(f"DUPLICATE_MANIFEST_ENTRY: {rel_path!r}")
        manifest_entries[rel_path] = digest
        parsed_order.append(rel_path)

    if parsed_order != sorted(parsed_order):
        raise IntegrityError("UNSORTED_MANIFEST_SHA256")

    disk_files: set[str] = set()
    for root, _, files in os.walk(package_dir):
        if "__pycache__" in Path(root).parts:
            continue
        for fn in sorted(files):
            if fn == "MANIFEST.sha256" or fn.endswith(".lock") or fn.endswith(".pyc"):
                continue
            rel = Path(os.path.relpath(os.path.join(root, fn), package_dir)).as_posix()
            disk_files.add(rel)

    if set(manifest_entries.keys()) != disk_files:
        missing = sorted(disk_files - set(manifest_entries.keys()))
        extra = sorted(set(manifest_entries.keys()) - disk_files)
        raise IntegrityError(f"MANIFEST_FILE_SET_DRIFT missing={missing} extra={extra}")

    for rel_path, expected_digest in manifest_entries.items():
        actual_digest = sha256_file(str(package_dir / rel_path))
        if actual_digest != expected_digest:
            raise IntegrityError(
                f"MANIFEST_SHA256_MISMATCH file={rel_path} "
                f"expected={expected_digest} actual={actual_digest}"
            )

    return manifest_entries


def test_f01_strict_json_parser_and_runtime_surfaces_fail_closed(tmp_path: Path) -> None:
    """Contrato F0.1: parsing JSON estrito bloqueia shadowing, NaN/Infinity, overflow, NFC e surrogates."""
    # 1. Superfície direta: strict_json_loads_v0616 e strict_json_load_v0616
    for poisoned_json in (
        '{"a":1,"a":2}',
        '{"caf\u00e9":1,"cafe\u0301":2}',
        '{"score":NaN}',
        '{"score":Infinity}',
        '{"score":-Infinity}',
        '{"score":1e309}',
        '{"score":-1e309}',
        '{"bad":"\\ud800"}',
        b"\xff\xfe",
    ):
        with pytest.raises(IntegrityError):
            strict_json_loads_v0616(poisoned_json, context="TEST_F01")

    poisoned_file = tmp_path / "poisoned_direct.json"
    poisoned_file.write_text('{"a":1,"a":2}', encoding="utf-8")
    with pytest.raises(IntegrityError, match="TEST_F01_FILE"):
        strict_json_load_v0616(str(poisoned_file), context="TEST_F01_FILE")

    # 2. Auditoria AST: domain_semantics_v0616.py e ledger_v0616.py não podem usar json.load/loads
    pkg_dir = Path(__file__).resolve().parent.parent / "verification" / "ledger_v0616"
    for mod_name in ("domain_semantics_v0616.py", "ledger_v0616.py"):
        tree = ast.parse((pkg_dir / mod_name).read_text(encoding="utf-8"))
        permissive_calls = [
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "json"
            and node.func.attr in {"load", "loads"}
        ]
        assert permissive_calls == [], (
            f"{mod_name} mantém json.load(s) nas linhas {permissive_calls}"
        )

    # 3. PoCs ao vivo nos pontos de leitura JSON (replay, quarentena, âncora, sidecars e tx_intent)
    signers, ts = make_standard_pki()
    base = str(tmp_path)
    anc_path = os.path.join(base, "anchor.json")
    anc = AnchorAuthorityService(
        anc_path,
        ts,
        authority_signer=signers["anchor"],
        allowed_root=base,
    )
    anc.initialize_empty_registry()

    clean_path = os.path.join(base, "clean.jsonl")
    register_new_ledger(clean_path, anc, ledger_id="led-f01-clean")
    LedgerV0616(clean_path, anc).transition(
        "ev-f01-1", "H-F01", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    valid_line = Path(clean_path).read_text(encoding="utf-8").strip()
    assert valid_line.startswith("{")

    # (a) replay_v0616 deve falhar fechado para payloads JSON envenenados e UTF-8 inválido
    poisoned_payloads = {
        "duplicate_shadow": '{"event_id":"SHADOWED_FORGERY",' + valid_line[1:],
        "nan_shadow": '{"event_id":"SHADOWED_FORGERY","event_id":NaN,' + valid_line[1:],
        "inf_shadow": '{"event_id":Infinity,' + valid_line[1:],
        "overflow_1e309": '{"event_id":1e309,' + valid_line[1:],
        "nfc_collision": '{"caf\u00e9":1,"cafe\u0301":2,' + valid_line[1:],
        "utf16_surrogate": '{"event_id":"\\ud800",' + valid_line[1:],
    }
    for name, payload in poisoned_payloads.items():
        poisoned_path = os.path.join(base, f"replay_{name}.jsonl")
        Path(poisoned_path).write_text(payload + "\n", encoding="utf-8")
        with pytest.raises(IntegrityError, match="INVALID_JSON_ON_REPLAY"):
            replay_v0616(poisoned_path, ts)

    invalid_utf8_path = os.path.join(base, "replay_invalid_utf8.jsonl")
    Path(invalid_utf8_path).write_bytes(b"\xff\xfe\n")
    with pytest.raises(IntegrityError, match="INVALID_JSON_ON_REPLAY"):
        replay_v0616(invalid_utf8_path, ts)

    # (b) quarantine_and_recover_segment isola linha com chave duplicada (0 eventos recuperados)
    src_path = os.path.join(base, "poisoned_src.jsonl")
    quar_path = os.path.join(base, "poisoned_src.quarantine.jsonl")
    rec_path = os.path.join(base, "poisoned_rec.jsonl")
    register_new_ledger(src_path, anc, ledger_id="led-f01-src")
    write_atomic_replace(src_path, (poisoned_payloads["duplicate_shadow"] + "\n").encode("utf-8"))
    manifest = quarantine_and_recover_segment(
        src_path, quar_path, rec_path, anc, recovered_ledger_id="led-f01-rec"
    )
    assert manifest["valid_events_recovered"] == 0
    assert manifest["tail_integrity_failed"] is True
    assert Path(rec_path).read_bytes() == b""

    # (c) AnchorAuthorityService.load_verified_unlocked rejeita anchor.json sombreado, NaN ou 1e309
    orig_anchor_text = Path(anc_path).read_text(encoding="utf-8").strip()
    assert orig_anchor_text.startswith("{")
    for anchor_poison in (
        '{"schema":"SHADOWED_FORGERY",' + orig_anchor_text[1:],
        '{"schema":NaN,' + orig_anchor_text[1:],
        '{"schema":1e309,' + orig_anchor_text[1:],
    ):
        write_atomic_replace(anc_path, anchor_poison.encode("utf-8"))
        with pytest.raises(IntegrityError, match="ANCHOR_CORRUPT_JSON"):
            anc.load_verified_unlocked()
    write_atomic_replace(anc_path, orig_anchor_text.encode("utf-8"))
    assert anc.load_verified_unlocked()["schema"] == "aaca-anchor-registry-v0.6.16"

    # (d) Sidecar de manifesto e journal tx_intent com chave sombreada também falham fechado
    mf_p = manifest_sidecar_path(rec_path)
    orig_mf_text = Path(mf_p).read_text(encoding="utf-8").strip()
    write_atomic_replace(mf_p, ('{"schema":"SHADOWED_FORGERY",' + orig_mf_text[1:]).encode("utf-8"))
    rec_led = LedgerV0616(rec_path, anc)
    with pytest.raises(IntegrityError, match="CORRUPT_MANIFEST_SIDECAR"):
        rec_led.resume_from_recovery(signers["approver"], True)
    write_atomic_replace(mf_p, orig_mf_text.encode("utf-8"))

    tx_p = tx_intent_journal_path(clean_path)
    write_atomic_replace(tx_p, b'{"schema":"SHADOWED","schema":"aaca-tx-intent-journal-v0.6.16"}')
    with pytest.raises(IntegrityError, match="CORRUPT_TX_INTENT_JOURNAL"):
        LedgerV0616(clean_path, anc).reconcile_in_flight_tx()
    os.unlink(tx_p)


def test_v01_ed25519_strict_ascii_hex_validation() -> None:
    """Contrato V-01: validação estrita de hex ASCII minúsculo nos 3 pontos Ed25519."""
    signers, ts = make_standard_pki()
    valid_pub_hex = signers["orchestrator"].public_key_hex()
    valid_priv_hex = signers["orchestrator"].private_key_hex()

    assert HEX64_RE.fullmatch(valid_pub_hex) is not None
    assert HEX64_RE.match(valid_pub_hex + "\n") is None
    assert is_hex64(valid_pub_hex) is True
    assert is_hex64(valid_pub_hex + "\n") is False
    assert is_hex64(" " + valid_pub_hex) is False
    assert is_hex64(valid_pub_hex.upper()) is False

    # Ponto hex #1: register_principal rejeita newline final, espaços e maiúsculas
    ts_probe = AuthorityTrustStore()
    for bad_pub in (
        valid_pub_hex + "\n",
        " " + valid_pub_hex,
        valid_pub_hex + " ",
        valid_pub_hex.upper(),
    ):
        with pytest.raises(IntegrityError, match="INVALID_ED25519_PUBKEY_HEX"):
            ts_probe.register_principal(
                principal_id="probe-principal-01",
                public_key_hex=bad_pub,
                roles=["orchestrator"],
            )

    # Ponto hex #2: PrincipalSigner.from_private_hex rejeita whitespace, newline, uppercase e formatos inválidos
    invalid_priv_inputs = (
        f" \t{valid_priv_hex[:32]} \n {valid_priv_hex[32:]} ",
        f"{valid_priv_hex}\n",
        f" {valid_priv_hex}",
        f"{valid_priv_hex} ",
        f"{valid_priv_hex}\t",
        f"{valid_priv_hex[:16]}\t{valid_priv_hex[16:]}",
        valid_priv_hex.upper(),
        f"0x{valid_priv_hex}",
        valid_priv_hex[:-2],
    )
    for bad_hex in invalid_priv_inputs:
        with pytest.raises(IntegrityError, match="INVALID_ED25519_PRIVKEY_HEX"):
            PrincipalSigner.from_private_hex("core-orchestrator-01", "orchestrator", bad_hex)

    rebuilt = PrincipalSigner.from_private_hex(
        "core-orchestrator-01", "orchestrator", valid_priv_hex
    )
    assert rebuilt.public_key_hex() == valid_pub_hex

    # Ponto hex #3: AuthorityTrustStore.verify_action_signature rejeita maiúsculas e whitespace em 128 chars
    sample_payload = {"ok": True}
    valid_sig = signers["orchestrator"].sign_obj("AACA-LEDGER-EVENT-v0.6.16", sample_payload)
    assert HEX128_RE.fullmatch(valid_sig) is not None
    assert HEX128_RE.fullmatch(valid_sig.upper()) is None
    ws_sig_128 = " " + valid_sig[1:-1] + " "
    assert len(ws_sig_128) == 128
    for bad_sig in (valid_sig.upper(), ws_sig_128):
        with pytest.raises(AdjudicationError, match="NON_HEX_ED25519_SIGNATURE"):
            ts.verify_action_signature(
                operation="TRANSITION_HYPOTHESIS",
                principal_id=signers["orchestrator"].principal_id,
                claimed_role=signers["orchestrator"].role,
                domain_tag="AACA-LEDGER-EVENT-v0.6.16",
                signed_payload=sample_payload,
                signature_hex=bad_sig,
            )


def test_ledger_v0616_manifest_sha256_integrity_and_drift_detection(tmp_path: Path) -> None:
    """Valida integridade de `verification/ledger_v0616/MANIFEST.sha256` e bloqueia deriva silenciosa."""
    pkg_dir = Path(__file__).resolve().parent.parent / "verification" / "ledger_v0616"
    verified = _verify_sha256_manifest_dir(pkg_dir)
    assert set(verified.keys()) == {
        "__init__.py",
        "crypto_and_locks_v0616.py",
        "domain_semantics_v0616.py",
        "ledger_v0616.py",
        "test_ledger_v0616.py",
    }

    # Teste negativo: qualquer alteração de 1 byte sem atualizar o manifesto deve falhar fechado
    sandbox_dir = tmp_path / "ledger_v0616_drift"
    sandbox_dir.mkdir()
    for rel_path in verified:
        (sandbox_dir / rel_path).write_bytes((pkg_dir / rel_path).read_bytes())
    (sandbox_dir / "MANIFEST.sha256").write_bytes((pkg_dir / "MANIFEST.sha256").read_bytes())
    assert _verify_sha256_manifest_dir(sandbox_dir) == verified

    tampered = sandbox_dir / "crypto_and_locks_v0616.py"
    tampered.write_bytes(tampered.read_bytes() + b"\n# drift\n")
    with pytest.raises(IntegrityError, match="MANIFEST_SHA256_MISMATCH"):
        _verify_sha256_manifest_dir(sandbox_dir)


def test_is_hex64_rejects_trailing_newline() -> None:
    """Validação hex e identificador estrita (F0.1): `is_hex64`, `HEX64_RE`, `validate_identifier` e `SAFE_ID_RE` devem rejeitar `\\n` final."""
    from verification.ledger_v0616.crypto_and_locks_v0616 import SAFE_ID_RE, validate_identifier

    valid_hex64 = "a" * 64
    assert is_hex64(valid_hex64) is True
    assert HEX64_RE.fullmatch(valid_hex64) is not None
    assert is_hex64(valid_hex64 + "\n") is False
    assert HEX64_RE.fullmatch(valid_hex64 + "\n") is None
    assert is_hex64(" " + valid_hex64) is False
    assert is_hex64(valid_hex64.upper()) is False

    assert validate_identifier("obs-1") == "obs-1"
    with pytest.raises(IntegrityError):
        validate_identifier("obs-1\n")
    assert SAFE_ID_RE.match("obs-1\n") is None
    assert SAFE_ID_RE.fullmatch("obs-1\n") is None


def test_verify_ledger_integrity_rejects_duplicate_keys_and_nan_in_anchor_and_jsonl(
    tmp_path: Path,
) -> None:
    """JSON estrito (F0.1): `verify_ledger_integrity` rejeita chave duplicada em `anchor.json` e `NaN` em `.jsonl`."""
    signers, trust_store = make_standard_pki()
    root = str(tmp_path)
    anchor_path = str(tmp_path / "anchor.json")
    anchor = AnchorAuthorityService(
        anchor_path,
        trust_store,
        authority_signer=signers["anchor"],
        allowed_root=root,
    )
    anchor.initialize_empty_registry()

    ledger_path = str(tmp_path / "ledger.jsonl")
    register_new_ledger(ledger_path, anchor, ledger_id="led-strict-json")
    ledger = LedgerV0616(ledger_path, anchor)
    ledger.transition("ev-s1", "H-STRICT", "CREATE", "INIT", signer=signers["orchestrator"])
    assert ledger.verify_ledger_integrity()["verified"] is True

    # Contrato direto de `strict_json_loads_v0616`
    with pytest.raises(IntegrityError):
        strict_json_loads_v0616('{"a": 1, "a": 2}')
    with pytest.raises(IntegrityError):
        strict_json_loads_v0616('{"v": NaN}')

    # 1) Injeta chave duplicada `authority_principal_id` em `anchor.json` (shadowing antes da chave legítima)
    orig_anchor_text = Path(anchor_path).read_text(encoding="utf-8").strip()
    assert orig_anchor_text.startswith("{")
    poisoned_anchor = '{"authority_principal_id":"shadowed-forged",' + orig_anchor_text[1:]
    write_atomic_replace(anchor_path, poisoned_anchor.encode("utf-8"))
    with pytest.raises(IntegrityError, match="ANCHOR_CORRUPT_JSON"):
        ledger.verify_ledger_integrity()

    # Restaura `anchor.json` válido
    write_atomic_replace(anchor_path, orig_anchor_text.encode("utf-8"))
    assert ledger.verify_ledger_integrity()["verified"] is True

    # 2) Injeta `NaN` na linha `.jsonl` do ledger e exige `IntegrityError` fail-closed
    orig_jsonl_text = Path(ledger_path).read_text(encoding="utf-8")
    first_line = orig_jsonl_text.splitlines()[0]
    assert first_line.startswith("{")
    poisoned_jsonl = '{"shadow_nan":NaN,' + first_line[1:] + "\n"
    write_atomic_replace(ledger_path, poisoned_jsonl.encode("utf-8"))
    with pytest.raises(IntegrityError, match="INVALID_JSON_ON_REPLAY"):
        ledger.verify_ledger_integrity()


def test_verify_signature_rejects_non_strict_hex_whitespace() -> None:
    """Validação hex estrita (F0.1): assinatura e chave privada rejeitam whitespace, maiúsculas e `\\n`."""
    signers, trust_store = make_standard_pki()
    orch = signers["orchestrator"]
    payload = {"action": "strict-hex-check", "ok": True}
    valid_sig = orch.sign_obj("AACA-LEDGER-EVENT-v0.6.16", payload)
    valid_priv = orch.private_key_hex()

    assert HEX128_RE.fullmatch(valid_sig) is not None
    assert HEX128_RE.fullmatch(valid_sig.upper()) is None
    assert HEX128_RE.fullmatch(valid_sig + "\n") is None

    # Controle positivo
    trust_store.verify_action_signature(
        operation="TRANSITION_HYPOTHESIS",
        principal_id=orch.principal_id,
        claimed_role=orch.role,
        domain_tag="AACA-LEDGER-EVENT-v0.6.16",
        signed_payload=payload,
        signature_hex=valid_sig,
    )

    # Hex maiúsculo deve ser rejeitado em modo fail-closed
    with pytest.raises(AdjudicationError, match="NON_HEX_ED25519_SIGNATURE"):
        trust_store.verify_action_signature(
            operation="TRANSITION_HYPOTHESIS",
            principal_id=orch.principal_id,
            claimed_role=orch.role,
            domain_tag="AACA-LEDGER-EVENT-v0.6.16",
            signed_payload=payload,
            signature_hex=valid_sig.upper(),
        )

    # Whitespace dentro de assinatura de 128 caracteres deve ser rejeitado
    ws_sig_128 = " " + valid_sig[1:-1] + " "
    assert len(ws_sig_128) == 128
    with pytest.raises(AdjudicationError, match="NON_HEX_ED25519_SIGNATURE"):
        trust_store.verify_action_signature(
            operation="TRANSITION_HYPOTHESIS",
            principal_id=orch.principal_id,
            claimed_role=orch.role,
            domain_tag="AACA-LEDGER-EVENT-v0.6.16",
            signed_payload=payload,
            signature_hex=ws_sig_128,
        )

    # Newline final deve ser rejeitado
    with pytest.raises(AdjudicationError, match="MALFORMED_ED25519_SIGNATURE_HEX"):
        trust_store.verify_action_signature(
            operation="TRANSITION_HYPOTHESIS",
            principal_id=orch.principal_id,
            claimed_role=orch.role,
            domain_tag="AACA-LEDGER-EVENT-v0.6.16",
            signed_payload=payload,
            signature_hex=valid_sig + "\n",
        )

    # `from_private_hex` também rejeita whitespace, `\n` e maiúsculas antes de `bytes.fromhex`
    for bad_priv in (
        f" {valid_priv}",
        f"{valid_priv}\n",
        f"{valid_priv[:32]} {valid_priv[32:]}",
        valid_priv.upper(),
    ):
        with pytest.raises(IntegrityError, match="INVALID_ED25519_PRIVKEY_HEX"):
            PrincipalSigner.from_private_hex(orch.principal_id, orch.role, bad_priv)


def test_consumer_rejects_trailing_newline_in_identifier_and_hex64() -> None:
    """Regressão fail-closed: SAFE_ID_RE e HEX64_RE devem rejeitar '\\n' final em .match() e validadores."""
    from verification.ledger_v0616.crypto_and_locks_v0616 import (
        SAFE_ID_RE,
        validate_identifier,
    )

    assert validate_identifier("obs-1", "principal_id") == "obs-1"
    assert SAFE_ID_RE.match("obs-1\n") is None
    assert SAFE_ID_RE.fullmatch("obs-1\n") is None
    with pytest.raises(IntegrityError, match="INVALID_IDENTIFIER"):
        validate_identifier("obs-1\n", "principal_id")
    with pytest.raises(IntegrityError, match="INVALID_IDENTIFIER"):
        PrincipalSigner.generate("obs-1\n", "observer")

    valid_hex64 = "a" * 64
    assert is_hex64(valid_hex64) is True
    assert HEX64_RE.match(valid_hex64 + "\n") is None
    assert is_hex64(valid_hex64 + "\n") is False

