"""Suíte consumidora fail-closed para ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.

Valida diretamente do disco (modo somente leitura):
- `docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md`
- `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md`

E executa um avaliador determinístico em memória para replay de `Event Log` TPM 2.0 `SHA-256`
e verificação de `Quote` com `nonce` de desafio e `AK`, comprovando em modo fail-closed que
incerteza, lacuna ou violação em qualquer propriedade obrigatória nunca produz
`VERIFIED_WITHIN_SCOPE`, forçando obrigatoriamente `INDETERMINATE`, `REJECTED` ou
`RECOVERY_REQUIRED`.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFIER_CLI_PATH = REPO_ROOT / "tools/scripts/verify_arkhe_linux_contracts.py"


def _load_arkhe_linux_verifier_module() -> Any:
    """Importa dinamicamente o SSOT `tools/scripts/verify_arkhe_linux_contracts.py`."""
    existing = sys.modules.get("verify_arkhe_linux_contracts")
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location("verify_arkhe_linux_contracts", VERIFIER_CLI_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"FAIL_CLOSED: não foi possível carregar {VERIFIER_CLI_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["verify_arkhe_linux_contracts"] = module
    spec.loader.exec_module(module)
    return module


_ARKHE_LINUX_VERIFIER = _load_arkhe_linux_verifier_module()
_is_valid_sha256_hex = _ARKHE_LINUX_VERIFIER._is_valid_sha256_hex
_build_utc_format_checker = _ARKHE_LINUX_VERIFIER._build_utc_format_checker
RIM_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md")
RIM_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json")
PCR_PROFILE_REL_PATH = Path("docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md")
BOOT_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md")
BOOT_MATRIX_REL_PATH = Path("docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json")

REQUIRED_NINE_STATES: tuple[str, ...] = (
    "UNVERIFIED",
    "VERIFIED_BOOT_CHAIN",
    "MEASURED_BOOT_AVAILABLE",
    "VERIFIED_WITHIN_SCOPE",
    "INDETERMINATE",
    "REJECTED",
    "RECOVERY_REQUIRED",
    "RECOVERY_BOOTED",
    "QUARANTINED",
)

UNCERTAINTY_FAIL_CLOSED_STATES: frozenset[str] = frozenset(
    {
        "INDETERMINATE",
        "REJECTED",
        "RECOVERY_REQUIRED",
    }
)

REQUIRED_FIVE_KEYS: tuple[str, ...] = (
    "ARKHE-ROOT-RELEASE-KEY",
    "ARKHE-BOOT-SIGNING-KEY",
    "ARKHE-RECOVERY-SIGNING-KEY",
    "ARKHE-REPOSITORY-KEY",
    "ARKHE-ATTESTATION-AK",
)

REQUIRED_BOOT_INVARIANTS: tuple[str, ...] = tuple(f"AL-BOOT-I{i:02d}" for i in range(1, 13))
REQUIRED_BOOT_ACCEPTANCE_CRITERIA: tuple[str, ...] = tuple(f"BOOT-AT-{i:03d}" for i in range(1, 19))
REQUIRED_RIM_INVARIANTS: tuple[str, ...] = tuple(f"AL-RIM-I{i:02d}" for i in range(1, 9))
REQUIRED_RIM_BLOCKERS: tuple[str, ...] = tuple(f"AL-RIM-B{i:02d}" for i in range(1, 7))
REQUIRED_PCR_PROFILE_INVARIANTS: tuple[str, ...] = tuple(f"AL-PCR-I{i:02d}" for i in range(1, 7))
REQUIRED_PCR_PROFILE_BLOCKERS: tuple[str, ...] = tuple(f"AL-PCR-B{i:02d}" for i in range(1, 5))

REQUIRED_PCR_PROFILE_LOCKS: tuple[str, ...] = (
    "PCR_PROFILE=SPECIFIED_DRAFT",
    "TPM_PROFILE=NOT_FROZEN",
    "CONTRACT=SPECIFIED_DRAFT",
    "ATTESTATION=NOT_IMPLEMENTED",
    "BOOT_CHAIN=NOT_IMPLEMENTED",
    "KEY_CEREMONY=NOT_EXECUTED",
    "TRUST_ANCHORS=NOT_SELECTED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

REQUIRED_PCR_PROFILE_TOKENS: tuple[str, ...] = (
    "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
    "ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1",
    "ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1",
    "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
    "AOS-HW-REF-001",
    "x86_64",
    "SHA-256",
    "0x00^32",
    "PCR 0",
    "PCR 4",
    "PCR 7",
    "PCR 11",
    "PCR 14",
    "PCR 15",
    "ARKHE-ATTESTATION-AK",
    "qualifying_data",
    "Boot verification ≠ Measured boot ≠ Remote attestation",
    "DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION",
    "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
    "storage_encryption.proves_boot_integrity = false",
    "PCR_new[p] = SHA-256(PCR_old[p] || bytes(e_k.digest_sha256))",
)

REQUIRED_RIM_LOCKS: tuple[str, ...] = (
    "CONTRACT=SPECIFIED_DRAFT",
    "RIM_SCHEMA=SPECIFIED_DRAFT",
    "PCR_PROFILE=SPECIFIED_DRAFT",
    "TPM_PROFILE=NOT_FROZEN",
    "ATTESTATION=NOT_IMPLEMENTED",
    "BOOT_CHAIN=NOT_IMPLEMENTED",
    "KEY_CEREMONY=NOT_EXECUTED",
    "TRUST_ANCHORS=NOT_SELECTED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

REQUIRED_RIM_FIELDS: tuple[str, ...] = (
    "rim_schema_version",
    "rim_id",
    "release_identifier",
    "target_architecture",
    "pcr_profile_ref",
    "hash_bank",
    "uki_reference",
    "expected_event_log_entries",
    "expected_pcr_digests",
    "quote_verification_policy",
    "anti_rollback_reference",
    "rim_signature",
    "validity_window",
)

REQUIRED_UKI_CHAIN_TOKENS: tuple[str, ...] = (
    "shim",
    "boot manager",
    "systemd-stub",
    "initramfs",
    "cmdline",
    "metadados",
)

REQUIRED_RIM_TECHNICAL_TOKENS: tuple[str, ...] = (
    "ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1",
    "ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1",
    "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
    "Boot verification ≠ Measured boot ≠ Remote attestation",
    "DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION",
    "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
    "AOS-HW-001.schema.json",
    "AOS-BOOT-001.schema.json",
    "AOS-RECOVERY-001.schema.json",
    "Event Log",
    "TPM 2.0",
    "SHA-256",
    "Quote",
    "nonce",
    "qualifying_data",
    "AK",
    "NOT_ENFORCED",
    "storage_encryption.proves_boot_integrity = false",
    "PCR_new[p] = SHA-256(PCR_old[p] || bytes(e_k.digest_sha256))",
)

FORBIDDEN_PREMATURE_CLAIMS: tuple[str, ...] = (
    "PCR_PROFILE=NOT_SPECIFIED",
    "PCR_PROFILE=FROZEN",
    "TPM_PROFILE=FROZEN",
    "ATTESTATION=IMPLEMENTED",
    "BOOT_CHAIN=IMPLEMENTED",
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "HOMOLOGATION=ESTABLISHED",
    "TESTS=PASS",
    "TESTS=PASSED",
    "KERNEL_CONFIG=GENERATED",
    "ISO=GENERATED",
    "INSTALLER=GENERATED",
)

_SYNTHETIC_AK_SECRET = b"synthetic-test-only-arkhe-attestation-ak-key-material"


# ---------------------------------------------------------------------------
# Validação Documental Fail-Closed (RIM + Paridade com Contrato de Boot)
# ---------------------------------------------------------------------------


def validate_rim_document_content(rim_content: str, boot_content: str) -> None:
    """Valida o contrato normativo RIM e sua paridade com o contrato de integridade de boot."""
    if not rim_content or not rim_content.strip():
        raise ValueError(
            "FAIL_CLOSED: documento ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1 está vazio"
        )
    if not boot_content or not boot_content.strip():
        raise ValueError(
            "FAIL_CLOSED: documento ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1 está vazio"
        )

    errors: list[str] = []

    for token in REQUIRED_RIM_TECHNICAL_TOKENS:
        if token not in rim_content:
            errors.append(f"token técnico obrigatório ausente no RIM: {token}")

    for lock in REQUIRED_RIM_LOCKS:
        if lock not in rim_content:
            errors.append(f"trava obrigatória ausente no RIM: {lock}")

    for state in REQUIRED_NINE_STATES:
        if f"`{state}`" not in rim_content:
            errors.append(f"estado normativo ausente no RIM: {state}")
        if f"`{state}`" not in boot_content:
            errors.append(f"estado normativo ausente no contrato de boot: {state}")

    for key_id in REQUIRED_FIVE_KEYS:
        if f"`{key_id}`" not in rim_content:
            errors.append(f"chave obrigatória ausente no RIM: {key_id}")
        if f"`{key_id}`" not in boot_content:
            errors.append(f"chave obrigatória ausente no contrato de boot: {key_id}")

    for uki_token in REQUIRED_UKI_CHAIN_TOKENS:
        if uki_token not in rim_content:
            errors.append(f"componente da cadeia UKI ausente no RIM: {uki_token}")
        if uki_token not in boot_content:
            errors.append(f"componente da cadeia UKI ausente no contrato de boot: {uki_token}")

    for inv_id in REQUIRED_BOOT_INVARIANTS:
        if f"`{inv_id}`" not in rim_content:
            errors.append(f"invariante {inv_id} ausente na rastreabilidade do RIM")
        if f"`{inv_id}`" not in boot_content:
            errors.append(f"invariante {inv_id} ausente no contrato de boot")

    for criterion_id in REQUIRED_BOOT_ACCEPTANCE_CRITERIA:
        if f"`{criterion_id}`" not in rim_content:
            errors.append(f"critério de aceitação {criterion_id} ausente no RIM")
        if not re.search(
            rf"\|\s*`{re.escape(criterion_id)}`\s*\|[^\n]*\|\s*`NOT_RUN`\s*\|",
            boot_content,
        ):
            errors.append(
                f"critério de aceitação {criterion_id} ausente ou fora de NOT_RUN no contrato"
            )

    for rim_inv in REQUIRED_RIM_INVARIANTS:
        if not re.search(rf"\|\s*`{re.escape(rim_inv)}`\s*\|", rim_content):
            errors.append(f"invariante do RIM ausente na tabela: {rim_inv}")

    for rim_field in REQUIRED_RIM_FIELDS:
        if not re.search(rf"\|\s*`{re.escape(rim_field)}`\s*\|", rim_content):
            errors.append(f"campo obrigatório do RIM ausente na tabela: {rim_field}")

    for blocker_id in REQUIRED_RIM_BLOCKERS:
        if not re.search(
            rf"\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*`BLOCKED`\s*\|",
            rim_content,
        ):
            errors.append(f"bloqueio do RIM ausente ou sem status BLOCKED: {blocker_id}")

    if "docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md" not in boot_content:
        errors.append(
            "contrato de boot deve referenciar o arquivo publicado do RIM em docs/contracts/"
        )

    for critical_lock in (
        "PCR_PROFILE=SPECIFIED_DRAFT",
        "TPM_PROFILE=NOT_FROZEN",
        "ATTESTATION=NOT_IMPLEMENTED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ):
        if critical_lock not in boot_content:
            errors.append(f"trava crítica ausente no contrato de boot: {critical_lock}")

    if "PCR_PROFILE=NOT_SPECIFIED" in boot_content:
        errors.append("contrato de boot não pode manter PCR_PROFILE=NOT_SPECIFIED")

    for forbidden in FORBIDDEN_PREMATURE_CLAIMS:
        if forbidden in rim_content:
            errors.append(f"alegação prematura proibida detectada no RIM: {forbidden}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1:\n"
            f" - {joined}"
        )


def validate_rim_contract_on_disk(repo_root: Path = REPO_ROOT) -> None:
    """Carrega e valida os contratos RIM e de integridade de boot diretamente do disco."""
    rim_path = repo_root / RIM_CONTRACT_REL_PATH
    boot_path = repo_root / BOOT_CONTRACT_REL_PATH
    if not rim_path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: contrato RIM ausente: {RIM_CONTRACT_REL_PATH}")
    if not boot_path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: contrato de boot ausente: {BOOT_CONTRACT_REL_PATH}")

    validate_rim_document_content(
        rim_path.read_text(encoding="utf-8"),
        boot_path.read_text(encoding="utf-8"),
    )


def validate_pcr_profile_document_content(pcr_content: str) -> None:
    """Valida o perfil normativo ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1 em modo fail-closed."""
    if not pcr_content or not pcr_content.strip():
        raise ValueError("FAIL_CLOSED: documento ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1 está vazio")

    errors: list[str] = []

    for token in REQUIRED_PCR_PROFILE_TOKENS:
        if token not in pcr_content:
            errors.append(f"token técnico obrigatório ausente no perfil PCR: {token}")

    for lock in REQUIRED_PCR_PROFILE_LOCKS:
        if lock not in pcr_content:
            errors.append(f"trava obrigatória ausente no perfil PCR: {lock}")

    for inv_id in REQUIRED_PCR_PROFILE_INVARIANTS:
        if not re.search(rf"\|\s*`{re.escape(inv_id)}`\s*\|", pcr_content):
            errors.append(f"invariante do perfil PCR ausente na tabela: {inv_id}")

    for blocker_id in REQUIRED_PCR_PROFILE_BLOCKERS:
        if not re.search(
            rf"\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*`BLOCKED`\s*\|",
            pcr_content,
        ):
            errors.append(f"bloqueio do perfil PCR ausente ou sem status BLOCKED: {blocker_id}")

    for forbidden in FORBIDDEN_PREMATURE_CLAIMS:
        if forbidden in pcr_content:
            errors.append(f"alegação prematura proibida detectada no perfil PCR: {forbidden}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1:\n - {joined}"
        )


def validate_pcr_profile_contract_on_disk(repo_root: Path = REPO_ROOT) -> None:
    """Carrega e valida ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1 diretamente do disco."""
    pcr_path = repo_root / PCR_PROFILE_REL_PATH
    if not pcr_path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: perfil PCR x86_64 ausente: {PCR_PROFILE_REL_PATH}")

    validate_pcr_profile_document_content(pcr_path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Avaliador Determinístico em Memória (Replay TPM 2.0 SHA-256 + Quote/Nonce/AK)
# ---------------------------------------------------------------------------


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _compute_composite_pcr_digest(pcr_map: dict[int, str]) -> str:
    """Calcula o resumo SHA-256 composto determinístico sobre os PCRs ordenados por índice."""
    hasher = hashlib.sha256()
    for pcr_idx in sorted(pcr_map):
        hasher.update(pcr_idx.to_bytes(4, "big"))
        hasher.update(bytes.fromhex(pcr_map[pcr_idx]))
    return hasher.hexdigest()


def _sign_synthetic_quote(
    qualifying_nonce_hex: str,
    pcr_composite_digest: str,
    ak_id: str,
    secret: bytes = _SYNTHETIC_AK_SECRET,
) -> str:
    """Gera assinatura sintética determinística exclusivamente para testes em memória."""
    payload = json.dumps(
        {
            "ak_id": ak_id,
            "pcr_composite_digest": pcr_composite_digest,
            "qualifying_nonce_hex": qualifying_nonce_hex,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


def replay_tpm2_event_log_sha256(events: Any) -> tuple[str, dict[int, str]]:
    """Executa replay determinístico de Event Log TPM 2.0 SHA-256 em modo fail-closed.

    Retorna `(status, pcr_digests)`:
    - `status == "OK"`: replay completo e íntegro.
    - `status == "INDETERMINATE"`: log ausente, vazio ou estruturalmente incompleto.
    - `status == "REJECTED"`: algoritmo proibido (ex.: SHA-1), ordem quebrada ou digest inválido.
    """
    if not isinstance(events, list) or not events:
        return "INDETERMINATE", {}

    pcrs: dict[int, bytes] = {}
    for expected_seq, entry in enumerate(events):
        if not isinstance(entry, dict):
            return "REJECTED", {}

        if entry.get("truncated") is True:
            return "INDETERMINATE", {}

        seq = entry.get("sequence_index")
        if seq != expected_seq:
            return "REJECTED", {}

        hash_alg = entry.get("hash_alg")
        if hash_alg != "SHA-256":
            return "REJECTED", {}

        pcr_index = entry.get("pcr_index")
        if not isinstance(pcr_index, int) or isinstance(pcr_index, bool) or pcr_index < 0:
            return "REJECTED", {}

        digest_hex = entry.get("digest_sha256")
        if not _is_valid_sha256_hex(digest_hex):
            return "REJECTED", {}

        prev = pcrs.get(pcr_index, bytes(32))
        pcrs[pcr_index] = hashlib.sha256(prev + bytes.fromhex(digest_hex)).digest()

    return "OK", {idx: raw.hex() for idx, raw in pcrs.items()}


def evaluate_boot_rim_state(
    evidence: dict[str, Any],
    rim: dict[str, Any],
    *,
    expected_nonce_hex: str,
    consumed_nonces: set[str] | None = None,
    ak_secret: bytes = _SYNTHETIC_AK_SECRET,
) -> str:
    """Avalia evidências de boot contra o RIM e retorna um dos 9 estados normativos.

    Invariante fail-closed: incerteza, ausência ou corrupção em qualquer propriedade obrigatória
    nunca produz `VERIFIED_WITHIN_SCOPE`, forçando `INDETERMINATE`, `REJECTED` ou
    `RECOVERY_REQUIRED`.
    """
    if not isinstance(evidence, dict) or not isinstance(rim, dict):
        return "INDETERMINATE"

    # 1. Modo de recuperação isolado (nunca promove para VERIFIED_WITHIN_SCOPE)
    if evidence.get("boot_mode") == "RECOVERY":
        if (
            evidence.get("uki_signer_key_id") == "ARKHE-RECOVERY-SIGNING-KEY"
            and evidence.get("recovery_independent_of_agi_go") is True
            and evidence.get("recovery_independent_of_network") is True
        ):
            return "RECOVERY_BOOTED"
        return "REJECTED"

    # 2. Falhas críticas que exigem modo de recuperação isolado
    if evidence.get("bootloader_chain_status") == "CORRUPTED":
        return "RECOVERY_REQUIRED"
    if evidence.get("rootfs_integrity_state") == "CORRUPTED":
        return "RECOVERY_REQUIRED"
    if evidence.get("uki_integrity_state") == "CORRUPTED":
        return "RECOVERY_REQUIRED"

    # 3. Campos obrigatórios ausentes ou incertos -> INDETERMINATE
    mandatory_keys = (
        "uefi_secure_boot_state",
        "bootloader_chain_status",
        "uki_digest_sha256",
        "uki_signer_key_id",
        "kernel_cmdline_effective",
        "kernel_lockdown_mode",
        "kernel_module_enforcement_state",
        "rootfs_integrity_state",
        "tpm_hash_bank",
        "tpm_pcr_profile_ref",
        "tpm_pcr_profile_status",
        "event_log",
        "quote",
        "anti_rollback_status",
    )
    for field in mandatory_keys:
        val = evidence.get(field)
        if val is None or val == "" or val == "UNKNOWN":
            return "INDETERMINATE"

    # 4. Validação de política de boot verificado e chaves
    if evidence["uefi_secure_boot_state"] != "ENFORCING":
        return "REJECTED"
    if evidence["bootloader_chain_status"] != "VERIFIED":
        return "INDETERMINATE"
    if evidence["uki_signer_key_id"] != "ARKHE-BOOT-SIGNING-KEY":
        return "REJECTED"

    uki_ref = rim.get("uki_reference")
    if not isinstance(uki_ref, dict):
        return "INDETERMINATE"
    if evidence["uki_digest_sha256"] != uki_ref.get("uki_digest_sha256"):
        return "REJECTED"
    if evidence["kernel_cmdline_effective"] != uki_ref.get("cmdline_expected"):
        return "REJECTED"
    if evidence["kernel_lockdown_mode"] not in ("integrity", "confidentiality"):
        return "REJECTED"
    if evidence["kernel_module_enforcement_state"] != "ENFORCED_SIGNED_ONLY":
        return "REJECTED"
    if evidence["rootfs_integrity_state"] != "VERIFIED":
        return "INDETERMINATE"

    # 5. Honestidade epistêmica de anti-rollback (AL-BOOT-I10)
    ar_status = evidence["anti_rollback_status"]
    hw_counter_validated = evidence.get("hardware_monotonic_counter_validated")
    if ar_status == "ENFORCED" and hw_counter_validated is not True:
        return "REJECTED"
    if ar_status not in ("ENFORCED", "NOT_ENFORCED"):
        return "INDETERMINATE"

    # 6. Validação do banco de hash TPM e perfil PCR (PCR_PROFILE!=FROZEN / TPM_PROFILE=NOT_FROZEN -> INDETERMINATE)
    if evidence["tpm_hash_bank"] != "SHA-256" or rim.get("hash_bank") != "SHA-256":
        return "REJECTED"
    if evidence["tpm_pcr_profile_ref"] != "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1":
        return "INDETERMINATE"
    if evidence["tpm_pcr_profile_status"] != "FROZEN" or rim.get("pcr_profile_status") != "FROZEN":
        return "INDETERMINATE"
    if (
        evidence.get("tpm_profile_status") == "NOT_FROZEN"
        or rim.get("tpm_profile_status") == "NOT_FROZEN"
    ):
        return "INDETERMINATE"

    # 7. Replay determinístico do Event Log TPM 2.0 SHA-256
    replay_status, replayed_pcrs = replay_tpm2_event_log_sha256(evidence["event_log"])
    if replay_status != "OK":
        return replay_status

    expected_pcrs = rim.get("expected_pcr_digests")
    if not isinstance(expected_pcrs, dict) or not expected_pcrs:
        return "INDETERMINATE"
    for pcr_idx, expected_digest in expected_pcrs.items():
        if pcr_idx not in replayed_pcrs:
            return "INDETERMINATE"
        if not hmac.compare_digest(replayed_pcrs[pcr_idx], expected_digest):
            return "REJECTED"

    # 8. Verificação de Quote TPM 2.0 com nonce anti-replay (>= 32 bytes) e AK
    quote = evidence["quote"]
    if not isinstance(quote, dict):
        return "INDETERMINATE"

    if quote.get("ak_key_role") != "ARKHE-ATTESTATION-AK":
        return "REJECTED"
    if quote.get("ak_cert_chain_verified") is not True:
        return "INDETERMINATE"

    nonce_hex = quote.get("qualifying_nonce_hex")
    if not isinstance(nonce_hex, str):
        return "REJECTED"
    try:
        nonce_bytes = bytes.fromhex(nonce_hex)
    except ValueError:
        return "REJECTED"
    if len(nonce_bytes) < 32:
        return "REJECTED"
    if consumed_nonces is not None and nonce_hex in consumed_nonces:
        return "REJECTED"
    if not hmac.compare_digest(nonce_hex, expected_nonce_hex):
        return "REJECTED"

    replayed_composite = _compute_composite_pcr_digest(
        {idx: replayed_pcrs[idx] for idx in expected_pcrs}
    )
    quote_composite = quote.get("pcr_composite_digest")
    if not isinstance(quote_composite, str) or not hmac.compare_digest(
        quote_composite, replayed_composite
    ):
        return "REJECTED"

    ak_id = quote.get("ak_id")
    signature_hex = quote.get("signature_hex")
    if not isinstance(ak_id, str) or not ak_id or not isinstance(signature_hex, str):
        return "REJECTED"

    expected_sig = _sign_synthetic_quote(
        qualifying_nonce_hex=nonce_hex,
        pcr_composite_digest=quote_composite,
        ak_id=ak_id,
        secret=ak_secret,
    )
    if not hmac.compare_digest(signature_hex, expected_sig):
        return "REJECTED"

    if consumed_nonces is not None:
        consumed_nonces.add(nonce_hex)

    return "VERIFIED_WITHIN_SCOPE"


def _build_synthetic_valid_bundle() -> tuple[dict[str, Any], dict[str, Any], str]:
    """Constrói um pacote sintético completo em memória para validar replay SHA-256 e Quote."""
    events = [
        {
            "sequence_index": 0,
            "pcr_index": 0,
            "hash_alg": "SHA-256",
            "component_role": "uefi_firmware",
            "digest_sha256": _sha256_hex(b"arkhe-synthetic-uefi-firmware-v0.1"),
        },
        {
            "sequence_index": 1,
            "pcr_index": 4,
            "hash_alg": "SHA-256",
            "component_role": "shim_boot_manager",
            "digest_sha256": _sha256_hex(b"arkhe-synthetic-shim-and-boot-manager-v0.1"),
        },
        {
            "sequence_index": 2,
            "pcr_index": 4,
            "hash_alg": "SHA-256",
            "component_role": "uki_systemd_stub_kernel_initramfs_cmdline_metadata",
            "digest_sha256": _sha256_hex(b"arkhe-synthetic-uki-bundle-v0.1"),
        },
    ]
    replay_status, expected_pcrs = replay_tpm2_event_log_sha256(events)
    assert replay_status == "OK"

    nonce_hex = _sha256_hex(b"fresh-challenge-nonce-session-001")
    ak_id = "ak-synthetic-platform-001"
    composite = _compute_composite_pcr_digest(expected_pcrs)
    sig_hex = _sign_synthetic_quote(nonce_hex, composite, ak_id)
    uki_digest = _sha256_hex(b"arkhe-synthetic-signed-uki-pe-coff")

    rim: dict[str, Any] = {
        "rim_schema_version": "arkhe.linux.boot.rim.v0.1-draft",
        "hash_bank": "SHA-256",
        "pcr_profile_ref": "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
        "pcr_profile_status": "FROZEN",
        "tpm_profile_status": "FROZEN",
        "uki_reference": {
            "uki_digest_sha256": uki_digest,
            "cmdline_expected": "ro lockdown=integrity quiet",
        },
        "expected_pcr_digests": expected_pcrs,
    }

    evidence: dict[str, Any] = {
        "boot_mode": "NORMAL",
        "uefi_secure_boot_state": "ENFORCING",
        "bootloader_chain_status": "VERIFIED",
        "uki_integrity_state": "VERIFIED",
        "uki_digest_sha256": uki_digest,
        "uki_signer_key_id": "ARKHE-BOOT-SIGNING-KEY",
        "kernel_cmdline_effective": "ro lockdown=integrity quiet",
        "kernel_lockdown_mode": "integrity",
        "kernel_module_enforcement_state": "ENFORCED_SIGNED_ONLY",
        "rootfs_integrity_state": "VERIFIED",
        "tpm_hash_bank": "SHA-256",
        "tpm_pcr_profile_ref": "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
        "tpm_pcr_profile_status": "FROZEN",
        "tpm_profile_status": "FROZEN",
        "event_log": events,
        "quote": {
            "ak_id": ak_id,
            "ak_key_role": "ARKHE-ATTESTATION-AK",
            "ak_cert_chain_verified": True,
            "qualifying_nonce_hex": nonce_hex,
            "pcr_composite_digest": composite,
            "signature_hex": sig_hex,
        },
        "anti_rollback_status": "NOT_ENFORCED",
        "hardware_monotonic_counter_validated": False,
    }
    return evidence, rim, nonce_hex


# ---------------------------------------------------------------------------
# Testes Positivos (Disco + Em Memória)
# ---------------------------------------------------------------------------


def test_rim_contract_and_boot_contract_parity_on_disk() -> None:
    """Valida o contrato RIM real em disco e sua paridade com o contrato de boot."""
    validate_rim_contract_on_disk(REPO_ROOT)


def test_pcr_profile_x86_64_contract_exists() -> None:
    """Teste consumidor principal: exige existência e travas de ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1."""
    validate_pcr_profile_contract_on_disk(REPO_ROOT)


def test_al_boot_b02_reconciled_with_published_rim() -> None:
    """AL-BOOT-B02 deve referenciar o RIM e seu JSON Schema em rascunho normativo (SPECIFIED_DRAFT)."""
    boot_text = (REPO_ROOT / BOOT_CONTRACT_REL_PATH).read_text(encoding="utf-8")
    match = re.search(r"^\|\s*2\s*\|\s*`AL-BOOT-B02`\s*\|(?P<row>[^\n]+)$", boot_text, re.MULTILINE)
    assert match is not None
    row = match.group("row")
    assert "docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md" in row
    assert "docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json" in row
    assert "RIM_SCHEMA=SPECIFIED_DRAFT" in row
    assert "IMPLEMENTATION=NOT_AUTHORIZED" in row
    assert "`SPECIFIED_DRAFT`" in row
    assert "próximo documento recomendado" not in row


def test_in_memory_rim_replay_and_quote_verification_succeeds_only_when_complete() -> None:
    """Replay determinístico SHA-256 e Quote válido com nonce + AK produzem VERIFIED_WITHIN_SCOPE."""
    evidence, rim, nonce_hex = _build_synthetic_valid_bundle()
    consumed: set[str] = set()

    state = evaluate_boot_rim_state(
        evidence,
        rim,
        expected_nonce_hex=nonce_hex,
        consumed_nonces=consumed,
    )
    assert state == "VERIFIED_WITHIN_SCOPE"

    # Reutilizar o mesmo nonce/Quote deve falhar fechado (replay -> REJECTED)
    replayed_state = evaluate_boot_rim_state(
        evidence,
        rim,
        expected_nonce_hex=nonce_hex,
        consumed_nonces=consumed,
    )
    assert replayed_state == "REJECTED"


def test_recovery_booted_never_promotes_to_verified_within_scope() -> None:
    """Inicialização autenticada de recuperação produz RECOVERY_BOOTED, nunca VERIFIED_WITHIN_SCOPE."""
    evidence, rim, nonce_hex = _build_synthetic_valid_bundle()
    evidence["boot_mode"] = "RECOVERY"
    evidence["uki_signer_key_id"] = "ARKHE-RECOVERY-SIGNING-KEY"
    evidence["recovery_independent_of_agi_go"] = True
    evidence["recovery_independent_of_network"] = True

    state = evaluate_boot_rim_state(evidence, rim, expected_nonce_hex=nonce_hex)
    assert state == "RECOVERY_BOOTED"
    assert state != "VERIFIED_WITHIN_SCOPE"


# ---------------------------------------------------------------------------
# Testes Negativos Fail-Closed em Memória (Incerteza Nunca Produz VERIFIED_WITHIN_SCOPE)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "mandatory_field",
    [
        "uefi_secure_boot_state",
        "bootloader_chain_status",
        "uki_digest_sha256",
        "uki_signer_key_id",
        "kernel_cmdline_effective",
        "kernel_lockdown_mode",
        "kernel_module_enforcement_state",
        "rootfs_integrity_state",
        "tpm_hash_bank",
        "tpm_pcr_profile_ref",
        "tpm_pcr_profile_status",
        "event_log",
        "quote",
        "anti_rollback_status",
    ],
)
@pytest.mark.parametrize("uncertain_value", [None, "", "UNKNOWN"])
def test_uncertainty_in_any_mandatory_property_never_yields_verified_within_scope(
    mandatory_field: str,
    uncertain_value: Any,
) -> None:
    """Incerteza em qualquer propriedade obrigatória nunca produz VERIFIED_WITHIN_SCOPE."""
    evidence, rim, nonce_hex = _build_synthetic_valid_bundle()
    evidence[mandatory_field] = uncertain_value

    state = evaluate_boot_rim_state(evidence, rim, expected_nonce_hex=nonce_hex)
    assert state != "VERIFIED_WITHIN_SCOPE"
    assert state in UNCERTAINTY_FAIL_CLOSED_STATES


def test_pcr_profile_not_specified_forces_indeterminate() -> None:
    """Com PCR_PROFILE=NOT_SPECIFIED, o avaliador nunca emite VERIFIED_WITHIN_SCOPE."""
    evidence, rim, nonce_hex = _build_synthetic_valid_bundle()
    evidence["tpm_pcr_profile_status"] = "NOT_SPECIFIED"
    rim["pcr_profile_status"] = "NOT_SPECIFIED"

    state = evaluate_boot_rim_state(evidence, rim, expected_nonce_hex=nonce_hex)
    assert state == "INDETERMINATE"
    assert state in UNCERTAINTY_FAIL_CLOSED_STATES


def test_pcr_profile_specified_draft_still_forces_indeterminate() -> None:
    """Com PCR_PROFILE=SPECIFIED_DRAFT (não congelado), nunca emite VERIFIED_WITHIN_SCOPE."""
    evidence, rim, nonce_hex = _build_synthetic_valid_bundle()
    evidence["tpm_pcr_profile_status"] = "SPECIFIED_DRAFT"
    rim["pcr_profile_status"] = "SPECIFIED_DRAFT"

    state = evaluate_boot_rim_state(evidence, rim, expected_nonce_hex=nonce_hex)
    assert state == "INDETERMINATE"
    assert state in UNCERTAINTY_FAIL_CLOSED_STATES


def test_sha1_downgrade_and_tampered_or_truncated_event_log_fail_closed() -> None:
    """Banco SHA-1, truncamento ou adulteração do Event Log nunca produzem VERIFIED_WITHIN_SCOPE."""
    base_evidence, rim, nonce_hex = _build_synthetic_valid_bundle()

    # Downgrade para SHA-1
    sha1_ev = copy.deepcopy(base_evidence)
    sha1_ev["tpm_hash_bank"] = "SHA-1"
    assert evaluate_boot_rim_state(sha1_ev, rim, expected_nonce_hex=nonce_hex) == "REJECTED"

    # Event Log truncado
    trunc_ev = copy.deepcopy(base_evidence)
    trunc_ev["event_log"][-1]["truncated"] = True
    assert evaluate_boot_rim_state(trunc_ev, rim, expected_nonce_hex=nonce_hex) == "INDETERMINATE"

    # Event Log fora de ordem
    reordered_ev = copy.deepcopy(base_evidence)
    reordered_ev["event_log"][1]["sequence_index"] = 9
    assert evaluate_boot_rim_state(reordered_ev, rim, expected_nonce_hex=nonce_hex) == "REJECTED"

    # Evento adulterado divergindo do RIM e do Quote
    tampered_ev = copy.deepcopy(base_evidence)
    tampered_ev["event_log"][2]["digest_sha256"] = _sha256_hex(b"tampered-uki-event")
    assert evaluate_boot_rim_state(tampered_ev, rim, expected_nonce_hex=nonce_hex) == "REJECTED"


def test_quote_nonce_ak_and_key_role_violations_fail_closed() -> None:
    """Violações de nonce, assinatura AK ou papel das 5 chaves forçam REJECTED/INDETERMINATE."""
    base_evidence, rim, nonce_hex = _build_synthetic_valid_bundle()

    # Nonce divergente
    wrong_nonce_ev = copy.deepcopy(base_evidence)
    assert (
        evaluate_boot_rim_state(
            wrong_nonce_ev,
            rim,
            expected_nonce_hex=_sha256_hex(b"different-challenge-nonce"),
        )
        == "REJECTED"
    )

    # Nonce curto (< 32 bytes)
    short_nonce_ev = copy.deepcopy(base_evidence)
    short_nonce_ev["quote"]["qualifying_nonce_hex"] = "deadbeef"
    assert evaluate_boot_rim_state(short_nonce_ev, rim, expected_nonce_hex="deadbeef") == "REJECTED"

    # Assinatura de Quote adulterada
    bad_sig_ev = copy.deepcopy(base_evidence)
    bad_sig_ev["quote"]["signature_hex"] = "0" * 64
    assert evaluate_boot_rim_state(bad_sig_ev, rim, expected_nonce_hex=nonce_hex) == "REJECTED"

    # Cadeia de certificação da AK não verificada -> INDETERMINATE
    unverified_ak_ev = copy.deepcopy(base_evidence)
    unverified_ak_ev["quote"]["ak_cert_chain_verified"] = False
    assert (
        evaluate_boot_rim_state(unverified_ak_ev, rim, expected_nonce_hex=nonce_hex)
        == "INDETERMINATE"
    )

    # Uso cruzado de chave: ARKHE-REPOSITORY-KEY assinando UKI -> REJECTED
    wrong_uki_key_ev = copy.deepcopy(base_evidence)
    wrong_uki_key_ev["uki_signer_key_id"] = "ARKHE-REPOSITORY-KEY"
    assert (
        evaluate_boot_rim_state(wrong_uki_key_ev, rim, expected_nonce_hex=nonce_hex) == "REJECTED"
    )

    # Uso cruzado de chave: ARKHE-BOOT-SIGNING-KEY assinando Quote -> REJECTED
    wrong_quote_key_ev = copy.deepcopy(base_evidence)
    wrong_quote_key_ev["quote"]["ak_key_role"] = "ARKHE-BOOT-SIGNING-KEY"
    assert (
        evaluate_boot_rim_state(wrong_quote_key_ev, rim, expected_nonce_hex=nonce_hex) == "REJECTED"
    )


def test_corrupted_operational_boot_chain_or_rootfs_forces_recovery_required() -> None:
    """Corrupção crítica da cadeia de boot ou rootfs força RECOVERY_REQUIRED."""
    base_evidence, rim, nonce_hex = _build_synthetic_valid_bundle()

    corrupt_boot = copy.deepcopy(base_evidence)
    corrupt_boot["bootloader_chain_status"] = "CORRUPTED"
    assert (
        evaluate_boot_rim_state(corrupt_boot, rim, expected_nonce_hex=nonce_hex)
        == "RECOVERY_REQUIRED"
    )

    corrupt_rootfs = copy.deepcopy(base_evidence)
    corrupt_rootfs["rootfs_integrity_state"] = "CORRUPTED"
    assert (
        evaluate_boot_rim_state(corrupt_rootfs, rim, expected_nonce_hex=nonce_hex)
        == "RECOVERY_REQUIRED"
    )


def test_anti_rollback_enforced_without_hardware_counter_rejected() -> None:
    """Alegar anti-rollback ENFORCED sem contador monotônico em hardware impõe REJECTED."""
    evidence, rim, nonce_hex = _build_synthetic_valid_bundle()
    evidence["anti_rollback_status"] = "ENFORCED"
    evidence["hardware_monotonic_counter_validated"] = False

    state = evaluate_boot_rim_state(evidence, rim, expected_nonce_hex=nonce_hex)
    assert state == "REJECTED"


# ---------------------------------------------------------------------------
# Testes Negativos Fail-Closed em Disco (Remoção / Adulteração de Cláusulas)
# ---------------------------------------------------------------------------


def test_fails_closed_when_rim_document_is_missing(tmp_path: Path) -> None:
    """Ausência do documento RIM em disco deve falhar imediatamente."""
    with pytest.raises(FileNotFoundError, match="FAIL_CLOSED"):
        validate_rim_contract_on_disk(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        *REQUIRED_NINE_STATES,
        *REQUIRED_FIVE_KEYS,
        "AL-BOOT-I01",
        "AL-BOOT-I12",
        "BOOT-AT-001",
        "BOOT-AT-018",
        "AL-RIM-I01",
        "AL-RIM-I08",
        "AL-RIM-B01",
        "AL-RIM-B06",
        "systemd-stub",
        "boot manager",
        "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
        "PCR_PROFILE=SPECIFIED_DRAFT",
        "TPM_PROFILE=NOT_FROZEN",
        "ATTESTATION=NOT_IMPLEMENTED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ],
)
def test_fails_closed_when_critical_token_removed_from_rim_document(critical_token: str) -> None:
    """Remover qualquer estado, chave, invariante, critério ou trava do RIM deve falhar fechado."""
    rim_text = (REPO_ROOT / RIM_CONTRACT_REL_PATH).read_text(encoding="utf-8")
    boot_text = (REPO_ROOT / BOOT_CONTRACT_REL_PATH).read_text(encoding="utf-8")

    tampered_rim = rim_text.replace(critical_token, "REMOVED_BY_MUTATION_TEST")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_rim_document_content(tampered_rim, boot_text)


@pytest.mark.parametrize(
    "premature_claim",
    [
        "PCR_PROFILE=NOT_SPECIFIED",
        "PCR_PROFILE=FROZEN",
        "ATTESTATION=IMPLEMENTED",
        "IMPLEMENTATION=AUTHORIZED",
        "FREEZE=AUTHORIZED",
        "TESTS=PASS",
    ],
)
def test_fails_closed_when_premature_claim_injected_in_rim_document(premature_claim: str) -> None:
    """Injetar alegação prematura de freeze ou implementação no RIM deve falhar fechado."""
    rim_text = (REPO_ROOT / RIM_CONTRACT_REL_PATH).read_text(encoding="utf-8")
    boot_text = (REPO_ROOT / BOOT_CONTRACT_REL_PATH).read_text(encoding="utf-8")

    tampered_rim = f"{rim_text}\n{premature_claim}\n"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_rim_document_content(tampered_rim, boot_text)


def test_fails_closed_when_pcr_profile_document_is_missing(tmp_path: Path) -> None:
    """Ausência de ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md em disco deve falhar imediatamente."""
    with pytest.raises(FileNotFoundError, match="FAIL_CLOSED"):
        validate_pcr_profile_contract_on_disk(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "PCR_PROFILE=SPECIFIED_DRAFT",
        "TPM_PROFILE=NOT_FROZEN",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "PCR 0",
        "PCR 4",
        "PCR 7",
        "PCR 11",
        "PCR 14",
        "AL-PCR-I01",
        "AL-PCR-I06",
        "AL-PCR-B01",
        "AL-PCR-B04",
    ],
)
def test_fails_closed_when_critical_token_removed_from_pcr_profile(critical_token: str) -> None:
    """Remover trava, índice PCR, invariante ou bloqueio do perfil PCR deve falhar fechado."""
    pcr_text = (REPO_ROOT / PCR_PROFILE_REL_PATH).read_text(encoding="utf-8")
    tampered_pcr = pcr_text.replace(critical_token, "REMOVED_BY_MUTATION_TEST")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_pcr_profile_document_content(tampered_pcr)


@pytest.mark.parametrize(
    "premature_claim",
    [
        "PCR_PROFILE=FROZEN",
        "TPM_PROFILE=FROZEN",
        "IMPLEMENTATION=AUTHORIZED",
        "FREEZE=AUTHORIZED",
        "TESTS=PASS",
    ],
)
def test_fails_closed_when_premature_claim_injected_in_pcr_profile(premature_claim: str) -> None:
    """Injetar alegação prematura de freeze ou autorização no perfil PCR deve falhar fechado."""
    pcr_text = (REPO_ROOT / PCR_PROFILE_REL_PATH).read_text(encoding="utf-8")
    tampered_pcr = f"{pcr_text}\n{premature_claim}\n"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_pcr_profile_document_content(tampered_pcr)


# ---------------------------------------------------------------------------
# Validação JSON Schema Draft 2020-12 (ARKHE-LINUX-BOOT-RIM-v0.1.schema.json)
# ---------------------------------------------------------------------------

REQUIRED_NINETEEN_EVIDENCE_FIELDS: tuple[str, ...] = (
    "evidence_schema_version",
    "boot_session_id",
    "timestamp_utc",
    "platform_identity_ref",
    "uefi_secure_boot_state",
    "uefi_trust_variables_digest",
    "bootloader_chain_status",
    "uki_digest_sha256",
    "uki_signer_key_id",
    "kernel_cmdline_effective",
    "kernel_lockdown_mode",
    "kernel_module_enforcement_state",
    "rootfs_integrity_state",
    "tpm_hash_bank",
    "tpm_pcr_profile_ref",
    "tpm_event_log_digest_sha256",
    "attestation_quote_envelope",
    "anti_rollback_status",
    "boot_integrity_state",
)


def _build_rim_json_schema_validator(repo_root: Path = REPO_ROOT) -> Draft202012Validator:
    """Carrega ARKHE-LINUX-BOOT-RIM-v0.1.schema.json e instancia Draft202012Validator estrito."""
    schema_path = repo_root / RIM_SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: schema RIM ausente: {RIM_SCHEMA_REL_PATH}")

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)

    return Draft202012Validator(schema, format_checker=_build_utc_format_checker())


def _build_valid_rim_schema_payload(
    *,
    pcr_profile_status: str = "SPECIFIED_DRAFT",
    tpm_profile_status: str = "NOT_FROZEN",
    boot_integrity_state: str = "INDETERMINATE",
) -> dict[str, Any]:
    """Constrói payload sintético completo em conformidade com ARKHE-LINUX-BOOT-RIM-v0.1.schema.json."""
    uki_digest = _sha256_hex(b"arkhe-synthetic-uki-schema-v0.1")
    nonce_hex = _sha256_hex(b"arkhe-synthetic-challenge-nonce-32bytes")
    pcr0 = _sha256_hex(b"arkhe-pcr0-uefi-firmware")
    pcr7 = _sha256_hex(b"arkhe-pcr7-secure-boot-policy")
    pcr11 = _sha256_hex(b"arkhe-pcr11-uki-systemd-stub")
    pcr14 = _sha256_hex(b"arkhe-pcr14-shim-mok")
    composite = _compute_composite_pcr_digest({0: pcr0, 7: pcr7, 11: pcr11, 14: pcr14})

    return {
        "rim_schema_version": "arkhe.linux.boot.rim.v0.1-draft",
        "rim_id": "rim-arkhe-linux-x86_64-2026-001",
        "release_identifier": "arkhe-linux-26.04-draft-0.1",
        "target_architecture": "x86_64",
        "pcr_profile_ref": "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
        "pcr_profile_status": pcr_profile_status,
        "tpm_profile_status": tpm_profile_status,
        "hash_bank": "SHA-256",
        "key_roles": list(REQUIRED_FIVE_KEYS),
        "uki_reference": {
            "systemd_stub_digest_sha256": _sha256_hex(b"systemd-stub"),
            "kernel_digest_sha256": _sha256_hex(b"vmlinuz"),
            "initramfs_digest_sha256": _sha256_hex(b"initramfs"),
            "cmdline_digest_sha256": _sha256_hex(b"ro lockdown=integrity quiet"),
            "metadata_digest_sha256": _sha256_hex(b"os-release-sbat"),
            "uki_digest_sha256": uki_digest,
            "uki_signer_key_id": "ARKHE-BOOT-SIGNING-KEY",
            "security_version_number": 1,
        },
        "expected_event_log_entries": [
            {
                "sequence_index": 0,
                "pcr_index": 0,
                "event_type": "EV_S_CRTM_VERSION",
                "digest_sha256": pcr0,
                "component_role": "uefi_firmware",
                "required": True,
            },
            {
                "sequence_index": 1,
                "pcr_index": 7,
                "event_type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
                "digest_sha256": pcr7,
                "component_role": "uefi_secure_boot_policy",
                "required": True,
            },
            {
                "sequence_index": 2,
                "pcr_index": 11,
                "event_type": "EV_IPL",
                "digest_sha256": pcr11,
                "component_role": "uki_systemd_stub",
                "required": True,
            },
            {
                "sequence_index": 3,
                "pcr_index": 14,
                "event_type": "EV_IPL",
                "digest_sha256": pcr14,
                "component_role": "shim_mok",
                "required": True,
            },
        ],
        "expected_pcr_digests": {
            "0": pcr0,
            "7": pcr7,
            "11": pcr11,
            "14": pcr14,
        },
        "quote_verification_policy": {
            "min_nonce_bytes": 32,
            "ak_key_role": "ARKHE-ATTESTATION-AK",
            "require_ak_cert_chain": True,
            "require_event_log_quote_match": True,
            "reject_sha1_only": True,
        },
        "anti_rollback_reference": {
            "minimum_svn": 1,
            "hardware_counter_required": False,
            "fallback_status": "NOT_ENFORCED",
        },
        "rim_signature": {
            "signer_key_role": "ARKHE-ROOT-RELEASE-KEY",
            "signature_algorithm": "Ed25519",
            "signature_hex": "a" * 128,
        },
        "validity_window": {
            "issued_at_utc": "2026-12-31T00:00:00Z",
            "expires_at_utc": "2027-06-30T23:59:59Z",
        },
        "evidence": {
            "evidence_schema_version": "arkhe.linux.boot.evidence.v0.1-draft",
            "boot_session_id": "boot-session-x86_64-0001",
            "timestamp_utc": "2026-12-31T12:00:00Z",
            "platform_identity_ref": "AOS-HW-REF-001:synthetic-node-01",
            "uefi_secure_boot_state": "ENFORCING",
            "uefi_trust_variables_digest": _sha256_hex(b"pk-kek-db-dbx-oem-ms"),
            "bootloader_chain_status": "VERIFIED",
            "uki_digest_sha256": uki_digest,
            "uki_signer_key_id": "ARKHE-BOOT-SIGNING-KEY",
            "kernel_cmdline_effective": "ro lockdown=integrity quiet",
            "kernel_lockdown_mode": "integrity",
            "kernel_module_enforcement_state": "ENFORCED_SIGNED_ONLY",
            "rootfs_integrity_state": "VERIFIED",
            "tpm_hash_bank": "SHA-256",
            "tpm_pcr_profile_ref": "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
            "tpm_event_log_digest_sha256": _sha256_hex(b"tcg-pc-client-event-log-sha256"),
            "attestation_quote_envelope": {
                "challenge_nonce": nonce_hex,
                "ak_id": "ak-synthetic-platform-001",
                "ak_key_role": "ARKHE-ATTESTATION-AK",
                "ak_cert_chain_verified": True,
                "pcr_composite_digest_sha256": composite,
                "quote_signature_hex": "b" * 128,
            },
            "anti_rollback_status": "NOT_ENFORCED",
            "boot_integrity_state": boot_integrity_state,
        },
    }


def test_tpm_profile_not_frozen_impedes_verified_within_scope() -> None:
    """Com TPM_PROFILE=NOT_FROZEN ou PCR_PROFILE=SPECIFIED_DRAFT, nunca emite VERIFIED_WITHIN_SCOPE."""
    evidence, rim, nonce_hex = _build_synthetic_valid_bundle()
    evidence["tpm_profile_status"] = "NOT_FROZEN"
    rim["tpm_profile_status"] = "NOT_FROZEN"

    state = evaluate_boot_rim_state(evidence, rim, expected_nonce_hex=nonce_hex)
    assert state == "INDETERMINATE"
    assert state != "VERIFIED_WITHIN_SCOPE"

    draft_ev, draft_rim, draft_nonce = _build_synthetic_valid_bundle()
    draft_ev["tpm_pcr_profile_status"] = "SPECIFIED_DRAFT"
    draft_rim["pcr_profile_status"] = "SPECIFIED_DRAFT"
    draft_state = evaluate_boot_rim_state(draft_ev, draft_rim, expected_nonce_hex=draft_nonce)
    assert draft_state == "INDETERMINATE"
    assert draft_state != "VERIFIED_WITHIN_SCOPE"


def test_boot_rim_json_schema_fail_closed() -> None:
    """Valida payloads positivos e negativos contra ARKHE-LINUX-BOOT-RIM-v0.1.schema.json (Draft 2020-12)."""
    validator = _build_rim_json_schema_validator(REPO_ROOT)

    # 1. Payload positivo sob rascunho atual (PCR_PROFILE=SPECIFIED_DRAFT, TPM_PROFILE=NOT_FROZEN -> INDETERMINATE)
    draft_payload = _build_valid_rim_schema_payload(
        pcr_profile_status="SPECIFIED_DRAFT",
        tpm_profile_status="NOT_FROZEN",
        boot_integrity_state="INDETERMINATE",
    )
    assert set(draft_payload["evidence"].keys()) == set(REQUIRED_NINETEEN_EVIDENCE_FIELDS)
    assert list(validator.iter_errors(draft_payload)) == []

    # 2. Payload positivo com todos os 9 estados normativos sob perfil congelado
    for state in REQUIRED_NINE_STATES:
        frozen_payload = _build_valid_rim_schema_payload(
            pcr_profile_status="FROZEN",
            tpm_profile_status="FROZEN",
            boot_integrity_state=state,
        )
        assert list(validator.iter_errors(frozen_payload)) == []

    # 3. Negativo: TPM_PROFILE=NOT_FROZEN com VERIFIED_WITHIN_SCOPE deve falhar fechado no schema
    not_frozen_verified = _build_valid_rim_schema_payload(
        pcr_profile_status="FROZEN",
        tpm_profile_status="NOT_FROZEN",
        boot_integrity_state="VERIFIED_WITHIN_SCOPE",
    )
    assert not validator.is_valid(not_frozen_verified)

    # 4. Negativo: PCR_PROFILE=SPECIFIED_DRAFT ou NOT_SPECIFIED com VERIFIED_WITHIN_SCOPE falha fechado
    for unfrozen_pcr_status in ("SPECIFIED_DRAFT", "NOT_SPECIFIED"):
        unfrozen_verified = _build_valid_rim_schema_payload(
            pcr_profile_status=unfrozen_pcr_status,
            tpm_profile_status="FROZEN",
            boot_integrity_state="VERIFIED_WITHIN_SCOPE",
        )
        assert not validator.is_valid(unfrozen_verified)

    # 5. Negativo: additionalProperties: false rejeita campos desconhecidos na raiz e em evidence
    extra_root = copy.deepcopy(draft_payload)
    extra_root["unexpected_field"] = "forbidden"
    assert not validator.is_valid(extra_root)

    extra_evidence = copy.deepcopy(draft_payload)
    extra_evidence["evidence"]["unknown_evidence_field"] = True
    assert not validator.is_valid(extra_evidence)

    # 6. Negativo: SHA-1 proibido em hash_bank e tpm_hash_bank
    sha1_rim = copy.deepcopy(draft_payload)
    sha1_rim["hash_bank"] = "SHA-1"
    assert not validator.is_valid(sha1_rim)

    sha1_ev = copy.deepcopy(draft_payload)
    sha1_ev["evidence"]["tpm_hash_bank"] = "SHA-1"
    assert not validator.is_valid(sha1_ev)

    # 7. Negativo: challenge_nonce curto (< 64 hex chars / < 32 bytes)
    short_nonce = copy.deepcopy(draft_payload)
    short_nonce["evidence"]["attestation_quote_envelope"]["challenge_nonce"] = "a" * 62
    assert not validator.is_valid(short_nonce)

    # 8. Negativo: papel de chave inválido fora dos 5 papéis e estado inválido fora dos 9 estados
    bad_key_role = copy.deepcopy(draft_payload)
    bad_key_role["evidence"]["uki_signer_key_id"] = "ARKHE-UNAUTHORIZED-KEY"
    assert not validator.is_valid(bad_key_role)

    bad_state = copy.deepcopy(draft_payload)
    bad_state["evidence"]["boot_integrity_state"] = "TRUSTED_BY_DEFAULT"
    assert not validator.is_valid(bad_state)

    # 9. Negativo: remoção de qualquer um dos 19 campos de evidência falha fechado
    for field_name in REQUIRED_NINETEEN_EVIDENCE_FIELDS:
        missing_ev = copy.deepcopy(draft_payload)
        del missing_ev["evidence"][field_name]
        assert not validator.is_valid(missing_ev), (
            f"FAIL_CLOSED: remoção do campo obrigatório {field_name} deveria invalidar o schema"
        )


def test_rim_four_boot_artifacts_pcr_profile_parity_and_fail_closed_verdict() -> None:
    """Confirma paridade PCR_PROFILE=SPECIFIED_DRAFT nos 4 artefatos de boot e INDETERMINATE sob SPECIFIED_DRAFT/NOT_FROZEN."""
    for rel in (PCR_PROFILE_REL_PATH, BOOT_CONTRACT_REL_PATH, RIM_CONTRACT_REL_PATH):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "PCR_PROFILE=SPECIFIED_DRAFT" in text
        assert "TPM_PROFILE=NOT_FROZEN" in text
        assert "ATTESTATION=NOT_IMPLEMENTED" in text
        assert "PCR_PROFILE=NOT_SPECIFIED" not in text
        assert "PCR_PROFILE=FROZEN" not in text

    matrix = json.loads((REPO_ROOT / BOOT_MATRIX_REL_PATH).read_text(encoding="utf-8"))
    assert matrix["mandatory_locks"]["PCR_PROFILE"] == "SPECIFIED_DRAFT"
    assert matrix["mandatory_locks"]["TPM_PROFILE"] == "NOT_FROZEN"
    assert matrix["mandatory_locks"]["ATTESTATION"] == "NOT_IMPLEMENTED"
    assert matrix["architectures"]["x86_64"]["measured_boot"]["pcr_profile_status"] == (
        "SPECIFIED_DRAFT"
    )
    assert matrix["reference_integrity_manifest"]["pcr_profile_status"] == "SPECIFIED_DRAFT"

    # Avaliador em memória nunca promove SPECIFIED_DRAFT ou NOT_FROZEN para VERIFIED_WITHIN_SCOPE
    for pcr_status, tpm_status in (
        ("SPECIFIED_DRAFT", "NOT_FROZEN"),
        ("SPECIFIED_DRAFT", "FROZEN"),
        ("FROZEN", "NOT_FROZEN"),
    ):
        evidence, rim, nonce_hex = _build_synthetic_valid_bundle()
        evidence["tpm_pcr_profile_status"] = pcr_status
        rim["pcr_profile_status"] = pcr_status
        evidence["tpm_profile_status"] = tpm_status
        rim["tpm_profile_status"] = tpm_status
        verdict = evaluate_boot_rim_state(evidence, rim, expected_nonce_hex=nonce_hex)
        assert verdict == "INDETERMINATE"
        assert verdict != "VERIFIED_WITHIN_SCOPE"


def test_boot_rim_helpers_delegate_to_ssot_and_reject_trailing_newline() -> None:
    """Garante delegação direta ao SSOT e rejeição fail-closed de `\\n` final."""
    assert _is_valid_sha256_hex is _ARKHE_LINUX_VERIFIER._is_valid_sha256_hex
    assert _build_utc_format_checker is _ARKHE_LINUX_VERIFIER._build_utc_format_checker

    valid_digest = "a" * 64
    assert _is_valid_sha256_hex(valid_digest) is True
    assert _is_valid_sha256_hex(f"{valid_digest}\n") is False

    evidence, rim, nonce_hex = _build_synthetic_valid_bundle()
    evidence["event_log"][0]["digest_sha256"] = f"{evidence['event_log'][0]['digest_sha256']}\n"
    status, pcrs = replay_tpm2_event_log_sha256(evidence["event_log"])
    assert status == "REJECTED"
    assert pcrs == {}
    assert evaluate_boot_rim_state(evidence, rim, expected_nonce_hex=nonce_hex) == "REJECTED"

    validator = _build_rim_json_schema_validator()
    payload = _build_valid_rim_schema_payload()
    payload["validity_window"]["issued_at_utc"] = f"{payload['validity_window']['issued_at_utc']}\n"
    assert not validator.is_valid(payload)


@pytest.mark.parametrize(
    "invalid_digest",
    [
        "a" * 64 + "\n",
        "a" * 64 + "\r\n",
    ],
)
def test_sha256_hex_validator_rejects_trailing_newlines(invalid_digest: str) -> None:
    """Rejeita digests SHA-256 hex com quebra de linha final (\\n ou \\r\\n)."""
    assert _is_valid_sha256_hex("a" * 64)
    assert not _is_valid_sha256_hex(invalid_digest)


@pytest.mark.parametrize(
    ("field_label", "mutator"),
    [
        (
            "uki_reference.systemd_stub_digest_sha256",
            lambda p, v: p["uki_reference"].__setitem__("systemd_stub_digest_sha256", v),
        ),
        (
            "uki_reference.kernel_digest_sha256",
            lambda p, v: p["uki_reference"].__setitem__("kernel_digest_sha256", v),
        ),
        (
            "uki_reference.initramfs_digest_sha256",
            lambda p, v: p["uki_reference"].__setitem__("initramfs_digest_sha256", v),
        ),
        (
            "uki_reference.cmdline_digest_sha256",
            lambda p, v: p["uki_reference"].__setitem__("cmdline_digest_sha256", v),
        ),
        (
            "uki_reference.metadata_digest_sha256",
            lambda p, v: p["uki_reference"].__setitem__("metadata_digest_sha256", v),
        ),
        (
            "uki_reference.uki_digest_sha256",
            lambda p, v: p["uki_reference"].__setitem__("uki_digest_sha256", v),
        ),
        (
            "expected_event_log_entries[0].digest_sha256",
            lambda p, v: p["expected_event_log_entries"][0].__setitem__("digest_sha256", v),
        ),
        (
            "expected_pcr_digests.0",
            lambda p, v: p["expected_pcr_digests"].__setitem__("0", v),
        ),
        (
            "evidence.uefi_trust_variables_digest",
            lambda p, v: p["evidence"].__setitem__("uefi_trust_variables_digest", v),
        ),
        (
            "evidence.uki_digest_sha256",
            lambda p, v: p["evidence"].__setitem__("uki_digest_sha256", v),
        ),
        (
            "evidence.tpm_event_log_digest_sha256",
            lambda p, v: p["evidence"].__setitem__("tpm_event_log_digest_sha256", v),
        ),
        (
            "evidence.attestation_quote_envelope.pcr_composite_digest_sha256",
            lambda p, v: p["evidence"]["attestation_quote_envelope"].__setitem__(
                "pcr_composite_digest_sha256", v
            ),
        ),
    ],
)
def test_boot_rim_json_schema_rejects_sha256_with_trailing_newline(
    field_label: str,
    mutator: Any,
) -> None:
    """Draft202012Validator direto deve rejeitar 'a'*64 + '\\n' em todos os campos Sha256Hex."""
    schema = json.loads((REPO_ROOT / RIM_SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)

    payload = _build_valid_rim_schema_payload()
    mutator(payload, ("a" * 64) + "\n")
    errors = list(validator.iter_errors(payload))
    assert errors, f"Draft202012Validator deveria rejeitar SHA-256 com '\\n' final em {field_label}"
