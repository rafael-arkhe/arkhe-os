"""Suíte consumidora fail-closed para ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1
e avaliador fail-closed em memória para Event Log TPM 2.0 SHA-256 + Quote com nonce.

Valida diretamente do disco:
- `docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md`
- Paridade cruzada com `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md`
  e `docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json`

E exercita o avaliador determinístico fail-closed em memória para:
- Replay de Event Log TPM 2.0 exclusivamente em banco `SHA-256` (`PCR[p]_{k+1} = SHA256(PCR[p]_k || d)`)
- Verificação de Quote assinado por `ARKHE-ATTESTATION-AK` com `nonce` anti-replay (`>= 32` bytes)
- Confronto contra Reference Integrity Manifest (RIM) e portão epistêmico `PCR_PROFILE=NOT_SPECIFIED`
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RIM_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md")
PARENT_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md")
MATRIX_JSON_REL_PATH = Path("docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json")

HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_NONCE_RE = re.compile(r"^[0-9a-f]+$")
MIN_NONCE_BYTES = 32
QUOTE_DOMAIN_TAG = b"ARKHE/RIM/TPM2-QUOTE/v0.1\x00"

REQUIRED_RIM_LOCKS: tuple[str, ...] = (
    "CONTRACT=SPECIFIED_DRAFT",
    "RIM_PROFILE=SPECIFIED_DRAFT",
    "KERNEL_BASELINE=NOT_FROZEN",
    "BOOT_CHAIN=NOT_IMPLEMENTED",
    "UKI_PROFILE=PROPOSED",
    "KEY_HIERARCHY=SPECIFIED_DRAFT",
    "KEY_CEREMONY=NOT_EXECUTED",
    "TRUST_ANCHORS=NOT_SELECTED",
    "TPM_PROFILE=NOT_FROZEN",
    "PCR_PROFILE=NOT_SPECIFIED",
    "ATTESTATION=NOT_IMPLEMENTED",
    "ANTI_ROLLBACK=PLATFORM_DEPENDENT",
    "RECOVERY=NOT_IMPLEMENTED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "KERNEL_CONFIG=NOT_GENERATED",
    "PRODUCTION_CONFIG=NOT_GENERATED",
    "ISO=NOT_GENERATED",
    "INSTALLER=NOT_GENERATED",
    "KERNEL_CUSTOMIZATION=NOT_AUTHORIZED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

REQUIRED_RIM_TOKENS: tuple[str, ...] = (
    "ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1",
    "ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1",
    "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
    "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
    "Boot verification ≠ Measured boot ≠ Remote attestation",
    "DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION",
    "storage_encryption.proves_boot_integrity = false",
    "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
    "SHA-256",
    "Event Log",
    "Quote",
    "nonce",
    "NOT_ENFORCED",
    "PCR[p]_{k+1} = SHA256(PCR[p]_k || d)",
    "tests/test_arkhe_linux_boot_rim_contract.py",
)

REQUIRED_FIVE_KEYS: tuple[str, ...] = (
    "ARKHE-ROOT-RELEASE-KEY",
    "ARKHE-BOOT-SIGNING-KEY",
    "ARKHE-RECOVERY-SIGNING-KEY",
    "ARKHE-REPOSITORY-KEY",
    "ARKHE-ATTESTATION-AK",
)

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

REQUIRED_RIM_INVARIANTS: tuple[str, ...] = tuple(f"RIM-I{i:02d}" for i in range(1, 11))
REQUIRED_RIM_ACCEPTANCE: tuple[str, ...] = tuple(f"RIM-AT-{i:03d}" for i in range(1, 13))
REQUIRED_RIM_BLOCKERS: tuple[str, ...] = tuple(f"RIM-B{i:02d}" for i in range(1, 7))

FORBIDDEN_RIM_CLAIMS: tuple[str, ...] = (
    "PCR_PROFILE=FROZEN",
    "TPM_PROFILE=FROZEN",
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "ATTESTATION=IMPLEMENTED",
    "BOOT_CHAIN=IMPLEMENTED",
    "HOMOLOGATION=ESTABLISHED",
    "KERNEL_CONFIG=GENERATED",
    "ISO=GENERATED",
    "INSTALLER=GENERATED",
    "TESTS=PASS",
    "TESTS=PASSED",
)

ALLOWED_RIM_SIGNER_KEYS: frozenset[str] = frozenset(
    {
        "ARKHE-ROOT-RELEASE-KEY",
        "ARKHE-BOOT-SIGNING-KEY",
        "ARKHE-RECOVERY-SIGNING-KEY",
    }
)


# ---------------------------------------------------------------------------
# Parte A: Validador consumidor fail-closed do contrato RIM v0.1
# ---------------------------------------------------------------------------


def validate_rim_contract_content(content: str) -> None:
    """Valida o conteúdo textual de ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1."""
    if not content or not content.strip():
        raise ValueError("FAIL_CLOSED: contrato RIM v0.1 está vazio")

    errors: list[str] = []

    for lock in REQUIRED_RIM_LOCKS:
        if lock not in content:
            errors.append(f"trava obrigatória ausente no RIM: {lock}")

    for token in REQUIRED_RIM_TOKENS:
        if token not in content:
            errors.append(f"token normativo obrigatório ausente no RIM: {token}")

    for key_id in REQUIRED_FIVE_KEYS:
        if f"`{key_id}`" not in content:
            errors.append(f"chave nomeada obrigatória ausente no RIM: {key_id}")

    for state in REQUIRED_NINE_STATES:
        if f"`{state}`" not in content:
            errors.append(f"estado normativo obrigatório ausente no RIM: {state}")

    for inv_id in REQUIRED_RIM_INVARIANTS:
        if not re.search(rf"\|\s*`{re.escape(inv_id)}`\s*\|", content):
            errors.append(f"invariante RIM ausente na tabela: {inv_id}")

    for at_id in REQUIRED_RIM_ACCEPTANCE:
        if re.search(
            rf"\|\s*`{re.escape(at_id)}`\s*\|[^\n]*\|\s*`?(?:PASS|PASSED)`?\s*\|",
            content,
            re.IGNORECASE,
        ):
            errors.append(f"alegação proibida de PASS/PASSED em {at_id}")
        if not re.search(
            rf"\|\s*`{re.escape(at_id)}`\s*\|[^\n]*\|\s*`NOT_RUN`\s*\|",
            content,
        ):
            errors.append(f"critério RIM {at_id} ausente ou sem status NOT_RUN")

    for blocker_id in REQUIRED_RIM_BLOCKERS:
        if not re.search(
            rf"\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*`BLOCKED`\s*\|",
            content,
        ):
            errors.append(f"bloqueio RIM {blocker_id} ausente ou sem status BLOCKED")

    for forbidden in FORBIDDEN_RIM_CLAIMS:
        if forbidden in content:
            errors.append(f"alegação prematura proibida detectada no RIM: {forbidden}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1:\n - {joined}"
        )


def validate_rim_contract(repo_root: Path = REPO_ROOT) -> None:
    """Valida o RIM v0.1 em disco e sua paridade cruzada com o contrato pai e matriz JSON."""
    rim_path = repo_root / RIM_CONTRACT_REL_PATH
    if not rim_path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: documento RIM ausente: {RIM_CONTRACT_REL_PATH}")

    validate_rim_contract_content(rim_path.read_text(encoding="utf-8"))

    parent_path = repo_root / PARENT_CONTRACT_REL_PATH
    if not parent_path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: contrato pai ausente: {PARENT_CONTRACT_REL_PATH}")
    parent_text = parent_path.read_text(encoding="utf-8")
    if "ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1" not in parent_text:
        raise ValueError(
            "FAIL_CLOSED: contrato pai não referencia ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1"
        )

    matrix_path = repo_root / MATRIX_JSON_REL_PATH
    if not matrix_path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: matriz JSON ausente: {MATRIX_JSON_REL_PATH}")
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    rim_ref = matrix.get("reference_integrity_manifest", {})
    if rim_ref.get("document_id") != "ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1":
        raise ValueError("FAIL_CLOSED: matriz JSON não referencia RIM v0.1")
    if rim_ref.get("path") != RIM_CONTRACT_REL_PATH.as_posix():
        raise ValueError("FAIL_CLOSED: caminho do RIM na matriz JSON diverge")
    if matrix.get("mandatory_locks", {}).get("PCR_PROFILE") != "NOT_SPECIFIED":
        raise ValueError("FAIL_CLOSED: matriz JSON deve manter PCR_PROFILE=NOT_SPECIFIED")


# ---------------------------------------------------------------------------
# Parte B: Avaliador fail-closed em memória (Event Log TPM 2.0 SHA-256 + Quote + nonce)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Tpm2EventLogEntry:
    """Entrada individual do Event Log TPM 2.0."""

    sequence_index: int
    pcr_index: int
    event_type: str
    hash_bank: str
    digest_sha256: str
    description: str = ""


@dataclass(frozen=True)
class Tpm2Quote:
    """Envelope lógico de Quote TPM 2.0 vinculado a nonce anti-replay."""

    quote_id: str
    signer_key_id: str
    hash_bank: str
    pcr_selection: tuple[int, ...]
    pcr_digest_sha256: str
    qualifying_data_hex: str
    signature_hex: str


@dataclass(frozen=True)
class ReferenceIntegrityManifest:
    """Instância em memória do Manifesto de Integridade de Referência (RIM)."""

    rim_id: str
    pcr_profile_ref: str
    pcr_profile_status: str
    tpm_hash_bank: str
    expected_pcr_digests: dict[int, str]
    allowed_event_types: frozenset[str]
    signer_key_id: str
    hardware_monotonic_counter_validated: bool
    anti_rollback_status: str


@dataclass(frozen=True)
class RimEvaluationVerdict:
    """Resultado auditável e fail-closed da avaliação em memória do RIM + Event Log + Quote."""

    boot_integrity_state: str
    replayed_pcrs: dict[int, str]
    pcr_digest_sha256: str | None
    failure_codes: tuple[str, ...]
    reasons: tuple[str, ...]


def compute_tpm2_pcr_composite_digest(
    pcr_values: dict[int, str],
    pcr_selection: tuple[int, ...],
) -> str:
    """Calcula SHA256(concat(PCR[p] para p em sorted(pcr_selection)))."""
    if not pcr_selection:
        raise ValueError("FAIL_CLOSED: pcr_selection vazio")

    ordered_indices = sorted(set(pcr_selection))
    if len(ordered_indices) != len(pcr_selection):
        raise ValueError("FAIL_CLOSED: índices duplicados em pcr_selection")

    hasher = hashlib.sha256()
    for pcr_idx in ordered_indices:
        if pcr_idx not in pcr_values:
            raise ValueError(f"FAIL_CLOSED: PCR {pcr_idx} ausente para digest composto")
        digest_hex = pcr_values[pcr_idx]
        if not HEX_SHA256_RE.match(digest_hex):
            raise ValueError(f"FAIL_CLOSED: digest SHA-256 inválido para PCR {pcr_idx}")
        hasher.update(bytes.fromhex(digest_hex))
    return hasher.hexdigest()


def _canonical_quote_signing_payload(
    *,
    quote_id: str,
    signer_key_id: str,
    hash_bank: str,
    pcr_selection: tuple[int, ...],
    pcr_digest_sha256: str,
    qualifying_data_hex: str,
) -> bytes:
    """Monta o payload canônico determinístico coberto pela assinatura da AK em memória."""
    selection_str = ",".join(str(idx) for idx in sorted(pcr_selection))
    body = "|".join(
        (
            quote_id,
            signer_key_id,
            hash_bank,
            selection_str,
            pcr_digest_sha256,
            qualifying_data_hex,
        )
    )
    return QUOTE_DOMAIN_TAG + body.encode("utf-8")


def sign_tpm2_quote_in_memory(
    *,
    quote_id: str,
    signer_key_id: str,
    hash_bank: str,
    pcr_selection: tuple[int, ...],
    pcr_digest_sha256: str,
    qualifying_data_hex: str,
    ak_secret: bytes,
) -> str:
    """Gera assinatura determinística HMAC-SHA256 com separação de domínio para testes em memória."""
    payload = _canonical_quote_signing_payload(
        quote_id=quote_id,
        signer_key_id=signer_key_id,
        hash_bank=hash_bank,
        pcr_selection=pcr_selection,
        pcr_digest_sha256=pcr_digest_sha256,
        qualifying_data_hex=qualifying_data_hex,
    )
    return hmac.new(ak_secret, payload, hashlib.sha256).hexdigest()


def replay_tpm2_sha256_event_log(
    entries: tuple[Tpm2EventLogEntry, ...],
    *,
    allowed_event_types: frozenset[str] | None = None,
) -> dict[int, str]:
    """Reconstrói PCRs TPM 2.0 SHA-256 a partir de 0x00*32 em modo fail-closed."""
    if not entries:
        raise ValueError("FAIL_CLOSED: Event Log vazio")

    pcr_state: dict[int, bytes] = {}
    for expected_seq, entry in enumerate(entries):
        if entry.sequence_index != expected_seq:
            raise ValueError(
                f"FAIL_CLOSED: lacuna ou desordenação no Event Log "
                f"(esperado sequence_index={expected_seq}, obtido={entry.sequence_index})"
            )
        if entry.hash_bank != "SHA-256":
            raise ValueError(
                f"FAIL_CLOSED: banco de hash proibido no Event Log: {entry.hash_bank!r} "
                "(exigido 'SHA-256')"
            )
        if not (0 <= entry.pcr_index <= 23):
            raise ValueError(f"FAIL_CLOSED: pcr_index fora da faixa 0..23: {entry.pcr_index}")
        if not HEX_SHA256_RE.match(entry.digest_sha256):
            raise ValueError(
                f"FAIL_CLOSED: digest SHA-256 inválido no evento {entry.sequence_index}"
            )
        if allowed_event_types is not None and entry.event_type not in allowed_event_types:
            raise ValueError(
                f"FAIL_CLOSED: evento desconhecido não autorizado no Event Log: "
                f"{entry.event_type!r}"
            )

        current = pcr_state.get(entry.pcr_index, b"\x00" * 32)
        event_digest = bytes.fromhex(entry.digest_sha256)
        pcr_state[entry.pcr_index] = hashlib.sha256(current + event_digest).digest()

    return {pcr_idx: val.hex() for pcr_idx, val in sorted(pcr_state.items())}


def _validate_challenge_nonce_hex(challenge_nonce_hex: str) -> str | None:
    """Valida formato e entropia mínima (>= 32 bytes) do nonce; retorna erro ou None."""
    if not challenge_nonce_hex or len(challenge_nonce_hex) % 2 != 0:
        return "nonce ausente ou comprimento hexadecimal ímpar"
    if not HEX_NONCE_RE.match(challenge_nonce_hex):
        return "nonce deve conter apenas dígitos hexadecimais minúsculos"
    if len(bytes.fromhex(challenge_nonce_hex)) < MIN_NONCE_BYTES:
        return f"nonce abaixo da entropia mínima obrigatória ({MIN_NONCE_BYTES} bytes)"
    return None


def evaluate_tpm_rim_attestation(
    *,
    rim: ReferenceIntegrityManifest,
    event_log: tuple[Tpm2EventLogEntry, ...],
    quote: Tpm2Quote,
    challenge_nonce_hex: str,
    seen_nonces: set[str],
    ak_secret: bytes,
) -> RimEvaluationVerdict:
    """Avalia Event Log TPM 2.0 SHA-256 + Quote com nonce contra um RIM em modo fail-closed."""
    # 1. Validação estrutural e de papéis do RIM
    if rim.tpm_hash_bank != "SHA-256":
        return RimEvaluationVerdict(
            boot_integrity_state="REJECTED",
            replayed_pcrs={},
            pcr_digest_sha256=None,
            failure_codes=("TPM_MEASUREMENT_DIVERGENT",),
            reasons=(f"banco de hash do RIM inválido: {rim.tpm_hash_bank!r}",),
        )

    if rim.signer_key_id not in ALLOWED_RIM_SIGNER_KEYS:
        return RimEvaluationVerdict(
            boot_integrity_state="REJECTED",
            replayed_pcrs={},
            pcr_digest_sha256=None,
            failure_codes=("KERNEL_SIGNATURE_INVALID",),
            reasons=(f"chave não autorizada para assinar RIM: {rim.signer_key_id!r}",),
        )

    if rim.anti_rollback_status == "ENFORCED" and not rim.hardware_monotonic_counter_validated:
        return RimEvaluationVerdict(
            boot_integrity_state="REJECTED",
            replayed_pcrs={},
            pcr_digest_sha256=None,
            failure_codes=("BOOTLOADER_SIGNATURE_INVALID",),
            reasons=(
                "anti_rollback_status=ENFORCED proibido sem contador monotônico validado em hardware",
            ),
        )
    if rim.anti_rollback_status not in {"ENFORCED", "NOT_ENFORCED"}:
        return RimEvaluationVerdict(
            boot_integrity_state="REJECTED",
            replayed_pcrs={},
            pcr_digest_sha256=None,
            failure_codes=("BOOTLOADER_SIGNATURE_INVALID",),
            reasons=(f"anti_rollback_status inválido: {rim.anti_rollback_status!r}",),
        )

    # 2. Validação do nonce anti-replay
    nonce_error = _validate_challenge_nonce_hex(challenge_nonce_hex)
    if nonce_error is not None:
        return RimEvaluationVerdict(
            boot_integrity_state="REJECTED",
            replayed_pcrs={},
            pcr_digest_sha256=None,
            failure_codes=("TPM_MEASUREMENT_DIVERGENT",),
            reasons=(nonce_error,),
        )
    if challenge_nonce_hex in seen_nonces:
        return RimEvaluationVerdict(
            boot_integrity_state="REJECTED",
            replayed_pcrs={},
            pcr_digest_sha256=None,
            failure_codes=("TPM_MEASUREMENT_DIVERGENT",),
            reasons=("replay detectado: challenge_nonce já consumido anteriormente",),
        )

    # 3. Replay determinístico do Event Log SHA-256
    try:
        replayed_pcrs = replay_tpm2_sha256_event_log(
            event_log,
            allowed_event_types=rim.allowed_event_types,
        )
    except ValueError as exc:
        return RimEvaluationVerdict(
            boot_integrity_state="REJECTED",
            replayed_pcrs={},
            pcr_digest_sha256=None,
            failure_codes=("TPM_MEASUREMENT_DIVERGENT",),
            reasons=(str(exc),),
        )

    # 4. Validação criptográfica e semântica do Quote + nonce
    if quote.signer_key_id != "ARKHE-ATTESTATION-AK":
        return RimEvaluationVerdict(
            boot_integrity_state="REJECTED",
            replayed_pcrs=replayed_pcrs,
            pcr_digest_sha256=None,
            failure_codes=("TPM_MEASUREMENT_DIVERGENT",),
            reasons=(f"Quote assinado por chave fora do papel AK: {quote.signer_key_id!r}",),
        )

    if quote.hash_bank != "SHA-256":
        return RimEvaluationVerdict(
            boot_integrity_state="REJECTED",
            replayed_pcrs=replayed_pcrs,
            pcr_digest_sha256=None,
            failure_codes=("TPM_MEASUREMENT_DIVERGENT",),
            reasons=(f"Quote em banco de hash proibido: {quote.hash_bank!r}",),
        )

    if not hmac.compare_digest(quote.qualifying_data_hex, challenge_nonce_hex):
        return RimEvaluationVerdict(
            boot_integrity_state="REJECTED",
            replayed_pcrs=replayed_pcrs,
            pcr_digest_sha256=None,
            failure_codes=("TPM_MEASUREMENT_DIVERGENT",),
            reasons=("qualifying_data do Quote diverge do challenge_nonce",),
        )

    expected_signature = sign_tpm2_quote_in_memory(
        quote_id=quote.quote_id,
        signer_key_id=quote.signer_key_id,
        hash_bank=quote.hash_bank,
        pcr_selection=quote.pcr_selection,
        pcr_digest_sha256=quote.pcr_digest_sha256,
        qualifying_data_hex=quote.qualifying_data_hex,
        ak_secret=ak_secret,
    )
    if not hmac.compare_digest(quote.signature_hex, expected_signature):
        return RimEvaluationVerdict(
            boot_integrity_state="REJECTED",
            replayed_pcrs=replayed_pcrs,
            pcr_digest_sha256=None,
            failure_codes=("TPM_MEASUREMENT_DIVERGENT",),
            reasons=("assinatura da AK no Quote inválida",),
        )

    try:
        computed_composite = compute_tpm2_pcr_composite_digest(
            replayed_pcrs,
            quote.pcr_selection,
        )
    except ValueError as exc:
        return RimEvaluationVerdict(
            boot_integrity_state="REJECTED",
            replayed_pcrs=replayed_pcrs,
            pcr_digest_sha256=None,
            failure_codes=("TPM_MEASUREMENT_DIVERGENT",),
            reasons=(str(exc),),
        )

    if not hmac.compare_digest(quote.pcr_digest_sha256, computed_composite):
        return RimEvaluationVerdict(
            boot_integrity_state="REJECTED",
            replayed_pcrs=replayed_pcrs,
            pcr_digest_sha256=computed_composite,
            failure_codes=("TPM_MEASUREMENT_DIVERGENT",),
            reasons=("pcr_digest_sha256 do Quote diverge do Event Log reconstruído",),
        )

    # Consome o nonce após verificação criptográfica válida do Quote para impedir replay futuro
    seen_nonces.add(challenge_nonce_hex)

    # 5. Confronto semântico contra expected_pcr_digests do RIM
    if not rim.expected_pcr_digests:
        return RimEvaluationVerdict(
            boot_integrity_state="INDETERMINATE",
            replayed_pcrs=replayed_pcrs,
            pcr_digest_sha256=computed_composite,
            failure_codes=(),
            reasons=("RIM sem expected_pcr_digests definidos",),
        )

    quote_selection_set = set(quote.pcr_selection)
    for pcr_idx, expected_digest in sorted(rim.expected_pcr_digests.items()):
        if pcr_idx not in quote_selection_set or pcr_idx not in replayed_pcrs:
            return RimEvaluationVerdict(
                boot_integrity_state="INDETERMINATE",
                replayed_pcrs=replayed_pcrs,
                pcr_digest_sha256=computed_composite,
                failure_codes=(),
                reasons=(f"PCR {pcr_idx} exigido pelo RIM ausente no Quote/Event Log",),
            )
        if not hmac.compare_digest(replayed_pcrs[pcr_idx], expected_digest):
            return RimEvaluationVerdict(
                boot_integrity_state="REJECTED",
                replayed_pcrs=replayed_pcrs,
                pcr_digest_sha256=computed_composite,
                failure_codes=("TPM_MEASUREMENT_DIVERGENT",),
                reasons=(f"PCR {pcr_idx} reconstruído diverge do esperado no RIM",),
            )

    # 6. Portão epistêmico: PCR_PROFILE=NOT_SPECIFIED / NOT_FROZEN nunca promove para VERIFIED_WITHIN_SCOPE
    if rim.pcr_profile_status != "FROZEN":
        return RimEvaluationVerdict(
            boot_integrity_state="INDETERMINATE",
            replayed_pcrs=replayed_pcrs,
            pcr_digest_sha256=computed_composite,
            failure_codes=(),
            reasons=(
                f"perfil PCR {rim.pcr_profile_ref} com status {rim.pcr_profile_status!r} "
                "impede promoção para VERIFIED_WITHIN_SCOPE",
            ),
        )

    return RimEvaluationVerdict(
        boot_integrity_state="VERIFIED_WITHIN_SCOPE",
        replayed_pcrs=replayed_pcrs,
        pcr_digest_sha256=computed_composite,
        failure_codes=(),
        reasons=(),
    )


# ---------------------------------------------------------------------------
# Helpers de cenário em memória para testes
# ---------------------------------------------------------------------------


def _build_valid_in_memory_bundle(
    *,
    pcr_profile_status: str = "FROZEN",
    nonce_hex: str = "a1" * 32,
    ak_secret: bytes = b"arkhe-test-ak-secret-material-32b",
) -> tuple[ReferenceIntegrityManifest, tuple[Tpm2EventLogEntry, ...], Tpm2Quote, bytes]:
    d0 = hashlib.sha256(b"uefi-firmware-ev-s-crtm").hexdigest()
    d1 = hashlib.sha256(b"uki-signed-pe-coff-image").hexdigest()
    d2 = hashlib.sha256(b"kernel-cmdline-lockdown-integrity").hexdigest()

    entries = (
        Tpm2EventLogEntry(
            sequence_index=0,
            pcr_index=0,
            event_type="EV_S_CRTM_VERSION",
            hash_bank="SHA-256",
            digest_sha256=d0,
            description="CRTM inicial",
        ),
        Tpm2EventLogEntry(
            sequence_index=1,
            pcr_index=4,
            event_type="EV_EFI_BOOT_SERVICES_APPLICATION",
            hash_bank="SHA-256",
            digest_sha256=d1,
            description="UKI assinada",
        ),
        Tpm2EventLogEntry(
            sequence_index=2,
            pcr_index=4,
            event_type="EV_IPL",
            hash_bank="SHA-256",
            digest_sha256=d2,
            description="cmdline imutável",
        ),
    )

    replayed = replay_tpm2_sha256_event_log(entries)
    selection = (0, 4)
    composite = compute_tpm2_pcr_composite_digest(replayed, selection)
    sig = sign_tpm2_quote_in_memory(
        quote_id="quote-001",
        signer_key_id="ARKHE-ATTESTATION-AK",
        hash_bank="SHA-256",
        pcr_selection=selection,
        pcr_digest_sha256=composite,
        qualifying_data_hex=nonce_hex,
        ak_secret=ak_secret,
    )
    quote = Tpm2Quote(
        quote_id="quote-001",
        signer_key_id="ARKHE-ATTESTATION-AK",
        hash_bank="SHA-256",
        pcr_selection=selection,
        pcr_digest_sha256=composite,
        qualifying_data_hex=nonce_hex,
        signature_hex=sig,
    )
    rim = ReferenceIntegrityManifest(
        rim_id="rim-test-001",
        pcr_profile_ref="ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
        pcr_profile_status=pcr_profile_status,
        tpm_hash_bank="SHA-256",
        expected_pcr_digests=replayed,
        allowed_event_types=frozenset(
            {"EV_S_CRTM_VERSION", "EV_EFI_BOOT_SERVICES_APPLICATION", "EV_IPL"}
        ),
        signer_key_id="ARKHE-BOOT-SIGNING-KEY",
        hardware_monotonic_counter_validated=False,
        anti_rollback_status="NOT_ENFORCED",
    )
    return rim, entries, quote, ak_secret


# ---------------------------------------------------------------------------
# Testes Positivos e Negativos do Contrato RIM v0.1 em Disco
# ---------------------------------------------------------------------------


def test_rim_contract_document_and_cross_parity() -> None:
    """Teste consumidor principal: valida o RIM v0.1 em disco e paridade com o contrato pai."""
    validate_rim_contract(REPO_ROOT)


def test_rim_contract_fails_closed_when_missing(tmp_path: Path) -> None:
    """Ausência do documento RIM v0.1 deve falhar imediatamente."""
    with pytest.raises(FileNotFoundError, match="FAIL_CLOSED"):
        validate_rim_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "PCR_PROFILE=NOT_SPECIFIED",
        "TPM_PROFILE=NOT_FROZEN",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "ARKHE-ATTESTATION-AK",
        "VERIFIED_WITHIN_SCOPE",
        "RIM-I01",
        "RIM-I10",
        "RIM-AT-001",
        "RIM-AT-012",
        "RIM-B01",
        "RIM-B06",
    ],
)
def test_rim_contract_fails_closed_when_critical_token_removed(critical_token: str) -> None:
    """Remoção de trava, invariante, critério ou bloqueio obrigatório do RIM deve falhar."""
    original = (REPO_ROOT / RIM_CONTRACT_REL_PATH).read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TEST")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_rim_contract_content(tampered)


@pytest.mark.parametrize("premature_claim", ["PCR_PROFILE=FROZEN", "FREEZE=AUTHORIZED"])
def test_rim_contract_fails_closed_on_premature_claim(premature_claim: str) -> None:
    """Injeção de alegação prematura no documento RIM deve falhar fechado."""
    original = (REPO_ROOT / RIM_CONTRACT_REL_PATH).read_text(encoding="utf-8")
    tampered = f"{original}\n{premature_claim}\n"
    with pytest.raises(ValueError, match=re.escape(premature_claim)):
        validate_rim_contract_content(tampered)


# ---------------------------------------------------------------------------
# Testes do Avaliador Fail-Closed em Memória (TPM 2.0 SHA-256 Event Log + Quote + nonce)
# ---------------------------------------------------------------------------


def test_in_memory_evaluator_accepts_valid_frozen_rim_and_event_log_replay() -> None:
    """Event Log SHA-256 + Quote + nonce fresco + RIM congelado promove para VERIFIED_WITHIN_SCOPE."""
    nonce_hex = "b2" * 32
    rim, entries, quote, ak_secret = _build_valid_in_memory_bundle(
        pcr_profile_status="FROZEN",
        nonce_hex=nonce_hex,
    )
    seen_nonces: set[str] = set()

    verdict = evaluate_tpm_rim_attestation(
        rim=rim,
        event_log=entries,
        quote=quote,
        challenge_nonce_hex=nonce_hex,
        seen_nonces=seen_nonces,
        ak_secret=ak_secret,
    )
    assert verdict.boot_integrity_state == "VERIFIED_WITHIN_SCOPE"
    assert verdict.failure_codes == ()
    assert verdict.pcr_digest_sha256 == quote.pcr_digest_sha256
    assert nonce_hex in seen_nonces


def test_in_memory_evaluator_blocks_verified_within_scope_when_pcr_profile_not_specified() -> None:
    """Com PCR_PROFILE=NOT_SPECIFIED, mesmo evidência íntegra resulta em INDETERMINATE."""
    nonce_hex = "c3" * 32
    rim, entries, quote, ak_secret = _build_valid_in_memory_bundle(
        pcr_profile_status="NOT_SPECIFIED",
        nonce_hex=nonce_hex,
    )
    verdict = evaluate_tpm_rim_attestation(
        rim=rim,
        event_log=entries,
        quote=quote,
        challenge_nonce_hex=nonce_hex,
        seen_nonces=set(),
        ak_secret=ak_secret,
    )
    assert verdict.boot_integrity_state == "INDETERMINATE"
    assert verdict.boot_integrity_state != "VERIFIED_WITHIN_SCOPE"


def test_in_memory_evaluator_rejects_nonce_replay_short_or_mismatch() -> None:
    """Replay de nonce, nonce curto (< 32 bytes) ou divergente de qualifying_data gera REJECTED."""
    nonce_hex = "d4" * 32
    rim, entries, quote, ak_secret = _build_valid_in_memory_bundle(
        pcr_profile_status="FROZEN",
        nonce_hex=nonce_hex,
    )
    seen_nonces: set[str] = set()

    first = evaluate_tpm_rim_attestation(
        rim=rim,
        event_log=entries,
        quote=quote,
        challenge_nonce_hex=nonce_hex,
        seen_nonces=seen_nonces,
        ak_secret=ak_secret,
    )
    assert first.boot_integrity_state == "VERIFIED_WITHIN_SCOPE"

    # Replay do mesmo nonce deve ser rejeitado
    replayed = evaluate_tpm_rim_attestation(
        rim=rim,
        event_log=entries,
        quote=quote,
        challenge_nonce_hex=nonce_hex,
        seen_nonces=seen_nonces,
        ak_secret=ak_secret,
    )
    assert replayed.boot_integrity_state == "REJECTED"
    assert any("replay" in reason.lower() for reason in replayed.reasons)

    # Nonce abaixo de 32 bytes deve ser rejeitado
    short_nonce = evaluate_tpm_rim_attestation(
        rim=rim,
        event_log=entries,
        quote=quote,
        challenge_nonce_hex="aa" * 16,
        seen_nonces=set(),
        ak_secret=ak_secret,
    )
    assert short_nonce.boot_integrity_state == "REJECTED"

    # Nonce diferente do qualifying_data do Quote deve ser rejeitado
    mismatch = evaluate_tpm_rim_attestation(
        rim=rim,
        event_log=entries,
        quote=quote,
        challenge_nonce_hex="e5" * 32,
        seen_nonces=set(),
        ak_secret=ak_secret,
    )
    assert mismatch.boot_integrity_state == "REJECTED"


def test_in_memory_evaluator_rejects_sha1_sequence_gap_and_unknown_event() -> None:
    """Banco SHA-1, lacuna de sequence_index ou evento desconhecido no Event Log gera REJECTED."""
    nonce_hex = "f6" * 32
    rim, entries, quote, ak_secret = _build_valid_in_memory_bundle(
        pcr_profile_status="FROZEN",
        nonce_hex=nonce_hex,
    )

    sha1_entries = (
        Tpm2EventLogEntry(
            sequence_index=0,
            pcr_index=0,
            event_type="EV_S_CRTM_VERSION",
            hash_bank="SHA-1",
            digest_sha256=entries[0].digest_sha256,
        ),
        *entries[1:],
    )
    verdict_sha1 = evaluate_tpm_rim_attestation(
        rim=rim,
        event_log=sha1_entries,
        quote=quote,
        challenge_nonce_hex=nonce_hex,
        seen_nonces=set(),
        ak_secret=ak_secret,
    )
    assert verdict_sha1.boot_integrity_state == "REJECTED"

    gap_entries = (
        entries[0],
        Tpm2EventLogEntry(
            sequence_index=5,
            pcr_index=4,
            event_type="EV_EFI_BOOT_SERVICES_APPLICATION",
            hash_bank="SHA-256",
            digest_sha256=entries[1].digest_sha256,
        ),
    )
    verdict_gap = evaluate_tpm_rim_attestation(
        rim=rim,
        event_log=gap_entries,
        quote=quote,
        challenge_nonce_hex=nonce_hex,
        seen_nonces=set(),
        ak_secret=ak_secret,
    )
    assert verdict_gap.boot_integrity_state == "REJECTED"

    unknown_event_entries = (
        *entries[:-1],
        Tpm2EventLogEntry(
            sequence_index=2,
            pcr_index=4,
            event_type="EV_UNTRUSTED_CUSTOM_EVENT",
            hash_bank="SHA-256",
            digest_sha256=entries[2].digest_sha256,
        ),
    )
    verdict_unknown = evaluate_tpm_rim_attestation(
        rim=rim,
        event_log=unknown_event_entries,
        quote=quote,
        challenge_nonce_hex=nonce_hex,
        seen_nonces=set(),
        ak_secret=ak_secret,
    )
    assert verdict_unknown.boot_integrity_state == "REJECTED"


def test_in_memory_evaluator_rejects_bad_signature_wrong_key_and_pcr_divergence() -> None:
    """Assinatura inválida, chave fora de ARKHE-ATTESTATION-AK ou PCR adulterado gera REJECTED."""
    nonce_hex = "09" * 32
    rim, entries, quote, ak_secret = _build_valid_in_memory_bundle(
        pcr_profile_status="FROZEN",
        nonce_hex=nonce_hex,
    )

    bad_sig_quote = Tpm2Quote(
        quote_id=quote.quote_id,
        signer_key_id=quote.signer_key_id,
        hash_bank=quote.hash_bank,
        pcr_selection=quote.pcr_selection,
        pcr_digest_sha256=quote.pcr_digest_sha256,
        qualifying_data_hex=quote.qualifying_data_hex,
        signature_hex="00" * 32,
    )
    assert (
        evaluate_tpm_rim_attestation(
            rim=rim,
            event_log=entries,
            quote=bad_sig_quote,
            challenge_nonce_hex=nonce_hex,
            seen_nonces=set(),
            ak_secret=ak_secret,
        ).boot_integrity_state
        == "REJECTED"
    )

    wrong_key_quote = Tpm2Quote(
        quote_id=quote.quote_id,
        signer_key_id="ARKHE-REPOSITORY-KEY",
        hash_bank=quote.hash_bank,
        pcr_selection=quote.pcr_selection,
        pcr_digest_sha256=quote.pcr_digest_sha256,
        qualifying_data_hex=quote.qualifying_data_hex,
        signature_hex=quote.signature_hex,
    )
    assert (
        evaluate_tpm_rim_attestation(
            rim=rim,
            event_log=entries,
            quote=wrong_key_quote,
            challenge_nonce_hex=nonce_hex,
            seen_nonces=set(),
            ak_secret=ak_secret,
        ).boot_integrity_state
        == "REJECTED"
    )

    tampered_rim = ReferenceIntegrityManifest(
        rim_id=rim.rim_id,
        pcr_profile_ref=rim.pcr_profile_ref,
        pcr_profile_status="FROZEN",
        tpm_hash_bank="SHA-256",
        expected_pcr_digests={**rim.expected_pcr_digests, 4: "ff" * 32},
        allowed_event_types=rim.allowed_event_types,
        signer_key_id=rim.signer_key_id,
        hardware_monotonic_counter_validated=False,
        anti_rollback_status="NOT_ENFORCED",
    )
    assert (
        evaluate_tpm_rim_attestation(
            rim=tampered_rim,
            event_log=entries,
            quote=quote,
            challenge_nonce_hex=nonce_hex,
            seen_nonces=set(),
            ak_secret=ak_secret,
        ).boot_integrity_state
        == "REJECTED"
    )


def test_in_memory_evaluator_rejects_unvalidated_anti_rollback_enforced_claim() -> None:
    """Declarar anti_rollback_status=ENFORCED sem contador monotônico validado gera REJECTED."""
    nonce_hex = "18" * 32
    rim, entries, quote, ak_secret = _build_valid_in_memory_bundle(
        pcr_profile_status="FROZEN",
        nonce_hex=nonce_hex,
    )
    dishonest_rim = ReferenceIntegrityManifest(
        rim_id=rim.rim_id,
        pcr_profile_ref=rim.pcr_profile_ref,
        pcr_profile_status="FROZEN",
        tpm_hash_bank="SHA-256",
        expected_pcr_digests=rim.expected_pcr_digests,
        allowed_event_types=rim.allowed_event_types,
        signer_key_id=rim.signer_key_id,
        hardware_monotonic_counter_validated=False,
        anti_rollback_status="ENFORCED",
    )
    verdict = evaluate_tpm_rim_attestation(
        rim=dishonest_rim,
        event_log=entries,
        quote=quote,
        challenge_nonce_hex=nonce_hex,
        seen_nonces=set(),
        ak_secret=ak_secret,
    )
    assert verdict.boot_integrity_state == "REJECTED"
