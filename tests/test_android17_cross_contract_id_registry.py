"""Guarda consumidor fail-closed do registro canônico de IDs dos contratos Android 17.

Valida, diretamente contra os artefatos normativos em ``docs/contracts/``, que:
1. Todos os namespaces de testes negativos (``AND-NT-*``, ``AND-DR-NT-*``,
   ``AND-ID-N*``, ``BND-N*``, ``AIDL-N*``) são estritamente disjuntos entre
   contratos, com ``AND-NT-001..AND-NT-028`` exclusivo da Matriz de
   Rastreabilidade Arquitetural e ``AND-DR-NT-001..AND-DR-NT-020`` (com mapa
   de referência legada ``AND-NT-001..AND-NT-020``) exclusivo do Contrato de
   Delegação & Revogação Binder (Bloqueio B08).
2. Todos os bloqueios (``AND-B01..AND-B16`` e namespaces disjuntos
   ``AND-TR-B*``, ``AND-ID-B*``, ``B01..B12``, ``A17-B*``) e todos os 16
   domínios de homologação (``AND-HD-01..AND-HD-16`` <-> ``DOM-01..DOM-16``)
   estão reconciliados sem colisões silenciosas nem domínios órfãos.
3. Os namespaces de invariantes, ameaças e testes positivos são disjuntos e
   o registro preserva integralmente as travas epistêmicas e a disciplina
   agnóstica de hardware.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
REGISTRY_PATH = (
    REPO_ROOT / "docs" / "contracts" / "android17-id-registry-and-reconciliation-v0.1.json"
)
ANDROID17_CONTRACT_DISCOVERY_GLOBS: tuple[str, ...] = (
    "ARKHE-ANDROID*.md",
    "ARKHE-GM45K-*.md",
)
ANDROID17_SCHEMA_DISCOVERY_GLOBS: tuple[str, ...] = (
    "*android*.schema.json",
    "*gm45k*.schema.json",
)

FORBIDDEN_HARDWARE_TOKENS = (
    "pixel",
    "tensor",
    "snapdragon",
    "mediatek",
    "dimensity",
    "exynos",
    "kirin",
    "qualcomm",
    "samsung",
    "xiaomi",
    "oneplus",
    "motorola",
    "cuttlefish_selected",
)

FORBIDDEN_PREMATURE_CLAIM_TOKENS = (
    "IMPLEMENTATION_AUTHORIZED",
    "DEVICE_TARGET_SELECTED",
    "FREEZE_AUTHORIZED",
    "HOMOLOGATION_ESTABLISHED",
    "REQUIRE_HUMAN_APPROVAL",
    "GKI_MODIFICATION_AUTHORIZED",
    "BOOT_INTEGRATION_AUTHORIZED",
    "OTA_MODIFICATION_AUTHORIZED",
)

FORBIDDEN_PT_PT_TOKENS = (
    "ficheiro",
    "ficheiros",
    "registo",
    "registos",
    "artefacto",
    "artefactos",
    "controlo",
    "controlos",
    "utilizador",
    "utilizadores",
)

EXPECTED_EPISTEMIC_LOCKS = {
    "device_target": "DEVICE_TARGET_NOT_SELECTED",
    "implementation": "IMPLEMENTATION_NOT_AUTHORIZED",
    "gki_modification": "GKI_MODIFICATION_NOT_AUTHORIZED",
    "boot_integration": "BOOT_INTEGRATION_NOT_AUTHORIZED",
    "ota_modification": "OTA_MODIFICATION_NOT_AUTHORIZED",
    "aidl_compilation": "AIDL_COMPILATION_NOT_RUN",
    "homologation": "HOMOLOGATION_NOT_ESTABLISHED",
    "freeze": "FREEZE_NOT_AUTHORIZED",
}

REQUIRED_UNTOUCHED_PATHS: tuple[str, ...] = (
    "device/arkhe/common/aidl/",
    "docs/contracts/AOS-AUTH-001.schema.json",
    "docs/contracts/AOS-EFFECT-001.schema.json",
    "docs/contracts/AOS-RECOVERY-001.schema.json",
    "docs/contracts/AOS-IDENTITY-BINDING-001.schema.json",
    "docs/contracts/AOS-BOOT-001.schema.json",
    "docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json",
    "docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json",
    "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json",
)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Chave JSON duplicada detectada (fail-closed): {key!r}")
        obj[key] = value
    return obj


def load_strict_json(raw_text: str) -> dict[str, Any]:
    """Carrega JSON rejeitando chaves duplicadas em qualquer nível."""
    data = json.loads(raw_text, object_pairs_hook=_reject_duplicate_keys)
    if not isinstance(data, dict):
        raise ValueError("Raiz do registro JSON deve ser um objeto.")
    return data


def load_registry(path: Path = REGISTRY_PATH) -> dict[str, Any]:
    """Carrega o registro canônico de IDs Android 17 em modo fail-closed."""
    if not path.is_file():
        raise FileNotFoundError(f"Registro canônico de IDs ausente: {path}")
    return load_strict_json(path.read_text(encoding="utf-8"))


def extract_first_column_ids(markdown_text: str, id_pattern: str) -> list[str]:
    """Extrai IDs declarados na primeira coluna de tabelas Markdown."""
    rx = re.compile(rf"^\|\s*`?({id_pattern})`?\s*\|")
    found: list[str] = []
    for line in markdown_text.splitlines():
        match = rx.match(line.strip())
        if match:
            found.append(match.group(1))
    return found


def _load_document_texts(
    registry: dict[str, Any],
    repo_root: Path = REPO_ROOT,
) -> dict[str, str]:
    texts: dict[str, str] = {}
    for doc_key, meta in registry["documents"].items():
        doc_path = repo_root / meta["path"]
        if not doc_path.is_file():
            raise FileNotFoundError(f"Documento referenciado no registro ausente: {doc_path}")
        texts[doc_key] = doc_path.read_text(encoding="utf-8")
    return texts


def validate_negative_test_disjointness(
    registry: dict[str, Any],
    doc_texts: dict[str, str],
) -> None:
    """Valida disjunção estrita de todos os IDs de testes negativos entre contratos."""
    namespaces = registry["negative_test_namespaces"]
    seen_ids: dict[str, str] = {}

    for ns in namespaces:
        ns_id = ns["namespace_id"]
        owner_doc = ns["owner_doc"]
        expected_ids: list[str] = ns["ids"]
        pattern = ns["pattern"].lstrip("^").rstrip("$")

        if ns["count"] != len(expected_ids):
            raise ValueError(
                f"Contagem divergente no namespace {ns_id}: "
                f"count={ns['count']} != len(ids)={len(expected_ids)}"
            )
        if len(set(expected_ids)) != len(expected_ids):
            raise ValueError(f"IDs duplicados declarados no registro para {ns_id}")

        # Verifica aderência 1:1 no documento proprietário
        owner_found = extract_first_column_ids(doc_texts[owner_doc], pattern)
        if owner_found != expected_ids:
            raise ValueError(
                f"Divergência entre registro ({ns_id}) e documento proprietário {owner_doc}: "
                f"esperado={expected_ids!r}, encontrado={owner_found!r}"
            )

        # Verifica exclusividade: nenhum outro documento Markdown pode definir
        # IDs desse padrão na primeira coluna de tabela.
        for other_doc, other_text in doc_texts.items():
            if other_doc == owner_doc or not registry["documents"][other_doc]["path"].endswith(
                ".md"
            ):
                continue
            leaked = extract_first_column_ids(other_text, pattern)
            if leaked:
                raise ValueError(
                    f"Colisão cross-contract detectada: namespace {ns_id} (dono={owner_doc}) "
                    f"definido em tabela de {other_doc}: {leaked}"
                )

        # Verifica unicidade global entre todos os namespaces de testes negativos
        for item_id in expected_ids:
            if item_id in seen_ids:
                raise ValueError(
                    f"Colisão global de ID de teste negativo {item_id} entre "
                    f"{seen_ids[item_id]} e {ns_id}"
                )
            seen_ids[item_id] = ns_id

        # Verifica mapa legado explícito para AND-DR-NT (Bloqueio B08)
        if ns_id == "AND-DR-NT":
            legacy_map: dict[str, str] = ns["legacy_alias_map"]
            if list(legacy_map.keys()) != expected_ids:
                raise ValueError(
                    "Chaves de legacy_alias_map em AND-DR-NT divergem de AND-DR-NT-001..020"
                )
            expected_legacy_vals = [f"AND-NT-{i:03d}" for i in range(1, 21)]
            if list(legacy_map.values()) != expected_legacy_vals:
                raise ValueError(
                    "Valores de legacy_alias_map em AND-DR-NT devem mapear 1:1 para AND-NT-001..020"
                )
            registry_rel = "docs/contracts/android17-id-registry-and-reconciliation-v0.1.json"
            if registry_rel not in doc_texts[owner_doc]:
                raise ValueError(
                    "Contrato de delegação deve referenciar explicitamente o registro canônico "
                    f"{registry_rel}"
                )


def validate_blockers_and_homologation_domains(
    registry: dict[str, Any],
    doc_texts: dict[str, str],
) -> None:
    """Valida reconciliação completa de bloqueios AND-B* e domínios AND-HD-* <-> DOM-*."""
    # 1. Namespaces disjuntos de bloqueios
    disjoint_blockers = registry["blocker_namespaces"]["disjoint_namespaces"]
    seen_blocker_ids: dict[str, str] = {}

    for ns in disjoint_blockers:
        ns_id = ns["namespace_id"]
        owner_doc = ns["owner_doc"]
        prefix = ns.get("local_prefix", ns_id)
        expected_ids: list[str] = ns["ids"]

        if ns["count"] != len(expected_ids):
            raise ValueError(f"Contagem divergente em bloqueios {ns_id}")

        found_ids = extract_first_column_ids(doc_texts[owner_doc], rf"{re.escape(prefix)}\d{{2}}")
        if found_ids != expected_ids:
            raise ValueError(
                f"Bloqueios de {owner_doc} ({ns_id}) divergem do registro: "
                f"esperado={expected_ids!r}, encontrado={found_ids!r}"
            )

        for bid in expected_ids:
            if bid in seen_blocker_ids:
                raise ValueError(
                    f"Colisão de bloqueio {bid} entre {seen_blocker_ids[bid]} e {ns_id}"
                )
            seen_blocker_ids[bid] = ns_id

    # 2. Reconciliação de AND-B01..AND-B16 e seus reúsos com escopo
    reconciliation = registry["blocker_namespaces"]["and_b_reconciliation"]
    expected_and_b = [f"AND-B{i:02d}" for i in range(1, 17)]
    recorded_and_b = [entry["id"] for entry in reconciliation]
    if recorded_and_b != expected_and_b:
        raise ValueError(
            f"and_b_reconciliation deve cobrir exatamente AND-B01..AND-B16; "
            f"encontrado={recorded_and_b!r}"
        )

    reused_by_doc: dict[str, set[str]] = {}
    for entry in reconciliation:
        for reuse in entry["scoped_reuses"]:
            doc_key = reuse["doc"]
            equiv = reuse["canonical_architecture_equivalent"]
            if equiv not in expected_and_b:
                raise ValueError(
                    f"Equivalente arquitetural inválido {equiv!r} em scoped_reuses de {entry['id']}"
                )
            reused_by_doc.setdefault(doc_key, set()).add(entry["id"])

    # Verifica que todo AND-B* declarado em tabelas locais de homologation_protocol
    # (excluindo a tabela de equivalência canônica BLOCKER-EQUIVALENCE-TABLE) está reconciliado
    hom_text = doc_texts["homologation_protocol"]
    hom_without_equiv = re.sub(
        r"<!-- BEGIN: BLOCKER-EQUIVALENCE-TABLE -->.*?<!-- END: BLOCKER-EQUIVALENCE-TABLE -->",
        "",
        hom_text,
        flags=re.DOTALL,
    )
    hom_and_b = set(extract_first_column_ids(hom_without_equiv, r"AND-B\d{2}"))
    if hom_and_b != reused_by_doc.get("homologation_protocol", set()):
        raise ValueError(
            "Reúsos de AND-B* em homologation_protocol não batem com and_b_reconciliation: "
            f"doc={sorted(hom_and_b)!r}, registro={sorted(reused_by_doc.get('homologation_protocol', set()))!r}"
        )

    # Verifica que todo AND-B* referenciado em qpr2_lock_device_gate está reconciliado
    qpr2_and_b = set(re.findall(r"AND-B\d{2}", doc_texts["qpr2_lock_device_gate"]))
    if qpr2_and_b != reused_by_doc.get("qpr2_lock_device_gate", set()):
        raise ValueError(
            "Reúsos de AND-B* em qpr2_lock_device_gate não batem com and_b_reconciliation: "
            f"doc={sorted(qpr2_and_b)!r}, registro={sorted(reused_by_doc.get('qpr2_lock_device_gate', set()))!r}"
        )

    # 3. Reconciliação bidirecional 100% entre AND-HD-01..16 e DOM-01..16
    dom_recon = registry["homologation_domains_reconciliation"]
    expected_and_hd = [f"AND-HD-{i:02d}" for i in range(1, 17)]
    expected_dom = [f"DOM-{i:02d}" for i in range(1, 17)]

    if dom_recon["architecture_namespace"]["ids"] != expected_and_hd:
        raise ValueError("Registro architecture_namespace não lista AND-HD-01..AND-HD-16")
    if dom_recon["homologation_protocol_namespace"]["ids"] != expected_dom:
        raise ValueError("Registro homologation_protocol_namespace não lista DOM-01..DOM-16")

    arch_hd_on_disk = extract_first_column_ids(doc_texts["architecture"], r"AND-HD-\d{2}")
    if arch_hd_on_disk != expected_and_hd:
        raise ValueError(
            f"Tabela de domínios em architecture diverge de AND-HD-01..16: {arch_hd_on_disk!r}"
        )

    hom_dom_on_disk = extract_first_column_ids(doc_texts["homologation_protocol"], r"DOM-\d{2}")
    if hom_dom_on_disk != expected_dom:
        raise ValueError(
            f"Tabela de domínios em homologation_protocol diverge de DOM-01..16: {hom_dom_on_disk!r}"
        )

    mappings = dom_recon["dom_to_and_hd"]
    mapped_doms = [m["dom_id"] for m in mappings]
    if mapped_doms != expected_dom:
        raise ValueError(
            f"dom_to_and_hd deve mapear exatamente DOM-01..DOM-16; encontrado={mapped_doms!r}"
        )

    covered_and_hd: set[str] = set()
    for item in mappings:
        targets = item["and_hd_ids"]
        if not targets:
            raise ValueError(f"Domínio {item['dom_id']} sem mapeamento para AND-HD-*")
        for target in targets:
            if target not in expected_and_hd:
                raise ValueError(f"Alvo AND-HD inválido {target!r} em {item['dom_id']}")
            covered_and_hd.add(target)

    missing_and_hd = sorted(set(expected_and_hd) - covered_and_hd)
    if missing_and_hd:
        raise ValueError(
            f"Domínios arquiteturais AND-HD-* órfãos sem cobertura em DOM-01..16: {missing_and_hd}"
        )


def validate_invariants_and_threats_disjointness(
    registry: dict[str, Any],
    doc_texts: dict[str, str],
) -> None:
    """Valida disjunção global de invariantes, ameaças e testes positivos."""
    for section_key in ("invariant_namespaces", "threat_namespaces", "positive_test_namespaces"):
        seen: dict[str, str] = {}
        for ns in registry[section_key]:
            ns_id = ns["namespace_id"]
            owner_doc = ns["owner_doc"]
            expected_ids: list[str] = ns["ids"]
            if ns["count"] != len(expected_ids):
                raise ValueError(f"Contagem divergente em {section_key}/{ns_id}")

            if "pattern" in ns:
                pattern = ns["pattern"].lstrip("^").rstrip("$")
                found = extract_first_column_ids(doc_texts[owner_doc], pattern)
                if found != expected_ids:
                    raise ValueError(
                        f"Divergência em {section_key}/{ns_id} ({owner_doc}): "
                        f"esperado={expected_ids!r}, encontrado={found!r}"
                    )

            for item_id in expected_ids:
                if item_id in seen:
                    raise ValueError(
                        f"Colisão em {section_key}: {item_id} entre {seen[item_id]} e {ns_id}"
                    )
                seen[item_id] = ns_id


REQUIRED_AUT_AND_GM_NAMESPACES: dict[str, tuple[str, ...]] = {
    "invariant_namespaces": ("AUT-I", "GM-I", "AND-GKI-I"),
    "threat_namespaces": ("GM-TM",),
    "negative_test_namespaces": ("AUT-NT", "AND-ISS-N", "AND-GKI-NT"),
    "blocker_namespaces": ("AUT-B", "GM-CLOSE", "AND-GKI-B"),
}

SINGLE_OWNER_GUARDED_BLOCKERS: tuple[str, ...] = tuple(f"AND-B{i:02d}" for i in range(7, 14))

EXPECTED_SSOT_OWNERS_B07_B13: dict[str, str] = {
    "AND-B07": "selinux_native_recovery",
    "AND-B09": "selinux_native_recovery",
    "AND-B10": "verification_privacy_attestation_quotas",
    "AND-B11": "verification_privacy_attestation_quotas",
    "AND-B12": "verification_privacy_attestation_quotas",
    "AND-B13": "verification_privacy_attestation_quotas",
}

NON_OWNER_CROSS_CUTTING_DOCS: frozenset[str] = frozenset(
    {
        "architecture",
        "traceability_matrix",
        "phase1_integration",
        "identity_binder_trust",
        "binder_delegation_revocation",
        "homologation_protocol",
        "qpr2_lock_device_gate",
    }
)

FORBIDDEN_LEGACY_R2_DOCS: frozenset[str] = frozenset(
    {
        "selinux_policy_contract",
        "native_recovery_protection_contract",
        "p1_verifier_and_boot_attestation",
    }
)

FORBIDDEN_LEGACY_R2_NAMESPACES: frozenset[str] = frozenset(
    {
        "SEL-I",
        "SEL-T",
        "SEL-N",
        "SEL-B",
        "REC-I",
        "REC-T",
        "REC-N",
        "REC-B",
        "AND-VA-I",
        "AND-VA-NT",
        "AND-VA-B",
    }
)


def validate_single_canonical_owner_per_blocker_b07_b13(registry: dict[str, Any]) -> None:
    """Guarda anti-split-brain fail-closed para AND-B07..AND-B13.

    Garante que:
    1. Nenhum contrato R2 redundante removido nem seus namespaces (SEL-*, REC-*,
       AND-VA-*) existam no registro canônico.
    2. Todo bloqueio em ``related_blockers`` de ``AND-B07..AND-B13`` aponte para
       um namespace de bloqueios registrado (zero referências órfãs).
    3. Cada bloqueio ``AND-B07..AND-B13`` possua no máximo um contrato
       proprietário canônico SSOT, com ``AND-B07``/``AND-B09`` pertencendo
       exclusivamente a ``selinux_native_recovery`` e ``AND-B10..AND-B13``
       pertencendo exclusivamente a ``verification_privacy_attestation_quotas``.
    """
    docs = registry.get("documents", {})
    reintroduced_docs = sorted(FORBIDDEN_LEGACY_R2_DOCS.intersection(docs.keys()))
    if reintroduced_docs:
        raise ValueError(
            "FAIL_CLOSED: contratos R2 redundantes reintroduzidos no registro "
            f"(split-brain): {reintroduced_docs}"
        )

    all_namespaces: list[dict[str, Any]] = [
        *registry.get("invariant_namespaces", []),
        *registry.get("threat_namespaces", []),
        *registry.get("negative_test_namespaces", []),
        *registry.get("positive_test_namespaces", []),
        *registry.get("blocker_namespaces", {}).get("disjoint_namespaces", []),
    ]
    reintroduced_ns = sorted(
        {
            ns["namespace_id"]
            for ns in all_namespaces
            if ns.get("namespace_id") in FORBIDDEN_LEGACY_R2_NAMESPACES
        }
    )
    if reintroduced_ns:
        raise ValueError(
            "FAIL_CLOSED: namespaces R2 redundantes reintroduzidos no registro "
            f"(split-brain): {reintroduced_ns}"
        )

    blocker_id_to_owner: dict[str, str] = {}
    for ns in registry["blocker_namespaces"]["disjoint_namespaces"]:
        owner_doc = ns["owner_doc"]
        for bid in ns["ids"]:
            blocker_id_to_owner[bid] = owner_doc

    reconciliation_by_id = {
        entry["id"]: entry for entry in registry["blocker_namespaces"]["and_b_reconciliation"]
    }

    for blocker_id in SINGLE_OWNER_GUARDED_BLOCKERS:
        if blocker_id not in reconciliation_by_id:
            raise ValueError(f"FAIL_CLOSED: bloqueio {blocker_id} ausente em and_b_reconciliation.")
        entry = reconciliation_by_id[blocker_id]
        canonical_owners: set[str] = set()

        ssot_owner = entry.get("ssot_owner_doc")
        if ssot_owner is not None:
            if not isinstance(ssot_owner, str) or ssot_owner not in docs:
                raise ValueError(
                    f"FAIL_CLOSED: ssot_owner_doc inválido em {blocker_id}: {ssot_owner!r}"
                )
            canonical_owners.add(ssot_owner)

        for rel_id in entry.get("related_blockers", []):
            if rel_id not in blocker_id_to_owner:
                raise ValueError(
                    f"FAIL_CLOSED: bloqueio relacionado órfão {rel_id!r} em {blocker_id}."
                )
            rel_owner = blocker_id_to_owner[rel_id]
            if rel_owner not in NON_OWNER_CROSS_CUTTING_DOCS:
                canonical_owners.add(rel_owner)

        for reuse in entry.get("scoped_reuses", []):
            reuse_doc = reuse.get("doc")
            if reuse_doc not in docs:
                raise ValueError(
                    f"FAIL_CLOSED: documento ausente em scoped_reuses de {blocker_id}: {reuse_doc!r}"
                )
            if (
                reuse.get("canonical_architecture_equivalent") == blocker_id
                and reuse_doc not in NON_OWNER_CROSS_CUTTING_DOCS
            ):
                canonical_owners.add(reuse_doc)

        if len(canonical_owners) > 1:
            raise ValueError(
                f"FAIL_CLOSED: split-brain detectado em {blocker_id}: "
                f"múltiplos contratos proprietários canônicos {sorted(canonical_owners)}"
            )

        expected_owner = EXPECTED_SSOT_OWNERS_B07_B13.get(blocker_id)
        if expected_owner is not None and canonical_owners != {expected_owner}:
            raise ValueError(
                f"FAIL_CLOSED: proprietário SSOT divergente em {blocker_id}: "
                f"esperado={[expected_owner]!r}, encontrado={sorted(canonical_owners)!r}"
            )


def validate_and_b08_gki_registry_binding(registry: dict[str, Any]) -> None:
    """Valida vínculo normativo fail-closed de AND-GKI-I, AND-GKI-NT e AND-GKI-B com AND-B08."""
    inv_map = {ns["namespace_id"]: ns for ns in registry["invariant_namespaces"]}
    nt_map = {ns["namespace_id"]: ns for ns in registry["negative_test_namespaces"]}

    for ns_id, expected_ids, mapping in (
        ("AND-GKI-I", [f"AND-GKI-I{i:02d}" for i in range(1, 9)], inv_map),
        ("AND-GKI-NT", [f"AND-GKI-NT-{i:03d}" for i in range(1, 9)], nt_map),
    ):
        ns = mapping.get(ns_id)
        if ns is None:
            raise ValueError(f"Namespace obrigatório {ns_id} ausente do registro (AND-B08)")
        if ns.get("owner_doc") != "gki_kmi_non_modification":
            raise ValueError(
                f"Namespace {ns_id} deve ter owner_doc='gki_kmi_non_modification' (SSOT AND-B08)"
            )
        if ns.get("linked_blocker") != "AND-B08":
            raise ValueError(f"Namespace {ns_id} deve declarar linked_blocker='AND-B08'")
        if ns.get("ids") != expected_ids:
            raise ValueError(
                f"IDs de {ns_id} divergem do esperado: {ns.get('ids')!r} != {expected_ids!r}"
            )
        if ns_id == "AND-GKI-NT" and ns.get("status") != "NOT_RUN":
            raise ValueError(
                f"Namespace {ns_id} deve permanecer com status='NOT_RUN' (encontrado {ns.get('status')!r})"
            )

    reconciliation = {
        entry["id"]: entry for entry in registry["blocker_namespaces"]["and_b_reconciliation"]
    }
    b08 = reconciliation.get("AND-B08")
    if b08 is None:
        raise ValueError("Entrada AND-B08 ausente em and_b_reconciliation")
    if b08.get("architecture_status") != "OPEN_BLOCKER":
        raise ValueError("AND-B08 deve permanecer com architecture_status='OPEN_BLOCKER'")
    if set(b08.get("linked_namespaces", [])) != {"AND-GKI-I", "AND-GKI-NT", "AND-GKI-B"}:
        raise ValueError(
            "AND-B08 deve vincular explicitamente "
            "linked_namespaces=['AND-GKI-I', 'AND-GKI-NT', 'AND-GKI-B']"
        )
    reuse_by_doc = {r.get("doc"): r for r in b08.get("scoped_reuses", [])}
    if "gki_kmi_non_modification" not in reuse_by_doc or "architecture" not in reuse_by_doc:
        raise ValueError(
            "AND-B08 deve registrar gki_kmi_non_modification e architecture em scoped_reuses"
        )
    for doc_key in ("gki_kmi_non_modification", "architecture"):
        if reuse_by_doc[doc_key].get("canonical_architecture_equivalent") != "AND-B08":
            raise ValueError("scoped_reuses de AND-B08 deve equivaler canonicamente a AND-B08")
    if "A17-B03" not in b08.get("related_blockers", []):
        raise ValueError("AND-B08 deve manter ponte para A17-B03 em related_blockers")


def validate_all_android17_and_gm45k_contracts_registered(
    registry: dict[str, Any],
    repo_root: Path = REPO_ROOT,
) -> None:
    """Falha fechado se qualquer ARKHE-ANDROID17-*.md ou ARKHE-GM45K-*.md estiver fora do registro."""
    contracts_dir = repo_root / "docs" / "contracts"
    expected_paths = sorted(
        {
            p.relative_to(repo_root).as_posix()
            for pattern in ("ARKHE-ANDROID17-*.md", "ARKHE-GM45K-*.md")
            for p in contracts_dir.glob(pattern)
        }
    )
    if not expected_paths:
        raise ValueError(
            "Nenhum contrato ARKHE-ANDROID17-*.md ou ARKHE-GM45K-*.md encontrado em docs/contracts/"
        )

    registered_paths = {meta["path"] for meta in registry["documents"].values()}
    missing = [path for path in expected_paths if path not in registered_paths]
    if missing:
        raise ValueError(
            f"Contratos Android 17 / GM45K ausentes do registro canônico (fail-closed): {missing}"
        )


def validate_required_aut_and_gm_namespaces_present(registry: dict[str, Any]) -> None:
    """Falha fechado se qualquer namespace AUT-* ou GM-* for removido do registro."""
    for section_key, required_ids in REQUIRED_AUT_AND_GM_NAMESPACES.items():
        if section_key == "blocker_namespaces":
            entries = registry["blocker_namespaces"]["disjoint_namespaces"]
        else:
            entries = registry[section_key]
        present = {entry["namespace_id"] for entry in entries}
        missing = [ns_id for ns_id in required_ids if ns_id not in present]
        if missing:
            raise ValueError(
                f"Namespaces obrigatórios ausentes em {section_key} (fail-closed): {missing}"
            )


def test_android17_negative_test_ids_are_disjoint_across_contracts() -> None:
    """Garante disjunção estrita de AND-NT-*, AND-DR-NT-*, AND-ID-N*, BND-N* e AIDL-N*."""
    registry = load_registry()
    doc_texts = _load_document_texts(registry)
    validate_negative_test_disjointness(registry, doc_texts)


def test_android17_blockers_and_homologation_domains_reconciled() -> None:
    """Garante reconciliação 100% de AND-B01..16 e AND-HD-01..16 <-> DOM-01..16."""
    registry = load_registry()
    doc_texts = _load_document_texts(registry)
    validate_blockers_and_homologation_domains(registry, doc_texts)


def test_android17_invariants_threats_and_positive_tests_disjoint_across_contracts() -> None:
    """Garante disjunção global de invariantes, ameaças e testes positivos Android 17."""
    registry = load_registry()
    doc_texts = _load_document_texts(registry)
    validate_invariants_and_threats_disjointness(registry, doc_texts)


def validate_mutation_boundaries_untouched_paths(
    registry: dict[str, Any],
    repo_root: Path = REPO_ROOT,
) -> None:
    """Valida em modo fail-closed (compatível com python3 -O) as fronteiras de mutação."""
    boundaries = registry.get("mutation_boundaries")
    if not isinstance(boundaries, dict):
        raise ValueError("FAIL_CLOSED: bloco mutation_boundaries ausente no registro canônico")
    if boundaries.get("read_only_canonical_loop") != "dHi93Ie89Sc":
        raise ValueError(
            "FAIL_CLOSED: read_only_canonical_loop deve referenciar dHi93Ie89Sc em mutation_boundaries"
        )

    untouched = boundaries.get("untouched_paths")
    if not isinstance(untouched, list) or not all(isinstance(p, str) for p in untouched):
        raise ValueError(
            "FAIL_CLOSED: mutation_boundaries.untouched_paths deve ser lista de strings"
        )
    if len(untouched) != len(set(untouched)):
        raise ValueError("FAIL_CLOSED: caminhos duplicados em mutation_boundaries.untouched_paths")

    missing = [path for path in REQUIRED_UNTOUCHED_PATHS if path not in untouched]
    if missing:
        raise ValueError(
            "FAIL_CLOSED: caminhos obrigatórios ausentes em mutation_boundaries.untouched_paths: "
            f"{missing}"
        )

    for rel_path in REQUIRED_UNTOUCHED_PATHS:
        if rel_path.endswith(".schema.json") and not (repo_root / rel_path).is_file():
            raise ValueError(
                f"FAIL_CLOSED: schema canônico protegido em untouched_paths ausente no disco: {rel_path}"
            )


def test_android17_id_registry_epistemic_locks_and_hygiene() -> None:
    """Valida travas epistêmicas, fronteiras de mutação, neutralidade de hardware e pt-BR."""
    raw_text = REGISTRY_PATH.read_text(encoding="utf-8")
    registry = load_strict_json(raw_text)

    if registry["schema_version"] != "aos.android17.id-registry.reconciliation.v0.1":
        raise ValueError(f"FAIL_CLOSED: schema_version divergente: {registry['schema_version']!r}")
    if registry["status"] != "SPECIFIED_DRAFT":
        raise ValueError(f"FAIL_CLOSED: status divergente: {registry['status']!r}")
    if registry["epistemic_locks"] != EXPECTED_EPISTEMIC_LOCKS:
        raise ValueError("FAIL_CLOSED: epistemic_locks diverge de EXPECTED_EPISTEMIC_LOCKS")

    validate_mutation_boundaries_untouched_paths(registry, REPO_ROOT)

    lower_text = raw_text.lower()
    for token in FORBIDDEN_HARDWARE_TOKENS:
        if token in lower_text:
            raise ValueError(f"FAIL_CLOSED: token de hardware proibido no registro: {token}")

    for token in FORBIDDEN_PREMATURE_CLAIM_TOKENS:
        if token in raw_text:
            raise ValueError(f"FAIL_CLOSED: claim prematuro proibido no registro: {token}")

    for token in FORBIDDEN_PT_PT_TOKENS:
        if re.search(rf"\b{re.escape(token)}\b", lower_text):
            raise ValueError(
                f"FAIL_CLOSED: vocabulário pt-PT proibido no registro (use pt-BR): {token}"
            )


def test_mutation_boundaries_fails_closed_when_pqc_policy_schema_missing_from_untouched_paths() -> (
    None
):
    """Teste negativo fail-closed: omitir AOS-PQC-TRANSITION-POLICY-v0.1.schema.json deve falhar."""
    tampered = json.loads(json.dumps(load_registry()))
    tampered["mutation_boundaries"]["untouched_paths"] = [
        path
        for path in tampered["mutation_boundaries"]["untouched_paths"]
        if path != "docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
    ]
    with pytest.raises(ValueError, match="AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"):
        validate_mutation_boundaries_untouched_paths(tampered, REPO_ROOT)


def test_untouched_paths_includes_asfc_v01_canonical_schema() -> None:
    """Garante presença de ASFC-v0.1 em untouched_paths e falha fechada em caso de remoção."""
    asfc_rel = "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
    registry = load_registry()
    validate_mutation_boundaries_untouched_paths(registry, REPO_ROOT)
    assert asfc_rel in registry["mutation_boundaries"]["untouched_paths"]
    assert (REPO_ROOT / asfc_rel).is_file()

    tampered = json.loads(json.dumps(registry))
    tampered["mutation_boundaries"]["untouched_paths"] = [
        path for path in tampered["mutation_boundaries"]["untouched_paths"] if path != asfc_rel
    ]
    with pytest.raises(
        ValueError,
        match="ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json",
    ):
        validate_mutation_boundaries_untouched_paths(tampered, REPO_ROOT)


def test_mutation_boundaries_fails_closed_when_asfc_v01_schema_missing_from_untouched_paths() -> (
    None
):
    """Teste negativo fail-closed: omitir ASFC-v0.1.schema.json de untouched_paths deve falhar."""
    asfc_rel = "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
    tampered = json.loads(json.dumps(load_registry()))
    tampered["mutation_boundaries"]["untouched_paths"] = [
        path for path in tampered["mutation_boundaries"]["untouched_paths"] if path != asfc_rel
    ]
    with pytest.raises(ValueError, match="ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1"):
        validate_mutation_boundaries_untouched_paths(tampered, REPO_ROOT)


def test_android17_cross_contract_guard_fails_closed_on_negative_test_collision() -> None:
    """Teste negativo fail-closed: colisão de AND-NT-001 em outro contrato deve falhar."""
    registry = load_registry()
    doc_texts = _load_document_texts(registry)
    tampered_texts = dict(doc_texts)
    tampered_texts["binder_delegation_revocation"] = (
        tampered_texts["binder_delegation_revocation"]
        + "\n| `AND-NT-001` | Colisão injetada para teste fail-closed |\n"
    )

    with pytest.raises(ValueError, match="Colisão cross-contract detectada"):
        validate_negative_test_disjointness(registry, tampered_texts)


def test_android17_cross_contract_guard_fails_closed_on_unreconciled_blocker_or_orphan_domain() -> (
    None
):
    """Teste negativo fail-closed: AND-B* não reconciliado ou AND-HD-* órfão devem falhar."""
    registry = load_registry()
    doc_texts = _load_document_texts(registry)

    tampered_texts = dict(doc_texts)
    tampered_texts["homologation_protocol"] = (
        tampered_texts["homologation_protocol"] + "\n| `AND-B13` | Reúso silencioso não mapeado |\n"
    )
    with pytest.raises(ValueError, match="homologation_protocol não batem"):
        validate_blockers_and_homologation_domains(registry, tampered_texts)

    tampered_registry = json.loads(json.dumps(registry))
    for item in tampered_registry["homologation_domains_reconciliation"]["dom_to_and_hd"]:
        item["and_hd_ids"] = [x for x in item["and_hd_ids"] if x != "AND-HD-15"]

    with pytest.raises(ValueError, match="AND-HD-15"):
        validate_blockers_and_homologation_domains(tampered_registry, doc_texts)


def validate_android17_contract_discovery(
    registry: dict[str, Any],
    repo_root: Path = REPO_ROOT,
) -> None:
    """Garante em modo fail-closed que todo contrato Android 17 / GM45K em docs/contracts/ está registrado."""
    contracts_dir = repo_root / "docs" / "contracts"
    if not contracts_dir.is_dir():
        raise FileNotFoundError(f"Diretório de contratos ausente: {contracts_dir}")

    discovered_paths = sorted(
        {
            path.relative_to(repo_root).as_posix()
            for pattern in ANDROID17_CONTRACT_DISCOVERY_GLOBS
            for path in contracts_dir.glob(pattern)
            if path.is_file()
        }
    )
    if not discovered_paths:
        raise ValueError(
            "FAIL_CLOSED: nenhum contrato Android 17/GM45K descoberto em docs/contracts/."
        )

    registered_paths = {meta["path"] for meta in registry["documents"].values()}
    unregistered = sorted(set(discovered_paths) - registered_paths)
    if unregistered:
        raise ValueError(
            "FAIL_CLOSED: contratos Android 17/GM45K fora do registro canônico "
            f"android17-id-registry-and-reconciliation-v0.1.json: {unregistered}"
        )

    missing_on_disk = sorted(
        meta["path"]
        for meta in registry["documents"].values()
        if not (repo_root / meta["path"]).is_file()
    )
    if missing_on_disk:
        raise ValueError(
            f"FAIL_CLOSED: documentos registrados ausentes no disco: {missing_on_disk}"
        )


def test_android17_and_gm45k_contracts_auto_discovered_in_registry() -> None:
    """Garante que todos os contratos Android 17/GM45K no disco (incluindo AUT-*, GM-* e AND-GKI-*) estão registrados."""
    registry = load_registry()
    assert "authority_capability_issuance" in registry["documents"]
    assert "gm45k_baseline" in registry["documents"]
    assert "gki_kmi_non_modification" in registry["documents"]
    validate_android17_contract_discovery(registry, REPO_ROOT)


@pytest.mark.parametrize(
    "unregistered_filename",
    [
        "ARKHE-ANDROID17-UNREGISTERED-CONTRACT-v0.1.md",
        "ARKHE-GM45K-UNREGISTERED-BASELINE-v0.1.md",
    ],
)
def test_android17_contract_discovery_fails_closed_on_unregistered_contract(
    tmp_path: Path,
    unregistered_filename: str,
) -> None:
    """Teste negativo fail-closed: contrato Android 17/GM45K fora do registro deve falhar imediatamente."""
    registry = load_registry()
    contracts_dir = tmp_path / "docs" / "contracts"
    contracts_dir.mkdir(parents=True, exist_ok=True)
    for meta in registry["documents"].values():
        dst = tmp_path / meta["path"]
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text("# placeholder\n", encoding="utf-8")

    (contracts_dir / unregistered_filename).write_text(
        "# contrato não registrado\n", encoding="utf-8"
    )

    with pytest.raises(ValueError, match=re.escape(unregistered_filename)):
        validate_android17_contract_discovery(registry, tmp_path)


def test_android17_id_registry_rejects_duplicate_json_keys() -> None:
    """Teste negativo fail-closed: chaves JSON duplicadas devem ser rejeitadas."""
    with pytest.raises(ValueError, match="Chave JSON duplicada"):
        load_strict_json('{"status": "SPECIFIED_DRAFT", "status": "TAMPERED"}')


def test_all_android17_and_gm45k_contracts_and_namespaces_registered() -> None:
    """Garante cobertura 100% de ARKHE-ANDROID17-*.md / ARKHE-GM45K-*.md e namespaces AUT-*/GM-*."""
    registry = load_registry()
    validate_all_android17_and_gm45k_contracts_registered(registry, REPO_ROOT)
    validate_required_aut_and_gm_namespaces_present(registry)


@pytest.mark.parametrize(
    "removed_doc_key",
    ["authority_capability_issuance", "gm45k_baseline", "gki_kmi_non_modification"],
)
def test_fails_closed_when_android17_or_gm45k_contract_missing_from_registry(
    removed_doc_key: str,
) -> None:
    """Remover qualquer contrato ARKHE-ANDROID17-*.md ou ARKHE-GM45K-*.md do registro falha fechado."""
    tampered = json.loads(json.dumps(load_registry()))
    del tampered["documents"][removed_doc_key]
    with pytest.raises(ValueError, match="ausentes do registro canônico"):
        validate_all_android17_and_gm45k_contracts_registered(tampered, REPO_ROOT)


@pytest.mark.parametrize(
    ("section_key", "removed_ns"),
    [
        ("invariant_namespaces", "AUT-I"),
        ("invariant_namespaces", "GM-I"),
        ("invariant_namespaces", "AND-GKI-I"),
        ("threat_namespaces", "GM-TM"),
        ("negative_test_namespaces", "AUT-NT"),
        ("negative_test_namespaces", "AND-ISS-N"),
        ("negative_test_namespaces", "AND-GKI-NT"),
        ("blocker_namespaces", "AUT-B"),
        ("blocker_namespaces", "GM-CLOSE"),
        ("blocker_namespaces", "AND-GKI-B"),
    ],
)
def test_fails_closed_when_aut_or_gm_namespace_removed_from_registry(
    section_key: str,
    removed_ns: str,
) -> None:
    """Remover qualquer namespace AUT-*, GM-* ou AND-GKI-* do registro deve falhar fechado imediatamente."""
    tampered = json.loads(json.dumps(load_registry()))
    if section_key == "blocker_namespaces":
        tampered["blocker_namespaces"]["disjoint_namespaces"] = [
            e
            for e in tampered["blocker_namespaces"]["disjoint_namespaces"]
            if e["namespace_id"] != removed_ns
        ]
    else:
        tampered[section_key] = [
            e for e in tampered[section_key] if e["namespace_id"] != removed_ns
        ]
    with pytest.raises(ValueError, match=re.escape(removed_ns)):
        validate_required_aut_and_gm_namespaces_present(tampered)


def test_and_b08_gki_namespaces_linked_in_registry() -> None:
    """Valida vínculo canônico de AND-GKI-I01..I08, AND-GKI-NT-001..008 e AND-GKI-B01..B05 com AND-B08."""
    registry = load_registry()
    validate_and_b08_gki_registry_binding(registry)


def test_fails_closed_when_and_b08_gki_binding_or_disjointness_broken() -> None:
    """Esvaziar scoped_reuses de AND-B08 ou colidir AND-GKI-NT-001 em outro doc falha fechado."""
    registry = load_registry()
    doc_texts = _load_document_texts(registry)

    tampered_registry = json.loads(json.dumps(registry))
    for entry in tampered_registry["blocker_namespaces"]["and_b_reconciliation"]:
        if entry["id"] == "AND-B08":
            entry["scoped_reuses"] = []
    with pytest.raises(ValueError, match="scoped_reuses"):
        validate_and_b08_gki_registry_binding(tampered_registry)

    tampered_texts = dict(doc_texts)
    tampered_texts["phase1_integration"] = (
        tampered_texts["phase1_integration"]
        + "\n| `AND-GKI-NT-001` | Colisão injetada para teste fail-closed |\n"
    )
    with pytest.raises(ValueError, match="Colisão cross-contract detectada"):
        validate_negative_test_disjointness(registry, tampered_texts)


def test_and_b08_links_gki_kmi_non_modification_and_namespaces() -> None:
    """Garante que AND-B08 está vinculado a gki_kmi_non_modification e AND-GKI-B01..B05."""
    registry = load_registry()
    and_b08 = next(
        entry
        for entry in registry["blocker_namespaces"]["and_b_reconciliation"]
        if entry["id"] == "AND-B08"
    )
    reuse_docs = {reuse["doc"] for reuse in and_b08["scoped_reuses"]}
    assert "gki_kmi_non_modification" in reuse_docs
    for bid in (
        "A17-B03",
        "AND-GKI-B01",
        "AND-GKI-B02",
        "AND-GKI-B03",
        "AND-GKI-B04",
        "AND-GKI-B05",
    ):
        assert bid in and_b08["related_blockers"]


def test_android17_blockers_b07_to_b13_have_at_most_one_canonical_owner() -> None:
    """Garante SSOT único (sem split-brain) para todos os bloqueios AND-B07..AND-B13."""
    registry = load_registry()
    validate_single_canonical_owner_per_blocker_b07_b13(registry)


@pytest.mark.parametrize("blocker_id", ["AND-B07", "AND-B09", "AND-B10", "AND-B12"])
def test_fails_closed_when_split_brain_second_owner_injected_for_b07_to_b13(
    blocker_id: str,
) -> None:
    """Reintroduzir segundo contrato proprietário para AND-B07/B09/B10/B12 deve falhar fechado."""
    base_registry = load_registry()

    # Vetor 1: segundo contrato proprietário via scoped_reuses
    tampered_reuse = json.loads(json.dumps(base_registry))
    tampered_reuse["documents"]["duplicate_r2_contract"] = {
        "doc_id": "ARKHE-ANDROID17-DUPLICATE-R2-v0.1",
        "path": "docs/contracts/ARKHE-ANDROID17-DUPLICATE-R2-v0.1.md",
        "role": "Contrato duplicado injetado para teste anti-split-brain.",
    }
    for entry in tampered_reuse["blocker_namespaces"]["and_b_reconciliation"]:
        if entry["id"] == blocker_id:
            entry["scoped_reuses"].append(
                {
                    "doc": "duplicate_r2_contract",
                    "scoped_title": "Segundo proprietário concorrente",
                    "status": "SPECIFIED_DRAFT",
                    "canonical_architecture_equivalent": blocker_id,
                    "related_blockers": [],
                }
            )
            break

    with pytest.raises(ValueError, match="split-brain detectado"):
        validate_single_canonical_owner_per_blocker_b07_b13(tampered_reuse)

    # Vetor 2: segundo contrato proprietário via namespace de bloqueio em related_blockers
    tampered_related = json.loads(json.dumps(base_registry))
    tampered_related["documents"]["duplicate_r2_contract"] = {
        "doc_id": "ARKHE-ANDROID17-DUPLICATE-R2-v0.1",
        "path": "docs/contracts/ARKHE-ANDROID17-DUPLICATE-R2-v0.1.md",
        "role": "Contrato duplicado injetado para teste anti-split-brain.",
    }
    tampered_related["blocker_namespaces"]["disjoint_namespaces"].append(
        {
            "namespace_id": "DUP-B",
            "owner_doc": "duplicate_r2_contract",
            "count": 1,
            "ids": ["DUP-B01"],
        }
    )
    for entry in tampered_related["blocker_namespaces"]["and_b_reconciliation"]:
        if entry["id"] == blocker_id:
            entry["related_blockers"].append("DUP-B01")
            break

    with pytest.raises(ValueError, match="split-brain detectado"):
        validate_single_canonical_owner_per_blocker_b07_b13(tampered_related)


@pytest.mark.parametrize(
    "removed_ssot_doc",
    ["selinux_native_recovery", "verification_privacy_attestation_quotas"],
)
def test_fails_closed_when_ssot_contract_for_b07_to_b13_is_removed(
    removed_ssot_doc: str,
) -> None:
    """Remover qualquer contrato SSOT de AND-B07..AND-B13 do registro deve falhar fechado."""
    tampered = json.loads(json.dumps(load_registry()))
    del tampered["documents"][removed_ssot_doc]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_single_canonical_owner_per_blocker_b07_b13(tampered)


def test_fails_closed_when_legacy_r2_doc_or_namespace_reintroduced() -> None:
    """Reintroduzir selinux_policy_contract ou namespace SEL-B deve falhar fechado."""
    tampered_doc = json.loads(json.dumps(load_registry()))
    tampered_doc["documents"]["selinux_policy_contract"] = {
        "doc_id": "ARKHE-ANDROID17-SELINUX-POLICY-CONTRACT-v0.1",
        "path": "docs/contracts/ARKHE-ANDROID17-SELINUX-POLICY-CONTRACT-v0.1.md",
        "role": "Contrato R2 legado.",
    }
    with pytest.raises(ValueError, match="contratos R2 redundantes"):
        validate_single_canonical_owner_per_blocker_b07_b13(tampered_doc)

    tampered_ns = json.loads(json.dumps(load_registry()))
    tampered_ns["blocker_namespaces"]["disjoint_namespaces"].append(
        {
            "namespace_id": "SEL-B",
            "owner_doc": "selinux_native_recovery",
            "count": 1,
            "ids": ["SEL-B01"],
        }
    )
    with pytest.raises(ValueError, match="namespaces R2 redundantes"):
        validate_single_canonical_owner_per_blocker_b07_b13(tampered_ns)


RETIRED_SPLIT_BRAIN_DOC_KEYS: frozenset[str] = frozenset(
    {
        "selinux_policy_contract",
        "native_recovery_protection_contract",
        "p1_verifier_and_boot_attestation",
    }
)

RETIRED_SPLIT_BRAIN_PATHS: frozenset[str] = frozenset(
    {
        "docs/contracts/ARKHE-ANDROID17-SELINUX-POLICY-CONTRACT-v0.1.md",
        "docs/contracts/ARKHE-ANDROID17-NATIVE-RECOVERY-PROTECTION-CONTRACT-v0.1.md",
        "docs/contracts/ARKHE-ANDROID17-P1-VERIFIER-AND-BOOT-ATTESTATION-CONTRACT-v0.1.md",
    }
)

RETIRED_SPLIT_BRAIN_NAMESPACES: frozenset[str] = frozenset(
    {
        "SEL-I",
        "SEL-T",
        "SEL-N",
        "SEL-B",
        "REC-I",
        "REC-T",
        "REC-N",
        "REC-B",
        "AND-VA-I",
        "AND-VA-NT",
        "AND-VA-B",
    }
)

FORBIDDEN_LEGACY_SELINUX_DOMAINS: tuple[str, ...] = (
    "arkhe_authority_d",
    "arkhe_cognition_d",
    "arkhe_exec_runtime_d",
    "arkhe_evidence_d",
    "arkhe_resource_gov_d",
    "arkhe_learning_sandbox_d",
    "arkhe_agent_society_d",
)

SSOT_SINGLE_OWNER_BLOCKER_SCOPES: dict[str, tuple[str, frozenset[str]]] = {
    "AND-B07": ("selinux_native_recovery", frozenset({"identity_binder_trust"})),
    "AND-B09": ("selinux_native_recovery", frozenset()),
    "AND-B10": ("verification_privacy_attestation_quotas", frozenset()),
    "AND-B11": ("verification_privacy_attestation_quotas", frozenset()),
    "AND-B12": ("verification_privacy_attestation_quotas", frozenset()),
    "AND-B13": ("verification_privacy_attestation_quotas", frozenset()),
}


def validate_ssot_no_split_brain(
    registry: dict[str, Any],
    doc_texts: dict[str, str],
    repo_root: Path = REPO_ROOT,
) -> None:
    """Guarda anti-split-brain fail-closed para os contratos consolidados Android 17."""
    # 1. Nenhum documento aposentado pode constar no registro ou existir em disco
    for doc_key in sorted(RETIRED_SPLIT_BRAIN_DOC_KEYS):
        if doc_key in registry["documents"]:
            raise ValueError(
                f"FAIL_CLOSED (split-brain): documento aposentado reintroduzido no registro: {doc_key}"
            )

    for rel_path in sorted(RETIRED_SPLIT_BRAIN_PATHS):
        if any(meta["path"] == rel_path for meta in registry["documents"].values()):
            raise ValueError(
                f"FAIL_CLOSED (split-brain): caminho aposentado reintroduzido no registro: {rel_path}"
            )
        if (repo_root / rel_path).exists():
            raise ValueError(
                f"FAIL_CLOSED (split-brain): contrato duplicado aposentado presente em disco: {rel_path}"
            )

    # 2. Nenhum namespace aposentado (SEL-*, REC-*, AND-VA-*) pode constar em nenhuma seção
    namespace_sections: list[tuple[str, list[dict[str, Any]]]] = [
        ("invariant_namespaces", registry["invariant_namespaces"]),
        ("threat_namespaces", registry["threat_namespaces"]),
        ("negative_test_namespaces", registry["negative_test_namespaces"]),
        ("positive_test_namespaces", registry["positive_test_namespaces"]),
        ("blocker_namespaces", registry["blocker_namespaces"]["disjoint_namespaces"]),
    ]
    for section_name, entries in namespace_sections:
        for entry in entries:
            ns_id = entry["namespace_id"]
            if ns_id in RETIRED_SPLIT_BRAIN_NAMESPACES:
                raise ValueError(
                    f"FAIL_CLOSED (split-brain): namespace aposentado {ns_id} reintroduzido em {section_name}"
                )
            if entry["owner_doc"] not in registry["documents"]:
                raise ValueError(
                    f"FAIL_CLOSED (split-brain): namespace {ns_id} aponta para owner_doc inexistente: "
                    f"{entry['owner_doc']}"
                )

    # 3. Integridade referencial e propriedade SSOT única em and_b_reconciliation
    known_blocker_ids: set[str] = set()
    blocker_owner_by_id: dict[str, str] = {}
    for ns in registry["blocker_namespaces"]["disjoint_namespaces"]:
        for bid in ns["ids"]:
            known_blocker_ids.add(bid)
            blocker_owner_by_id[bid] = ns["owner_doc"]

    reconciliation_by_id = {
        entry["id"]: entry for entry in registry["blocker_namespaces"]["and_b_reconciliation"]
    }
    for entry in registry["blocker_namespaces"]["and_b_reconciliation"]:
        and_b_id = entry["id"]
        for bid in entry["related_blockers"]:
            if bid not in known_blocker_ids:
                raise ValueError(
                    f"FAIL_CLOSED (split-brain): bloqueio órfão {bid!r} em related_blockers de {and_b_id}"
                )
        for reuse in entry["scoped_reuses"]:
            reuse_doc = reuse["doc"]
            if reuse_doc not in registry["documents"]:
                raise ValueError(
                    f"FAIL_CLOSED (split-brain): scoped_reuses de {and_b_id} referencia doc inexistente: {reuse_doc}"
                )
            for bid in reuse["related_blockers"]:
                if bid not in known_blocker_ids:
                    raise ValueError(
                        f"FAIL_CLOSED (split-brain): bloqueio órfão {bid!r} em scoped_reuses({reuse_doc}) de {and_b_id}"
                    )

    for and_b_id, (canonical_owner, allowed_reuses) in SSOT_SINGLE_OWNER_BLOCKER_SCOPES.items():
        entry = reconciliation_by_id[and_b_id]
        reuse_docs = {reuse["doc"] for reuse in entry["scoped_reuses"]}
        disallowed_reuses = sorted(reuse_docs - allowed_reuses)
        if disallowed_reuses:
            raise ValueError(
                f"FAIL_CLOSED (split-brain): múltiplos contratos concorrentes em scoped_reuses de "
                f"{and_b_id}: {disallowed_reuses}"
            )
        linked_owners = {
            blocker_owner_by_id[bid]
            for bid in entry["related_blockers"]
            if blocker_owner_by_id[bid] not in {"traceability_matrix", "phase1_integration"}
        }
        if linked_owners != {canonical_owner}:
            raise ValueError(
                f"FAIL_CLOSED (split-brain): {and_b_id} deve ter proprietário SSOT exclusivo "
                f"{canonical_owner!r}; encontrado={sorted(linked_owners)!r}"
            )

    # 4. Domínios SELinux legados incompatíveis (PR #727) proibidos no contrato canônico AND-SR-*
    sr_text = doc_texts["selinux_native_recovery"]
    for legacy_domain in FORBIDDEN_LEGACY_SELINUX_DOMAINS:
        if re.search(rf"\b{re.escape(legacy_domain)}\b", sr_text):
            raise ValueError(
                f"FAIL_CLOSED (split-brain): domínio SELinux legado incompatível {legacy_domain!r} "
                "detectado em selinux_native_recovery"
            )


def test_android17_ssot_no_split_brain() -> None:
    """Garante ausência de split-brain SSOT para AND-B07/AND-B09 (AND-SR-*) e AND-B10..AND-B13 (AND-VQ-*)."""
    registry = load_registry()
    doc_texts = _load_document_texts(registry)
    validate_ssot_no_split_brain(registry, doc_texts, REPO_ROOT)


@pytest.mark.parametrize(
    ("section_key", "retired_ns"),
    [
        ("invariant_namespaces", "SEL-I"),
        ("invariant_namespaces", "REC-I"),
        ("invariant_namespaces", "AND-VA-I"),
        ("negative_test_namespaces", "SEL-N"),
        ("negative_test_namespaces", "REC-N"),
        ("negative_test_namespaces", "AND-VA-NT"),
        ("blocker_namespaces", "SEL-B"),
        ("blocker_namespaces", "REC-B"),
        ("blocker_namespaces", "AND-VA-B"),
    ],
)
def test_ssot_guard_fails_closed_when_retired_namespace_is_reintroduced(
    section_key: str,
    retired_ns: str,
) -> None:
    """Teste negativo fail-closed: reintroduzir namespace SEL-*/REC-*/AND-VA-* deve falhar imediatamente."""
    registry = json.loads(json.dumps(load_registry()))
    doc_texts = _load_document_texts(registry)
    fake_entry = {"namespace_id": retired_ns, "owner_doc": "selinux_native_recovery", "ids": []}
    if section_key == "blocker_namespaces":
        registry["blocker_namespaces"]["disjoint_namespaces"].append(fake_entry)
    else:
        registry[section_key].append(fake_entry)
    with pytest.raises(ValueError, match="split-brain"):
        validate_ssot_no_split_brain(registry, doc_texts, REPO_ROOT)


@pytest.mark.parametrize("and_b_id", ["AND-B09", "AND-B10", "AND-B12"])
def test_ssot_guard_fails_closed_on_competing_scoped_reuse(and_b_id: str) -> None:
    """Teste negativo fail-closed: contrato concorrente em scoped_reuses de AND-B09/B10/B12 deve falhar."""
    registry = json.loads(json.dumps(load_registry()))
    doc_texts = _load_document_texts(registry)
    for entry in registry["blocker_namespaces"]["and_b_reconciliation"]:
        if entry["id"] == and_b_id:
            entry["scoped_reuses"].append(
                {
                    "doc": "homologation_protocol",
                    "scoped_title": "Concorrente injetado para teste anti-split-brain",
                    "status": "SPECIFIED_DRAFT",
                    "canonical_architecture_equivalent": and_b_id,
                    "related_blockers": [],
                }
            )
            break
    with pytest.raises(ValueError, match="múltiplos contratos concorrentes"):
        validate_ssot_no_split_brain(registry, doc_texts, REPO_ROOT)


def test_ssot_guard_fails_closed_on_dangling_blocker_reference() -> None:
    """Teste negativo fail-closed: referência órfã (ex.: AND-VA-B01) em and_b_reconciliation deve falhar."""
    registry = json.loads(json.dumps(load_registry()))
    doc_texts = _load_document_texts(registry)
    for entry in registry["blocker_namespaces"]["and_b_reconciliation"]:
        if entry["id"] == "AND-B10":
            entry["related_blockers"].append("AND-VA-B01")
            break
    with pytest.raises(ValueError, match="bloqueio órfão"):
        validate_ssot_no_split_brain(registry, doc_texts, REPO_ROOT)


@pytest.mark.parametrize("legacy_domain", ["arkhe_authority_d", "arkhe_cognition_d"])
def test_ssot_guard_fails_closed_on_incompatible_legacy_selinux_domain(legacy_domain: str) -> None:
    """Teste negativo fail-closed: domínio SELinux legado incompatível em selinux_native_recovery deve falhar."""
    registry = load_registry()
    doc_texts = _load_document_texts(registry)
    tampered_texts = dict(doc_texts)
    tampered_texts["selinux_native_recovery"] = (
        f"{tampered_texts['selinux_native_recovery']}\n{legacy_domain}\n"
    )
    with pytest.raises(ValueError, match=re.escape(legacy_domain)):
        validate_ssot_no_split_brain(registry, tampered_texts, REPO_ROOT)


REQUIRED_JSON_AND_SCHEMA_ARTIFACTS: dict[str, str] = {
    "qpr2_lock_device_gate": "docs/contracts/android17-qpr2-lock-and-device-gate-v0.1.json",
    "aos_bridge_mapping": "docs/contracts/android17-aos-bridge-mapping-v0.1.json",
    "spt_txn_issuance_schema": "docs/contracts/android17-spt-txn-issuance-v0.1.schema.json",
    "gm45k_readonly_inventory_schema": (
        "docs/contracts/gm45k-readonly-inventory-bundle-v0.1.schema.json"
    ),
}


def validate_full_android_and_gm45k_inventory_registered(
    registry: dict[str, Any],
    repo_root: Path = REPO_ROOT,
) -> None:
    """Guarda fail-closed de inventário completo para todos os .md e .json Android/GM45K.

    Enumera todos os arquivos ``docs/contracts/*android*`` e ``docs/contracts/*gm45k*``
    (case-insensitive) com extensão ``.md`` ou ``.json``, excluindo o próprio registro
    ``android17-id-registry-and-reconciliation-v0.1.json``, e falha fechado se qualquer
    artefato em disco estiver fora de ``documents`` ou se qualquer entrada registrada
    estiver duplicada ou ausente no disco.
    """
    contracts_dir = repo_root / "docs" / "contracts"
    if not contracts_dir.is_dir():
        raise FileNotFoundError(f"Diretório de contratos ausente: {contracts_dir}")

    discovered_paths = sorted(
        path.relative_to(repo_root).as_posix()
        for path in contracts_dir.iterdir()
        if path.is_file()
        and path.name != REGISTRY_PATH.name
        and path.suffix.lower() in {".md", ".json"}
        and ("android" in path.name.lower() or "gm45k" in path.name.lower())
    )
    if not discovered_paths:
        raise ValueError(
            "FAIL_CLOSED: nenhum artefato Android/GM45K (.md/.json) encontrado em docs/contracts/."
        )

    registered_path_list = [meta["path"] for meta in registry["documents"].values()]
    registered_paths = set(registered_path_list)
    if len(registered_path_list) != len(registered_paths):
        raise ValueError(
            "FAIL_CLOSED: caminhos duplicados detectados em documents do registro canônico."
        )

    unregistered = sorted(set(discovered_paths) - registered_paths)
    if unregistered:
        raise ValueError(
            "FAIL_CLOSED: artefatos Android/GM45K (.md/.json) em docs/contracts/ ausentes "
            f"do registro canônico: {unregistered}"
        )

    missing_on_disk = sorted(path for path in registered_paths if not (repo_root / path).is_file())
    if missing_on_disk:
        raise ValueError(
            f"FAIL_CLOSED: artefatos registrados em documents ausentes no disco: {missing_on_disk}"
        )


def test_full_android_and_gm45k_inventory_registered_in_canonical_map() -> None:
    """Garante inventário 100% fechado de artefatos .md/.json Android e GM45K no registro."""
    registry = load_registry()
    for doc_key, expected_path in REQUIRED_JSON_AND_SCHEMA_ARTIFACTS.items():
        assert doc_key in registry["documents"], f"Artefato obrigatório ausente: {doc_key}"
        assert registry["documents"][doc_key]["path"] == expected_path
    validate_full_android_and_gm45k_inventory_registered(registry, REPO_ROOT)


@pytest.mark.parametrize(
    "removed_doc_key",
    [
        "aos_bridge_mapping",
        "spt_txn_issuance_schema",
        "gm45k_readonly_inventory_schema",
    ],
)
def test_full_inventory_guard_fails_closed_when_json_artifact_removed_from_registry(
    removed_doc_key: str,
) -> None:
    """Teste negativo fail-closed: remover qualquer artefato JSON/Schema do registro falha."""
    tampered = json.loads(json.dumps(load_registry()))
    expected_missing_path = tampered["documents"][removed_doc_key]["path"]
    del tampered["documents"][removed_doc_key]
    with pytest.raises(ValueError, match=re.escape(expected_missing_path)):
        validate_full_android_and_gm45k_inventory_registered(tampered, REPO_ROOT)


@pytest.mark.parametrize(
    "unregistered_filename",
    [
        "ARKHE-ANDROID17-UNREGISTERED-CONTRACT-v0.1.md",
        "ARKHE-GM45K-UNREGISTERED-CONTRACT-v0.1.md",
        "android17-unregistered-mapping-v0.1.json",
        "android17-unregistered-v0.1.schema.json",
        "gm45k-unregistered-bundle-v0.1.schema.json",
    ],
)
def test_full_inventory_guard_fails_closed_on_unregistered_disk_artifact(
    tmp_path: Path,
    unregistered_filename: str,
) -> None:
    """Teste negativo fail-closed: qualquer .md/.json Android/GM45K não registrado falha."""
    registry = load_registry()
    contracts_dir = tmp_path / "docs" / "contracts"
    contracts_dir.mkdir(parents=True, exist_ok=True)
    # O próprio registro deve ser ignorado pela varredura de inventário.
    (contracts_dir / REGISTRY_PATH.name).write_text("{}\n", encoding="utf-8")
    for meta in registry["documents"].values():
        dst = tmp_path / meta["path"]
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text("{}\n" if dst.suffix == ".json" else "# placeholder\n", encoding="utf-8")

    (contracts_dir / unregistered_filename).write_text("{}\n", encoding="utf-8")

    with pytest.raises(ValueError, match=re.escape(unregistered_filename)):
        validate_full_android_and_gm45k_inventory_registered(registry, tmp_path)


def test_full_inventory_guard_fails_closed_when_registered_artifact_deleted_from_disk(
    tmp_path: Path,
) -> None:
    """Teste negativo fail-closed: remover artefato registrado do disco deve falhar."""
    registry = load_registry()
    contracts_dir = tmp_path / "docs" / "contracts"
    contracts_dir.mkdir(parents=True, exist_ok=True)
    for doc_key, meta in registry["documents"].items():
        if doc_key == "aos_bridge_mapping":
            continue
        dst = tmp_path / meta["path"]
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text("{}\n" if dst.suffix == ".json" else "# placeholder\n", encoding="utf-8")

    with pytest.raises(ValueError, match="android17-aos-bridge-mapping-v0.1.json"):
        validate_full_android_and_gm45k_inventory_registered(registry, tmp_path)


def validate_android17_and_gm45k_schemas_registered(
    registry: dict[str, Any],
    repo_root: Path = REPO_ROOT,
) -> None:
    """Garante em modo fail-closed que todos os *android*.schema.json e *gm45k*.schema.json estão registrados e existem em disco."""
    contracts_dir = repo_root / "docs" / "contracts"
    if not contracts_dir.is_dir():
        raise FileNotFoundError(f"Diretório de contratos ausente: {contracts_dir}")

    discovered_schemas = sorted(
        {
            path.relative_to(repo_root).as_posix()
            for pattern in ANDROID17_SCHEMA_DISCOVERY_GLOBS
            for path in contracts_dir.glob(pattern)
            if path.is_file()
        }
    )
    if not discovered_schemas:
        raise ValueError(
            "FAIL_CLOSED: nenhum schema *android*.schema.json ou *gm45k*.schema.json "
            "encontrado em docs/contracts/."
        )

    registered_paths = {meta["path"] for meta in registry["documents"].values()}
    unregistered = sorted(set(discovered_schemas) - registered_paths)
    if unregistered:
        raise ValueError(
            "FAIL_CLOSED: schemas Android 17/GM45K fora do registro canônico "
            f"android17-id-registry-and-reconciliation-v0.1.json: {unregistered}"
        )

    missing_on_disk = sorted(
        meta["path"]
        for meta in registry["documents"].values()
        if meta["path"].endswith(".schema.json") and not (repo_root / meta["path"]).is_file()
    )
    if missing_on_disk:
        raise ValueError(f"FAIL_CLOSED: schemas registrados ausentes no disco: {missing_on_disk}")


def test_android17_and_gm45k_schemas_registered_and_present_on_disk() -> None:
    """Garante que os 3 artefatos JSON/Schema e todos os *.schema.json Android/GM45K estão registrados e em disco."""
    registry = load_registry()
    for doc_key, expected_rel_path in (
        ("aos_bridge_mapping", "docs/contracts/android17-aos-bridge-mapping-v0.1.json"),
        ("spt_txn_issuance_schema", "docs/contracts/android17-spt-txn-issuance-v0.1.schema.json"),
        (
            "gm45k_readonly_inventory_schema",
            "docs/contracts/gm45k-readonly-inventory-bundle-v0.1.schema.json",
        ),
    ):
        assert doc_key in registry["documents"], f"Artefato ausente do registro: {doc_key}"
        assert registry["documents"][doc_key]["path"] == expected_rel_path
        assert (REPO_ROOT / expected_rel_path).is_file(), (
            f"Artefato registrado ausente no disco: {expected_rel_path}"
        )

    validate_android17_and_gm45k_schemas_registered(registry, REPO_ROOT)


@pytest.mark.parametrize(
    "unregistered_schema",
    [
        "android17-unregistered-v0.1.schema.json",
        "gm45k-unregistered-v0.1.schema.json",
    ],
)
def test_android17_schema_discovery_fails_closed_on_unregistered_schema(
    tmp_path: Path,
    unregistered_schema: str,
) -> None:
    """Teste negativo fail-closed: *.schema.json Android/GM45K fora do registro deve falhar imediatamente."""
    registry = load_registry()
    contracts_dir = tmp_path / "docs" / "contracts"
    contracts_dir.mkdir(parents=True, exist_ok=True)
    for meta in registry["documents"].values():
        dst = tmp_path / meta["path"]
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text("{}\n", encoding="utf-8")

    (contracts_dir / unregistered_schema).write_text("{}\n", encoding="utf-8")

    with pytest.raises(ValueError, match=re.escape(unregistered_schema)):
        validate_android17_and_gm45k_schemas_registered(registry, tmp_path)


@pytest.mark.parametrize(
    "removed_schema_key",
    [
        "spt_txn_issuance_schema",
        "gm45k_readonly_inventory_schema",
    ],
)
def test_fails_closed_when_android17_or_gm45k_schema_missing_from_registry(
    removed_schema_key: str,
) -> None:
    """Remover qualquer *.schema.json Android/GM45K do registro deve falhar fechado imediatamente."""
    tampered = json.loads(json.dumps(load_registry()))
    del tampered["documents"][removed_schema_key]
    with pytest.raises(ValueError, match="schemas Android 17/GM45K fora do registro canônico"):
        validate_android17_and_gm45k_schemas_registered(tampered, REPO_ROOT)


def test_android17_schema_discovery_fails_closed_on_missing_schema_on_disk(
    tmp_path: Path,
) -> None:
    """Teste negativo fail-closed: schema registrado ausente no disco deve falhar imediatamente."""
    registry = load_registry()
    contracts_dir = tmp_path / "docs" / "contracts"
    contracts_dir.mkdir(parents=True, exist_ok=True)
    for doc_key, meta in registry["documents"].items():
        if doc_key == "gm45k_readonly_inventory_schema":
            continue
        dst = tmp_path / meta["path"]
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text("{}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="schemas registrados ausentes no disco"):
        validate_android17_and_gm45k_schemas_registered(registry, tmp_path)


def validate_qpr2_scoped_reuses_reconciliation(
    registry: dict[str, Any],
    qpr2_contract: dict[str, Any],
    raw_registry_text: str | None = None,
) -> None:
    """Garante ausência de DEFERRED_TO_PR2 no registro e paridade 1:1 com x-deferred-scope.deferred_blockers."""
    serialized_registry = (
        raw_registry_text
        if raw_registry_text is not None
        else json.dumps(registry, ensure_ascii=False)
    )
    if "DEFERRED_TO_PR2" in serialized_registry:
        raise ValueError(
            "FAIL_CLOSED: marcador obsoleto 'DEFERRED_TO_PR2' encontrado em "
            "android17-id-registry-and-reconciliation-v0.1.json"
        )

    deferred_scope = qpr2_contract.get("x-deferred-scope")
    if not isinstance(deferred_scope, dict):
        raise ValueError("FAIL_CLOSED: x-deferred-scope ausente em qpr2_lock_device_gate")
    deferred_blockers = deferred_scope.get("deferred_blockers")
    if not isinstance(deferred_blockers, list) or not deferred_blockers:
        raise ValueError(
            "FAIL_CLOSED: x-deferred-scope.deferred_blockers ausente ou vazio em qpr2_lock_device_gate"
        )

    expected_statuses: dict[str, str] = {}
    for item in deferred_blockers:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise ValueError(
                f"FAIL_CLOSED: item inválido em x-deferred-scope.deferred_blockers: {item!r}"
            )
        expected_statuses[item["id"]] = str(item.get("status"))

    if expected_statuses != {"AND-B15": "OPEN_BLOCKER", "AND-B16": "OPEN_BLOCKER"}:
        raise ValueError(
            "FAIL_CLOSED: x-deferred-scope.deferred_blockers em qpr2_lock_device_gate deve fixar "
            f"AND-B15/AND-B16 em OPEN_BLOCKER; obtido={expected_statuses!r}"
        )

    reconciliation_by_id = {
        entry["id"]: entry for entry in registry["blocker_namespaces"]["and_b_reconciliation"]
    }
    for blocker_id, expected_status in expected_statuses.items():
        entry = reconciliation_by_id.get(blocker_id)
        if entry is None:
            raise ValueError(f"FAIL_CLOSED: bloqueio {blocker_id} ausente em and_b_reconciliation")
        if entry.get("architecture_status") != "OPEN_BLOCKER":
            raise ValueError(
                f"FAIL_CLOSED: architecture_status de {blocker_id} deve ser 'OPEN_BLOCKER', "
                f"obtido={entry.get('architecture_status')!r}"
            )
        qpr2_reuses = [
            reuse
            for reuse in entry.get("scoped_reuses", [])
            if isinstance(reuse, dict) and reuse.get("doc") == "qpr2_lock_device_gate"
        ]
        if len(qpr2_reuses) != 1:
            raise ValueError(
                f"FAIL_CLOSED: {blocker_id} deve declarar exatamente 1 entrada scoped_reuses para "
                f"qpr2_lock_device_gate; encontrado={len(qpr2_reuses)}"
            )
        actual_status = qpr2_reuses[0].get("status")
        if actual_status != expected_status:
            raise ValueError(
                f"FAIL_CLOSED: deriva de status em scoped_reuses de {blocker_id} "
                f"(qpr2_lock_device_gate): esperado={expected_status!r}, obtido={actual_status!r}"
            )


def test_registry_qpr2_scoped_reuses_match_open_blocker_without_stale_deferred_to_pr2() -> None:
    """Guarda cruzada fail-closed: registro sem DEFERRED_TO_PR2 e em paridade 1:1 com qpr2-lock."""
    raw_registry = REGISTRY_PATH.read_text(encoding="utf-8")
    registry = load_strict_json(raw_registry)
    qpr2_path = REPO_ROOT / registry["documents"]["qpr2_lock_device_gate"]["path"]
    qpr2_contract = load_strict_json(qpr2_path.read_text(encoding="utf-8"))

    validate_qpr2_scoped_reuses_reconciliation(registry, qpr2_contract, raw_registry)

    for blocker_id in ("AND-B15", "AND-B16"):
        tampered = json.loads(raw_registry)
        for entry in tampered["blocker_namespaces"]["and_b_reconciliation"]:
            if entry["id"] == blocker_id:
                for reuse in entry["scoped_reuses"]:
                    if reuse["doc"] == "qpr2_lock_device_gate":
                        reuse["status"] = "DEFERRED_TO_PR2"
        with pytest.raises(ValueError, match="DEFERRED_TO_PR2"):
            validate_qpr2_scoped_reuses_reconciliation(tampered, qpr2_contract)

        tampered_drift = json.loads(raw_registry)
        for entry in tampered_drift["blocker_namespaces"]["and_b_reconciliation"]:
            if entry["id"] == blocker_id:
                for reuse in entry["scoped_reuses"]:
                    if reuse["doc"] == "qpr2_lock_device_gate":
                        reuse["status"] = "BLOCKED"
        with pytest.raises(ValueError, match="deriva de status em scoped_reuses"):
            validate_qpr2_scoped_reuses_reconciliation(tampered_drift, qpr2_contract)
