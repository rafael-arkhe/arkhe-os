"""Suíte consumidora fail-closed para ARKHE-EXP-PEROVSKITE-LASER-FAB-CONTRACT-v0.1.

Valida o contrato `docs/contracts/ARKHE-EXP-PEROVSKITE-LASER-FAB-CONTRACT-v0.1.json`
(Makarov et al., Nanotechnol Russia 2026, doi:10.1134/S2635167626604134) e falha
imediatamente se qualquer tentativa promover revisão de literatura para protocolo
homologado, habilitar elegibilidade de autoridade ou omitir os 3 limites físicos
obrigatórios (`ghz_thermal_accumulation_low_kappa`,
`single_unit_lift_reproducibility`, `absence_of_high_quality_lipss`).
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-EXP-PEROVSKITE-LASER-FAB-CONTRACT-v0.1.json")

EXPECTED_CONTRACT_ID = "ARKHE-EXP-PEROVSKITE-LASER-FAB-CONTRACT-v0.1"
EXPECTED_SCHEMA_VERSION = "arkhe.exp.perovskite_laser_fab.v0.1"
EXPECTED_DOI = "10.1134/S2635167626604134"
EXPECTED_DOI_URI = "doi:10.1134/S2635167626604134"
EXPECTED_CITATION = "Makarov et al., Nanotechnol Russia 2026"

REQUIRED_PHYSICAL_LIMITS: tuple[str, ...] = (
    "ghz_thermal_accumulation_low_kappa",
    "single_unit_lift_reproducibility",
    "absence_of_high_quality_lipss",
)

REQUIRED_PROCESS_IDS: tuple[str, ...] = (
    "pbi2_sub20nm_nanopatterning",
    "fapbi3_laser_processing",
    "fusion_0d_to_3d",
    "halide_exchange_hcl_hbr",
    "laser_annealing_1840nm_vs_880nm",
    "direct_3d_laser_writing_480_700nm",
    "femtosecond_ablation_75nm_lambda_over_7",
    "lift_mie_resonant_nanoparticles",
    "wgm_microcavities",
    "ag2s_1064nm_photonic_integration",
)

FORBIDDEN_PT_PT_TERMS: tuple[str, ...] = (
    "ficheiro",
    "registo",
    "artefacto",
    "controlo",
    "utilizador",
)


def _load_contract(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    path = repo_root / CONTRACT_REL_PATH
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("FAIL_CLOSED: contrato JSON deve ser um objeto na raiz.")
    return data


def validate_perovskite_laser_contract(contract: dict[str, Any]) -> None:
    """Valida fail-closed o contrato de revisão de literatura de fabricação a laser de perovskitas."""
    if not isinstance(contract, dict):
        raise ValueError("FAIL_CLOSED: contrato deve ser um dicionário JSON.")

    if contract.get("contract_id") != EXPECTED_CONTRACT_ID:
        raise ValueError(f"FAIL_CLOSED: contract_id inválido: {contract.get('contract_id')!r}")

    evidence_tier = contract.get("evidence_tier")
    homologation_status = contract.get("protocol_homologation_status")
    authority_eligible = contract.get("authority_eligible")

    if evidence_tier != "LITERATURE_REVIEW":
        raise ValueError(
            f"FAIL_CLOSED: evidence_tier deve ser 'LITERATURE_REVIEW', obtido {evidence_tier!r}"
        )

    if homologation_status != "NOT_HOMOLOGATED":
        raise ValueError(
            "FAIL_CLOSED: revisão de literatura não pode ser promovida para "
            f"protocol_homologation_status={homologation_status!r} (exigido 'NOT_HOMOLOGATED')."
        )

    if authority_eligible is not False:
        raise ValueError(
            "FAIL_CLOSED: authority_eligible deve ser estritamente False para LITERATURE_REVIEW."
        )

    gates = contract.get("epistemic_gates")
    if not isinstance(gates, dict):
        raise ValueError("FAIL_CLOSED: seção epistemic_gates ausente ou inválida.")
    if gates.get("implicit_promotion_allowed") is not False:
        raise ValueError("FAIL_CLOSED: implicit_promotion_allowed deve ser False.")
    if gates.get("literature_review_is_homologated_protocol") is not False:
        raise ValueError("FAIL_CLOSED: literature_review_is_homologated_protocol deve ser False.")

    authority_boundary = contract.get("authority_boundary")
    if not isinstance(authority_boundary, dict):
        raise ValueError("FAIL_CLOSED: seção authority_boundary ausente ou inválida.")
    if authority_boundary.get("authority_plane_member") is not False:
        raise ValueError("FAIL_CLOSED: authority_plane_member deve ser False.")

    source = contract.get("source_reference")
    if not isinstance(source, dict):
        raise ValueError("FAIL_CLOSED: seção source_reference ausente ou inválida.")
    if source.get("doi") != EXPECTED_DOI or source.get("doi_uri") != EXPECTED_DOI_URI:
        raise ValueError(f"FAIL_CLOSED: DOI divergente em source_reference: {source!r}")
    if source.get("citation") != EXPECTED_CITATION:
        raise ValueError(f"FAIL_CLOSED: citação divergente em source_reference: {source!r}")

    processes = contract.get("cataloged_processes")
    if not isinstance(processes, list) or not processes:
        raise ValueError("FAIL_CLOSED: cataloged_processes deve ser lista não vazia.")

    found_process_ids: set[str] = set()
    for entry in processes:
        if not isinstance(entry, dict):
            raise ValueError("FAIL_CLOSED: entrada de processo deve ser objeto JSON.")
        pid = entry.get("process_id")
        if not isinstance(pid, str) or not pid.strip():
            raise ValueError("FAIL_CLOSED: process_id ausente ou vazio.")
        if entry.get("homologated_for_arkhe_fab") is not False:
            raise ValueError(
                f"FAIL_CLOSED: processo {pid!r} de revisão de literatura não pode ter "
                "homologated_for_arkhe_fab != False."
            )
        if entry.get("evidence_tier") != "LITERATURE_REVIEW":
            raise ValueError(
                f"FAIL_CLOSED: processo {pid!r} deve fixar evidence_tier='LITERATURE_REVIEW'."
            )
        found_process_ids.add(pid)

    missing_processes = [pid for pid in REQUIRED_PROCESS_IDS if pid not in found_process_ids]
    if missing_processes:
        raise ValueError(
            f"FAIL_CLOSED: processos catalogados obrigatórios ausentes: {missing_processes}"
        )

    limits = contract.get("mandatory_physical_limits")
    if not isinstance(limits, dict):
        raise ValueError("FAIL_CLOSED: seção mandatory_physical_limits ausente ou inválida.")

    missing_limits = [lim for lim in REQUIRED_PHYSICAL_LIMITS if lim not in limits]
    if missing_limits:
        raise ValueError(f"FAIL_CLOSED: limites físicos obrigatórios ausentes: {missing_limits}")

    for limit_key in REQUIRED_PHYSICAL_LIMITS:
        limit_obj = limits[limit_key]
        if not isinstance(limit_obj, dict):
            raise ValueError(f"FAIL_CLOSED: limite físico {limit_key!r} deve ser objeto JSON.")
        if limit_obj.get("limit_id") != limit_key:
            raise ValueError(
                f"FAIL_CLOSED: limit_id inconsistente para {limit_key!r}: {limit_obj.get('limit_id')!r}"
            )
        if limit_obj.get("blocking_for_homologation") is not True:
            raise ValueError(
                f"FAIL_CLOSED: limite físico {limit_key!r} deve ter blocking_for_homologation=True."
            )
        desc = limit_obj.get("description")
        if not isinstance(desc, str) or len(desc.strip()) < 20:
            raise ValueError(
                f"FAIL_CLOSED: descrição do limite físico {limit_key!r} ausente ou insuficiente."
            )


def test_canonical_contract_is_valid_and_complete() -> None:
    """Valida o contrato canônico, os processos catalogados e a conformidade pt-BR."""
    contract = _load_contract()
    validate_perovskite_laser_contract(contract)

    assert contract["schema_version"] == EXPECTED_SCHEMA_VERSION
    assert contract["evidence_tier"] == "LITERATURE_REVIEW"
    assert contract["protocol_homologation_status"] == "NOT_HOMOLOGATED"
    assert contract["authority_eligible"] is False

    by_id = {entry["process_id"]: entry for entry in contract["cataloged_processes"]}
    assert (
        by_id["pbi2_sub20nm_nanopatterning"]["key_parameters"]["feature_or_thickness_limit_nm"]
        == 20
    )
    assert by_id["fapbi3_laser_processing"]["material_system"] == "FAPbI3"
    assert by_id["fusion_0d_to_3d"]["key_parameters"]["dimensional_transition"] == "0D -> 3D"
    assert by_id["halide_exchange_hcl_hbr"]["key_parameters"]["reagents"] == ["HCl", "HBr"]
    annealing = by_id["laser_annealing_1840nm_vs_880nm"]["key_parameters"]
    assert annealing["wavelength_primary_um"] == 1.84
    assert annealing["wavelength_comparison_um"] == 0.88
    assert annealing["reported_pce_percent_min"] >= 21.0
    assert by_id["direct_3d_laser_writing_480_700nm"]["key_parameters"]["spectral_range_nm"] == [
        480,
        700,
    ]
    fs_ablation = by_id["femtosecond_ablation_75nm_lambda_over_7"]["key_parameters"]
    assert fs_ablation["feature_size_nm"] == 75
    assert fs_ablation["diffraction_ratio"] == "lambda/7"
    assert by_id["lift_mie_resonant_nanoparticles"]["key_parameters"]["technique"] == "LIFT"
    assert by_id["lift_mie_resonant_nanoparticles"]["key_parameters"]["optical_resonance"] == "Mie"
    assert by_id["wgm_microcavities"]["key_parameters"]["cavity_mode"] == "WGM"
    assert by_id["ag2s_1064nm_photonic_integration"]["key_parameters"]["wavelength_nm"] == 1064

    raw_text = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8").lower()
    for forbidden in FORBIDDEN_PT_PT_TERMS:
        assert not re.search(rf"\b{re.escape(forbidden)}\b", raw_text), (
            f"Termo pt-PT proibido encontrado no contrato: {forbidden}"
        )


def test_rejects_homologated_literature_review_and_missing_limits() -> None:
    """Teste consumidor fail-closed: rejeita promoção de revisão de literatura e omissão dos 3 limites físicos."""
    base = _load_contract()

    # 1. Rejeita tentativa de promover revisão de literatura para protocolo homologado.
    for forbidden_status in ("HOMOLOGATED", "QUALIFIED", "PRODUCTION_APPROVED", "AUTHORIZED"):
        promoted = copy.deepcopy(base)
        promoted["protocol_homologation_status"] = forbidden_status
        with pytest.raises(ValueError, match="protocol_homologation_status"):
            validate_perovskite_laser_contract(promoted)

    # 2. Rejeita tentativa de habilitar authority_eligible=True em revisão de literatura.
    auth_promoted = copy.deepcopy(base)
    auth_promoted["authority_eligible"] = True
    with pytest.raises(ValueError, match="authority_eligible"):
        validate_perovskite_laser_contract(auth_promoted)

    # 3. Rejeita tentativa de promover qualquer processo individual para homologado.
    process_promoted = copy.deepcopy(base)
    process_promoted["cataloged_processes"][0]["homologated_for_arkhe_fab"] = True
    with pytest.raises(ValueError, match="homologated_for_arkhe_fab"):
        validate_perovskite_laser_contract(process_promoted)

    # 4. Rejeita omissão de qualquer um dos 3 limites físicos obrigatórios.
    for limit_key in REQUIRED_PHYSICAL_LIMITS:
        missing_limit = copy.deepcopy(base)
        del missing_limit["mandatory_physical_limits"][limit_key]
        with pytest.raises(ValueError, match=limit_key):
            validate_perovskite_laser_contract(missing_limit)

    # 5. Rejeita desativação da trava blocking_for_homologation em qualquer limite físico.
    for limit_key in REQUIRED_PHYSICAL_LIMITS:
        weakened_limit = copy.deepcopy(base)
        weakened_limit["mandatory_physical_limits"][limit_key]["blocking_for_homologation"] = False
        with pytest.raises(ValueError, match="blocking_for_homologation"):
            validate_perovskite_laser_contract(weakened_limit)


def test_load_contract_fails_closed_under_optimize(tmp_path: Path) -> None:
    """Garante que _load_contract falha fechado mesmo sob python3 -O (sem depender de assert)."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: contrato normativo ausente"):
        _load_contract(tmp_path)

    bad_contract = tmp_path / CONTRACT_REL_PATH
    bad_contract.parent.mkdir(parents=True, exist_ok=True)
    bad_contract.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED: contrato JSON deve ser um objeto na raiz"):
        _load_contract(tmp_path)
