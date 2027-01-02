"""Suíte consumidora fail-closed para `ARKHE-EXP-QNP-THEORY-SIM-BENCH-REGISTRY-v0.1`.

Valida diretamente do disco (em modo somente leitura) o catálogo normativo fechado
`docs/contracts/ARKHE-EXP-QNP-THEORY-SIM-BENCH-REGISTRY-v0.1.json` para as 24 frentes
das auditorias Rodada 2, Rodada 5 e Rodada 6 (Frentes 6, 9–18, 21–24, 26–27, 29–32 e
35–37), classificadas em 4 regimes estritos:
- `NUMERICAL_SIMULATION_ONLY` (7 frentes): Frentes 6 (`Gunnarsson`), 12 (`Rahmani`
  CsPbBr3), 14 (`Morrison` `fdtdx` 87Rb), 18 (`Hayashi` `GOGP-net`),
  31 (`Jilek & Bergfield` modelo reduzido pi-EFT + MDE), 32 (`Taylor & Das Sarma`
  `KwantGPU`) e 35 (`Ozturk, Tasgin & Sahin` FDTD 3D `Ansys Lumerical`, modelo
  de Falkovsky).
- `ANALYTICAL_THEORY_ONLY` (11 frentes): Frentes 9 (`Tibiássy` 4H-SiC V2),
  10 (`Mansouri`), 21 (`Setty` zerons), 22 (`Barci & Aquino`), 23 (`Wei & Zhen`),
  24 (`Pavón`), 26 (`Motovilov`), 27 (`Bianchi I WDW`), 29 (`Silva` transporte
  coerente de qubit em 2 passos e interferometria de comutador), 30 (`Jin` cotas
  exatas de ação em leitura QND binária) e 37 (`Saltykova, Kudlis, Yulin & Shelykh`
  GPE driven-dissipative de campo médio clássico).
- `LAB_BENCH_CHARACTERIZATION_ONLY` (5 frentes): Frentes 13 (`Speranza` `LoT-HPC`
  DSSC 14,8%, com fronteira explícita `H03`/`MT50apLf6HA`), 15 (`Alpha-LFM`),
  16 (`Bak` AZO33 NO2 em câmara N2), 17 (`Sharma` MoTe2/WSe2 PVR=1,5) e
  36 (`Xu et al.`, Aggregate 2026, monocristais `THR-beta`/`TAR`, `TAR-NPs` em
  água, `THR-alpha` instável ao ar e TD-DFT/ONIOM sem resolução temporal direta).
- `PENDING_QUANTITATIVE_INGEST` (1 frente): Frente 11 (`arXiv:2612.39872v1`,
  bloqueada contra promoção até reenvio dos dados quantitativos).

Executa mutações adversariais que DEVEM falhar fechado para impedir qualquer
promoção para `FABRICATED_DEVICE_MEASURED`, `compiled_in_reality_ir=True`,
`industrial_r2r_validated=True`, `authority_eligible=True` ou `device_fabricated=True`.
"""

from __future__ import annotations

import copy
import json
import math
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
REGISTRY_REL_PATH = Path("docs/contracts/ARKHE-EXP-QNP-THEORY-SIM-BENCH-REGISTRY-v0.1.json")
REGISTRY_PATH = REPO_ROOT / REGISTRY_REL_PATH
PARENT_EVIDENCE_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.2.schema.json"
)
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")

EXPECTED_CONTRACT_ID = "ARKHE-EXP-QNP-THEORY-SIM-BENCH-REGISTRY-v0.1"
EXPECTED_SCHEMA_VERSION = "arkhe.exp_qnp.theory_sim_bench_registry.v0.1"
EXPECTED_PARENT_CONTRACT_ID = "ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.2"
EXPECTED_PARENT_EVIDENCE_REF = (
    "https://arkhe.computer/schemas/exp-qnp/v0.2/ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.2.schema.json"
)
EXPECTED_PROVENANCE_REF = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
EXPECTED_ENTRY_COUNT = 24
FORBIDDEN_PT_PT_TERMS: tuple[str, ...] = (
    "ficheiro",
    "registo",
    "artefacto",
    "controlo",
    "utilizador",
)

FORBIDDEN_EVIDENCE_TIERS: frozenset[str] = frozenset({"FABRICATED_DEVICE_MEASURED"})
FORBIDDEN_PROMOTION_FLAGS: tuple[str, ...] = (
    "compiled_in_reality_ir",
    "industrial_r2r_validated",
    "authority_eligible",
    "device_fabricated",
)

EXPECTED_REGIME_SPECS: dict[str, dict[str, Any]] = {
    "NUMERICAL_SIMULATION_ONLY": {
        "expected_count": 7,
        "allowed_evidence_tier": "NUMERICAL_FEM",
        "allowed_homologation_status": "NOT_HOMOLOGATED",
    },
    "ANALYTICAL_THEORY_ONLY": {
        "expected_count": 11,
        "allowed_evidence_tier": "ANALYTICAL_MODEL",
        "allowed_homologation_status": "NOT_HOMOLOGATED",
    },
    "LAB_BENCH_CHARACTERIZATION_ONLY": {
        "expected_count": 5,
        "allowed_evidence_tier": "TEST_SUBSTRATE_OPTICAL",
        "allowed_homologation_status": "BENCH_PRELIMINARY",
    },
    "PENDING_QUANTITATIVE_INGEST": {
        "expected_count": 1,
        "allowed_evidence_tier": "LITERATURE_REVIEW",
        "allowed_homologation_status": "NOT_HOMOLOGATED",
    },
}

EXPECTED_FRONT_REGIMES: dict[int, tuple[str, str]] = {
    6: ("NUMERICAL_SIMULATION_ONLY", "Gunnarsson"),
    9: ("ANALYTICAL_THEORY_ONLY", "Tibiássy"),
    10: ("ANALYTICAL_THEORY_ONLY", "Mansouri"),
    11: ("PENDING_QUANTITATIVE_INGEST", "arXiv:2612.39872v1"),
    12: ("NUMERICAL_SIMULATION_ONLY", "Rahmani"),
    13: ("LAB_BENCH_CHARACTERIZATION_ONLY", "Speranza"),
    14: ("NUMERICAL_SIMULATION_ONLY", "Morrison"),
    15: ("LAB_BENCH_CHARACTERIZATION_ONLY", "Alpha-LFM"),
    16: ("LAB_BENCH_CHARACTERIZATION_ONLY", "Bak"),
    17: ("LAB_BENCH_CHARACTERIZATION_ONLY", "Sharma"),
    18: ("NUMERICAL_SIMULATION_ONLY", "Hayashi"),
    21: ("ANALYTICAL_THEORY_ONLY", "Setty"),
    22: ("ANALYTICAL_THEORY_ONLY", "Barci & Aquino"),
    23: ("ANALYTICAL_THEORY_ONLY", "Wei & Zhen"),
    24: ("ANALYTICAL_THEORY_ONLY", "Pavón"),
    26: ("ANALYTICAL_THEORY_ONLY", "Motovilov"),
    27: ("ANALYTICAL_THEORY_ONLY", "Bianchi I WDW"),
    29: ("ANALYTICAL_THEORY_ONLY", "Silva"),
    30: ("ANALYTICAL_THEORY_ONLY", "Jin"),
    31: ("NUMERICAL_SIMULATION_ONLY", "Jilek & Bergfield"),
    32: ("NUMERICAL_SIMULATION_ONLY", "Taylor & Das Sarma"),
    35: ("NUMERICAL_SIMULATION_ONLY", "Ozturk, Tasgin & Sahin"),
    36: ("LAB_BENCH_CHARACTERIZATION_ONLY", "Xu et al."),
    37: ("ANALYTICAL_THEORY_ONLY", "Saltykova, Kudlis, Yulin & Shelykh"),
}

EXPECTED_BOUNDARY_LOOPS: dict[str, str] = {
    "reality_compiler": "yCnepnbMC1c",
    "fotonica_cpo": "3GLRNV1z9q4",
    "computacao_quantica": "iY9itmBSEs0",
    "h03_photovoltaics": "MT50apLf6HA",
}
REQUIRED_JOINT_PRODUCT_AXES: tuple[str, ...] = (
    "rate_or_first_lens_brightness",
    "fidelity_or_indistinguishability",
    "coupling_efficiency_or_loss_db",
)
EXPECTED_F14_ARXIV_ID = "arXiv:2612.39961v1"
EXPECTED_F14_ETA_FIB = 0.97
EXPECTED_YB171_ARXIV_ID = "arXiv:2612.40601v1"


def _fail(message: str) -> None:
    """Lança erro fail-closed sem depender de `assert` (seguro sob `python -O`)."""
    raise ValueError(f"FAIL_CLOSED: {message}")


def _require_dict(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(f"{path} deve ser um objeto JSON.")
    return value


def _require_bool(value: Any, expected: bool, path: str) -> None:
    if not isinstance(value, bool) or value is not expected:
        _fail(f"{path} deve ser estritamente {expected!r}; obtido {value!r}.")


def _require_non_empty_str(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _fail(f"{path} deve ser uma string não vazia.")
    return value


def _require_close(value: Any, expected: float, path: str, *, tol: float = 1e-9) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(f"{path} deve ser numérico; obtido {value!r}.")
    if not math.isclose(float(value), expected, rel_tol=0.0, abs_tol=tol):
        _fail(f"{path} esperado={expected!r}, obtido={value!r}.")


def _load_registry(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    path = repo_root / REGISTRY_REL_PATH
    if not path.is_file():
        _fail(f"catálogo ausente em {REGISTRY_REL_PATH.as_posix()}.")
    raw = json.loads(path.read_text(encoding="utf-8"))
    return _require_dict(raw, "$")


def validate_joint_product_triad(
    payload: dict[str, Any],
    path: str,
    *,
    is_policy: bool = False,
) -> None:
    """Validador puro fail-closed para a tríade de Produto Conjunto (Taxa x Fidelidade x Acoplamento).

    Seguro sob `python3 -O`: rejeita via `ValueError("FAIL_CLOSED: ...")` sem usar `assert`.
    """
    node = _require_dict(payload, path)
    _require_bool(
        node.get("single_axis_optimization_prohibited"),
        True,
        f"{path}.single_axis_optimization_prohibited",
    )
    _require_bool(
        node.get("fdtd_or_cryogenic_micro_pl_is_not_scalable_integrated_source"),
        True,
        f"{path}.fdtd_or_cryogenic_micro_pl_is_not_scalable_integrated_source",
    )

    if is_policy:
        axes = node.get("required_axes")
        if not isinstance(axes, list) or set(axes) != set(REQUIRED_JOINT_PRODUCT_AXES):
            _fail(
                f"{path}.required_axes deve exigir exatamente os 3 eixos "
                f"{list(REQUIRED_JOINT_PRODUCT_AXES)}; obtido {axes!r}."
            )
    else:
        for axis in REQUIRED_JOINT_PRODUCT_AXES:
            axis_val = node.get(axis)
            if not isinstance(axis_val, dict) or not axis_val:
                _fail(
                    f"{path}.{axis} é obrigatório e deve ser um objeto JSON não vazio "
                    "(tríade Taxa x Fidelidade x Acoplamento)."
                )
        _require_bool(
            node.get("scalable_integrated_source_claimed"),
            False,
            f"{path}.scalable_integrated_source_claimed",
        )


def _validate_parent_schemas(repo_root: Path) -> set[str]:
    parent_path = repo_root / PARENT_EVIDENCE_SCHEMA_REL_PATH
    if not parent_path.is_file():
        _fail(f"schema pai ausente: {PARENT_EVIDENCE_SCHEMA_REL_PATH.as_posix()}.")
    provenance_path = repo_root / PROVENANCE_SCHEMA_REL_PATH
    if not provenance_path.is_file():
        _fail(f"schema de proveniência ausente: {PROVENANCE_SCHEMA_REL_PATH.as_posix()}.")

    parent_schema = _require_dict(
        json.loads(parent_path.read_text(encoding="utf-8")), "parent_schema"
    )
    provenance_schema = _require_dict(
        json.loads(provenance_path.read_text(encoding="utf-8")), "provenance_schema"
    )
    if parent_schema.get("$id") != EXPECTED_PARENT_EVIDENCE_REF:
        _fail(f"$id do schema pai divergente: {parent_schema.get('$id')!r}.")
    if provenance_schema.get("$id") != EXPECTED_PROVENANCE_REF:
        _fail(f"$id do schema de proveniência divergente: {provenance_schema.get('$id')!r}.")

    tier_enum = parent_schema.get("properties", {}).get("evidence_tier", {}).get("enum", [])
    if not isinstance(tier_enum, list) or not tier_enum:
        _fail("evidence_tier.enum ausente no schema pai ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.2.")
    return set(tier_enum)


def _validate_front_specific_invariants(entry: dict[str, Any], front_number: int) -> None:
    path = f"entries[FRONT-{front_number}]"

    if front_number == 9 and entry.get("physical_system") != "4H-SiC V2":
        _fail(f"{path}.physical_system deve ser '4H-SiC V2'.")

    if front_number == 11:
        citation = _require_dict(entry.get("citation"), f"{path}.citation")
        if citation.get("arxiv_id") != "arXiv:2612.39872v1":
            _fail(f"{path}.citation.arxiv_id deve ser 'arXiv:2612.39872v1'.")
        _require_bool(
            entry.get("quantitative_ingest_completed"),
            False,
            f"{path}.quantitative_ingest_completed",
        )
        blocking_reason = _require_non_empty_str(
            entry.get("blocking_reason"),
            f"{path}.blocking_reason",
        )
        if "arXiv:2612.39872v1" not in blocking_reason:
            _fail(f"{path}.blocking_reason deve citar explicitamente 'arXiv:2612.39872v1'.")

    if front_number == 12 and entry.get("material_system") != "CsPbBr3":
        _fail(f"{path}.material_system deve ser 'CsPbBr3'.")

    if front_number == 13:
        if entry.get("device_architecture") != "LoT-HPC DSSC":
            _fail(f"{path}.device_architecture deve ser 'LoT-HPC DSSC'.")
        _require_close(entry.get("reported_pce_pct"), 14.8, f"{path}.reported_pce_pct")
        boundary = _require_dict(entry.get("cross_loop_boundary"), f"{path}.cross_loop_boundary")
        if boundary.get("boundary_code") != "H03":
            _fail(f"{path}.cross_loop_boundary.boundary_code deve ser 'H03'.")
        if boundary.get("loop_id") != "MT50apLf6HA":
            _fail(f"{path}.cross_loop_boundary.loop_id deve ser 'MT50apLf6HA'.")
        _require_bool(
            boundary.get("replaces_external_loop"),
            False,
            f"{path}.cross_loop_boundary.replaces_external_loop",
        )

    if front_number == 14:
        citation = _require_dict(entry.get("citation"), f"{path}.citation")
        if citation.get("arxiv_id") != EXPECTED_F14_ARXIV_ID:
            _fail(f"{path}.citation.arxiv_id deve ser {EXPECTED_F14_ARXIV_ID!r}.")
        if entry.get("simulation_tool") != "fdtdx":
            _fail(f"{path}.simulation_tool deve ser 'fdtdx'.")
        if entry.get("physical_system") != "87Rb":
            _fail(f"{path}.physical_system deve ser '87Rb'.")
        jp_report = _require_dict(entry.get("joint_product_report"), f"{path}.joint_product_report")
        validate_joint_product_triad(jp_report, f"{path}.joint_product_report", is_policy=False)
        jp_rate = _require_dict(
            jp_report.get("rate_or_first_lens_brightness"),
            f"{path}.joint_product_report.rate_or_first_lens_brightness",
        )
        if jp_rate.get("metric") != "R_pair":
            _fail(
                f"{path}.joint_product_report.rate_or_first_lens_brightness.metric deve ser 'R_pair'."
            )
        _require_bool(
            jp_rate.get("experimentally_measured"),
            False,
            f"{path}.joint_product_report.rate_or_first_lens_brightness.experimentally_measured",
        )
        jp_fid = _require_dict(
            jp_report.get("fidelity_or_indistinguishability"),
            f"{path}.joint_product_report.fidelity_or_indistinguishability",
        )
        if jp_fid.get("metric") != "V_HOM":
            _fail(
                f"{path}.joint_product_report.fidelity_or_indistinguishability.metric deve ser 'V_HOM'."
            )
        _require_bool(
            jp_fid.get("experimentally_measured"),
            False,
            f"{path}.joint_product_report.fidelity_or_indistinguishability.experimentally_measured",
        )
        jp_coup = _require_dict(
            jp_report.get("coupling_efficiency_or_loss_db"),
            f"{path}.joint_product_report.coupling_efficiency_or_loss_db",
        )
        if jp_coup.get("metric") != "eta_fib":
            _fail(
                f"{path}.joint_product_report.coupling_efficiency_or_loss_db.metric deve ser 'eta_fib'."
            )
        _require_close(
            jp_coup.get("eta_fib"),
            EXPECTED_F14_ETA_FIB,
            f"{path}.joint_product_report.coupling_efficiency_or_loss_db.eta_fib",
        )
        _require_bool(
            jp_coup.get("numerically_assumed"),
            True,
            f"{path}.joint_product_report.coupling_efficiency_or_loss_db.numerically_assumed",
        )
        _require_bool(
            jp_coup.get("experimentally_measured"),
            False,
            f"{path}.joint_product_report.coupling_efficiency_or_loss_db.experimentally_measured",
        )

    if front_number == 16:
        if entry.get("material_system") != "AZO33":
            _fail(f"{path}.material_system deve ser 'AZO33'.")
        if entry.get("target_gas") != "NO2":
            _fail(f"{path}.target_gas deve ser 'NO2'.")
        if entry.get("chamber_atmosphere") != "N2":
            _fail(f"{path}.chamber_atmosphere deve ser 'N2'.")

    if front_number == 17:
        if entry.get("heterostructure") != "MoTe2/WSe2":
            _fail(f"{path}.heterostructure deve ser 'MoTe2/WSe2'.")
        _require_close(entry.get("peak_to_valley_ratio"), 1.5, f"{path}.peak_to_valley_ratio")

    if front_number == 18 and entry.get("model_name") != "GOGP-net":
        _fail(f"{path}.model_name deve ser 'GOGP-net'.")

    if front_number == 21 and entry.get("theoretical_construct") != "zerons":
        _fail(f"{path}.theoretical_construct deve ser 'zerons'.")

    if front_number == 29:
        citation = _require_dict(entry.get("citation"), f"{path}.citation")
        if citation.get("arxiv_id") != "arXiv:2612.42335v1" or citation.get("year") != 2026:
            _fail(f"{path}.citation deve referenciar 'arXiv:2612.42335v1' (2026).")
        if (
            entry.get("theoretical_construct")
            != "two_step_coherent_qubit_transport_and_commutator_interferometry"
        ):
            _fail(
                f"{path}.theoretical_construct deve registrar transporte coerente de qubit "
                "em 2 passos e interferometria de comutador."
            )

    if front_number == 30:
        citation = _require_dict(entry.get("citation"), f"{path}.citation")
        if citation.get("arxiv_id") != "arXiv:2612.41880v1" or citation.get("year") != 2026:
            _fail(f"{path}.citation deve referenciar 'arXiv:2612.41880v1' (2026).")
        bounds = _require_dict(entry.get("analytical_bounds"), f"{path}.analytical_bounds")
        _require_close(
            bounds.get("max_nats_per_action"),
            0.92986,
            f"{path}.analytical_bounds.max_nats_per_action",
        )
        if bounds.get("current_prior_scaling") != "O(delta)":
            _fail(f"{path}.analytical_bounds.current_prior_scaling deve ser 'O(delta)'.")
        if bounds.get("every_prior_scaling") != "Theta(sqrt(delta))":
            _fail(f"{path}.analytical_bounds.every_prior_scaling deve ser 'Theta(sqrt(delta))'.")

    if front_number == 31:
        citation = _require_dict(entry.get("citation"), f"{path}.citation")
        if citation.get("arxiv_id") != "arXiv:2612.49021v1" or citation.get("year") != 2026:
            _fail(f"{path}.citation deve referenciar 'arXiv:2612.49021v1' (2026).")
        metrics = _require_dict(entry.get("numerical_metrics"), f"{path}.numerical_metrics")
        _require_close(metrics.get("delta_sigma_c"), 0.0, f"{path}.numerical_metrics.delta_sigma_c")
        if metrics.get("approximation") != "WKB":
            _fail(f"{path}.numerical_metrics.approximation deve ser 'WKB'.")
        _require_close(metrics.get("c_g_ab"), 0.9956, f"{path}.numerical_metrics.c_g_ab")
        _require_close(metrics.get("c_s_ab"), 0.0541, f"{path}.numerical_metrics.c_s_ab")
        _require_close(
            metrics.get("conductance_g0"),
            1.81e-6,
            f"{path}.numerical_metrics.conductance_g0",
            tol=1e-12,
        )

    if front_number == 32:
        citation = _require_dict(entry.get("citation"), f"{path}.citation")
        if citation.get("arxiv_id") != "arXiv:2612.48903v1" or citation.get("year") != 2026:
            _fail(f"{path}.citation deve referenciar 'arXiv:2612.48903v1' (2026).")
        if entry.get("simulation_tool") != "KwantGPU":
            _fail(f"{path}.simulation_tool deve ser 'KwantGPU'.")
        if entry.get("api_drop_in_import") != "import kwantgpu as kwant":
            _fail(f"{path}.api_drop_in_import deve ser 'import kwantgpu as kwant'.")
        if entry.get("cpu_parity_reference") != "Kwant 1.5 CPU":
            _fail(f"{path}.cpu_parity_reference deve ser 'Kwant 1.5 CPU'.")
        _require_bool(
            entry.get("cpu_numerical_parity_required"),
            True,
            f"{path}.cpu_numerical_parity_required",
        )

    if front_number == 35:
        citation = _require_dict(entry.get("citation"), f"{path}.citation")
        if citation.get("arxiv_id") != "arXiv:2612.49285v1" or citation.get("year") != 2026:
            _fail(f"{path}.citation deve referenciar 'arXiv:2612.49285v1' (2026).")
        if entry.get("simulation_tool") != "Ansys Lumerical":
            _fail(f"{path}.simulation_tool deve ser 'Ansys Lumerical'.")
        if entry.get("simulation_method") != "FDTD 3D":
            _fail(f"{path}.simulation_method deve ser 'FDTD 3D'.")
        if entry.get("conductivity_model") != "Falkovsky":
            _fail(f"{path}.conductivity_model deve ser 'Falkovsky'.")
        metrics = _require_dict(entry.get("numerical_metrics"), f"{path}.numerical_metrics")
        _require_close(
            metrics.get("falkovsky_delta_nm"),
            1.0,
            f"{path}.numerical_metrics.falkovsky_delta_nm",
        )
        _require_close(
            metrics.get("carrier_mobility_m2_per_vs"),
            1.0,
            f"{path}.numerical_metrics.carrier_mobility_m2_per_vs",
        )
        lspr = _require_dict(
            metrics.get("lspr_scaling_nm_sqrt_ev"),
            f"{path}.numerical_metrics.lspr_scaling_nm_sqrt_ev",
        )
        _require_close(
            lspr.get("value"),
            1099.4,
            f"{path}.numerical_metrics.lspr_scaling_nm_sqrt_ev.value",
        )
        _require_close(
            lspr.get("uncertainty"),
            2.6,
            f"{path}.numerical_metrics.lspr_scaling_nm_sqrt_ev.uncertainty",
        )
        _require_close(metrics.get("re_n_loc"), 148.11, f"{path}.numerical_metrics.re_n_loc")
        _require_close(
            metrics.get("r_squared_enhancement_factor"),
            10000.0,
            f"{path}.numerical_metrics.r_squared_enhancement_factor",
        )
        _require_bool(
            entry.get("demonstrated_ir_modulator"),
            False,
            f"{path}.demonstrated_ir_modulator",
        )

    if front_number == 36:
        citation = _require_dict(entry.get("citation"), f"{path}.citation")
        if (
            citation.get("venue") != "Aggregate"
            or citation.get("year") != 2026
            or citation.get("volume") != 7
            or citation.get("issue") != 11
            or citation.get("article_number") != "e70466"
            or citation.get("doi") != "10.1002/agt2.70466"
        ):
            _fail(
                f"{path}.citation deve referenciar 'Xu et al., Aggregate 2026, 7(11), e70466, "
                "doi:10.1002/agt2.70466'."
            )
        bench = _require_dict(entry.get("bench_metrics"), f"{path}.bench_metrics")
        thr_beta = _require_dict(
            bench.get("thr_beta_single_crystal"), f"{path}.bench_metrics.thr_beta_single_crystal"
        )
        _require_close(
            thr_beta.get("phi_f_pct"),
            49.2,
            f"{path}.bench_metrics.thr_beta_single_crystal.phi_f_pct",
        )
        _require_close(
            thr_beta.get("emission_wavelength_nm"),
            550.0,
            f"{path}.bench_metrics.thr_beta_single_crystal.emission_wavelength_nm",
        )
        tar = _require_dict(
            bench.get("tar_single_crystal"), f"{path}.bench_metrics.tar_single_crystal"
        )
        _require_close(
            tar.get("phi_f_pct"), 14.2, f"{path}.bench_metrics.tar_single_crystal.phi_f_pct"
        )
        _require_close(
            tar.get("emission_wavelength_nm"),
            685.0,
            f"{path}.bench_metrics.tar_single_crystal.emission_wavelength_nm",
        )
        tar_nps = _require_dict(bench.get("tar_nps_water"), f"{path}.bench_metrics.tar_nps_water")
        _require_close(
            tar_nps.get("phi_f_pct"), 3.0, f"{path}.bench_metrics.tar_nps_water.phi_f_pct"
        )
        _require_close(
            tar_nps.get("emission_wavelength_nm"),
            635.0,
            f"{path}.bench_metrics.tar_nps_water.emission_wavelength_nm",
        )
        if tar_nps.get("medium") != "water":
            _fail(f"{path}.bench_metrics.tar_nps_water.medium deve ser 'water'.")
        _require_bool(entry.get("thr_alpha_air_stable"), False, f"{path}.thr_alpha_air_stable")
        sims = entry.get("supporting_simulations")
        if not isinstance(sims, list) or set(sims) != {"TD-DFT", "ONIOM"}:
            _fail(f"{path}.supporting_simulations deve conter exatamente ['TD-DFT', 'ONIOM'].")
        _require_bool(
            entry.get("direct_time_resolved_experiment_measured"),
            False,
            f"{path}.direct_time_resolved_experiment_measured",
        )

    if front_number == 37:
        citation = _require_dict(entry.get("citation"), f"{path}.citation")
        if citation.get("arxiv_id") != "arXiv:2612.49033v1" or citation.get("year") != 2026:
            _fail(f"{path}.citation deve referenciar 'arXiv:2612.49033v1' (2026).")
        if entry.get("theoretical_construct") != "driven_dissipative_classical_mean_field_gpe":
            _fail(
                f"{path}.theoretical_construct deve ser 'driven_dissipative_classical_mean_field_gpe'."
            )
        mf_locks = _require_dict(entry.get("mean_field_locks"), f"{path}.mean_field_locks")
        _require_bool(
            mf_locks.get("classical_mean_field_only"),
            True,
            f"{path}.mean_field_locks.classical_mean_field_only",
        )
        _require_bool(
            mf_locks.get("beyond_mean_field_quantum_dynamics_claimed"),
            False,
            f"{path}.mean_field_locks.beyond_mean_field_quantum_dynamics_claimed",
        )
        _require_bool(
            mf_locks.get("non_gaussian_g2_correlations_claimed"),
            False,
            f"{path}.mean_field_locks.non_gaussian_g2_correlations_claimed",
        )
        _require_bool(
            mf_locks.get("measured_polariton_device_claimed"),
            False,
            f"{path}.mean_field_locks.measured_polariton_device_claimed",
        )


def validate_theory_sim_bench_registry(
    registry: dict[str, Any],
    *,
    repo_root: Path = REPO_ROOT,
) -> None:
    """Valida fail-closed o catálogo fechado das 24 frentes e suas travas de não-promoção."""
    root = _require_dict(registry, "$")
    parent_tiers = _validate_parent_schemas(repo_root)

    if root.get("contract_id") != EXPECTED_CONTRACT_ID:
        _fail(f"contract_id deve ser {EXPECTED_CONTRACT_ID!r}.")
    if root.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        _fail(f"schema_version deve ser {EXPECTED_SCHEMA_VERSION!r}.")
    if root.get("parent_evidence_contract_id") != EXPECTED_PARENT_CONTRACT_ID:
        _fail(f"parent_evidence_contract_id deve ser {EXPECTED_PARENT_CONTRACT_ID!r}.")

    refs = _require_dict(root.get("immutable_contract_refs"), "immutable_contract_refs")
    if refs.get("exp_qnp_evidence_contract_id") != EXPECTED_PARENT_EVIDENCE_REF:
        _fail("immutable_contract_refs.exp_qnp_evidence_contract_id divergente.")
    if refs.get("provenance_contract_id") != EXPECTED_PROVENANCE_REF:
        _fail("immutable_contract_refs.provenance_contract_id divergente.")

    taxonomy = _require_dict(root.get("regime_taxonomy"), "regime_taxonomy")
    if set(taxonomy.keys()) != set(EXPECTED_REGIME_SPECS.keys()):
        _fail(
            "regime_taxonomy deve conter exatamente os 4 regimes fechados "
            f"{sorted(EXPECTED_REGIME_SPECS.keys())}."
        )
    for regime_name, spec in EXPECTED_REGIME_SPECS.items():
        node = _require_dict(taxonomy.get(regime_name), f"regime_taxonomy.{regime_name}")
        if node.get("expected_count") != spec["expected_count"]:
            _fail(
                f"regime_taxonomy.{regime_name}.expected_count deve ser {spec['expected_count']}."
            )
        if node.get("allowed_evidence_tier") != spec["allowed_evidence_tier"]:
            _fail(
                f"regime_taxonomy.{regime_name}.allowed_evidence_tier deve ser "
                f"{spec['allowed_evidence_tier']!r}."
            )
        if node.get("allowed_evidence_tier") not in parent_tiers:
            _fail(
                f"regime_taxonomy.{regime_name}.allowed_evidence_tier diverge do enum fechado "
                "de ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.2."
            )
        if node.get("allowed_homologation_status") != spec["allowed_homologation_status"]:
            _fail(
                f"regime_taxonomy.{regime_name}.allowed_homologation_status deve ser "
                f"{spec['allowed_homologation_status']!r}."
            )
        for flag in (
            "device_fabricated_allowed",
            "compiled_in_reality_ir_allowed",
            "industrial_r2r_validated_allowed",
            "authority_eligible_allowed",
        ):
            _require_bool(node.get(flag), False, f"regime_taxonomy.{regime_name}.{flag}")

    locks = _require_dict(root.get("epistemic_locks"), "epistemic_locks")
    if locks.get("closed_registry_entry_count") != EXPECTED_ENTRY_COUNT:
        _fail(f"epistemic_locks.closed_registry_entry_count deve ser {EXPECTED_ENTRY_COUNT}.")
    _require_bool(
        locks.get("authority_eligible"),
        False,
        "epistemic_locks.authority_eligible",
    )
    _require_bool(
        locks.get("simulation_equals_hardware"),
        False,
        "epistemic_locks.simulation_equals_hardware",
    )
    _require_bool(
        locks.get("implicit_promotion_allowed"),
        False,
        "epistemic_locks.implicit_promotion_allowed",
    )
    _require_bool(
        locks.get("pending_ingest_blocks_promotion"),
        True,
        "epistemic_locks.pending_ingest_blocks_promotion",
    )
    forbidden_tiers = locks.get("forbidden_evidence_tiers")
    if not isinstance(forbidden_tiers, list) or not FORBIDDEN_EVIDENCE_TIERS.issubset(
        set(forbidden_tiers)
    ):
        _fail("epistemic_locks.forbidden_evidence_tiers deve incluir 'FABRICATED_DEVICE_MEASURED'.")
    forbidden_flags = locks.get("forbidden_promotion_flags")
    if not isinstance(forbidden_flags, list) or not set(FORBIDDEN_PROMOTION_FLAGS).issubset(
        set(forbidden_flags)
    ):
        _fail(
            "epistemic_locks.forbidden_promotion_flags deve incluir "
            f"{sorted(FORBIDDEN_PROMOTION_FLAGS)}."
        )

    boundaries = _require_dict(root.get("boundary_non_duplication"), "boundary_non_duplication")
    for boundary_key, expected_loop_id in EXPECTED_BOUNDARY_LOOPS.items():
        b_node = _require_dict(
            boundaries.get(boundary_key),
            f"boundary_non_duplication.{boundary_key}",
        )
        if b_node.get("loop_id") != expected_loop_id:
            _fail(f"boundary_non_duplication.{boundary_key}.loop_id deve ser {expected_loop_id!r}.")
        _require_bool(
            b_node.get("replaces_loop"),
            False,
            f"boundary_non_duplication.{boundary_key}.replaces_loop",
        )
    if boundaries["h03_photovoltaics"].get("boundary_code") != "H03":
        _fail("boundary_non_duplication.h03_photovoltaics.boundary_code deve ser 'H03'.")

    jp_policy = _require_dict(
        root.get("physical_qubit_source_joint_product_policy"),
        "physical_qubit_source_joint_product_policy",
    )
    validate_joint_product_triad(
        jp_policy,
        "physical_qubit_source_joint_product_policy",
        is_policy=True,
    )

    bench_refs = _require_dict(
        root.get("physical_qubit_sources_bench_references"),
        "physical_qubit_sources_bench_references",
    )
    yb171 = _require_dict(
        bench_refs.get("yb171_continuous_optical_tweezer_loading"),
        "physical_qubit_sources_bench_references.yb171_continuous_optical_tweezer_loading",
    )
    yb_path = "physical_qubit_sources_bench_references.yb171_continuous_optical_tweezer_loading"
    if yb171.get("physical_system") != "171Yb":
        _fail(f"{yb_path}.physical_system deve ser '171Yb'.")
    if yb171.get("technique") != "continuous_optical_tweezer_loading":
        _fail(f"{yb_path}.technique deve ser 'continuous_optical_tweezer_loading'.")
    yb_citation = _require_dict(yb171.get("citation"), f"{yb_path}.citation")
    if yb_citation.get("arxiv_id") != EXPECTED_YB171_ARXIV_ID:
        _fail(f"{yb_path}.citation.arxiv_id deve ser {EXPECTED_YB171_ARXIV_ID!r}.")
    if yb171.get("regime") != "LAB_BENCH_CHARACTERIZATION_ONLY":
        _fail(f"{yb_path}.regime deve ser 'LAB_BENCH_CHARACTERIZATION_ONLY'.")
    if yb171.get("evidence_tier") != "TEST_SUBSTRATE_OPTICAL":
        _fail(f"{yb_path}.evidence_tier deve ser 'TEST_SUBSTRATE_OPTICAL'.")
    if yb171.get("protocol_homologation_status") != "BENCH_PRELIMINARY":
        _fail(f"{yb_path}.protocol_homologation_status deve ser 'BENCH_PRELIMINARY'.")
    for flag in FORBIDDEN_PROMOTION_FLAGS:
        _require_bool(yb171.get(flag), False, f"{yb_path}.{flag}")
    _require_bool(yb171.get("promotion_blocked"), True, f"{yb_path}.promotion_blocked")
    _require_bool(
        yb171.get("integrated_deterministic_source"),
        False,
        f"{yb_path}.integrated_deterministic_source",
    )
    _require_bool(
        yb171.get("scalable_integrated_source_claimed"),
        False,
        f"{yb_path}.scalable_integrated_source_claimed",
    )
    yb_jp = _require_dict(yb171.get("joint_product_report"), f"{yb_path}.joint_product_report")
    validate_joint_product_triad(yb_jp, f"{yb_path}.joint_product_report", is_policy=False)
    _require_bool(
        yb_jp["coupling_efficiency_or_loss_db"].get("integrated_photonic_circuit"),
        False,
        f"{yb_path}.joint_product_report.coupling_efficiency_or_loss_db.integrated_photonic_circuit",
    )

    entries = root.get("entries")
    if not isinstance(entries, list):
        _fail("entries deve ser uma lista JSON.")
    if len(entries) != EXPECTED_ENTRY_COUNT:
        _fail(
            f"entries deve conter exatamente {EXPECTED_ENTRY_COUNT} frentes; obtido {len(entries)}."
        )

    seen_fronts: set[int] = set()
    seen_keys: set[str] = set()
    regime_counts: dict[str, int] = {name: 0 for name in EXPECTED_REGIME_SPECS}

    for idx, raw_entry in enumerate(entries):
        entry = _require_dict(raw_entry, f"entries[{idx}]")
        front_number = entry.get("front_number")
        if isinstance(front_number, bool) or not isinstance(front_number, int):
            _fail(f"entries[{idx}].front_number deve ser inteiro.")
        if front_number not in EXPECTED_FRONT_REGIMES:
            _fail(
                f"entries[{idx}].front_number={front_number} não pertence ao conjunto fechado das "
                f"{EXPECTED_ENTRY_COUNT} frentes."
            )
        if front_number in seen_fronts:
            _fail(f"front_number duplicado no catálogo: {front_number}.")
        seen_fronts.add(front_number)

        expected_front_id = f"FRONT-{front_number}"
        if entry.get("front_id") != expected_front_id:
            _fail(f"entries[{idx}].front_id deve ser {expected_front_id!r}.")

        entry_key = _require_non_empty_str(entry.get("entry_key"), f"entries[{idx}].entry_key")
        if entry_key in seen_keys:
            _fail(f"entry_key duplicado no catálogo: {entry_key!r}.")
        seen_keys.add(entry_key)

        _require_non_empty_str(entry.get("title"), f"entries[{idx}].title")
        _require_non_empty_str(entry.get("scope_summary"), f"entries[{idx}].scope_summary")
        _require_non_empty_str(
            entry.get("epistemic_boundary"),
            f"entries[{idx}].epistemic_boundary",
        )

        expected_regime, expected_author = EXPECTED_FRONT_REGIMES[front_number]
        citation = _require_dict(entry.get("citation"), f"entries[{idx}].citation")
        if citation.get("authors") != expected_author:
            _fail(
                f"entries[FRONT-{front_number}].citation.authors deve ser {expected_author!r}; "
                f"obtido {citation.get('authors')!r}."
            )

        regime = entry.get("regime")
        if regime in FORBIDDEN_EVIDENCE_TIERS or regime not in EXPECTED_REGIME_SPECS:
            _fail(f"entries[FRONT-{front_number}].regime inválido ou proibido: {regime!r}.")
        if regime != expected_regime:
            _fail(
                f"entries[FRONT-{front_number}].regime deve ser {expected_regime!r}; "
                f"obtido {regime!r}."
            )
        regime_counts[regime] += 1

        spec = EXPECTED_REGIME_SPECS[regime]
        evidence_tier = entry.get("evidence_tier")
        if evidence_tier in FORBIDDEN_EVIDENCE_TIERS:
            _fail(
                f"entries[FRONT-{front_number}].evidence_tier proibido: {evidence_tier!r} "
                "(promoção para FABRICATED_DEVICE_MEASURED bloqueada)."
            )
        if evidence_tier != spec["allowed_evidence_tier"]:
            _fail(
                f"entries[FRONT-{front_number}].evidence_tier deve ser "
                f"{spec['allowed_evidence_tier']!r}; obtido {evidence_tier!r}."
            )

        homologation = entry.get("protocol_homologation_status")
        if homologation != spec["allowed_homologation_status"]:
            _fail(
                f"entries[FRONT-{front_number}].protocol_homologation_status deve ser "
                f"{spec['allowed_homologation_status']!r}; obtido {homologation!r}."
            )

        for flag in FORBIDDEN_PROMOTION_FLAGS:
            _require_bool(entry.get(flag), False, f"entries[FRONT-{front_number}].{flag}")

        _require_bool(
            entry.get("promotion_blocked"),
            True,
            f"entries[FRONT-{front_number}].promotion_blocked",
        )

        _validate_front_specific_invariants(entry, front_number)

    if seen_fronts != set(EXPECTED_FRONT_REGIMES.keys()):
        missing = sorted(set(EXPECTED_FRONT_REGIMES.keys()) - seen_fronts)
        _fail(f"frentes ausentes no catálogo fechado: {missing}.")

    for regime_name, spec in EXPECTED_REGIME_SPECS.items():
        if regime_counts[regime_name] != spec["expected_count"]:
            _fail(
                f"contagem do regime {regime_name} divergente: esperado "
                f"{spec['expected_count']}, obtido {regime_counts[regime_name]}."
            )


def _find_entry(registry: dict[str, Any], front_number: int) -> dict[str, Any]:
    for entry in registry["entries"]:
        if entry["front_number"] == front_number:
            return entry
    raise AssertionError(f"Frente {front_number} não encontrada no baseline.")


def test_canonical_theory_sim_bench_registry_is_valid() -> None:
    """Garante que o catálogo fechado das 24 frentes publicado em disco passa na validação."""
    registry = _load_registry()
    validate_theory_sim_bench_registry(registry)

    raw_text = REGISTRY_PATH.read_text(encoding="utf-8").lower()
    for forbidden in FORBIDDEN_PT_PT_TERMS:
        if re.search(rf"\b{re.escape(forbidden)}\b", raw_text):
            _fail(f"termo pt-PT proibido encontrado no catálogo: {forbidden!r}.")


def test_registry_is_covered_by_contracts_guard_workflow() -> None:
    """Confirma que o catálogo e esta suíte estão cobertos por contracts-guard.yml."""
    workflow_path = REPO_ROOT / ".github/workflows/contracts-guard.yml"
    workflow_text = workflow_path.read_text(encoding="utf-8")
    assert "docs/contracts/**" in workflow_text
    assert "test_*contract*.py" in workflow_text
    assert Path(__file__).name.startswith("test_")
    assert "contract" in Path(__file__).name


def test_rejects_promotion_of_theory_sim_bench_and_pending_entries() -> None:
    """Teste consumidor obrigatório: rejeita fail-closed promoção em qualquer um dos 4 regimes.

    Mutações adversariais que DEVEM falhar fechado:
    1. Promover qualquer representante dos 4 regimes (Frente 6 simulação, Frente 9 teoria,
       Frente 13 bancada e Frente 11 pendente) para `FABRICATED_DEVICE_MEASURED`
       em `evidence_tier` ou `regime`.
    2. Ativar `compiled_in_reality_ir=True`, `industrial_r2r_validated=True`,
       `authority_eligible=True` ou `device_fabricated=True` em qualquer dos 4 regimes.
    3. Desbloquear `promotion_blocked=False` ou promover a Frente 11 (`arXiv:2612.39872v1`)
       para outro regime / `quantitative_ingest_completed=True` antes do reenvio quantitativo.
    4. Adulterar a fronteira explícita `H03`/`MT50apLf6HA` da Frente 13 (`Speranza`).
    """
    baseline = _load_registry()
    validate_theory_sim_bench_registry(baseline)

    representative_fronts: tuple[tuple[int, str], ...] = (
        (6, "NUMERICAL_SIMULATION_ONLY"),
        (9, "ANALYTICAL_THEORY_ONLY"),
        (13, "LAB_BENCH_CHARACTERIZATION_ONLY"),
        (11, "PENDING_QUANTITATIVE_INGEST"),
        (29, "ANALYTICAL_THEORY_ONLY"),
        (30, "ANALYTICAL_THEORY_ONLY"),
        (31, "NUMERICAL_SIMULATION_ONLY"),
        (32, "NUMERICAL_SIMULATION_ONLY"),
        (35, "NUMERICAL_SIMULATION_ONLY"),
        (36, "LAB_BENCH_CHARACTERIZATION_ONLY"),
        (37, "ANALYTICAL_THEORY_ONLY"),
    )

    for front_number, _regime in representative_fronts:
        # 1a. Promoção de evidence_tier para FABRICATED_DEVICE_MEASURED
        promoted_tier = copy.deepcopy(baseline)
        _find_entry(promoted_tier, front_number)["evidence_tier"] = "FABRICATED_DEVICE_MEASURED"
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_theory_sim_bench_registry(promoted_tier)

        # 1b. Promoção de regime para FABRICATED_DEVICE_MEASURED
        promoted_regime = copy.deepcopy(baseline)
        _find_entry(promoted_regime, front_number)["regime"] = "FABRICATED_DEVICE_MEASURED"
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_theory_sim_bench_registry(promoted_regime)

        # 2. Ativação de cada flag proibida de promoção
        for forbidden_flag in FORBIDDEN_PROMOTION_FLAGS:
            mutated = copy.deepcopy(baseline)
            _find_entry(mutated, front_number)[forbidden_flag] = True
            with pytest.raises(ValueError, match="FAIL_CLOSED"):
                validate_theory_sim_bench_registry(mutated)

        # 3a. Remoção da trava promotion_blocked
        unblocked = copy.deepcopy(baseline)
        _find_entry(unblocked, front_number)["promotion_blocked"] = False
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_theory_sim_bench_registry(unblocked)

    # 3b. Frente 11 (PENDING_QUANTITATIVE_INGEST): tentar marcar ingestão concluída ou promover regime
    pending_ingested = copy.deepcopy(baseline)
    _find_entry(pending_ingested, 11)["quantitative_ingest_completed"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(pending_ingested)

    pending_promoted = copy.deepcopy(baseline)
    f11 = _find_entry(pending_promoted, 11)
    f11["regime"] = "LAB_BENCH_CHARACTERIZATION_ONLY"
    f11["evidence_tier"] = "TEST_SUBSTRATE_OPTICAL"
    f11["protocol_homologation_status"] = "BENCH_PRELIMINARY"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(pending_promoted)

    # 4. Frente 13 (Speranza LoT-HPC DSSC 14,8%): adulteração da fronteira H03/MT50apLf6HA
    h03_tampered_loop = copy.deepcopy(baseline)
    _find_entry(h03_tampered_loop, 13)["cross_loop_boundary"]["loop_id"] = "tampered-loop"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(h03_tampered_loop)

    h03_replaces_true = copy.deepcopy(baseline)
    _find_entry(h03_replaces_true, 13)["cross_loop_boundary"]["replaces_external_loop"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(h03_replaces_true)

    # 5. Bloqueio de promoção de homologação fora do permitido pelo regime
    for promoted_status in ("BENCH_PRELIMINARY", "INDEPENDENTLY_REPRODUCED", "HOMOLOGATED"):
        mutated = copy.deepcopy(baseline)
        _find_entry(mutated, 6)["protocol_homologation_status"] = promoted_status
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_theory_sim_bench_registry(mutated)

    # 6. Bloqueio de enfraquecimento de travas epistêmicas na raiz
    for root_flag, tampered_value in (
        ("authority_eligible", True),
        ("simulation_equals_hardware", True),
        ("implicit_promotion_allowed", True),
        ("pending_ingest_blocks_promotion", False),
    ):
        mutated = copy.deepcopy(baseline)
        mutated["epistemic_locks"][root_flag] = tampered_value
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_theory_sim_bench_registry(mutated)

    # 7. Frentes 29–32 (Rodada 5): adulteração de invariantes específicos deve falhar fechado
    f30_tampered = copy.deepcopy(baseline)
    _find_entry(f30_tampered, 30)["analytical_bounds"]["max_nats_per_action"] = 1.5
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(f30_tampered)

    f31_tampered = copy.deepcopy(baseline)
    _find_entry(f31_tampered, 31)["numerical_metrics"]["c_g_ab"] = 0.5
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(f31_tampered)

    f32_no_parity = copy.deepcopy(baseline)
    _find_entry(f32_no_parity, 32)["cpu_numerical_parity_required"] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(f32_no_parity)

    f32_wrong_import = copy.deepcopy(baseline)
    _find_entry(f32_wrong_import, 32)["api_drop_in_import"] = "import kwant"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(f32_wrong_import)

    # 8. Frentes 35–37 (Rodada 6): bloquear promoção a modulador IR, dispositivo ou além de campo médio
    f35_ir_modulator = copy.deepcopy(baseline)
    _find_entry(f35_ir_modulator, 35)["demonstrated_ir_modulator"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(f35_ir_modulator)

    f35_re_n_loc_drift = copy.deepcopy(baseline)
    _find_entry(f35_re_n_loc_drift, 35)["numerical_metrics"]["re_n_loc"] = 1.5
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(f35_re_n_loc_drift)

    f36_air_stable = copy.deepcopy(baseline)
    _find_entry(f36_air_stable, 36)["thr_alpha_air_stable"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(f36_air_stable)

    f36_time_resolved = copy.deepcopy(baseline)
    _find_entry(f36_time_resolved, 36)["direct_time_resolved_experiment_measured"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(f36_time_resolved)

    f36_doi_drift = copy.deepcopy(baseline)
    _find_entry(f36_doi_drift, 36)["citation"]["doi"] = "10.0000/invalid"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(f36_doi_drift)

    for mf_field, tampered_val in (
        ("classical_mean_field_only", False),
        ("beyond_mean_field_quantum_dynamics_claimed", True),
        ("non_gaussian_g2_correlations_claimed", True),
        ("measured_polariton_device_claimed", True),
    ):
        f37_tampered = copy.deepcopy(baseline)
        _find_entry(f37_tampered, 37)["mean_field_locks"][mf_field] = tampered_val
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_theory_sim_bench_registry(f37_tampered)


def test_fails_closed_on_missing_file_or_entry_count_drift(tmp_path: Path) -> None:
    """Ausência do catálogo ou remoção/duplicação de frente deve falhar imediatamente."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: catálogo ausente"):
        _load_registry(tmp_path)

    baseline = _load_registry()

    missing_entry = copy.deepcopy(baseline)
    missing_entry["entries"].pop()
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(missing_entry)

    duplicated_entry = copy.deepcopy(baseline)
    duplicated_entry["entries"][-1] = copy.deepcopy(duplicated_entry["entries"][0])
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(duplicated_entry)


def test_rejects_missing_joint_product_axis_or_single_axis_optimization() -> None:
    """Teste consumidor obrigatório (Produto Conjunto + FRONT-14 + 171Yb):
    rejeita fail-closed sob `python3 -O`:
    (a) omissão de qualquer um dos 3 eixos na política global, na Frente 14 (`Morrison`,
        `arXiv:2612.39961v1`) ou na referência de bancada `171Yb` (`arXiv:2612.40601v1`);
    (b) `single_axis_optimization_prohibited = False`;
    (c) promoção de FDTD (`FRONT-14`, `eta_fib = 0.97` assumido numericamente) ou da referência
        `171Yb` a fonte determinística escalável integrada.
    """
    baseline = _load_registry()
    validate_theory_sim_bench_registry(baseline)

    # (a) Omissão de cada um dos 3 eixos na política global, FRONT-14 e 171Yb
    for omitted_axis in REQUIRED_JOINT_PRODUCT_AXES:
        policy_missing = copy.deepcopy(baseline)
        policy_missing["physical_qubit_source_joint_product_policy"]["required_axes"] = [
            ax for ax in REQUIRED_JOINT_PRODUCT_AXES if ax != omitted_axis
        ]
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_theory_sim_bench_registry(policy_missing)

        f14_missing = copy.deepcopy(baseline)
        del _find_entry(f14_missing, 14)["joint_product_report"][omitted_axis]
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_theory_sim_bench_registry(f14_missing)

        yb_missing = copy.deepcopy(baseline)
        del yb_missing["physical_qubit_sources_bench_references"][
            "yb171_continuous_optical_tweezer_loading"
        ]["joint_product_report"][omitted_axis]
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_theory_sim_bench_registry(yb_missing)

    # (b) single_axis_optimization_prohibited = False
    policy_single = copy.deepcopy(baseline)
    policy_single["physical_qubit_source_joint_product_policy"][
        "single_axis_optimization_prohibited"
    ] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(policy_single)

    f14_single = copy.deepcopy(baseline)
    _find_entry(f14_single, 14)["joint_product_report"]["single_axis_optimization_prohibited"] = (
        False
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(f14_single)

    yb_single = copy.deepcopy(baseline)
    yb_single["physical_qubit_sources_bench_references"][
        "yb171_continuous_optical_tweezer_loading"
    ]["joint_product_report"]["single_axis_optimization_prohibited"] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(yb_single)

    # (c) Promoção de FDTD (FRONT-14) ou bancada 171Yb a fonte determinística escalável integrada
    f14_promo_lock = copy.deepcopy(baseline)
    _find_entry(f14_promo_lock, 14)["joint_product_report"][
        "fdtd_or_cryogenic_micro_pl_is_not_scalable_integrated_source"
    ] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(f14_promo_lock)

    f14_eta_measured = copy.deepcopy(baseline)
    _find_entry(f14_eta_measured, 14)["joint_product_report"]["coupling_efficiency_or_loss_db"][
        "numerically_assumed"
    ] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(f14_eta_measured)

    f14_scalable = copy.deepcopy(baseline)
    _find_entry(f14_scalable, 14)["joint_product_report"]["scalable_integrated_source_claimed"] = (
        True
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(f14_scalable)

    yb_integrated = copy.deepcopy(baseline)
    yb_integrated["physical_qubit_sources_bench_references"][
        "yb171_continuous_optical_tweezer_loading"
    ]["integrated_deterministic_source"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(yb_integrated)

    yb_unblocked = copy.deepcopy(baseline)
    yb_unblocked["physical_qubit_sources_bench_references"][
        "yb171_continuous_optical_tweezer_loading"
    ]["promotion_blocked"] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_theory_sim_bench_registry(yb_unblocked)
