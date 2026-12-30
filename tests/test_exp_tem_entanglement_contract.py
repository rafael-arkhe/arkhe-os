"""Suíte consumidora fail-closed para ARKHE-EXP-TEM-ENTANGLEMENT-CONTRACT-v0.1.

Valida o contrato normativo da Frente 1 (Henke et al., Nature Physics 2026,
doi:10.1038/s41567-026-03508-9) em Python puro (zero dependências externas):
- referência a ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1 (`FABRICATED_DEVICE_MEASURED`);
- aparato JEOL JEM-F200 (80 keV, grade |L>, |R>, fibra 780HP, janela 5 ns);
- separação obrigatória entre `bell_fidelity_raw` e `bell_fidelity_coherence_corrected`;
- invariantes da matriz densidade 4x4 reconstruída por MCMC (hermiticidade,
  Tr(rho) = 1, semidefinida positiva) e critério Peres–Horodecki
  (lambda_min(rho^{T_B}) < 0 com |lambda_min| / sigma > 5);
- bloqueio de promoção de extensões prospectivas (`free_electron_qudits`,
  `entanglement_swapping`, `quantum_cryo_em`) com `measured: false`;
- fronteira de não-duplicação frente a `quantum-execution-envelope.schema.json`
  (`iY9itmBSEs0`).
"""

from __future__ import annotations

import copy
import json
import math
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-EXP-TEM-ENTANGLEMENT-CONTRACT-v0.1.json")

EXPECTED_CONTRACT_ID = "ARKHE-EXP-TEM-ENTANGLEMENT-CONTRACT-v0.1"
EXPECTED_EVIDENCE_CONTRACT_ID = "ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1"
EXPECTED_EVIDENCE_TIER = "FABRICATED_DEVICE_MEASURED"
EXPECTED_DOI = "10.1038/s41567-026-03508-9"
EXPECTED_PROSPECTIVE_KEYS: tuple[str, ...] = (
    "free_electron_qudits",
    "entanglement_swapping",
    "quantum_cryo_em",
)
EXPECTED_EXTERNAL_SCHEMA = "quantum-execution-envelope.schema.json"
EXPECTED_EXTERNAL_LOOP_ID = "iY9itmBSEs0"
MIN_PPT_SIGMA = 5.0


def _is_finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _parse_density_matrix_4x4(block: dict[str, Any]) -> list[list[complex]]:
    """Converte blocos `real` e `imag` 4x4 em matriz complexa fail-closed."""
    real_part = block.get("real")
    imag_part = block.get("imag")
    if not isinstance(real_part, list) or not isinstance(imag_part, list):
        raise ValueError("FAIL_CLOSED: matriz densidade deve declarar listas 'real' e 'imag'")
    if len(real_part) != 4 or len(imag_part) != 4:
        raise ValueError("FAIL_CLOSED: matriz densidade deve ter dimensão exatamente 4x4")

    matrix: list[list[complex]] = []
    for row_idx in range(4):
        r_row = real_part[row_idx]
        i_row = imag_part[row_idx]
        if (
            not isinstance(r_row, list)
            or not isinstance(i_row, list)
            or len(r_row) != 4
            or len(i_row) != 4
        ):
            raise ValueError(
                f"FAIL_CLOSED: linha {row_idx} da matriz densidade deve ter exatamente 4 colunas"
            )
        row: list[complex] = []
        for col_idx in range(4):
            re_val = r_row[col_idx]
            im_val = i_row[col_idx]
            if not _is_finite_number(re_val) or not _is_finite_number(im_val):
                raise ValueError(f"FAIL_CLOSED: entrada ({row_idx}, {col_idx}) não é número finito")
            row.append(complex(float(re_val), float(im_val)))
        matrix.append(row)
    return matrix


def _check_hermitian(rho: list[list[complex]], tol: float) -> None:
    """Verifica hermiticidade estrita (rho == rho^dagger)."""
    for i in range(4):
        if abs(rho[i][i].imag) > tol:
            raise ValueError(f"FAIL_CLOSED: matriz densidade não-Hermitiana na diagonal ({i}, {i})")
        for j in range(i + 1, 4):
            diff = abs(rho[i][j] - rho[j][i].conjugate())
            if diff > tol:
                raise ValueError(
                    f"FAIL_CLOSED: matriz densidade não-Hermitiana em ({i}, {j}) vs ({j}, {i}): "
                    f"desvio {diff:.3e} > {tol:.3e}"
                )


def _trace_4x4(rho: list[list[complex]]) -> complex:
    return sum((rho[i][i] for i in range(4)), 0j)


def _partial_transpose_b(rho: list[list[complex]]) -> list[list[complex]]:
    """Calcula a transposta parcial rho^{T_B} no espaço bipartido 2x2."""
    out: list[list[complex]] = [[0j for _ in range(4)] for _ in range(4)]
    for i in range(2):
        for j in range(2):
            for k in range(2):
                for m in range(2):
                    out[2 * i + j][2 * k + m] = rho[2 * i + m][2 * k + j]
    return out


def _symmetric_jacobi_eigenvalues(
    matrix: list[list[float]],
    max_sweeps: int = 80,
    tol: float = 1e-13,
) -> list[float]:
    """Calcula todos os autovalores de uma matriz real simétrica via Jacobi cíclico."""
    n = len(matrix)
    a = [row[:] for row in matrix]
    for _ in range(max_sweeps):
        max_off_diag = 0.0
        for p in range(n):
            for q in range(p + 1, n):
                apq = a[p][q]
                abs_apq = abs(apq)
                if abs_apq > max_off_diag:
                    max_off_diag = abs_apq
                if abs_apq <= tol:
                    continue
                app = a[p][p]
                aqq = a[q][q]
                tau = (aqq - app) / (2.0 * apq)
                if tau >= 0.0:
                    t = 1.0 / (tau + math.sqrt(1.0 + tau * tau))
                else:
                    t = -1.0 / (-tau + math.sqrt(1.0 + tau * tau))
                c = 1.0 / math.sqrt(1.0 + t * t)
                s = t * c

                a[p][p] = app - t * apq
                a[q][q] = aqq + t * apq
                a[p][q] = 0.0
                a[q][p] = 0.0

                for r in range(n):
                    if r == p or r == q:
                        continue
                    arp = a[r][p]
                    arq = a[r][q]
                    new_rp = c * arp - s * arq
                    new_rq = s * arp + c * arq
                    a[r][p] = new_rp
                    a[p][r] = new_rp
                    a[r][q] = new_rq
                    a[q][r] = new_rq
        if max_off_diag <= tol:
            break
    return sorted(a[i][i] for i in range(n))


def _hermitian_eigenvalues_4x4(rho: list[list[complex]]) -> list[float]:
    """Calcula os 4 autovalores reais de uma matriz Hermitiana 4x4 via bloco real 8x8."""
    # Para H = A + iB Hermitiana, M = [[A, -B], [B, A]] é real simétrica 8x8
    # e contém cada autovalor de H com multiplicidade exata 2.
    m: list[list[float]] = [[0.0 for _ in range(8)] for _ in range(8)]
    for i in range(4):
        for j in range(4):
            re_ij = rho[i][j].real
            im_ij = rho[i][j].imag
            m[i][j] = re_ij
            m[i + 4][j + 4] = re_ij
            m[i][j + 4] = -im_ij
            m[i + 4][j] = im_ij

    eigs8 = _symmetric_jacobi_eigenvalues(m)
    return [(eigs8[2 * k] + eigs8[2 * k + 1]) * 0.5 for k in range(4)]


def _bell_phi_plus_fidelity(rho: list[list[complex]]) -> float:
    """Calcula F = <Phi+| rho |Phi+> com |Phi+> = (|00> + |11>) / sqrt(2)."""
    return 0.5 * (rho[0][0] + rho[3][3] + rho[0][3] + rho[3][0]).real


def validate_exp_tem_entanglement_contract(contract: dict[str, Any]) -> None:
    """Valida todos os invariantes epistêmicos e matemáticos do contrato em modo fail-closed."""
    if not isinstance(contract, dict):
        raise ValueError("FAIL_CLOSED: contrato deve ser um objeto JSON")

    if contract.get("contract_id") != EXPECTED_CONTRACT_ID:
        raise ValueError(
            f"FAIL_CLOSED: contract_id inválido: esperado {EXPECTED_CONTRACT_ID!r}, "
            f"obtido {contract.get('contract_id')!r}"
        )

    source = contract.get("primary_source")
    if not isinstance(source, dict) or source.get("doi") != EXPECTED_DOI:
        raise ValueError(f"FAIL_CLOSED: primary_source.doi deve ser {EXPECTED_DOI!r}")
    if "Henke" not in str(source.get("citation", "")):
        raise ValueError(
            "FAIL_CLOSED: primary_source.citation deve referenciar Henke et al., Nature Physics 2026"
        )

    evidence = contract.get("evidence_reference")
    if not isinstance(evidence, dict):
        raise ValueError("FAIL_CLOSED: bloco evidence_reference ausente")
    if evidence.get("contract_id") != EXPECTED_EVIDENCE_CONTRACT_ID:
        raise ValueError(
            f"FAIL_CLOSED: evidence_reference.contract_id deve referenciar "
            f"{EXPECTED_EVIDENCE_CONTRACT_ID!r}"
        )
    if evidence.get("evidence_tier") != EXPECTED_EVIDENCE_TIER:
        raise ValueError(
            f"FAIL_CLOSED: evidence_reference.evidence_tier deve ser {EXPECTED_EVIDENCE_TIER!r}"
        )

    setup = contract.get("experimental_setup")
    if not isinstance(setup, dict):
        raise ValueError("FAIL_CLOSED: bloco experimental_setup ausente")
    if setup.get("microscope_model") != "JEOL JEM-F200":
        raise ValueError("FAIL_CLOSED: microscope_model deve ser 'JEOL JEM-F200'")
    if setup.get("electron_beam_energy_kev") != 80:
        raise ValueError("FAIL_CLOSED: electron_beam_energy_kev deve ser 80")
    if setup.get("electron_path_basis") != ["|L>", "|R>"]:
        raise ValueError("FAIL_CLOSED: electron_path_basis deve ser ['|L>', '|R>']")
    if setup.get("optical_collection_fiber") != "780HP":
        raise ValueError("FAIL_CLOSED: optical_collection_fiber deve ser '780HP'")
    if not _is_finite_number(setup.get("coincidence_window_ns")) or not math.isclose(
        float(setup["coincidence_window_ns"]), 5.0, rel_tol=0.0, abs_tol=1e-9
    ):
        raise ValueError("FAIL_CLOSED: coincidence_window_ns deve ser 5.0 ns")

    observables = contract.get("measured_observables")
    if not isinstance(observables, dict):
        raise ValueError("FAIL_CLOSED: bloco measured_observables ausente")
    if observables.get("separate_fidelity_reporting_required") is not True:
        raise ValueError(
            "FAIL_CLOSED: distinção explícita entre fidelidade bruta e corrigida por coerência "
            "é obrigatória (separate_fidelity_reporting_required deve ser true)"
        )

    raw_fid = observables.get("bell_fidelity_raw")
    corr_fid = observables.get("bell_fidelity_coherence_corrected")
    if not isinstance(raw_fid, dict) or not isinstance(corr_fid, dict):
        raise ValueError(
            "FAIL_CLOSED: bell_fidelity_raw e bell_fidelity_coherence_corrected devem ambos "
            "estar presentes e separados"
        )
    if raw_fid.get("coherence_corrected") is not False:
        raise ValueError("FAIL_CLOSED: bell_fidelity_raw deve declarar coherence_corrected=false")
    if corr_fid.get("coherence_corrected") is not True:
        raise ValueError(
            "FAIL_CLOSED: bell_fidelity_coherence_corrected deve declarar coherence_corrected=true"
        )
    for field_name, metric in (
        ("bell_fidelity_raw", raw_fid),
        ("bell_fidelity_coherence_corrected", corr_fid),
    ):
        if not _is_finite_number(metric.get("value")) or not _is_finite_number(
            metric.get("uncertainty")
        ):
            raise ValueError(f"FAIL_CLOSED: {field_name} requer value e uncertainty finitos")
        if float(metric["uncertainty"]) <= 0.0:
            raise ValueError(
                f"FAIL_CLOSED: {field_name}.uncertainty deve ser estritamente positiva"
            )

    raw_val = float(raw_fid["value"])
    corr_val = float(corr_fid["value"])
    if math.isclose(raw_val, corr_val, rel_tol=0.0, abs_tol=1e-9):
        raise ValueError(
            "FAIL_CLOSED: bell_fidelity_raw e bell_fidelity_coherence_corrected não podem "
            "colapsar no mesmo valor"
        )
    if raw_val >= corr_val:
        raise ValueError(
            "FAIL_CLOSED: bell_fidelity_coherence_corrected deve permanecer estritamente distinta "
            "e superior à fidelidade bruta sem mascará-la"
        )

    ppt = observables.get("ppt_lambda_min")
    if not isinstance(ppt, dict):
        raise ValueError("FAIL_CLOSED: bloco measured_observables.ppt_lambda_min ausente")
    if not _is_finite_number(ppt.get("value")) or not _is_finite_number(ppt.get("uncertainty")):
        raise ValueError("FAIL_CLOSED: ppt_lambda_min requer value e uncertainty finitos")
    ppt_val = float(ppt["value"])
    ppt_sigma = float(ppt["uncertainty"])
    if ppt_sigma <= 0.0:
        raise ValueError("FAIL_CLOSED: ppt_lambda_min.uncertainty deve ser estritamente positiva")
    if ppt.get("entanglement_certified") is not True:
        raise ValueError("FAIL_CLOSED: ppt_lambda_min.entanglement_certified deve ser true")
    if ppt_val >= 0.0:
        raise ValueError(
            f"FAIL_CLOSED: critério Peres–Horodecki violado: lambda_min={ppt_val} >= 0 "
            "não pode ser declarado como emaranhado"
        )
    sigma_ratio = abs(ppt_val) / ppt_sigma
    if sigma_ratio <= MIN_PPT_SIGMA:
        raise ValueError(
            f"FAIL_CLOSED: significância PPT insuficiente: |lambda_min|/sigma = {sigma_ratio:.3f} "
            f"<= {MIN_PPT_SIGMA}"
        )

    concurrence = observables.get("concurrence")
    if (
        not isinstance(concurrence, dict)
        or not _is_finite_number(concurrence.get("value"))
        or not _is_finite_number(concurrence.get("uncertainty"))
        or float(concurrence["value"]) <= 0.0
        or float(concurrence["uncertainty"]) <= 0.0
    ):
        raise ValueError("FAIL_CLOSED: concurrence requer value > 0 e uncertainty > 0")

    dm_block = contract.get("density_matrix_mcmc")
    if not isinstance(dm_block, dict):
        raise ValueError("FAIL_CLOSED: bloco density_matrix_mcmc ausente")
    if dm_block.get("dimension") != 4:
        raise ValueError("FAIL_CLOSED: density_matrix_mcmc.dimension deve ser 4")
    invariants = dm_block.get("invariants", {})
    herm_tol = float(invariants.get("hermitian_tolerance", 1e-9))
    trace_tol = float(invariants.get("trace_tolerance", 1e-6))
    psd_tol = float(invariants.get("psd_min_eigenvalue_tolerance", 1e-9))

    rho = _parse_density_matrix_4x4(dm_block)
    _check_hermitian(rho, herm_tol)

    tr = _trace_4x4(rho)
    if abs(tr.real - 1.0) > trace_tol or abs(tr.imag) > trace_tol:
        raise ValueError(
            f"FAIL_CLOSED: traço da matriz densidade inválido: Tr(rho) = {tr!r} (esperado 1.0)"
        )

    rho_eigs = _hermitian_eigenvalues_4x4(rho)
    if rho_eigs[0] < -psd_tol:
        raise ValueError(
            f"FAIL_CLOSED: matriz densidade não é semidefinida positiva: "
            f"lambda_min(rho) = {rho_eigs[0]:.6e}"
        )

    rho_tb = _partial_transpose_b(rho)
    _check_hermitian(rho_tb, herm_tol)
    ppt_eigs = _hermitian_eigenvalues_4x4(rho_tb)
    computed_ppt_min = ppt_eigs[0]
    if computed_ppt_min >= 0.0:
        raise ValueError(
            f"FAIL_CLOSED: matriz densidade reconstruída não viola critério PPT: "
            f"lambda_min(rho^T_B) = {computed_ppt_min:.6f} >= 0"
        )
    if abs(computed_ppt_min) / ppt_sigma <= MIN_PPT_SIGMA:
        raise ValueError(
            f"FAIL_CLOSED: matriz densidade reconstruída tem significância PPT insuficiente: "
            f"|lambda_min|/sigma = {abs(computed_ppt_min) / ppt_sigma:.3f} <= {MIN_PPT_SIGMA}"
        )
    if abs(computed_ppt_min - ppt_val) > ppt_sigma:
        raise ValueError(
            f"FAIL_CLOSED: divergência entre lambda_min(rho^T_B)={computed_ppt_min:.6f} e "
            f"ppt_lambda_min.value={ppt_val:.6f} acima de 1 sigma ({ppt_sigma})"
        )

    computed_bell_raw = _bell_phi_plus_fidelity(rho)
    if abs(computed_bell_raw - raw_val) > float(raw_fid["uncertainty"]):
        raise ValueError(
            f"FAIL_CLOSED: fidelidade de Bell da matriz densidade ({computed_bell_raw:.6f}) "
            f"diverge de bell_fidelity_raw ({raw_val:.6f})"
        )

    prospective = contract.get("prospective_extensions")
    if not isinstance(prospective, dict):
        raise ValueError("FAIL_CLOSED: bloco prospective_extensions ausente")
    if prospective.get("promotion_forbidden_without_measured_evidence") is not True:
        raise ValueError(
            "FAIL_CLOSED: prospective_extensions.promotion_forbidden_without_measured_evidence "
            "deve ser true"
        )
    items = prospective.get("items")
    if not isinstance(items, dict):
        raise ValueError("FAIL_CLOSED: prospective_extensions.items deve ser um objeto")
    for req_key in EXPECTED_PROSPECTIVE_KEYS:
        if req_key not in items:
            raise ValueError(f"FAIL_CLOSED: extensão prospectiva obrigatória ausente: {req_key!r}")
    for ext_name, ext_meta in items.items():
        if not isinstance(ext_meta, dict):
            raise ValueError(f"FAIL_CLOSED: extensão prospectiva inválida: {ext_name!r}")
        if ext_meta.get("status") != "PROSPECTIVE_EXTENSION":
            raise ValueError(
                f"FAIL_CLOSED: extensão prospectiva {ext_name!r} promovida indevidamente "
                f"(status={ext_meta.get('status')!r}, esperado 'PROSPECTIVE_EXTENSION')"
            )
        if ext_meta.get("measured") is not False:
            raise ValueError(
                f"FAIL_CLOSED: extensão prospectiva {ext_name!r} não pode ser marcada como "
                f"measured={ext_meta.get('measured')!r}"
            )

    boundary = contract.get("non_duplication_boundary")
    if not isinstance(boundary, dict):
        raise ValueError("FAIL_CLOSED: bloco non_duplication_boundary ausente")
    if boundary.get("external_schema_id") != EXPECTED_EXTERNAL_SCHEMA:
        raise ValueError(
            f"FAIL_CLOSED: non_duplication_boundary.external_schema_id deve ser "
            f"{EXPECTED_EXTERNAL_SCHEMA!r}"
        )
    if boundary.get("external_loop_id") != EXPECTED_EXTERNAL_LOOP_ID:
        raise ValueError(
            f"FAIL_CLOSED: non_duplication_boundary.external_loop_id deve ser "
            f"{EXPECTED_EXTERNAL_LOOP_ID!r}"
        )
    if boundary.get("duplicates_external_schema") is not False:
        raise ValueError(
            "FAIL_CLOSED: non_duplication_boundary.duplicates_external_schema deve ser false"
        )
    external_scope = set(boundary.get("external_scope", []))
    for expected_tool in ("Qiskit", "OpenQASM 3", "QIR"):
        if expected_tool not in external_scope:
            raise ValueError(
                f"FAIL_CLOSED: non_duplication_boundary.external_scope deve listar {expected_tool!r}"
            )


def load_and_validate_contract(repo_root: Path) -> dict[str, Any]:
    """Carrega e valida o contrato em disco em modo fail-closed."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato ausente: {CONTRACT_REL_PATH.as_posix()}")
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    validate_exp_tem_entanglement_contract(contract)
    return contract


def test_exp_tem_entanglement_contract_valid_on_disk() -> None:
    """Valida o contrato canônico publicado em docs/contracts/ e seus números medidos."""
    contract = load_and_validate_contract(REPO_ROOT)

    obs = contract["measured_observables"]
    assert obs["bell_fidelity_raw"]["value"] == pytest.approx(0.543, abs=1e-9)
    assert obs["bell_fidelity_raw"]["uncertainty"] == pytest.approx(0.008, abs=1e-9)
    assert obs["bell_fidelity_coherence_corrected"]["value"] == pytest.approx(0.61, abs=1e-9)
    assert obs["bell_fidelity_coherence_corrected"]["uncertainty"] == pytest.approx(0.01, abs=1e-9)
    assert obs["ppt_lambda_min"]["value"] == pytest.approx(-0.059, abs=1e-9)
    assert obs["ppt_lambda_min"]["uncertainty"] == pytest.approx(0.008, abs=1e-9)
    assert abs(obs["ppt_lambda_min"]["value"]) / obs["ppt_lambda_min"]["uncertainty"] > 7.0
    assert obs["concurrence"]["value"] == pytest.approx(0.14, abs=1e-9)
    assert obs["concurrence"]["uncertainty"] == pytest.approx(0.02, abs=1e-9)


def test_fails_closed_when_contract_missing(tmp_path: Path) -> None:
    """Remoção do contrato JSON deve falhar fechado imediatamente."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: contrato ausente"):
        load_and_validate_contract(tmp_path)


def test_rejects_ppt_non_negative_and_prospective_promotion() -> None:
    """Teste consumidor principal fail-closed: rejeita PPT >= 0 e promoção prospectiva."""
    base_contract = load_and_validate_contract(REPO_ROOT)

    # 1. Rejeita lambda_min >= 0 declarado como emaranhado nos observáveis.
    for non_negative_val in (0.0, 0.015):
        mutated = copy.deepcopy(base_contract)
        mutated["measured_observables"]["ppt_lambda_min"]["value"] = non_negative_val
        mutated["measured_observables"]["ppt_lambda_min"]["entanglement_certified"] = True
        with pytest.raises(ValueError, match="critério Peres–Horodecki violado"):
            validate_exp_tem_entanglement_contract(mutated)

    # 2. Rejeita matriz densidade separável (I/4, lambda_min(rho^{T_B}) = +0.25 >= 0).
    separable = copy.deepcopy(base_contract)
    separable["density_matrix_mcmc"]["real"] = [
        [0.25, 0.0, 0.0, 0.0],
        [0.0, 0.25, 0.0, 0.0],
        [0.0, 0.0, 0.25, 0.0],
        [0.0, 0.0, 0.0, 0.25],
    ]
    separable["density_matrix_mcmc"]["imag"] = [[0.0] * 4 for _ in range(4)]
    with pytest.raises(ValueError, match="não viola critério PPT"):
        validate_exp_tem_entanglement_contract(separable)

    # 3. Rejeita qualquer extensão prospectiva marcada como measured=true ou promovida.
    for ext_name in EXPECTED_PROSPECTIVE_KEYS:
        measured_true = copy.deepcopy(base_contract)
        measured_true["prospective_extensions"]["items"][ext_name]["measured"] = True
        with pytest.raises(ValueError, match="não pode ser marcada como measured=True"):
            validate_exp_tem_entanglement_contract(measured_true)

        promoted_status = copy.deepcopy(base_contract)
        promoted_status["prospective_extensions"]["items"][ext_name]["status"] = (
            EXPECTED_EVIDENCE_TIER
        )
        with pytest.raises(ValueError, match="promovida indevidamente"):
            validate_exp_tem_entanglement_contract(promoted_status)


def test_rejects_missing_or_collapsed_fidelity_distinction() -> None:
    """Rejeita ausência ou colapso da distinção entre fidelidade bruta e corrigida."""
    base_contract = load_and_validate_contract(REPO_ROOT)

    missing_raw = copy.deepcopy(base_contract)
    del missing_raw["measured_observables"]["bell_fidelity_raw"]
    with pytest.raises(ValueError, match="devem ambos estar presentes e separados"):
        validate_exp_tem_entanglement_contract(missing_raw)

    missing_corrected = copy.deepcopy(base_contract)
    del missing_corrected["measured_observables"]["bell_fidelity_coherence_corrected"]
    with pytest.raises(ValueError, match="devem ambos estar presentes e separados"):
        validate_exp_tem_entanglement_contract(missing_corrected)

    collapsed = copy.deepcopy(base_contract)
    collapsed["measured_observables"]["bell_fidelity_raw"]["value"] = 0.61
    with pytest.raises(ValueError, match="não podem colapsar no mesmo valor"):
        validate_exp_tem_entanglement_contract(collapsed)

    flag_disabled = copy.deepcopy(base_contract)
    flag_disabled["measured_observables"]["separate_fidelity_reporting_required"] = False
    with pytest.raises(ValueError, match="separate_fidelity_reporting_required deve ser true"):
        validate_exp_tem_entanglement_contract(flag_disabled)


def test_rejects_insufficient_ppt_sigma_significance() -> None:
    """Rejeita lambda_min < 0 quando |lambda_min|/sigma <= 5."""
    base_contract = load_and_validate_contract(REPO_ROOT)
    weak_ppt = copy.deepcopy(base_contract)
    weak_ppt["measured_observables"]["ppt_lambda_min"]["value"] = -0.04
    weak_ppt["measured_observables"]["ppt_lambda_min"]["uncertainty"] = 0.01  # 4 sigma <= 5
    with pytest.raises(ValueError, match="significância PPT insuficiente"):
        validate_exp_tem_entanglement_contract(weak_ppt)


def test_rejects_invalid_density_matrix_invariants() -> None:
    """Rejeita matriz densidade não-Hermitiana, com Tr(rho) != 1 ou não semidefinida positiva."""
    base_contract = load_and_validate_contract(REPO_ROOT)

    # Não-Hermitiana
    non_hermitian = copy.deepcopy(base_contract)
    non_hermitian["density_matrix_mcmc"]["real"][0][1] = 0.05
    with pytest.raises(ValueError, match="não-Hermitiana"):
        validate_exp_tem_entanglement_contract(non_hermitian)

    # Traço diferente de 1
    bad_trace = copy.deepcopy(base_contract)
    bad_trace["density_matrix_mcmc"]["real"][1][1] += 0.05
    with pytest.raises(ValueError, match="traço da matriz densidade inválido"):
        validate_exp_tem_entanglement_contract(bad_trace)

    # Não semidefinida positiva (coerência fora da diagonal excede sqrt(rho_00 * rho_33))
    non_psd = copy.deepcopy(base_contract)
    non_psd["density_matrix_mcmc"]["real"][0][3] = 0.45
    non_psd["density_matrix_mcmc"]["real"][3][0] = 0.45
    with pytest.raises(ValueError, match="não é semidefinida positiva"):
        validate_exp_tem_entanglement_contract(non_psd)


def test_rejects_broken_evidence_reference_or_non_duplication_boundary() -> None:
    """Rejeita adulteração da referência QNP ou da fronteira quantum-execution-envelope."""
    base_contract = load_and_validate_contract(REPO_ROOT)

    bad_ref = copy.deepcopy(base_contract)
    bad_ref["evidence_reference"]["contract_id"] = "UNRELATED-CONTRACT"
    with pytest.raises(ValueError, match=EXPECTED_EVIDENCE_CONTRACT_ID):
        validate_exp_tem_entanglement_contract(bad_ref)

    bad_boundary = copy.deepcopy(base_contract)
    bad_boundary["non_duplication_boundary"]["external_loop_id"] = "WRONG-LOOP"
    with pytest.raises(ValueError, match=EXPECTED_EXTERNAL_LOOP_ID):
        validate_exp_tem_entanglement_contract(bad_boundary)


def test_hermitian_jacobi_handles_complex_off_diagonal_entries() -> None:
    """Verifica autovalores de matriz Hermitiana complexa 4x4 (estado de Bell com fase)."""
    # |psi> = (|00> + i|11>) / sqrt(2) -> rho tem autovalores {0, 0, 0, 1}
    # e rho^{T_B} tem autovalores {-0.5, 0.5, 0.5, 0.5}.
    rho_complex: list[list[complex]] = [
        [0.5 + 0j, 0j, 0j, -0.5j],
        [0j, 0j, 0j, 0j],
        [0j, 0j, 0j, 0j],
        [0.5j, 0j, 0j, 0.5 + 0j],
    ]
    _check_hermitian(rho_complex, 1e-12)
    eigs = _hermitian_eigenvalues_4x4(rho_complex)
    assert eigs == pytest.approx([0.0, 0.0, 0.0, 1.0], abs=1e-9)

    ppt_eigs = _hermitian_eigenvalues_4x4(_partial_transpose_b(rho_complex))
    assert ppt_eigs == pytest.approx([-0.5, 0.5, 0.5, 0.5], abs=1e-9)
