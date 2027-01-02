"""Testes consumidores e de integração CPU-only do harness de failsafe aéreo.

Valida determinismo, estágios temporais do watchdog Arkhe (10 ms / 500 ms / 2 s),
os 3 cenários obrigatórios de injeção de falha (RC_LOSS, subtensão LiPo e
tentativa de armar em bancada com hélices instaladas) e a completude/compatibilidade
do manifesto canônico dos 16 repositórios open-source.
"""

from __future__ import annotations

import copy
import importlib.util
import sys
import time
from pathlib import Path

import pytest

LABS_DIR = Path(__file__).resolve().parents[1]
HARNESS_PATH = LABS_DIR / "sim_failsafe_harness.py"
MANIFEST_PATH = LABS_DIR / "open_source_stack.json"


def _load_harness_module():
    module_name = "aerial_fpv_sim_failsafe_harness"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, HARNESS_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Não foi possível carregar o módulo em {HARNESS_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


harness_mod = _load_harness_module()


def test_harness_implements_aerial_sim_step_and_watchdog_contract() -> None:
    """Confirma aderência ao protocolo AerialSimStep e aos limites 10 ms / 500 ms / 2 s."""
    contract = harness_mod.FailsafeWatchdogContract()
    assert contract.supervision_period_ms == 10
    assert contract.active_cutoff_deadline_ms == 500
    assert contract.certified_deenergize_deadline_ms == 2000

    harness = harness_mod.MultirotorFailsafeHarness(watchdog_contract=contract)
    assert isinstance(harness, harness_mod.AerialSimStep)

    # Contratos com prazos acima dos limites do watchdog Arkhe devem falhar de modo fail-closed.
    with pytest.raises(ValueError, match="active_cutoff_deadline_ms"):
        harness_mod.FailsafeWatchdogContract(active_cutoff_deadline_ms=600)
    with pytest.raises(ValueError, match="certified_deenergize_deadline_ms"):
        harness_mod.FailsafeWatchdogContract(certified_deenergize_deadline_ms=2500)
    with pytest.raises(ValueError, match="dt_ms"):
        harness.step(harness_mod.StepInput(dt_ms=25))


@pytest.mark.parametrize(
    "protocol",
    [harness_mod.LinkProtocol.CRSF, harness_mod.LinkProtocol.MAVLINK],
)
def test_scenario_a_rc_loss_cuts_motors_within_500ms_and_deenergizes_in_2s(
    protocol,
) -> None:
    """Cenário (a): perda de enlace RC (RC_LOSS) corta motores em <= 500 ms e desenergiza em 2 s."""
    harness = harness_mod.MultirotorFailsafeHarness()

    # 1. Voo nominal armado em modo Angle (5 passos = 50 ms)
    armed_steps = [
        harness_mod.StepInput(
            dt_ms=10,
            arm_request=True,
            throttle_cmd=0.55,
            roll_cmd_deg=12.0,
            pitch_cmd_deg=-8.0,
            cell_voltage_v=4.05,
            heartbeat_ok=True,
            link_protocol=protocol,
        )
        for _ in range(5)
    ]
    armed_outputs = harness_mod.run_simulation(harness, armed_steps)
    assert armed_outputs[-1].arming_state == harness_mod.ArmingState.ARMED
    assert armed_outputs[-1].thrust_output == pytest.approx(0.55)
    assert armed_outputs[-1].roll_deg > 0.0
    assert armed_outputs[-1].pitch_deg < 0.0
    assert armed_outputs[-1].stage == harness_mod.WatchdogStage.SUPERVISION

    # 2. Injeção determinística de RC_LOSS por 200 passos (2000 ms)
    rc_loss_steps = [
        harness_mod.StepInput(
            dt_ms=10,
            arm_request=True,
            throttle_cmd=0.55,
            roll_cmd_deg=12.0,
            pitch_cmd_deg=-8.0,
            cell_voltage_v=4.05,
            heartbeat_ok=False,
            link_protocol=protocol,
        )
        for _ in range(200)
    ]
    loss_outputs = harness_mod.run_simulation(harness, rc_loss_steps)

    # Passo 50 (500 ms sem heartbeat): corte ativo de motores obrigatório em <= 500 ms
    cutoff_output = loss_outputs[49]
    assert cutoff_output.time_since_heartbeat_ms == 500
    assert cutoff_output.rc_cutoff_elapsed_ms is not None
    assert cutoff_output.rc_cutoff_elapsed_ms <= 500
    assert cutoff_output.stage == harness_mod.WatchdogStage.ACTIVE_CUTOFF
    assert cutoff_output.arming_state == harness_mod.ArmingState.DISARMED
    assert cutoff_output.thrust_output == 0.0
    assert cutoff_output.fail_closed is True
    assert cutoff_output.reason == harness_mod.FailsafeReason.RC_LOSS

    # Passo 200 (2000 ms sem heartbeat): desenergização certificada e lockout fail-closed
    deenergized_output = loss_outputs[-1]
    assert deenergized_output.time_since_heartbeat_ms == 2000
    assert deenergized_output.stage == harness_mod.WatchdogStage.CERTIFIED_DEENERGIZED
    assert deenergized_output.arming_state == harness_mod.ArmingState.LOCKED_OUT
    assert deenergized_output.thrust_output == 0.0
    assert deenergized_output.rearm_locked is True
    assert deenergized_output.fail_closed is True


def test_certified_deenergized_rc_loss_persists_stage_and_reason_after_heartbeat_recovery() -> None:
    """Após CERTIFIED_DEENERGIZED por RC_LOSS, retorno de heartbeat mantém estágio e causa até reset()."""
    harness = harness_mod.MultirotorFailsafeHarness()

    # 200 passos (2000 ms) sem heartbeat com bateria saudável (4.1 V)
    rc_loss_steps = [
        harness_mod.StepInput(
            dt_ms=10,
            arm_request=True,
            throttle_cmd=0.5,
            cell_voltage_v=4.1,
            heartbeat_ok=False,
        )
        for _ in range(200)
    ]
    loss_outputs = harness_mod.run_simulation(harness, rc_loss_steps)
    deenergized = loss_outputs[-1]
    assert deenergized.stage == harness_mod.WatchdogStage.CERTIFIED_DEENERGIZED
    assert deenergized.reason == harness_mod.FailsafeReason.RC_LOSS
    assert deenergized.rearm_locked is True
    assert deenergized.thrust_output == 0.0
    assert deenergized.landing_alert is False

    # Passos subsequentes com heartbeat restaurado e tentativa de armar devem preservar estágio e causa
    recovery_steps = [
        harness_mod.StepInput(
            dt_ms=10,
            arm_request=True,
            throttle_cmd=0.5,
            cell_voltage_v=4.1,
            heartbeat_ok=True,
        )
        for _ in range(5)
    ]
    for out in harness_mod.run_simulation(harness, recovery_steps):
        assert out.stage == harness_mod.WatchdogStage.CERTIFIED_DEENERGIZED
        assert out.reason == harness_mod.FailsafeReason.RC_LOSS
        assert out.arming_state == harness_mod.ArmingState.LOCKED_OUT
        assert out.rearm_locked is True
        assert out.fail_closed is True
        assert out.thrust_output == 0.0
        assert out.landing_alert is False

    # Após reset() explícito, o harness limpa o bloqueio e permite armamento nominal
    harness.reset()
    post_reset = harness.step(
        harness_mod.StepInput(
            dt_ms=10,
            arm_request=True,
            throttle_cmd=0.4,
            cell_voltage_v=4.1,
            heartbeat_ok=True,
        )
    )
    assert post_reset.stage == harness_mod.WatchdogStage.SUPERVISION
    assert post_reset.arming_state == harness_mod.ArmingState.ARMED
    assert post_reset.reason == harness_mod.FailsafeReason.NONE
    assert post_reset.rearm_locked is False
    assert post_reset.fail_closed is False
    assert post_reset.thrust_output == pytest.approx(0.4)
    assert post_reset.landing_alert is False


def test_scenario_b_lipo_sag_landing_alert_and_rearm_lockout() -> None:
    """Cenário (b): <= 3.5 V/célula dispara alerta de pouso; <= 3.0 V/célula bloqueia re-armamento."""
    harness = harness_mod.MultirotorFailsafeHarness()

    # Arma em tensão saudável
    nominal = harness.step(
        harness_mod.StepInput(
            arm_request=True,
            throttle_cmd=0.4,
            cell_voltage_v=3.95,
            heartbeat_ok=True,
        )
    )
    assert nominal.arming_state == harness_mod.ArmingState.ARMED
    assert nominal.landing_alert is False
    assert nominal.rearm_locked is False

    # Sag sob carga levando tensão efetiva <= 3.5 V/célula (3.60 - 0.25*0.60 = 3.45 V)
    alert_out = harness.step(
        harness_mod.StepInput(
            arm_request=True,
            throttle_cmd=0.60,
            cell_voltage_v=3.60,
            heartbeat_ok=True,
        )
    )
    assert alert_out.effective_cell_voltage_v <= 3.5
    assert alert_out.effective_cell_voltage_v > 3.0
    assert alert_out.landing_alert is True
    assert alert_out.rearm_locked is False
    assert alert_out.arming_state == harness_mod.ArmingState.ARMED
    assert alert_out.reason == harness_mod.FailsafeReason.LIPO_LANDING_ALERT

    # Subtensão crítica <= 3.0 V/célula (3.10 - 0.25*0.60 = 2.95 V)
    critical_out = harness.step(
        harness_mod.StepInput(
            arm_request=True,
            throttle_cmd=0.60,
            cell_voltage_v=3.10,
            heartbeat_ok=True,
        )
    )
    assert critical_out.effective_cell_voltage_v <= 3.0
    assert critical_out.landing_alert is True
    assert critical_out.rearm_locked is True
    assert critical_out.arming_state == harness_mod.ArmingState.LOCKED_OUT
    assert critical_out.thrust_output == 0.0
    assert critical_out.fail_closed is True
    assert critical_out.reason == harness_mod.FailsafeReason.LIPO_REARM_LOCKOUT

    # Mesmo com rebote aparente de tensão sem troca de bateria (reset), re-armamento permanece bloqueado
    rearm_attempt = harness.step(
        harness_mod.StepInput(
            arm_request=True,
            throttle_cmd=0.30,
            cell_voltage_v=3.45,
            heartbeat_ok=True,
        )
    )
    assert rearm_attempt.arming_state == harness_mod.ArmingState.LOCKED_OUT
    assert rearm_attempt.thrust_output == 0.0
    assert rearm_attempt.rearm_locked is True
    assert rearm_attempt.fail_closed is True
    assert rearm_attempt.reason == harness_mod.FailsafeReason.LIPO_REARM_LOCKOUT


def test_scenario_c_bench_arming_with_props_installed_is_fail_closed() -> None:
    """Cenário (c): tentativa de armar em bancada com hélices instaladas retorna FAIL_CLOSED."""
    harness = harness_mod.MultirotorFailsafeHarness()

    blocked = harness.step(
        harness_mod.StepInput(
            arm_request=True,
            throttle_cmd=0.25,
            cell_voltage_v=4.15,
            heartbeat_ok=True,
            bench_mode=True,
            props_installed=True,
        )
    )
    assert blocked.fail_closed is True
    assert blocked.arming_state == harness_mod.ArmingState.DISARMED
    assert blocked.thrust_output == 0.0
    assert blocked.stage == harness_mod.WatchdogStage.ACTIVE_CUTOFF
    assert blocked.reason == harness_mod.FailsafeReason.BENCH_PROPS_INSTALLED

    # Sem ciclo explícito de desarme (arm_request=False), remover hélices com arm_request=True
    # contínuo ainda mantém o harness fail-closed.
    still_blocked = harness.step(
        harness_mod.StepInput(
            arm_request=True,
            throttle_cmd=0.15,
            cell_voltage_v=4.15,
            heartbeat_ok=True,
            bench_mode=True,
            props_installed=False,
        )
    )
    assert still_blocked.fail_closed is True
    assert still_blocked.arming_state == harness_mod.ArmingState.DISARMED
    assert still_blocked.thrust_output == 0.0
    assert still_blocked.stage == harness_mod.WatchdogStage.ACTIVE_CUTOFF
    assert still_blocked.reason == harness_mod.FailsafeReason.BENCH_PROPS_INSTALLED

    # Ciclo explícito de desarme (arm_request=False) com heartbeat válido libera re-armamento.
    disarm_cycle = harness.step(
        harness_mod.StepInput(
            arm_request=False,
            throttle_cmd=0.0,
            cell_voltage_v=4.15,
            heartbeat_ok=True,
            bench_mode=True,
            props_installed=False,
        )
    )
    assert disarm_cycle.fail_closed is False
    assert disarm_cycle.arming_state == harness_mod.ArmingState.DISARMED
    assert disarm_cycle.thrust_output == 0.0

    # Com hélices removidas em bancada e após ciclo de desarme, o teste de failsafe pode armar
    bench_safe = harness.step(
        harness_mod.StepInput(
            arm_request=True,
            throttle_cmd=0.15,
            cell_voltage_v=4.15,
            heartbeat_ok=True,
            bench_mode=True,
            props_installed=False,
        )
    )
    assert bench_safe.fail_closed is False
    assert bench_safe.arming_state == harness_mod.ArmingState.ARMED
    assert bench_safe.thrust_output == pytest.approx(0.15)


def test_watchdog_stage_precedence_and_monotonic_escalation() -> None:
    """Valida ordenação numérica SUPERVISION < ACTIVE_CUTOFF < CERTIFIED_DEENERGIZED."""
    sup = harness_mod.WatchdogStage.SUPERVISION
    cut = harness_mod.WatchdogStage.ACTIVE_CUTOFF
    deenerg = harness_mod.WatchdogStage.CERTIFIED_DEENERGIZED

    precedence = harness_mod.WATCHDOG_STAGE_PRECEDENCE
    assert precedence[sup] < precedence[cut] < precedence[deenerg]

    for current in (sup, cut, deenerg):
        for candidate in (sup, cut, deenerg):
            escalated = harness_mod._escalate_stage(current, candidate)
            assert precedence[escalated] == max(precedence[current], precedence[candidate])
            assert precedence[escalated] >= precedence[current]


def test_compound_rc_loss_certified_deenergized_then_heartbeat_return() -> None:
    """Cenário composto (a): RC_LOSS -> CERTIFIED_DEENERGIZED -> retorno de heartbeat sem regressão."""
    harness = harness_mod.MultirotorFailsafeHarness()

    # 1. Voo nominal armado com bateria saudável
    nominal = harness.step(
        harness_mod.StepInput(
            arm_request=True,
            throttle_cmd=0.50,
            cell_voltage_v=4.05,
            heartbeat_ok=True,
        )
    )
    assert nominal.stage == harness_mod.WatchdogStage.SUPERVISION
    assert nominal.arming_state == harness_mod.ArmingState.ARMED

    # 2. Perda de enlace RC por 2000 ms (200 passos de 10 ms) -> CERTIFIED_DEENERGIZED
    loss_outputs = harness_mod.run_simulation(
        harness,
        [
            harness_mod.StepInput(
                arm_request=True,
                throttle_cmd=0.50,
                cell_voltage_v=4.05,
                heartbeat_ok=False,
            )
            for _ in range(200)
        ],
    )
    assert loss_outputs[-1].stage == harness_mod.WatchdogStage.CERTIFIED_DEENERGIZED
    assert loss_outputs[-1].arming_state == harness_mod.ArmingState.LOCKED_OUT
    assert loss_outputs[-1].rearm_locked is True
    assert loss_outputs[-1].reason == harness_mod.FailsafeReason.RC_LOSS
    assert loss_outputs[-1].landing_alert is False

    # 3. Retorno de heartbeat com tensão saudável: não regride estágio nem sobrescreve causa raiz
    after_return = harness.step(
        harness_mod.StepInput(
            arm_request=True,
            throttle_cmd=0.45,
            cell_voltage_v=4.05,
            heartbeat_ok=True,
        )
    )
    assert after_return.stage == harness_mod.WatchdogStage.CERTIFIED_DEENERGIZED
    assert after_return.arming_state == harness_mod.ArmingState.LOCKED_OUT
    assert after_return.rearm_locked is True
    assert after_return.fail_closed is True
    assert after_return.thrust_output == 0.0
    assert after_return.reason == harness_mod.FailsafeReason.RC_LOSS
    assert after_return.landing_alert is False

    # 4. Telemetria transitória de tensão baixa reflete landing_alert sem alterar causa raiz latched
    low_batt_while_locked = harness.step(
        harness_mod.StepInput(
            arm_request=True,
            throttle_cmd=0.45,
            cell_voltage_v=3.40,
            heartbeat_ok=True,
        )
    )
    assert low_batt_while_locked.stage == harness_mod.WatchdogStage.CERTIFIED_DEENERGIZED
    assert low_batt_while_locked.reason == harness_mod.FailsafeReason.RC_LOSS
    assert low_batt_while_locked.landing_alert is True

    # 5. Somente reset() explícito restaura SUPERVISION e libera re-armamento
    harness.reset()
    recovered = harness.step(
        harness_mod.StepInput(
            arm_request=True,
            throttle_cmd=0.30,
            cell_voltage_v=4.10,
            heartbeat_ok=True,
        )
    )
    assert recovered.stage == harness_mod.WatchdogStage.SUPERVISION
    assert recovered.arming_state == harness_mod.ArmingState.ARMED
    assert recovered.fail_closed is False
    assert recovered.reason == harness_mod.FailsafeReason.NONE
    assert recovered.landing_alert is False


def test_compound_lipo_rearm_lockout_then_rc_loss_escalates_to_certified_deenergized() -> None:
    """Cenário composto (b): LIPO_REARM_LOCKOUT seguido de RC_LOSS >= 2000 ms escala sem regredir."""
    harness = harness_mod.MultirotorFailsafeHarness()

    # 1. Entra em LIPO_REARM_LOCKOUT por sag crítico (3.10 - 0.25*0.60 = 2.95 V <= 3.0 V)
    lipo_lockout = harness.step(
        harness_mod.StepInput(
            arm_request=True,
            throttle_cmd=0.60,
            cell_voltage_v=3.10,
            heartbeat_ok=True,
        )
    )
    assert lipo_lockout.stage == harness_mod.WatchdogStage.ACTIVE_CUTOFF
    assert lipo_lockout.arming_state == harness_mod.ArmingState.LOCKED_OUT
    assert lipo_lockout.rearm_locked is True
    assert lipo_lockout.reason == harness_mod.FailsafeReason.LIPO_REARM_LOCKOUT
    assert lipo_lockout.landing_alert is True

    # 2. Rebote de tensão acima de 3.5 V limpa landing_alert transitório mas mantém lockout latched
    rebound = harness.step(
        harness_mod.StepInput(
            arm_request=True,
            throttle_cmd=0.30,
            cell_voltage_v=3.95,
            heartbeat_ok=True,
        )
    )
    assert rebound.stage == harness_mod.WatchdogStage.ACTIVE_CUTOFF
    assert rebound.arming_state == harness_mod.ArmingState.LOCKED_OUT
    assert rebound.rearm_locked is True
    assert rebound.reason == harness_mod.FailsafeReason.LIPO_REARM_LOCKOUT
    assert rebound.landing_alert is False

    # 3. Perda de enlace RC por 2000 ms (200 passos): nunca regride LOCKED_OUT e escala a 2000 ms
    rc_loss_outputs = harness_mod.run_simulation(
        harness,
        [
            harness_mod.StepInput(
                arm_request=True,
                throttle_cmd=0.30,
                cell_voltage_v=3.95,
                heartbeat_ok=False,
            )
            for _ in range(200)
        ],
    )

    # Aos 500 ms (passo 50): mantém ACTIVE_CUTOFF e LOCKED_OUT (sem regredir para DISARMED)
    at_500ms = rc_loss_outputs[49]
    assert at_500ms.time_since_heartbeat_ms == 500
    assert at_500ms.stage == harness_mod.WatchdogStage.ACTIVE_CUTOFF
    assert at_500ms.arming_state == harness_mod.ArmingState.LOCKED_OUT
    assert at_500ms.rearm_locked is True
    assert at_500ms.fail_closed is True
    assert at_500ms.thrust_output == 0.0

    # Aos 2000 ms (passo 200): escala para CERTIFIED_DEENERGIZED
    at_2000ms = rc_loss_outputs[-1]
    assert at_2000ms.time_since_heartbeat_ms == 2000
    assert at_2000ms.stage == harness_mod.WatchdogStage.CERTIFIED_DEENERGIZED
    assert at_2000ms.arming_state == harness_mod.ArmingState.LOCKED_OUT
    assert at_2000ms.rearm_locked is True
    assert at_2000ms.fail_closed is True
    assert at_2000ms.thrust_output == 0.0
    assert at_2000ms.reason == harness_mod.FailsafeReason.RC_LOSS
    assert at_2000ms.landing_alert is False

    # 4. Retorno posterior de heartbeat não regride de CERTIFIED_DEENERGIZED
    after_heartbeat = harness.step(
        harness_mod.StepInput(
            arm_request=True,
            throttle_cmd=0.30,
            cell_voltage_v=4.05,
            heartbeat_ok=True,
        )
    )
    assert after_heartbeat.stage == harness_mod.WatchdogStage.CERTIFIED_DEENERGIZED
    assert after_heartbeat.arming_state == harness_mod.ArmingState.LOCKED_OUT
    assert after_heartbeat.rearm_locked is True
    assert after_heartbeat.fail_closed is True
    assert after_heartbeat.thrust_output == 0.0
    assert after_heartbeat.reason == harness_mod.FailsafeReason.RC_LOSS
    assert after_heartbeat.landing_alert is False


def test_simulation_is_deterministic_and_fast_cpu_only() -> None:
    """Verifica reprodutibilidade bit a bit e orçamento temporal CPU-only (< 5 s)."""
    start = time.monotonic()
    steps = [
        harness_mod.StepInput(
            arm_request=True,
            throttle_cmd=0.5,
            roll_cmd_deg=10.0,
            pitch_cmd_deg=-5.0,
            cell_voltage_v=4.0,
            heartbeat_ok=(i < 10),
        )
        for i in range(220)
    ]

    run_one = harness_mod.run_simulation(harness_mod.MultirotorFailsafeHarness(), steps)
    run_two = harness_mod.run_simulation(harness_mod.MultirotorFailsafeHarness(), steps)

    elapsed = time.monotonic() - start
    assert run_one == run_two
    assert elapsed < 5.0


def test_open_source_stack_manifest_completeness_and_compatibility() -> None:
    """Audita 16/16 repositórios canônicos e regras de compatibilidade no manifesto."""
    raw = harness_mod.load_open_source_stack(MANIFEST_PATH)
    result = harness_mod.validate_open_source_stack(raw)

    assert result.schema_version == harness_mod.STACK_SCHEMA_VERSION
    assert result.repo_count == 16
    assert set(result.repositories.keys()) == set(harness_mod.CANONICAL_OPEN_SOURCE_REPOS)

    # Verifica pares obrigatórios de compatibilidade (ExpressLRS 3.x <-> Betaflight CRSF, PX4/ArduPilot <-> MAVLink)
    elrs = result.repositories["ExpressLRS"]
    bf = result.repositories["betaflight"]
    px4 = result.repositories["PX4-Autopilot"]
    ardu = result.repositories["ardupilot"]

    assert elrs.recommended_version.startswith("3.")
    assert "CRSF" in elrs.telemetry_interfaces
    assert "CRSF" in bf.telemetry_interfaces
    assert "betaflight" in elrs.compatible_with

    assert "MAVLink" in px4.telemetry_interfaces
    assert "MAVLink" in ardu.telemetry_interfaces

    rule_pairs = {(r.source, r.target, r.protocol) for r in result.compatibility_rules}
    assert ("ExpressLRS", "betaflight", "CRSF") in rule_pairs
    assert ("PX4-Autopilot", "ardupilot", "MAVLink") in rule_pairs
    assert ("bluejay", "betaflight", "Bidirectional-DShot") in rule_pairs
    assert ("AM32", "betaflight", "Bidirectional-DShot") in rule_pairs


def test_open_source_stack_manifest_rejects_missing_repo_or_protocol_mismatch() -> None:
    """Testes negativos: remoção de repositório ou protocolo incompatível devem falhar."""
    raw = harness_mod.load_open_source_stack(MANIFEST_PATH)

    # 1. Remoção de um repositório quebra completude 16/16
    missing_repo = copy.deepcopy(raw)
    missing_repo["repositories"] = [
        r for r in missing_repo["repositories"] if r["id"] != "OpenIPC/firmware"
    ]
    with pytest.raises(ValueError, match="ausentes"):
        harness_mod.validate_open_source_stack(missing_repo)

    # 2. Quebra de protocolo compartilhado na matriz de compatibilidade
    bad_proto = copy.deepcopy(raw)
    bad_proto["compatibility_matrix"][0]["protocol"] = "INCOMPATIBLE-BUS"
    with pytest.raises(ValueError, match="INCOMPATIBLE-BUS"):
        harness_mod.validate_open_source_stack(bad_proto)

    # 3. Quebra de versão major ExpressLRS 3.x <-> Betaflight
    bad_version = copy.deepcopy(raw)
    for repo in bad_version["repositories"]:
        if repo["id"] == "ExpressLRS":
            repo["recommended_version"] = "2.5.x"
    with pytest.raises(ValueError, match="incompatível com prefixo"):
        harness_mod.validate_open_source_stack(bad_version)


@pytest.mark.parametrize(
    ("kwargs", "expected_field"),
    [
        (
            {
                "landing_alert_cell_v": float("nan"),
                "rearm_lockout_cell_v": float("nan"),
                "sag_coeff_v": float("nan"),
            },
            "landing_alert_cell_v",
        ),
        (
            {"landing_alert_cell_v": float("inf"), "rearm_lockout_cell_v": 3.0, "sag_coeff_v": 0.2},
            "landing_alert_cell_v",
        ),
        (
            {
                "landing_alert_cell_v": 3.5,
                "rearm_lockout_cell_v": float("-inf"),
                "sag_coeff_v": 0.2,
            },
            "rearm_lockout_cell_v",
        ),
        (
            {"landing_alert_cell_v": 3.5, "rearm_lockout_cell_v": 3.0, "sag_coeff_v": float("inf")},
            "sag_coeff_v",
        ),
        (
            {"landing_alert_cell_v": True, "rearm_lockout_cell_v": 3.0, "sag_coeff_v": 0.25},
            "landing_alert_cell_v",
        ),
        (
            {"landing_alert_cell_v": 3.5, "rearm_lockout_cell_v": True, "sag_coeff_v": 0.25},
            "rearm_lockout_cell_v",
        ),
        (
            {"landing_alert_cell_v": 3.5, "rearm_lockout_cell_v": 3.0, "sag_coeff_v": False},
            "sag_coeff_v",
        ),
    ],
)
def test_battery_policy_rejects_non_finite_and_bool_values(
    kwargs: dict[str, object],
    expected_field: str,
) -> None:
    """Testes negativos: BatteryPolicy deve rejeitar NaN, +/-Inf e bool de forma fail-closed."""
    with pytest.raises(ValueError, match=expected_field):
        harness_mod.BatteryPolicy(**kwargs)


@pytest.mark.parametrize(
    ("kwargs", "expected_field"),
    [
        ({"supervision_period_ms": True}, "supervision_period_ms"),
        ({"supervision_period_ms": False}, "supervision_period_ms"),
        ({"supervision_period_ms": 10.0}, "supervision_period_ms"),
        ({"active_cutoff_deadline_ms": True}, "active_cutoff_deadline_ms"),
        ({"active_cutoff_deadline_ms": 500.0}, "active_cutoff_deadline_ms"),
        ({"certified_deenergize_deadline_ms": True}, "certified_deenergize_deadline_ms"),
        ({"certified_deenergize_deadline_ms": 2000.0}, "certified_deenergize_deadline_ms"),
    ],
)
def test_watchdog_contract_rejects_bool_and_non_int_values(
    kwargs: dict[str, object],
    expected_field: str,
) -> None:
    """Testes negativos: FailsafeWatchdogContract exige int estrito (rejeita bool e float)."""
    with pytest.raises(ValueError, match=expected_field):
        harness_mod.FailsafeWatchdogContract(**kwargs)


@pytest.mark.parametrize("bad_dt", [True, False, 10.0])
def test_step_input_dt_ms_rejects_bool_and_non_int(bad_dt: object) -> None:
    """Testes negativos: StepInput.dt_ms deve rejeitar bool e float em _validate_step_input()."""
    harness = harness_mod.MultirotorFailsafeHarness(
        watchdog_contract=harness_mod.FailsafeWatchdogContract(supervision_period_ms=1)
        if bad_dt is True
        else harness_mod.FailsafeWatchdogContract()
    )
    with pytest.raises(ValueError, match="dt_ms"):
        harness.step(harness_mod.StepInput(dt_ms=bad_dt))  # type: ignore[arg-type]


def test_active_cutoff_requires_disarm_cycle_after_heartbeat_recovery_at_510ms() -> None:
    """Após ACTIVE_CUTOFF (500 ms), retorno de heartbeat em 510 ms exige arm_request=False."""
    harness = harness_mod.MultirotorFailsafeHarness()

    # 1. Arma nominalmente em t=10 ms
    armed = harness.step(
        harness_mod.StepInput(
            dt_ms=10,
            arm_request=True,
            throttle_cmd=0.55,
            cell_voltage_v=4.05,
            heartbeat_ok=True,
        )
    )
    assert armed.arming_state == harness_mod.ArmingState.ARMED
    assert armed.thrust_output == pytest.approx(0.55)

    # 2. Perda de enlace RC por 500 ms (50 passos) -> entra em ACTIVE_CUTOFF
    loss_outputs = harness_mod.run_simulation(
        harness,
        [
            harness_mod.StepInput(
                dt_ms=10,
                arm_request=True,
                throttle_cmd=0.55,
                cell_voltage_v=4.05,
                heartbeat_ok=False,
            )
            for _ in range(50)
        ],
    )
    cutoff = loss_outputs[-1]
    assert cutoff.time_since_heartbeat_ms == 500
    assert cutoff.stage == harness_mod.WatchdogStage.ACTIVE_CUTOFF
    assert cutoff.arming_state == harness_mod.ArmingState.DISARMED
    assert cutoff.fail_closed is True
    assert cutoff.thrust_output == 0.0
    assert cutoff.reason == harness_mod.FailsafeReason.RC_LOSS

    # 3. Retorno do heartbeat aos 510 ms com arm_request=True contínuo: sem re-armamento espontâneo
    at_510ms = harness.step(
        harness_mod.StepInput(
            dt_ms=10,
            arm_request=True,
            throttle_cmd=0.55,
            cell_voltage_v=4.05,
            heartbeat_ok=True,
        )
    )
    assert at_510ms.time_since_heartbeat_ms == 0
    assert at_510ms.stage == harness_mod.WatchdogStage.ACTIVE_CUTOFF
    assert at_510ms.arming_state == harness_mod.ArmingState.DISARMED
    assert at_510ms.fail_closed is True
    assert at_510ms.thrust_output == 0.0
    assert at_510ms.reason == harness_mod.FailsafeReason.RC_LOSS

    # 4. Passo com arm_request=False mas heartbeat_ok=False não libera re-armamento
    disarm_no_hb = harness.step(
        harness_mod.StepInput(
            dt_ms=10,
            arm_request=False,
            throttle_cmd=0.0,
            cell_voltage_v=4.05,
            heartbeat_ok=False,
        )
    )
    assert disarm_no_hb.arming_state == harness_mod.ArmingState.DISARMED
    assert disarm_no_hb.thrust_output == 0.0

    still_blocked = harness.step(
        harness_mod.StepInput(
            dt_ms=10,
            arm_request=True,
            throttle_cmd=0.55,
            cell_voltage_v=4.05,
            heartbeat_ok=True,
        )
    )
    assert still_blocked.arming_state == harness_mod.ArmingState.DISARMED
    assert still_blocked.fail_closed is True
    assert still_blocked.thrust_output == 0.0

    # 5. Ciclo explícito de desarme com arm_request=False e heartbeat_ok=True libera novo armamento
    disarm_ok = harness.step(
        harness_mod.StepInput(
            dt_ms=10,
            arm_request=False,
            throttle_cmd=0.0,
            cell_voltage_v=4.05,
            heartbeat_ok=True,
        )
    )
    assert disarm_ok.arming_state == harness_mod.ArmingState.DISARMED
    assert disarm_ok.fail_closed is False
    assert disarm_ok.thrust_output == 0.0

    rearmed = harness.step(
        harness_mod.StepInput(
            dt_ms=10,
            arm_request=True,
            throttle_cmd=0.45,
            cell_voltage_v=4.05,
            heartbeat_ok=True,
        )
    )
    assert rearmed.arming_state == harness_mod.ArmingState.ARMED
    assert rearmed.fail_closed is False
    assert rearmed.thrust_output == pytest.approx(0.45)
    assert rearmed.reason == harness_mod.FailsafeReason.NONE
