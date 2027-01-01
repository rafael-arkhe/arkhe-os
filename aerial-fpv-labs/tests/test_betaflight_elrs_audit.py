"""Testes consumidores e adversariais para ``betaflight_elrs_audit.py``."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

LABS_DIR = Path(__file__).resolve().parents[1]
if str(LABS_DIR) not in sys.path:
    sys.path.insert(0, str(LABS_DIR))

from betaflight_elrs_audit import (  # noqa: E402
    BetaflightDiffPolicy,
    ElrsRadioPolicy,
    ElrsRadioProfile,
    FlightConfigAuditResult,
    audit_flight_config,
    main,
    parse_betaflight_diff,
    parse_elrs_profile,
)
from contracts import FpvSafetyError  # noqa: E402

VALID_5INCH_6S_DIFF_ALL = """\
# Betaflight / STM32F405 (S405) 4.5.1
# board_name SPEEDYBEEF405V4
# arkhe-audit: props_off_failsafe_verified=true
batch start
defaults nosave

# feature
feature -RX_PARALLEL_PWM
feature RX_SERIAL
feature TELEMETRY

# serial
serial 0 1 115200 57600 0 115200
serial 1 64 115200 57600 0 115200
serial 3 131073 115200 57600 0 115200

# map
map AETR1234

# aux
aux 0 0 0 1700 2100 0 0
aux 1 1 1 1300 1700 0 0
aux 2 13 2 1700 2100 0 0

# master
set serialrx_provider = CRSF
set motor_pwm_protocol = DSHOT600
set dshot_bidir = ON
set motor_poles = 14
set failsafe_procedure = DROP
set vbat_min_cell_voltage = 350

profile 0
rateprofile 0
batch end
save
"""

VALID_BINDING_HASH = hashlib.sha256(b"arkhe-fpv-test-fixture-only").hexdigest()


def _valid_elrs_profile_dict(**overrides: object) -> dict[str, object]:
    """Cria um perfil EdgeTX/ExpressLRS 3.x válido para 5" 6S."""
    base: dict[str, object] = {
        "internal_rf": "CRSF",
        "channel_order": "AETR",
        "tx_version": "3.4.3",
        "rx_version": "3.3.2",
        "binding_phrase_sha256": VALID_BINDING_HASH,
        "packet_rate_hz": 250,
        "aux1_in_all_packets": True,
    }
    base.update(overrides)
    return base


def test_valid_5inch_6s_profile_passes() -> None:
    """Perfil 5" 6S válido (Betaflight diff all + EdgeTX/ELRS 3.x) deve ser aprovado."""
    result = audit_flight_config(VALID_5INCH_6S_DIFF_ALL, _valid_elrs_profile_dict())

    assert isinstance(result, FlightConfigAuditResult)
    assert result.passed is True
    assert result.errors == ()
    assert result.failed_rule_ids == ()
    assert result.betaflight_summary["serialrx_provider"] == "CRSF"
    assert result.betaflight_summary["motor_pwm_protocol"] == "DSHOT600"
    assert result.betaflight_summary["dshot_bidir"] == "ON"
    assert result.betaflight_summary["channel_map"] == "AETR1234"
    assert result.betaflight_summary["arm_on_aux1"] is True
    assert result.betaflight_summary["angle_mode_configured"] is True
    assert result.betaflight_summary["failsafe_procedure"] == "DROP"
    assert result.betaflight_summary["props_off_failsafe_verified"] is True
    assert result.elrs_summary["major_version_match"] is True
    assert result.elrs_summary["binding_phrase_configured"] is True


def test_adversarial_serialrx_provider_not_crsf_fails() -> None:
    """Falha quando serialrx_provider != CRSF."""
    bad_diff = VALID_5INCH_6S_DIFF_ALL.replace(
        "set serialrx_provider = CRSF",
        "set serialrx_provider = SBUS",
    )
    result = audit_flight_config(bad_diff, _valid_elrs_profile_dict())

    assert result.passed is False
    assert "BF_SERIALRX_PROVIDER" in result.failed_rule_ids


def test_adversarial_missing_arm_on_aux1_fails() -> None:
    """Falha quando aux 0 0 ... para ARM em AUX1 está ausente ou em outro canal."""
    no_arm_diff = VALID_5INCH_6S_DIFF_ALL.replace("aux 0 0 0 1700 2100 0 0\n", "")
    result_missing = audit_flight_config(no_arm_diff, _valid_elrs_profile_dict())
    assert result_missing.passed is False
    assert "BF_AUX_ARM_AUX1" in result_missing.failed_rule_ids

    wrong_aux_diff = VALID_5INCH_6S_DIFF_ALL.replace(
        "aux 0 0 0 1700 2100 0 0",
        "aux 0 0 1 1700 2100 0 0",
    )
    result_wrong_channel = audit_flight_config(wrong_aux_diff, _valid_elrs_profile_dict())
    assert result_wrong_channel.passed is False
    assert "BF_AUX_ARM_AUX1" in result_wrong_channel.failed_rule_ids

    disabled_range_diff = VALID_5INCH_6S_DIFF_ALL.replace(
        "aux 0 0 0 1700 2100 0 0",
        "aux 0 0 0 900 900 0 0",
    )
    result_disabled_range = audit_flight_config(disabled_range_diff, _valid_elrs_profile_dict())
    assert result_disabled_range.passed is False
    assert "BF_AUX_ARM_AUX1" in result_disabled_range.failed_rule_ids


def test_adversarial_missing_angle_mode_fails() -> None:
    """Falha quando o modo ANGLE (mode_id=1) está ausente."""
    no_angle_diff = VALID_5INCH_6S_DIFF_ALL.replace("aux 1 1 1 1300 1700 0 0\n", "")
    result = audit_flight_config(no_angle_diff, _valid_elrs_profile_dict())

    assert result.passed is False
    assert "BF_AUX_ANGLE_MODE" in result.failed_rule_ids


def test_adversarial_motor_pwm_protocol_and_dshot_bidir() -> None:
    """Falha quando motor_pwm_protocol != DSHOT600 ou dshot_bidir = OFF quando suportado."""
    bad_proto_diff = VALID_5INCH_6S_DIFF_ALL.replace(
        "set motor_pwm_protocol = DSHOT600",
        "set motor_pwm_protocol = DSHOT300",
    )
    result_proto = audit_flight_config(bad_proto_diff, _valid_elrs_profile_dict())
    assert result_proto.passed is False
    assert "BF_MOTOR_PWM_PROTOCOL" in result_proto.failed_rule_ids

    bidir_off_diff = VALID_5INCH_6S_DIFF_ALL.replace(
        "set dshot_bidir = ON",
        "set dshot_bidir = OFF",
    )
    result_bidir_required = audit_flight_config(bidir_off_diff, _valid_elrs_profile_dict())
    assert result_bidir_required.passed is False
    assert "BF_DSHOT_BIDIR" in result_bidir_required.failed_rule_ids

    # Quando o ESC não suporta DShot bidirecional, a política pode isentar dshot_bidir.
    result_bidir_unsupported = audit_flight_config(
        bidir_off_diff,
        _valid_elrs_profile_dict(),
        betaflight_policy=BetaflightDiffPolicy(dshot_bidir_supported=False),
    )
    assert result_bidir_unsupported.passed is True


def test_adversarial_failsafe_procedure_not_drop_fails() -> None:
    """Falha quando failsafe_procedure != DROP."""
    bad_failsafe = VALID_5INCH_6S_DIFF_ALL.replace(
        "set failsafe_procedure = DROP",
        "set failsafe_procedure = AUTO-LAND",
    )
    result = audit_flight_config(bad_failsafe, _valid_elrs_profile_dict())

    assert result.passed is False
    assert "BF_FAILSAFE_PROCEDURE" in result.failed_rule_ids


def test_adversarial_missing_props_off_failsafe_confirmation_fails() -> None:
    """Falha quando falta confirmação de teste de failsafe sem hélices."""
    no_marker_diff = VALID_5INCH_6S_DIFF_ALL.replace(
        "# arkhe-audit: props_off_failsafe_verified=true\n",
        "",
    )
    result_absent = audit_flight_config(no_marker_diff, _valid_elrs_profile_dict())
    assert result_absent.passed is False
    assert "BF_PROPS_OFF_FAILSAFE_TEST" in result_absent.failed_rule_ids

    # Confirmação explícita por argumento deve aprovar mesmo sem marcador no texto.
    result_explicit = audit_flight_config(
        no_marker_diff,
        _valid_elrs_profile_dict(),
        props_off_failsafe_verified=True,
    )
    assert result_explicit.passed is True

    # Flag explícita False prevalece sobre o marcador no arquivo (fail-closed).
    result_explicit_false = audit_flight_config(
        VALID_5INCH_6S_DIFF_ALL,
        _valid_elrs_profile_dict(),
        props_off_failsafe_verified=False,
    )
    assert result_explicit_false.passed is False
    assert "BF_PROPS_OFF_FAILSAFE_TEST" in result_explicit_false.failed_rule_ids


def test_adversarial_channel_map_not_aetr1234_fails() -> None:
    """Falha quando map != AETR1234 e dispara divergência cruzada com EdgeTX AETR."""
    bad_map = VALID_5INCH_6S_DIFF_ALL.replace("map AETR1234", "map TAER1234")
    result = audit_flight_config(bad_map, _valid_elrs_profile_dict())

    assert result.passed is False
    assert "BF_CHANNEL_MAP" in result.failed_rule_ids
    assert "CROSS_CHANNEL_MAP_CONSISTENCY" in result.failed_rule_ids


def test_adversarial_missing_rx_serial_feature_and_uart_fails() -> None:
    """Falha quando feature RX_SERIAL ou UART com Serial RX (64) estão ausentes."""
    disabled_rx = VALID_5INCH_6S_DIFF_ALL.replace(
        "feature RX_SERIAL",
        "feature -RX_SERIAL",
    ).replace(
        "serial 1 64 115200 57600 0 115200\n",
        "",
    )
    result = audit_flight_config(disabled_rx, _valid_elrs_profile_dict())

    assert result.passed is False
    assert "BF_FEATURE_RX_SERIAL" in result.failed_rule_ids
    assert "BF_SERIAL_RX_UART" in result.failed_rule_ids


def test_adversarial_elrs_major_version_mismatch_3x_vs_4x_fails() -> None:
    """Falha em mismatch de versão major ExpressLRS (3.x vs 4.x) ou abaixo do piso >= 3.x."""
    result_mismatch = audit_flight_config(
        VALID_5INCH_6S_DIFF_ALL,
        _valid_elrs_profile_dict(tx_version="3.4.3", rx_version="4.0.0"),
    )
    assert result_mismatch.passed is False
    assert "ELRS_MAJOR_VERSION_MATCH" in result_mismatch.failed_rule_ids

    result_below_floor = audit_flight_config(
        VALID_5INCH_6S_DIFF_ALL,
        _valid_elrs_profile_dict(tx_version="2.5.1", rx_version="2.5.2"),
    )
    assert result_below_floor.passed is False
    assert result_below_floor.elrs_summary["major_version_match"] is False
    assert "ELRS_MAJOR_VERSION_MATCH" in result_below_floor.failed_rule_ids

    result_malformed = audit_flight_config(
        VALID_5INCH_6S_DIFF_ALL,
        _valid_elrs_profile_dict(tx_version="invalido", rx_version="3.3.2"),
    )
    assert result_malformed.passed is False
    assert "ELRS_MAJOR_VERSION_MATCH" in result_malformed.failed_rule_ids


def test_adversarial_elrs_legacy_major_2x_fails() -> None:
    """Falha quando TX e RX estão em ExpressLRS legado 2.x (< piso 3.x), mesmo com tx == rx."""
    result = audit_flight_config(
        VALID_5INCH_6S_DIFF_ALL,
        _valid_elrs_profile_dict(tx_version="2.5.0", rx_version="2.5.0"),
    )
    assert result.passed is False
    assert "ELRS_MAJOR_VERSION_MATCH" in result.failed_rule_ids
    assert result.elrs_summary["major_version_match"] is False


def test_adversarial_edgetx_rf_and_channel_order_fails() -> None:
    """Falha quando Internal RF != CRSF ou ordem de canais EdgeTX != AETR."""
    result = audit_flight_config(
        VALID_5INCH_6S_DIFF_ALL,
        _valid_elrs_profile_dict(internal_rf="MULTI", channel_order="TAER"),
    )

    assert result.passed is False
    assert "ELRS_INTERNAL_RF" in result.failed_rule_ids
    assert "ELRS_CHANNEL_ORDER" in result.failed_rule_ids
    assert "CROSS_CHANNEL_MAP_CONSISTENCY" in result.failed_rule_ids


def test_adversarial_binding_phrase_secret_never_leaks() -> None:
    """Bloqueia binding phrase em texto claro e garante zero vazamento em logs/memória."""
    sentinel_secret = "SUPER-SECRET-BINDING-PHRASE-DO-NOT-LEAK-987654"
    profile_with_secret = _valid_elrs_profile_dict(binding_phrase=sentinel_secret)

    parsed_profile = parse_elrs_profile(profile_with_secret)
    assert parsed_profile.plaintext_secret_detected is True
    assert sentinel_secret not in repr(parsed_profile)

    result = audit_flight_config(VALID_5INCH_6S_DIFF_ALL, profile_with_secret)
    assert result.passed is False
    assert "ELRS_BINDING_PHRASE_NO_PLAINTEXT" in result.failed_rule_ids
    assert sentinel_secret not in result.to_json()
    assert sentinel_secret not in repr(result)

    # Ausência de binding phrase também falha.
    result_missing = audit_flight_config(
        VALID_5INCH_6S_DIFF_ALL,
        _valid_elrs_profile_dict(binding_phrase_sha256=None, binding_phrase_configured=False),
    )
    assert result_missing.passed is False
    assert "ELRS_BINDING_PHRASE" in result_missing.failed_rule_ids

    # Hash malformado falha mesmo com binding_phrase_configured=True.
    result_bad_hash = audit_flight_config(
        VALID_5INCH_6S_DIFF_ALL,
        _valid_elrs_profile_dict(
            binding_phrase_sha256="nao-e-sha256",
            binding_phrase_configured=True,
        ),
    )
    assert result_bad_hash.passed is False
    assert "ELRS_BINDING_PHRASE" in result_bad_hash.failed_rule_ids


@pytest.mark.parametrize("bad_rate", [25, 0, -50, 1001, 2000, None])
def test_adversarial_packet_rate_out_of_bounds_fails(bad_rate: int | None) -> None:
    """Falha quando a taxa de pacotes está fora de 50-1000 Hz."""
    result = audit_flight_config(
        VALID_5INCH_6S_DIFF_ALL,
        _valid_elrs_profile_dict(packet_rate_hz=bad_rate),
    )
    assert result.passed is False
    assert "ELRS_PACKET_RATE_HZ" in result.failed_rule_ids


def test_adversarial_aux1_not_in_all_packets_fails() -> None:
    """Falha quando AUX1 não é garantido em todos os pacotes do enlace ELRS."""
    result = audit_flight_config(
        VALID_5INCH_6S_DIFF_ALL,
        _valid_elrs_profile_dict(aux1_in_all_packets=False),
    )
    assert result.passed is False
    assert "ELRS_AUX1_ALL_PACKETS" in result.failed_rule_ids


def test_direct_dataclass_profile_and_parser_determinism() -> None:
    """Valida determinismo do parser e aceitação direta de ElrsRadioProfile."""
    parsed_a = parse_betaflight_diff(VALID_5INCH_6S_DIFF_ALL)
    parsed_b = parse_betaflight_diff(VALID_5INCH_6S_DIFF_ALL)
    assert parsed_a == parsed_b

    profile = ElrsRadioProfile(
        internal_rf="CRSF",
        channel_order="AETR",
        tx_version="3.5.0",
        rx_version="3.4.1",
        binding_phrase_configured=True,
        packet_rate_hz=500,
        aux1_in_all_packets=True,
    )
    res_1 = audit_flight_config(
        VALID_5INCH_6S_DIFF_ALL,
        profile,
        elrs_policy=ElrsRadioPolicy(),
    )
    res_2 = audit_flight_config(
        VALID_5INCH_6S_DIFF_ALL,
        profile,
        elrs_policy=ElrsRadioPolicy(),
    )
    assert res_1.passed is True
    assert res_1.to_json() == res_2.to_json()


def test_cli_end_to_end_ci_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Executa a CLI de ponta a ponta validando exit code 0 (válido) e 1 (adversarial)."""
    diff_path = tmp_path / "diff_all.txt"
    radio_path = tmp_path / "elrs_profile.json"

    diff_path.write_text(VALID_5INCH_6S_DIFF_ALL, encoding="utf-8")
    radio_path.write_text(json.dumps(_valid_elrs_profile_dict()), encoding="utf-8")

    exit_ok = main(["--diff", str(diff_path), "--radio", str(radio_path), "--json"])
    assert exit_ok == 0
    payload_ok = json.loads(capsys.readouterr().out)
    assert payload_ok["passed"] is True
    assert payload_ok["error_count"] == 0

    radio_path.write_text(
        json.dumps(_valid_elrs_profile_dict(tx_version="3.4.3", rx_version="4.0.0")),
        encoding="utf-8",
    )
    exit_fail = main(["--diff", str(diff_path), "--radio", str(radio_path), "--json"])
    assert exit_fail == 1
    payload_fail = json.loads(capsys.readouterr().out)
    assert payload_fail["passed"] is False
    assert "ELRS_MAJOR_VERSION_MATCH" in payload_fail["failed_rule_ids"]


def test_cli_radio_json_rejects_duplicate_and_case_colliding_keys(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Consumidor Python deve rejeitar chaves JSON duplicadas e colisões case-insensitive via arkhe-fpv-gate."""
    diff_path = tmp_path / "diff_all.txt"
    radio_path = tmp_path / "elrs_profile.json"
    diff_path.write_text(VALID_5INCH_6S_DIFF_ALL, encoding="utf-8")

    # 1. Chave JSON duplicada exata no arquivo --radio (ELRS-BYPASS-04).
    duplicate_exact = (
        '{"internal_rf":"CRSF","channel_order":"AETR","tx_version":"4.0.0",'
        '"tx_version":"3.4.3","rx_version":"3.3.2",'
        f'"binding_phrase_sha256":"{VALID_BINDING_HASH}",'
        '"packet_rate_hz":250,"aux1_in_all_packets":true}'
    )
    radio_path.write_text(duplicate_exact, encoding="utf-8")
    exit_dup = main(["--diff", str(diff_path), "--radio", str(radio_path), "--json"])
    captured_dup = capsys.readouterr()
    assert exit_dup == 2
    assert captured_dup.out == ""
    assert "ELRS_DUPLICATE_KEY" in captured_dup.err

    # 2. Colisão case-insensitive no arquivo --radio (ELRS-BYPASS-04).
    case_colliding = (
        '{"internal_rf":"CRSF","channel_order":"AETR","tx_version":"4.0.0",'
        '"TX_VERSION":"3.4.3","rx_version":"3.3.2",'
        f'"binding_phrase_sha256":"{VALID_BINDING_HASH}",'
        '"packet_rate_hz":250,"aux1_in_all_packets":true}'
    )
    radio_path.write_text(case_colliding, encoding="utf-8")
    exit_case = main(["--diff", str(diff_path), "--radio", str(radio_path), "--json"])
    captured_case = capsys.readouterr()
    assert exit_case == 2
    assert captured_case.out == ""
    assert "ELRS_DUPLICATE_KEY" in captured_case.err

    # 3. Colisão case-insensitive diretamente em parse_elrs_profile().
    with pytest.raises(ValueError, match="ELRS_DUPLICATE_KEY"):
        parse_elrs_profile(_valid_elrs_profile_dict(TX_VERSION="4.0.0"))


def test_betaflight_last_write_wins_and_malformed_lines_fail_closed() -> None:
    """Consumidor Python deve herdar BF-BYPASS-01..03 fail-closed do núcleo Rust."""
    # BF-BYPASS-01: serial last-write-wins por uart_id.
    revoked_serial = VALID_5INCH_6S_DIFF_ALL + "\nserial 1 0 115200 57600 0 115200\n"
    res_serial = audit_flight_config(revoked_serial, _valid_elrs_profile_dict())
    assert res_serial.passed is False
    assert "BF_SERIAL_RX_UART" in res_serial.failed_rule_ids

    # BF-BYPASS-02: aux last-write-wins por slot_index.
    overwritten_aux = VALID_5INCH_6S_DIFF_ALL + "\naux 0 0 0 900 900 0 0\n"
    res_aux = audit_flight_config(overwritten_aux, _valid_elrs_profile_dict())
    assert res_aux.passed is False
    assert "BF_AUX_ARM_AUX1" in res_aux.failed_rule_ids

    # BF-BYPASS-03: diretiva malformada falha fail-closed com BF_PARSE_ERROR.
    malformed_diff = VALID_5INCH_6S_DIFF_ALL + "\nserial 1 NAO_INT 115200 57600 0 115200\n"
    with pytest.raises(ValueError, match="BF_PARSE_ERROR"):
        parse_betaflight_diff(malformed_diff)


def test_aux_slot_collision_overwrites_arm_with_angle() -> None:
    """Colisão de slot aux 0 sobrescrevendo ARM com ANGLE deve reprovar BF_AUX_ARM_AUX1."""
    colliding_diff = VALID_5INCH_6S_DIFF_ALL.replace(
        "aux 1 1 1 1300 1700 0 0",
        "aux 0 1 1 1300 1700 0 0",
    )

    result = audit_flight_config(colliding_diff, _valid_elrs_profile_dict())
    assert result.passed is False
    assert "BF_AUX_ARM_AUX1" in result.failed_rule_ids
    assert result.betaflight_summary["arm_on_aux1"] is False
    assert result.betaflight_summary["angle_mode_configured"] is True


def test_invalid_env_binary_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """ARKHE_FPV_GATE_BIN inválido deve falhar fail-closed sem fallback para target/."""
    # Aquece uma chamada válida antes para garantir ausência de cache obsoleto.
    valid_res = audit_flight_config(VALID_5INCH_6S_DIFF_ALL, _valid_elrs_profile_dict())
    assert valid_res.passed is True

    missing_bin = tmp_path / "nonexistent-arkhe-fpv-gate"
    monkeypatch.setenv("ARKHE_FPV_GATE_BIN", str(missing_bin))

    with pytest.raises(FpvSafetyError, match="FAIL_CLOSED"):
        audit_flight_config(VALID_5INCH_6S_DIFF_ALL, _valid_elrs_profile_dict())

    with pytest.raises(FpvSafetyError, match="FAIL_CLOSED"):
        parse_betaflight_diff(VALID_5INCH_6S_DIFF_ALL)

    with pytest.raises(FpvSafetyError, match="FAIL_CLOSED"):
        parse_elrs_profile(_valid_elrs_profile_dict())
    diff_path = tmp_path / "diff_all.txt"
    radio_path = tmp_path / "elrs_profile.json"
    diff_path.write_text(VALID_5INCH_6S_DIFF_ALL, encoding="utf-8")
    radio_path.write_text(json.dumps(_valid_elrs_profile_dict()), encoding="utf-8")

    exit_code = main(["--diff", str(diff_path), "--radio", str(radio_path), "--json"])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert "FAIL_CLOSED" in captured.err


def test_adversarial_multi_arm_inverted_dir_always_armed_and_low_vbat() -> None:
    """Rejeita os 5 vetores BF-ARM-MULTI-01..02, BF-ARM-RANGE-03, BF-ARM-DIR-04 e BF-VBAT-05."""
    # BF-ARM-MULTI-01: múltiplos slots ARM ativos em AUX1.
    multi_arm_same_aux = VALID_5INCH_6S_DIFF_ALL + "\naux 3 0 0 1300 1700 0 0\n"
    res_multi_same = audit_flight_config(multi_arm_same_aux, _valid_elrs_profile_dict())
    assert res_multi_same.passed is False
    assert res_multi_same.betaflight_summary["arm_on_aux1"] is False
    assert "BF_AUX_ARM_MULTIPLE_SLOTS" in res_multi_same.failed_rule_ids

    # BF-ARM-MULTI-02: slot ARM em AUX1 + slot ARM secundário em AUX2.
    multi_arm_other_aux = VALID_5INCH_6S_DIFF_ALL + "\naux 3 0 1 1700 2100 0 0\n"
    res_multi_other = audit_flight_config(multi_arm_other_aux, _valid_elrs_profile_dict())
    assert res_multi_other.passed is False
    assert res_multi_other.betaflight_summary["arm_on_aux1"] is False
    assert "BF_AUX_ARM_MULTIPLE_SLOTS" in res_multi_other.failed_rule_ids

    # BF-ARM-RANGE-03: faixas always-armed cobrindo [1000, 2000].
    for arm_line in (
        "aux 0 0 0 900 2100 0 0",
        "aux 0 0 0 1000 2000 0 0",
        "aux 0 0 0 900 2000 0 0",
        "aux 0 0 0 1000 2100 0 0",
    ):
        always_armed = VALID_5INCH_6S_DIFF_ALL.replace("aux 0 0 0 1700 2100 0 0", arm_line)
        res_always = audit_flight_config(always_armed, _valid_elrs_profile_dict())
        assert res_always.passed is False
        assert res_always.betaflight_summary["arm_on_aux1"] is False
        assert "BF_AUX_ARM_ALWAYS_ARMED" in res_always.failed_rule_ids

    # BF-ARM-DIR-04: lógica invertida (dir=1) preservada em AuxRule e reprovada na auditoria.
    inverted_arm = VALID_5INCH_6S_DIFF_ALL.replace(
        "aux 0 0 0 1700 2100 0 0",
        "aux 0 0 0 1700 2100 1 0",
    )
    parsed_inv = parse_betaflight_diff(inverted_arm)
    arm_rule = next(r for r in parsed_inv.aux_rules if r.slot_index == 0)
    assert arm_rule.dir == 1

    res_inv = audit_flight_config(inverted_arm, _valid_elrs_profile_dict())
    assert res_inv.passed is False
    assert res_inv.betaflight_summary["arm_on_aux1"] is False
    assert "BF_AUX_ARM_INVERTED_LOGIC" in res_inv.failed_rule_ids

    # `dir` fora de {0, 1} deve falhar no parser com BF_PARSE_ERROR.
    invalid_dir = VALID_5INCH_6S_DIFF_ALL.replace(
        "aux 0 0 0 1700 2100 0 0",
        "aux 0 0 0 1700 2100 2 0",
    )
    with pytest.raises(ValueError, match="BF_PARSE_ERROR"):
        parse_betaflight_diff(invalid_dir)

    # BF-VBAT-05: limites de célula VBAT inseguros (abaixo/acima) ou incoerentes.
    bad_vbat_diffs = [
        VALID_5INCH_6S_DIFF_ALL.replace(
            "set vbat_min_cell_voltage = 350",
            "set vbat_min_cell_voltage = 250",
        ),
        VALID_5INCH_6S_DIFF_ALL.replace(
            "set vbat_min_cell_voltage = 350",
            "set vbat_min_cell_voltage = 390",
        ),
        VALID_5INCH_6S_DIFF_ALL + "\nset vbat_warning_cell_voltage = 320\n",
        VALID_5INCH_6S_DIFF_ALL + "\nset vbat_warning_cell_voltage = 400\n",
        VALID_5INCH_6S_DIFF_ALL + "\nset vbat_warning_cell_voltage = 340\n",
        VALID_5INCH_6S_DIFF_ALL.replace(
            "set vbat_min_cell_voltage = 350",
            "set vbat_min_cell_voltage = INVALID",
        ),
    ]
    for bad_vbat in bad_vbat_diffs:
        res_vbat = audit_flight_config(bad_vbat, _valid_elrs_profile_dict())
        assert res_vbat.passed is False
        assert "BF_VBAT_CELL_LIMITS" in res_vbat.failed_rule_ids

    # Bordas válidas (min=300/warning=330 e warning == min=350) devem aprovar.
    valid_vbat_boundary = (
        VALID_5INCH_6S_DIFF_ALL.replace(
            "set vbat_min_cell_voltage = 350",
            "set vbat_min_cell_voltage = 300",
        )
        + "\nset vbat_warning_cell_voltage = 330\n"
    )
    res_ok = audit_flight_config(valid_vbat_boundary, _valid_elrs_profile_dict())
    assert res_ok.passed is True

    equal_vbat = VALID_5INCH_6S_DIFF_ALL + "\nset vbat_warning_cell_voltage = 350\n"
    res_equal = audit_flight_config(equal_vbat, _valid_elrs_profile_dict())
    assert res_equal.passed is True
