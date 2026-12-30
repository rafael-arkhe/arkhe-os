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
    BF_PARSE_ERROR,
    ELRS_DUPLICATE_KEY,
    BetaflightDiffPolicy,
    DuplicateJsonKeyError,
    ElrsRadioPolicy,
    ElrsRadioProfile,
    FlightConfigAuditResult,
    audit_flight_config,
    load_strict_json,
    main,
    parse_betaflight_diff,
    parse_elrs_profile,
)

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
    """Falha em mismatch de versão major ExpressLRS (3.x vs 4.x) ou versão inválida."""
    result_mismatch = audit_flight_config(
        VALID_5INCH_6S_DIFF_ALL,
        _valid_elrs_profile_dict(tx_version="3.4.3", rx_version="4.0.0"),
    )
    assert result_mismatch.passed is False
    assert "ELRS_MAJOR_VERSION_MATCH" in result_mismatch.failed_rule_ids

    result_malformed = audit_flight_config(
        VALID_5INCH_6S_DIFF_ALL,
        _valid_elrs_profile_dict(tx_version="invalido", rx_version="3.3.2"),
    )
    assert result_malformed.passed is False
    assert "ELRS_MAJOR_VERSION_MATCH" in result_malformed.failed_rule_ids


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


def test_serial_and_aux_last_write_wins_disables_previous_rule() -> None:
    """Semântica last-write-wins do Betaflight CLI deve desabilitar regras sobrescritas."""
    overwritten_diff = VALID_5INCH_6S_DIFF_ALL.replace(
        "serial 1 64 115200 57600 0 115200",
        "serial 1 64 115200 57600 0 115200\nserial 1 0 115200 57600 0 115200",
    ).replace(
        "aux 0 0 0 1700 2100 0 0",
        "aux 0 0 0 1700 2100 0 0\naux 0 0 0 900 900 0 0",
    )

    result = audit_flight_config(overwritten_diff, _valid_elrs_profile_dict())
    assert result.passed is False
    assert "BF_SERIAL_RX_UART" in result.failed_rule_ids
    assert "BF_AUX_ARM_AUX1" in result.failed_rule_ids
    assert result.betaflight_summary["serial_rx_uarts"] == []
    assert result.betaflight_summary["arm_on_aux1"] is False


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


def test_malformed_serial_and_aux_lines_fail_closed() -> None:
    """Linhas malformadas em diretivas serial e aux devem falhar fechado com BF_PARSE_ERROR."""
    malformed_serial_diff = VALID_5INCH_6S_DIFF_ALL + "\nserial 1 invalid 115200 57600 0 115200\n"
    res_serial = audit_flight_config(malformed_serial_diff, _valid_elrs_profile_dict())
    assert res_serial.passed is False
    assert BF_PARSE_ERROR in res_serial.failed_rule_ids
    assert len(res_serial.betaflight_summary["parse_errors"]) == 1

    malformed_aux_diff = VALID_5INCH_6S_DIFF_ALL + "\naux 0 0 0 nope 2100 0 0\naux 3 1\n"
    res_aux = audit_flight_config(malformed_aux_diff, _valid_elrs_profile_dict())
    assert res_aux.passed is False
    assert BF_PARSE_ERROR in res_aux.failed_rule_ids
    assert len(res_aux.betaflight_summary["parse_errors"]) == 2

    parsed = parse_betaflight_diff(malformed_aux_diff)
    assert len(parsed.parse_errors) == 2


def test_cli_radio_json_rejects_duplicate_and_case_colliding_keys(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI --radio e parser devem rejeitar chaves JSON duplicadas ou com colisão de caixa."""
    diff_path = tmp_path / "diff_all.txt"
    radio_path = tmp_path / "elrs_profile.json"
    diff_path.write_text(VALID_5INCH_6S_DIFF_ALL, encoding="utf-8")

    # 1. Chave duplicada exata no JSON.
    duplicate_json = (
        "{\n"
        '  "internal_rf": "CRSF",\n'
        '  "internal_rf": "MULTI",\n'
        '  "channel_order": "AETR",\n'
        '  "tx_version": "3.4.3",\n'
        '  "rx_version": "3.3.2",\n'
        f'  "binding_phrase_sha256": "{VALID_BINDING_HASH}",\n'
        '  "packet_rate_hz": 250,\n'
        '  "aux1_in_all_packets": true\n'
        "}\n"
    )
    with pytest.raises(DuplicateJsonKeyError) as dup_exc:
        load_strict_json(duplicate_json)
    assert dup_exc.value.duplicate_keys == ("internal_rf",)

    radio_path.write_text(duplicate_json, encoding="utf-8")
    exit_dup = main(["--diff", str(diff_path), "--radio", str(radio_path), "--json"])
    assert exit_dup != 0
    payload_dup = json.loads(capsys.readouterr().out)
    assert payload_dup["passed"] is False
    assert ELRS_DUPLICATE_KEY in payload_dup["failed_rule_ids"]
    assert payload_dup["elrs_summary"]["duplicate_keys"] == ["internal_rf"]

    # 2. Colisão case-insensitive via JSON na CLI --radio.
    case_colliding_json = (
        "{\n"
        '  "internal_rf": "CRSF",\n'
        '  "INTERNAL_RF": "MULTI",\n'
        '  "channel_order": "AETR",\n'
        '  "tx_version": "3.4.3",\n'
        '  "rx_version": "3.3.2",\n'
        f'  "binding_phrase_sha256": "{VALID_BINDING_HASH}",\n'
        '  "packet_rate_hz": 250,\n'
        '  "aux1_in_all_packets": true\n'
        "}\n"
    )
    radio_path.write_text(case_colliding_json, encoding="utf-8")
    exit_case = main(["--diff", str(diff_path), "--radio", str(radio_path), "--json"])
    assert exit_case != 0
    payload_case = json.loads(capsys.readouterr().out)
    assert payload_case["passed"] is False
    assert ELRS_DUPLICATE_KEY in payload_case["failed_rule_ids"]
    assert payload_case["elrs_summary"]["duplicate_keys"] == ["internal_rf"]

    # 3. Colisão case-insensitive direta em dicionário Python via parse_elrs_profile().
    colliding_dict = _valid_elrs_profile_dict(INTERNAL_RF="MULTI")
    parsed_profile = parse_elrs_profile(colliding_dict)
    assert parsed_profile.duplicate_keys == ("internal_rf",)
    res_direct = audit_flight_config(VALID_5INCH_6S_DIFF_ALL, colliding_dict)
    assert res_direct.passed is False
    assert ELRS_DUPLICATE_KEY in res_direct.failed_rule_ids
