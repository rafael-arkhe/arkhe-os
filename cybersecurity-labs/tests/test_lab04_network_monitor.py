"""Testes unitários e negativos fail-closed do Lab 04 — Home Network Monitor."""

from __future__ import annotations

from pathlib import Path

import pytest
from contracts.errors import ScopeViolationError
from contracts.schemas import NetworkDevice
from labs.lab04_network_monitor.monitor import HomeNetworkMonitor, parse_tshark_fields_output


def test_lab04_tracks_new_devices_mac_change_and_rootless_tshark_parse(tmp_path: Path) -> None:
    db_path = tmp_path / "network.db"
    monitor = HomeNetworkMonitor(
        authorized_cidr="192.168.10.0/24",
        db_path=db_path,
        authorized_interface="eth0",
    )

    tshark_sample = "192.168.10.10\taa:bb:cc:dd:ee:01\t22\n192.168.10.10\taa:bb:cc:dd:ee:01\t443\n"
    devices = parse_tshark_fields_output(tshark_sample, authorized_cidr="192.168.10.0/24")
    first = monitor.record_observation(devices, interface="eth0")
    assert len(first.alerts) == 1
    assert first.alerts[0].alert_type == "NEW_DEVICE"

    # Segunda observação com troca de MAC e nova porta 8080
    second = monitor.record_observation(
        [
            NetworkDevice(
                ip_address="192.168.10.10",
                mac_address="aa:bb:cc:dd:ee:ff",
                open_ports=(22, 443, 8080),
            )
        ],
        interface="eth0",
    )
    alert_types = {a.alert_type for a in second.alerts}
    assert {"MAC_CHANGED", "UNEXPECTED_PORTS"} == alert_types


def test_lab04_negative_blocks_out_of_scope_subnet_and_interface(tmp_path: Path) -> None:
    """Teste negativo fail-closed: rejeita IPs fora da sub-rede autorizada e interface não autorizada."""
    monitor = HomeNetworkMonitor(
        authorized_cidr="192.168.10.0/24",
        db_path=tmp_path / "network.db",
        authorized_interface="eth0",
    )

    with pytest.raises(ScopeViolationError, match="fora da sub-rede autorizada"):
        monitor.record_observation(
            [NetworkDevice(ip_address="8.8.8.8", mac_address="aa:bb:cc:dd:ee:01")]
        )

    with pytest.raises(ScopeViolationError, match="Interface"):
        monitor.record_observation(
            [NetworkDevice(ip_address="192.168.10.20", mac_address="aa:bb:cc:dd:ee:02")],
            interface="wlan9",
        )

    with pytest.raises(ScopeViolationError, match="fora da sub-rede autorizada"):
        parse_tshark_fields_output(
            "10.0.0.5\taa:bb:cc:dd:ee:01\t80\n", authorized_cidr="192.168.10.0/24"
        )
