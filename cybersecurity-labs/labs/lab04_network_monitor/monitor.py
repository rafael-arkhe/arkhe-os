"""Lab 04 — Home Network Monitor (Python + Linux + tshark sem root + SQLite).

Invariantes fail-closed:
- Escopo estrito à sub-rede (CIDR) e interface autorizadas; rejeita qualquer IP fora do escopo.
- Suporte a leitura de saídas/capturas tshark offline sem necessidade de privilégio root.
- Alerta determinístico para novos dispositivos, troca de MAC ou novas portas abertas.
"""

from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from contracts.errors import ScopeViolationError
from contracts.schemas import NetworkAlert, NetworkDevice, NetworkScanReport, Severity

_SQL_DIR = Path(__file__).resolve().parents[2] / "contracts" / "sql"
_DDL_PATH = _SQL_DIR / "network_sqlite.sql"
_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
_IFACE_RE = re.compile(r"^[a-zA-Z0-9_.\-]{1,32}$")


def parse_tshark_fields_output(tshark_output: str, *, authorized_cidr: str) -> list[NetworkDevice]:
    """Parseia saída tabulada do tshark (-T fields -e ip.src -e eth.src -e tcp.dstport).

    Opera exclusivamente sobre dados de captura já exportados/lidos sem privilégio root.
    Qualquer IP fora de authorized_cidr falha fechado com ScopeViolationError.
    """
    network = ipaddress.ip_network(authorized_cidr, strict=False)
    by_ip: dict[str, tuple[str, set[int]]] = {}

    for raw_line in tshark_output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        ip_str = parts[0].strip()
        mac_str = parts[1].strip().lower()
        port_str = parts[2].strip() if len(parts) >= 3 else ""

        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise ScopeViolationError(f"Endereço IP inválido na captura tshark: {ip_str}") from exc

        if ip_obj not in network:
            raise ScopeViolationError(
                f"Alvo fora da sub-rede autorizada {network} bloqueado (fail-closed): {ip_str}"
            )
        if not _MAC_RE.match(mac_str):
            raise ScopeViolationError(f"Endereço MAC inválido na captura tshark: {mac_str}")

        entry = by_ip.setdefault(ip_str, (mac_str, set()))
        if port_str.isdigit():
            port = int(port_str)
            if 1 <= port <= 65535:
                entry[1].add(port)

    return [
        NetworkDevice(
            ip_address=ip,
            mac_address=mac,
            open_ports=tuple(sorted(ports)),
        )
        for ip, (mac, ports) in sorted(by_ip.items())
    ]


class HomeNetworkMonitor:
    """Inventaria e monitora dispositivos em uma sub-rede autorizada usando SQLite."""

    def __init__(
        self,
        *,
        authorized_cidr: str,
        db_path: Path,
        authorized_interface: str = "eth0",
    ) -> None:
        if not _IFACE_RE.match(authorized_interface):
            raise ScopeViolationError(f"Nome de interface inválido: {authorized_interface}")
        try:
            self._network = ipaddress.ip_network(authorized_cidr, strict=False)
        except ValueError as exc:
            raise ScopeViolationError(f"Sub-rede CIDR inválida: {authorized_cidr}") from exc
        if self._network.prefixlen == 0:
            raise ScopeViolationError("Sub-rede 0.0.0.0/0 ou ::/0 proibida (fail-closed).")

        self._authorized_interface = authorized_interface
        self._db_path = db_path
        self._init_db()

    @property
    def authorized_cidr(self) -> str:
        return str(self._network)

    @property
    def authorized_interface(self) -> str:
        return self._authorized_interface

    def _init_db(self) -> None:
        ddl = _DDL_PATH.read_text(encoding="utf-8")
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self._db_path) as conn:
            conn.executescript(ddl)
            conn.commit()

    def validate_target_ip(self, ip_address: str, *, interface: str | None = None) -> None:
        """Valida que IP e interface pertencem ao escopo autorizado."""
        if interface is not None and interface != self._authorized_interface:
            raise ScopeViolationError(
                f"Interface '{interface}' fora do escopo autorizado '{self._authorized_interface}'."
            )
        try:
            ip_obj = ipaddress.ip_address(ip_address)
        except ValueError as exc:
            raise ScopeViolationError(f"Endereço IP inválido: {ip_address}") from exc

        if ip_obj not in self._network:
            raise ScopeViolationError(
                f"IP {ip_address} fora da sub-rede autorizada {self._network} (fail-closed)."
            )

    def record_observation(
        self,
        devices: Sequence[NetworkDevice],
        *,
        interface: str | None = None,
    ) -> NetworkScanReport:
        now = datetime.now(timezone.utc).isoformat()
        alerts: list[NetworkAlert] = []

        # Validação fail-closed de TODOS os dispositivos antes de gravar qualquer registro
        for dev in devices:
            self.validate_target_ip(dev.ip_address, interface=interface)
            if not _MAC_RE.match(dev.mac_address):
                raise ScopeViolationError(f"Endereço MAC inválido: {dev.mac_address}")
            for port in dev.open_ports:
                if not (1 <= port <= 65535):
                    raise ScopeViolationError(f"Porta TCP/UDP fora do intervalo válido: {port}")

        with sqlite3.connect(self._db_path) as conn:
            for dev in devices:
                mac_norm = dev.mac_address.lower()
                ports_sorted = sorted(set(dev.open_ports))
                row = conn.execute(
                    "SELECT mac_address, open_ports_json FROM network_devices WHERE ip_address = ?",
                    (dev.ip_address,),
                ).fetchone()

                if row is None:
                    alerts.append(
                        NetworkAlert(
                            alert_type="NEW_DEVICE",
                            severity=Severity.MEDIUM,
                            ip_address=dev.ip_address,
                            mac_address=mac_norm,
                            detail=f"Novo dispositivo detectado: {dev.ip_address} ({mac_norm}).",
                        )
                    )
                    conn.execute(
                        "INSERT INTO network_devices "
                        "(ip_address, mac_address, hostname, open_ports_json, first_seen, last_seen) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            dev.ip_address,
                            mac_norm,
                            dev.hostname,
                            json.dumps(ports_sorted),
                            now,
                            now,
                        ),
                    )
                else:
                    prev_mac, prev_ports_json = str(row[0]), str(row[1])
                    prev_ports = set(json.loads(prev_ports_json))
                    if prev_mac != mac_norm:
                        alerts.append(
                            NetworkAlert(
                                alert_type="MAC_CHANGED",
                                severity=Severity.HIGH,
                                ip_address=dev.ip_address,
                                mac_address=mac_norm,
                                detail=(
                                    f"Troca de MAC para {dev.ip_address}: {prev_mac} -> {mac_norm}."
                                ),
                            )
                        )
                    unexpected_ports = sorted(set(ports_sorted) - prev_ports)
                    if unexpected_ports:
                        alerts.append(
                            NetworkAlert(
                                alert_type="UNEXPECTED_PORTS",
                                severity=Severity.MEDIUM,
                                ip_address=dev.ip_address,
                                mac_address=mac_norm,
                                detail=(
                                    f"Novas portas detectadas em {dev.ip_address}: "
                                    f"{', '.join(str(p) for p in unexpected_ports)}."
                                ),
                            )
                        )
                    conn.execute(
                        "UPDATE network_devices "
                        "SET mac_address = ?, hostname = COALESCE(?, hostname), "
                        "open_ports_json = ?, last_seen = ? WHERE ip_address = ?",
                        (mac_norm, dev.hostname, json.dumps(ports_sorted), now, dev.ip_address),
                    )

            for alert in alerts:
                conn.execute(
                    "INSERT INTO network_alerts "
                    "(created_at, alert_type, severity, ip_address, mac_address, detail) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        now,
                        alert.alert_type,
                        alert.severity.value,
                        alert.ip_address,
                        alert.mac_address,
                        alert.detail,
                    ),
                )
            conn.commit()

        return NetworkScanReport(
            authorized_cidr=self.authorized_cidr,
            devices_seen=len(devices),
            alerts=tuple(alerts),
        )
