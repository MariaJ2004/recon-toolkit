#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PortScope · Escáner de puertos TCP
==================================

Escáner de puertos TCP por conexión completa (connect scan) con
reconocimiento opcional del servicio y banner grabbing. Usa únicamente
la biblioteca estándar de Python 3.9+.

Autor: María José Clavijo Rodríguez
Uso:   python3 port_scanner.py 192.168.1.10 --authorized
       python3 port_scanner.py ejemplo.com -p 1-1024 --banner --json

Aviso legal: escanear sistemas sin autorización es ilegal en la mayoría
de países. Usa esta herramienta únicamente sobre equipos propios o con
permiso explícito por escrito. El flag --authorized es obligatorio.
"""

from __future__ import annotations

import argparse
import csv
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Iterable

__version__ = "2.0.0"

#: Puertos más comunes para un reconocimiento rápido.
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389,
    443, 445, 587, 993, 995, 1433, 1521, 1723, 2049, 3306, 3389,
    5432, 5900, 5985, 6379, 8000, 8080, 8081, 8443, 8888, 9000,
    9090, 9200, 27017,
]

#: Nombres amigables para servicios que getservbyport no siempre resuelve.
SERVICE_HINTS = {
    22: "ssh", 80: "http", 443: "https", 445: "microsoft-ds",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 6379: "redis",
    8080: "http-alt", 8443: "https-alt", 27017: "mongodb",
    9200: "elasticsearch", 5900: "vnc", 1433: "mssql",
}


class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    CYAN = "\033[36m"
    GREY = "\033[90m"

    @classmethod
    def disable(cls) -> None:
        for name in dir(cls):
            if name.isupper():
                setattr(cls, name, "")


@dataclass
class PortResult:
    port: int
    state: str = "closed"
    service: str = ""
    banner: str = ""
    latency_ms: float = 0.0


@dataclass
class ScanReport:
    host: str
    ip: str = ""
    started: str = ""
    duration_s: float = 0.0
    scanned: int = 0
    ports: list[PortResult] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Puertos
# ---------------------------------------------------------------------------


def parse_ports(spec: str) -> list[int]:
    """Acepta 'top', '80', '22,80,443', '1-1024' o combinaciones."""
    spec = spec.strip().lower()
    if spec == "top":
        return sorted(TOP_PORTS)

    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, _, end = chunk.partition("-")
            try:
                first, last = int(start), int(end)
            except ValueError:
                raise argparse.ArgumentTypeError(f"rango inválido: {chunk}")
            if first > last:
                first, last = last, first
            ports.update(range(first, last + 1))
        else:
            try:
                ports.add(int(chunk))
            except ValueError:
                raise argparse.ArgumentTypeError(f"puerto inválido: {chunk}")

    invalid = [p for p in ports if not 0 < p < 65536]
    if invalid:
        raise argparse.ArgumentTypeError(f"fuera de rango: {invalid[:5]}")
    return sorted(ports)


def service_name(port: int) -> str:
    if port in SERVICE_HINTS:
        return SERVICE_HINTS[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "desconocido"


# ---------------------------------------------------------------------------
# Escaneo
# ---------------------------------------------------------------------------


def grab_banner(sock: socket.socket, port: int) -> str:
    """Intenta leer un banner sin bloquear demasiado."""
    try:
        sock.settimeout(1.5)
        if port in (80, 8000, 8080, 8888):
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        data = sock.recv(512)
        text = data.decode("utf-8", "replace").strip().replace("\r", " ")
        return " ".join(text.split())[:80]
    except (socket.timeout, OSError):
        return ""


def scan_port(host: str, port: int, timeout: float, banner: bool) -> PortResult:
    result = PortResult(port=port, service=service_name(port))
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            result.latency_ms = (time.perf_counter() - start) * 1000
            result.state = "open"
            if banner:
                result.banner = grab_banner(sock, port)
    except (socket.timeout, ConnectionRefusedError, OSError):
        result.state = "closed"
    return result


# ---------------------------------------------------------------------------
# Presentación y exportación
# ---------------------------------------------------------------------------


def print_banner() -> None:
    print(
        f"{C.GREEN}{C.BOLD}"
        "\n  ██████╗  ██████╗ ██████╗ ████████╗███████╗ ██████╗ ██████╗ ██████╗ ███████╗\n"
        "  ██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝██╔════╝██╔════╝██╔═══██╗██╔══██╗██╔════╝\n"
        "  ██████╔╝██║   ██║██████╔╝   ██║   ███████╗██║     ██║   ██║██████╔╝█████╗  \n"
        "  ██╔═══╝ ██║   ██║██╔══██╗   ██║   ╚════██║██║     ██║   ██║██╔═══╝ ██╔══╝  \n"
        "  ██║     ╚██████╔╝██║  ██║   ██║   ███████║╚██████╗╚██████╔╝██║     ███████╗\n"
        "  ╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚══════╝ ╚═════╝ ╚═════╝ ╚═╝     ╚══════╝\n"
        f"{C.RESET}"
        f"  {C.GREY}Escáner TCP · v{__version__} · María José Clavijo Rodríguez{C.RESET}\n"
        f"  {C.YELLOW}Uso ético: solo equipos propios o con autorización.{C.RESET}"
    )


def export(report: ScanReport, base: str | None, as_json: bool, as_csv: bool) -> None:
    if not base:
        return
    data = asdict(report)

    if as_json:
        path = base + ".json"
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=2)
        print(f" {C.GREEN}[+]{C.RESET} JSON: {path}")

    if as_csv:
        path = base + ".csv"
        with open(path, "w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["host", "ip", "puerto", "estado", "servicio", "banner", "latencia_ms"])
            for item in report.ports:
                writer.writerow(
                    [report.host, report.ip, item.port, item.state,
                     item.service, item.banner, f"{item.latency_ms:.1f}"]
                )
        print(f" {C.GREEN}[+]{C.RESET} CSV : {path}")


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="port_scanner.py",
        description="Escáner de puertos TCP con detección de servicio y banner grabbing.",
        epilog="Ejemplo: python3 port_scanner.py ejemplo.com -p top --banner --authorized",
    )
    parser.add_argument("host", help="IP o nombre de host a escanear")
    parser.add_argument("-p", "--ports", default="top",
                        help="'top', '80', '22,80,443' o '1-1024' (por defecto: top)")
    parser.add_argument("-t", "--threads", type=int, default=200, help="Hilos (200)")
    parser.add_argument("--timeout", type=float, default=1.0, help="Timeout por puerto (1.0 s)")
    parser.add_argument("--banner", action="store_true", help="Intentar banner grabbing")
    parser.add_argument("-o", "--output", help="Ruta base del reporte (sin extensión)")
    parser.add_argument("--json", action="store_true", help="Exportar a JSON")
    parser.add_argument("--csv", action="store_true", help="Exportar a CSV")
    parser.add_argument("--no-color", action="store_true", help="Desactivar colores")
    parser.add_argument("--authorized", action="store_true",
                        help="Confirmo que tengo autorización para escanear este objetivo")
    parser.add_argument("--version", action="version", version=f"PortScope {__version__}")
    args = parser.parse_args(argv)

    if not args.authorized:
        parser.error(
            "debes confirmar la autorización con --authorized.\n"
            "Escanea solo sistemas propios o con permiso explícito."
        )

    if args.output and not (args.json or args.csv):
        args.json = args.csv = True

    try:
        args.port_list = parse_ports(args.ports)
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))

    return args


def main(argv: Iterable[str] | None = None) -> int:
    args = parse_args(argv)
    # Evita problemas de codificación en consolas de Windows (cp1252).
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass
    if args.no_color or not sys.stdout.isatty():
        C.disable()

    print_banner()

    # Resolver el objetivo
    try:
        ip = socket.gethostbyname(args.host)
    except socket.gaierror:
        sys.exit(f" {C.RED}[x]{C.RESET} No se pudo resolver el host: {args.host}")

    ports = args.port_list
    print(f"\n {C.CYAN}{C.BOLD}Objetivo{C.RESET}  : {args.host} ({ip})")
    print(f" {C.CYAN}{C.BOLD}Puertos {C.RESET}  : {len(ports)}")
    print(f" {C.CYAN}{C.BOLD}Hilos   {C.RESET}  : {args.threads}")

    report = ScanReport(
        host=args.host,
        ip=ip,
        started=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        scanned=len(ports),
    )

    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        futures = [pool.submit(scan_port, ip, p, args.timeout, args.banner) for p in ports]
        for future in as_completed(futures):
            result = future.result()
            report.ports.append(result)

    report.duration_s = round(time.perf_counter() - start, 2)
    report.ports.sort(key=lambda item: item.port)
    open_ports = [item for item in report.ports if item.state == "open"]

    print(f"\n {C.BOLD}Puertos abiertos{C.RESET}")
    if not open_ports:
        print(f"  {C.YELLOW}[!]{C.RESET} Ninguno de los {len(ports)} puertos está abierto.")
    else:
        print(f"  {'PUERTO':<8}{'SERVICIO':<16}{'LATENCIA':<11}BANNER")
        for item in open_ports:
            line = f"  {C.GREEN}{item.port:<8}{C.RESET}{item.service:<16}" \
                   f"{item.latency_ms:>6.1f} ms  {C.GREY}{item.banner}{C.RESET}"
            print(line)

    print(f"\n {C.GREY}Completado en {report.duration_s} s · "
          f"{len(open_ports)} abierto(s) de {len(ports)}{C.RESET}")

    export(report, args.output, args.json, args.csv)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
