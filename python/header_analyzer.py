#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HeaderScope Â· Analizador de cabeceras HTTP de seguridad
=======================================================

EvalÃºa las cabeceras de seguridad de uno o varios dominios, revisa la
polÃ­tica CORS, detecta fuga de informaciÃ³n del servidor y calcula una
puntuaciÃ³n (0-100) con calificaciÃ³n de la A a la F.

Autor: MarÃ­a JosÃ© Clavijo RodrÃ­guez
Uso:   python3 header_analyzer.py https://ejemplo.com
       python3 header_analyzer.py -f dominios.txt -o informes/scan

Sin dependencias externas: solo biblioteca estÃ¡ndar de Python 3.9+.

Aviso legal: Ãºsalo Ãºnicamente sobre dominios propios o con autorizaciÃ³n
por escrito. El acceso no autorizado a sistemas es delito.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Iterable

__version__ = "2.0.0"

# ---------------------------------------------------------------------------
# ConfiguraciÃ³n
# ---------------------------------------------------------------------------

#: Cabecera -> (peso sobre 100, recomendaciÃ³n de remediaciÃ³n)
SECURITY_HEADERS: dict[str, tuple[int, str]] = {
    "Strict-Transport-Security": (
        20,
        "Fuerza HTTPS. Usa: max-age=31536000; includeSubDomains; preload",
    ),
    "Content-Security-Policy": (
        20,
        "Restringe el origen de scripts y estilos. Empieza con: default-src 'self'",
    ),
    "X-Frame-Options": (
        10,
        "Evita clickjacking. Usa: DENY o SAMEORIGIN",
    ),
    "X-Content-Type-Options": (
        10,
        "Evita el MIME sniffing. Usa: nosniff",
    ),
    "Referrer-Policy": (
        10,
        "Limita la fuga de URLs. Usa: strict-origin-when-cross-origin",
    ),
    "Permissions-Policy": (
        10,
        "Desactiva APIs del navegador que no necesites (camera, microphone, geolocation...).",
    ),
    "Cross-Origin-Opener-Policy": (
        5,
        "AÃ­sla el contexto de navegaciÃ³n. Usa: same-origin",
    ),
    "Cross-Origin-Resource-Policy": (
        5,
        "Evita fugas entre orÃ­genes. Usa: same-origin",
    ),
}

#: Cabeceras que revelan tecnologÃ­a/versiÃ³n y facilitan el fingerprinting.
DISCLOSURE_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator")

GRADES = ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F"))

DEFAULT_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36 HeaderScope/2.0"
)

# ---------------------------------------------------------------------------
# Color
# ---------------------------------------------------------------------------


class C:
    """CÃ³digos ANSI. Se vacÃ­an si la salida no es una terminal."""

    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    GREY = "\033[90m"

    @classmethod
    def disable(cls) -> None:
        for name in dir(cls):
            if name.isupper():
                setattr(cls, name, "")


def colorize(enabled: bool) -> None:
    if not enabled:
        C.disable()


# ---------------------------------------------------------------------------
# Modelo de datos
# ---------------------------------------------------------------------------


@dataclass
class HostResult:
    target: str
    url: str = ""
    status: int = 0
    grade: str = "-"
    score: int = 0
    cors: str = "no evaluable"
    server: str = ""
    present: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    disclosure: list[str] = field(default_factory=list)
    all_headers: dict[str, str] = field(default_factory=dict)
    error: str = ""


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------


def normalize_target(value: str) -> str:
    """'' -> URL con esquema. Acepta 'dominio.com' o 'https://dominio.com/ruta'."""
    value = value.strip()
    if not value:
        return ""
    if not re.match(r"^https?://", value, re.IGNORECASE):
        value = "https://" + value
    return value


def build_opener(insecure: bool) -> urllib.request.OpenerDirector:
    context = ssl.create_default_context()
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context),
        urllib.request.HTTPRedirectHandler(),
    )


def request_headers(
    opener: urllib.request.OpenerDirector,
    url: str,
    timeout: float,
    user_agent: str,
    method: str = "GET",
) -> tuple[int, object, str]:
    """Hace la peticiÃ³n y devuelve (status, cabeceras, url_final)."""
    req = urllib.request.Request(
        url,
        method=method,
        headers={
            "User-Agent": user_agent,
            "Accept": "*/*",
            "Accept-Language": "es-ES,es;q=0.9,en;q=0.8",
            # Se envÃ­a Origin para provocar una respuesta CORS real.
            "Origin": "https://origen-de-prueba.example",
        },
    )
    with opener.open(req, timeout=timeout) as response:
        if method == "GET":
            response.read(2048)  # solo el inicio del cuerpo
        return response.status, response.headers, response.geturl()


def evaluate_cors(headers) -> str:
    origin = headers.get("Access-Control-Allow-Origin")
    credentials = str(headers.get("Access-Control-Allow-Credentials", "")).lower() == "true"

    if not origin:
        return "sin cabeceras CORS"
    origin = origin.strip()
    if origin == "*" and credentials:
        return "CRITICO: comodin '*' con credenciales"
    if origin == "*":
        return "permisivo (*)"
    return f"restringido ({origin})"


def grade_for(score: int) -> str:
    for threshold, letter in GRADES:
        if score >= threshold:
            return letter
    return "F"


def analyze(target: str, args: argparse.Namespace) -> HostResult:
    result = HostResult(target=target)
    opener = build_opener(args.insecure)

    urls: list[str] = [normalize_target(target)]
    # Si el usuario no fijÃ³ esquema, se prueba tambiÃ©n http si https falla.
    if not re.match(r"^https?://", target.strip(), re.IGNORECASE):
        urls.append("http://" + target.strip())

    headers = None
    for url in urls:
        try:
            status, headers, final_url = request_headers(
                opener, url, args.timeout, args.user_agent
            )
        except urllib.error.HTTPError as exc:  # 4xx/5xx siguen teniendo cabeceras
            status, headers, final_url = exc.code, exc.headers, url
        except Exception as exc:  # noqa: BLE001 - se reporta el error tal cual
            result.error = f"{type(exc).__name__}: {exc}"
            continue

        result.url = final_url
        result.status = status
        break

    if headers is None:
        result.grade = "?"
        result.cors = "no evaluable"
        return result

    # --- Cabeceras de seguridad -------------------------------------------
    score = 0
    for name, (weight, _hint) in SECURITY_HEADERS.items():
        if headers.get(name):
            result.present.append(name)
            score += weight
        else:
            result.missing.append(name)

    result.score = score
    result.grade = grade_for(score)

    # --- Fuga de informaciÃ³n ---------------------------------------------
    result.server = headers.get("Server", "") or ""
    for name in DISCLOSURE_HEADERS:
        value = headers.get(name)
        if value:
            result.disclosure.append(f"{name}: {value}")

    # --- CORS --------------------------------------------------------------
    try:
        _status, cors_headers, _url = request_headers(
            opener, result.url, args.timeout, args.user_agent, method="OPTIONS"
        )
        result.cors = evaluate_cors(cors_headers)
    except urllib.error.HTTPError as exc:
        result.cors = evaluate_cors(exc.headers)
    except Exception:  # noqa: BLE001 - CORS es informativo, no crÃ­tico
        result.cors = evaluate_cors(headers)

    if args.verbose:
        result.all_headers = dict(headers.items())

    return result


# ---------------------------------------------------------------------------
# PresentaciÃ³n
# ---------------------------------------------------------------------------

def grade_color(grade: str) -> str:
    """Se resuelve en tiempo de ejecuciÃ³n para respetar --no-color."""
    return {
        "A": C.GREEN,
        "B": C.GREEN,
        "C": C.YELLOW,
        "D": C.YELLOW,
        "F": C.RED,
        "?": C.GREY,
        "-": C.GREY,
    }.get(grade, C.GREY)


def print_result(res: HostResult, verbose: bool = False) -> None:
    line = "â”€" * 66
    print(f"\n{C.CYAN}{line}{C.RESET}")
    print(f"{C.BOLD}{C.CYAN} OBJETIVO{C.RESET}  {res.target}")
    print(f"{C.CYAN}{line}{C.RESET}")

    if res.error and not res.url:
        print(f" {C.RED}[x]{C.RESET} No se pudo conectar: {res.error}")
        return

    gcolor = grade_color(res.grade)
    print(f" URL      : {res.url}")
    print(f" Estado   : {res.status}")
    print(f" Puntaje  : {C.BOLD}{res.score}/100{C.RESET}   CalificaciÃ³n: "
          f"{gcolor}{C.BOLD}{res.grade}{C.RESET}")

    cors_color = C.RED if res.cors.startswith(("CRITICO", "permisivo")) else C.GREEN
    print(f" CORS     : {cors_color}{res.cors}{C.RESET}")

    print(f"\n {C.BOLD}Cabeceras de seguridad{C.RESET}")
    for name, (_weight, hint) in SECURITY_HEADERS.items():
        if name in res.present:
            print(f"  {C.GREEN}[+]{C.RESET} {name}")
        else:
            print(f"  {C.RED}[-]{C.RESET} {name}")
            if verbose:
                print(f"      {C.GREY}â†³ {hint}{C.RESET}")

    if res.disclosure:
        print(f"\n {C.BOLD}Fuga de informaciÃ³n{C.RESET}")
        for item in res.disclosure:
            print(f"  {C.YELLOW}[!]{C.RESET} {item}")

    if verbose:
        print(f"\n {C.BOLD}Todas las cabeceras recibidas{C.RESET}")
        for key, value in getattr(res, "all_headers", {}).items():
            print(f"  {C.GREY}{key}:{C.RESET} {value}")


def print_summary(results: list[HostResult]) -> None:
    ok = [r for r in results if not r.error or r.url]
    if not ok:
        return

    print(f"\n{C.BOLD}{C.CYAN}â•â•â• RESUMEN â•â•â•{C.RESET}")
    print(f"{'OBJETIVO':<42}{'PTS':>5}  {'GRADO':<6}CORS")
    for r in sorted(ok, key=lambda x: x.score):
        gcolor = grade_color(r.grade)
        name = r.target if len(r.target) <= 40 else r.target[:37] + "..."
        print(f"{name:<42}{r.score:>5}  {gcolor}{r.grade:<6}{C.RESET}{r.cors}")

    average = sum(r.score for r in ok) / len(ok)
    print(f"\n Promedio: {C.BOLD}{average:.0f}/100{C.RESET} sobre {len(ok)} objetivo(s).")


# ---------------------------------------------------------------------------
# ExportaciÃ³n
# ---------------------------------------------------------------------------


def ensure_dir(path: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)


def export(results: list[HostResult], base: str | None, as_json: bool, as_csv: bool) -> None:
    if not base:
        return

    payload = [asdict(r) for r in results]

    if as_json:
        path = base + ".json"
        ensure_dir(path)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "generado": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "herramienta": f"HeaderScope {__version__}",
                    "resultados": payload,
                },
                handle,
                ensure_ascii=False,
                indent=2,
            )
        print(f" {C.GREEN}[+]{C.RESET} JSON: {path}")

    if as_csv:
        path = base + ".csv"
        ensure_dir(path)
        with open(path, "w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(
                [
                    "objetivo", "url", "estado", "puntaje", "grado", "cors",
                    "servidor", "presentes", "ausentes", "fuga_info", "error",
                ]
            )
            for r in results:
                writer.writerow(
                    [
                        r.target, r.url, r.status, r.score, r.grade, r.cors,
                        r.server,
                        "; ".join(r.present),
                        "; ".join(r.missing),
                        "; ".join(r.disclosure),
                        r.error,
                    ]
                )
        print(f" {C.GREEN}[+]{C.RESET} CSV : {path}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def read_targets(args: argparse.Namespace) -> list[str]:
    targets: list[str] = list(args.targets)

    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8") as handle:
                targets += [
                    line.strip()
                    for line in handle
                    if line.strip() and not line.lstrip().startswith("#")
                ]
        except OSError as exc:
            sys.exit(f"[x] No se pudo leer {args.file}: {exc}")

    # Se eliminan duplicados conservando el orden.
    return list(dict.fromkeys(t for t in targets if t))


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="header_analyzer.py",
        description="Analiza cabeceras de seguridad HTTP, CORS y calcula una nota.",
        epilog="Ejemplo: python3 header_analyzer.py -f dominios.txt -o informes/scan --json",
    )
    parser.add_argument("targets", nargs="*", help="Dominios o URLs a analizar")
    parser.add_argument("-f", "--file", help="Archivo con un objetivo por lÃ­nea")
    parser.add_argument("-o", "--output", help="Ruta base del reporte (sin extensiÃ³n)")
    parser.add_argument("--json", action="store_true", help="Exportar a JSON")
    parser.add_argument("--csv", action="store_true", help="Exportar a CSV")
    parser.add_argument("--timeout", type=float, default=10.0, help="Timeout en segundos (10)")
    parser.add_argument("--threads", type=int, default=10, help="Objetivos en paralelo (10)")
    parser.add_argument("--insecure", action="store_true", help="No validar certificados TLS")
    parser.add_argument("--user-agent", default=DEFAULT_UA, help="User-Agent a enviar")
    parser.add_argument("-v", "--verbose", action="store_true", help="Mostrar todas las cabeceras")
    parser.add_argument("--no-color", action="store_true", help="Desactivar colores")
    parser.add_argument("--version", action="version", version=f"HeaderScope {__version__}")
    args = parser.parse_args(argv)

    if not args.targets and not args.file:
        parser.error("indica al menos un dominio o usa -f archivo.txt")

    if not (args.json or args.csv) and args.output:
        args.json = args.csv = True
    if args.output and not (args.json or args.csv):
        args.json = True

    return args


def banner() -> None:
    print(
        f"{C.GREEN}{C.BOLD}"
        "\n  â–ˆâ–ˆâ•—  â–ˆâ–ˆâ•—â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•— â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•— â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•— â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•—â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•— â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•— â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•— â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•— â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•— â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•—\n"
        "  â–ˆâ–ˆâ•‘  â–ˆâ–ˆâ•‘â–ˆâ–ˆâ•”â•â•â•â•â•â–ˆâ–ˆâ•”â•â•â–ˆâ–ˆâ•—â–ˆâ–ˆâ•”â•â•â–ˆâ–ˆâ•—â–ˆâ–ˆâ•”â•â•â•â•â•â–ˆâ–ˆâ•”â•â•â–ˆâ–ˆâ•—â–ˆâ–ˆâ•”â•â•â•â•â•â–ˆâ–ˆâ•”â•â•â•â•â•â–ˆâ–ˆâ•”â•â•â•â–ˆâ–ˆâ•—â–ˆâ–ˆâ•”â•â•â–ˆâ–ˆâ•—â–ˆâ–ˆâ•”â•â•â•â•â•\n"
        "  â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•‘â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•—  â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•‘â–ˆâ–ˆâ•‘  â–ˆâ–ˆâ•‘â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•—â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•”â•â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•—  â–ˆâ–ˆâ•‘     â–ˆâ–ˆâ•‘   â–ˆâ–ˆâ•‘â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•”â•â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•—  \n"
        "  â–ˆâ–ˆâ•”â•â•â–ˆâ–ˆâ•‘â–ˆâ–ˆâ•”â•â•â•  â–ˆâ–ˆâ•”â•â•â–ˆâ–ˆâ•‘â–ˆâ–ˆâ•‘  â–ˆâ–ˆâ•‘â•šâ•â•â•â•â–ˆâ–ˆâ•‘â–ˆâ–ˆâ•”â•â•â•â• â–ˆâ–ˆâ•”â•â•â•  â–ˆâ–ˆâ•‘     â–ˆâ–ˆâ•‘   â–ˆâ–ˆâ•‘â–ˆâ–ˆâ•”â•â•â•â• â–ˆâ–ˆâ•”â•â•â•  \n"
        "  â–ˆâ–ˆâ•‘  â–ˆâ–ˆâ•‘â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•—â–ˆâ–ˆâ•‘  â–ˆâ–ˆâ•‘â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•”â•â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•‘â–ˆâ–ˆâ•‘     â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•—â•šâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•—â•šâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•”â•â–ˆâ–ˆâ•‘     â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ•—\n"
        "  â•šâ•â•  â•šâ•â•â•šâ•â•â•â•â•â•â•â•šâ•â•  â•šâ•â•â•šâ•â•â•â•â•â• â•šâ•â•â•â•â•â•â•â•šâ•â•     â•šâ•â•â•â•â•â•â• â•šâ•â•â•â•â•â• â•šâ•â•â•â•â•â• â•šâ•â•     â•šâ•â•â•â•â•â•â•\n"
        f"{C.RESET}"
        f"  {C.GREY}Analizador de cabeceras HTTP Â· v{__version__} Â· MarÃ­a JosÃ© Clavijo RodrÃ­guez{C.RESET}\n"
        f"  {C.YELLOW}Uso Ã©tico: solo dominios propios o con autorizaciÃ³n.{C.RESET}"
    )


def main(argv: Iterable[str] | None = None) -> int:
    args = parse_args(argv)
    # Evita problemas de codificación en consolas de Windows (cp1252).
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass
    colorize(not args.no_color and sys.stdout.isatty())
    banner()

    targets = read_targets(args)
    results: list[HostResult] = []

    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        futures = {pool.submit(analyze, t, args): t for t in targets}
        for future in as_completed(futures):
            try:
                result = future.result()
            except Exception as exc:  # noqa: BLE001
                result = HostResult(target=futures[future], error=str(exc))
            results.append(result)
            print_result(result, verbose=args.verbose)

    print_summary(results)
    export(results, args.output, args.json, args.csv)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
