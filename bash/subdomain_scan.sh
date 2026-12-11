#!/usr/bin/env bash
#
# ReconSuite · Enumeración de subdominios + escaneo de puertos
# ===========================================================
#
# Encadena subfinder -> dnsx -> nmap para descubrir la superficie de
# exposición de un dominio: subdominios activos, sus IPs y los puertos
# abiertos de cada host.
#
# Autora: María José Clavijo Rodríguez
# Uso:    ./subdomain_scan.sh -d ejemplo.com
#         ./subdomain_scan.sh -d ejemplo.com --top-ports 200 --yes
#
# Aviso legal: escanear dominios sin autorización es ilegal. Usa esta
# herramienta únicamente sobre dominios propios o con permiso por escrito.
#
# Requisitos: subfinder, dnsx, nmap (el script puede instalarlos con --install)
# ---------------------------------------------------------------------------

set -Eeuo pipefail
IFS=$'\n\t'

VERSION="2.0.0"
AUTHOR="María José Clavijo Rodríguez"

# ---------------------------------------------------------------------------
# Colores
# ---------------------------------------------------------------------------
if [[ -t 1 ]]; then
    R='\033[0m'; B='\033[1m'; DIM='\033[2m'
    RED='\033[31m'; GRN='\033[32m'; YEL='\033[33m'; CYA='\033[36m'; GRY='\033[90m'
else
    R=''; B=''; DIM=''; RED=''; GRN=''; YEL=''; CYA=''; GRY=''
fi

# ---------------------------------------------------------------------------
# Mensajes
# ---------------------------------------------------------------------------
log()  { printf "${CYA}[*]${R} %s\n" "$*"; }
ok()   { printf "${GRN}[+]${R} %s\n" "$*"; }
warn() { printf "${YEL}[!]${R} %s\n" "$*"; }
err()  { printf "${RED}[x]${R} %s\n" "$*" >&2; }
die()  { err "$*"; exit 1; }

on_interrupt() { printf '\n'; err "Interrumpido por el usuario."; exit 130; }
trap on_interrupt INT TERM

# ---------------------------------------------------------------------------
# Ayuda
# ---------------------------------------------------------------------------
usage() {
    cat <<EOF
${B}ReconSuite${R} · enumeración de subdominios y puertos · v${VERSION}

${B}USO${R}
  ./subdomain_scan.sh -d <dominio> [opciones]

${B}OPCIONES${R}
  -d, --domain <dominio>   Dominio objetivo (obligatorio)
  -o, --output <dir>       Directorio de resultados (por defecto: results/)
  -p, --top-ports <n>      Puertos más comunes a escanear con nmap (1000)
      --rate <n>           Paquetes por segundo para nmap (0 = automático)
  -l, --subs-file <file>   Usar una lista de subdominios ya existente
      --no-portscan        Solo enumerar subdominios, sin nmap
      --install            Instalar dependencias que falten (requiere apt)
  -y, --yes                No pedir confirmación
  -h, --help               Mostrar esta ayuda
  -v, --version            Mostrar versión

${B}EJEMPLOS${R}
  ./subdomain_scan.sh -d ejemplo.com
  ./subdomain_scan.sh -d ejemplo.com --top-ports 200 --yes
  ./subdomain_scan.sh -d ejemplo.com -l subs.txt -p 100

${YEL}Uso ético: solo dominios propios o con autorización por escrito.${R}
EOF
}

# ---------------------------------------------------------------------------
# Argumentos
# ---------------------------------------------------------------------------
DOMAIN=""
OUTDIR=""
TOP_PORTS=1000
RATE=0
SUBS_FILE=""
DO_PORTSCAN=1
DO_INSTALL=0
ASSUME_YES=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        -d|--domain)      DOMAIN="${2:-}"; shift 2 ;;
        -o|--output)      OUTDIR="${2:-}"; shift 2 ;;
        -p|--top-ports)   TOP_PORTS="${2:-}"; shift 2 ;;
        --rate)           RATE="${2:-}"; shift 2 ;;
        -l|--subs-file)   SUBS_FILE="${2:-}"; shift 2 ;;
        --no-portscan)    DO_PORTSCAN=0; shift ;;
        --install)        DO_INSTALL=1; shift ;;
        -y|--yes)         ASSUME_YES=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        -v|--version)     echo "ReconSuite ${VERSION}"; exit 0 ;;
        *)                err "Opción desconocida: $1"; echo; usage; exit 2 ;;
    esac
done

[[ -n "$DOMAIN" ]] || { err "Falta el dominio objetivo."; echo; usage; exit 2; }

# Validación básica del dominio
if [[ ! "$DOMAIN" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$ ]]; then
    die "Dominio no válido: '$DOMAIN' (debe ser algo como ejemplo.com)"
fi

[[ "$TOP_PORTS" =~ ^[0-9]+$ ]] || die "--top-ports debe ser un número."
if [[ -n "$SUBS_FILE" && ! -f "$SUBS_FILE" ]]; then
    die "No existe el archivo de subdominios: $SUBS_FILE"
fi

# ---------------------------------------------------------------------------
# Dependencias
# ---------------------------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }

# Añade el GOPATH/bin al PATH (donde caen subfinder y dnsx con `go install`).
if have go; then
    GOPATH_BIN="$(go env GOPATH 2>/dev/null || true)/bin"
    [[ -d "$GOPATH_BIN" ]] && export PATH="$GOPATH_BIN:$PATH"
fi

install_deps() {
    if ! have apt-get; then
        die "La instalación automática requiere apt (Debian/Ubuntu/Kali)."
    fi
    local sudo_cmd=""
    [[ $EUID -ne 0 ]] && sudo_cmd="sudo"

    log "Instalando dependencias del sistema (golang-go, nmap)..."
    $sudo_cmd apt-get update -qq
    $sudo_cmd apt-get install -y golang-go nmap >/dev/null

    have go || die "No se pudo instalar Go."
    export PATH="$(go env GOPATH)/bin:$PATH"

    log "Instalando subfinder..."
    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
    log "Instalando dnsx..."
    go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest

    export PATH="$(go env GOPATH)/bin:$PATH"
    ok "Dependencias instaladas. Reinicia la terminal si los comandos no aparecen."
}

MISSING=()
have subfinder || MISSING+=("subfinder")
have dnsx      || MISSING+=("dnsx")
have nmap      || MISSING+=("nmap")

if [[ ${#MISSING[@]} -gt 0 ]]; then
    warn "Faltan dependencias: ${MISSING[*]}"
    if [[ $DO_INSTALL -eq 1 ]]; then
        install_deps
    else
        cat <<EOF

  Instálalas con el flag ${B}--install${R} o manualmente:

    # Debian / Ubuntu / Kali
    sudo apt install -y golang-go nmap
    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
    go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest

    # Añade el bin de Go al PATH si hace falta
    export PATH="\$PATH:\$(go env GOPATH)/bin"

EOF
        exit 1
    fi
fi

# ---------------------------------------------------------------------------
# Banner + confirmación
# ---------------------------------------------------------------------------
printf "${GRN}${B}"
cat <<'EOF'

  ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
  ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
  ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
  ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
  ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
  ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
EOF
printf "${R}${GRY}  Subdominios + puertos · v%s · %s${R}\n" "$VERSION" "$AUTHOR"
printf "${YEL}  Uso ético: solo dominios propios o con autorización.${R}\n"

if [[ $ASSUME_YES -ne 1 ]]; then
    printf "\n  ¿Confirmas que tienes autorización para analizar ${B}%s${R}? [s/N] " "$DOMAIN"
    answer=""
    read -r answer || true
    case "$answer" in
        [sSyY]) ;;
        *) die "Operación cancelada." ;;
    esac
fi

# ---------------------------------------------------------------------------
# Preparar salida
# ---------------------------------------------------------------------------
STAMP="$(date +%Y%m%d-%H%M%S)"
OUTDIR="${OUTDIR:-results}/${DOMAIN}_${STAMP}"
mkdir -p "$OUTDIR"

SUBS_ALL="$OUTDIR/subdominios.txt"
SUBS_RES="$OUTDIR/subdominios_resueltos.txt"
HOSTS="$OUTDIR/hosts.txt"
PORTS="$OUTDIR/puertos.txt"
LOG="$OUTDIR/scan.log"

ok "Resultados en: $OUTDIR"
exec > >(tee -a "$LOG") 2>&1

# ---------------------------------------------------------------------------
# 1) Enumeración de subdominios
# ---------------------------------------------------------------------------
if [[ -n "$SUBS_FILE" ]]; then
    log "Usando lista existente: $SUBS_FILE"
    cp "$SUBS_FILE" "$SUBS_ALL"
else
    log "Enumerando subdominios de $DOMAIN con subfinder..."
    subfinder -d "$DOMAIN" -all -silent > "$SUBS_ALL" || warn "subfinder terminó con errores."
fi

# El dominio raíz siempre entra en la lista
printf '%s\n' "$DOMAIN" >> "$SUBS_ALL"
sort -u "$SUBS_ALL" -o "$SUBS_ALL"
TOTAL_SUBS=$(wc -l < "$SUBS_ALL" | tr -d ' ')
ok "Subdominios candidatos: $TOTAL_SUBS"

# ---------------------------------------------------------------------------
# 2) Resolución DNS
# ---------------------------------------------------------------------------
log "Resolviendo DNS y filtrando hosts activos con dnsx..."
dnsx -silent -l "$SUBS_ALL" -a -resp > "$SUBS_RES" || warn "dnsx no devolvió resultados."

awk '{print $1}' "$SUBS_RES" | sort -u > "$HOSTS"

if [[ ! -s "$HOSTS" ]]; then
    warn "No se resolvió ningún subdominio. Se continúa solo con $DOMAIN."
    printf '%s\n' "$DOMAIN" > "$HOSTS"
fi

TOTAL_HOSTS=$(wc -l < "$HOSTS" | tr -d ' ')
ok "Hosts activos: $TOTAL_HOSTS"

# ---------------------------------------------------------------------------
# 3) Escaneo de puertos
# ---------------------------------------------------------------------------
OPEN_COUNT=0
if [[ $DO_PORTSCAN -eq 1 ]]; then
    log "Escaneando puertos (top $TOP_PORTS) en $TOTAL_HOSTS host(s)..."
    NMAP_ARGS=(-iL "$HOSTS" --open -T4 --top-ports "$TOP_PORTS" -oN "$PORTS")

    if [[ "$RATE" =~ ^[0-9]+$ ]] && [[ "$RATE" -gt 0 ]]; then
        NMAP_ARGS+=(--min-rate "$RATE")
    fi

    nmap "${NMAP_ARGS[@]}" || warn "nmap terminó con errores."

    if [[ -f "$PORTS" ]]; then
        OPEN_COUNT=$(grep -cE '^[0-9]+/tcp[[:space:]]+open' "$PORTS" || true)
    fi
    ok "Puertos abiertos detectados: $OPEN_COUNT"
else
    warn "Escaneo de puertos omitido (--no-portscan)."
fi

# ---------------------------------------------------------------------------
# Resumen
# ---------------------------------------------------------------------------
{
    echo "ReconSuite v${VERSION}"
    echo "Fecha       : $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    echo "Dominio     : $DOMAIN"
    echo "Candidatos  : $TOTAL_SUBS"
    echo "Hosts       : $TOTAL_HOSTS"
    echo "Puertos open: $OPEN_COUNT"
} > "$OUTDIR/resumen.txt"

printf "\n${GRN}${B}═══ RESUMEN ═══${R}\n"
printf "  Dominio          : %s\n" "$DOMAIN"
printf "  Subdominios      : %s\n" "$TOTAL_SUBS"
printf "  Hosts activos    : %s\n" "$TOTAL_HOSTS"
printf "  Puertos abiertos : %s\n" "$OPEN_COUNT"
printf "\n${GRY}  Archivos generados:${R}\n"
printf "    %-34s %s\n" "subdominios.txt"            "$SUBS_ALL"
printf "    %-34s %s\n" "subdominios_resueltos.txt" "$SUBS_RES"
printf "    %-34s %s\n" "hosts.txt"                  "$HOSTS"
[[ $DO_PORTSCAN -eq 1 ]] && printf "    %-34s %s\n" "puertos.txt" "$PORTS"
printf "    %-34s %s\n" "resumen.txt"                "$OUTDIR/resumen.txt"
printf "\n"
