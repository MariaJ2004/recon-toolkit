<div align="center">

# 🛰️ ReconSuite

**Kit de reconocimiento para auditorías de seguridad web**

Analiza cabeceras HTTP, escanea puertos TCP y enumera subdominios.
Python + Bash, sin dependencias pesadas.

[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Bash](https://img.shields.io/badge/Bash-4%2B-4EAA25?style=flat-square&logo=gnubash&logoColor=white)](https://www.gnu.org/software/bash/)
[![License](https://img.shields.io/badge/Licencia-MIT-22c55e?style=flat-square)](LICENSE)
[![Uso ético](https://img.shields.io/badge/Uso-solo%20con%20autorizaci%C3%B3n-red?style=flat-square)](#-aviso-legal)

**Autora:** María José Clavijo Rodríguez

</div>

---

## 📖 Descripción

**ReconSuite** reúne tres herramientas de reconocimiento que usé para practicar
seguridad ofensiva en laboratorios propios y entornos autorizados:

| Herramienta | Lenguaje | Qué hace |
| :--- | :--- | :--- |
| [`header_analyzer.py`](python/header_analyzer.py) | Python 3 | Audita cabeceras de seguridad HTTP, evalúa CORS y calcula una nota (A–F) |
| [`port_scanner.py`](python/port_scanner.py) | Python 3 | Escaneo TCP concurrente con detección de servicio y banner grabbing |
| [`subdomain_scan.sh`](bash/subdomain_scan.sh) | Bash | Encadena `subfinder → dnsx → nmap` para mapear la superficie expuesta |

El objetivo del proyecto es demostrar el flujo completo de una fase de
*reconnaissance*: descubrir activos, validarlos y reportar su postura de seguridad
en formatos reutilizables (CSV y JSON).

---

## ✨ Características

### HeaderScope · `header_analyzer.py`
- Evalúa **8 cabeceras de seguridad** con pesos y calcula una puntuación 0–100 + grado **A–F**.
- Analiza la **política CORS** (`Access-Control-Allow-Origin` / `-Credentials`) y marca comodines peligrosos.
- Detecta **fuga de información** (`Server`, `X-Powered-By`, versiones).
- Procesa **varios objetivos en paralelo** (hilos).
- Exporta a **CSV** y **JSON**.
- Sin dependencias externas: solo biblioteca estándar.

### PortScope · `port_scanner.py`
- Escaneo **TCP connect** concurrente (200 hilos por defecto).
- Rangos flexibles: `top`, `80`, `22,80,443`, `1-1024`.
- **Detección de servicio** y **banner grabbing** opcional.
- Requiere `--authorized` para ejecutarse (recordatorio de uso ético).
- Exporta a CSV/JSON.

### ReconSuite · `subdomain_scan.sh`
- Enumera subdominios con **subfinder** y filtra los activos con **dnsx**.
- Escanea puertos con **nmap** sobre todos los hosts descubiertos.
- Instalación guiada de dependencias con `--install`.
- Guarda resultados con **marca de tiempo**, log completo y `resumen.txt`.
- Confirmación explícita de autorización antes de empezar.

---

## 🗂️ Estructura del repositorio

```
recon-toolkit/
├── python/
│   ├── header_analyzer.py     # Auditoría de cabeceras HTTP
│   └── port_scanner.py        # Escáner de puertos TCP
├── bash/
│   └── subdomain_scan.sh      # Subdominios + puertos
├── examples/
│   └── dominios.txt           # Lista de ejemplo
├── LICENSE
└── README.md
```

---

## ⚙️ Instalación

### Requisitos

- **Python 3.9+** (los scripts de Python no necesitan librerías externas).
- **Bash 4+**, `subfinder`, `dnsx` y `nmap` para el script de subdominios.

```bash
git clone https://github.com/MariaJ2004/recon-toolkit.git
cd recon-toolkit
chmod +x bash/subdomain_scan.sh
```

Dependencias del script de Bash (Debian / Ubuntu / Kali):

```bash
sudo apt install -y golang-go nmap
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
export PATH="$PATH:$(go env GOPATH)/bin"
```

O simplemente:

```bash
./bash/subdomain_scan.sh -d ejemplo.com --install
```

---

## 🚀 Uso

### 1. Analizador de cabeceras

```bash
python3 python/header_analyzer.py https://ejemplo.com
python3 python/header_analyzer.py -f examples/dominios.txt -o informes/scan --json --csv
```

```
──────────────────────────────────────────────────────────────────
 OBJETIVO  ejemplo.com
──────────────────────────────────────────────────────────────────
 URL      : https://ejemplo.com/
 Estado   : 200
 Puntaje  : 65/100   Calificación: C
 CORS     : restringido (https://ejemplo.com)

 Cabeceras de seguridad
  [+] Strict-Transport-Security
  [+] X-Content-Type-Options
  [+] X-Frame-Options
  [-] Content-Security-Policy
  [-] Referrer-Policy
  [-] Permissions-Policy
  [-] Cross-Origin-Opener-Policy
  [-] Cross-Origin-Resource-Policy
```

Opciones útiles: `--verbose` (todas las cabeceras), `--insecure`, `--threads 20`, `--no-color`.

### 2. Escáner de puertos

```bash
python3 python/port_scanner.py 192.168.1.10 --authorized
python3 python/port_scanner.py ejemplo.com -p 1-1024 --banner --authorized
python3 python/port_scanner.py 10.0.0.5 -p top --json -o informes/puertos
```

```
 Puertos abiertos
  PUERTO  SERVICIO        LATENCIA   BANNER
  22      ssh                1.4 ms  SSH-2.0-OpenSSH_8.9p1
  80      http               2.1 ms  HTTP/1.1 200 OK
  443     https              1.9 ms
```

> `--authorized` es **obligatorio**: confirma que tienes permiso para escanear el objetivo.

### 3. Subdominios + puertos

```bash
./bash/subdomain_scan.sh -d ejemplo.com
./bash/subdomain_scan.sh -d ejemplo.com --top-ports 200 --rate 500 --yes
./bash/subdomain_scan.sh -d ejemplo.com -l subdominios.txt --no-portscan
```

Resultado:

```
results/ejemplo.com_20260520-181500/
├── subdominios.txt
├── subdominios_resueltos.txt
├── hosts.txt
├── puertos.txt
├── resumen.txt
└── scan.log
```

---

## 🔍 Cómo funciona

1. **Cabeceras:** se hace una petición `GET` (siguiendo redirecciones) y otra `OPTIONS`
   para leer la respuesta CORS. Cada cabecera de seguridad tiene un peso; la suma da
   la nota final.
2. **Puertos:** se abre una conexión TCP a cada puerto con un `ThreadPoolExecutor`.
   Si el puerto responde, se intenta leer un banner.
3. **Subdominios:** `subfinder` enumera nombres, `dnsx` valida cuáles resuelven y
   `nmap` escanea los puertos comunes de los hosts resultantes.

---

## 🧪 Ejemplos de salida

| Herramienta | Formatos |
| :--- | :--- |
| `header_analyzer.py` | texto en consola · `.csv` · `.json` |
| `port_scanner.py` | texto en consola · `.csv` · `.json` |
| `subdomain_scan.sh` | `.txt` (nmap) · `.txt` (listas) · `.log` |

---

## ⚠️ Aviso legal

Este proyecto tiene **fines educativos y de auditoría autorizada**.

- Úsalo **solo** sobre sistemas que te pertenecen o para los que tienes **permiso
  explícito y por escrito**.
- El escaneo no autorizado de sistemas es **delito** en Colombia (Ley 1273 de 2009)
  y en la mayoría de jurisdicciones.
- La autora no se responsabiliza del mal uso de estas herramientas.

---

## 👩‍💻 Autora

**María José Clavijo Rodríguez**

- 🐙 GitHub: [@MariaJ2004](https://github.com/MariaJ2004)
- 🌐 Portafolio: [mariaj2004.github.io](https://mariaj2004.github.io)
- 💼 LinkedIn: [María José Clavijo Rodríguez](https://www.linkedin.com/in/maria-jos%C3%A9-clavijo-rodriguez)

## 📄 Licencia

Distribuido bajo licencia **MIT**. Consulta [LICENSE](LICENSE).
