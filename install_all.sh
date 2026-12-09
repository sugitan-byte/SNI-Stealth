#!/usr/bin/env bash
# ==============================================================================
# KoKo VPN — All-in-One Multi-Protocol VPS Installer & Manager (`kk-vpn`)
# Combines Protocols 6 / 7 / 8 / 9 on ONE VPS with smart non-conflicting ports:
#   - [6] Stealth KSP-v2      (TCP :8443 or :443)  -> kkstealth://
#   - [7] Phantom-QUIC HTTP/3 (UDP :8444 or :443)  -> kkquic://
#   - [8] NaiveProxy HTTPS/H3 (TCP+UDP :443 TLS)   -> kknaive://
#   - [9] ICMP Tunnel ptunnel (ICMP Echo -> SSH)   -> kkicmp://
# ==============================================================================
set -euo pipefail

BASE_RAW_STEALTH="https://raw.githubusercontent.com/sugitan-byte/SNI-Stealth/main"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo "")"
CACHE_DIR="/opt/kk-vpn/scripts"
CLI_BIN="/usr/local/bin/kk-vpn"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
  echo -e "${RED}Please run as root (sudo bash install_all.sh)${NC}"
  exit 1
fi

mkdir -p "${CACHE_DIR}"

port_in_use() {
  local proto="$1" port="$2"
  if command -v ss >/dev/null 2>&1; then
    if [[ "$proto" == "tcp" ]]; then
      ss -tln 2>/dev/null | awk '{print $4}' | grep -qE "(:|\\])${port}$" && return 0
    else
      ss -uln 2>/dev/null | awk '{print $4}' | grep -qE "(:|\\])${port}$" && return 0
    fi
  fi
  return 1
}

fetch_script() {
  local name="$1" url="$2"
  local dest="${CACHE_DIR}/${name}"
  if [[ -n "${SCRIPT_DIR}" && -f "${SCRIPT_DIR}/${name}" ]]; then
    cp "${SCRIPT_DIR}/${name}" "${dest}"
    chmod +x "${dest}"
    echo "${dest}"
    return 0
  fi
  echo -e "${CYAN}[*] Fetching ${name}...${NC}" >&2
  curl -fsSL "${url}" -o "${dest}"
  chmod +x "${dest}"
  echo "${dest}"
}

install_stealth() {
  local def_port="443"
  if port_in_use tcp 443 || systemctl is-active --quiet kk-naiveproxy 2>/dev/null; then
    def_port="8443"
    echo -e "${YELLOW}[i] TCP :443 is occupied (e.g. NaiveProxy) — defaulting Stealth KSP-v2 to TCP :${def_port}${NC}"
  fi
  local sc
  sc="$(fetch_script install_v2.sh "${BASE_RAW_STEALTH}/install_v2.sh")"
  PORT="${def_port}" bash "${sc}"
}

install_quic() {
  local def_port="443"
  if port_in_use udp 443 || systemctl is-active --quiet kk-naiveproxy 2>/dev/null; then
    def_port="8444"
    echo -e "${YELLOW}[i] UDP :443 is occupied (e.g. NaiveProxy QUIC) — defaulting Phantom-QUIC to UDP :${def_port}${NC}"
  fi
  local sc
  sc="$(fetch_script install_quic.sh "${BASE_RAW_STEALTH}/install_quic.sh")"
  if [[ "${1:-}" == "--auto" ]]; then
    bash "${sc}" --port "${def_port}" -y
  else
    bash "${sc}" --port "${def_port}"
  fi
}

install_naive() {
  local sc
  sc="$(fetch_script install_naive.sh "${BASE_RAW_STEALTH}/install_naive.sh")"
  shift || true
  bash "${sc}" "$@"
}

install_icmp() {
  local sc
  sc="$(fetch_script install_icmp.sh "${BASE_RAW_STEALTH}/install_icmp.sh")"
  if [[ "${1:-}" == "--auto" ]]; then
    bash "${sc}" -y
  else
    bash "${sc}"
  fi
}

install_unified_cli() {
  cat >"${CLI_BIN}" <<'CLI_EOF'
#!/usr/bin/env bash
set -euo pipefail

CACHE_DIR="/opt/kk-vpn/scripts"
BASE_RAW_STEALTH="https://raw.githubusercontent.com/sugitan-byte/SNI-Stealth/main"
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

svc_badge() {
  local svc="$1"
  if systemctl is-active --quiet "$svc" 2>/dev/null; then
    echo -e "${GREEN}RUNNING${NC}"
  elif systemctl list-unit-files "${svc}.service" 2>/dev/null | grep -q "${svc}.service"; then
    echo -e "${YELLOW}STOPPED${NC}"
  else
    echo -e "${RED}NOT INSTALLED${NC}"
  fi
}

show_status() {
  echo -e "${CYAN}=================================================================${NC}"
  echo -e "${BOLD}   KoKo VPN — Multi-Protocol VPS Dashboard (6 / 7 / 8 / 9)${NC}"
  echo -e "${CYAN}=================================================================${NC}"
  printf "  %-28s %b\n" "[6] Stealth KSP-v2 (TCP)"     "$(svc_badge kk-stealth-v2)"
  printf "  %-28s %b\n" "[7] Phantom-QUIC (UDP/H3)"    "$(svc_badge kk-phantom-quic)"
  printf "  %-28s %b\n" "[8] NaiveProxy (HTTPS/QUIC)"  "$(svc_badge kk-naiveproxy)"
  printf "  %-28s %b\n" "[9] ICMP Tunnel (ptunnel-ng)" "$(svc_badge kk-icmp-ptunnel)"
  echo -e "${CYAN}=================================================================${NC}"
}

show_all_links() {
  echo -e "\n${CYAN}${BOLD}========== ALL ONE-CLICK ADMIN IMPORT STRINGS ==========${NC}"
  if command -v kk-stealth >/dev/null 2>&1; then
    echo -e "\n${YELLOW}>>> [6] STEALTH KSP-v2:${NC}"
    kk-stealth link 2>/dev/null || true
  fi
  if command -v kk-quic >/dev/null 2>&1; then
    echo -e "\n${YELLOW}>>> [7] PHANTOM-QUIC (HTTP/3):${NC}"
    kk-quic link 2>/dev/null || true
  fi
  if command -v kk-naive >/dev/null 2>&1; then
    echo -e "\n${YELLOW}>>> [8] NAIVEPROXY (HTTPS/QUIC):${NC}"
    kk-naive link 2>/dev/null || true
  fi
  if command -v kk-icmp >/dev/null 2>&1; then
    echo -e "\n${YELLOW}>>> [9] ICMP TUNNEL (ptunnel-ng):${NC}"
    kk-icmp link 2>/dev/null || true
  fi
  echo -e "\n${CYAN}========================================================${NC}"
}

restart_all() {
  for s in kk-stealth-v2 kk-phantom-quic kk-naiveproxy kk-icmp-ptunnel; do
    if systemctl list-unit-files "${s}.service" 2>/dev/null | grep -q "${s}.service"; then
      systemctl restart "$s" && echo -e "${GREEN}[OK] Restarted ${s}${NC}" || true
    fi
  done
}

case "${1:-menu}" in
  status) show_status; exit 0 ;;
  links|link) show_all_links; exit 0 ;;
  restart) restart_all; exit 0 ;;
esac

while true; do
  clear 2>/dev/null || true
  show_status
  echo "  1) Show ALL One-Click Admin Import Links (kkstealth / kkquic / kknaive / kkicmp)"
  echo "  2) Manage [6] Stealth KSP-v2      (kk-stealth)"
  echo "  3) Manage [7] Phantom-QUIC        (kk-quic)"
  echo "  4) Manage [8] NaiveProxy          (kk-naive)"
  echo "  5) Manage [9] ICMP Tunnel         (kk-icmp)"
  echo "  6) Install / Re-install a Protocol (run install_all.sh)"
  echo "  7) Restart All Installed Protocols"
  echo "  0) Exit"
  echo -e "${CYAN}-----------------------------------------------------------------${NC}"
  read -rp "Select option [0-7]: " opt
  case "$opt" in
    1) show_all_links; read -rp "Press Enter..." _ ;;
    2) command -v kk-stealth >/dev/null && kk-stealth || { echo "Stealth not installed."; read -rp "Press Enter..." _; } ;;
    3) command -v kk-quic >/dev/null && kk-quic || { echo "Phantom-QUIC not installed."; read -rp "Press Enter..." _; } ;;
    4) command -v kk-naive >/dev/null && kk-naive || { echo "NaiveProxy not installed."; read -rp "Press Enter..." _; } ;;
    5) command -v kk-icmp >/dev/null && kk-icmp || { echo "ICMP Tunnel not installed."; read -rp "Press Enter..." _; } ;;
    6)
      if [[ -x "${CACHE_DIR}/install_all.sh" ]]; then
        bash "${CACHE_DIR}/install_all.sh"
      else
        curl -fsSL "${BASE_RAW_STEALTH}/install_all.sh" -o "${CACHE_DIR}/install_all.sh"
        chmod +x "${CACHE_DIR}/install_all.sh"
        bash "${CACHE_DIR}/install_all.sh"
      fi
      ;;
    7) restart_all; read -rp "Press Enter..." _ ;;
    0) exit 0 ;;
  esac
done
CLI_EOF
  chmod +x "${CLI_BIN}"
}

install_all_stack() {
  echo -e "${CYAN}${BOLD}=== INSTALLING FULL STACK (6 / 7 / 8 / 9) WITH ZERO PORT CONFLICTS ===${NC}"
  echo "  Recommended port layout on ONE VPS:"
  echo "    - [8] NaiveProxy     : TCP + UDP 443 (requires Domain + Let's Encrypt)"
  echo "    - [6] Stealth KSP-v2 : TCP 8443 (or 443 if NaiveProxy skipped)"
  echo "    - [7] Phantom-QUIC   : UDP 8444 (or 443 if NaiveProxy skipped)"
  echo "    - [9] ICMP Tunnel    : ICMP Echo -> SSH 22"
  echo ""

  local naive_domain=""
  if [[ -t 0 ]]; then
    read -rp "Enter Domain for NaiveProxy TLS (leave blank to skip NaiveProxy): " naive_domain
  fi
  if [[ -n "$naive_domain" ]]; then
    install_naive --domain "$naive_domain" --port 443 -y
  else
    echo -e "${YELLOW}[i] Skipping NaiveProxy (no domain provided). You can add it anytime via 'kk-vpn'.${NC}"
  fi

  install_stealth
  install_quic --auto
  install_icmp --auto
}

main() {
  if [[ -f "${BASH_SOURCE[0]:-}" ]]; then
    cp "${BASH_SOURCE[0]}" "${CACHE_DIR}/install_all.sh" 2>/dev/null || true
    chmod +x "${CACHE_DIR}/install_all.sh" 2>/dev/null || true
  fi
  install_unified_cli

  if [[ $# -gt 0 ]]; then
    local mode="" domain=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --all) mode="all"; shift ;;
        --stealth) install_stealth; shift ;;
        --quic) install_quic --auto; shift ;;
        --naive) mode="naive"; shift ;;
        --domain) domain="$2"; shift 2 ;;
        --icmp) install_icmp --auto; shift ;;
        *) shift ;;
      esac
    done
    if [[ "$mode" == "naive" ]]; then
      install_naive --domain "$domain" --port 443 -y
    elif [[ "$mode" == "all" ]]; then
      if [[ -n "$domain" ]]; then
        install_naive --domain "$domain" --port 443 -y
      fi
      install_stealth
      install_quic --auto
      install_icmp --auto
    fi
    "${CLI_BIN}" links
    exit 0
  fi

  while true; do
    echo ""
    echo -e "${CYAN}${BOLD}=================================================================${NC}"
    echo -e "${BOLD}   KoKo VPN — All-in-One VPS Installer (Protocols 6 / 7 / 8 / 9)${NC}"
    echo -e "${CYAN}${BOLD}=================================================================${NC}"
    echo "  1) Install ALL (Smart Non-Conflicting Ports: 6 + 7 + 8 + 9)"
    echo "  2) Install [6] Stealth KSP-v2      (TCP TLS 1.3 Chrome JA3)"
    echo "  3) Install [7] Phantom-QUIC        (UDP HTTP/3 QUIC v1)"
    echo "  4) Install [8] NaiveProxy          (Caddy HTTPS/QUIC :443)"
    echo "  5) Install [9] ICMP Tunnel         (ptunnel-ng + SSH)"
    echo "  6) Show ALL One-Click Admin Links  (kk-vpn links)"
    echo "  7) Open Dashboard Manager          (kk-vpn)"
    echo "  0) Exit"
    echo -e "${CYAN}=================================================================${NC}"
    if [[ ! -t 0 ]]; then
      echo -e "${YELLOW}[i] Non-interactive pipe detected — installing Stealth (6) + Phantom-QUIC (7) + ICMP (9).${NC}"
      echo -e "${CYAN}    Run 'kk-vpn' afterwards to add NaiveProxy (8, needs domain).${NC}"
      install_stealth
      install_quic --auto
      install_icmp --auto
      "${CLI_BIN}" links
      exit 0
    fi
    read -rp "Select option [0-7]: " choice
    case "$choice" in
      1) install_all_stack; "${CLI_BIN}" links ;;
      2) install_stealth ;;
      3) install_quic ;;
      4) install_naive ;;
      5) install_icmp ;;
      6) "${CLI_BIN}" links ;;
      7) exec "${CLI_BIN}" ;;
      0) exit 0 ;;
    esac
  done
}

main "$@"
