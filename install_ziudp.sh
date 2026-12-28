#!/usr/bin/env bash
# ==============================================================================
# [10] ZI UDP (ZIVPN / Hysteria Port-Hopping UDP :5667 + DNAT 6000-19999)
# Outputs One-Click Admin Import String (`kkziudp://...`)
# Management CLI: `kk-ziudp` (menu, link, status, logs, restart)
# ==============================================================================
set -euo pipefail

CONF_DIR="/etc/zivpn"
CONF_JSON="${CONF_DIR}/config.json"
ENV_FILE="${CONF_DIR}/zi.env"
SVC_NAME="zivpn"
SVC_FILE="/etc/systemd/system/${SVC_NAME}.service"
BIN_PATH="/usr/local/bin/zivpn"
CLI_BIN="/usr/local/bin/kk-ziudp"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
  echo -e "${RED}Please run as root (sudo bash install_ziudp.sh)${NC}"
  exit 1
fi

HOST_ARG=""
PASS_ARG=""
LISTEN_PORT="5667"
HOP_RANGE="6000-19999"
OBFS_STR="zivpn"
UP_MBPS=100
DOWN_MBPS=100
NON_INTERACTIVE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST_ARG="$2"; shift 2 ;;
    --password|--pass) PASS_ARG="$2"; shift 2 ;;
    --port) LISTEN_PORT="$2"; shift 2 ;;
    --ports) HOP_RANGE="$2"; shift 2 ;;
    --obfs) OBFS_STR="$2"; shift 2 ;;
    --non-interactive|-y) NON_INTERACTIVE=1; shift ;;
    *) shift ;;
  esac
done

detect_ip() {
  for url in "https://api.ipify.org" "https://ifconfig.me/ip" "https://icanhazip.com"; do
    local ip
    ip="$(curl -4 -fsSL --max-time 4 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      echo "$ip"
      return
    fi
  done
  hostname -I 2>/dev/null | awk '{print $1}'
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      echo -e "${RED}Unsupported CPU architecture: $(uname -m)${NC}" >&2
      exit 1
      ;;
  esac
}

install_deps() {
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl wget openssl iptables >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q curl wget openssl iptables >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q curl wget openssl iptables >/dev/null 2>&1 || true
  fi
}

install_binary() {
  local arch
  arch="$(detect_arch)"
  if [[ -x "${BIN_PATH}" ]]; then
    echo -e "${GREEN}[OK] ZI-UDP binary already installed at ${BIN_PATH}${NC}"
    return
  fi
  echo -e "${CYAN}[*] Downloading ZI-UDP server binary (${arch})...${NC}"
  mkdir -p /usr/local/bin
  local primary_url="https://raw.githubusercontent.com/sugitan-byte/ZI-UDP/main/bin/udp-zivpn-linux-${arch}"
  local fallback_url="https://github.com/zahidbd2/udp-zivpn/releases/download/udp-zivpn_1.4.9/udp-zivpn-linux-${arch}"
  if ! curl -fsSL --max-time 30 "${primary_url}" -o "${BIN_PATH}" 2>/dev/null; then
    curl -fsSL --max-time 45 "${fallback_url}" -o "${BIN_PATH}"
  fi
  chmod +x "${BIN_PATH}"
  echo -e "${GREEN}[OK] Installed ${BIN_PATH}${NC}"
}

setup_certs_and_config() {
  local pass="$1"
  mkdir -p "${CONF_DIR}"
  if [[ ! -f "${CONF_DIR}/zivpn.crt" || ! -f "${CONF_DIR}/zivpn.key" ]]; then
    openssl req -new -newkey rsa:2048 -days 3650 -nodes -x509 \
      -subj "/C=US/ST=California/L=Los Angeles/O=BunnyX/OU=ZI-UDP/CN=zivpn" \
      -keyout "${CONF_DIR}/zivpn.key" -out "${CONF_DIR}/zivpn.crt" >/dev/null 2>&1
  fi

  cat >"${CONF_JSON}" <<EOF
{
  "listen": ":${LISTEN_PORT}",
  "cert": "${CONF_DIR}/zivpn.crt",
  "key": "${CONF_DIR}/zivpn.key",
  "obfs": "${OBFS_STR}",
  "auth": {
    "mode": "password",
    "config": {
      "password": "${pass}"
    }
  },
  "up_mbps": ${UP_MBPS},
  "down_mbps": ${DOWN_MBPS},
  "recv_window_conn": 5242880,
  "recv_window_client": 20971520,
  "max_conn_client": 4096,
  "disable_mtu_discovery": false
}
EOF
}

configure_ziudp_firewall() {
  local hop_colon="${HOP_RANGE/-/:}"
  local iface
  iface="$(ip -4 route ls 2>/dev/null | awk '/default/ {for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
  iface="${iface:-eth0}"

  sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
  sysctl -w net.core.rmem_max=16777216 >/dev/null 2>&1 || true
  sysctl -w net.core.wmem_max=16777216 >/dev/null 2>&1 || true

  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw allow "${LISTEN_PORT}/udp" >/dev/null 2>&1 || true
    ufw allow "${hop_colon}/udp" >/dev/null 2>&1 || true
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${LISTEN_PORT}/udp" >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port="${HOP_RANGE}/udp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
  if command -v iptables >/dev/null 2>&1; then
    iptables -C INPUT -p udp --dport "${LISTEN_PORT}" -j ACCEPT 2>/dev/null || \
      iptables -I INPUT 1 -p udp --dport "${LISTEN_PORT}" -j ACCEPT 2>/dev/null || true
    iptables -C INPUT -p udp --dport "${hop_colon}" -j ACCEPT 2>/dev/null || \
      iptables -I INPUT 1 -p udp --dport "${hop_colon}" -j ACCEPT 2>/dev/null || true
    iptables -t nat -C PREROUTING -p udp --dport "${hop_colon}" -j DNAT --to-destination ":${LISTEN_PORT}" 2>/dev/null || \
      iptables -t nat -A PREROUTING -p udp --dport "${hop_colon}" -j DNAT --to-destination ":${LISTEN_PORT}" 2>/dev/null || true
    iptables -t nat -C PREROUTING -i "${iface}" -p udp --dport "${hop_colon}" -j DNAT --to-destination ":${LISTEN_PORT}" 2>/dev/null || \
      iptables -t nat -A PREROUTING -i "${iface}" -p udp --dport "${hop_colon}" -j DNAT --to-destination ":${LISTEN_PORT}" 2>/dev/null || true
    iptables -t nat -C POSTROUTING -o "${iface}" -j MASQUERADE 2>/dev/null || \
      iptables -t nat -A POSTROUTING -o "${iface}" -j MASQUERADE 2>/dev/null || true
    iptables -C FORWARD -j ACCEPT 2>/dev/null || \
      iptables -A FORWARD -j ACCEPT 2>/dev/null || true
    if command -v netfilter-persistent >/dev/null 2>&1; then
      netfilter-persistent save >/dev/null 2>&1 || true
    fi
  fi
}

write_systemd() {
  cat >"${SVC_FILE}" <<EOF
[Unit]
Description=BunnyX ZI-UDP Server (Port-Hopping UDP)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=${CONF_DIR}
ExecStart=${BIN_PATH} server -c ${CONF_JSON}
Restart=always
RestartSec=2
LimitNOFILE=65535
Environment=ZIVPN_LOG_LEVEL=info
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "${SVC_NAME}" >/dev/null 2>&1 || true
  systemctl restart "${SVC_NAME}"
}

install_cli() {
  cat >"${CLI_BIN}" <<'CLI_EOF'
#!/usr/bin/env bash
set -euo pipefail
ENV_FILE="/etc/zivpn/zi.env"
SVC_NAME="zivpn"
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

# shellcheck disable=SC1090
load_env() { [[ -f "$ENV_FILE" ]] && source "$ENV_FILE"; }

emit_link() {
  load_env
  local b64=""
  if command -v python3 >/dev/null 2>&1; then
    b64="$(python3 - "${ZI_HOST}" "${ZI_PORT}" "${ZI_PORTS}" "${ZI_OBFS}" "${ZI_PASS}" "${ZI_UP_MBPS:-100}" "${ZI_DOWN_MBPS:-100}" <<'PY'
import sys, json, base64
host, port, ports, obfs, pw, up, down = sys.argv[1:8]
obj = {
    "v": 1,
    "proto": "ziudp",
    "host": host,
    "port": int(port),
    "ports": ports,
    "obfs": obfs,
    "password": pw,
    "up_mbps": int(up),
    "down_mbps": int(down),
}
raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
print(base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="))
PY
)"
  else
    local json="{\"v\":1,\"proto\":\"ziudp\",\"host\":\"${ZI_HOST}\",\"port\":${ZI_PORT},\"ports\":\"${ZI_PORTS}\",\"obfs\":\"${ZI_OBFS}\",\"password\":\"${ZI_PASS}\",\"up_mbps\":${ZI_UP_MBPS:-100},\"down_mbps\":${ZI_DOWN_MBPS:-100}}"
    b64="$(printf '%s' "$json" | base64 | tr -d '\n' | tr '+/' '-_' | tr -d '=')"
  fi
  echo -e "${GREEN}${BOLD}kkziudp://${b64}${NC}"
}

case "${1:-menu}" in
  link) emit_link; exit 0 ;;
  status) systemctl status "${SVC_NAME}" --no-pager; exit 0 ;;
  logs) journalctl -u "${SVC_NAME}" -n 50 --no-pager; exit 0 ;;
  restart) systemctl restart "${SVC_NAME}" && echo -e "${GREEN}[OK] Restarted ${SVC_NAME}${NC}"; exit 0 ;;
esac

load_env
echo -e "${CYAN}=== ZI-UDP Manager (kk-ziudp) ===${NC}"
echo "  Host       : ${ZI_HOST:-}"
echo "  Listen UDP : :${ZI_PORT:-5667} (Hopping: ${ZI_PORTS:-6000-19999})"
echo "  Obfs       : ${ZI_OBFS:-zivpn}"
echo "  Password   : ${ZI_PASS:-}"
echo ""
emit_link
CLI_EOF
  chmod +x "${CLI_BIN}"
}

main() {
  install_deps
  install_binary

  local existing_pass=""
  if [[ -f "${ENV_FILE}" ]]; then
    # shellcheck disable=SC1090
    source "${ENV_FILE}" || true
    existing_pass="${ZI_PASS:-}"
  elif [[ -f "${CONF_JSON}" ]] && command -v python3 >/dev/null 2>&1; then
    existing_pass="$(python3 -c 'import json; d=json.load(open("/etc/zivpn/config.json")); p=d.get("auth",{}).get("config",{}).get("password",""); print(p[0] if isinstance(p,list) and p else (p if isinstance(p,str) else ""))' 2>/dev/null || true)"
  fi

  local host="${HOST_ARG:-$(detect_ip)}"
  local pass="${PASS_ARG:-${existing_pass}}"
  if [[ -z "${pass}" ]]; then
    if [[ "${NON_INTERACTIVE}" -eq 0 && -t 0 ]]; then
      read -rp "Enter ZI-UDP password (leave blank to auto-generate): " pass
    fi
    if [[ -z "${pass}" ]]; then
      pass="$(openssl rand -hex 6 2>/dev/null || echo "koko$(date +%s | tail -c 5)")"
    fi
  fi

  setup_certs_and_config "${pass}"
  cat >"${ENV_FILE}" <<EOF
ZI_HOST="${host}"
ZI_PORT="${LISTEN_PORT}"
ZI_PORTS="${HOP_RANGE}"
ZI_OBFS="${OBFS_STR}"
ZI_PASS="${pass}"
ZI_UP_MBPS="${UP_MBPS}"
ZI_DOWN_MBPS="${DOWN_MBPS}"
EOF
  chmod 600 "${ENV_FILE}"

  configure_ziudp_firewall
  write_systemd
  install_cli

  echo -e "\n${GREEN}${BOLD}[OK] ZI-UDP Running on ${host}:${HOP_RANGE} (-> :${LISTEN_PORT})${NC}"
  "${CLI_BIN}" link
}

main
