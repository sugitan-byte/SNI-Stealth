#!/usr/bin/env bash
# ==============================================================================
# BunnyX / KoKo VPN — One-Click Web Control Panel Installer (`kk-web-panel`)
# Zero external dependencies (Python 3 stdlib only, <25 MB RAM)
# Controls all 6 protocols + Live CPU/RAM/Storage/Network/Online Users Dashboard
# ==============================================================================
set -euo pipefail

BASE_RAW_BUNNYX="https://raw.githubusercontent.com/sugitan-byte/SNI-Stealth/main"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo "")"
PANEL_DIR="/opt/kk-vpn/panel"
CONFIG_PATH="/etc/kk-vpn/panel.json"
SERVICE_NAME="kk-web-panel"
CLI_BIN="/usr/local/bin/kk-panel"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
  echo -e "${RED}Please run as root (sudo bash install_panel.sh)${NC}"
  exit 1
fi

PANEL_PORT=""
PANEL_USER=""
PANEL_PASS=""
PANEL_PATH=""
ENABLE_HTTPS="0"
TLS_CERT=""
TLS_KEY=""
FORCE_RESET="0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port) PANEL_PORT="$2"; shift 2 ;;
    --user|--username) PANEL_USER="$2"; shift 2 ;;
    --pass|--password) PANEL_PASS="$2"; shift 2 ;;
    --path|--secret-path) PANEL_PATH="$2"; shift 2 ;;
    --https) ENABLE_HTTPS="1"; shift ;;
    --cert) TLS_CERT="$2"; ENABLE_HTTPS="1"; shift 2 ;;
    --key) TLS_KEY="$2"; ENABLE_HTTPS="1"; shift 2 ;;
    --reset) FORCE_RESET="1"; shift ;;
    -y|--yes) shift ;;
    *) shift ;;
  esac
done

echo -e "${CYAN}${BOLD}[*] Installing BunnyX VPS Web Control Panel...${NC}"

# 1) Ensure Python 3 is available
if ! command -v python3 >/dev/null 2>&1; then
  echo -e "${CYAN}[*] Installing Python 3...${NC}"
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y python3 >/dev/null 2>&1
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y python3 >/dev/null 2>&1
  elif command -v yum >/dev/null 2>&1; then
    yum install -y python3 >/dev/null 2>&1
  else
    echo -e "${RED}Python 3 is required. Please install python3 and re-run.${NC}"
    exit 1
  fi
fi

# 2) Install panel server.py & index.html
mkdir -p "${PANEL_DIR}" /etc/kk-vpn

fetch_panel_file() {
  local fname="$1"
  local dest="${PANEL_DIR}/${fname}"
  if [[ -n "${SCRIPT_DIR}" && -f "${SCRIPT_DIR}/panel/${fname}" ]]; then
    cp "${SCRIPT_DIR}/panel/${fname}" "${dest}"
  else
    echo -e "${CYAN}[*] Downloading panel/${fname}...${NC}"
    curl -fsSL "${BASE_RAW_BUNNYX}/panel/${fname}" -o "${dest}"
  fi
}

fetch_panel_file "server.py"
fetch_panel_file "index.html"
chmod +x "${PANEL_DIR}/server.py"
chmod 644 "${PANEL_DIR}/index.html"

# Optional auto-detect Caddy Let's Encrypt cert if --https was requested without explicit cert/key
if [[ "${ENABLE_HTTPS}" == "1" && ( -z "${TLS_CERT}" || -z "${TLS_KEY}" ) ]]; then
  if [[ -f /etc/kk-naive/naive.env ]]; then
    ndom="$(grep -E '^NAIVE_DOMAIN=' /etc/kk-naive/naive.env | cut -d= -f2 | tr -d '"[:space:]' || true)"
    if [[ -n "${ndom}" ]]; then
      found_crt="$(find /root/.local/share/caddy /var/lib/caddy/.local/share/caddy -name "${ndom}.crt" 2>/dev/null | head -n1 || true)"
      found_key="$(find /root/.local/share/caddy /var/lib/caddy/.local/share/caddy -name "${ndom}.key" 2>/dev/null | head -n1 || true)"
      if [[ -n "${found_crt}" && -n "${found_key}" ]]; then
        TLS_CERT="${found_crt}"
        TLS_KEY="${found_key}"
        echo -e "${GREEN}[OK] Auto-detected Caddy TLS certificate for ${ndom}${NC}"
      fi
    fi
  fi
fi

# 3) Generate or update /etc/kk-vpn/panel.json (PBKDF2-HMAC-SHA256 150,000 rounds)
CRED_OUT="$(python3 - "${CONFIG_PATH}" "${PANEL_PORT}" "${PANEL_USER}" "${PANEL_PASS}" "${PANEL_PATH}" "${TLS_CERT}" "${TLS_KEY}" "${FORCE_RESET}" <<'PY'
import hashlib, json, os, secrets, string, sys

cfg_path, req_port, req_user, req_pass, req_path, tls_cert, tls_key, force_reset = sys.argv[1:9]
force = force_reset == "1"

existing = {}
if os.path.isfile(cfg_path) and not force:
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            existing = json.load(f)
    except Exception:
        existing = {}

def gen_pass(length=14):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))

port = int(req_port) if req_port.isdigit() else int(existing.get("port", 2053))
if port < 1024 or port > 65535:
    port = 2053

username = req_user.strip() or existing.get("username") or "admin"
secret_path = req_path.strip().strip("/") or existing.get("secret_path") or f"bx-{secrets.token_hex(4)}"
session_secret = existing.get("session_secret") or secrets.token_hex(32)

shown_pass = ""
salt = existing.get("password_salt", "")
pw_hash = existing.get("password_hash", "")

if req_pass or not salt or not pw_hash or force:
    plain = req_pass if req_pass else gen_pass(14)
    salt = secrets.token_hex(16)
    pw_hash = hashlib.pbkdf2_hmac("sha256", plain.encode("utf-8"), salt.encode("utf-8"), 150_000).hex()
    shown_pass = plain

cfg = {
    "port": port,
    "secret_path": secret_path,
    "username": username,
    "password_salt": salt,
    "password_hash": pw_hash,
    "session_secret": session_secret,
    "tls_cert": tls_cert if tls_cert else existing.get("tls_cert", ""),
    "tls_key": tls_key if tls_key else existing.get("tls_key", ""),
}

os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
tmp = cfg_path + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
os.chmod(tmp, 0o600)
os.replace(tmp, cfg_path)

scheme = "https" if (cfg["tls_cert"] and cfg["tls_key"] and os.path.isfile(cfg["tls_cert"]) and os.path.isfile(cfg["tls_key"])) else "http"
print(f"{scheme}|{port}|{secret_path}|{username}|{shown_pass}")
PY
)"

IFS='|' read -r SCHEME EFF_PORT EFF_PATH EFF_USER SHOWN_PASS <<< "${CRED_OUT}"

# 4) Open Panel TCP port in firewall (UFW / firewalld / iptables / ip6tables)
open_panel_port() {
  local p="$1"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw allow "${p}/tcp" >/dev/null 2>&1 || true
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${p}/tcp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
  if command -v iptables >/dev/null 2>&1; then
    iptables -C INPUT -p tcp --dport "${p}" -j ACCEPT 2>/dev/null || \
      iptables -I INPUT 1 -p tcp --dport "${p}" -j ACCEPT 2>/dev/null || true
    command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1 || true
  fi
  if command -v ip6tables >/dev/null 2>&1; then
    ip6tables -C INPUT -p tcp --dport "${p}" -j ACCEPT 2>/dev/null || \
      ip6tables -I INPUT 1 -p tcp --dport "${p}" -j ACCEPT 2>/dev/null || true
  fi
  if [[ -x /usr/local/bin/kk-vpn-open-ports ]]; then
    /usr/local/bin/kk-vpn-open-ports >/dev/null 2>&1 || true
  fi
}
open_panel_port "${EFF_PORT}"

# 5) Create & start systemd service
cat >/etc/systemd/system/${SERVICE_NAME}.service <<EOF
[Unit]
Description=BunnyX / KoKo VPN Web Control Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${PANEL_DIR}
ExecStart=/usr/bin/env python3 ${PANEL_DIR}/server.py
Restart=always
RestartSec=3
MemoryMax=96M

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}.service" >/dev/null 2>&1 || true
systemctl restart "${SERVICE_NAME}.service"

# 6) Install `kk-panel` management CLI
cat >"${CLI_BIN}" <<'CLI_EOF'
#!/usr/bin/env bash
set -euo pipefail

CONFIG_PATH="/etc/kk-vpn/panel.json"
SERVICE_NAME="kk-web-panel"
PANEL_DIR="/opt/kk-vpn/panel"
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

show_info() {
  if [[ ! -f "${CONFIG_PATH}" ]]; then
    echo -e "${RED}BunnyX Web Panel is not configured (${CONFIG_PATH} missing).${NC}"
    exit 1
  fi
  local pub_ip
  pub_ip="$(curl -4 -fsSL --max-time 4 https://api.ipify.org 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}' || echo '127.0.0.1')"
  local status_txt="${RED}STOPPED${NC}"
  systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null && status_txt="${GREEN}RUNNING${NC}"

  local parsed
  parsed="$(python3 - "${CONFIG_PATH}" <<'PY'
import json, os, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    c = json.load(f)
tls = bool(c.get("tls_cert") and c.get("tls_key") and os.path.isfile(c.get("tls_cert", "")) and os.path.isfile(c.get("tls_key", "")))
print(f"{'https' if tls else 'http'}|{c.get('port', 2053)}|{c.get('secret_path', 'bunnyx')}|{c.get('username', 'admin')}")
PY
)"
  IFS='|' read -r scheme port spath user <<< "${parsed}"
  echo -e "${CYAN}=================================================================${NC}"
  echo -e "${BOLD}   BunnyX / KoKo VPN — Web Control Panel${NC}"
  echo -e "${CYAN}=================================================================${NC}"
  echo -e "  Status     : ${status_txt}"
  echo -e "  Panel URL  : ${GREEN}${BOLD}${scheme}://${pub_ip}:${port}/${spath}/${NC}"
  echo -e "  Username   : ${YELLOW}${user}${NC}"
  echo -e "  Port       : ${port}/tcp"
  echo -e "${CYAN}-----------------------------------------------------------------${NC}"
  echo -e "  Commands   : kk-panel info | status | restart | logs | reset-pass | port <N> | uninstall"
  echo -e "${CYAN}=================================================================${NC}"
}

reset_pass() {
  local new_pass="${1:-}"
  local result
  result="$(python3 - "${CONFIG_PATH}" "${new_pass}" <<'PY'
import hashlib, json, os, secrets, string, sys
cfg_path, req = sys.argv[1], sys.argv[2]
with open(cfg_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)
plain = req if req else "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(14))
salt = secrets.token_hex(16)
cfg["password_salt"] = salt
cfg["password_hash"] = hashlib.pbkdf2_hmac("sha256", plain.encode("utf-8"), salt.encode("utf-8"), 150_000).hex()
cfg["session_secret"] = secrets.token_hex(32)
tmp = cfg_path + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
os.chmod(tmp, 0o600)
os.replace(tmp, cfg_path)
print(f"{cfg.get('username', 'admin')}|{plain}")
PY
)"
  IFS='|' read -r u p <<< "${result}"
  systemctl restart "${SERVICE_NAME}"
  echo -e "${GREEN}[OK] Password updated & active sessions cleared.${NC}"
  echo -e "  Username : ${YELLOW}${u}${NC}"
  echo -e "  Password : ${GREEN}${BOLD}${p}${NC}"
}

change_port() {
  local np="${1:-}"
  if [[ ! "${np}" =~ ^[0-9]+$ ]] || (( np < 1024 || np > 65535 )); then
    echo -e "${RED}Usage: kk-panel port <1024-65535>${NC}"
    exit 1
  fi
  python3 - "${CONFIG_PATH}" "${np}" <<'PY'
import json, os, sys
cfg_path, port = sys.argv[1], int(sys.argv[2])
with open(cfg_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)
cfg["port"] = port
tmp = cfg_path + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
os.chmod(tmp, 0o600)
os.replace(tmp, cfg_path)
PY
  command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active" && ufw allow "${np}/tcp" >/dev/null 2>&1 || true
  command -v iptables >/dev/null 2>&1 && { iptables -C INPUT -p tcp --dport "${np}" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport "${np}" -j ACCEPT 2>/dev/null || true; }
  [[ -x /usr/local/bin/kk-vpn-open-ports ]] && /usr/local/bin/kk-vpn-open-ports >/dev/null 2>&1 || true
  systemctl restart "${SERVICE_NAME}"
  echo -e "${GREEN}[OK] Panel port updated to ${np}/tcp.${NC}"
  show_info
}

case "${1:-info}" in
  info) show_info ;;
  status) systemctl status "${SERVICE_NAME}" --no-pager ;;
  restart) systemctl restart "${SERVICE_NAME}" && echo -e "${GREEN}[OK] Restarted ${SERVICE_NAME}${NC}" ;;
  start) systemctl start "${SERVICE_NAME}" && echo -e "${GREEN}[OK] Started ${SERVICE_NAME}${NC}" ;;
  stop) systemctl stop "${SERVICE_NAME}" && echo -e "${YELLOW}[OK] Stopped ${SERVICE_NAME}${NC}" ;;
  logs) journalctl -u "${SERVICE_NAME}" -n 60 --no-pager ;;
  reset-pass) reset_pass "${2:-}" ;;
  port) change_port "${2:-}" ;;
  uninstall)
    systemctl disable --now "${SERVICE_NAME}" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/${SERVICE_NAME}.service" "${CLI_BIN}"
    rm -rf "${PANEL_DIR}" "${CONFIG_PATH}"
    systemctl daemon-reload >/dev/null 2>&1 || true
    echo -e "${YELLOW}[OK] BunnyX Web Control Panel uninstalled.${NC}"
    ;;
  *) show_info ;;
esac
CLI_EOF
chmod +x "${CLI_BIN}"

# Wait briefly and verify startup
sleep 1
PUB_IP="$(curl -4 -fsSL --max-time 4 https://api.ipify.org 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}' || echo '127.0.0.1')"

echo ""
echo -e "${CYAN}=================================================================${NC}"
echo -e "${GREEN}${BOLD}   BunnyX Web Control Panel Installed Successfully!${NC}"
echo -e "${CYAN}=================================================================${NC}"
echo -e "  Panel URL  : ${GREEN}${BOLD}${SCHEME}://${PUB_IP}:${EFF_PORT}/${EFF_PATH}/${NC}"
echo -e "  Username   : ${YELLOW}${EFF_USER}${NC}"
if [[ -n "${SHOWN_PASS}" ]]; then
  echo -e "  Password   : ${GREEN}${BOLD}${SHOWN_PASS}${NC}"
else
  echo -e "  Password   : ${YELLOW}(existing password kept — run 'kk-panel reset-pass' to reset)${NC}"
fi
echo -e "  CLI Helper : kk-panel info | restart | logs | reset-pass | port <N>"
echo -e "${CYAN}=================================================================${NC}"
echo ""
