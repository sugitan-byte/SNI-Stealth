#!/usr/bin/env bash
# ==============================================================================
# NaiveProxy (Caddy + klzgrad/forwardproxy@naive) — VPS One-Click Installer
# Outputs One-Click Admin Import String (`kknaive://...`) + `naive+https://`
# Management CLI: `kk-naive` (menu, link, status, logs, restart)
# ==============================================================================
set -euo pipefail

APP_DIR="/opt/kk-naive"
CONF_DIR="/etc/kk-naive"
CONF_FILE="${CONF_DIR}/naive.env"
CADDYFILE="${CONF_DIR}/Caddyfile"
SVC_NAME="kk-naiveproxy"
SVC_FILE="/etc/systemd/system/${SVC_NAME}.service"
CLI_BIN="/usr/local/bin/kk-naive"
GO_VER="1.24.3"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
  echo -e "${RED}Please run as root (sudo bash install_naive.sh)${NC}"
  exit 1
fi

DOMAIN_ARG=""
EMAIL_ARG=""
PORT_ARG="443"
PROTO_ARG="https"
USER_ARG=""
PASS_ARG=""
DECOY_ARG="https://www.bing.com"
NON_INTERACTIVE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain|--host) DOMAIN_ARG="$2"; shift 2 ;;
    --email) EMAIL_ARG="$2"; shift 2 ;;
    --port) PORT_ARG="$2"; shift 2 ;;
    --protocol) PROTO_ARG="$2"; shift 2 ;;
    --user) USER_ARG="$2"; shift 2 ;;
    --pass) PASS_ARG="$2"; shift 2 ;;
    --decoy) DECOY_ARG="$2"; shift 2 ;;
    --non-interactive|-y) NON_INTERACTIVE=1; shift ;;
    *) shift ;;
  esac
done

ensure_go() {
  export PATH="/usr/local/go/bin:$HOME/go/bin:/root/go/bin:$PATH"
  if command -v go >/dev/null 2>&1; then
    local v maj min
    v="$(go version | awk '{print $3}' | sed 's/^go//')"
    maj="$(echo "$v" | cut -d. -f1)"
    min="$(echo "$v" | cut -d. -f2)"
    if [[ "$maj" -gt 1 ]] || { [[ "$maj" -eq 1 ]] && [[ "$min" -ge 22 ]]; }; then
      echo -e "${GREEN}[OK] Using Go ${v}${NC}"
      return
    fi
  fi
  echo -e "${CYAN}[*] Installing Go ${GO_VER}...${NC}"
  local arch="amd64"
  case "$(uname -m)" in
    aarch64|arm64) arch="arm64" ;;
    x86_64|amd64) arch="amd64" ;;
  esac
  local tb="go${GO_VER}.linux-${arch}.tar.gz"
  curl -fsSL "https://go.dev/dl/${tb}" -o "/tmp/${tb}"
  rm -rf /usr/local/go
  tar -C /usr/local -xzf "/tmp/${tb}"
  rm -f "/tmp/${tb}"
  export PATH="/usr/local/go/bin:$HOME/go/bin:/root/go/bin:$PATH"
}

build_caddy_naive() {
  mkdir -p "${APP_DIR}" "${CONF_DIR}"
  if [[ -x "${APP_DIR}/caddy" ]]; then
    echo -e "${GREEN}[OK] Existing NaiveProxy Caddy binary found at ${APP_DIR}/caddy${NC}"
    return
  fi
  echo -e "${CYAN}[*] Building Caddy with klzgrad/forwardproxy@naive (takes ~60s)...${NC}"
  go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
  xcaddy build \
    --with github.com/caddyserver/forwardproxy=github.com/klzgrad/forwardproxy@naive \
    --output "${APP_DIR}/caddy"
  chmod +x "${APP_DIR}/caddy"
  setcap cap_net_bind_service=+ep "${APP_DIR}/caddy" 2>/dev/null || true
}

write_caddyfile() {
  local domain="$1" email="$2" port="$3" user="$4" pass="$5" decoy="$6"
  local site_addr=":${port}, ${domain}:${port}"
  if [[ "${port}" == "443" ]]; then
    site_addr=":443, ${domain}"
  fi
  cat >"${CADDYFILE}" <<EOF
{
  order forward_proxy before reverse_proxy
  admin off
  email ${email}
}
${site_addr} {
  tls ${email}
  forward_proxy {
    basic_auth ${user} ${pass}
    hide_ip
    hide_via
    probe_resistance
  }
  reverse_proxy ${decoy} {
    header_up Host {upstream_hostport}
  }
}
EOF
}

open_firewall() {
  local port="$1"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw allow 80/tcp >/dev/null 2>&1 || true
    ufw allow "${port}/tcp" >/dev/null 2>&1 || true
    ufw allow "${port}/udp" >/dev/null 2>&1 || true
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port=80/tcp >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port="${port}/tcp" >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port="${port}/udp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
  if command -v iptables >/dev/null 2>&1; then
    iptables -C INPUT -p tcp --dport 80 -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport 80 -j ACCEPT 2>/dev/null || true
    iptables -C INPUT -p tcp --dport "${port}" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport "${port}" -j ACCEPT 2>/dev/null || true
    iptables -C INPUT -p udp --dport "${port}" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p udp --dport "${port}" -j ACCEPT 2>/dev/null || true
  fi
}

write_systemd() {
  cat >"${SVC_FILE}" <<EOF
[Unit]
Description=KoKo NaiveProxy (Caddy HTTPS/QUIC forward_proxy)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=HOME=/root
ExecStart=${APP_DIR}/caddy run --config ${CADDYFILE} --adapter caddyfile
ExecReload=${APP_DIR}/caddy reload --config ${CADDYFILE} --adapter caddyfile
Restart=always
RestartSec=3
LimitNOFILE=65535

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
CONF_FILE="/etc/kk-naive/naive.env"
CADDYFILE="/etc/kk-naive/Caddyfile"
SVC_NAME="kk-naiveproxy"
APP_DIR="/opt/kk-naive"
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

# shellcheck disable=SC1090
load_env() { source "$CONF_FILE"; }

save_and_reload() {
  cat >"$CONF_FILE" <<EOF
NAIVE_DOMAIN="${NAIVE_DOMAIN}"
NAIVE_EMAIL="${NAIVE_EMAIL}"
NAIVE_PORT="${NAIVE_PORT}"
NAIVE_PROTO="${NAIVE_PROTO}"
NAIVE_USER="${NAIVE_USER}"
NAIVE_PASS="${NAIVE_PASS}"
NAIVE_DECOY="${NAIVE_DECOY}"
EOF
  local site_addr=":${NAIVE_PORT}, ${NAIVE_DOMAIN}:${NAIVE_PORT}"
  if [[ "${NAIVE_PORT}" == "443" ]]; then
    site_addr=":443, ${NAIVE_DOMAIN}"
  fi
  cat >"$CADDYFILE" <<EOF
{
  order forward_proxy before reverse_proxy
  admin off
  email ${NAIVE_EMAIL}
}
${site_addr} {
  tls ${NAIVE_EMAIL}
  forward_proxy {
    basic_auth ${NAIVE_USER} ${NAIVE_PASS}
    hide_ip
    hide_via
    probe_resistance
  }
  reverse_proxy ${NAIVE_DECOY} {
    header_up Host {upstream_hostport}
  }
}
EOF
  systemctl restart "$SVC_NAME"
}

print_link() {
  load_env
  local json b64 kk_link std_link
  json="$(printf '{"v":1,"proto":"naive","host":"%s","port":%s,"username":"%s","password":"%s","protocol":"%s","padding":true,"name":"Naive %s"}' \
    "$NAIVE_DOMAIN" "$NAIVE_PORT" "$NAIVE_USER" "$NAIVE_PASS" "$NAIVE_PROTO" "$NAIVE_DOMAIN")"
  b64="$(printf '%s' "$json" | base64 | tr -d '\n' | tr '+/' '-_' | tr -d '=')"
  kk_link="kknaive://${b64}"
  std_link="naive+${NAIVE_PROTO}://${NAIVE_USER}:${NAIVE_PASS}@${NAIVE_DOMAIN}:${NAIVE_PORT}?padding=true#Naive-${NAIVE_DOMAIN}"

  echo ""
  echo -e "${CYAN}=================================================================${NC}"
  echo -e "${BOLD}${GREEN}  NAIVEPROXY (HTTPS / QUIC) — SERVER CONFIGURATION${NC}"
  echo -e "${CYAN}=================================================================${NC}"
  echo -e "  Domain     : ${BOLD}${NAIVE_DOMAIN}${NC}"
  echo -e "  Port       : ${BOLD}${NAIVE_PORT}${NC} (TCP HTTP/2 + UDP HTTP/3 QUIC)"
  echo -e "  Protocol   : ${BOLD}${NAIVE_PROTO}${NC}"
  echo -e "  Username   : ${BOLD}${NAIVE_USER}${NC}"
  echo -e "  Password   : ${BOLD}${NAIVE_PASS}${NC}"
  echo -e "${CYAN}-----------------------------------------------------------------${NC}"
  echo -e "${YELLOW}  ONE-CLICK ADMIN IMPORT STRING (Paste into Admin App):${NC}"
  echo -e "${GREEN}${kk_link}${NC}"
  echo ""
  echo -e "${YELLOW}  Standard Naive URI:${NC}"
  echo -e "${CYAN}${std_link}${NC}"
  echo -e "${CYAN}=================================================================${NC}"
}

case "${1:-menu}" in
  link) print_link; exit 0 ;;
  status) systemctl status "$SVC_NAME" --no-pager; exit 0 ;;
  logs) journalctl -u "$SVC_NAME" -n 60 --no-pager; exit 0 ;;
  restart) systemctl restart "$SVC_NAME"; echo -e "${GREEN}Restarted ${SVC_NAME}${NC}"; exit 0 ;;
esac

while true; do
  load_env
  echo -e "\n${CYAN}=== NAIVEPROXY VPS MANAGER ===${NC}"
  echo "  1) Change Domain (${NAIVE_DOMAIN})"
  echo "  2) Change Port (${NAIVE_PORT})"
  echo "  3) Switch Default Protocol (${NAIVE_PROTO} -> https/quic)"
  echo "  4) Rotate Password"
  echo "  5) Show One-Click Admin Link (kknaive://)"
  echo "  6) Status & Logs"
  echo "  7) Uninstall"
  echo "  0) Exit"
  read -rp "Select [0-7]: " ch
  case "$ch" in
    1) read -rp "New Domain: " v; [[ -n "$v" ]] && NAIVE_DOMAIN="$v" && save_and_reload && print_link ;;
    2) read -rp "New Port: " v; [[ "$v" =~ ^[0-9]+$ ]] && NAIVE_PORT="$v" && save_and_reload && print_link ;;
    3) [[ "$NAIVE_PROTO" == "https" ]] && NAIVE_PROTO="quic" || NAIVE_PROTO="https"; save_and_reload; print_link ;;
    4) NAIVE_PASS="$(openssl rand -hex 16)"; save_and_reload; print_link ;;
    5) print_link ;;
    6) systemctl status "$SVC_NAME" --no-pager || true; journalctl -u "$SVC_NAME" -n 25 --no-pager || true ;;
    7)
      systemctl disable --now "$SVC_NAME" >/dev/null 2>&1 || true
      rm -rf "$APP_DIR" /etc/kk-naive "/etc/systemd/system/${SVC_NAME}.service" /usr/local/bin/kk-naive
      systemctl daemon-reload
      echo -e "${GREEN}NaiveProxy uninstalled.${NC}"; exit 0 ;;
    0) exit 0 ;;
  esac
done
CLI_EOF
  chmod +x "${CLI_BIN}"
}

main() {
  echo -e "${CYAN}${BOLD}====================================================${NC}"
  echo -e "${CYAN}${BOLD}   NaiveProxy (Caddy HTTPS/QUIC) VPS Installer${NC}"
  echo -e "${CYAN}${BOLD}====================================================${NC}"

  local domain="${DOMAIN_ARG}"
  local email="${EMAIL_ARG}"
  local port="${PORT_ARG}"
  local proto="${PROTO_ARG}"
  local user="${USER_ARG:-naiveuser}"
  local pass="${PASS_ARG:-$(openssl rand -hex 16 2>/dev/null || head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')}"
  local decoy="${DECOY_ARG}"

  if [[ "$NON_INTERACTIVE" -eq 0 && -t 0 ]]; then
    while [[ -z "$domain" ]]; do
      read -rp "Domain pointing to this VPS (required for Let's Encrypt TLS): " domain
    done
    read -rp "ACME Email [admin@${domain}]: " in_email
    email="${in_email:-admin@${domain}}"
    read -rp "Listen Port [${port}]: " in_port
    port="${in_port:-$port}"
    read -rp "Default Protocol (https/quic) [${proto}]: " in_proto
    proto="${in_proto:-$proto}"
    read -rp "Proxy Username [${user}]: " in_user
    user="${in_user:-$user}"
    read -rp "Proxy Password [auto-generated]: " in_pass
    pass="${in_pass:-$pass}"
  fi

  if [[ -z "$domain" ]]; then
    echo -e "${RED}Error: --domain <your.domain.com> is required for NaiveProxy TLS.${NC}"
    exit 1
  fi
  email="${email:-admin@${domain}}"

  ensure_go
  build_caddy_naive

  cat >"${CONF_FILE}" <<EOF
NAIVE_DOMAIN="${domain}"
NAIVE_EMAIL="${email}"
NAIVE_PORT="${port}"
NAIVE_PROTO="${proto}"
NAIVE_USER="${user}"
NAIVE_PASS="${pass}"
NAIVE_DECOY="${decoy}"
EOF
  chmod 600 "${CONF_FILE}"

  write_caddyfile "${domain}" "${email}" "${port}" "${user}" "${pass}" "${decoy}"
  open_firewall "${port}"
  write_systemd
  install_cli

  echo -e "${GREEN}[OK] NaiveProxy server running on ${domain}:${port}!${NC}"
  "${CLI_BIN}" link
}

main "$@"
