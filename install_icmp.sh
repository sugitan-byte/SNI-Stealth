#!/usr/bin/env bash
# ==============================================================================
# ICMP Tunneling (ptunnel-ng v1.43 + Chained Tunnel-Only SSH) — VPS Installer
# Outputs One-Click Admin Import String (`kkicmp://...`)
# Management CLI: `kk-icmp` (menu, link, status, logs, restart)
# ==============================================================================
set -euo pipefail

CONF_DIR="/etc/kk-icmp"
CONF_FILE="${CONF_DIR}/icmp.env"
SVC_NAME="kk-icmp-ptunnel"
SVC_FILE="/etc/systemd/system/${SVC_NAME}.service"
SVC_UDP_NAME="kk-icmp-ptunnel-udp"
SVC_UDP_FILE="/etc/systemd/system/${SVC_UDP_NAME}.service"
CLI_BIN="/usr/local/bin/kk-icmp"
PTUNNEL_BIN="/usr/local/bin/ptunnel-ng"
PTUNNEL_VER="1.43"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
  echo -e "${RED}Please run as root (sudo bash install_icmp.sh)${NC}"
  exit 1
fi

HOST_ARG=""
PT_PASS_ARG=""
SSH_USER_ARG="icmptunnel"
SSH_PASS_ARG=""
SSH_PORT_ARG="22"
UDP_MODE=0
NON_INTERACTIVE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST_ARG="$2"; shift 2 ;;
    --ptunnel-pass) PT_PASS_ARG="$2"; shift 2 ;;
    --ssh-user) SSH_USER_ARG="$2"; shift 2 ;;
    --ssh-pass) SSH_PASS_ARG="$2"; shift 2 ;;
    --ssh-port) SSH_PORT_ARG="$2"; shift 2 ;;
    --udp) UDP_MODE=1; shift ;;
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

build_ptunnel_ng() {
  if [[ -x "${PTUNNEL_BIN}" ]] && "${PTUNNEL_BIN}" -h 2>&1 | grep -q "256"; then
    echo -e "${GREEN}[OK] Multi-connection ptunnel-ng (256 tunnels) already installed at ${PTUNNEL_BIN}${NC}"
    return
  fi
  echo -e "${CYAN}[*] Installing build deps and compiling ptunnel-ng v${PTUNNEL_VER} (multi-connection 256 tunnels)...${NC}"
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    apt-get install -y -qq gcc make autoconf automake curl tar >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q gcc make autoconf automake curl tar >/dev/null
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q gcc make autoconf automake curl tar >/dev/null
  fi
  local tmpd
  tmpd="$(mktemp -d)"
  curl -fsSL "https://codeload.github.com/lnslbrty/ptunnel-ng/tar.gz/refs/tags/v${PTUNNEL_VER}" -o "${tmpd}/ptunnel.tar.gz"
  tar -xzf "${tmpd}/ptunnel.tar.gz" -C "${tmpd}"
  (
    cd "${tmpd}/ptunnel-ng-${PTUNNEL_VER}"
    # Raise default hard cap kMax_tunnels from 10 -> 256 for multi-user concurrency
    sed -i 's/kMax_tunnels = 10,/kMax_tunnels = 256,/' src/pconfig.h
    ./autogen.sh >/dev/null 2>&1 || autoreconf -fi
    ./configure --disable-pcap >/dev/null
    make -j"$(nproc 2>/dev/null || echo 2)" >/dev/null
    install -m 0755 src/ptunnel-ng "${PTUNNEL_BIN}"
  )
  rm -rf "${tmpd}"
  echo -e "${GREEN}[OK] Built ${PTUNNEL_BIN} (max 256 concurrent tunnels)${NC}"
}

setup_tunnel_ssh_user() {
  local u="$1" p="$2"
  if ! id "$u" >/dev/null 2>&1; then
    useradd -M -s /usr/sbin/nologin "$u"
  fi
  echo "${u}:${p}" | chpasswd
  # Ensure RSA host key exists for Android Trilead SSH2 client (ssh-rsa)
  if [[ ! -f /etc/ssh/ssh_host_rsa_key ]]; then
    ssh-keygen -t rsa -b 2048 -f /etc/ssh/ssh_host_rsa_key -N "" >/dev/null
  fi
  # Drop-in config works cleanly on OpenSSH 8/9/10+ (Ubuntu 22/24/25+)
  mkdir -p /etc/ssh/sshd_config.d
  cat > /etc/ssh/sshd_config.d/99-kk-icmp.conf <<EOF
AllowTcpForwarding yes
MaxSessions 256
MaxStartups 100:30:256
ClientAliveInterval 30
ClientAliveCountMax 3
KexAlgorithms +diffie-hellman-group-exchange-sha256
HostKeyAlgorithms +ssh-rsa
MACs +hmac-sha1
Ciphers +aes256-ctr,aes128-ctr
Match User ${u}
    PasswordAuthentication yes
    AllowTcpForwarding yes
    PermitOpen any
EOF
  systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true
}

configure_icmp_kernel_and_fw() {
  # Silence OS kernel auto-ping replies so ptunnel-ng owns ICMP Echo Replies cleanly
  sysctl -w net.ipv4.icmp_echo_ignore_all=1 >/dev/null 2>&1 || true
  sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
  cat >/etc/sysctl.d/99-kk-icmp.conf <<'SYS_ICMP'
net.ipv4.icmp_echo_ignore_all=1
net.ipv4.ip_forward=1
SYS_ICMP

  # Free 0.0.0.0:53 if systemd-resolved stub listener is holding 127.0.0.53:53
  # so ptunnel-ng --udp fallback can listen on UDP/53 cleanly for CGNAT/firewall clients.
  if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
    mkdir -p /etc/systemd/resolved.conf.d
    cat >/etc/systemd/resolved.conf.d/99-kk-icmp-udp53.conf <<'RES_EOF'
[Resolve]
DNSStubListener=no
RES_EOF
    if [[ -f /run/systemd/resolve/resolv.conf ]]; then
      ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf 2>/dev/null || true
    fi
    systemctl restart systemd-resolved 2>/dev/null || true
  fi

  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw allow 53/udp >/dev/null 2>&1 || true
    ufw allow 22/tcp >/dev/null 2>&1 || true
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-protocol=icmp >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port=53/udp >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port=22/tcp >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
  if command -v iptables >/dev/null 2>&1; then
    iptables -C INPUT -p icmp -j ACCEPT 2>/dev/null || \
      iptables -I INPUT 1 -p icmp -j ACCEPT 2>/dev/null || true
    iptables -C OUTPUT -p icmp -j ACCEPT 2>/dev/null || \
      iptables -I OUTPUT 1 -p icmp -j ACCEPT 2>/dev/null || true
    iptables -C INPUT -p udp --dport 53 -j ACCEPT 2>/dev/null || \
      iptables -I INPUT 1 -p udp --dport 53 -j ACCEPT 2>/dev/null || true
    iptables -C INPUT -p tcp --dport 22 -j ACCEPT 2>/dev/null || \
      iptables -I INPUT 1 -p tcp --dport 22 -j ACCEPT 2>/dev/null || true
  fi
}

write_systemd() {
  local pt_pass="$1"
  cat >"${SVC_FILE}" <<EOF
[Unit]
Description=KoKo ICMP Tunnel Server (ptunnel-ng raw ICMP)
After=network-online.target ssh.service sshd.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/stdbuf -oL -eL ${PTUNNEL_BIN} -P ${pt_pass} -c 256 -v 3
Restart=always
RestartSec=2
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

  # Companion UDP/53 ptunnel-ng listener so non-root Android kernels or carriers/cloud
  # firewalls that filter ICMP Echo connect seamlessly via --udp fallback!
  cat >"${SVC_UDP_FILE}" <<EOF
[Unit]
Description=KoKo ICMP Tunnel Server (ptunnel-ng UDP/53 fallback)
After=network-online.target ssh.service sshd.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/stdbuf -oL -eL ${PTUNNEL_BIN} -P ${pt_pass} -c 256 --udp -v 3
Restart=always
RestartSec=2
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable "${SVC_NAME}" >/dev/null 2>&1 || true
  systemctl restart "${SVC_NAME}"
  # Only bind UDP :53 ptunnel-ng fallback if kk-dnstt (DNS Tunnel) is NOT owning UDP :53
  if systemctl is-active --quiet kk-dnstt 2>/dev/null || systemctl is-enabled --quiet kk-dnstt 2>/dev/null; then
    systemctl stop "${SVC_UDP_NAME}" >/dev/null 2>&1 || true
    systemctl disable "${SVC_UDP_NAME}" >/dev/null 2>&1 || true
  else
    systemctl enable "${SVC_UDP_NAME}" >/dev/null 2>&1 || true
    systemctl restart "${SVC_UDP_NAME}" || true
  fi
}

install_cli() {
  cat >"${CLI_BIN}" <<'CLI_EOF'
#!/usr/bin/env bash
set -euo pipefail
CONF_FILE="/etc/kk-icmp/icmp.env"
SVC_NAME="kk-icmp-ptunnel"
SVC_UDP_NAME="kk-icmp-ptunnel-udp"
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

# shellcheck disable=SC1090
load_env() { source "$CONF_FILE"; }

print_link() {
  load_env
  local json b64 link
  json="$(printf '{"v":1,"proto":"icmp","host":"%s","remote_port":%s,"ptunnel_pass":"%s","ssh_user":"%s","ssh_pass":"%s","chain_mode":"ssh","unprivileged":true,"udp_fallback":%s,"name":"ICMP %s"}' \
    "$ICMP_HOST" "$ICMP_SSH_PORT" "$ICMP_PT_PASS" "$ICMP_SSH_USER" "$ICMP_SSH_PASS" "$ICMP_UDP_FB" "$ICMP_HOST")"
  b64="$(printf '%s' "$json" | base64 | tr -d '\n' | tr '+/' '-_' | tr -d '=')"
  link="kkicmp://${b64}"

  echo ""
  echo -e "${CYAN}=================================================================${NC}"
  echo -e "${BOLD}${GREEN}  ICMP TUNNEL (ptunnel-ng + SSH) — SERVER CONFIGURATION${NC}"
  echo -e "${CYAN}=================================================================${NC}"
  echo -e "  VPS Host/IP     : ${BOLD}${ICMP_HOST}${NC}"
  echo -e "  Remote SSH Port : ${BOLD}${ICMP_SSH_PORT}${NC}"
  echo -e "  ptunnel Password: ${BOLD}${ICMP_PT_PASS}${NC}"
  echo -e "  SSH Username    : ${BOLD}${ICMP_SSH_USER}${NC} (nologin tunnel-only)"
  echo -e "  SSH Password    : ${BOLD}${ICMP_SSH_PASS}${NC}"
  echo -e "${CYAN}-----------------------------------------------------------------${NC}"
  echo -e "${YELLOW}  ONE-CLICK ADMIN IMPORT STRING (Paste into Admin App):${NC}"
  echo -e "${GREEN}${link}${NC}"
  echo -e "${CYAN}=================================================================${NC}"
}

case "${1:-menu}" in
  link) print_link; exit 0 ;;
  status) systemctl status "$SVC_NAME" "$SVC_UDP_NAME" --no-pager; exit 0 ;;
  logs) journalctl -u "$SVC_NAME" -u "$SVC_UDP_NAME" -n 60 --no-pager; exit 0 ;;
  restart) systemctl restart "$SVC_NAME" "$SVC_UDP_NAME"; echo -e "${GREEN}Restarted ${SVC_NAME} & ${SVC_UDP_NAME}${NC}"; exit 0 ;;
esac

while true; do
  load_env
  echo -e "\n${CYAN}=== ICMP TUNNEL (ptunnel-ng) VPS MANAGER ===${NC}"
  echo "  1) Show One-Click Admin Link (kkicmp://)"
  echo "  2) Status & Logs"
  echo "  3) Restart ptunnel-ng"
  echo "  4) Uninstall"
  echo "  0) Exit"
  read -rp "Select [0-4]: " ch
  case "$ch" in
    1) print_link ;;
    2) systemctl status "$SVC_NAME" "$SVC_UDP_NAME" --no-pager || true; journalctl -u "$SVC_NAME" -u "$SVC_UDP_NAME" -n 25 --no-pager || true ;;
    3) systemctl restart "$SVC_NAME" "$SVC_UDP_NAME"; echo -e "${GREEN}Restarted.${NC}" ;;
    4)
      systemctl disable --now "$SVC_NAME" "$SVC_UDP_NAME" >/dev/null 2>&1 || true
      rm -rf /etc/kk-icmp "/etc/systemd/system/${SVC_NAME}.service" "/etc/systemd/system/${SVC_UDP_NAME}.service" /usr/local/bin/kk-icmp /usr/local/bin/ptunnel-ng /etc/sysctl.d/99-kk-icmp.conf /etc/systemd/resolved.conf.d/99-kk-icmp-udp53.conf
      systemctl daemon-reload
      echo -e "${GREEN}ICMP Tunnel uninstalled.${NC}"; exit 0 ;;
    0) exit 0 ;;
  esac
done
CLI_EOF
  chmod +x "${CLI_BIN}"
}

main() {
  echo -e "${CYAN}${BOLD}====================================================${NC}"
  echo -e "${CYAN}${BOLD}   ICMP Tunnel (ptunnel-ng + SSH) VPS Installer${NC}"
  echo -e "${CYAN}${BOLD}====================================================${NC}"

  mkdir -p "${CONF_DIR}"
  # Preserve existing credentials on re-run unless explicitly passed via flags
  if [[ -f "${CONF_FILE}" ]]; then
    # shellcheck disable=SC1090
    source "${CONF_FILE}" 2>/dev/null || true
  fi
  local host="${HOST_ARG:-${ICMP_HOST:-$(detect_ip)}}"
  local pt_pass="${PT_PASS_ARG:-${ICMP_PT_PASS:-$(openssl rand -hex 12 2>/dev/null || head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')}}"
  local ssh_user="${SSH_USER_ARG:-${ICMP_SSH_USER:-icmptunnel}}"
  local ssh_pass="${SSH_PASS_ARG:-${ICMP_SSH_PASS:-$(openssl rand -hex 12 2>/dev/null || head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')}}"
  local ssh_port="${SSH_PORT_ARG:-${ICMP_SSH_PORT:-22}}"

  if [[ "$NON_INTERACTIVE" -eq 0 && -t 0 ]]; then
    read -rp "Public VPS IP/Host [${host}]: " in_h; host="${in_h:-$host}"
    read -rp "Remote SSH Port [${ssh_port}]: " in_p; ssh_port="${in_p:-$ssh_port}"
    read -rp "ptunnel-ng Password (-P) [auto-generated]: " in_pt; pt_pass="${in_pt:-$pt_pass}"
    read -rp "SSH Tunnel Username [${ssh_user}]: " in_u; ssh_user="${in_u:-$ssh_user}"
    read -rp "SSH Tunnel Password [auto-generated]: " in_sp; ssh_pass="${in_sp:-$ssh_pass}"
  fi

  build_ptunnel_ng
  setup_tunnel_ssh_user "${ssh_user}" "${ssh_pass}"
  configure_icmp_kernel_and_fw

  local udp_fb="true"

  cat >"${CONF_FILE}" <<EOF
ICMP_HOST="${host}"
ICMP_SSH_PORT="${ssh_port}"
ICMP_PT_PASS="${pt_pass}"
ICMP_SSH_USER="${ssh_user}"
ICMP_SSH_PASS="${ssh_pass}"
ICMP_UDP_FB="${udp_fb}"
EOF
  chmod 600 "${CONF_FILE}"

  write_systemd "${pt_pass}"
  install_cli

  echo -e "${GREEN}[OK] ptunnel-ng ICMP server running on ${host}!${NC}"
  "${CLI_BIN}" link
}

main "$@"
