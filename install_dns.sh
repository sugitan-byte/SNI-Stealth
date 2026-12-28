#!/usr/bin/env bash
# ==============================================================================
# [11] DNS Tunnel (DNSTT Authoritative Server :53 -> Tunnel-Only SSH :22)
# Supports Client DoH (https://dns.google.com/dns-query), DoT (:853), & UDP (:53)
# Outputs One-Click Admin Import String (`kkdns://...`)
# Management CLI: `kk-dns` (menu, link, status, logs, restart, set-domain)
# ==============================================================================
set -euo pipefail

CONF_DIR="/etc/kk-dns"
ENV_FILE="${CONF_DIR}/dns.env"
PRIV_KEY_FILE="${CONF_DIR}/server.key"
PUB_KEY_FILE="${CONF_DIR}/server.pub"
SVC_NAME="kk-dnstt"
SVC_FILE="/etc/systemd/system/${SVC_NAME}.service"
BIN_PATH="/usr/local/bin/dnstt-server"
CLI_BIN="/usr/local/bin/kk-dns"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
  echo -e "${RED}Please run as root (sudo bash install_dns.sh)${NC}"
  exit 1
fi

HOST_ARG=""
NS_DOMAIN_ARG=""
SSH_USER_ARG="dnstunnel"
SSH_PASS_ARG=""
SSH_PORT_ARG="22"
DOH_URL_ARG="https://dns.google.com/dns-query"
NON_INTERACTIVE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST_ARG="$2"; shift 2 ;;
    --ns-domain|--domain) NS_DOMAIN_ARG="$2"; shift 2 ;;
    --ssh-user) SSH_USER_ARG="$2"; shift 2 ;;
    --ssh-pass) SSH_PASS_ARG="$2"; shift 2 ;;
    --ssh-port) SSH_PORT_ARG="$2"; shift 2 ;;
    --doh|--doh-url) DOH_URL_ARG="$2"; shift 2 ;;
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

ensure_go_toolchain() {
  if command -v go >/dev/null 2>&1; then
    local gover
    gover="$(go version 2>/dev/null | awk '{print $3}' | sed 's/go//' | cut -d. -f1-2)"
    local major="${gover%%.*}"
    local minor="${gover##*.}"
    if [[ "${major:-0}" -gt 1 ]] || [[ "${major:-0}" -eq 1 && "${minor:-0}" -ge 19 ]]; then
      return 0
    fi
  fi
  if [[ -x /usr/local/go/bin/go ]]; then
    export PATH="/usr/local/go/bin:${PATH}"
    return 0
  fi
  local arch
  arch="$(detect_arch)"
  echo -e "${CYAN}[*] Installing Go 1.22 toolchain (${arch}) to build dnstt-server...${NC}"
  local tmp_tar="/tmp/go1.22.10.linux-${arch}.tar.gz"
  curl -fsSL --max-time 90 "https://go.dev/dl/go1.22.10.linux-${arch}.tar.gz" -o "${tmp_tar}"
  rm -rf /usr/local/go
  tar -C /usr/local -xzf "${tmp_tar}"
  rm -f "${tmp_tar}"
  export PATH="/usr/local/go/bin:${PATH}"
}

build_dnstt_server() {
  if [[ -x "${BIN_PATH}" ]]; then
    echo -e "${GREEN}[OK] dnstt-server already installed at ${BIN_PATH}${NC}"
    return 0
  fi
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl git tar ca-certificates openssl >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q curl git tar ca-certificates openssl >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q curl git tar ca-certificates openssl >/dev/null 2>&1 || true
  fi

  ensure_go_toolchain
  echo -e "${CYAN}[*] Compiling dnstt-server...${NC}"
  local tmpd
  tmpd="$(mktemp -d)"
  if git clone --depth 1 https://www.bamsoftware.com/git/dnstt.git "${tmpd}/dnstt" >/dev/null 2>&1; then
    :
  else
    mkdir -p "${tmpd}/dnstt"
    curl -fsSL "https://codeload.github.com/Mygod/dnstt/tar.gz/refs/heads/master" -o "${tmpd}/dnstt.tar.gz"
    tar -xzf "${tmpd}/dnstt.tar.gz" --strip-components=1 -C "${tmpd}/dnstt"
  fi
  (
    cd "${tmpd}/dnstt/dnstt-server"
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${BIN_PATH}" .
  )
  chmod 0755 "${BIN_PATH}"
  rm -rf "${tmpd}"
  echo -e "${GREEN}[OK] Built ${BIN_PATH}${NC}"
}

setup_tunnel_ssh_user() {
  local u="$1" p="$2"
  if ! id "$u" >/dev/null 2>&1; then
    useradd -M -s /usr/sbin/nologin "$u"
  fi
  echo "${u}:${p}" | chpasswd
  if [[ ! -f /etc/ssh/ssh_host_rsa_key ]]; then
    ssh-keygen -t rsa -b 2048 -f /etc/ssh/ssh_host_rsa_key -N "" >/dev/null
  fi
  mkdir -p /etc/ssh/sshd_config.d
  cat >/etc/ssh/sshd_config.d/99-kk-dns.conf <<EOF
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

free_udp_port_53_and_open_fw() {
  # Stop optional ptunnel-ng UDP/53 fallback if present so dnstt-server owns UDP :53 cleanly
  if systemctl is-active --quiet kk-icmp-ptunnel-udp 2>/dev/null || systemctl is-enabled --quiet kk-icmp-ptunnel-udp 2>/dev/null; then
    systemctl stop kk-icmp-ptunnel-udp >/dev/null 2>&1 || true
    systemctl disable kk-icmp-ptunnel-udp >/dev/null 2>&1 || true
  fi

  # Free systemd-resolved stub listener on 127.0.0.53:53 so 0.0.0.0:53 binds cleanly
  if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
    mkdir -p /etc/systemd/resolved.conf.d
    cat >/etc/systemd/resolved.conf.d/99-kk-dns-udp53.conf <<'RES_EOF'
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
    ufw allow 53/tcp >/dev/null 2>&1 || true
    ufw allow 853/tcp >/dev/null 2>&1 || true
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port=53/udp >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port=53/tcp >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port=853/tcp >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
  if command -v iptables >/dev/null 2>&1; then
    iptables -C INPUT -p udp --dport 53 -j ACCEPT 2>/dev/null || \
      iptables -I INPUT 1 -p udp --dport 53 -j ACCEPT 2>/dev/null || true
    iptables -C OUTPUT -p udp --sport 53 -j ACCEPT 2>/dev/null || \
      iptables -I OUTPUT 1 -p udp --sport 53 -j ACCEPT 2>/dev/null || true
    iptables -C INPUT -p tcp --dport 53 -j ACCEPT 2>/dev/null || \
      iptables -I INPUT 1 -p tcp --dport 53 -j ACCEPT 2>/dev/null || true
    if command -v netfilter-persistent >/dev/null 2>&1; then
      netfilter-persistent save >/dev/null 2>&1 || true
    fi
  fi
}

write_systemd() {
  local ns_dom="$1" ssh_port="$2"
  cat >"${SVC_FILE}" <<EOF
[Unit]
Description=BunnyX DNS Tunnel Server (dnstt-server UDP :53 -> SSH 127.0.0.1:${ssh_port})
After=network-online.target ssh.service sshd.service
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=${BIN_PATH} -udp 0.0.0.0:53 -mtu 1232 -privkey-file ${PRIV_KEY_FILE} ${ns_dom} 127.0.0.1:${ssh_port}
Restart=always
RestartSec=2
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
ENV_FILE="/etc/kk-dns/dns.env"
SVC_NAME="kk-dnstt"
SVC_FILE="/etc/systemd/system/kk-dnstt.service"
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

# shellcheck disable=SC1090
load_env() { [[ -f "$ENV_FILE" ]] && source "$ENV_FILE"; }

emit_link() {
  load_env
  local b64=""
  if command -v python3 >/dev/null 2>&1; then
    b64="$(python3 - "${DNS_HOST}" "${NS_DOMAIN}" "${DNS_PUBKEY}" "${DNS_SSH_USER}" "${DNS_SSH_PASS}" "${DNS_SSH_PORT:-22}" "${DNS_DOH_URL:-https://dns.google.com/dns-query}" <<'PY'
import sys, json, base64
host, ns_dom, pubkey, s_user, s_pass, s_port, doh = sys.argv[1:8]
obj = {
    "v": 1,
    "proto": "dns",
    "host": host,
    "ns_domain": ns_dom,
    "pubkey": pubkey,
    "ssh_user": s_user,
    "ssh_pass": s_pass,
    "ssh_port": int(s_port),
    "doh_url": doh,
    "dot_host": "dns.google:853",
    "udp_dns": "8.8.8.8:53",
}
raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
print(base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="))
PY
)"
  else
    local json="{\"v\":1,\"proto\":\"dns\",\"host\":\"${DNS_HOST}\",\"ns_domain\":\"${NS_DOMAIN}\",\"pubkey\":\"${DNS_PUBKEY}\",\"ssh_user\":\"${DNS_SSH_USER}\",\"ssh_pass\":\"${DNS_SSH_PASS}\",\"ssh_port\":${DNS_SSH_PORT:-22},\"doh_url\":\"${DNS_DOH_URL:-https://dns.google.com/dns-query}\",\"dot_host\":\"dns.google:853\",\"udp_dns\":\"8.8.8.8:53\"}"
    b64="$(printf '%s' "$json" | base64 | tr -d '\n' | tr '+/' '-_' | tr -d '=')"
  fi
  echo -e "${GREEN}${BOLD}kkdns://${b64}${NC}"
}

set_ns_domain() {
  local new_ns="${1:-}"
  if [[ -z "$new_ns" ]]; then
    echo "Usage: kk-dns set-domain <t.yourdomain.com>"
    exit 1
  fi
  load_env
  sed -i "s|^NS_DOMAIN=.*|NS_DOMAIN=\"${new_ns}\"|" "$ENV_FILE"
  sed -i "s|-privkey-file /etc/kk-dns/server.key .* 127.0.0.1:|-privkey-file /etc/kk-dns/server.key ${new_ns} 127.0.0.1:|" "$SVC_FILE"
  systemctl daemon-reload
  systemctl restart "${SVC_NAME}"
  echo -e "${GREEN}[OK] Updated NS tunnel domain to ${new_ns}${NC}"
  emit_link
}

case "${1:-menu}" in
  link) emit_link; exit 0 ;;
  status) systemctl status "${SVC_NAME}" --no-pager; exit 0 ;;
  logs) journalctl -u "${SVC_NAME}" -n 50 --no-pager; exit 0 ;;
  restart) systemctl restart "${SVC_NAME}" && echo -e "${GREEN}[OK] Restarted ${SVC_NAME}${NC}"; exit 0 ;;
  set-domain) set_ns_domain "${2:-}"; exit 0 ;;
esac

load_env
echo -e "${CYAN}=== DNS Tunnel Manager (kk-dns) ===${NC}"
echo "  VPS IP       : ${DNS_HOST:-}"
echo "  NS Subdomain : ${NS_DOMAIN:-}"
echo "  Public Key   : ${DNS_PUBKEY:-}"
echo "  SSH Account  : ${DNS_SSH_USER:-}:${DNS_SSH_PASS:-} (127.0.0.1:${DNS_SSH_PORT:-22})"
echo "  Default DoH  : ${DNS_DOH_URL:-https://dns.google.com/dns-query}"
echo -e "${YELLOW}  DNS Records Required at Domain Registrar:${NC}"
echo "    1) A  record : ns.${NS_DOMAIN#*.}  ->  ${DNS_HOST:-<VPS_IP>}"
echo "    2) NS record : ${NS_DOMAIN:-t.example.com}  ->  ns.${NS_DOMAIN#*.}"
echo ""
emit_link
CLI_EOF
  chmod +x "${CLI_BIN}"
}

main() {
  mkdir -p "${CONF_DIR}"
  build_dnstt_server

  if [[ ! -f "${PRIV_KEY_FILE}" || ! -f "${PUB_KEY_FILE}" ]]; then
    "${BIN_PATH}" -gen-key -privkey-file "${PRIV_KEY_FILE}" -pubkey-file "${PUB_KEY_FILE}" >/dev/null
    chmod 600 "${PRIV_KEY_FILE}"
  fi
  local pubkey
  pubkey="$(tr -d '[:space:]' <"${PUB_KEY_FILE}")"

  local existing_ns="" existing_pass=""
  if [[ -f "${ENV_FILE}" ]]; then
    # shellcheck disable=SC1090
    source "${ENV_FILE}" || true
    existing_ns="${NS_DOMAIN:-}"
    existing_pass="${DNS_SSH_PASS:-}"
  fi

  local host="${HOST_ARG:-$(detect_ip)}"
  local ns_dom="${NS_DOMAIN_ARG:-${existing_ns}}"

  if [[ -z "${ns_dom}" && -f /etc/kk-naive/naive.env ]]; then
    local naive_dom
    naive_dom="$(grep -E '^NAIVE_DOMAIN=' /etc/kk-naive/naive.env | cut -d= -f2 | tr -d '"[:space:]' || true)"
    [[ -n "${naive_dom}" ]] && ns_dom="t.${naive_dom}"
  fi

  if [[ -z "${ns_dom}" && "${NON_INTERACTIVE}" -eq 0 && -t 0 ]]; then
    read -rp "Enter DNS Tunnel NS subdomain (e.g. t.example.com): " ns_dom
  fi
  if [[ -z "${ns_dom}" ]]; then
    ns_dom="t.${host//./-}.sslip.io"
    echo -e "${YELLOW}[i] Using placeholder NS domain '${ns_dom}'. Run 'kk-dns set-domain t.yourdomain.com' after pointing your NS record!${NC}"
  fi

  local ssh_pass="${SSH_PASS_ARG:-${existing_pass}}"
  if [[ -z "${ssh_pass}" ]]; then
    ssh_pass="$(openssl rand -hex 8 2>/dev/null || echo "dns$(date +%s | tail -c 6)")"
  fi

  setup_tunnel_ssh_user "${SSH_USER_ARG}" "${ssh_pass}"
  free_udp_port_53_and_open_fw
  write_systemd "${ns_dom}" "${SSH_PORT_ARG}"

  cat >"${ENV_FILE}" <<EOF
DNS_HOST="${host}"
NS_DOMAIN="${ns_dom}"
DNS_PUBKEY="${pubkey}"
DNS_SSH_USER="${SSH_USER_ARG}"
DNS_SSH_PASS="${ssh_pass}"
DNS_SSH_PORT="${SSH_PORT_ARG}"
DNS_DOH_URL="${DOH_URL_ARG}"
EOF
  chmod 600 "${ENV_FILE}"

  install_cli

  echo -e "\n${GREEN}${BOLD}[OK] DNS Tunnel (dnstt-server) listening on UDP :53 for ${ns_dom}${NC}"
  echo -e "${YELLOW}    Ensure DNS records exist: A 'ns.${ns_dom#*.}' -> ${host}  AND  NS '${ns_dom}' -> 'ns.${ns_dom#*.}'${NC}"
  "${CLI_BIN}" link
}

main
