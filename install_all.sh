#!/usr/bin/env bash
# ==============================================================================
# BunnyX / KoKo VPN — All-in-One Multi-Protocol VPS Installer & Manager (`kk-vpn`)
# Combines All 6 Protocols on ONE VPS with smart non-conflicting ports:
#   - [6]  Stealth KSP-v2      (TCP :8443 or :443)           -> kkstealth://
#   - [7]  Phantom-QUIC HTTP/3 (UDP :8444 or :443)           -> kkquic://
#   - [8]  NaiveProxy HTTPS/H3 (TCP+UDP :443 TLS)            -> kknaive://
#   - [9]  ICMP Tunnel ptunnel (ICMP Echo -> SSH :22)        -> kkicmp://
#   - [10] ZI UDP Port-Hopping (UDP :5667 + DNAT 6000-19999) -> kkziudp://
#   - [11] DNS Tunnel DNSTT    (UDP :53 -> DoH/DoT/UDP SSH)  -> kkdns://
# ==============================================================================
set -euo pipefail

BASE_RAW_BUNNYX="https://raw.githubusercontent.com/sugitan-byte/SNI-Stealth/main"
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

# ==============================================================================
# Auto-open ALL required TCP / UDP / ICMP ports, ZIVPN DNAT & kernel sysctls
# (Persists across reboots via /etc/systemd/system/kk-vpn-firewall.service)
# ==============================================================================
auto_open_all_ports() {
  echo -e "${CYAN}[*] Auto-opening all required VPS ports (TCP 22,53,80,443,853,2053,8080,8089,8443 | UDP 53,443,5353,5667,8444,6000-19999 | ICMP)...${NC}"

  mkdir -p /etc/sysctl.d
  cat >/etc/sysctl.d/99-kk-vpn-network.conf <<'SYS_EOF'
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 2097152
net.core.wmem_default = 2097152
SYS_EOF
  sysctl --system >/dev/null 2>&1 || true

  cat >/usr/local/bin/kk-vpn-open-ports <<'FW_EOF'
#!/usr/bin/env bash
set +e
TCP_PORTS=(22 53 80 443 853 2053 8080 8089 8443)
UDP_PORTS=(53 443 5353 5667 8444)
ZI_HOP_COLON="6000:19999"
ZI_HOP_DASH="6000-19999"
ZI_LISTEN_PORT="5667"

if [[ -f /etc/kk-vpn/online.env ]]; then
  op="$(grep -E '^ONLINE_PORT=' /etc/kk-vpn/online.env | cut -d= -f2 | tr -d '"[:space:]')"
  [[ "$op" =~ ^[0-9]+$ ]] && TCP_PORTS+=("$op")
fi
if [[ -f /etc/kk-vpn/panel.json ]]; then
  pp="$(grep -oE '"port"[[:space:]]*:[[:space:]]*[0-9]+' /etc/kk-vpn/panel.json | grep -oE '[0-9]+' | head -n1)"
  [[ "$pp" =~ ^[0-9]+$ ]] && TCP_PORTS+=("$pp")
fi

# Include any custom ports from installed service configs
if [[ -f /opt/kk-stealth-v2/server.properties ]]; then
  sp="$(grep -E '^listenPort=' /opt/kk-stealth-v2/server.properties | cut -d= -f2 | tr -d '[:space:]')"
  [[ "$sp" =~ ^[0-9]+$ ]] && TCP_PORTS+=("$sp")
fi
if [[ -f /etc/phantom-quic/server.properties ]]; then
  qp="$(grep -E '^port=' /etc/phantom-quic/server.properties | cut -d= -f2 | tr -d '[:space:]')"
  [[ "$qp" =~ ^[0-9]+$ ]] && UDP_PORTS+=("$qp")
fi
if [[ -f /etc/kk-naive/naive.env ]]; then
  np="$(grep -E '^NAIVE_PORT=' /etc/kk-naive/naive.env | cut -d= -f2 | tr -d '"[:space:]')"
  if [[ "$np" =~ ^[0-9]+$ ]]; then
    TCP_PORTS+=("$np")
    UDP_PORTS+=("$np")
  fi
fi
if [[ -f /etc/zivpn/zi.env ]]; then
  zp="$(grep -E '^ZI_PORT=' /etc/zivpn/zi.env | cut -d= -f2 | tr -d '"[:space:]')"
  [[ "$zp" =~ ^[0-9]+$ ]] && ZI_LISTEN_PORT="$zp" && UDP_PORTS+=("$zp")
fi

# 1) UFW (if active)
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
  for p in "${TCP_PORTS[@]}"; do ufw allow "${p}/tcp" >/dev/null 2>&1 || true; done
  for p in "${UDP_PORTS[@]}"; do ufw allow "${p}/udp" >/dev/null 2>&1 || true; done
  ufw allow "${ZI_HOP_COLON}/udp" >/dev/null 2>&1 || true
  if [[ -f /etc/ufw/before.rules ]] && ! grep -q "kk-vpn-icmp" /etc/ufw/before.rules; then
    sed -i '/^# ok icmp codes for INPUT/a # kk-vpn-icmp\n-A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT\n-A ufw-before-input -p icmp --icmp-type echo-reply -j ACCEPT' /etc/ufw/before.rules 2>/dev/null || true
    ufw reload >/dev/null 2>&1 || true
  fi
fi

# 2) firewalld (if active)
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  for p in "${TCP_PORTS[@]}"; do firewall-cmd --permanent --add-port="${p}/tcp" >/dev/null 2>&1 || true; done
  for p in "${UDP_PORTS[@]}"; do firewall-cmd --permanent --add-port="${p}/udp" >/dev/null 2>&1 || true; done
  firewall-cmd --permanent --add-port="${ZI_HOP_DASH}/udp" >/dev/null 2>&1 || true
  firewall-cmd --permanent --add-protocol=icmp >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
fi

# 3) iptables & ip6tables (direct rules for INPUT / OUTPUT / FORWARD + ZIVPN DNAT)
if command -v iptables >/dev/null 2>&1; then
  iptables -C INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
  iptables -C INPUT -p icmp -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -p icmp -j ACCEPT 2>/dev/null || true
  iptables -C OUTPUT -p icmp -j ACCEPT 2>/dev/null || \
    iptables -I OUTPUT 1 -p icmp -j ACCEPT 2>/dev/null || true
  for p in "${TCP_PORTS[@]}"; do
    iptables -C INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null || \
      iptables -I INPUT 1 -p tcp --dport "$p" -j ACCEPT 2>/dev/null || true
  done
  for p in "${UDP_PORTS[@]}"; do
    iptables -C INPUT -p udp --dport "$p" -j ACCEPT 2>/dev/null || \
      iptables -I INPUT 1 -p udp --dport "$p" -j ACCEPT 2>/dev/null || true
    iptables -C OUTPUT -p udp --sport "$p" -j ACCEPT 2>/dev/null || \
      iptables -I OUTPUT 1 -p udp --sport "$p" -j ACCEPT 2>/dev/null || true
  done
  iptables -C INPUT -p udp --dport "${ZI_HOP_COLON}" -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -p udp --dport "${ZI_HOP_COLON}" -j ACCEPT 2>/dev/null || true
  if [[ -f /etc/zivpn/config.json ]]; then
    NET_IFACE="$(ip -4 route ls 2>/dev/null | awk '/default/ {for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
    NET_IFACE="${NET_IFACE:-eth0}"
    iptables -t nat -C PREROUTING -p udp --dport "${ZI_HOP_COLON}" -j DNAT --to-destination ":${ZI_LISTEN_PORT}" 2>/dev/null || \
      iptables -t nat -A PREROUTING -p udp --dport "${ZI_HOP_COLON}" -j DNAT --to-destination ":${ZI_LISTEN_PORT}" 2>/dev/null || true
    iptables -t nat -C POSTROUTING -o "${NET_IFACE}" -j MASQUERADE 2>/dev/null || \
      iptables -t nat -A POSTROUTING -o "${NET_IFACE}" -j MASQUERADE 2>/dev/null || true
    iptables -C FORWARD -j ACCEPT 2>/dev/null || \
      iptables -A FORWARD -j ACCEPT 2>/dev/null || true
  fi
  if command -v netfilter-persistent >/dev/null 2>&1; then
    netfilter-persistent save >/dev/null 2>&1 || true
  fi
fi

if command -v ip6tables >/dev/null 2>&1; then
  ip6tables -C INPUT -p ipv6-icmp -j ACCEPT 2>/dev/null || \
    ip6tables -I INPUT 1 -p ipv6-icmp -j ACCEPT 2>/dev/null || true
  for p in "${TCP_PORTS[@]}"; do
    ip6tables -C INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null || \
      ip6tables -I INPUT 1 -p tcp --dport "$p" -j ACCEPT 2>/dev/null || true
  done
  for p in "${UDP_PORTS[@]}"; do
    ip6tables -C INPUT -p udp --dport "$p" -j ACCEPT 2>/dev/null || \
      ip6tables -I INPUT 1 -p udp --dport "$p" -j ACCEPT 2>/dev/null || true
  done
  ip6tables -C INPUT -p udp --dport "${ZI_HOP_COLON}" -j ACCEPT 2>/dev/null || \
    ip6tables -I INPUT 1 -p udp --dport "${ZI_HOP_COLON}" -j ACCEPT 2>/dev/null || true
fi
exit 0
FW_EOF
  chmod +x /usr/local/bin/kk-vpn-open-ports
  /usr/local/bin/kk-vpn-open-ports

  cat >/etc/systemd/system/kk-vpn-firewall.service <<'SVC_FW_EOF'
[Unit]
Description=BunnyX / KoKo VPN Auto Firewall & Port Opener
After=network-online.target ufw.service firewalld.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/kk-vpn-open-ports
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
SVC_FW_EOF
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable kk-vpn-firewall.service >/dev/null 2>&1 || true
  echo -e "${GREEN}[OK] All required TCP/UDP/ICMP ports opened & persisted across reboots.${NC}"
}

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
  if ! curl -fsSL "${BASE_RAW_BUNNYX}/${name}" -o "${dest}" 2>/dev/null; then
    curl -fsSL "${url}" -o "${dest}"
  fi
  chmod +x "${dest}"
  echo "${dest}"
}

install_stealth() {
  auto_open_all_ports
  local def_port="443"
  if port_in_use tcp 443 || systemctl is-active --quiet kk-naiveproxy 2>/dev/null; then
    def_port="8443"
    echo -e "${YELLOW}[i] TCP :443 is occupied (e.g. NaiveProxy) — defaulting Stealth KSP-v2 to TCP :${def_port}${NC}"
  fi
  local sc
  sc="$(fetch_script install_v2.sh "${BASE_RAW_STEALTH}/install_v2.sh")"
  PORT="${def_port}" bash "${sc}"
  auto_open_all_ports
}

install_quic() {
  auto_open_all_ports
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
  if [[ -f /etc/phantom-quic/server.properties ]]; then
    local qport
    qport="$(grep -E '^port=' /etc/phantom-quic/server.properties | cut -d= -f2 | tr -d '[:space:]')"
    qport="${qport:-$def_port}"
    sed -i "s|^listen=.*|listen=0.0.0.0:${qport}|" /etc/phantom-quic/server.properties
    systemctl restart kk-phantom-quic >/dev/null 2>&1 || true
  fi
  auto_open_all_ports
}

install_naive() {
  auto_open_all_ports
  local sc
  sc="$(fetch_script install_naive.sh "${BASE_RAW_STEALTH}/install_naive.sh")"
  bash "${sc}" "$@"
  auto_open_all_ports
}

install_icmp() {
  auto_open_all_ports
  local sc
  sc="$(fetch_script install_icmp.sh "${BASE_RAW_STEALTH}/install_icmp.sh")"
  if [[ "${1:-}" == "--auto" ]]; then
    bash "${sc}" -y
  else
    bash "${sc}"
  fi
  auto_open_all_ports
}

install_ziudp() {
  auto_open_all_ports
  local sc
  sc="$(fetch_script install_ziudp.sh "${BASE_RAW_BUNNYX}/install_ziudp.sh")"
  if [[ "${1:-}" == "--auto" ]]; then
    shift
    bash "${sc}" -y "$@"
  else
    bash "${sc}" "$@"
  fi
  auto_open_all_ports
}

install_dns() {
  auto_open_all_ports
  local sc
  sc="$(fetch_script install_dns.sh "${BASE_RAW_BUNNYX}/install_dns.sh")"
  if [[ "${1:-}" == "--auto" ]]; then
    shift
    bash "${sc}" -y "$@"
  else
    bash "${sc}" "$@"
  fi
  auto_open_all_ports
}

install_panel() {
  auto_open_all_ports
  local sc
  sc="$(fetch_script install_panel.sh "${BASE_RAW_BUNNYX}/install_panel.sh")"
  if [[ -n "${SCRIPT_DIR}" && -d "${SCRIPT_DIR}/panel" ]]; then
    mkdir -p "${CACHE_DIR}/panel"
    cp -f "${SCRIPT_DIR}/panel/server.py" "${CACHE_DIR}/panel/server.py" 2>/dev/null || true
    cp -f "${SCRIPT_DIR}/panel/index.html" "${CACHE_DIR}/panel/index.html" 2>/dev/null || true
  fi
  bash "${sc}" "$@"
  auto_open_all_ports
}

# ==============================================================================
# Live Online User Counter Endpoint (`kk-online-stats` -> :8089/online.json)
# Counts unique connected VPN users across ALL 6 protocols (200 user max default)
# and serves `[{"onlines":"<count>","limite":"200"}]` for Server Note (`Server_msg`).
# ==============================================================================
install_online_stats() {
  local max_users="${1:-200}"
  local online_port="${2:-8089}"
  echo -e "${CYAN}[*] Configuring Live Online User Counter (:8089/online.json, Max ${max_users} users)...${NC}"

  if ! command -v python3 >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null 2>&1 || true
      DEBIAN_FRONTEND=noninteractive apt-get install -y python3 >/dev/null 2>&1 || true
    elif command -v dnf >/dev/null 2>&1; then
      dnf install -y python3 >/dev/null 2>&1 || true
    elif command -v yum >/dev/null 2>&1; then
      yum install -y python3 >/dev/null 2>&1 || true
    fi
  fi

  mkdir -p /etc/kk-vpn
  cat >/etc/kk-vpn/online.env <<ENV_EOF
ONLINE_PORT=${online_port}
MAX_USERS=${max_users}
ENV_EOF

  # Allow up to 200 concurrent SSH-tunneled sessions (ICMP + DNS Tunnel) without OpenSSH MaxStartups drops
  if [[ -d /etc/ssh/sshd_config.d ]]; then
    cat >/etc/ssh/sshd_config.d/99-kk-vpn-limits.conf <<'SSHD_EOF'
MaxStartups 200:30:250
MaxSessions 200
SSHD_EOF
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
  fi

  cat >/usr/local/bin/kk-online-stats.py <<'PY_EOF'
#!/usr/bin/env python3
import glob
import http.server
import json
import os
import pwd
import socket
import socketserver
import struct
import threading
import time

ENV_PATH = "/etc/kk-vpn/online.env"
CACHE_TTL_SEC = 3.0
_cache_lock = threading.Lock()
_cached_at = 0.0
_cached_count = 0


def read_kv(path):
    out = {}
    if not os.path.isfile(path):
        return out
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    except Exception:
        pass
    return out


def get_settings():
    env = read_kv(ENV_PATH)
    try:
        port = int(env.get("ONLINE_PORT", "8089"))
    except ValueError:
        port = 8089
    try:
        max_users = int(env.get("MAX_USERS", "200"))
    except ValueError:
        max_users = 200
    return port, max(1, max_users)


def discover_protocol_ports():
    tcp_ports = {443, 8443}
    udp_ports = {443, 5667, 8444}

    st = read_kv("/opt/kk-stealth-v2/server.properties")
    if st.get("listenPort", "").isdigit():
        tcp_ports.add(int(st["listenPort"]))

    qc = read_kv("/etc/phantom-quic/server.properties")
    if qc.get("port", "").isdigit():
        udp_ports.add(int(qc["port"]))

    nv = read_kv("/etc/kk-naive/naive.env")
    if nv.get("NAIVE_PORT", "").isdigit():
        np = int(nv["NAIVE_PORT"])
        tcp_ports.add(np)
        udp_ports.add(np)

    zi = read_kv("/etc/zivpn/zi.env")
    if zi.get("ZI_PORT", "").isdigit():
        udp_ports.add(int(zi["ZI_PORT"]))

    return tcp_ports, udp_ports


def _parse_proc_ip(hex_ip, is_v6):
    try:
        if not is_v6:
            packed = struct.pack("<I", int(hex_ip, 16))
            return socket.inet_ntop(socket.AF_INET, packed)
        raw = bytes.fromhex(hex_ip)
        if len(raw) != 16:
            return ""
        # Linux /proc/net/tcp6 stores 4x 32-bit words in host endianness
        fixed = b"".join(struct.pack("<I", struct.unpack(">I", raw[i:i+4])[0]) for i in range(0, 16, 4))
        addr = socket.inet_ntop(socket.AF_INET6, fixed)
        if addr.lower().startswith("::ffff:"):
            return addr[7:]
        return addr
    except Exception:
        return ""


def _is_loopback_or_unspecified(ip):
    if not ip:
        return True
    low = ip.lower()
    return (
        low.startswith("127.")
        or low == "0.0.0.0"
        or low == "::1"
        or low == "::"
        or low.startswith("fe80:")
    )


def count_tcp_established_ips(tcp_ports):
    ips = set()
    for path, is_v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) < 4 or parts[3] != "01":
                        continue
                    loc_host, loc_port_hex = parts[1].split(":")
                    rem_host, _ = parts[2].split(":")
                    lport = int(loc_port_hex, 16)
                    if lport not in tcp_ports:
                        continue
                    rip = _parse_proc_ip(rem_host, is_v6)
                    if not _is_loopback_or_unspecified(rip):
                        ips.add(rip)
        except Exception:
            pass
    return ips


def count_udp_conntrack_ips(udp_ports):
    ips = set()
    ct_paths = ("/proc/net/nf_conntrack", "/proc/net/ip_conntrack")
    for path in ct_paths:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if "udp" not in line or "ASSURED" not in line:
                        continue
                    src_ip = None
                    dport = None
                    for tok in line.split():
                        if src_ip is None and tok.startswith("src="):
                            src_ip = tok[4:]
                        elif dport is None and tok.startswith("dport="):
                            try:
                                dport = int(tok[6:])
                            except ValueError:
                                pass
                        if src_ip is not None and dport is not None:
                            break
                    if dport is None or src_ip is None:
                        continue
                    if dport in udp_ports or (6000 <= dport <= 19999):
                        if src_ip.lower().startswith("::ffff:"):
                            src_ip = src_ip[7:]
                        if not _is_loopback_or_unspecified(src_ip):
                            ips.add(src_ip)
            break
        except Exception:
            pass
    return ips


def count_ssh_tunnel_sessions():
    target_uids = set()
    for uname in ("icmptunnel", "dnstunnel", "kkicmp", "kkdns"):
        try:
            target_uids.add(str(pwd.getpwnam(uname).pw_uid))
        except KeyError:
            pass
    if not target_uids:
        return 0

    sessions = 0
    for status_path in glob.glob("/proc/[0-9]*/status"):
        try:
            name = ""
            uid_match = False
            with open(status_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if line.startswith("Name:"):
                        name = line.split(":", 1)[1].strip()
                        if name != "sshd":
                            break
                    elif line.startswith("Uid:"):
                        uids = line.split(":", 1)[1].split()
                        if any(u in target_uids for u in uids[:2]):
                            uid_match = True
                        break
            if name == "sshd" and uid_match:
                sessions += 1
        except Exception:
            pass
    return sessions


def get_live_online_count():
    global _cached_at, _cached_count
    now = time.monotonic()
    with _cache_lock:
        if now - _cached_at < CACHE_TTL_SEC:
            return _cached_count
    tcp_ports, udp_ports = discover_protocol_ports()
    client_ips = count_tcp_established_ips(tcp_ports)
    client_ips.update(count_udp_conntrack_ips(udp_ports))
    total = len(client_ips) + count_ssh_tunnel_sessions()
    with _cache_lock:
        _cached_at = now
        _cached_count = total
    return total


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class OnlineStatsHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?", 1)[0].rstrip("/")
        if path not in ("", "/online.json", "/online", "/status.json"):
            self.send_response(404)
            self.end_headers()
            return
        _, max_users = get_settings()
        online = get_live_online_count()
        payload = json.dumps([{"onlines": str(online), "limite": str(max_users)}]).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        return


def main():
    port, _ = get_settings()
    server = ThreadedHTTPServer(("0.0.0.0", port), OnlineStatsHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
PY_EOF
  chmod +x /usr/local/bin/kk-online-stats.py

  cat >/etc/systemd/system/kk-online-stats.service <<'SVC_ONLINE_EOF'
[Unit]
Description=BunnyX / KoKo VPN Live Online User Count Endpoint (:8089/online.json)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/env python3 /usr/local/bin/kk-online-stats.py
Restart=always
RestartSec=3
MemoryMax=48M

[Install]
WantedBy=multi-user.target
SVC_ONLINE_EOF

  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable kk-online-stats.service >/dev/null 2>&1 || true
  systemctl restart kk-online-stats.service >/dev/null 2>&1 || true
  [[ -x /usr/local/bin/kk-vpn-open-ports ]] && /usr/local/bin/kk-vpn-open-ports >/dev/null 2>&1 || true
  echo -e "${GREEN}[OK] Online User Counter active on :${online_port}/online.json (Max ${max_users} users).${NC}"
}

install_unified_cli() {
  cat >"${CLI_BIN}" <<'CLI_EOF'
#!/usr/bin/env bash
set -euo pipefail

CACHE_DIR="/opt/kk-vpn/scripts"
BASE_RAW_BUNNYX="https://raw.githubusercontent.com/sugitan-byte/SNI-Stealth/main"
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
  echo -e "${BOLD}   BunnyX / KoKo VPN — Multi-Protocol VPS Dashboard (6..11)${NC}"
  echo -e "${CYAN}=================================================================${NC}"
  printf "  %-30s %b\n" "[6]  Stealth KSP-v2 (TCP)"      "$(svc_badge kk-stealth-v2)"
  printf "  %-30s %b\n" "[7]  Phantom-QUIC (UDP/H3)"     "$(svc_badge kk-phantom-quic)"
  printf "  %-30s %b\n" "[8]  NaiveProxy (HTTPS/QUIC)"   "$(svc_badge kk-naiveproxy)"
  printf "  %-30s %b\n" "[9]  ICMP Tunnel (ptunnel-ng)"  "$(svc_badge kk-icmp-ptunnel)"
  printf "  %-30s %b\n" "[10] ZI UDP (Port-Hopping)"     "$(svc_badge zivpn)"
  printf "  %-30s %b\n" "[11] DNS Tunnel (DoH/DoT/UDP)"  "$(svc_badge kk-dnstt)"
  printf "  %-30s %b\n" "[*]  Online Counter (Max 200)"  "$(svc_badge kk-online-stats)"
  printf "  %-30s %b\n" "[*]  Web Control Panel"         "$(svc_badge kk-web-panel)"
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
  if command -v kk-ziudp >/dev/null 2>&1; then
    echo -e "\n${YELLOW}>>> [10] ZI UDP (Port-Hopping 6000-19999):${NC}"
    kk-ziudp link 2>/dev/null || true
  fi
  if command -v kk-dns >/dev/null 2>&1; then
    echo -e "\n${YELLOW}>>> [11] DNS TUNNEL (DoH / DoT / UDP):${NC}"
    kk-dns link 2>/dev/null || true
  fi
  echo -e "\n${CYAN}========================================================${NC}"
  generate_bunny_link
}

generate_bunny_link() {
  local s_link="" q_link="" n_link="" i_link="" z_link="" d_link="" pub_ip="" online_port="8089" max_users="200"
  if [[ -f /etc/kk-vpn/online.env ]]; then
    local op mu
    op="$(grep -E '^ONLINE_PORT=' /etc/kk-vpn/online.env | cut -d= -f2 | tr -d '"[:space:]' || true)"
    mu="$(grep -E '^MAX_USERS=' /etc/kk-vpn/online.env | cut -d= -f2 | tr -d '"[:space:]' || true)"
    [[ "$op" =~ ^[0-9]+$ ]] && online_port="$op"
    [[ "$mu" =~ ^[0-9]+$ ]] && max_users="$mu"
  fi
  command -v kk-stealth >/dev/null 2>&1 && s_link="$(kk-stealth link 2>/dev/null | sed -r 's/\x1B\[[0-9;]*[A-Za-z]//g' | grep -oE 'kkstealth://[A-Za-z0-9+/=_-]+' | head -n1 || true)"
  command -v kk-quic    >/dev/null 2>&1 && q_link="$(kk-quic link 2>/dev/null    | sed -r 's/\x1B\[[0-9;]*[A-Za-z]//g' | grep -oE 'kkquic://[A-Za-z0-9+/=_-]+'    | head -n1 || true)"
  command -v kk-naive   >/dev/null 2>&1 && n_link="$(kk-naive link 2>/dev/null   | sed -r 's/\x1B\[[0-9;]*[A-Za-z]//g' | grep -oE 'kknaive://[A-Za-z0-9+/=_-]+'   | head -n1 || true)"
  command -v kk-icmp    >/dev/null 2>&1 && i_link="$(kk-icmp link 2>/dev/null    | sed -r 's/\x1B\[[0-9;]*[A-Za-z]//g' | grep -oE 'kkicmp://[A-Za-z0-9+/=_-]+'    | head -n1 || true)"
  command -v kk-ziudp   >/dev/null 2>&1 && z_link="$(kk-ziudp link 2>/dev/null   | sed -r 's/\x1B\[[0-9;]*[A-Za-z]//g' | grep -oE 'kkziudp://[A-Za-z0-9+/=_-]+'   | head -n1 || true)"
  command -v kk-dns     >/dev/null 2>&1 && d_link="$(kk-dns link 2>/dev/null     | sed -r 's/\x1B\[[0-9;]*[A-Za-z]//g' | grep -oE 'kkdns://[A-Za-z0-9+/=_-]+'     | head -n1 || true)"
  pub_ip="$(curl -4 -fsSL --max-time 4 https://api.ipify.org 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}' || echo "")"
  local srv_name="BunnyX (${pub_ip:-VPS})"
  local online_url=""
  [[ -n "$pub_ip" ]] && online_url="http://${pub_ip}:${online_port}/online.json"
  if [[ -z "$s_link" && -z "$q_link" && -z "$n_link" && -z "$i_link" && -z "$z_link" && -z "$d_link" ]]; then
    echo -e "${YELLOW}[i] No installed protocol links found yet.${NC}"
    return 0
  fi
  local b64=""
  if command -v python3 >/dev/null 2>&1; then
    b64="$(python3 - "$srv_name" "$pub_ip" "$online_url" "$max_users" "$s_link" "$q_link" "$n_link" "$i_link" "$z_link" "$d_link" <<'PY'
import sys, json, base64
name, host, online_url, max_users, s, q, n, i, z, d = sys.argv[1:11]
obj = {"v": 1, "name": name, "host": host, "flag": "sg", "max_users": int(max_users)}
if online_url: obj["online_url"] = online_url
if n: obj["naive"] = n
if s: obj["stealth"] = s
if q: obj["quic"] = q
if i: obj["icmp"] = i
if z: obj["ziudp"] = z
if d: obj["dns"] = d
raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
print(base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="))
PY
)"
  else
    local json="{\"v\":1,\"name\":\"${srv_name}\",\"host\":\"${pub_ip}\",\"flag\":\"sg\",\"max_users\":${max_users}"
    [[ -n "$online_url" ]] && json+=",\"online_url\":\"${online_url}\""
    [[ -n "$n_link" ]] && json+=",\"naive\":\"${n_link}\""
    [[ -n "$s_link" ]] && json+=",\"stealth\":\"${s_link}\""
    [[ -n "$q_link" ]] && json+=",\"quic\":\"${q_link}\""
    [[ -n "$i_link" ]] && json+=",\"icmp\":\"${i_link}\""
    [[ -n "$z_link" ]] && json+=",\"ziudp\":\"${z_link}\""
    [[ -n "$d_link" ]] && json+=",\"dns\":\"${d_link}\""
    json+="}"
    b64="$(printf '%s' "$json" | base64 | tr -d '\n' | tr '+/' '-_' | tr -d '=')"
  fi
  if [[ -n "$online_url" ]]; then
    echo -e "\n${CYAN}[*] Server Note Online User Count URL (Max ${max_users}):${NC} ${online_url}"
  fi
  echo -e "\n${GREEN}${BOLD}>>> UNIFIED BUNNYX ADMIN LINK (ALL PROTOCOLS IN ONE):${NC}"
  echo "bunny://${b64}"
  echo -e "${CYAN}========================================================${NC}\n"
}

restart_all() {
  [[ -x /usr/local/bin/kk-vpn-open-ports ]] && /usr/local/bin/kk-vpn-open-ports || true
  for s in kk-stealth-v2 kk-phantom-quic kk-naiveproxy kk-icmp-ptunnel zivpn kk-dnstt kk-online-stats kk-web-panel; do
    if systemctl list-unit-files "${s}.service" 2>/dev/null | grep -q "${s}.service"; then
      systemctl restart "$s" && echo -e "${GREEN}[OK] Restarted ${s}${NC}" || true
    fi
  done
}

case "${1:-menu}" in
  status) show_status; exit 0 ;;
  links|link) show_all_links; exit 0 ;;
  bunny) generate_bunny_link; exit 0 ;;
  panel)
    if command -v kk-panel >/dev/null 2>&1; then
      kk-panel info
    else
      echo -e "${YELLOW}[i] Web Panel not installed yet. Install with: curl -fsSL ${BASE_RAW_BUNNYX}/install_panel.sh | sudo bash${NC}"
    fi
    exit 0
    ;;
  ports|firewall) [[ -x /usr/local/bin/kk-vpn-open-ports ]] && /usr/local/bin/kk-vpn-open-ports; exit 0 ;;
  restart) restart_all; exit 0 ;;
esac

while true; do
  clear 2>/dev/null || true
  show_status
  echo "  1) Show ALL One-Click Admin Links & bunny:// Bundle"
  echo "  2) Manage [6]  Stealth KSP-v2      (kk-stealth)"
  echo "  3) Manage [7]  Phantom-QUIC        (kk-quic)"
  echo "  4) Manage [8]  NaiveProxy          (kk-naive)"
  echo "  5) Manage [9]  ICMP Tunnel         (kk-icmp)"
  echo "  6) Manage [10] ZI UDP              (kk-ziudp)"
  echo "  7) Manage [11] DNS Tunnel          (kk-dns)"
  echo "  8) Install / Re-install a Protocol (run install_all.sh)"
  echo "  9) Restart All Installed Protocols"
  echo " 10) Web Control Panel Info          (kk-panel)"
  echo "  0) Exit"
  echo -e "${CYAN}-----------------------------------------------------------------${NC}"
  read -rp "Select option [0-10]: " opt
  case "$opt" in
    1) show_all_links; read -rp "Press Enter..." _ ;;
    2) command -v kk-stealth >/dev/null && kk-stealth || { echo "Stealth not installed."; read -rp "Press Enter..." _; } ;;
    3) command -v kk-quic >/dev/null && kk-quic || { echo "Phantom-QUIC not installed."; read -rp "Press Enter..." _; } ;;
    4) command -v kk-naive >/dev/null && kk-naive || { echo "NaiveProxy not installed."; read -rp "Press Enter..." _; } ;;
    5) command -v kk-icmp >/dev/null && kk-icmp || { echo "ICMP Tunnel not installed."; read -rp "Press Enter..." _; } ;;
    6) command -v kk-ziudp >/dev/null && kk-ziudp || { echo "ZI UDP not installed."; read -rp "Press Enter..." _; } ;;
    7) command -v kk-dns >/dev/null && kk-dns || { echo "DNS Tunnel not installed."; read -rp "Press Enter..." _; } ;;
    8)
      if [[ -x "${CACHE_DIR}/install_all.sh" ]]; then
        bash "${CACHE_DIR}/install_all.sh"
      else
        curl -fsSL "${BASE_RAW_BUNNYX}/install_all.sh" -o "${CACHE_DIR}/install_all.sh"
        chmod +x "${CACHE_DIR}/install_all.sh"
        bash "${CACHE_DIR}/install_all.sh"
      fi
      ;;
    9) restart_all; read -rp "Press Enter..." _ ;;
    10)
      if command -v kk-panel >/dev/null 2>&1; then
        kk-panel info
      else
        echo "Web Panel not installed. Installing now..."
        curl -fsSL "${BASE_RAW_BUNNYX}/install_panel.sh" | bash
      fi
      read -rp "Press Enter..." _
      ;;
    0) exit 0 ;;
  esac
done
CLI_EOF
  chmod +x "${CLI_BIN}"
  ln -sf "${CLI_BIN}" /usr/local/bin/bunny-vpn
}

install_all_stack() {
  echo -e "${CYAN}${BOLD}=== INSTALLING FULL BUNNYX 6-PROTOCOL STACK WITH ZERO PORT CONFLICTS ===${NC}"
  echo "  Port layout on ONE VPS:"
  echo "    - [8]  NaiveProxy     : TCP + UDP 443 (Domain + Let's Encrypt)"
  echo "    - [6]  Stealth KSP-v2 : TCP 8443 (or 443 if NaiveProxy skipped)"
  echo "    - [7]  Phantom-QUIC   : UDP 8444 (or 443 if NaiveProxy skipped)"
  echo "    - [9]  ICMP Tunnel    : ICMP Echo -> SSH 22"
  echo "    - [10] ZI UDP         : UDP 5667 + Port-Hopping DNAT 6000-19999"
  echo "    - [11] DNS Tunnel     : UDP 53 (DoH / DoT / UDP -> DNSTT -> SSH 22)"
  echo ""

  local naive_domain="" ns_domain=""
  if [[ -t 0 ]]; then
    read -rp "Enter Domain for NaiveProxy TLS (leave blank to skip NaiveProxy): " naive_domain
    local default_ns=""
    [[ -n "$naive_domain" ]] && default_ns="t.${naive_domain}"
    read -rp "Enter NS Subdomain for DNS Tunnel [${default_ns:-t.yourdomain.com}]: " ns_domain
    ns_domain="${ns_domain:-$default_ns}"
  fi
  if [[ -n "$naive_domain" ]]; then
    install_naive --domain "$naive_domain" --port 443 -y
  else
    echo -e "${YELLOW}[i] Skipping NaiveProxy (no domain provided). You can add it anytime via 'kk-vpn'.${NC}"
  fi

  install_stealth
  install_quic --auto
  install_icmp --auto
  install_ziudp --auto
  if [[ -n "$ns_domain" ]]; then
    install_dns --auto --ns-domain "$ns_domain"
  else
    install_dns --auto
  fi
  install_panel
}

main() {
  if [[ -f "${BASH_SOURCE[0]:-}" ]]; then
    if [[ "$(realpath "${BASH_SOURCE[0]}" 2>/dev/null || echo "")" != "${CACHE_DIR}/install_all.sh" ]]; then
      cp "${BASH_SOURCE[0]}" "${CACHE_DIR}/install_all.sh" 2>/dev/null || true
    fi
    chmod +x "${CACHE_DIR}/install_all.sh" 2>/dev/null || true
  fi
  auto_open_all_ports
  install_online_stats 200 8089
  install_unified_cli

  if [[ $# -gt 0 ]]; then
    local mode="" domain="" ns_domain="" zi_pass="" max_users="200"
    local want_panel="0" panel_port="" panel_user="" panel_pass=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --all) mode="all"; want_panel="1"; shift ;;
        --online) install_online_stats "${max_users}" 8089; shift ;;
        --max-users) max_users="$2"; install_online_stats "${max_users}" 8089; shift 2 ;;
        --panel) want_panel="1"; shift ;;
        --panel-port) panel_port="$2"; want_panel="1"; shift 2 ;;
        --panel-user) panel_user="$2"; want_panel="1"; shift 2 ;;
        --panel-pass) panel_pass="$2"; want_panel="1"; shift 2 ;;
        --stealth) install_stealth; shift ;;
        --quic) install_quic --auto; shift ;;
        --naive) mode="naive"; shift ;;
        --domain) domain="$2"; shift 2 ;;
        --icmp) install_icmp --auto; shift ;;
        --ziudp|--zi-udp) mode="${mode:-ziudp}"; [[ "$mode" != "all" ]] && install_ziudp --auto; shift ;;
        --zi-pass) zi_pass="$2"; shift 2 ;;
        --dns) mode="${mode:-dns}"; shift ;;
        --ns-domain) ns_domain="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    if [[ "$mode" == "naive" ]]; then
      install_naive --domain "$domain" --port 443 -y
    elif [[ "$mode" == "dns" ]]; then
      if [[ -n "$ns_domain" ]]; then
        install_dns --auto --ns-domain "$ns_domain"
      elif [[ -n "$domain" ]]; then
        install_dns --auto --ns-domain "t.${domain}"
      else
        install_dns --auto
      fi
    elif [[ "$mode" == "all" ]]; then
      if [[ -n "$domain" ]]; then
        install_naive --domain "$domain" --port 443 -y
      fi
      install_stealth
      install_quic --auto
      install_icmp --auto
      if [[ -n "$zi_pass" ]]; then
        install_ziudp --auto --password "$zi_pass"
      else
        install_ziudp --auto
      fi
      local eff_ns="${ns_domain}"
      [[ -z "$eff_ns" && -n "$domain" ]] && eff_ns="t.${domain}"
      if [[ -n "$eff_ns" ]]; then
        install_dns --auto --ns-domain "$eff_ns"
      else
        install_dns --auto
      fi
      auto_open_all_ports
    fi
    if [[ "${want_panel}" == "1" ]]; then
      local p_args=()
      [[ -n "${panel_port}" ]] && p_args+=(--port "${panel_port}")
      [[ -n "${panel_user}" ]] && p_args+=(--user "${panel_user}")
      [[ -n "${panel_pass}" ]] && p_args+=(--pass "${panel_pass}")
      install_panel "${p_args[@]}"
    fi
    "${CLI_BIN}" links
    exit 0
  fi

  while true; do
    echo ""
    echo -e "${CYAN}${BOLD}=================================================================${NC}"
    echo -e "${BOLD}   BunnyX / KoKo VPN — All-in-One VPS Installer (6..11)${NC}"
    echo -e "${CYAN}${BOLD}=================================================================${NC}"
    echo "  1) Install ALL (Naive + Stealth + QUIC + ICMP + ZI UDP + DNS + Panel)"
    echo "  2) Install [6]  Stealth KSP-v2      (TCP TLS 1.3 Chrome JA3)"
    echo "  3) Install [7]  Phantom-QUIC        (UDP HTTP/3 QUIC v1)"
    echo "  4) Install [8]  NaiveProxy          (Caddy HTTPS/QUIC :443)"
    echo "  5) Install [9]  ICMP Tunnel         (ptunnel-ng + SSH)"
    echo "  6) Install [10] ZI UDP              (Port-Hopping UDP 6000-19999)"
    echo "  7) Install [11] DNS Tunnel          (DNSTT UDP :53 -> DoH/DoT/UDP)"
    echo "  8) Install [*]  Web Control Panel   (Live Dashboard + Protocol UI)"
    echo "  9) Show ALL One-Click Admin Links   (kk-vpn links)"
    echo " 10) Open Dashboard Manager           (kk-vpn)"
    echo "  0) Exit"
    echo -e "${CYAN}=================================================================${NC}"
    if [[ ! -t 0 ]]; then
      echo -e "${YELLOW}[i] Non-interactive pipe detected — installing Stealth + QUIC + ICMP + ZI UDP + DNS + Web Panel.${NC}"
      echo -e "${CYAN}    Run 'kk-vpn' afterwards to add NaiveProxy (needs TLS domain) or set custom NS domain.${NC}"
      install_stealth
      install_quic --auto
      install_icmp --auto
      install_ziudp --auto
      install_dns --auto
      install_panel
      "${CLI_BIN}" links
      exit 0
    fi
    read -rp "Select option [0-10]: " choice
    case "$choice" in
      1) install_all_stack; "${CLI_BIN}" links ;;
      2) install_stealth ;;
      3) install_quic ;;
      4) install_naive ;;
      5) install_icmp ;;
      6) install_ziudp ;;
      7) install_dns ;;
      8) install_panel ;;
      9) "${CLI_BIN}" links ;;
      10) exec "${CLI_BIN}" ;;
      0) exit 0 ;;
    esac
  done
}

main "$@"
