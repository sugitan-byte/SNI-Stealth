#!/usr/bin/env python3
"""
BunnyX / KoKo VPN — Lightweight Web Control Panel Server
Zero external Python dependencies (Python 3 stdlib only).

Features:
- PBKDF2-HMAC-SHA256 authenticated admin login with HttpOnly SameSite=Strict cookies
  and IP brute-force lockout protection
- Secret URL path prefix (/bx-xxxxxx/) so scanners receive 404 on /
- Real-time 2s background telemetry sampler (CPU %, RAM, Storage, Network RX/TX,
  per-protocol active Online Users & 60-sample rolling history)
- Control Center for all 6 VPN protocols (Naive, Stealth, QUIC, ICMP, ZI UDP, DNS)
  + Online Counter (200 max) + Firewall opener + Live journalctl logs
- One-click bunny:// bundle & individual kk*:// links API
"""

import base64
import collections
import glob
import hashlib
import hmac
import http.cookies
import http.server
import json
import os
import platform
import pwd
import re
import secrets
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import threading
import time
import urllib.parse
import urllib.request

PANEL_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = "/etc/kk-vpn/panel.json"
ONLINE_ENV_PATH = "/etc/kk-vpn/online.env"
INDEX_HTML_PATH = os.path.join(PANEL_DIR, "index.html")

ALLOWED_SERVICES = {
    "naive": "kk-naiveproxy",
    "stealth": "kk-stealth-v2",
    "quic": "kk-phantom-quic",
    "icmp": "kk-icmp-ptunnel",
    "ziudp": "zivpn",
    "dns": "kk-dnstt",
    "online": "kk-online-stats",
    "panel": "kk-web-panel",
}

_config_lock = threading.Lock()
_login_attempts = {}  # ip -> (fail_count, lock_until_monotonic)
_login_lock = threading.Lock()
_pub_ip_cache = {"ip": "", "ts": 0.0}


def load_panel_config():
    with _config_lock:
        if not os.path.isfile(CONFIG_PATH):
            return {
                "port": 2053,
                "secret_path": "bunnyx",
                "username": "admin",
                "password_salt": "",
                "password_hash": "",
                "session_secret": secrets.token_hex(32),
                "tls_cert": "",
                "tls_key": "",
            }
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        if not cfg.get("session_secret"):
            cfg["session_secret"] = secrets.token_hex(32)
        return cfg


def save_panel_config(cfg):
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    with _config_lock:
        tmp = CONFIG_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, CONFIG_PATH)


def hash_password(password, salt=None):
    if not salt:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 150_000
    )
    return salt, dk.hex()


def verify_password(password, salt, expected_hex):
    if not salt or not expected_hex:
        return False
    _, got = hash_password(password, salt)
    return hmac.compare_digest(got, expected_hex)


def make_session_token(username, secret_hex):
    exp = int(time.time()) + 86400  # 24 hours
    payload = f"{username}:{exp}"
    sig = hmac.new(
        secret_hex.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    raw = f"{payload}:{sig}".encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def verify_session_token(token, expected_user, secret_hex):
    if not token:
        return False
    try:
        padded = token + "=" * (-len(token) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
        parts = decoded.split(":")
        if len(parts) != 3:
            return False
        user, exp_str, sig = parts
        if user != expected_user:
            return False
        if int(exp_str) < int(time.time()):
            return False
        expected_sig = hmac.new(
            secret_hex.encode("utf-8"),
            f"{user}:{exp_str}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(sig, expected_sig)
    except Exception:
        return False


def read_kv(path):
    out = {}
    if not os.path.isfile(path):
        return out
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    except Exception:
        pass
    return out


def update_kv_file(path, updates, quote_values=False):
    if not os.path.isfile(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        lines = []
    else:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.read().splitlines()

    seen = set()
    new_lines = []
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            k = stripped.split("=", 1)[0].strip()
            if k in updates:
                val = str(updates[k])
                formatted = f'"{val}"' if quote_values else val
                new_lines.append(f"{k}={formatted}")
                seen.add(k)
                continue
        new_lines.append(line)

    for k, v in updates.items():
        if k not in seen:
            val = str(v)
            formatted = f'"{val}"' if quote_values else val
            new_lines.append(f"{k}={formatted}")

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(new_lines) + "\n")


def get_public_ip():
    now = time.monotonic()
    if _pub_ip_cache["ip"] and (now - _pub_ip_cache["ts"]) < 300:
        return _pub_ip_cache["ip"]
    ip = ""
    try:
        req = urllib.request.Request(
            "https://api.ipify.org", headers={"User-Agent": "BunnyX-Panel/1.0"}
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            cand = resp.read().decode("utf-8", errors="ignore").strip()
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", cand):
                ip = cand
    except Exception:
        pass
    if not ip:
        try:
            out = subprocess.check_output(
                ["hostname", "-I"], stderr=subprocess.DEVNULL, timeout=2
            ).decode("utf-8", errors="ignore")
            for tok in out.split():
                if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", tok) and not tok.startswith("127."):
                    ip = tok
                    break
        except Exception:
            ip = "127.0.0.1"
    _pub_ip_cache["ip"] = ip or "127.0.0.1"
    _pub_ip_cache["ts"] = now
    return _pub_ip_cache["ip"]


def get_os_pretty():
    kv = read_kv("/etc/os-release")
    return kv.get("PRETTY_NAME") or f"{platform.system()} {platform.release()}"


def get_cpu_model():
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.lower().startswith("model name") and ":" in line:
                    return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return platform.processor() or platform.machine() or "Linux CPU"


def read_cpu_ticks():
    try:
        with open("/proc/stat", "r", encoding="utf-8") as f:
            parts = f.readline().split()
            if parts and parts[0] == "cpu":
                vals = [int(x) for x in parts[1:]]
                idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
                total = sum(vals)
                return total, idle
    except Exception:
        pass
    return 0, 0


def read_mem_info():
    info = {}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if ":" in line:
                    k, v = line.split(":", 1)
                    toks = v.strip().split()
                    if toks and toks[0].isdigit():
                        info[k.strip()] = int(toks[0]) * 1024
    except Exception:
        pass
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", info.get("MemFree", 0))
    used = max(0, total - avail)
    swap_total = info.get("SwapTotal", 0)
    swap_free = info.get("SwapFree", 0)
    swap_used = max(0, swap_total - swap_free)
    pct = round((used / total) * 100.0, 1) if total > 0 else 0.0
    return {
        "total_bytes": total,
        "used_bytes": used,
        "avail_bytes": avail,
        "percent": pct,
        "swap_total_bytes": swap_total,
        "swap_used_bytes": swap_used,
    }


def read_disk_info():
    try:
        st = os.statvfs("/")
        total = st.f_frsize * st.f_blocks
        free = st.f_frsize * st.f_bavail
        used = max(0, total - (st.f_frsize * st.f_bfree))
        pct = round((used / total) * 100.0, 1) if total > 0 else 0.0
        return {
            "total_bytes": total,
            "used_bytes": used,
            "free_bytes": free,
            "percent": pct,
        }
    except Exception:
        return {"total_bytes": 0, "used_bytes": 0, "free_bytes": 0, "percent": 0.0}


def read_net_totals():
    rx_total = 0
    tx_total = 0
    try:
        with open("/proc/net/dev", "r", encoding="utf-8") as f:
            for line in f.readlines()[2:]:
                if ":" not in line:
                    continue
                iface, rest = line.split(":", 1)
                iface = iface.strip()
                if iface == "lo" or iface.startswith("docker") or iface.startswith("veth"):
                    continue
                cols = rest.split()
                if len(cols) >= 9:
                    rx_total += int(cols[0])
                    tx_total += int(cols[8])
    except Exception:
        pass
    return rx_total, tx_total


def read_uptime_seconds():
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            return int(float(f.readline().split()[0]))
    except Exception:
        return 0


def discover_ports():
    naive_port = 443
    stealth_port = 8443
    quic_port = 8444
    zi_port = 5667

    nv = read_kv("/etc/kk-naive/naive.env")
    if nv.get("NAIVE_PORT", "").isdigit():
        naive_port = int(nv["NAIVE_PORT"])

    st = read_kv("/opt/kk-stealth-v2/server.properties")
    if st.get("listenPort", "").isdigit():
        stealth_port = int(st["listenPort"])

    qc = read_kv("/etc/phantom-quic/server.properties")
    if qc.get("port", "").isdigit():
        quic_port = int(qc["port"])

    zi = read_kv("/etc/zivpn/zi.env")
    if zi.get("ZI_PORT", "").isdigit():
        zi_port = int(zi["ZI_PORT"])

    return {
        "naive": naive_port,
        "stealth": stealth_port,
        "quic": quic_port,
        "ziudp": zi_port,
    }


def _parse_proc_ip(hex_ip, is_v6):
    try:
        if not is_v6:
            return socket.inet_ntop(socket.AF_INET, struct.pack("<I", int(hex_ip, 16)))
        raw = bytes.fromhex(hex_ip)
        if len(raw) != 16:
            return ""
        fixed = b"".join(
            struct.pack("<I", struct.unpack(">I", raw[i : i + 4])[0])
            for i in range(0, 16, 4)
        )
        addr = socket.inet_ntop(socket.AF_INET6, fixed)
        return addr[7:] if addr.lower().startswith("::ffff:") else addr
    except Exception:
        return ""


def _is_local_ip(ip):
    if not ip:
        return True
    low = ip.lower()
    return (
        low.startswith("127.")
        or low in ("0.0.0.0", "::1", "::")
        or low.startswith("fe80:")
    )


def sample_online_users():
    ports = discover_ports()
    online_env = read_kv(ONLINE_ENV_PATH)
    max_users = int(online_env.get("MAX_USERS", "200")) if online_env.get("MAX_USERS", "").isdigit() else 200
    online_port = int(online_env.get("ONLINE_PORT", "8089")) if online_env.get("ONLINE_PORT", "").isdigit() else 8089

    per_proto_ips = {
        "naive": set(),
        "stealth": set(),
        "quic": set(),
        "ziudp": set(),
    }

    # TCP established peers (NaiveProxy & Stealth)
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
                    _, lport_hex = parts[1].split(":")
                    rem_hex, _ = parts[2].split(":")
                    lport = int(lport_hex, 16)
                    if lport != ports["naive"] and lport != ports["stealth"]:
                        continue
                    rip = _parse_proc_ip(rem_hex, is_v6)
                    if _is_local_ip(rip):
                        continue
                    if lport == ports["naive"]:
                        per_proto_ips["naive"].add(rip)
                    elif lport == ports["stealth"]:
                        per_proto_ips["stealth"].add(rip)
        except Exception:
            pass

    # UDP assured flows (Phantom-QUIC, NaiveProxy H3, ZI UDP)
    for ct_path in ("/proc/net/nf_conntrack", "/proc/net/ip_conntrack"):
        if not os.path.isfile(ct_path):
            continue
        try:
            with open(ct_path, "r", encoding="utf-8", errors="ignore") as f:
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
                    if src_ip is None or dport is None:
                        continue
                    if src_ip.lower().startswith("::ffff:"):
                        src_ip = src_ip[7:]
                    if _is_local_ip(src_ip):
                        continue
                    if dport == ports["quic"]:
                        per_proto_ips["quic"].add(src_ip)
                    elif dport == ports["ziudp"] or (6000 <= dport <= 19999):
                        per_proto_ips["ziudp"].add(src_ip)
                    elif dport == ports["naive"]:
                        per_proto_ips["naive"].add(src_ip)
            break
        except Exception:
            pass

    # SSH-backed tunnel sessions (ICMP & DNS)
    icmp_uids = set()
    dns_uids = set()
    for u in ("icmptunnel", "kkicmp"):
        try:
            icmp_uids.add(str(pwd.getpwnam(u).pw_uid))
        except KeyError:
            pass
    for u in ("dnstunnel", "kkdns"):
        try:
            dns_uids.add(str(pwd.getpwnam(u).pw_uid))
        except KeyError:
            pass

    icmp_count = 0
    dns_count = 0
    if icmp_uids or dns_uids:
        for sp in glob.glob("/proc/[0-9]*/status"):
            try:
                name = ""
                uids = []
                with open(sp, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        if line.startswith("Name:"):
                            name = line.split(":", 1)[1].strip()
                            if name != "sshd":
                                break
                        elif line.startswith("Uid:"):
                            uids = line.split(":", 1)[1].split()[:2]
                            break
                if name == "sshd" and uids:
                    if any(u in icmp_uids for u in uids):
                        icmp_count += 1
                    elif any(u in dns_uids for u in uids):
                        dns_count += 1
            except Exception:
                pass

    all_ips = set()
    for s in per_proto_ips.values():
        all_ips.update(s)
    total = len(all_ips) + icmp_count + dns_count
    pct = min(100.0, round((total / max(1, max_users)) * 100.0, 1))
    pub_ip = get_public_ip()
    return {
        "online": total,
        "max_users": max_users,
        "percent": pct,
        "online_port": online_port,
        "online_url": f"http://{pub_ip}:{online_port}/online.json",
        "by_protocol": {
            "naive": len(per_proto_ips["naive"]),
            "stealth": len(per_proto_ips["stealth"]),
            "quic": len(per_proto_ips["quic"]),
            "icmp": icmp_count,
            "ziudp": len(per_proto_ips["ziudp"]),
            "dns": dns_count,
        },
    }


class TelemetrySampler:
    def __init__(self):
        self._lock = threading.Lock()
        self._history = collections.deque(maxlen=60)
        self._latest = {}
        self._prev_cpu = read_cpu_ticks()
        self._prev_net = read_net_totals()
        self._prev_ts = time.monotonic()
        self._cpu_cores = os.cpu_count() or 1
        self._cpu_model = get_cpu_model()
        self._os_name = get_os_pretty()
        self._hostname = socket.gethostname()
        self._sample_once(initial=True)

    def start(self):
        t = threading.Thread(target=self._loop, daemon=True)
        t.start()

    def _loop(self):
        while True:
            time.sleep(2.0)
            try:
                self._sample_once(initial=False)
            except Exception:
                pass

    def _sample_once(self, initial=False):
        now = time.monotonic()
        dt = max(0.5, now - self._prev_ts)

        cur_cpu = read_cpu_ticks()
        d_total = max(1, cur_cpu[0] - self._prev_cpu[0])
        d_idle = max(0, cur_cpu[1] - self._prev_cpu[1])
        cpu_pct = 0.0 if initial else round(max(0.0, min(100.0, (1.0 - (d_idle / d_total)) * 100.0)), 1)
        self._prev_cpu = cur_cpu

        cur_net = read_net_totals()
        rx_bps = 0.0 if initial else max(0.0, (cur_net[0] - self._prev_net[0]) / dt)
        tx_bps = 0.0 if initial else max(0.0, (cur_net[1] - self._prev_net[1]) / dt)
        self._prev_net = cur_net
        self._prev_ts = now

        mem = read_mem_info()
        disk = read_disk_info()
        users = sample_online_users()
        try:
            l1, l5, l15 = os.getloadavg()
            load_avg = [round(l1, 2), round(l5, 2), round(l15, 2)]
        except Exception:
            load_avg = [0.0, 0.0, 0.0]

        point = {
            "ts": int(time.time()),
            "cpu": cpu_pct,
            "ram": mem["percent"],
            "rx_bps": round(rx_bps, 1),
            "tx_bps": round(tx_bps, 1),
            "online": users["online"],
        }

        snapshot = {
            "server": {
                "hostname": self._hostname,
                "ip": get_public_ip(),
                "os": self._os_name,
                "arch": platform.machine(),
                "uptime_sec": read_uptime_seconds(),
                "cpu_model": self._cpu_model,
                "cpu_cores": self._cpu_cores,
                "load_avg": load_avg,
            },
            "cpu": {"percent": cpu_pct, "cores": self._cpu_cores, "load_avg": load_avg},
            "ram": mem,
            "disk": disk,
            "network": {
                "rx_bps": round(rx_bps, 1),
                "tx_bps": round(tx_bps, 1),
                "rx_total_bytes": cur_net[0],
                "tx_total_bytes": cur_net[1],
            },
            "users": users,
        }

        with self._lock:
            self._history.append(point)
            self._latest = snapshot

    def get_snapshot(self):
        with self._lock:
            out = dict(self._latest)
            out["history"] = list(self._history)
            return out


SAMPLER = TelemetrySampler()


def inspect_systemd_service(svc_name):
    if not shutil.which("systemctl"):
        return {"status": "not_installed", "memory_bytes": 0, "since": ""}
    try:
        res = subprocess.run(
            [
                "systemctl",
                "show",
                f"{svc_name}.service",
                "--property=LoadState,ActiveState,SubState,MemoryCurrent,ActiveEnterTimestamp",
            ],
            capture_output=True,
            text=True,
            timeout=3,
        )
        props = {}
        for line in res.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                props[k.strip()] = v.strip()
        load_state = props.get("LoadState", "not-found")
        active_state = props.get("ActiveState", "inactive")
        if load_state == "not-found":
            status = "not_installed"
        elif active_state == "active":
            status = "running"
        else:
            status = "stopped"
        mem_raw = props.get("MemoryCurrent", "0")
        mem_bytes = int(mem_raw) if mem_raw.isdigit() and int(mem_raw) < (1 << 60) else 0
        return {
            "status": status,
            "sub_state": props.get("SubState", ""),
            "memory_bytes": mem_bytes,
            "since": props.get("ActiveEnterTimestamp", ""),
        }
    except Exception:
        return {"status": "unknown", "memory_bytes": 0, "since": ""}


def extract_cli_link(cmd_name, scheme):
    if not shutil.which(cmd_name):
        return ""
    try:
        out = subprocess.check_output(
            [cmd_name, "link"], stderr=subprocess.DEVNULL, text=True, timeout=4
        )
        clean = re.sub(r"\x1B\[[0-9;]*[A-Za-z]", "", out)
        m = re.search(rf"{re.escape(scheme)}://[A-Za-z0-9+/=_-]+", clean)
        return m.group(0) if m else ""
    except Exception:
        return ""


def get_all_links():
    pub_ip = get_public_ip()
    online_env = read_kv(ONLINE_ENV_PATH)
    online_port = online_env.get("ONLINE_PORT", "8089")
    max_users = int(online_env.get("MAX_USERS", "200")) if online_env.get("MAX_USERS", "").isdigit() else 200
    online_url = f"http://{pub_ip}:{online_port}/online.json"

    links = {
        "naive": extract_cli_link("kk-naive", "kknaive"),
        "stealth": extract_cli_link("kk-stealth", "kkstealth"),
        "quic": extract_cli_link("kk-quic", "kkquic"),
        "icmp": extract_cli_link("kk-icmp", "kkicmp"),
        "ziudp": extract_cli_link("kk-ziudp", "kkziudp"),
        "dns": extract_cli_link("kk-dns", "kkdns"),
    }

    bunny_link = ""
    if any(links.values()):
        bundle = {
            "v": 1,
            "name": f"BunnyX ({pub_ip})",
            "host": pub_ip,
            "flag": "sg",
            "max_users": max_users,
            "online_url": online_url,
        }
        for key in ("naive", "stealth", "quic", "icmp", "ziudp", "dns"):
            if links[key]:
                bundle[key] = links[key]
        raw = json.dumps(bundle, separators=(",", ":")).encode("utf-8")
        bunny_link = "bunny://" + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return {
        "bunny": bunny_link,
        "online_url": online_url,
        "max_users": max_users,
        "protocols": links,
    }


def get_protocols_overview():
    snap = SAMPLER.get_snapshot()
    by_proto = snap.get("users", {}).get("by_protocol", {})

    nv = read_kv("/etc/kk-naive/naive.env")
    st = read_kv("/opt/kk-stealth-v2/server.properties")
    qc = read_kv("/etc/phantom-quic/server.properties")
    ic = read_kv("/etc/kk-icmp/icmp.env")
    zi = read_kv("/etc/zivpn/zi.env")
    dn = read_kv("/etc/kk-dns/dns.env")
    on = read_kv(ONLINE_ENV_PATH)

    items = [
        {
            "id": "naive",
            "name": "NaiveProxy",
            "tag": "TLS 1.3 / HTTP2 & H3",
            "service": "kk-naiveproxy",
            "transport": "TCP + UDP",
            "port": nv.get("NAIVE_PORT", "443"),
            "online": by_proto.get("naive", 0),
            "config": {
                "domain": nv.get("NAIVE_DOMAIN", ""),
                "port": nv.get("NAIVE_PORT", "443"),
                "username": nv.get("NAIVE_USER", ""),
                "password": nv.get("NAIVE_PASS", ""),
            },
            **inspect_systemd_service("kk-naiveproxy"),
        },
        {
            "id": "stealth",
            "name": "Stealth KSP-v2",
            "tag": "TLS 1.3 + ChaCha20 Mux",
            "service": "kk-stealth-v2",
            "transport": "TCP",
            "port": st.get("listenPort", "8443"),
            "online": by_proto.get("stealth", 0),
            "config": {
                "port": st.get("listenPort", "8443"),
                "sni": st.get("sni", ""),
                "token": st.get("authToken", ""),
            },
            **inspect_systemd_service("kk-stealth-v2"),
        },
        {
            "id": "quic",
            "name": "Phantom-QUIC",
            "tag": "HTTP/3 QUIC v1",
            "service": "kk-phantom-quic",
            "transport": "UDP",
            "port": qc.get("port", "8444"),
            "online": by_proto.get("quic", 0),
            "config": {
                "port": qc.get("port", "8444"),
                "sni": qc.get("sni", ""),
                "token": qc.get("token", ""),
            },
            **inspect_systemd_service("kk-phantom-quic"),
        },
        {
            "id": "icmp",
            "name": "ICMP Tunnel",
            "tag": "Layer-3 Echo + SSH",
            "service": "kk-icmp-ptunnel",
            "transport": "ICMP / SSH :22",
            "port": ic.get("SSH_PORT", "22"),
            "online": by_proto.get("icmp", 0),
            "config": {
                "ptunnel_pass": ic.get("PTUNNEL_PASS", ""),
                "ssh_user": ic.get("SSH_USER", "icmptunnel"),
                "ssh_pass": ic.get("SSH_PASS", ""),
            },
            **inspect_systemd_service("kk-icmp-ptunnel"),
        },
        {
            "id": "ziudp",
            "name": "ZI UDP",
            "tag": "Multi-Port UDP 6000-19999",
            "service": "zivpn",
            "transport": "UDP Hop",
            "port": f"{zi.get('ZI_PORT', '5667')} (6000-19999)",
            "online": by_proto.get("ziudp", 0),
            "config": {
                "port": zi.get("ZI_PORT", "5667"),
                "password": zi.get("ZI_PASS", ""),
                "obfs": zi.get("ZI_OBFS", "zivpn"),
            },
            **inspect_systemd_service("zivpn"),
        },
        {
            "id": "dns",
            "name": "DNS Tunnel",
            "tag": "DoH / DoT / UDP DNSTT",
            "service": "kk-dnstt",
            "transport": "UDP :53",
            "port": "53",
            "online": by_proto.get("dns", 0),
            "config": {
                "ns_domain": dn.get("NS_DOMAIN", ""),
                "doh_url": dn.get("DOH_URL", "https://dns.google.com/dns-query"),
                "ssh_user": dn.get("SSH_USER", "dnstunnel"),
                "ssh_pass": dn.get("SSH_PASS", ""),
            },
            **inspect_systemd_service("kk-dnstt"),
        },
    ]

    online_svc = {
        "id": "online",
        "name": "Online User Counter",
        "tag": f"Max {on.get('MAX_USERS', '200')} Users",
        "service": "kk-online-stats",
        "port": on.get("ONLINE_PORT", "8089"),
        "max_users": int(on.get("MAX_USERS", "200")) if on.get("MAX_USERS", "").isdigit() else 200,
        **inspect_systemd_service("kk-online-stats"),
    }
    return {"protocols": items, "online_service": online_svc}


def run_firewall_fix():
    if os.path.isfile("/usr/local/bin/kk-vpn-open-ports"):
        subprocess.run(["/usr/local/bin/kk-vpn-open-ports"], timeout=20, check=False)
    ports_out = ""
    if shutil.which("ss"):
        try:
            ports_out = subprocess.check_output(
                ["ss", "-tuln"], stderr=subprocess.DEVNULL, text=True, timeout=4
            )
        except Exception:
            pass
    return {"ok": True, "listening": ports_out}


def apply_protocol_action(proto_id, action):
    if action not in ("start", "stop", "restart"):
        return False, "Unsupported action"
    if proto_id == "all":
        for pid in ("naive", "stealth", "quic", "icmp", "ziudp", "dns", "online"):
            svc = ALLOWED_SERVICES[pid]
            if inspect_systemd_service(svc)["status"] != "not_installed":
                subprocess.run(["systemctl", action, svc], timeout=15, check=False)
        run_firewall_fix()
        return True, f"All installed protocols {action}ed"
    svc = ALLOWED_SERVICES.get(proto_id)
    if not svc:
        return False, "Unknown protocol"
    res = subprocess.run(["systemctl", action, svc], capture_output=True, text=True, timeout=15)
    if res.returncode != 0:
        return False, (res.stderr or res.stdout or f"systemctl {action} failed").strip()
    return True, f"{svc} {action}ed successfully"


def apply_protocol_config(proto_id, cfg_data):
    if not isinstance(cfg_data, dict):
        return False, "Invalid config payload"

    def clean_val(v, max_len=160):
        s = str(v or "").strip()
        if any(c in s for c in ("\n", "\r", "\x00")):
            raise ValueError("Invalid characters in field")
        return s[:max_len]

    try:
        if proto_id == "online":
            cur = read_kv(ONLINE_ENV_PATH)
            max_u = int(clean_val(cfg_data.get("max_users") or cur.get("MAX_USERS", "200")))
            port = int(clean_val(cfg_data.get("online_port") or cfg_data.get("port") or cur.get("ONLINE_PORT", "8089")))
            if not (1 <= max_u <= 10000) or not (1024 <= port <= 65535):
                return False, "Max users must be 1..10000 and port 1024..65535"
            update_kv_file(ONLINE_ENV_PATH, {"ONLINE_PORT": port, "MAX_USERS": max_u})
            # Scale OpenSSH tunnel limits to match the configured user limit
            if os.path.isdir("/etc/ssh/sshd_config.d"):
                try:
                    ssh_cap = max(100, min(max_u, 2000))
                    with open("/etc/ssh/sshd_config.d/99-kk-vpn-limits.conf", "w", encoding="utf-8") as sf:
                        sf.write(f"MaxStartups {ssh_cap}:30:{ssh_cap + 50}\nMaxSessions {ssh_cap}\n")
                    subprocess.run(["systemctl", "reload", "ssh"], timeout=10, check=False)
                    subprocess.run(["systemctl", "reload", "sshd"], timeout=10, check=False)
                except Exception:
                    pass
            subprocess.run(["systemctl", "restart", "kk-online-stats"], timeout=15, check=False)
            run_firewall_fix()
            return True, f"Online user limit set to {max_u} (port {port})"

        if proto_id == "stealth":
            path = "/opt/kk-stealth-v2/server.properties"
            if not os.path.isfile(path):
                return False, "Stealth KSP-v2 is not installed"
            updates = {}
            if cfg_data.get("port"):
                p = int(clean_val(cfg_data["port"]))
                if not (1 <= p <= 65535):
                    return False, "Invalid port"
                updates["listenPort"] = p
            if cfg_data.get("sni"):
                updates["sni"] = clean_val(cfg_data["sni"])
            if cfg_data.get("token"):
                updates["authToken"] = clean_val(cfg_data["token"])
            if updates:
                update_kv_file(path, updates)
                subprocess.run(["systemctl", "restart", "kk-stealth-v2"], timeout=15, check=False)
                run_firewall_fix()
            return True, "Stealth KSP-v2 configuration applied"

        if proto_id == "quic":
            path = "/etc/phantom-quic/server.properties"
            if not os.path.isfile(path):
                return False, "Phantom-QUIC is not installed"
            updates = {}
            if cfg_data.get("port"):
                p = int(clean_val(cfg_data["port"]))
                if not (1 <= p <= 65535):
                    return False, "Invalid port"
                updates["port"] = p
                updates["listen"] = f"0.0.0.0:{p}"
            if cfg_data.get("sni"):
                updates["sni"] = clean_val(cfg_data["sni"])
            if cfg_data.get("token"):
                updates["token"] = clean_val(cfg_data["token"])
            if updates:
                update_kv_file(path, updates)
                subprocess.run(["systemctl", "restart", "kk-phantom-quic"], timeout=15, check=False)
                run_firewall_fix()
            return True, "Phantom-QUIC configuration applied"

        if proto_id == "naive":
            env_path = "/etc/kk-naive/naive.env"
            caddy_path = "/etc/kk-naive/Caddyfile"
            if not os.path.isfile(env_path):
                return False, "NaiveProxy is not installed"
            cur = read_kv(env_path)
            domain = clean_val(cfg_data.get("domain") or cur.get("NAIVE_DOMAIN", ""))
            port = int(clean_val(cfg_data.get("port") or cur.get("NAIVE_PORT", "443")))
            user = clean_val(cfg_data.get("username") or cur.get("NAIVE_USER", "naiveuser"))
            pw = clean_val(cfg_data.get("password") or cur.get("NAIVE_PASS", ""))
            if not domain or not user or not pw or not (1 <= port <= 65535):
                return False, "Domain, username, password, and valid port are required"
            update_kv_file(
                env_path,
                {
                    "NAIVE_DOMAIN": domain,
                    "NAIVE_PORT": port,
                    "NAIVE_USER": user,
                    "NAIVE_PASS": pw,
                },
                quote_values=True,
            )
            caddy_conf = (
                "{\n"
                f"  order forward_proxy before file_server\n"
                "}\n"
                f":{port}, {domain}:{port} {{\n"
                "  route {\n"
                "    forward_proxy {\n"
                f"      basic_auth {user} {pw}\n"
                "      hide_ip\n"
                "      hide_via\n"
                "      probe_resistance\n"
                "    }\n"
                "    respond \"OK\" 200\n"
                "  }\n"
                "}\n"
            )
            with open(caddy_path, "w", encoding="utf-8") as f:
                f.write(caddy_conf)
            subprocess.run(["systemctl", "restart", "kk-naiveproxy"], timeout=15, check=False)
            run_firewall_fix()
            return True, "NaiveProxy configuration applied"

        if proto_id == "ziudp":
            env_path = "/etc/zivpn/zi.env"
            json_path = "/etc/zivpn/config.json"
            if not os.path.isfile(json_path):
                return False, "ZI UDP is not installed"
            cur = read_kv(env_path)
            port = int(clean_val(cfg_data.get("port") or cur.get("ZI_PORT", "5667")))
            pw = clean_val(cfg_data.get("password") or cur.get("ZI_PASS", "zi"))
            obfs = clean_val(cfg_data.get("obfs") or cur.get("ZI_OBFS", "zivpn"))
            if not (1 <= port <= 65535) or not pw:
                return False, "Valid port and password required"
            with open(json_path, "r", encoding="utf-8") as f:
                jdata = json.load(f)
            jdata["listen"] = f":{port}"
            jdata["obfs"] = obfs
            jdata.setdefault("auth", {})["mode"] = "passwords"
            jdata["auth"]["config"] = [pw]
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump(jdata, f, indent=2)
            update_kv_file(
                env_path,
                {"ZI_PORT": port, "ZI_PASS": pw, "ZI_OBFS": obfs},
                quote_values=True,
            )
            subprocess.run(["systemctl", "restart", "zivpn"], timeout=15, check=False)
            run_firewall_fix()
            return True, "ZI UDP configuration applied"

        if proto_id == "icmp":
            env_path = "/etc/kk-icmp/icmp.env"
            if not os.path.isfile(env_path):
                return False, "ICMP Tunnel is not installed"
            cur = read_kv(env_path)
            pt_pass = clean_val(cfg_data.get("ptunnel_pass") or cur.get("PTUNNEL_PASS", ""))
            ssh_user = clean_val(cur.get("SSH_USER", "icmptunnel"))
            ssh_pass = clean_val(cfg_data.get("ssh_pass") or cur.get("SSH_PASS", ""))
            if not pt_pass or not ssh_pass:
                return False, "ptunnel password and SSH password are required"
            update_kv_file(
                env_path,
                {"PTUNNEL_PASS": pt_pass, "SSH_PASS": ssh_pass},
                quote_values=True,
            )
            subprocess.run(
                ["chpasswd"],
                input=f"{ssh_user}:{ssh_pass}\n",
                text=True,
                timeout=10,
                check=False,
            )
            subprocess.run(["systemctl", "restart", "kk-icmp-ptunnel"], timeout=15, check=False)
            return True, "ICMP Tunnel credentials updated"

        if proto_id == "dns":
            env_path = "/etc/kk-dns/dns.env"
            if not os.path.isfile(env_path):
                return False, "DNS Tunnel is not installed"
            cur = read_kv(env_path)
            ns_domain = clean_val(cfg_data.get("ns_domain") or cur.get("NS_DOMAIN", ""))
            doh_url = clean_val(cfg_data.get("doh_url") or cur.get("DOH_URL", "https://dns.google.com/dns-query"))
            ssh_user = clean_val(cur.get("SSH_USER", "dnstunnel"))
            ssh_pass = clean_val(cfg_data.get("ssh_pass") or cur.get("SSH_PASS", ""))
            if not ns_domain or not ssh_pass:
                return False, "NS domain and SSH password are required"
            update_kv_file(
                env_path,
                {"NS_DOMAIN": ns_domain, "DOH_URL": doh_url, "SSH_PASS": ssh_pass},
                quote_values=True,
            )
            subprocess.run(
                ["chpasswd"],
                input=f"{ssh_user}:{ssh_pass}\n",
                text=True,
                timeout=10,
                check=False,
            )
            subprocess.run(["systemctl", "restart", "kk-dnstt"], timeout=15, check=False)
            return True, "DNS Tunnel configuration updated"

        return False, "Unknown protocol"
    except Exception as e:
        return False, str(e)


def read_service_logs(proto_id, lines=120):
    svc = ALLOWED_SERVICES.get(proto_id)
    if not svc:
        return False, "Unknown service"
    lines = max(20, min(400, int(lines)))
    if not shutil.which("journalctl"):
        return True, "(journalctl not available on this host)"
    try:
        res = subprocess.run(
            ["journalctl", "-u", f"{svc}.service", "-n", str(lines), "--no-pager"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return True, res.stdout or res.stderr or "(no logs yet)"
    except Exception as e:
        return False, str(e)


class ThreadedPanelServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class PanelRequestHandler(http.server.BaseHTTPRequestHandler):
    def _client_ip(self):
        return self.client_address[0] if self.client_address else "unknown"

    def _base_prefix(self):
        cfg = load_panel_config()
        sp = str(cfg.get("secret_path", "bunnyx")).strip("/")
        return f"/{sp}" if sp else ""

    def _strip_prefix(self, raw_path):
        parsed = urllib.parse.urlsplit(raw_path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        prefix = self._base_prefix()
        if prefix:
            if path == prefix:
                return "/", query, True
            if path.startswith(prefix + "/"):
                return path[len(prefix) :], query, True
            return path, query, False
        return path, query, True

    def _is_authenticated(self):
        cfg = load_panel_config()
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return False
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception:
            return False
        morsel = jar.get("bx_panel_session")
        if not morsel:
            return False
        return verify_session_token(
            morsel.value, cfg.get("username", "admin"), cfg.get("session_secret", "")
        )

    def _send_json(self, code, payload, extra_headers=None):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _send_html(self, html_bytes):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html_bytes)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(html_bytes)

    def _read_json_body(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0 or length > 262_144:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def do_GET(self):
        subpath, query, matched = self._strip_prefix(self.path)
        if not matched:
            self.send_response(404)
            self.end_headers()
            return

        if subpath in ("/", "/index.html"):
            if not self.path.split("?", 1)[0].endswith("/") and self._base_prefix():
                self.send_response(302)
                self.send_header("Location", self._base_prefix() + "/")
                self.end_headers()
                return
            try:
                with open(INDEX_HTML_PATH, "rb") as f:
                    self._send_html(f.read())
            except FileNotFoundError:
                self._send_json(500, {"error": "index.html missing"})
            return

        if subpath == "/api/auth/me":
            authed = self._is_authenticated()
            cfg = load_panel_config()
            self._send_json(
                200,
                {
                    "authenticated": authed,
                    "username": cfg.get("username", "admin") if authed else "",
                    "panel_port": cfg.get("port", 2053),
                    "secret_path": cfg.get("secret_path", "bunnyx"),
                },
            )
            return

        if not self._is_authenticated():
            self._send_json(401, {"error": "Unauthorized"})
            return

        if subpath == "/api/stats":
            self._send_json(200, SAMPLER.get_snapshot())
            return

        if subpath == "/api/protocols":
            self._send_json(200, get_protocols_overview())
            return

        if subpath == "/api/links":
            self._send_json(200, get_all_links())
            return

        if subpath == "/api/logs":
            svc = (query.get("service") or ["naive"])[0]
            lines = (query.get("lines") or ["120"])[0]
            ok, text = read_service_logs(svc, lines)
            self._send_json(200 if ok else 400, {"ok": ok, "logs": text})
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        subpath, _, matched = self._strip_prefix(self.path)
        if not matched:
            self.send_response(404)
            self.end_headers()
            return

        try:
            body = self._read_json_body()
        except Exception:
            self._send_json(400, {"error": "Invalid JSON body"})
            return

        if subpath == "/api/login":
            ip = self._client_ip()
            now = time.monotonic()
            with _login_lock:
                fails, lock_until = _login_attempts.get(ip, (0, 0.0))
                if now < lock_until:
                    rem = int(lock_until - now)
                    self._send_json(
                        429,
                        {"error": f"Too many failed attempts. Retry in {rem}s."},
                    )
                    return

            cfg = load_panel_config()
            user = str(body.get("username", "")).strip()
            pw = str(body.get("password", ""))
            ok = user == cfg.get("username", "admin") and verify_password(
                pw, cfg.get("password_salt", ""), cfg.get("password_hash", "")
            )
            if not ok:
                with _login_lock:
                    fails, _ = _login_attempts.get(ip, (0, 0.0))
                    fails += 1
                    lock_until = now + 300.0 if fails >= 5 else 0.0
                    _login_attempts[ip] = (0 if fails >= 5 else fails, lock_until)
                self._send_json(401, {"error": "Invalid username or password"})
                return

            with _login_lock:
                _login_attempts.pop(ip, None)

            tok = make_session_token(user, cfg.get("session_secret", ""))
            cookie_flags = f"bx_panel_session={tok}; Path={self._base_prefix() or '/'}; HttpOnly; SameSite=Strict; Max-Age=86400"
            if isinstance(self.connection, ssl.SSLSocket):
                cookie_flags += "; Secure"
            self._send_json(
                200,
                {"ok": True, "username": user},
                extra_headers={"Set-Cookie": cookie_flags},
            )
            return

        if subpath == "/api/logout":
            cookie_flags = f"bx_panel_session=; Path={self._base_prefix() or '/'}; HttpOnly; SameSite=Strict; Max-Age=0"
            self._send_json(
                200, {"ok": True}, extra_headers={"Set-Cookie": cookie_flags}
            )
            return

        if not self._is_authenticated():
            self._send_json(401, {"error": "Unauthorized"})
            return

        if subpath == "/api/protocol/action":
            ok, msg = apply_protocol_action(
                str(body.get("id", "")).strip(),
                str(body.get("action", "")).strip(),
            )
            self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
            return

        if subpath == "/api/protocol/config":
            ok, msg = apply_protocol_config(
                str(body.get("id", "")).strip(),
                body.get("config") or {},
            )
            self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
            return

        if subpath == "/api/firewall/fix":
            res = run_firewall_fix()
            self._send_json(200, res)
            return

        if subpath == "/api/panel/settings":
            cfg = load_panel_config()
            new_user = str(body.get("username", "")).strip() or cfg.get("username", "admin")
            new_pass = str(body.get("password", "")).strip()
            new_path = re.sub(
                r"[^a-zA-Z0-9_-]", "", str(body.get("secret_path", "")).strip("/")
            ) or cfg.get("secret_path", "bunnyx")
            port_raw = body.get("port", cfg.get("port", 2053))
            try:
                new_port = int(port_raw)
                if not (1024 <= new_port <= 65535):
                    raise ValueError
            except Exception:
                self._send_json(400, {"error": "Panel port must be between 1024 and 65535"})
                return

            port_changed = new_port != int(cfg.get("port", 2053))
            path_changed = new_path != cfg.get("secret_path", "bunnyx")
            cfg["username"] = new_user
            cfg["secret_path"] = new_path
            cfg["port"] = new_port
            if new_pass:
                salt, p_hash = hash_password(new_pass)
                cfg["password_salt"] = salt
                cfg["password_hash"] = p_hash
                cfg["session_secret"] = secrets.token_hex(32)
            save_panel_config(cfg)
            self._send_json(
                200,
                {
                    "ok": True,
                    "port": new_port,
                    "secret_path": new_path,
                    "restarting": port_changed or path_changed or bool(new_pass),
                },
            )
            if port_changed:
                def _restart():
                    time.sleep(0.8)
                    run_firewall_fix()
                    subprocess.run(["systemctl", "restart", "kk-web-panel"], check=False)
                threading.Thread(target=_restart, daemon=True).start()
            return

        self._send_json(404, {"error": "Not found"})

    def log_message(self, fmt, *args):
        return


def main():
    cfg = load_panel_config()
    port = int(cfg.get("port", 2053))
    SAMPLER.start()
    server = ThreadedPanelServer(("0.0.0.0", port), PanelRequestHandler)

    cert = cfg.get("tls_cert", "")
    key = cfg.get("tls_key", "")
    if cert and key and os.path.isfile(cert) and os.path.isfile(key):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=cert, keyfile=key)
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
        except Exception as e:
            print(f"[WARN] TLS disabled due to cert load error: {e}", flush=True)

    print(f"BunnyX Web Panel listening on 0.0.0.0:{port}/{cfg.get('secret_path', 'bunnyx')}/", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
