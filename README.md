# STEALTH-Tunnel Server (`v1` Java + `v2` Python KSP-v2 Asyncio)

## STEALTH v2 (KSP-v2 — Recommended)

High-concurrency Python `asyncio` server ([`python/stealth_server.py`](python/stealth_server.py)) + matching CLI client ([`python/stealth_client.py`](python/stealth_client.py)) implementing:
- **TLS 1.3 Mimicry Handshake**: `0x16` ClientHello / ServerHello with X25519 ECDH + PSK HMAC-SHA256 authentication, per-session wire mode negotiation, & anti-replay cache
- **Fake HTTP/2 JSON Low-Entropy Mode (`h2_json`, Default)**: wraps ChaCha20-Poly1305 encrypted payloads inside HTTP/2 `DATA` JSON telemetry envelopes with **Dynamic Packet Padding randomized strictly between 400 and 1400 bytes**, lowering wire entropy `< 6.0` bits/byte while remaining backwards-compatible with `tls_record` mode
- **ChaCha20-Poly1305 AEAD** + **CRC-32 Dynamic Header**
- **Dynamic Masking Layer**: 9–40 random bytes prepended per packet + keyed HMAC header XOR mask + periodic per-direction **Masking Key Rotation** (`FRAME_KEY_ROTATE`)
- **Adaptive Padding**: shapes small packets toward HTTPS web sizes and keeps bulk throughput near wire speed
- **Multiplexing & Jittered Heartbeat**: multiple streams over persistent TCP/WebSocket connections
- **Active Probe Resistance**: forwards non-authenticated TLS/HTTP probes transparently to genuine HTTPS decoy (e.g., `www.google.com:443`)

### One-Click VPS Setup (Stealth v2)

```bash
sudo bash install_v2.sh
```

Or non-interactive:
```bash
sudo PORT=443 TOKEN=your-secret-token SNI=m.google.com PADDING_MODE=adaptive ROTATE_SEC=120 HEARTBEAT_SEC=25 bash install_v2.sh
```

At completion (or anytime via `kk-stealth` / `kk-stealth link`), the installer prints a single **One-Click Admin Import String** (`kkstealth://...`) — paste it into **KK VPN Admin → Stealth → One-Click VPS Import** to auto-fill all server & KSP-v2 settings.

Manage anytime via `kk-stealth`, logs via `journalctl -u kk-stealth-v2 -f`, and self-test with:
```bash
python3 python/test_ksp_v2.py
```

---

## Legacy STEALTH v1 (Java 8)

Standalone JVM endpoint for KoKo VPN's `STEALTH-Tunnel:` protocol. It listens for the client's
forced-SNI TLS + HTTP-injection handshake, verifies a shared token, and bridges verified traffic to
an internal **SOCKS5** or **WebSocket** proxy. Unverified peers (scanners, TLS crawlers, active
probes) are handed to a **fallback** that either returns a plain `200 OK` or transparently
reverse-proxies a real decoy site — so the port looks like an ordinary web server.

This module is completely independent of the Android app: no shared build, no shared classes. Only
plain Java SE (Java 8+), no third-party dependencies.

## One-click VPS install

On a fresh Ubuntu/Debian/CentOS VPS, as root:

```bash
curl -fsSL https://raw.githubusercontent.com/sugitan-byte/SNI-Stealth/main/install.sh | sudo bash
```

It installs a JDK, builds the server, generates a self-signed certificate, writes the config
(auto-generating a random auth token), installs a `systemd` service (`sni-stealth`), opens the
firewall, and prints the exact values to enter in the KoKo VPN admin. It is interactive by default
(port, SNI, fallback…) and fully non-interactive when the answers are given as env vars:

```bash
curl -fsSL https://raw.githubusercontent.com/sugitan-byte/SNI-Stealth/main/install.sh \
  | sudo PORT=443 SNI=m.google.com FALLBACK=forward FORWARD_HOST=www.bing.com BRIDGE=socks5 bash
```

Manage it afterwards:

```bash
systemctl status sni-stealth        # state
journalctl -u sni-stealth -f        # live logs
systemctl restart sni-stealth       # restart after editing server.properties
```

Re-running the installer is safe: it keeps the existing keystore and only rebuilds/reconfigures.

## Build (manual)

```bash
./build.sh                 # compiles src/ into out/
```

## Run

```bash
# Make a server certificate (self-signed is fine — the client does not validate it):
keytool -genkeypair -alias stealth -keyalg RSA -keysize 2048 -validity 3650 \
        -storetype PKCS12 -keystore server.p12 -storepass changeit \
        -dname "CN=front.example.com"

cp server.properties.example server.properties   # then edit token/keystore/fallback
java -cp out com.kokovpn.stealth.server.StealthServer --config server.properties
```

All settings can also be passed as flags (flags override the file):

```bash
java -cp out com.kokovpn.stealth.server.StealthServer \
     --port 443 --keystore server.p12 --keystore-pass changeit \
     --token 's3cr3t' --fallback forward --forward-host mpu-ecommerce.com --forward-port 443
```

Terminating TLS upstream (nginx/CDN) instead? Add `--no-tls` and let the front end handle TLS.

## How a connection is routed

```
accept ─▶ read handshake head ─▶ X-Stealth-Auth == token ?
                                     ├─ yes + "Upgrade: websocket" ─▶ WebSocket bridge ─▶ SOCKS5 core
                                     ├─ yes (plain injection)      ─▶ SOCKS5 bridge
                                     └─ no  (probe)                ─▶ fallback (200 OK | forward)
```

The client forwards its device's tun2socks SOCKS5 stream through the tunnel, and the server runs
the SOCKS5 negotiation and makes the outbound connection.

### `fallback=forward` and TLS re-origination

The forward fallback is a transparent reverse proxy: it opens a socket to `forwardHost:forwardPort`,
**replays the exact request bytes the probe already sent**, and pipes both directions so the prober
receives the decoy site's genuine response.

Because this server **terminates TLS**, the bytes reaching the fallback are already decrypted
plaintext. Forwarding that plaintext to a decoy on `:443` would fail — the origin expects a real
TLS ClientHello. So `forwardTls` controls it:

- `auto` (default) — re-originate TLS when `forwardPort` is 443, forward raw bytes otherwise
- `true` — always open a fresh TLS session to the decoy (with SNI = `forwardHost`)
- `false` — forward raw bytes; use **only** for a plaintext `:80` origin

The origin's certificate is not validated — the fallback is camouflage, not a trust boundary.

## Test (no keystore needed)

```bash
./smoke-test.sh
```

Stands up an echo server and an in-process server (TLS off) and checks all three routes end to end:
correct-token SOCKS bridge, correct-token WebSocket bridge, and no-token probe → `200`.

## Probe resistance (manual)

```bash
curl -k https://<server>:8443/        # no token -> benign 200 or the decoy site
openssl s_client -connect <server>:8443 -servername front.example.com
```

A peer without the token never reaches a bridge.

## Client mapping (KoKo VPN app)

Set `HRL_SERVER_TYPE` to `STEALTH-Tunnel:` and populate, in the app's config store:

| Client setting | Source key | Meaning |
|---|---|---|
| server host / port | `_SERVER_KEY` / `_SERVER_PORT_KEY` | this server's real IP and port |
| forced SNI / front | `_SNI_HOST_KEY` | domain put in the TLS ClientHello and `Host:` |
| payload template | `_CUSTOM_PAYLOAD_KEY` | optional; supports `[crlf] [host] [port] [split] [delay] …` |
| auth token | `_STEALTH_TOKEN` | must equal this server's `token` |
| bridge | `_STEALTH_BRIDGE` | `socks5` (default) or `websocket` |
| use TLS | `_STEALTH_USE_TLS` | `true` (default) or `false` |
| extra headers | `_STEALTH_HEADERS` | optional extra request-header lines |
| ws path | `_STEALTH_WS_PATH` | WebSocket request path (default `/`) |
