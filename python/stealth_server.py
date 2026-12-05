#!/usr/bin/env python3
"""KoKo Stealth v2 (KSP-v2) Production Asyncio Server.

Listens on port 443 (and optional HTTP/WebSocket CDN port) using Python asyncio.
Features:
- TLS 1.3 ClientHello / ServerHello mimicry with X25519 + PSK HMAC-SHA256 + anti-replay
- ChaCha20-Poly1305 AEAD + dynamic random masking + CRC-32 header verification
- Adaptive padding + jittered heartbeats + periodic masking key rotation
- High-concurrency asyncio multiplexed outbound SOCKS5 relay (zero thread bloat)
- Transparent decoy forwarding for active TLS/HTTP probes on port 443
- Backward-compatible CloudFront WebSocket (v2 encapsulated & v1) + legacy v1 HTTP Mux
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import signal
import ssl
import struct
import sys
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from ksp_protocol import (
    AuthFailedError,
    KSPProtocolError,
    PADDING_PROFILES,
    ReplayCache,
    TLS_REC_HANDSHAKE,
    parse_client_hello,
    verify_client_hello_and_build_server_flight,
    ws_accept_key,
    ws_encode_frame,
    ws_read_message,
)
from ksp_transport import KspMuxStream, KspMuxTransport, tune_tcp_socket

LOGGER = logging.getLogger("ksp_v2.server")

HTTP_PREFIXES = (b"GET ", b"POS", b"HEA", b"PUT", b"DEL", b"OPT", b"CON")
SOCKS_CONNECT_TIMEOUT = 15.0
HANDSHAKE_TIMEOUT = 12.0


@dataclass
class ServerSettings:
    listen_host: str = "0.0.0.0"
    listen_port: int = 443
    http_port: int = 0
    token: str = ""
    fallback: str = "forward"      # "forward" | "http200"
    forward_host: str = "www.google.com"
    forward_port: int = 443
    forward_tls: str = "auto"      # "auto" | "true" | "false"
    padding_mode: str = "adaptive"
    heartbeat_sec: int = 10
    rotate_sec: int = 120
    upstream_socks: str = ""       # Optional host:port if chaining to local Dante instead of direct
    log_level: str = "INFO"

    def forward_tls_for_http(self) -> bool:
        val = self.forward_tls.strip().lower()
        if val == "true":
            return True
        if val == "false":
            return False
        return self.forward_port == 443


def load_properties(path: str, cfg: ServerSettings) -> ServerSettings:
    """Parse Java-style server.properties config into ServerSettings."""
    with open(path, "r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("!") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip()
            if k == "listenPort":
                cfg.listen_port = int(v)
            elif k == "listenHost":
                cfg.listen_host = v
            elif k == "httpPort":
                cfg.http_port = int(v)
            elif k == "token":
                cfg.token = v
            elif k == "fallback":
                cfg.fallback = v.lower()
            elif k == "forwardHost":
                cfg.forward_host = v
            elif k == "forwardPort":
                cfg.forward_port = int(v)
            elif k == "forwardTls":
                cfg.forward_tls = v.lower()
            elif k == "paddingMode" and v in PADDING_PROFILES:
                cfg.padding_mode = v
            elif k == "heartbeatSec":
                cfg.heartbeat_sec = max(5, int(v))
            elif k == "rotateSec":
                cfg.rotate_sec = max(15, int(v))
            elif k == "upstreamSocks":
                cfg.upstream_socks = v
            elif k == "logLevel":
                cfg.log_level = v.upper()
    return cfg


# ---------------------------------------------------------------------------
# Async SOCKS5 Outbound Dialer (per-stream)
# ---------------------------------------------------------------------------

async def _connect_outbound(
    host: str, port: int, upstream_socks: str = ""
) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Dial destination directly via asyncio, or chain through external SOCKS5 if configured."""
    if upstream_socks and ":" in upstream_socks:
        shost, sport = upstream_socks.rsplit(":", 1)
        r, w = await asyncio.wait_for(
            asyncio.open_connection(shost.strip(), int(sport)), timeout=SOCKS_CONNECT_TIMEOUT
        )
        w.write(b"\x05\x01\x00")
        await w.drain()
        sel = await asyncio.wait_for(r.readexactly(2), timeout=SOCKS_CONNECT_TIMEOUT)
        if sel != b"\x05\x00":
            w.close()
            raise ConnectionError("Upstream SOCKS5 auth rejected")
        hb = host.encode("ascii")
        req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", port)
        w.write(req)
        await w.drain()
        rep = await asyncio.wait_for(r.readexactly(4), timeout=SOCKS_CONNECT_TIMEOUT)
        if rep[1] != 0:
            w.close()
            raise ConnectionError(f"Upstream SOCKS5 connect failed: rep={rep[1]}")
        atyp = rep[3]
        if atyp == 1:
            await r.readexactly(6)
        elif atyp == 4:
            await r.readexactly(18)
        elif atyp == 3:
            alen = (await r.readexactly(1))[0]
            await r.readexactly(alen + 2)
        tune_tcp_socket(w)
        return r, w

    r, w = await asyncio.wait_for(
        asyncio.open_connection(host, port), timeout=SOCKS_CONNECT_TIMEOUT
    )
    tune_tcp_socket(w)
    return r, w


async def _parse_socks5_request(
    read_exactly_fn, write_fn
) -> Optional[Tuple[str, int]]:
    """Run SOCKS5 greeting + CONNECT parsing over arbitrary async stream."""
    ver_nm = await asyncio.wait_for(read_exactly_fn(2), timeout=HANDSHAKE_TIMEOUT)
    if ver_nm[0] != 0x05:
        return None
    nmethods = ver_nm[1]
    if nmethods > 0:
        await asyncio.wait_for(read_exactly_fn(nmethods), timeout=HANDSHAKE_TIMEOUT)
    await write_fn(b"\x05\x00")

    hdr4 = await asyncio.wait_for(read_exactly_fn(4), timeout=HANDSHAKE_TIMEOUT)
    if hdr4[0] != 0x05:
        return None
    cmd, atyp = hdr4[1], hdr4[3]

    if atyp == 0x01:  # IPv4
        addr = await read_exactly_fn(4)
        host = ".".join(str(b) for b in addr)
    elif atyp == 0x03:  # Domain
        dlen = (await read_exactly_fn(1))[0]
        host = (await read_exactly_fn(dlen)).decode("ascii", errors="ignore")
    elif atyp == 0x04:  # IPv6
        import ipaddress
        addr = await read_exactly_fn(16)
        host = str(ipaddress.IPv6Address(addr))
    else:
        await write_fn(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
        return None

    port = struct.unpack(">H", await read_exactly_fn(2))[0]
    if cmd != 0x01:
        await write_fn(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
        return None
    return host, port


async def handle_ksp_mux_stream(
    transport: KspMuxTransport,
    stream_id: int,
    init_payload: bytes,
    upstream_socks: str,
) -> None:
    """Bridge one KSP-v2 multiplexed logical stream through SOCKS5 -> Internet."""
    stream = transport.get_or_register_stream(stream_id)
    if init_payload:
        stream.feed(init_payload)

    remote_writer: Optional[asyncio.StreamWriter] = None
    try:
        target = await _parse_socks5_request(stream.read_exactly, stream.write)
        if target is None:
            return
        host, port = target
        try:
            remote_reader, remote_writer = await _connect_outbound(host, port, upstream_socks)
        except Exception as exc:
            LOGGER.debug("Stream #%d CONNECT %s:%d failed: %s", stream_id, host, port, exc)
            await stream.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return

        await stream.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")

        async def pump_up() -> None:
            try:
                while True:
                    chunk = await stream.read_chunk()
                    if chunk is None:
                        break
                    remote_writer.write(chunk)
                    if remote_writer.transport.get_write_buffer_size() >= 65536:
                        await remote_writer.drain()
            except Exception:
                pass
            finally:
                try:
                    remote_writer.close()
                except Exception:
                    pass

        async def pump_down() -> None:
            try:
                while True:
                    data = await remote_reader.read(15800)
                    if not data:
                        break
                    await stream.write(data)
            except Exception:
                pass

        t_up = asyncio.create_task(pump_up())
        t_down = asyncio.create_task(pump_down())
        _, pending = await asyncio.wait({t_up, t_down}, return_when=asyncio.FIRST_COMPLETED)
        for p in pending:
            p.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    finally:
        if remote_writer is not None:
            try:
                remote_writer.close()
            except Exception:
                pass
        await stream.close()


# ---------------------------------------------------------------------------
# Probe Fallback (Transparent Decoy Proxy + HTTP 200)
# ---------------------------------------------------------------------------

async def pipe_raw_streams(
    c_reader: asyncio.StreamReader,
    c_writer: asyncio.StreamWriter,
    o_reader: asyncio.StreamReader,
    o_writer: asyncio.StreamWriter,
) -> None:
    async def copy(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        try:
            while True:
                buf = await src.read(32768)
                if not buf:
                    break
                dst.write(buf)
                await dst.drain()
        except Exception:
            pass
        finally:
            try:
                dst.close()
            except Exception:
                pass

    t1 = asyncio.create_task(copy(c_reader, o_writer))
    t2 = asyncio.create_task(copy(o_reader, c_writer))
    await asyncio.gather(t1, t2, return_exceptions=True)


async def run_tls_decoy_forward(
    initial_raw: bytes,
    c_reader: asyncio.StreamReader,
    c_writer: asyncio.StreamWriter,
    cfg: ServerSettings,
) -> None:
    """Forward raw TLS bytes transparently to genuine HTTPS decoy (zero cert giveaway)."""
    try:
        o_reader, o_writer = await asyncio.wait_for(
            asyncio.open_connection(cfg.forward_host, cfg.forward_port), timeout=10.0
        )
    except Exception:
        c_writer.close()
        return

    o_writer.write(initial_raw)
    await o_writer.drain()
    await pipe_raw_streams(c_reader, c_writer, o_reader, o_writer)


async def run_http_fallback(
    raw_head: bytes,
    c_reader: asyncio.StreamReader,
    c_writer: asyncio.StreamWriter,
    cfg: ServerSettings,
) -> None:
    """Respond to unauthenticated HTTP probes via transparent decoy forward or 200 OK."""
    if cfg.fallback != "forward":
        body = b"<!DOCTYPE html><html><head><title>Welcome</title></head><body><h1>OK</h1></body></html>\n"
        resp = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n"
            b"Server: nginx\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + body
        )
        c_writer.write(resp)
        await c_writer.drain()
        c_writer.close()
        return

    try:
        ssl_ctx = None
        if cfg.forward_tls_for_http():
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
        o_reader, o_writer = await asyncio.wait_for(
            asyncio.open_connection(
                cfg.forward_host,
                cfg.forward_port,
                ssl=ssl_ctx,
                server_hostname=cfg.forward_host if ssl_ctx else None,
            ),
            timeout=10.0,
        )
    except Exception:
        c_writer.close()
        return

    o_writer.write(raw_head)
    await o_writer.drain()
    await pipe_raw_streams(c_reader, c_writer, o_reader, o_writer)


# ---------------------------------------------------------------------------
# HTTP / CloudFront WebSocket + Legacy v1 Helpers
# ---------------------------------------------------------------------------

async def read_http_head(reader: asyncio.StreamReader, prefix: bytes) -> Optional[Tuple[bytes, Dict[str, str]]]:
    """Read until CRLFCRLF (or LFLF) without over-reading payload bytes."""
    raw = bytearray(prefix)
    while len(raw) < 32768:
        if raw.endswith(b"\r\n\r\n") or raw.endswith(b"\n\n"):
            break
        b = await reader.read(1)
        if not b:
            break
        raw.extend(b)
    if not raw:
        return None
    text = raw.decode("latin-1", errors="ignore").replace("\r\n", "\n")
    lines = text.split("\n")
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return bytes(raw), headers


async def handle_ws_ksp2(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    cfg: ServerSettings,
    replay_cache: ReplayCache,
    peer: str,
) -> None:
    """Run KSP-v2 handshake and mux session encapsulated inside CloudFront WebSocket."""
    ch_msg = await asyncio.wait_for(ws_read_message(reader, writer, True), timeout=HANDSHAKE_TIMEOUT)
    if not ch_msg:
        return
    info = parse_client_hello(ch_msg)
    if info is None:
        return
    res = verify_client_hello_and_build_server_flight(
        info,
        cfg.token,
        replay_cache=replay_cache,
        padding_mode=cfg.padding_mode,
        heartbeat_sec=cfg.heartbeat_sec,
        rotate_sec=cfg.rotate_sec,
    )
    if res is None:
        LOGGER.warning("[%s] WebSocket KSP-v2 auth rejected", peer)
        return
    flight, keys = res
    writer.write(ws_encode_frame(flight, mask=False, opcode=0x82))
    await writer.drain()

    transport = KspMuxTransport(
        reader=reader,
        writer=writer,
        keys=keys,
        is_server=True,
        on_stream_open=lambda t, sid, init: handle_ksp_mux_stream(
            t, sid, init, cfg.upstream_socks
        ),
        ws_mode=True,
        ws_client_mask=False,
        peer_label=peer,
    )
    await transport.run()


async def handle_legacy_ws_socks(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    cfg: ServerSettings,
) -> None:
    """Legacy v1 WebSocket -> SOCKS5 support for backward compatibility."""
    rx_buf = bytearray()

    async def read_exactly(n: int) -> bytes:
        while len(rx_buf) < n:
            msg = await ws_read_message(reader, writer, True)
            if msg is None:
                raise EOFError("WS closed")
            rx_buf.extend(msg)
        out = bytes(rx_buf[:n])
        del rx_buf[:n]
        return out

    async def write_fn(data: bytes) -> None:
        writer.write(ws_encode_frame(data, mask=False, opcode=0x82))
        await writer.drain()

    remote_writer: Optional[asyncio.StreamWriter] = None
    try:
        target = await _parse_socks5_request(read_exactly, write_fn)
        if not target:
            return
        try:
            rr, remote_writer = await _connect_outbound(target[0], target[1], cfg.upstream_socks)
        except Exception:
            await write_fn(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        await write_fn(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")

        async def up() -> None:
            if rx_buf:
                remote_writer.write(bytes(rx_buf))
                rx_buf.clear()
                await remote_writer.drain()
            while True:
                msg = await ws_read_message(reader, writer, True)
                if msg is None:
                    break
                remote_writer.write(msg)
                await remote_writer.drain()

        async def down() -> None:
            while True:
                buf = await rr.read(16384)
                if not buf:
                    break
                await write_fn(buf)

        t1 = asyncio.create_task(up())
        t2 = asyncio.create_task(down())
        _, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        for p in pending:
            p.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    finally:
        if remote_writer is not None:
            remote_writer.close()
        writer.close()


# ---------------------------------------------------------------------------
# Asyncio Stealth Server Orchestrator
# ---------------------------------------------------------------------------

class StealthAsyncServer:
    """Asyncio Stealth v2 server accepting KSP-v2 TLS 1.3 mimicry + probes + CDN WS."""

    def __init__(self, cfg: ServerSettings) -> None:
        self.cfg = cfg
        self.replay_cache = ReplayCache()
        self._servers: list[asyncio.AbstractServer] = []
        self._active_clients = 0

    async def start(self) -> int:
        srv = await asyncio.start_server(
            self._handle_connection,
            self.cfg.listen_host,
            self.cfg.listen_port,
            backlog=1024,
            limit=262144,
        )
        self._servers.append(srv)
        bound_port = srv.sockets[0].getsockname()[1]
        LOGGER.info(
            "KSP-v2 asyncio server listening on %s:%d (fallback=%s -> %s:%d, pad=%s, rot=%ds, hb=%ds)",
            self.cfg.listen_host,
            bound_port,
            self.cfg.fallback,
            self.cfg.forward_host,
            self.cfg.forward_port,
            self.cfg.padding_mode,
            self.cfg.rotate_sec,
            self.cfg.heartbeat_sec,
        )
        if self.cfg.http_port > 0 and self.cfg.http_port != bound_port:
            hsrv = await asyncio.start_server(
                self._handle_connection,
                self.cfg.listen_host,
                self.cfg.http_port,
                backlog=512,
                limit=262144,
            )
            self._servers.append(hsrv)
            LOGGER.info(
                "HTTP/WebSocket CloudFront origin also listening on %s:%d",
                self.cfg.listen_host,
                hsrv.sockets[0].getsockname()[1],
            )
        return bound_port

    async def serve_forever(self) -> None:
        await asyncio.gather(*(s.serve_forever() for s in self._servers))

    async def stop(self) -> None:
        for s in self._servers:
            s.close()
        await asyncio.gather(*(s.wait_closed() for s in self._servers), return_exceptions=True)
        self._servers.clear()

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer_info = writer.get_extra_info("peername")
        peer = f"{peer_info[0]}:{peer_info[1]}" if peer_info else "unknown"
        self._active_clients += 1
        tune_tcp_socket(writer)

        try:
            try:
                head3 = await asyncio.wait_for(reader.readexactly(3), timeout=HANDSHAKE_TIMEOUT)
            except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
                writer.close()
                return

            # Case 1: TLS 1.3 / 1.2 Handshake Record (KSP-v2 ClientHello OR Active Probe)
            if head3[0] == TLS_REC_HANDSHAKE and head3[1] == 0x03:
                try:
                    len_bytes = await asyncio.wait_for(reader.readexactly(2), timeout=HANDSHAKE_TIMEOUT)
                    rec_len = struct.unpack(">H", len_bytes)[0]
                    if rec_len > 16384:
                        writer.close()
                        return
                    body = await asyncio.wait_for(reader.readexactly(rec_len), timeout=HANDSHAKE_TIMEOUT)
                except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
                    writer.close()
                    return

                raw_ch = head3 + len_bytes + body
                info = parse_client_hello(raw_ch)
                verified = (
                    verify_client_hello_and_build_server_flight(
                        info,
                        self.cfg.token,
                        replay_cache=self.replay_cache,
                        padding_mode=self.cfg.padding_mode,
                        heartbeat_sec=self.cfg.heartbeat_sec,
                        rotate_sec=self.cfg.rotate_sec,
                    )
                    if info is not None
                    else None
                )

                if verified is None:
                    sni_lbl = info.sni if info else "?"
                    LOGGER.info("[%s] Active TLS probe / unauthenticated ClientHello (SNI=%s) -> decoy %s:%d",
                                peer, sni_lbl, self.cfg.forward_host, self.cfg.forward_port)
                    await run_tls_decoy_forward(raw_ch, reader, writer, self.cfg)
                    return

                flight, keys = verified
                writer.write(flight)
                await writer.drain()
                LOGGER.info(
                    "[%s] Authenticated KSP-v2 session (SNI=%s, framing=%s, pad=%s)",
                    peer,
                    info.sni or "-",
                    keys.framing_mode,
                    self.cfg.padding_mode,
                )

                transport = KspMuxTransport(
                    reader=reader,
                    writer=writer,
                    keys=keys,
                    is_server=True,
                    on_stream_open=lambda t, sid, init: handle_ksp_mux_stream(
                        t, sid, init, self.cfg.upstream_socks
                    ),
                    peer_label=peer,
                )
                await transport.run()
                return

            # Case 2: HTTP / CloudFront WebSocket / Legacy Fallback
            if head3 in HTTP_PREFIXES or head3[0:1].isalpha():
                parsed = await asyncio.wait_for(read_http_head(reader, head3), timeout=HANDSHAKE_TIMEOUT)
                if parsed is None:
                    writer.close()
                    return
                raw_head, headers = parsed
                import hmac as _hmac
                sent_token = headers.get("x-stealth-auth", "")
                if self.cfg.token and not _hmac.compare_digest(
                    sent_token.encode("utf-8"), self.cfg.token.encode("utf-8")
                ):
                    LOGGER.info("[%s] Unauthenticated HTTP probe -> fallback", peer)
                    await run_http_fallback(raw_head, reader, writer, self.cfg)
                    return

                upgrade = headers.get("upgrade", "").lower()
                if "websocket" in upgrade and "sec-websocket-key" in headers:
                    accept = ws_accept_key(headers["sec-websocket-key"])
                    resp = (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    ).encode("ascii")
                    writer.write(resp)
                    await writer.drain()
                    if headers.get("x-stealth-proto", "").lower() == "ksp2":
                        await handle_ws_ksp2(reader, writer, self.cfg, self.replay_cache, peer)
                    else:
                        await handle_legacy_ws_socks(reader, writer, self.cfg)
                    return

                # Legacy plain HTTP direct SOCKS5 fallback
                target = await _parse_socks5_request(
                    lambda n: reader.readexactly(n),
                    lambda b: self._write_and_drain(writer, b),
                )
                if target:
                    try:
                        rr, rw = await _connect_outbound(target[0], target[1], self.cfg.upstream_socks)
                        writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                        await writer.drain()
                        await pipe_raw_streams(reader, writer, rr, rw)
                    except Exception:
                        writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                        await writer.drain()
                writer.close()
                return

            # Case 3: Raw garbage probe -> close quietly or forward
            LOGGER.info("[%s] Unknown non-TLS/non-HTTP probe (%s) -> drop", peer, head3.hex())
            writer.close()
        except Exception as exc:
            LOGGER.debug("[%s] Connection error: %s", peer, exc)
            try:
                writer.close()
            except Exception:
                pass
        finally:
            self._active_clients = max(0, self._active_clients - 1)

    @staticmethod
    async def _write_and_drain(writer: asyncio.StreamWriter, data: bytes) -> None:
        writer.write(data)
        await writer.drain()


def parse_args() -> ServerSettings:
    p = argparse.ArgumentParser(description="KoKo Stealth v2 (KSP-v2) Asyncio Server")
    p.add_argument("--config", help="Path to server.properties", default="")
    p.add_argument("--host", default=None, help="Bind host (default 0.0.0.0)")
    p.add_argument("--port", type=int, default=None, help="Primary listen port (default 443)")
    p.add_argument("--http-port", type=int, default=None, help="Optional secondary HTTP/WS CDN port")
    p.add_argument("--token", default=None, help="Shared secret auth token")
    p.add_argument("--fallback", choices=["forward", "http200"], default=None)
    p.add_argument("--forward-host", default=None, help="Decoy host for probes (default www.google.com)")
    p.add_argument("--forward-port", type=int, default=None, help="Decoy port (default 443)")
    p.add_argument("--padding-mode", choices=list(PADDING_PROFILES.keys()), default=None)
    p.add_argument("--heartbeat-sec", type=int, default=None)
    p.add_argument("--rotate-sec", type=int, default=None)
    p.add_argument("--upstream-socks", default=None, help="Optional local SOCKS5 host:port")
    p.add_argument("--log-level", default=None)
    args = p.parse_args()

    cfg = ServerSettings()
    if args.config:
        load_properties(args.config, cfg)
    if args.host is not None:
        cfg.listen_host = args.host
    if args.port is not None:
        cfg.listen_port = args.port
    if args.http_port is not None:
        cfg.http_port = args.http_port
    if args.token is not None:
        cfg.token = args.token
    elif not cfg.token and os.environ.get("SECRET_KEY"):
        cfg.token = os.environ["SECRET_KEY"]
    if args.fallback is not None:
        cfg.fallback = args.fallback
    if args.forward_host is not None:
        cfg.forward_host = args.forward_host
    if args.forward_port is not None:
        cfg.forward_port = args.forward_port
    if args.padding_mode is not None:
        cfg.padding_mode = args.padding_mode
    if args.heartbeat_sec is not None:
        cfg.heartbeat_sec = args.heartbeat_sec
    if args.rotate_sec is not None:
        cfg.rotate_sec = args.rotate_sec
    if args.upstream_socks is not None:
        cfg.upstream_socks = args.upstream_socks
    if args.log_level is not None:
        cfg.log_level = args.log_level.upper()
    return cfg


async def async_main() -> None:
    cfg = parse_args()
    logging.basicConfig(
        level=getattr(logging, cfg.log_level, logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    if not cfg.token:
        LOGGER.warning("No --token configured! Using empty PSK fallback; set a strong token for production.")

    server = StealthAsyncServer(cfg)
    await server.start()

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    serve_task = asyncio.create_task(server.serve_forever())
    wait_stop = asyncio.create_task(stop_event.wait())
    await asyncio.wait({serve_task, wait_stop}, return_when=asyncio.FIRST_COMPLETED)
    await server.stop()
    serve_task.cancel()


if __name__ == "__main__":
    try:
        asyncio.run(async_main())
    except KeyboardInterrupt:
        pass
