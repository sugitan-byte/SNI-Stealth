#!/usr/bin/env python3
"""KoKo Stealth v2 (KSP-v2) Production Asyncio Client.

Connects to a KSP-v2 server on port 443 using TLS 1.3 ClientHello mimicry
(or CloudFront WebSocket encapsulation), authenticates with X25519 + PSK HMAC,
maintains a pooled multiplexed tunnel with ChaCha20-Poly1305 AEAD, dynamic
masking + key rotation, adaptive padding, and jittered heartbeats, and serves a
local SOCKS5 listener for applications.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import logging
import os
import random
import signal
import ssl
import struct
import sys
from dataclasses import dataclass
from typing import List, Optional, Tuple

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from ksp_protocol import (
    DEFAULT_HEARTBEAT_SEC,
    DEFAULT_SNI,
    FRAME_HANDSHAKE_FIN,
    FRAMING_H2_JSON,
    FRAMING_TLS_RECORD,
    H2_FRAME_DATA,
    H2_PREFACE,
    HANDSHAKE_MAGIC,
    KSPProtocolError,
    PADDING_PROFILES,
    SessionKeys,
    TLS_REC_APPDATA,
    TLS_REC_CCS,
    TLS_REC_HANDSHAKE,
    build_client_hello,
    build_h2_headers_frame,
    build_h2_settings_frame,
    decode_h2_json_body,
    decode_packet,
    encode_h2_json_packet,
    encode_packet,
    read_h2_frame_skip_preamble,
    read_tls_record,
    unpack_h2_frames,
    verify_server_hello_and_derive,
    ws_encode_frame,
    ws_read_message,
)
from ksp_transport import KspMuxTransport, tune_tcp_socket

LOGGER = logging.getLogger("ksp_v2.client")


@dataclass
class ClientSettings:
    server_host: str = "127.0.0.1"
    server_port: int = 443
    sni: str = DEFAULT_SNI
    token: str = ""
    listen_host: str = "127.0.0.1"
    listen_port: int = 1080
    pool_size: int = 2
    framing_mode: str = FRAMING_H2_JSON
    padding_mode: str = "adaptive"
    heartbeat_sec: int = DEFAULT_HEARTBEAT_SEC
    rotate_sec: int = 120
    split_client_hello: bool = True
    use_cdn: bool = False
    cdn_host: str = ""
    cdn_port: int = 443
    ws_path: str = "/"
    log_level: str = "INFO"


def _apply_server_fin(keys: SessionKeys, hdr, fin_payload: bytes) -> None:
    if hdr.frame_type == FRAME_HANDSHAKE_FIN and fin_payload.startswith(HANDSHAKE_MAGIC):
        _, srv_hb, srv_rot, _ = struct.unpack(">HHHB", fin_payload[4:11])
        if srv_hb >= 5:
            keys.heartbeat_sec = min(keys.heartbeat_sec, srv_hb)
        if srv_rot >= 15:
            keys.rotate_sec = min(keys.rotate_sec, srv_rot)


def _build_client_fin_flight(keys: SessionKeys, cfg: ClientSettings) -> bytes:
    ccs_out = bytes([TLS_REC_CCS, 0x03, 0x03, 0x00, 0x01, 0x01])
    fin_payload = HANDSHAKE_MAGIC + os.urandom(32)
    if cfg.framing_mode == FRAMING_H2_JSON:
        return (
            ccs_out
            + H2_PREFACE
            + build_h2_settings_frame(ack=False)
            + build_h2_headers_frame(stream_id=1, is_server=False)
            + encode_h2_json_packet(
                keys.send,
                frame_type=FRAME_HANDSHAKE_FIN,
                stream_id=0,
                payload=fin_payload,
                flags=0,
            )
        )
    return ccs_out + encode_packet(
        keys.send,
        frame_type=FRAME_HANDSHAKE_FIN,
        stream_id=0,
        payload=fin_payload,
        flags=0,
        padding_mode=cfg.padding_mode,
    )


async def dial_ksp2_transport(cfg: ClientSettings, label: str = "ksp2") -> KspMuxTransport:
    """Dial server, run KSP-v2 TLS 1.3 mimicry handshake, and return active KspMuxTransport."""
    dial_host = cfg.cdn_host if (cfg.use_cdn and cfg.cdn_host) else cfg.server_host
    dial_port = cfg.cdn_port if cfg.use_cdn else cfg.server_port
    front_sni = cfg.sni or dial_host

    ssl_ctx = None
    if cfg.use_cdn:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(
            dial_host,
            dial_port,
            ssl=ssl_ctx,
            server_hostname=front_sni if ssl_ctx else None,
        ),
        timeout=12.0,
    )
    tune_tcp_socket(writer)

    ws_mode = False
    try:
        if cfg.use_cdn:
            ws_mode = True
            ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
            ws_req = (
                f"GET {cfg.ws_path or '/'} HTTP/1.1\r\n"
                f"Host: {dial_host}\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\n"
                f"Sec-WebSocket-Version: 13\r\n"
                f"X-Stealth-Auth: {cfg.token}\r\n"
                f"X-Stealth-Proto: ksp2\r\n\r\n"
            ).encode("latin-1")
            writer.write(ws_req)
            await writer.drain()
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            status = head.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
            if " 101" not in status:
                raise KSPProtocolError(f"CDN WebSocket upgrade refused: {status}")

        ch_bytes, hs_state = build_client_hello(
            front_sni, cfg.token, framing_mode=cfg.framing_mode
        )
        if ws_mode:
            writer.write(ws_encode_frame(ch_bytes, mask=True, opcode=0x82))
            await writer.drain()
            flight = await asyncio.wait_for(
                ws_read_message(reader, writer, server_side=False), timeout=12.0
            )
            if not flight or len(flight) < 5:
                raise KSPProtocolError("Empty ServerHello flight over WebSocket")
            sh_hdr = flight[:5]
            sh_len = struct.unpack(">H", sh_hdr[3:5])[0]
            if sh_hdr[0] != TLS_REC_HANDSHAKE or 5 + sh_len > len(flight):
                raise KSPProtocolError("Malformed ServerHello flight")
            sh_rec_bytes = flight[: 5 + sh_len]
            keys = verify_server_hello_and_derive(
                hs_state,
                sh_rec_bytes,
                padding_mode=cfg.padding_mode,
                heartbeat_sec=cfg.heartbeat_sec,
                rotate_sec=cfg.rotate_sec,
            )
            tail = flight[5 + sh_len :]
            if cfg.framing_mode == FRAMING_H2_JSON:
                for ftype, _flags, _sid, body in unpack_h2_frames(tail):
                    if ftype == H2_FRAME_DATA:
                        hdr, fin_payload = decode_h2_json_body(keys.recv, body)
                        _apply_server_fin(keys, hdr, fin_payload)
                        break
            else:
                pos = 0
                while pos + 5 <= len(tail):
                    rh = tail[pos : pos + 5]
                    rl = struct.unpack(">H", rh[3:5])[0]
                    rb = tail[pos + 5 : pos + 5 + rl]
                    pos += 5 + rl
                    if rh[0] == TLS_REC_CCS:
                        continue
                    if rh[0] == TLS_REC_APPDATA:
                        hdr, fin_payload = decode_packet(keys.recv, rh, rb)
                        _apply_server_fin(keys, hdr, fin_payload)
            writer.write(
                ws_encode_frame(_build_client_fin_flight(keys, cfg), mask=True, opcode=0x82)
            )
            await writer.drain()
        else:
            if cfg.split_client_hello and len(ch_bytes) > 1:
                # Packet Splitting: transmit first byte (0x16) separately with TCP_NODELAY
                # to defeat stateful DPI signature / SNI inspectors.
                writer.write(ch_bytes[:1])
                await writer.drain()
                await asyncio.sleep(random.uniform(0.015, 0.045))
                writer.write(ch_bytes[1:])
                await writer.drain()
            else:
                writer.write(ch_bytes)
                await writer.drain()

            sh_rec = await asyncio.wait_for(read_tls_record(reader), timeout=12.0)
            if sh_rec is None:
                raise KSPProtocolError("EOF waiting for ServerHello")
            sh_hdr, sh_body = sh_rec
            keys = verify_server_hello_and_derive(
                hs_state,
                sh_hdr + sh_body,
                padding_mode=cfg.padding_mode,
                heartbeat_sec=cfg.heartbeat_sec,
                rotate_sec=cfg.rotate_sec,
            )

            if cfg.framing_mode == FRAMING_H2_JSON:
                for _ in range(8):
                    nxt = await asyncio.wait_for(
                        read_h2_frame_skip_preamble(reader), timeout=12.0
                    )
                    if nxt is None:
                        raise KSPProtocolError("EOF during HTTP/2 handshake completion")
                    ftype, _flags, _sid, body = nxt
                    if ftype == H2_FRAME_DATA:
                        hdr, fin_payload = decode_h2_json_body(keys.recv, body)
                        _apply_server_fin(keys, hdr, fin_payload)
                        break
            else:
                # Read Server CCS (0x14) and/or HANDSHAKE_FIN (0x17)
                for _ in range(3):
                    nxt = await asyncio.wait_for(read_tls_record(reader), timeout=12.0)
                    if nxt is None:
                        raise KSPProtocolError("EOF during TLS 1.3 handshake completion")
                    rh, rb = nxt
                    if rh[0] == TLS_REC_CCS:
                        continue
                    if rh[0] == TLS_REC_APPDATA:
                        hdr, fin_payload = decode_packet(keys.recv, rh, rb)
                        _apply_server_fin(keys, hdr, fin_payload)
                        break

            # Mirror TLS 1.3 Client Finished flight (+ HTTP/2 preface/headers in h2_json mode)
            writer.write(_build_client_fin_flight(keys, cfg))
            await writer.drain()

        return KspMuxTransport(
            reader=reader,
            writer=writer,
            keys=keys,
            is_server=False,
            ws_mode=ws_mode,
            ws_client_mask=True,
            peer_label=label,
        )
    except Exception:
        writer.close()
        raise


class KspMuxPool:
    """Manages a round-robin pool of persistent KspMuxTransport links."""

    def __init__(self, cfg: ClientSettings) -> None:
        self.cfg = cfg
        self.size = max(1, cfg.pool_size)
        self._slots: List[Optional[KspMuxTransport]] = [None] * self.size
        self._locks: List[asyncio.Lock] = [asyncio.Lock() for _ in range(self.size)]
        self._bg_tasks: List[Optional[asyncio.Task[None]]] = [None] * self.size
        self._rr = 0

    async def warm_up(self) -> None:
        await self._get_slot(0)

    async def _get_slot(self, idx: int) -> KspMuxTransport:
        t = self._slots[idx]
        if t is not None and not t.is_closed:
            return t
        async with self._locks[idx]:
            t = self._slots[idx]
            if t is not None and not t.is_closed:
                return t
            t = await dial_ksp2_transport(self.cfg, label=f"mux-{idx}")
            self._slots[idx] = t
            old_task = self._bg_tasks[idx]
            if old_task is not None and not old_task.done():
                old_task.cancel()
            self._bg_tasks[idx] = asyncio.create_task(t.run())
            LOGGER.info(
                "Slot mux-%d connected via KSP-v2 TLS 1.3 mimicry (%s)",
                idx,
                self.cfg.framing_mode,
            )
            return t

    async def open_stream(self):
        last_err: Optional[Exception] = None
        for _ in range(self.size + 1):
            idx = self._rr % self.size
            self._rr += 1
            try:
                t = await self._get_slot(idx)
                return await t.open_stream()
            except Exception as exc:
                last_err = exc
                t = self._slots[idx]
                if t is not None:
                    await t.shutdown()
                    self._slots[idx] = None
        raise ConnectionError(f"All mux slots failed: {last_err}")

    async def shutdown(self) -> None:
        for i in range(self.size):
            t = self._slots[i]
            if t is not None:
                await t.shutdown()
                self._slots[i] = None
            task = self._bg_tasks[i]
            if task is not None and not task.done():
                task.cancel()


class StealthAsyncClient:
    """Local SOCKS5 listener forwarding each flow over pooled KSP-v2 mux streams."""

    def __init__(self, cfg: ClientSettings) -> None:
        self.cfg = cfg
        self.pool = KspMuxPool(cfg)
        self._server: Optional[asyncio.AbstractServer] = None

    async def start(self) -> int:
        try:
            await self.pool.warm_up()
        except Exception as exc:
            LOGGER.warning("Warm-up deferred (%s) — will dial lazily on first flow", exc)
        self._server = await asyncio.start_server(
            self._handle_local,
            self.cfg.listen_host,
            self.cfg.listen_port,
            backlog=256,
            limit=262144,
        )
        port = self._server.sockets[0].getsockname()[1]
        LOGGER.info(
            "KSP-v2 client SOCKS5 listening on %s:%d -> %s:%d (SNI=%s, framing=%s)",
            self.cfg.listen_host,
            port,
            self.cfg.server_host,
            self.cfg.server_port,
            self.cfg.sni,
            self.cfg.framing_mode,
        )
        return port

    async def serve_forever(self) -> None:
        assert self._server is not None
        await self._server.serve_forever()

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        await self.pool.shutdown()

    async def _handle_local(
        self, l_reader: asyncio.StreamReader, l_writer: asyncio.StreamWriter
    ) -> None:
        tune_tcp_socket(l_writer)
        stream = None
        try:
            stream = await self.pool.open_stream()

            async def up() -> None:
                try:
                    while True:
                        buf = await l_reader.read(15800)
                        if not buf:
                            break
                        await stream.write(buf)
                except Exception:
                    pass
                finally:
                    await stream.close()

            async def down() -> None:
                try:
                    while True:
                        chunk = await stream.read_chunk()
                        if chunk is None:
                            break
                        l_writer.write(chunk)
                        if l_writer.transport.get_write_buffer_size() >= 65536:
                            await l_writer.drain()
                except Exception:
                    pass

            t1 = asyncio.create_task(up())
            t2 = asyncio.create_task(down())
            _, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
            for p in pending:
                p.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        except Exception as exc:
            LOGGER.debug("Local flow error: %s", exc)
        finally:
            if stream is not None:
                await stream.close()
            try:
                l_writer.close()
            except Exception:
                pass


def parse_args() -> ClientSettings:
    p = argparse.ArgumentParser(description="Phantom-Tunnel (KSP-v2) Asyncio Client")
    p.add_argument("--server", required=True, help="VPS Stealth server host/IP")
    p.add_argument("--port", type=int, default=443, help="Server port (default 443)")
    p.add_argument("--sni", default=DEFAULT_SNI, help=f"Forced ClientHello SNI (default {DEFAULT_SNI})")
    p.add_argument(
        "--token",
        default=os.environ.get("SECRET_KEY", ""),
        help="Shared SECRET_KEY matching server (or set SECRET_KEY env var)",
    )
    p.add_argument("--listen", default="127.0.0.1:1080", help="Local SOCKS5 bind host:port")
    p.add_argument("--pool-size", type=int, default=2)
    p.add_argument(
        "--framing",
        choices=[FRAMING_H2_JSON, FRAMING_TLS_RECORD],
        default=FRAMING_H2_JSON,
        help="Transport encapsulation mode (default h2_json for low-entropy DPI evasion)",
    )
    p.add_argument("--padding-mode", choices=list(PADDING_PROFILES.keys()), default="adaptive")
    p.add_argument("--heartbeat-sec", type=int, default=DEFAULT_HEARTBEAT_SEC)
    p.add_argument("--rotate-sec", type=int, default=120)
    p.add_argument(
        "--no-split-hello",
        action="store_true",
        help="Disable 1-byte ClientHello TCP packet splitting (enabled by default)",
    )
    p.add_argument("--cdn-host", default="", help="Optional CloudFront CDN domain")
    p.add_argument("--cdn-port", type=int, default=443)
    p.add_argument("--ws-path", default="/")
    p.add_argument("--log-level", default="INFO")
    args = p.parse_args()
    if not args.token:
        p.error("--token or SECRET_KEY environment variable is required")

    lhost, lport = args.listen.rsplit(":", 1) if ":" in args.listen else ("127.0.0.1", args.listen)
    return ClientSettings(
        server_host=args.server,
        server_port=args.port,
        sni=args.sni,
        token=args.token,
        listen_host=lhost,
        listen_port=int(lport),
        pool_size=args.pool_size,
        framing_mode=args.framing,
        padding_mode=args.padding_mode,
        heartbeat_sec=args.heartbeat_sec,
        rotate_sec=args.rotate_sec,
        split_client_hello=not args.no_split_hello,
        use_cdn=bool(args.cdn_host),
        cdn_host=args.cdn_host,
        cdn_port=args.cdn_port,
        ws_path=args.ws_path,
        log_level=args.log_level.upper(),
    )


async def async_main() -> None:
    cfg = parse_args()
    logging.basicConfig(
        level=getattr(logging, cfg.log_level, logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    client = StealthAsyncClient(cfg)
    await client.start()

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    t = asyncio.create_task(client.serve_forever())
    w = asyncio.create_task(stop_event.wait())
    await asyncio.wait({t, w}, return_when=asyncio.FIRST_COMPLETED)
    await client.stop()
    t.cancel()


if __name__ == "__main__":
    try:
        asyncio.run(async_main())
    except KeyboardInterrupt:
        pass
