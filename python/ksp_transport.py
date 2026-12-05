"""Asyncio Multiplexed KSP-v2 Transport Engine.

Shared by both stealth_server.py and stealth_client.py so framing, masking,
ChaCha20-Poly1305 encryption, adaptive padding, jittered heartbeats, and
per-direction masking key rotation remain 100% symmetric and race-free.
"""

from __future__ import annotations

import asyncio
import logging
import os
import random
import socket
import struct
import time
from collections import deque
from typing import Awaitable, Callable, Deque, Dict, Optional

from ksp_protocol import (
    DynamicHeader,
    FLAG_ACK,
    FRAME_CLOSE,
    FRAME_COVER,
    FRAME_DATA,
    FRAME_HANDSHAKE_FIN,
    FRAME_HEARTBEAT,
    FRAME_KEY_ROTATE,
    FRAME_OPEN,
    FRAMING_H2_JSON,
    H2_FRAME_DATA,
    H2_FRAME_HEADERS,
    H2_FRAME_PING,
    H2_FRAME_SETTINGS,
    H2_FRAME_WINDOW_UPDATE,
    KSPProtocolError,
    SessionKeys,
    TLS_REC_APPDATA,
    TLS_REC_CCS,
    decode_h2_json_body,
    decode_packet,
    encode_h2_json_packet,
    encode_packet,
    read_h2_frame,
    read_h2_frame_skip_preamble,
    read_tls_record,
    unpack_h2_frames,
    ws_encode_frame,
    ws_read_message,
)

LOGGER = logging.getLogger("ksp_v2.transport")

StreamOpenCallback = Callable[["KspMuxTransport", int, bytes], Awaitable[None]]


def tune_tcp_socket(writer: asyncio.StreamWriter) -> None:
    """Apply TCP_NODELAY and socket keepalive for low-latency multiplexed streams."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        pass


class KspMuxStream:
    """One logical duplex stream multiplexed over a KspMuxTransport."""

    def __init__(self, stream_id: int, transport: "KspMuxTransport") -> None:
        self.stream_id = stream_id
        self._transport = transport
        self._rx_queue: asyncio.Queue[Optional[bytes]] = asyncio.Queue(maxsize=1024)
        self._eof = False
        self._local_closed = False

    def feed(self, data: bytes) -> None:
        if self._eof or not data:
            return
        try:
            self._rx_queue.put_nowait(data)
        except asyncio.QueueFull:
            # Drop slow/overloaded misbehaving stream rather than stalling entire mux
            self.feed_eof()
            self._transport.drop_stream(self.stream_id)

    def feed_eof(self) -> None:
        if self._eof:
            return
        self._eof = True
        try:
            self._rx_queue.put_nowait(None)
        except asyncio.QueueFull:
            try:
                _ = self._rx_queue.get_nowait()
                self._rx_queue.put_nowait(None)
            except asyncio.QueueEmpty:
                pass

    async def read_chunk(self) -> Optional[bytes]:
        if self._eof and self._rx_queue.empty():
            return None
        item = await self._rx_queue.get()
        if item is None:
            self._eof = True
        return item

    async def read_exactly(self, n: int) -> bytes:
        """Helper to accumulate exact bytes across framed DATA chunks (used in SOCKS5 header)."""
        buf = bytearray()
        while len(buf) < n:
            chunk = await self.read_chunk()
            if chunk is None:
                raise EOFError("Mux stream closed early")
            if len(buf) == 0 and len(chunk) >= n:
                exact = chunk[:n]
                rem = chunk[n:]
                if rem:
                    # Push remainder ahead via local buffer attribute
                    self._prepend_remainder(rem)
                return exact
            buf.extend(chunk)
        if len(buf) > n:
            self._prepend_remainder(bytes(buf[n:]))
        return bytes(buf[:n])

    def _prepend_remainder(self, rem: bytes) -> None:
        # Drain queue temporarily so remainder stays strictly ahead of future chunks
        pending = []
        while not self._rx_queue.empty():
            pending.append(self._rx_queue.get_nowait())
        self._rx_queue.put_nowait(rem)
        for item in pending:
            self._rx_queue.put_nowait(item)

    async def write(self, data: bytes) -> None:
        if self._local_closed or not data:
            return
        max_chunk = self._transport.keys.max_chunk_len
        view = memoryview(data)
        offset = 0
        total = len(view)
        while offset < total:
            end = min(total, offset + max_chunk)
            await self._transport.send_frame(FRAME_DATA, self.stream_id, bytes(view[offset:end]))
            offset = end

    async def close(self) -> None:
        if self._local_closed:
            return
        self._local_closed = True
        self.feed_eof()
        await self._transport.close_stream(self.stream_id)


class KspMuxTransport:
    """Asyncio session managing multiplexed streams, heartbeat, and masking key rotation."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        keys: SessionKeys,
        is_server: bool,
        on_stream_open: Optional[StreamOpenCallback] = None,
        ws_mode: bool = False,
        ws_client_mask: bool = False,
        peer_label: str = "peer",
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.keys = keys
        self.is_server = is_server
        self.on_stream_open = on_stream_open
        self.ws_mode = ws_mode
        self.ws_client_mask = ws_client_mask
        self.peer_label = peer_label

        self._write_lock = asyncio.Lock()
        self._streams: Dict[int, KspMuxStream] = {}
        self._next_stream_id = 2 if is_server else 1
        self._closed = False
        self._tasks: set[asyncio.Task[None]] = set()
        self._h2_started = False
        self._ws_h2_queue: Deque[tuple[int, int, int, bytes]] = deque()
        self._ws_rec_queue: Deque[tuple[bytes, bytes]] = deque()

        now = time.monotonic()
        self._last_rx = now
        self._last_tx = now
        self._hb_base = max(5.0, float(keys.heartbeat_sec))
        self._rot_base = max(15.0, float(keys.rotate_sec))
        self._next_rot_delay = self._rot_base * random.uniform(0.85, 1.15)
        self._next_hb_delay = self._hb_base * random.uniform(0.70, 1.30)  # e.g. 10s +/- 3s
        self._idle_timeout = max(60.0, self._hb_base * 5.0)

        tune_tcp_socket(writer)

    @property
    def is_closed(self) -> bool:
        return self._closed

    def get_or_register_stream(self, stream_id: int) -> KspMuxStream:
        stream = self._streams.get(stream_id)
        if stream is None:
            stream = KspMuxStream(stream_id, self)
            self._streams[stream_id] = stream
        return stream

    def drop_stream(self, stream_id: int) -> None:
        stream = self._streams.pop(stream_id, None)
        if stream is not None:
            stream.feed_eof()

    async def open_stream(self, init_payload: bytes = b"") -> KspMuxStream:
        if self._closed:
            raise ConnectionResetError("Transport closed")
        stream_id = self._next_stream_id
        self._next_stream_id = (self._next_stream_id + 2) & 0x7FFFFFFF
        if self._next_stream_id == 0:
            self._next_stream_id = 2 if self.is_server else 1
        stream = KspMuxStream(stream_id, self)
        self._streams[stream_id] = stream
        await self.send_frame(FRAME_OPEN, stream_id, init_payload)
        return stream

    async def close_stream(self, stream_id: int) -> None:
        self.drop_stream(stream_id)
        if not self._closed:
            try:
                await self.send_frame(FRAME_CLOSE, stream_id, b"")
            except Exception:
                pass

    async def send_frame(
        self,
        frame_type: int,
        stream_id: int = 0,
        payload: bytes = b"",
        flags: int = 0,
    ) -> None:
        """Encode, mask, encrypt, and flush one KSP-v2 packet under atomic write lock."""
        if self._closed:
            raise ConnectionResetError("Transport closed")

        async with self._write_lock:
            if self._closed:
                raise ConnectionResetError("Transport closed")

            # Rotate masking + AEAD keys atomically prior to emitting data if due
            if frame_type != FRAME_KEY_ROTATE and self.keys.send.needs_rotation(
                self._next_rot_delay
            ):
                await self._emit_key_rotate_locked()

            wire = self._encode_frame(
                frame_type=frame_type,
                stream_id=stream_id,
                payload=payload,
                flags=flags,
            )
            await self._write_wire_locked(wire)
            self._last_tx = time.monotonic()

    def _encode_frame(
        self, frame_type: int, stream_id: int, payload: bytes, flags: int = 0
    ) -> bytes:
        if self.keys.framing_mode == FRAMING_H2_JSON:
            return encode_h2_json_packet(
                self.keys.send,
                frame_type=frame_type,
                stream_id=stream_id,
                payload=payload,
                flags=flags,
            )
        return encode_packet(
            self.keys.send,
            frame_type=frame_type,
            stream_id=stream_id,
            payload=payload,
            flags=flags,
            padding_mode=self.keys.padding_mode,
        )

    async def _emit_key_rotate_locked(self) -> None:
        """Must be called with self._write_lock held so rotation cannot race with frames."""
        rot_seed = os.urandom(32)
        next_epoch = (self.keys.send.epoch + 1) & 0xFFFFFFFF
        rot_payload = rot_seed + struct.pack(">I", next_epoch)
        wire = self._encode_frame(
            frame_type=FRAME_KEY_ROTATE,
            stream_id=0,
            payload=rot_payload,
            flags=0,
        )
        await self._write_wire_locked(wire)
        self.keys.send.rotate(rot_seed, expected_next_epoch=next_epoch)
        self._next_rot_delay = self._rot_base * random.uniform(0.85, 1.15)
        LOGGER.debug(
            "[%s] Rotated outbound keys -> epoch=%d", self.peer_label, self.keys.send.epoch
        )

    async def _write_wire_locked(self, wire: bytes) -> None:
        if self.ws_mode:
            wire = ws_encode_frame(wire, mask=self.ws_client_mask, opcode=0x82)
        self.writer.write(wire)
        # Drain only when write buffer rises to maximize multiplexed throughput
        if self.writer.transport.get_write_buffer_size() >= 65536 or self.ws_mode:
            await self.writer.drain()

    async def force_rotate_keys(self) -> int:
        """Manually trigger an atomic masking + AEAD key rotation (useful for tests/CLI)."""
        async with self._write_lock:
            if self._closed:
                raise ConnectionResetError("Transport closed")
            await self._emit_key_rotate_locked()
            return self.keys.send.epoch

    async def _maintenance_loop(self) -> None:
        """Background jittered heartbeat & key-rotation loop."""
        try:
            while not self._closed:
                await asyncio.sleep(random.uniform(1.0, 2.0))
                if self._closed:
                    break
                now = time.monotonic()

                if now - self._last_rx > self._idle_timeout:
                    LOGGER.warning("[%s] Session idle timeout exceeded", self.peer_label)
                    await self.shutdown()
                    break

                if now - self._last_tx >= self._next_hb_delay:
                    hb_payload = struct.pack(">Q", int(time.time() * 1000))
                    try:
                        await self.send_frame(FRAME_HEARTBEAT, 0, hb_payload, flags=0)
                        self._next_hb_delay = self._hb_base * random.uniform(0.70, 1.30)
                    except Exception:
                        break

                if self.keys.send.needs_rotation(self._next_rot_delay):
                    try:
                        async with self._write_lock:
                            if not self._closed and self.keys.send.needs_rotation(
                                self._next_rot_delay
                            ):
                                await self._emit_key_rotate_locked()
                    except Exception:
                        break
        except asyncio.CancelledError:
            pass

    async def _read_next_record(self) -> Optional[tuple[bytes, bytes]]:
        if self.ws_mode:
            while not self._ws_rec_queue:
                msg = await ws_read_message(
                    self.reader, self.writer, server_side=self.is_server
                )
                if msg is None:
                    return None
                pos = 0
                n = len(msg)
                while pos + 5 <= n:
                    hdr = msg[pos : pos + 5]
                    rec_len = struct.unpack(">H", hdr[3:5])[0]
                    if pos + 5 + rec_len > n:
                        raise KSPProtocolError("Mismatched TLS record length inside WebSocket")
                    self._ws_rec_queue.append((hdr, msg[pos + 5 : pos + 5 + rec_len]))
                    pos += 5 + rec_len
                if pos != n or not self._ws_rec_queue:
                    raise KSPProtocolError("Short KSP record inside WebSocket frame")
            return self._ws_rec_queue.popleft()
        return await read_tls_record(self.reader)

    async def _read_next_h2_frame(self) -> Optional[tuple[int, int, int, bytes]]:
        if self.ws_mode:
            while not self._ws_h2_queue:
                msg = await ws_read_message(
                    self.reader, self.writer, server_side=self.is_server
                )
                if msg is None:
                    return None
                self._ws_h2_queue.extend(unpack_h2_frames(msg))
            return self._ws_h2_queue.popleft()
        if not self._h2_started:
            self._h2_started = True
            return await read_h2_frame_skip_preamble(self.reader)
        return await read_h2_frame(self.reader)

    async def _read_next_packet(self) -> Optional[tuple[DynamicHeader, bytes]]:
        if self.keys.framing_mode == FRAMING_H2_JSON:
            while not self._closed:
                frame = await self._read_next_h2_frame()
                if frame is None:
                    return None
                ftype, flags, _sid, body = frame
                if ftype in (
                    H2_FRAME_SETTINGS,
                    H2_FRAME_HEADERS,
                    H2_FRAME_WINDOW_UPDATE,
                    0x02,  # PRIORITY
                ):
                    continue
                if ftype == H2_FRAME_PING:
                    if not (flags & 0x01) and len(body) == 8:
                        ping_ack = (
                            struct.pack(">I", 8)[1:]
                            + bytes([H2_FRAME_PING, 0x01])
                            + struct.pack(">I", 0)
                            + body
                        )
                        async with self._write_lock:
                            if not self._closed:
                                await self._write_wire_locked(ping_ack)
                    continue
                if ftype == 0x07:  # GOAWAY
                    return None
                if ftype != H2_FRAME_DATA:
                    raise KSPProtocolError(f"Unexpected HTTP/2 stealth frame type {ftype:#x}")
                return decode_h2_json_body(self.keys.recv, body)
            return None

        while not self._closed:
            rec = await self._read_next_record()
            if rec is None:
                return None
            tls_hdr, body = rec
            rec_type = tls_hdr[0]
            if rec_type == TLS_REC_CCS:
                continue
            if rec_type != TLS_REC_APPDATA:
                raise KSPProtocolError(f"Unexpected TLS record type {rec_type:#x}")
            return decode_packet(self.keys.recv, tls_hdr, body)
        return None

    async def run(self) -> None:
        """Run receive loop and maintenance loop until EOF or protocol error."""
        maint = asyncio.create_task(self._maintenance_loop())
        self._tasks.add(maint)
        maint.add_done_callback(self._tasks.discard)

        try:
            while not self._closed:
                pkt = await self._read_next_packet()
                if pkt is None:
                    break
                hdr, payload = pkt
                self._last_rx = time.monotonic()

                if hdr.frame_type == FRAME_DATA:
                    stream = self._streams.get(hdr.stream_id)
                    if stream is not None and payload:
                        stream.feed(payload)
                elif hdr.frame_type == FRAME_OPEN:
                    if self.on_stream_open is not None:
                        self.get_or_register_stream(hdr.stream_id)
                        stream_task = asyncio.create_task(
                            self._run_stream_callback(hdr.stream_id, payload)
                        )
                        self._tasks.add(stream_task)
                        stream_task.add_done_callback(self._tasks.discard)
                elif hdr.frame_type == FRAME_CLOSE:
                    self.drop_stream(hdr.stream_id)
                elif hdr.frame_type == FRAME_HEARTBEAT:
                    if not (hdr.flags & FLAG_ACK):
                        await self.send_frame(
                            FRAME_HEARTBEAT, 0, payload[:16], flags=FLAG_ACK
                        )
                elif hdr.frame_type == FRAME_KEY_ROTATE:
                    if len(payload) < 36:
                        raise KSPProtocolError("Malformed KEY_ROTATE frame")
                    rot_seed = payload[:32]
                    next_epoch = struct.unpack(">I", payload[32:36])[0]
                    self.keys.recv.rotate(rot_seed, expected_next_epoch=next_epoch)
                    LOGGER.debug(
                        "[%s] Rotated inbound keys -> epoch=%d",
                        self.peer_label,
                        self.keys.recv.epoch,
                    )
                elif hdr.frame_type in (FRAME_COVER, FRAME_HANDSHAKE_FIN):
                    # Decoy cover traffic or peer handshake finish confirmation
                    pass
                else:
                    raise KSPProtocolError(f"Unknown KSP frame type {hdr.frame_type:#x}")
        except (EOFError, ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
            pass
        except KSPProtocolError as exc:
            LOGGER.warning("[%s] Protocol error: %s", self.peer_label, exc)
        except Exception as exc:
            LOGGER.debug("[%s] Session ended with exception: %s", self.peer_label, exc)
        finally:
            await self.shutdown()

    async def _run_stream_callback(self, stream_id: int, init_payload: bytes) -> None:
        try:
            assert self.on_stream_open is not None
            await self.on_stream_open(self, stream_id, init_payload)
        except Exception as exc:
            LOGGER.debug("[%s] Stream #%d handler closed: %s", self.peer_label, stream_id, exc)
        finally:
            await self.close_stream(stream_id)

    async def shutdown(self) -> None:
        if self._closed:
            return
        self._closed = True
        for stream in list(self._streams.values()):
            stream.feed_eof()
        self._streams.clear()
        cur = asyncio.current_task()
        for t in list(self._tasks):
            if t is not cur and not t.done():
                t.cancel()
        try:
            self.writer.close()
        except Exception:
            pass
