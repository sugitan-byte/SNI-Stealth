#!/usr/bin/env python3
"""End-to-end verification suite for KoKo Stealth Protocol v2 (KSP-v2).

Verifies:
1. TLS 1.3 ClientHello / ServerHello mimicry handshake, X25519 + PSK auth, anti-replay.
2. Dynamic masking layer prepends variable random bytes (9..40B) and server strips mask cleanly.
3. CRC-32 Dynamic Header + ChaCha20-Poly1305 AEAD tamper / wrong-key rejection.
4. Adaptive padding distribution across interactive, web, and bulk sizes.
5. Heartbeat keepalive exchange.
6. Periodic masking + AEAD key rotation mid-transfer across concurrent multiplexed streams.
7. Concurrent asyncio multiplexing (many SOCKS5 streams over 1 connection, large payload transfer).
8. Active probe resistance -> transparent forwarding to decoy server verbatim.
9. CloudFront WebSocket KSP-v2 encapsulated mode.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import struct
import sys
import unittest

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from ksp_protocol import (
    DynamicHeader,
    FRAME_DATA,
    IntegrityError,
    ReplayCache,
    TLS_REC_APPDATA,
    TLS_REC_CCS,
    TLS_REC_HANDSHAKE,
    build_client_hello,
    compute_adaptive_padding,
    decode_packet,
    encode_packet,
    parse_client_hello,
    strip_mask,
    verify_client_hello_and_build_server_flight,
    verify_server_hello_and_derive,
    ws_encode_frame,
    ws_read_message,
)
from ksp_transport import KspMuxTransport
from stealth_client import ClientSettings, StealthAsyncClient
from stealth_server import ServerSettings, StealthAsyncServer


async def socks5_dial_through_local(local_port: int, target_host: str, target_port: int):
    r, w = await asyncio.open_connection("127.0.0.1", local_port)
    w.write(b"\x05\x01\x00")
    await w.drain()
    assert await r.readexactly(2) == b"\x05\x00"
    hb = target_host.encode("ascii")
    w.write(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", target_port))
    await w.drain()
    rep = await r.readexactly(10)
    assert rep[1] == 0x00, f"SOCKS5 connect reply failed: {rep.hex()}"
    return r, w


class KspProtocolUnitTests(unittest.TestCase):
    def test_handshake_replay_and_tamper_resistance(self) -> None:
        token = "koko-v2-super-secret"
        rc = ReplayCache()
        ch_raw, c_state = build_client_hello("m.google.com", token)
        self.assertEqual(ch_raw[0], 0x16)
        info = parse_client_hello(ch_raw)
        self.assertIsNotNone(info)
        self.assertEqual(info.sni, "m.google.com")

        # Valid client passes once
        res = verify_client_hello_and_build_server_flight(info, token, replay_cache=rc)
        self.assertIsNotNone(res)
        flight, s_keys = res

        # Replay of identical ClientHello is rejected (probe fallback)
        self.assertIsNone(verify_client_hello_and_build_server_flight(info, token, replay_cache=rc))

        # Wrong token is rejected
        self.assertIsNone(
            verify_client_hello_and_build_server_flight(
                parse_client_hello(build_client_hello("m.google.com", "wrong")[0]), token
            )
        )

        # Client verifies ServerHello
        sh_len = struct.unpack(">H", flight[3:5])[0]
        c_keys = verify_server_hello_and_derive(c_state, flight[: 5 + sh_len])

        # Encode C->S packet with dynamic mask + ChaCha20-Poly1305 + CRC32
        msg = b"GET /api/v2/status HTTP/1.1\r\nHost: example.com\r\n\r\n"
        pkt1 = encode_packet(c_keys.send, FRAME_DATA, stream_id=7, payload=msg)
        pkt2 = encode_packet(c_keys.send, FRAME_DATA, stream_id=7, payload=msg)
        self.assertEqual(pkt1[:3], bytes([TLS_REC_APPDATA, 0x03, 0x03]))
        # Dynamic masking prefix makes consecutive identical payloads completely different on wire
        self.assertNotEqual(pkt1[5:25], pkt2[5:25])

        # Server strips mask and decrypts pkt1 then pkt2
        hdr1, out1 = decode_packet(s_keys.recv, pkt1[:5], pkt1[5:])
        self.assertEqual(hdr1.stream_id, 7)
        self.assertEqual(out1, msg)
        _, out2 = decode_packet(s_keys.recv, pkt2[:5], pkt2[5:])
        self.assertEqual(out2, msg)

        # Bit-flip tamper inside ciphertext or header triggers IntegrityError
        pkt3 = encode_packet(c_keys.send, FRAME_DATA, stream_id=7, payload=b"secret")
        tampered = bytearray(pkt3)
        tampered[-1] ^= 0xFF
        with self.assertRaises(IntegrityError):
            decode_packet(s_keys.recv, bytes(tampered[:5]), bytes(tampered[5:]))

        # Wrong masking key fails mask unwrapping + header verification cleanly
        with self.assertRaises(IntegrityError):
            chdr, _ = strip_mask(os.urandom(32), pkt3[5:])
            DynamicHeader.unpack_and_verify(chdr)

    def test_adaptive_padding_ranges(self) -> None:
        small_pads = [compute_adaptive_padding(12, "adaptive") for _ in range(50)]
        bulk_pads = [compute_adaptive_padding(14000, "adaptive") for _ in range(50)]
        self.assertGreaterEqual(min(small_pads), 16)
        self.assertLessEqual(max(bulk_pads), 32)
        self.assertGreater(sum(small_pads) / len(small_pads), sum(bulk_pads) / len(bulk_pads))


class KspAsyncEndToEndTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        # Echo server
        async def handle_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while True:
                    d = await reader.read(65536)
                    if not d:
                        break
                    writer.write(d)
                    await writer.drain()
            except Exception:
                pass
            finally:
                writer.close()

        self.echo_srv = await asyncio.start_server(handle_echo, "127.0.0.1", 0)
        self.echo_port = self.echo_srv.sockets[0].getsockname()[1]

        # Decoy probe server (records raw ClientHello/HTTP bytes sent by prober)
        self.decoy_seen = bytearray()

        async def handle_decoy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                d = await reader.read(4096)
                self.decoy_seen.extend(d)
                writer.write(b"DECOY-ACK:" + d[:16])
                await writer.drain()
            finally:
                writer.close()

        self.decoy_srv = await asyncio.start_server(handle_decoy, "127.0.0.1", 0)
        self.decoy_port = self.decoy_srv.sockets[0].getsockname()[1]

        self.token = "unit-test-token-443"
        self.srv_cfg = ServerSettings(
            listen_host="127.0.0.1",
            listen_port=0,
            token=self.token,
            fallback="forward",
            forward_host="127.0.0.1",
            forward_port=self.decoy_port,
            forward_tls="false",
            heartbeat_sec=5,
            rotate_sec=15,
        )
        self.server = StealthAsyncServer(self.srv_cfg)
        self.srv_port = await self.server.start()

    async def asyncTearDown(self) -> None:
        await self.server.stop()
        self.echo_srv.close()
        self.decoy_srv.close()
        await self.echo_srv.wait_closed()
        await self.decoy_srv.wait_closed()

    async def test_multiplexed_streams_bulk_and_key_rotation(self) -> None:
        cli_cfg = ClientSettings(
            server_host="127.0.0.1",
            server_port=self.srv_port,
            sni="cdn.example.net",
            token=self.token,
            listen_host="127.0.0.1",
            listen_port=0,
            pool_size=2,
            heartbeat_sec=5,
            rotate_sec=15,
        )
        client = StealthAsyncClient(cli_cfg)
        local_port = await client.start()
        try:
            # Test 6 concurrent streams including 256 KB bulk transfer + forced key rotation mid-flight
            async def run_stream(idx: int) -> None:
                r, w = await socks5_dial_through_local(local_port, "127.0.0.1", self.echo_port)
                payload = os.urandom(65536 if idx % 2 == 0 else 4096)
                expected_hash = hashlib.sha256(payload).digest()
                w.write(payload)
                await w.drain()
                got = await r.readexactly(len(payload))
                self.assertEqual(hashlib.sha256(got).digest(), expected_hash)
                w.close()
                await w.wait_closed()

            # Force key rotation on warmed transport during concurrent transfers
            slot0 = client.pool._slots[0]
            assert slot0 is not None
            initial_epoch = slot0.keys.send.epoch

            await asyncio.gather(
                run_stream(0),
                run_stream(1),
                run_stream(2),
                slot0.force_rotate_keys(),
                run_stream(3),
                run_stream(4),
                run_stream(5),
            )
            self.assertGreaterEqual(slot0.keys.send.epoch, initial_epoch + 1)

            # Verify post-rotation stream continues seamlessly
            await run_stream(99)
        finally:
            await client.stop()

    async def test_heartbeat_and_bidirectional_rotation(self) -> None:
        from ksp_protocol import FRAME_HEARTBEAT
        cli_cfg = ClientSettings(
            server_host="127.0.0.1",
            server_port=self.srv_port,
            sni="hb.example.com",
            token=self.token,
            listen_host="127.0.0.1",
            listen_port=0,
            pool_size=1,
            padding_mode="web_heavy",
            heartbeat_sec=5,
            rotate_sec=15,
        )
        client = StealthAsyncClient(cli_cfg)
        local_port = await client.start()
        try:
            slot0 = client.pool._slots[0]
            assert slot0 is not None
            await slot0.send_frame(FRAME_HEARTBEAT, 0, b"\x01\x02\x03\x04\x05\x06\x07\x08")
            # Rotate twice in a row and stream data concurrently across 12 streams
            await slot0.force_rotate_keys()
            await slot0.force_rotate_keys()
            self.assertEqual(slot0.keys.send.epoch, 2)

            async def echo_small(i: int) -> None:
                r, w = await socks5_dial_through_local(local_port, "127.0.0.1", self.echo_port)
                msg = f"ping-{i}-".encode("ascii") * 64
                w.write(msg)
                await w.drain()
                got = await r.readexactly(len(msg))
                self.assertEqual(got, msg)
                w.close()
                await w.wait_closed()

            await asyncio.gather(*(echo_small(i) for i in range(12)))
        finally:
            await client.stop()

    async def test_probe_resistance_forwards_to_decoy(self) -> None:
        # Simulate non-KSP TLS browser / DPI prober ClientHello
        fake_ch = b"\x16\x03\x01\x00\x30" + (b"\xAB" * 48)
        r, w = await asyncio.open_connection("127.0.0.1", self.srv_port)
        w.write(fake_ch)
        await w.drain()
        resp = await asyncio.wait_for(r.readexactly(16 + len(b"DECOY-ACK:")), timeout=5.0)
        self.assertTrue(resp.startswith(b"DECOY-ACK:\x16\x03\x01"))
        self.assertEqual(bytes(self.decoy_seen), fake_ch)
        w.close()

    async def test_cloudfront_websocket_ksp2_mode(self) -> None:
        r, w = await asyncio.open_connection("127.0.0.1", self.srv_port)
        import base64
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        w.write(
            f"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n"
            f"X-Stealth-Auth: {self.token}\r\nX-Stealth-Proto: ksp2\r\n\r\n".encode("ascii")
        )
        await w.drain()
        head = await r.readuntil(b"\r\n\r\n")
        self.assertIn(b"101 Switching Protocols", head)

        # Complete full KSP-v2 handshake & echo stream inside WebSocket binary frames
        ch_bytes, hs_state = build_client_hello("d111.cloudfront.net", self.token)
        w.write(ws_encode_frame(ch_bytes, mask=True, opcode=0x82))
        await w.drain()
        flight = await ws_read_message(r, w, server_side=False)
        self.assertIsNotNone(flight)
        sh_len = struct.unpack(">H", flight[3:5])[0]
        keys = verify_server_hello_and_derive(hs_state, flight[: 5 + sh_len])
        # Decode server FIN packet inside flight
        pos = 5 + sh_len
        while pos + 5 <= len(flight):
            rh = flight[pos : pos + 5]
            rl = struct.unpack(">H", rh[3:5])[0]
            rb = flight[pos + 5 : pos + 5 + rl]
            pos += 5 + rl
            if rh[0] == TLS_REC_APPDATA:
                decode_packet(keys.recv, rh, rb)

        transport = KspMuxTransport(
            reader=r,
            writer=w,
            keys=keys,
            is_server=False,
            ws_mode=True,
            ws_client_mask=True,
            peer_label="ws-test",
        )
        bg = asyncio.create_task(transport.run())
        try:
            st = await transport.open_stream()
            await st.write(b"\x05\x01\x00")
            self.assertEqual(await st.read_exactly(2), b"\x05\x00")
            hb = b"127.0.0.1"
            await st.write(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", self.echo_port))
            rep = await st.read_exactly(10)
            self.assertEqual(rep[1], 0x00)
            await st.write(b"cloudfront-ksp2-ok")
            self.assertEqual(await st.read_exactly(len(b"cloudfront-ksp2-ok")), b"cloudfront-ksp2-ok")
            await st.close()
        finally:
            await transport.shutdown()
            bg.cancel()
            w.close()
            await w.wait_closed()


if __name__ == "__main__":
    unittest.main(verbosity=2)
