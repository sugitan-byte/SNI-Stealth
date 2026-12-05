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
    FRAME_HEARTBEAT,
    FRAMING_H2_JSON,
    FRAMING_TLS_RECORD,
    H2_FRAME_DATA,
    H2_MAX_CHUNK_LEN,
    H2_MAX_PACKET_LEN,
    H2_MIN_PACKET_LEN,
    IntegrityError,
    ReplayCache,
    TLS_REC_APPDATA,
    TLS_REC_CCS,
    TLS_REC_HANDSHAKE,
    build_client_hello,
    compute_adaptive_padding,
    decode_h2_json_body,
    decode_packet,
    encode_h2_json_packet,
    encode_packet,
    parse_client_hello,
    shannon_entropy,
    strip_mask,
    unpack_h2_frames,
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
        ch_raw, c_state = build_client_hello(
            "m.google.com", token, framing_mode=FRAMING_TLS_RECORD
        )
        self.assertEqual(ch_raw[0], 0x16)
        info = parse_client_hello(ch_raw)
        self.assertIsNotNone(info)
        self.assertEqual(info.sni, "m.google.com")

        # Valid client passes once
        res = verify_client_hello_and_build_server_flight(info, token, replay_cache=rc)
        self.assertIsNotNone(res)
        flight, s_keys = res
        self.assertEqual(s_keys.framing_mode, FRAMING_TLS_RECORD)

        # Replay of identical ClientHello is rejected (probe fallback)
        self.assertIsNone(verify_client_hello_and_build_server_flight(info, token, replay_cache=rc))

        # Wrong token is rejected
        self.assertIsNone(
            verify_client_hello_and_build_server_flight(
                parse_client_hello(
                    build_client_hello("m.google.com", "wrong", framing_mode=FRAMING_TLS_RECORD)[0]
                ),
                token,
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

    def test_h2_json_framing_entropy_and_packet_sizes(self) -> None:
        token = "koko-h2-entropy-test"
        rc = ReplayCache()
        ch_raw, c_state = build_client_hello("api.example.com", token, framing_mode=FRAMING_H2_JSON)
        info = parse_client_hello(ch_raw)
        self.assertIsNotNone(info)
        res = verify_client_hello_and_build_server_flight(info, token, replay_cache=rc)
        self.assertIsNotNone(res)
        flight, s_keys = res
        self.assertEqual(s_keys.framing_mode, FRAMING_H2_JSON)
        self.assertEqual(s_keys.max_chunk_len, H2_MAX_CHUNK_LEN)

        sh_len = struct.unpack(">H", flight[3:5])[0]
        c_keys = verify_server_hello_and_derive(c_state, flight[: 5 + sh_len])
        self.assertEqual(c_keys.framing_mode, FRAMING_H2_JSON)

        tail_frames = unpack_h2_frames(flight[5 + sh_len :])
        data_bodies = [body for ftype, _fl, _sid, body in tail_frames if ftype == H2_FRAME_DATA]
        self.assertEqual(len(data_bodies), 1)
        fin_hdr, _ = decode_h2_json_body(c_keys.recv, data_bodies[0])
        self.assertEqual(fin_hdr.stream_id, 0)

        wire_capture = bytearray()
        observed_lens = []
        sample_sizes = [0, 1, 16, 64, 180, 320, 480, H2_MAX_CHUNK_LEN]
        for i in range(80):
            plen = sample_sizes[i % len(sample_sizes)]
            ftype = FRAME_HEARTBEAT if plen == 0 else FRAME_DATA
            sid = 0 if plen == 0 else ((i % 5) * 2 + 1)
            payload = os.urandom(plen)
            pkt = encode_h2_json_packet(c_keys.send, ftype, stream_id=sid, payload=payload)
            observed_lens.append(len(pkt))
            self.assertGreaterEqual(len(pkt), H2_MIN_PACKET_LEN)
            self.assertLessEqual(len(pkt), H2_MAX_PACKET_LEN)
            self.assertEqual(pkt[3], H2_FRAME_DATA)
            json_body = pkt[9:]
            self.assertTrue(all(32 <= b <= 126 for b in json_body))
            wire_capture.extend(json_body)
            dec_hdr, dec_out = decode_h2_json_body(s_keys.recv, json_body)
            self.assertEqual(dec_hdr.frame_type, ftype)
            self.assertEqual(dec_out, payload)

        # Verify packet length randomization spread and low Shannon entropy (< 6.0 bits/byte)
        self.assertGreater(len(set(observed_lens)), 15)
        ent = shannon_entropy(bytes(wire_capture))
        self.assertLess(ent, 6.0, f"Expected H2-JSON entropy < 6.0, got {ent:.3f}")

        # Oversized chunk > H2_MAX_CHUNK_LEN rejected cleanly
        with self.assertRaises(ValueError):
            encode_h2_json_packet(c_keys.send, FRAME_DATA, 1, b"x" * (H2_MAX_CHUNK_LEN + 1))

    def test_chrome_ja3_fingerprint_and_true_sni(self) -> None:
        from ksp_protocol import DEFAULT_SNI, compute_ja3_from_client_hello

        self.assertEqual(DEFAULT_SNI, "trueapp-insufficient.true.th")
        ch_raw, _ = build_client_hello(DEFAULT_SNI, "phantom-secret")
        self.assertGreaterEqual(len(ch_raw), 517)
        info = parse_client_hello(ch_raw)
        self.assertIsNotNone(info)
        self.assertEqual(info.sni, "trueapp-insufficient.true.th")
        ja3_str, ja3_hash = compute_ja3_from_client_hello(ch_raw)
        self.assertEqual(
            ja3_str,
            "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,"
            "0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513-21,29-23-24,0",
        )
        self.assertEqual(len(ja3_hash), 32)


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

        # Complete full KSP-v2 handshake & echo stream inside WebSocket binary frames (h2_json)
        ch_bytes, hs_state = build_client_hello(
            "d111.cloudfront.net", self.token, framing_mode=FRAMING_H2_JSON
        )
        w.write(ws_encode_frame(ch_bytes, mask=True, opcode=0x82))
        await w.drain()
        flight = await ws_read_message(r, w, server_side=False)
        self.assertIsNotNone(flight)
        sh_len = struct.unpack(">H", flight[3:5])[0]
        keys = verify_server_hello_and_derive(hs_state, flight[: 5 + sh_len])
        for ftype, _fl, _sid, body in unpack_h2_frames(flight[5 + sh_len :]):
            if ftype == H2_FRAME_DATA:
                decode_h2_json_body(keys.recv, body)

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

    async def test_legacy_tls_record_mode_multiplexed(self) -> None:
        cli_cfg = ClientSettings(
            server_host="127.0.0.1",
            server_port=self.srv_port,
            sni="legacy.example.com",
            token=self.token,
            listen_host="127.0.0.1",
            listen_port=0,
            pool_size=1,
            framing_mode=FRAMING_TLS_RECORD,
            heartbeat_sec=5,
            rotate_sec=15,
        )
        client = StealthAsyncClient(cli_cfg)
        local_port = await client.start()
        try:
            r, w = await socks5_dial_through_local(local_port, "127.0.0.1", self.echo_port)
            payload = os.urandom(32768)
            w.write(payload)
            await w.drain()
            got = await r.readexactly(len(payload))
            self.assertEqual(got, payload)
            w.close()
            await w.wait_closed()
        finally:
            await client.stop()

    async def test_wire_entropy_and_packet_size_on_real_tcp_proxy(self) -> None:
        captured_c2s = bytearray()
        captured_s2c = bytearray()

        async def handle_tap(c_r: asyncio.StreamReader, c_w: asyncio.StreamWriter) -> None:
            s_r, s_w = await asyncio.open_connection("127.0.0.1", self.srv_port)

            async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter, sink: bytearray) -> None:
                try:
                    while True:
                        d = await src.read(65536)
                        if not d:
                            break
                        sink.extend(d)
                        dst.write(d)
                        await dst.drain()
                except Exception:
                    pass
                finally:
                    dst.close()

            await asyncio.gather(
                pump(c_r, s_w, captured_c2s),
                pump(s_r, c_w, captured_s2c),
            )

        tap_srv = await asyncio.start_server(handle_tap, "127.0.0.1", 0)
        tap_port = tap_srv.sockets[0].getsockname()[1]
        cli_cfg = ClientSettings(
            server_host="127.0.0.1",
            server_port=tap_port,
            sni="telemetry.example.org",
            token=self.token,
            listen_host="127.0.0.1",
            listen_port=0,
            pool_size=1,
            framing_mode=FRAMING_H2_JSON,
            heartbeat_sec=5,
            rotate_sec=15,
        )
        client = StealthAsyncClient(cli_cfg)
        local_port = await client.start()
        try:
            r, w = await socks5_dial_through_local(local_port, "127.0.0.1", self.echo_port)
            blob = os.urandom(24576)
            w.write(blob)
            await w.drain()
            self.assertEqual(await r.readexactly(len(blob)), blob)
            w.close()
            await w.wait_closed()
        finally:
            await client.stop()
            tap_srv.close()
            await tap_srv.wait_closed()

        from ksp_protocol import H2_PREFACE
        c2s = bytes(captured_c2s)
        idx = c2s.find(H2_PREFACE)
        self.assertGreater(idx, 50, "Expected TLS ClientHello before H2 preface")
        frames = unpack_h2_frames(c2s[idx:])
        data_frames = [body for ftype, _fl, _sid, body in frames if ftype == H2_FRAME_DATA]
        self.assertGreater(len(data_frames), 10)
        for body in data_frames:
            pkt_len = 9 + len(body)
            self.assertGreaterEqual(pkt_len, H2_MIN_PACKET_LEN)
            self.assertLessEqual(pkt_len, H2_MAX_PACKET_LEN)
        self.assertLess(shannon_entropy(b"".join(data_frames)), 6.0)

    async def test_client_hello_1byte_packet_splitting(self) -> None:
        first_reads: list[bytes] = []

        async def handle_split_tap(c_r: asyncio.StreamReader, c_w: asyncio.StreamWriter) -> None:
            s_r, s_w = await asyncio.open_connection("127.0.0.1", self.srv_port)

            async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter, record: bool) -> None:
                try:
                    while True:
                        d = await src.read(65536)
                        if not d:
                            break
                        if record and len(first_reads) < 2:
                            first_reads.append(d)
                        dst.write(d)
                        await dst.drain()
                except Exception:
                    pass
                finally:
                    dst.close()

            await asyncio.gather(pump(c_r, s_w, True), pump(s_r, c_w, False))

        tap_srv = await asyncio.start_server(handle_split_tap, "127.0.0.1", 0)
        tap_port = tap_srv.sockets[0].getsockname()[1]
        cli_cfg = ClientSettings(
            server_host="127.0.0.1",
            server_port=tap_port,
            sni="trueapp-insufficient.true.th",
            token=self.token,
            listen_host="127.0.0.1",
            listen_port=0,
            pool_size=1,
            framing_mode=FRAMING_H2_JSON,
            split_client_hello=True,
            heartbeat_sec=10,
            rotate_sec=15,
        )
        client = StealthAsyncClient(cli_cfg)
        local_port = await client.start()
        try:
            r, w = await socks5_dial_through_local(local_port, "127.0.0.1", self.echo_port)
            w.write(b"phantom-split-hello-ok")
            await w.drain()
            self.assertEqual(await r.readexactly(len(b"phantom-split-hello-ok")), b"phantom-split-hello-ok")
            w.close()
            await w.wait_closed()
        finally:
            await client.stop()
            tap_srv.close()
            await tap_srv.wait_closed()

        self.assertGreaterEqual(len(first_reads), 2)
        self.assertEqual(first_reads[0], b"\x16")
        self.assertTrue(first_reads[1].startswith(b"\x03\x01"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
