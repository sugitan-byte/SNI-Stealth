"""KoKo Stealth Encapsulation Protocol v2 (KSP-v2) — Core Wire & Crypto Engine.

Implements:
- TLS 1.3 ClientHello / ServerHello mimicry with X25519 ECDH + PSK HMAC-SHA256
  mutual authentication and timestamp anti-replay protection.
- HKDF-SHA256 directional key derivation (AEAD keys, masking keys, nonce salts).
- Dynamic masking layer (variable 9..40 byte random prefix + keyed HMAC header XOR)
  with deterministic mask stripping prior to decryption.
- ChaCha20-Poly1305 AEAD (RFC 8439) encryption with TLS 1.3 Record + Dynamic
  Header (CRC-32 integrity checksum) bound into AAD.
- Adaptive padding profiles mimicking real-world HTTPS web browsing sizes.
- Per-direction masking & AEAD key rotation (`FRAME_KEY_ROTATE`) without TCP races.
- RFC 6455 WebSocket binary frame adapter for CloudFront CDN transport mode.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import math
import os
import random
import struct
import time
import zlib
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# ---------------------------------------------------------------------------
# Protocol Constants
# ---------------------------------------------------------------------------

PROTO_VERSION = 0x02

# Outer TLS 1.3 record types / legacy versions
TLS_REC_CCS = 0x14
TLS_REC_HANDSHAKE = 0x16
TLS_REC_APPDATA = 0x17
TLS_VER_10 = b"\x03\x01"
TLS_VER_12 = b"\x03\x03"

# Dynamic Header frame types
FRAME_OPEN = 0x01
FRAME_DATA = 0x02
FRAME_CLOSE = 0x03
FRAME_HEARTBEAT = 0x04
FRAME_KEY_ROTATE = 0x05
FRAME_COVER = 0x06
FRAME_HANDSHAKE_FIN = 0x07

# Dynamic Header bit flags (lower nibble of ver_flags)
FLAG_FIN = 0x01
FLAG_ACK = 0x02
FLAG_HEAVY_PAD = 0x04

# Sizes & limits
DYNAMIC_HEADER_LEN = 20
DYNAMIC_HEADER_BODY_FMT = ">BBHIIHH"  # 16 bytes before CRC-32
DYNAMIC_HEADER_FMT = ">BBHIIHHI"     # 20 bytes total with CRC-32
AEAD_TAG_LEN = 16
MAX_PAYLOAD_LEN = 15800
MAX_RECORD_LEN = 18432
MAX_CLOCK_SKEW_SEC = 180
ROTATE_MAX_PACKETS = 4096
ROTATE_MAX_BYTES = 16 * 1024 * 1024

# Framing modes:
# - "h2_json": TLS 1.3 handshake -> fake HTTP/2 JSON stream encapsulating
#   ChaCha20-Poly1305 with 400..1400B dynamic padding to defeat entropy DPI.
# - "tls_record": TLS 1.3 ApplicationData records (maximum raw throughput).
FRAMING_H2_JSON = "h2_json"
FRAMING_TLS_RECORD = "tls_record"
WIRE_MODE_TLS_RECORD = 0x00
WIRE_MODE_H2_JSON = 0x01

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
H2_FRAME_DATA = 0x00
H2_FRAME_HEADERS = 0x01
H2_FRAME_SETTINGS = 0x04
H2_FRAME_PING = 0x06
H2_FRAME_WINDOW_UPDATE = 0x08

H2_MIN_PACKET_LEN = 400
H2_MAX_PACKET_LEN = 1400
H2_MAX_CHUNK_LEN = 480

DEFAULT_SNI = "trueapp-insufficient.true.th"
DEFAULT_HEARTBEAT_SEC = 10

# RFC 8701 GREASE values used by Chrome TLS 1.3 ClientHello
GREASE_VALUES = (
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A,
    0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
    0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
)
_GREASE_SET = frozenset(GREASE_VALUES)

_H2_OPS = {
    FRAME_OPEN: "stream_open",
    FRAME_CLOSE: "stream_close",
    FRAME_HEARTBEAT: "hb_keepalive",
    FRAME_KEY_ROTATE: "session_rekey",
    FRAME_COVER: "metric_beacon",
    FRAME_HANDSHAKE_FIN: "session_ready",
}
_H2_DATA_OPS = ("sync_chunk", "telemetry_batch", "rpc_payload", "cdn_segment")
_H2_META_FRAGMENTS = (
    "state=ok;edge=sg;tier=1;mode=h2;ack=1;qos=1;",
    "state=ok;pool=01;mode=h2;node=01;ack=1;v=2;",
    "cache=ok;edge=sg;mode=h2;state=ok;tier=1;ok=1;",
    "health=1;mode=h2;edge=sg;state=ok;pool=01;ok=1;",
)

PADDING_PROFILES = {
    "adaptive": 0,
    "web_heavy": 1,
    "throughput": 2,
}
PADDING_ID_TO_NAME = {v: k for k, v in PADDING_PROFILES.items()}

DIR_C2S = 0x01
DIR_S2C = 0x02

HANDSHAKE_MAGIC = b"KSP2"


class KSPProtocolError(Exception):
    """Base protocol violation or crypto failure."""


class AuthFailedError(KSPProtocolError):
    """ClientHello/ServerHello failed token authentication."""


class ReplayDetectedError(AuthFailedError):
    """ClientHello matched a previously seen handshake."""


class IntegrityError(KSPProtocolError):
    """CRC-32 or Poly1305 AEAD verification failed."""


# ---------------------------------------------------------------------------
# Cryptographic Primitives (HKDF-SHA256, X25519, CRC-32)
# ---------------------------------------------------------------------------

def token_to_auth_key(token: str) -> bytes:
    """Derive 32-byte PSK authentication key from operator token string."""
    return hashlib.sha256((token or "").encode("utf-8")).digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 HKDF-Extract using HMAC-SHA256."""
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-Expand using HMAC-SHA256."""
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(prev)
        counter += 1
        if counter > 255:
            raise KSPProtocolError("HKDF expand length overflow")
    return bytes(out[:length])


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two equal-length byte strings."""
    return bytes(x ^ y for x, y in zip(a, b))


# ---------------------------------------------------------------------------
# Anti-Replay Cache
# ---------------------------------------------------------------------------

class ReplayCache:
    """Bounded time-expiring cache guarding ClientHello tokens against replay."""

    def __init__(self, ttl_sec: int = 200, max_entries: int = 16384) -> None:
        self._ttl = ttl_sec
        self._max = max_entries
        self._seen: OrderedDict[bytes, float] = OrderedDict()

    def check_and_insert(self, tag: bytes, now: Optional[float] = None) -> bool:
        """Return True if fresh and recorded, False if replayed."""
        t = time.time() if now is None else now
        cutoff = t - self._ttl
        while self._seen:
            k, ts = next(iter(self._seen.items()))
            if ts < cutoff or len(self._seen) >= self._max:
                self._seen.popitem(last=False)
            else:
                break
        if tag in self._seen:
            return False
        self._seen[tag] = t
        return True


# ---------------------------------------------------------------------------
# Directional Key State & Periodic Rotation
# ---------------------------------------------------------------------------

@dataclass
class DirectionKeys:
    """Cryptographic material and counters for one traffic direction."""

    direction: int
    aead_key: bytes
    mask_key: bytes
    nonce_salt: bytes
    epoch: int = 0
    seq: int = 0
    packets_in_epoch: int = 0
    bytes_in_epoch: int = 0
    last_rotate_ts: float = field(default_factory=time.monotonic)
    cipher: ChaCha20Poly1305 = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.cipher = ChaCha20Poly1305(self.aead_key)

    def build_nonce(self, epoch: Optional[int] = None, seq: Optional[int] = None) -> bytes:
        ep = self.epoch if epoch is None else epoch
        sq = self.seq if seq is None else seq
        return struct.pack(">4sII", self.nonce_salt, ep & 0xFFFFFFFF, sq & 0xFFFFFFFF)

    def needs_rotation(self, rotate_interval_sec: float) -> bool:
        if self.packets_in_epoch >= ROTATE_MAX_PACKETS or self.bytes_in_epoch >= ROTATE_MAX_BYTES:
            return True
        if rotate_interval_sec > 0 and (time.monotonic() - self.last_rotate_ts) >= rotate_interval_sec:
            return True
        return False

    def rotate(self, rotate_seed: bytes, expected_next_epoch: Optional[int] = None) -> int:
        """Advance masking and AEAD keys deterministically to epoch + 1."""
        next_epoch = (self.epoch + 1) & 0xFFFFFFFF
        if expected_next_epoch is not None and expected_next_epoch != next_epoch:
            raise KSPProtocolError(
                f"Epoch rotation mismatch: expected {next_epoch}, got {expected_next_epoch}"
            )
        ep_be = struct.pack(">I", next_epoch)
        self.mask_key = hkdf_expand(
            self.mask_key, b"ksp2-mask-rot" + ep_be + rotate_seed, 32
        )
        self.aead_key = hkdf_expand(
            self.aead_key, b"ksp2-aead-rot" + ep_be + rotate_seed, 32
        )
        self.cipher = ChaCha20Poly1305(self.aead_key)
        self.epoch = next_epoch
        self.seq = 0
        self.packets_in_epoch = 0
        self.bytes_in_epoch = 0
        self.last_rotate_ts = time.monotonic()
        return next_epoch


@dataclass
class SessionKeys:
    """Full bidirectional session keys established after handshake."""

    send: DirectionKeys
    recv: DirectionKeys
    framing_mode: str = FRAMING_H2_JSON
    padding_mode: str = "adaptive"
    heartbeat_sec: int = DEFAULT_HEARTBEAT_SEC
    rotate_sec: int = 120

    @property
    def max_chunk_len(self) -> int:
        return H2_MAX_CHUNK_LEN if self.framing_mode == FRAMING_H2_JSON else MAX_PAYLOAD_LEN


def derive_session_keys(
    shared_secret: bytes,
    auth_key: bytes,
    client_random: bytes,
    server_random: bytes,
    is_server: bool,
    framing_mode: str = FRAMING_H2_JSON,
    padding_mode: str = "adaptive",
    heartbeat_sec: int = DEFAULT_HEARTBEAT_SEC,
    rotate_sec: int = 120,
) -> SessionKeys:
    """Run HKDF-SHA256 schedule matching KspCrypto.java byte-for-byte."""
    if not any(shared_secret):
        raise AuthFailedError("Invalid all-zero X25519 shared secret")

    ikm = shared_secret + auth_key
    salt = client_random + server_random
    prk = hkdf_extract(salt, ikm)

    c2s_aead = hkdf_expand(prk, b"ksp2-c2s-aead", 32)
    s2c_aead = hkdf_expand(prk, b"ksp2-s2c-aead", 32)
    c2s_mask = hkdf_expand(prk, b"ksp2-c2s-mask", 32)
    s2c_mask = hkdf_expand(prk, b"ksp2-s2c-mask", 32)
    c2s_nsalt = hkdf_expand(prk, b"ksp2-c2s-nsalt", 4)
    s2c_nsalt = hkdf_expand(prk, b"ksp2-s2c-nsalt", 4)

    c2s = DirectionKeys(DIR_C2S, c2s_aead, c2s_mask, c2s_nsalt)
    s2c = DirectionKeys(DIR_S2C, s2c_aead, s2c_mask, s2c_nsalt)

    if is_server:
        return SessionKeys(
            send=s2c,
            recv=c2s,
            framing_mode=framing_mode,
            padding_mode=padding_mode,
            heartbeat_sec=heartbeat_sec,
            rotate_sec=rotate_sec,
        )
    return SessionKeys(
        send=c2s,
        recv=s2c,
        framing_mode=framing_mode,
        padding_mode=padding_mode,
        heartbeat_sec=heartbeat_sec,
        rotate_sec=rotate_sec,
    )


# ---------------------------------------------------------------------------
# Adaptive Padding & Dynamic Masking Layer
# ---------------------------------------------------------------------------

def compute_adaptive_padding(payload_len: int, mode: str = "adaptive") -> int:
    """Compute random padding length tailored to payload size and stealth profile.

    - Small interactive/control payloads get larger web-bucket randomization so DNS,
      SOCKS5 greetings, and heartbeats look like HTTPS control/API payloads.
    - Large bulk payloads (1400..15800B) get minimal variable tail jitter so
      throughput stays near wire speed while breaking fixed MTU-multiple patterns.
    """
    m = mode if mode in PADDING_PROFILES else "adaptive"
    if m == "throughput":
        if payload_len == 0:
            return random.randint(16, 64)
        if payload_len <= 256:
            return random.randint(8, 48)
        if payload_len <= 1400:
            return random.randint(4, 32)
        return random.randint(1, 16)

    if m == "web_heavy":
        if payload_len == 0:
            return random.randint(64, 320)
        if payload_len <= 256:
            target = random.randint(max(192, payload_len + 32), 512)
            return target - payload_len
        if payload_len <= 1400:
            buckets = [512, 768, 1024, 1408, 1536]
            candidates = [b for b in buckets if b >= payload_len + 16]
            target = random.choice(candidates) if candidates else payload_len + random.randint(32, 160)
            jitter = random.randint(0, 64)
            return min(1024, (target - payload_len) + jitter)
        return random.randint(16, 128)

    # Default "adaptive" balanced web mimicry
    if payload_len == 0:
        return random.randint(24, 160)
    if payload_len <= 256:
        target = random.randint(max(96, payload_len + 16), 320)
        return target - payload_len
    if payload_len <= 1400:
        return random.randint(8, 96)
    return random.randint(1, 32)


@dataclass
class DynamicHeader:
    """Decoded 20-byte KSP-v2 Dynamic Header."""

    ver_flags: int
    frame_type: int
    epoch_mod: int
    stream_id: int
    seq: int
    payload_len: int
    pad_len: int
    crc32: int

    @property
    def version(self) -> int:
        return (self.ver_flags >> 4) & 0x0F

    @property
    def flags(self) -> int:
        return self.ver_flags & 0x0F

    @classmethod
    def pack(
        cls,
        frame_type: int,
        flags: int,
        epoch: int,
        stream_id: int,
        seq: int,
        payload_len: int,
        pad_len: int,
    ) -> bytes:
        ver_flags = ((PROTO_VERSION & 0x0F) << 4) | (flags & 0x0F)
        body = struct.pack(
            DYNAMIC_HEADER_BODY_FMT,
            ver_flags,
            frame_type & 0xFF,
            epoch & 0xFFFF,
            stream_id & 0xFFFFFFFF,
            seq & 0xFFFFFFFF,
            payload_len & 0xFFFF,
            pad_len & 0xFFFF,
        )
        crc = zlib.crc32(body) & 0xFFFFFFFF
        return body + struct.pack(">I", crc)

    @classmethod
    def unpack_and_verify(cls, raw: bytes) -> "DynamicHeader":
        if len(raw) != DYNAMIC_HEADER_LEN:
            raise IntegrityError("Invalid dynamic header size")
        body = raw[:16]
        expected_crc = zlib.crc32(body) & 0xFFFFFFFF
        ver_flags, frame_type, epoch_mod, stream_id, seq, payload_len, pad_len, crc = struct.unpack(
            DYNAMIC_HEADER_FMT, raw
        )
        if crc != expected_crc:
            raise IntegrityError(f"Header CRC-32 mismatch (got {crc:#x}, expected {expected_crc:#x})")
        ver = (ver_flags >> 4) & 0x0F
        if ver != PROTO_VERSION:
            raise IntegrityError(f"Unsupported KSP version: {ver}")
        return cls(
            ver_flags=ver_flags,
            frame_type=frame_type,
            epoch_mod=epoch_mod,
            stream_id=stream_id,
            seq=seq,
            payload_len=payload_len,
            pad_len=pad_len,
            crc32=crc,
        )


def apply_mask(mask_key: bytes, clear_header: bytes, max_extra_bits: int = 0x1F) -> Tuple[bytes, bytes]:
    """Prepend random dynamic mask prefix and XOR-mask the 20-byte header."""
    mask_salt = os.urandom(8)
    extra_len = os.urandom(1)[0] & max_extra_bits  # 0..31 (tls) or 0..15 (h2_json)
    noise_bits = os.urandom(1)[0] & 0xE0
    mask_stream = hmac.new(mask_key, mask_salt, hashlib.sha256).digest()
    hdr_mask = hmac.new(mask_key, mask_salt + b"hdr", hashlib.sha256).digest()[:DYNAMIC_HEADER_LEN]

    masked_len_byte = ((extra_len & 0x1F) | noise_bits) ^ mask_stream[0]
    mask_noise = os.urandom(extra_len) if extra_len > 0 else b""
    mask_prefix = mask_salt + bytes([masked_len_byte]) + mask_noise
    masked_header = xor_bytes(clear_header, hdr_mask)
    return mask_prefix, masked_header


def strip_mask(mask_key: bytes, frame_body: bytes) -> Tuple[bytes, bytes]:
    """Strip dynamic random mask prefix and unmask the 20-byte dynamic header before decryption."""
    if len(frame_body) < 9 + DYNAMIC_HEADER_LEN + AEAD_TAG_LEN:
        raise IntegrityError("Truncated KSP-v2 frame body")

    mask_salt = frame_body[:8]
    mask_stream = hmac.new(mask_key, mask_salt, hashlib.sha256).digest()
    extra_len = (frame_body[8] ^ mask_stream[0]) & 0x1F
    mask_prefix_len = 9 + extra_len

    if len(frame_body) < mask_prefix_len + DYNAMIC_HEADER_LEN + AEAD_TAG_LEN:
        raise IntegrityError("Frame shorter than stripped mask + header + tag")

    hdr_mask = hmac.new(mask_key, mask_salt + b"hdr", hashlib.sha256).digest()[:DYNAMIC_HEADER_LEN]
    masked_header = frame_body[mask_prefix_len : mask_prefix_len + DYNAMIC_HEADER_LEN]
    clear_header = xor_bytes(masked_header, hdr_mask)
    ciphertext_and_tag = frame_body[mask_prefix_len + DYNAMIC_HEADER_LEN :]
    return clear_header, ciphertext_and_tag


def encode_packet(
    keys: DirectionKeys,
    frame_type: int,
    stream_id: int = 0,
    payload: bytes = b"",
    flags: int = 0,
    padding_mode: str = "adaptive",
) -> bytes:
    """Encrypt, pad, mask, and wrap one packet into a TLS 1.3 ApplicationData record."""
    if len(payload) > MAX_PAYLOAD_LEN:
        raise ValueError(f"Payload exceeds {MAX_PAYLOAD_LEN} bytes: {len(payload)}")

    pad_len = compute_adaptive_padding(len(payload), padding_mode)
    clear_header = DynamicHeader.pack(
        frame_type=frame_type,
        flags=flags,
        epoch=keys.epoch,
        stream_id=stream_id,
        seq=keys.seq,
        payload_len=len(payload),
        pad_len=pad_len,
    )
    mask_prefix, masked_header = apply_mask(keys.mask_key, clear_header)
    record_len = len(mask_prefix) + DYNAMIC_HEADER_LEN + len(payload) + pad_len + AEAD_TAG_LEN
    tls_hdr = bytes([TLS_REC_APPDATA]) + TLS_VER_12 + struct.pack(">H", record_len)

    plaintext = payload + (os.urandom(pad_len) if pad_len > 0 else b"")
    nonce = keys.build_nonce()
    aad = tls_hdr + clear_header
    ciphertext = keys.cipher.encrypt(nonce, plaintext, aad)

    keys.seq = (keys.seq + 1) & 0xFFFFFFFF
    keys.packets_in_epoch += 1
    keys.bytes_in_epoch += len(payload)

    return tls_hdr + mask_prefix + masked_header + ciphertext


def decode_packet(keys: DirectionKeys, tls_hdr: bytes, frame_body: bytes) -> Tuple[DynamicHeader, bytes]:
    """Strip mask, verify header CRC/sequence, and ChaCha20-Poly1305 decrypt one packet."""
    clear_header, ciphertext = strip_mask(keys.mask_key, frame_body)
    hdr = DynamicHeader.unpack_and_verify(clear_header)

    if hdr.epoch_mod != (keys.epoch & 0xFFFF):
        raise IntegrityError(f"Epoch mismatch: packet={hdr.epoch_mod}, local={keys.epoch & 0xFFFF}")
    if hdr.seq != keys.seq:
        raise IntegrityError(f"Sequence mismatch: packet={hdr.seq}, expected={keys.seq}")
    if hdr.payload_len > MAX_PAYLOAD_LEN:
        raise IntegrityError(f"Payload too large: {hdr.payload_len}")

    expected_ct_len = hdr.payload_len + hdr.pad_len + AEAD_TAG_LEN
    if len(ciphertext) != expected_ct_len:
        raise IntegrityError(
            f"Ciphertext length mismatch: got {len(ciphertext)}, expected {expected_ct_len}"
        )

    nonce = keys.build_nonce(epoch=keys.epoch, seq=hdr.seq)
    aad = tls_hdr + clear_header
    try:
        plaintext = keys.cipher.decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise IntegrityError("ChaCha20-Poly1305 authentication failed") from exc

    if len(plaintext) != hdr.payload_len + hdr.pad_len:
        raise IntegrityError("Decrypted plaintext length mismatch")

    keys.seq = (keys.seq + 1) & 0xFFFFFFFF
    keys.packets_in_epoch += 1
    keys.bytes_in_epoch += hdr.payload_len

    return hdr, plaintext[: hdr.payload_len]


# ---------------------------------------------------------------------------
# HTTP/2 JSON Low-Entropy Wrapper (400..1400B Dynamic Packet Padding)
# ---------------------------------------------------------------------------

def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.0 .. 8.0) for stealth diagnostics."""
    if not data:
        return 0.0
    n = len(data)
    counts = Counter(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _low_entropy_ascii_pad(length: int) -> bytes:
    """Generate low-entropy structured ASCII telemetry filler of exact byte length."""
    if length <= 0:
        return b""
    out = bytearray()
    while len(out) < length:
        frag = random.choice(_H2_META_FRAGMENTS)
        out.extend(frag.encode("ascii"))
    return bytes(out[:length])


def build_h2_settings_frame(ack: bool = False) -> bytes:
    """Build a 9-byte HTTP/2 SETTINGS frame (realistic client/server preface flight)."""
    if ack:
        return struct.pack(">I", 0)[1:] + bytes([H2_FRAME_SETTINGS, 0x01]) + struct.pack(">I", 0)
    settings = struct.pack(">HIHI", 0x0002, 0, 0x0003, 100)  # ENABLE_PUSH=0, MAX_CONCURRENT=100
    return struct.pack(">I", len(settings))[1:] + bytes([H2_FRAME_SETTINGS, 0x00]) + struct.pack(">I", 0) + settings


def build_h2_headers_frame(stream_id: int = 1, is_server: bool = False) -> bytes:
    """Build an authentic-looking HTTP/2 HEADERS frame (no Huffman compression, low entropy)."""
    body = (
        b"HTTP/2 200 OK;content-type=application/json;server=cloudflare;cache-control=no-store"
        if is_server
        else b"POST /api/v2/telemetry/stream HTTP/2;content-type=application/json;accept=application/json"
    )
    return (
        struct.pack(">I", len(body))[1:]
        + bytes([H2_FRAME_HEADERS, 0x04])  # END_HEADERS
        + struct.pack(">I", stream_id & 0x7FFFFFFF)
        + body
    )


def encode_h2_json_packet(
    keys: DirectionKeys,
    frame_type: int,
    stream_id: int = 0,
    payload: bytes = b"",
    flags: int = 0,
) -> bytes:
    """Wrap ChaCha20-Poly1305 encrypted payload inside an HTTP/2 DATA JSON frame
    with low-entropy Dynamic Packet Padding randomized strictly to 400..1400 bytes."""
    if len(payload) > H2_MAX_CHUNK_LEN:
        raise ValueError(f"H2-JSON payload exceeds {H2_MAX_CHUNK_LEN} bytes: {len(payload)}")

    inner_pad = random.randint(0, 12)
    clear_header = DynamicHeader.pack(
        frame_type=frame_type,
        flags=flags,
        epoch=keys.epoch,
        stream_id=stream_id,
        seq=keys.seq,
        payload_len=len(payload),
        pad_len=inner_pad,
    )
    mask_prefix, masked_header = apply_mask(keys.mask_key, clear_header, max_extra_bits=0x0F)
    inner_len = len(mask_prefix) + DYNAMIC_HEADER_LEN + len(payload) + inner_pad + AEAD_TAG_LEN
    synthetic_hdr = bytes([TLS_REC_APPDATA]) + TLS_VER_12 + struct.pack(">H", inner_len)

    plaintext = payload + (os.urandom(inner_pad) if inner_pad > 0 else b"")
    nonce = keys.build_nonce()
    ciphertext = keys.cipher.encrypt(nonce, plaintext, synthetic_hdr + clear_header)

    keys.seq = (keys.seq + 1) & 0xFFFFFFFF
    keys.packets_in_epoch += 1
    keys.bytes_in_epoch += len(payload)

    inner_frame = mask_prefix + masked_header + ciphertext
    ct_b64 = base64.b64encode(inner_frame).decode("ascii")

    h2_stream = ((stream_id & 0x3FFFFFFF) * 2 + 1) if stream_id > 0 else 1
    op_name = _H2_OPS.get(frame_type, random.choice(_H2_DATA_OPS))
    ts_ms = int(time.time() * 1000)

    prefix = f'{{"v":2,"op":"{op_name}","ts":{ts_ms},"ch":{h2_stream},"ct":"{ct_b64}","meta":"'.encode("ascii")
    suffix = b'"}'

    base_total = 9 + len(prefix) + len(suffix)
    min_target = max(H2_MIN_PACKET_LEN, base_total)
    max_target = max(min_target, H2_MAX_PACKET_LEN)
    target_len = random.randint(min_target, max_target)
    pad_needed = target_len - base_total

    json_body = prefix + _low_entropy_ascii_pad(pad_needed) + suffix
    h2_hdr = (
        struct.pack(">I", len(json_body))[1:]
        + bytes([H2_FRAME_DATA, 0x00])
        + struct.pack(">I", h2_stream & 0x7FFFFFFF)
    )
    return h2_hdr + json_body


def decode_h2_json_body(keys: DirectionKeys, json_body: bytes) -> Tuple[DynamicHeader, bytes]:
    """Strip outer JSON padding envelope, decode Base64, strip mask, and AEAD-decrypt."""
    try:
        obj = json.loads(json_body.decode("utf-8"))
        ct_b64 = obj["ct"]
        inner_frame = base64.b64decode(ct_b64, validate=True)
    except Exception as exc:
        raise IntegrityError("Malformed H2-JSON stealth payload") from exc

    synthetic_hdr = bytes([TLS_REC_APPDATA]) + TLS_VER_12 + struct.pack(">H", len(inner_frame))
    return decode_packet(keys, synthetic_hdr, inner_frame)


async def _finish_h2_frame(
    reader: asyncio.StreamReader, hdr: bytes
) -> Tuple[int, int, int, bytes]:
    length = int.from_bytes(hdr[0:3], "big")
    ftype = hdr[3]
    flags = hdr[4]
    sid = struct.unpack(">I", hdr[5:9])[0] & 0x7FFFFFFF
    if length > 65536:
        raise KSPProtocolError(f"Oversized HTTP/2 stealth frame: {length}")
    try:
        body = await reader.readexactly(length) if length > 0 else b""
    except asyncio.IncompleteReadError as exc:
        raise KSPProtocolError("Truncated HTTP/2 frame body") from exc
    return ftype, flags, sid, body


async def read_h2_frame(reader: asyncio.StreamReader) -> Optional[Tuple[int, int, int, bytes]]:
    """Read one 9-byte HTTP/2 frame header + payload. Return None on clean EOF."""
    try:
        hdr = await reader.readexactly(9)
    except asyncio.IncompleteReadError as exc:
        if len(exc.partial) == 0:
            return None
        raise KSPProtocolError("Truncated HTTP/2 frame header") from exc
    return await _finish_h2_frame(reader, hdr)


async def read_h2_frame_skip_preamble(
    reader: asyncio.StreamReader,
) -> Optional[Tuple[int, int, int, bytes]]:
    """Read first HTTP/2 frame after skipping optional TLS CCS records and H2 preface."""
    while True:
        try:
            b0 = await reader.readexactly(1)
        except asyncio.IncompleteReadError:
            return None

        first = b0[0]
        if first == TLS_REC_CCS:
            try:
                hdr_rest = await reader.readexactly(4)
                rlen = struct.unpack(">H", hdr_rest[2:4])[0]
                if rlen > 256:
                    raise KSPProtocolError(f"Oversized leading CCS record: {rlen}")
                if rlen > 0:
                    await reader.readexactly(rlen)
            except asyncio.IncompleteReadError as exc:
                raise KSPProtocolError("Truncated TLS CCS record before HTTP/2 stream") from exc
            continue

        if first == 0x50:  # 'P' of "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
            try:
                rest = await reader.readexactly(len(H2_PREFACE) - 1)
            except asyncio.IncompleteReadError as exc:
                raise KSPProtocolError("Truncated HTTP/2 client preface") from exc
            if b"P" + rest != H2_PREFACE:
                raise KSPProtocolError("Invalid HTTP/2 connection preface")
            continue

        try:
            hdr_rest = await reader.readexactly(8)
        except asyncio.IncompleteReadError as exc:
            raise KSPProtocolError("Truncated HTTP/2 frame header") from exc
        return await _finish_h2_frame(reader, b0 + hdr_rest)


def unpack_h2_frames(data: bytes) -> list[Tuple[int, int, int, bytes]]:
    """Unpack HTTP/2 frames from a discrete buffer, stripping optional leading CCS/preface."""
    pos = 0
    n = len(data)
    while pos < n:
        if data[pos] == TLS_REC_CCS and pos + 5 <= n:
            rlen = struct.unpack(">H", data[pos + 3 : pos + 5])[0]
            pos += 5 + rlen
            continue
        if data[pos:].startswith(H2_PREFACE):
            pos += len(H2_PREFACE)
            continue
        break
    frames: list[Tuple[int, int, int, bytes]] = []
    while pos + 9 <= n:
        length = int.from_bytes(data[pos : pos + 3], "big")
        ftype = data[pos + 3]
        flags = data[pos + 4]
        sid = struct.unpack(">I", data[pos + 5 : pos + 9])[0] & 0x7FFFFFFF
        pos += 9
        if length > 65536 or pos + length > n:
            raise KSPProtocolError(f"Malformed H2 frame inside buffer: len={length}")
        frames.append((ftype, flags, sid, data[pos : pos + length]))
        pos += length
    if pos != n:
        raise KSPProtocolError("Trailing partial bytes after HTTP/2 frame buffer")
    return frames


# ---------------------------------------------------------------------------
# TLS 1.3 ClientHello / ServerHello Mimicry Codec
# ---------------------------------------------------------------------------

@dataclass
class ClientHelloInfo:
    client_random: bytes
    session_id: bytes
    client_x25519_pub: bytes
    sni: str
    raw_record: bytes


@dataclass
class ClientHandshakeState:
    priv_key: x25519.X25519PrivateKey
    client_random: bytes
    session_id: bytes
    auth_key: bytes
    framing_mode: str = FRAMING_H2_JSON


def _encode_ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack(">HH", ext_type, len(body)) + body


def is_grease(val: int) -> bool:
    return val in _GREASE_SET


def compute_ja3_from_client_hello(raw_record: bytes) -> Tuple[str, str]:
    """Extract canonical JA3 string and MD5 digest from a raw TLS ClientHello record."""
    if len(raw_record) < 5 + 4 + 38 or raw_record[0] != TLS_REC_HANDSHAKE:
        raise KSPProtocolError("Invalid ClientHello for JA3 computation")
    hs = raw_record[5:]
    hs_len = int.from_bytes(hs[1:4], "big")
    body = hs[4 : 4 + hs_len]
    pos = 0
    tls_ver = struct.unpack(">H", body[pos : pos + 2])[0]
    pos += 2 + 32  # version + random
    sid_len = body[pos]
    pos += 1 + sid_len
    cs_len = struct.unpack(">H", body[pos : pos + 2])[0]
    pos += 2
    ciphers = []
    for i in range(0, cs_len, 2):
        c = struct.unpack(">H", body[pos + i : pos + i + 2])[0]
        if not is_grease(c):
            ciphers.append(str(c))
    pos += cs_len
    comp_len = body[pos]
    pos += 1 + comp_len
    ext_len = struct.unpack(">H", body[pos : pos + 2])[0]
    pos += 2
    end_ext = pos + ext_len
    exts = []
    curves = []
    ec_fmts = []
    while pos + 4 <= end_ext:
        etype, elen = struct.unpack(">HH", body[pos : pos + 4])
        pos += 4
        edata = body[pos : pos + elen]
        pos += elen
        if not is_grease(etype):
            exts.append(str(etype))
        if etype == 0x000A and len(edata) >= 2:
            glen = struct.unpack(">H", edata[:2])[0]
            for i in range(2, min(len(edata), 2 + glen), 2):
                g = struct.unpack(">H", edata[i : i + 2])[0]
                if not is_grease(g):
                    curves.append(str(g))
        elif etype == 0x000B and len(edata) >= 1:
            flen = edata[0]
            for b in edata[1 : 1 + flen]:
                ec_fmts.append(str(b))
    ja3_str = (
        f"{tls_ver},"
        f"{'-'.join(ciphers)},"
        f"{'-'.join(exts)},"
        f"{'-'.join(curves)},"
        f"{'-'.join(ec_fmts)}"
    )
    ja3_hash = hashlib.md5(ja3_str.encode("ascii")).hexdigest()
    return ja3_str, ja3_hash


def build_client_hello(
    sni: str = DEFAULT_SNI, token: str = "", framing_mode: str = FRAMING_H2_JSON
) -> Tuple[bytes, ClientHandshakeState]:
    """Build an authentic Chrome-fingerprint TLS 1.3 ClientHello (with RFC 8701 GREASE)
    carrying X25519 + PSK HMAC-SHA256 auth proof."""
    auth_key = token_to_auth_key(token)
    priv = x25519.X25519PrivateKey.generate()
    c_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    client_random = os.urandom(32)
    eff_mode = FRAMING_H2_JSON if framing_mode == FRAMING_H2_JSON else FRAMING_TLS_RECORD
    mode_byte = WIRE_MODE_H2_JSON if eff_mode == FRAMING_H2_JSON else WIRE_MODE_TLS_RECORD
    ts_56 = int(time.time()) & 0x00FFFFFFFFFFFFFF
    ts_bytes = bytes([mode_byte]) + ts_56.to_bytes(7, "big")
    ts_mask = hmac.new(auth_key, b"ksp2-ch-ts" + client_random, hashlib.sha256).digest()[:8]
    masked_ts = xor_bytes(ts_bytes, ts_mask)
    ch_mac = hmac.new(
        auth_key, b"ksp2-ch-auth" + client_random + c_pub + ts_bytes, hashlib.sha256
    ).digest()[:24]
    session_id = masked_ts + ch_mac  # 32 random-looking bytes

    # Authentic Chrome TLS 1.3 GREASE + 15 cipher suites
    g_cipher, g_ext1, g_ext2, g_group, g_ver = random.sample(GREASE_VALUES, 5)
    ciphers = struct.pack(
        ">16H",
        g_cipher,
        0x1301, 0x1302, 0x1303,
        0xC02B, 0xC02F, 0xC02C, 0xC030,
        0xCCA9, 0xCCA8,
        0xC013, 0xC014,
        0x009C, 0x009D, 0x002F, 0x0035,
    )

    exts = bytearray()
    exts.extend(_encode_ext(g_ext1, b""))          # Leading GREASE extension
    clean_sni = (sni or "").strip()
    if clean_sni:
        sni_bytes = clean_sni.encode("idna")
        sni_entry = struct.pack(">BH", 0, len(sni_bytes)) + sni_bytes
        exts.extend(_encode_ext(0x0000, struct.pack(">H", len(sni_entry)) + sni_entry))

    exts.extend(_encode_ext(0x0017, b""))          # extended_master_secret
    exts.extend(_encode_ext(0xFF01, b"\x00"))      # renegotiation_info
    exts.extend(
        _encode_ext(0x000A, struct.pack(">5H", 8, g_group, 0x001D, 0x0017, 0x0018))
    )  # supported_groups (GREASE + X25519, P-256, P-384)
    exts.extend(_encode_ext(0x000B, b"\x01\x00"))  # ec_point_formats
    exts.extend(_encode_ext(0x0023, b""))          # session_ticket
    alpn = b"\x02h2\x08http/1.1"
    exts.extend(_encode_ext(0x0010, struct.pack(">H", len(alpn)) + alpn))
    exts.extend(_encode_ext(0x0005, b"\x01\x00\x00\x00\x00"))  # status_request (OCSP)
    sig_algs = struct.pack(">H8H", 16, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601)
    exts.extend(_encode_ext(0x000D, sig_algs))     # signature_algorithms
    exts.extend(_encode_ext(0x0012, b""))          # signed_certificate_timestamp
    # key_share: GREASE (1B 0x00) + X25519 (32B)
    ks_entries = struct.pack(">HHB", g_group, 1, 0) + struct.pack(">HH", 0x001D, len(c_pub)) + c_pub
    exts.extend(_encode_ext(0x0033, struct.pack(">H", len(ks_entries)) + ks_entries))
    exts.extend(_encode_ext(0x002D, b"\x01\x01"))  # psk_key_exchange_modes
    exts.extend(_encode_ext(0x002B, struct.pack(">B3H", 6, g_ver, 0x0304, 0x0303)))  # supported_versions
    exts.extend(_encode_ext(0x001B, b"\x02\x00\x02"))          # compress_certificate (brotli)
    exts.extend(_encode_ext(0x4469, b"\x00\x03\x02h2"))        # application_settings (ALPS h2)
    exts.extend(_encode_ext(g_ext2, b"\x00"))                  # Trailing GREASE extension

    # Chrome-like ClientHello padding extension (align handshake >= 512B + small jitter)
    base_body_len = 2 + 32 + 1 + len(session_id) + 2 + len(ciphers) + 2 + 2 + len(exts)
    target_hs_len = 512 + random.randint(0, 24)
    pad_cnt = max(16, target_hs_len - (4 + base_body_len + 4))
    exts.extend(_encode_ext(0x0015, b"\x00" * pad_cnt))

    body = (
        TLS_VER_12
        + client_random
        + bytes([len(session_id)]) + session_id
        + struct.pack(">H", len(ciphers)) + ciphers
        + b"\x01\x00"
        + struct.pack(">H", len(exts)) + bytes(exts)
    )
    hs = bytes([0x01]) + len(body).to_bytes(3, "big") + body
    record = bytes([TLS_REC_HANDSHAKE]) + TLS_VER_10 + struct.pack(">H", len(hs)) + hs

    return record, ClientHandshakeState(
        priv_key=priv,
        client_random=client_random,
        session_id=session_id,
        auth_key=auth_key,
        framing_mode=eff_mode,
    )


def parse_client_hello(raw_record: bytes) -> Optional[ClientHelloInfo]:
    """Parse a raw TLS ClientHello record safely; return None if malformed."""
    try:
        if len(raw_record) < 5 + 4 + 38:
            return None
        if raw_record[0] != TLS_REC_HANDSHAKE:
            return None
        rec_len = struct.unpack(">H", raw_record[3:5])[0]
        if len(raw_record) != 5 + rec_len:
            return None
        hs = raw_record[5:]
        if hs[0] != 0x01:
            return None
        hs_len = int.from_bytes(hs[1:4], "big")
        if hs_len + 4 > len(hs):
            return None
        body = hs[4 : 4 + hs_len]
        pos = 2  # skip legacy_version
        client_random = body[pos : pos + 32]
        pos += 32
        sid_len = body[pos]
        pos += 1
        session_id = body[pos : pos + sid_len]
        pos += sid_len
        cs_len = struct.unpack(">H", body[pos : pos + 2])[0]
        pos += 2 + cs_len
        comp_len = body[pos]
        pos += 1 + comp_len
        if pos + 2 > len(body):
            return None
        ext_total_len = struct.unpack(">H", body[pos : pos + 2])[0]
        pos += 2
        end_ext = pos + ext_total_len
        if end_ext > len(body):
            return None

        c_pub = b""
        sni = ""
        while pos + 4 <= end_ext:
            etype, elen = struct.unpack(">HH", body[pos : pos + 4])
            pos += 4
            if pos + elen > end_ext:
                return None
            edata = body[pos : pos + elen]
            pos += elen

            if etype == 0x0000 and len(edata) >= 5:
                list_len = struct.unpack(">H", edata[:2])[0]
                if 2 + list_len <= len(edata) and edata[2] == 0:
                    hlen = struct.unpack(">H", edata[3:5])[0]
                    if 5 + hlen <= len(edata):
                        sni = edata[5 : 5 + hlen].decode("ascii", errors="ignore")
            elif etype == 0x0033 and len(edata) >= 6:
                ks_list_len = struct.unpack(">H", edata[:2])[0]
                kpos = 2
                kend = min(len(edata), 2 + ks_list_len)
                while kpos + 4 <= kend:
                    grp, klen = struct.unpack(">HH", edata[kpos : kpos + 4])
                    kpos += 4
                    if kpos + klen <= kend:
                        if grp == 0x001D and klen == 32:
                            c_pub = edata[kpos : kpos + 32]
                            break
                        kpos += klen
                    else:
                        break

        if len(session_id) != 32 or len(c_pub) != 32:
            return None
        return ClientHelloInfo(
            client_random=client_random,
            session_id=session_id,
            client_x25519_pub=c_pub,
            sni=sni,
            raw_record=raw_record,
        )
    except Exception:
        return None


def verify_client_hello_and_build_server_flight(
    info: ClientHelloInfo,
    token: str,
    replay_cache: Optional[ReplayCache] = None,
    padding_mode: str = "adaptive",
    heartbeat_sec: int = DEFAULT_HEARTBEAT_SEC,
    rotate_sec: int = 120,
) -> Optional[Tuple[bytes, SessionKeys]]:
    """Verify KSP-v2 ClientHello authentication and build ServerHello + CCS + HANDSHAKE_FIN.

    Returns None when the peer is an active probe / unrecognized TLS client so the
    caller can transparently forward `info.raw_record` to a genuine HTTPS decoy.
    """
    auth_key = token_to_auth_key(token)
    if len(info.session_id) != 32 or len(info.client_x25519_pub) != 32:
        return None

    masked_ts = info.session_id[:8]
    ch_mac = info.session_id[8:]
    ts_mask = hmac.new(auth_key, b"ksp2-ch-ts" + info.client_random, hashlib.sha256).digest()[:8]
    ts_bytes = xor_bytes(masked_ts, ts_mask)
    mode_byte = ts_bytes[0]
    if mode_byte not in (WIRE_MODE_TLS_RECORD, WIRE_MODE_H2_JSON):
        return None
    framing_mode = FRAMING_H2_JSON if mode_byte == WIRE_MODE_H2_JSON else FRAMING_TLS_RECORD
    ts_sec = int.from_bytes(ts_bytes[1:8], "big")

    now = int(time.time())
    if abs(now - ts_sec) > MAX_CLOCK_SKEW_SEC:
        return None

    expected_mac = hmac.new(
        auth_key,
        b"ksp2-ch-auth" + info.client_random + info.client_x25519_pub + ts_bytes,
        hashlib.sha256,
    ).digest()[:24]
    if not hmac.compare_digest(ch_mac, expected_mac):
        return None

    if replay_cache is not None:
        if not replay_cache.check_and_insert(info.client_random + masked_ts):
            return None

    try:
        peer_pub = x25519.X25519PublicKey.from_public_bytes(info.client_x25519_pub)
        s_priv = x25519.X25519PrivateKey.generate()
        s_pub = s_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        shared_secret = s_priv.exchange(peer_pub)
    except Exception:
        return None

    s_rand_prefix = os.urandom(24)
    s_mac = hmac.new(
        auth_key,
        b"ksp2-sh-auth" + info.client_random + s_rand_prefix + s_pub,
        hashlib.sha256,
    ).digest()[:8]
    server_random = s_rand_prefix + s_mac

    # Build TLS 1.3 ServerHello
    exts = bytearray()
    exts.extend(_encode_ext(0x002B, b"\x03\x04"))  # selected supported_version = TLS 1.3
    exts.extend(_encode_ext(0x0033, struct.pack(">HH", 0x001D, 32) + s_pub))  # key_share
    sh_body = (
        TLS_VER_12
        + server_random
        + bytes([len(info.session_id)]) + info.session_id
        + struct.pack(">H", 0x1303)  # TLS_CHACHA20_POLY1305_SHA256
        + b"\x00"                    # legacy_compression_method
        + struct.pack(">H", len(exts)) + bytes(exts)
    )
    sh_hs = bytes([0x02]) + len(sh_body).to_bytes(3, "big") + sh_body
    sh_rec = bytes([TLS_REC_HANDSHAKE]) + TLS_VER_12 + struct.pack(">H", len(sh_hs)) + sh_hs

    # Simulated TLS 1.3 ChangeCipherSpec record (middlebox compat)
    ccs_rec = bytes([TLS_REC_CCS]) + TLS_VER_12 + b"\x00\x01\x01"

    keys = derive_session_keys(
        shared_secret=shared_secret,
        auth_key=auth_key,
        client_random=info.client_random,
        server_random=server_random,
        is_server=True,
        framing_mode=framing_mode,
        padding_mode=padding_mode,
        heartbeat_sec=heartbeat_sec,
        rotate_sec=rotate_sec,
    )

    pad_profile_id = PADDING_PROFILES.get(padding_mode, 0)
    hs_fin_payload = (
        HANDSHAKE_MAGIC
        + struct.pack(">HHHB", 0x0001, heartbeat_sec, rotate_sec, pad_profile_id)
        + os.urandom(random.randint(32, 96))
    )
    if framing_mode == FRAMING_H2_JSON:
        h2_flight = (
            build_h2_settings_frame(ack=False)
            + build_h2_headers_frame(stream_id=1, is_server=True)
            + encode_h2_json_packet(
                keys.send,
                frame_type=FRAME_HANDSHAKE_FIN,
                stream_id=0,
                payload=hs_fin_payload,
                flags=FLAG_ACK,
            )
        )
        return sh_rec + ccs_rec + h2_flight, keys

    fin_rec = encode_packet(
        keys.send,
        frame_type=FRAME_HANDSHAKE_FIN,
        stream_id=0,
        payload=hs_fin_payload,
        flags=FLAG_ACK,
        padding_mode=padding_mode,
    )

    return sh_rec + ccs_rec + fin_rec, keys


def verify_server_hello_and_derive(
    state: ClientHandshakeState,
    sh_record: bytes,
    padding_mode: str = "adaptive",
    heartbeat_sec: int = DEFAULT_HEARTBEAT_SEC,
    rotate_sec: int = 120,
) -> SessionKeys:
    """Verify ServerHello HMAC proof and derive client-side SessionKeys."""
    if len(sh_record) < 5 + 4 + 38 or sh_record[0] != TLS_REC_HANDSHAKE:
        raise AuthFailedError("Invalid ServerHello TLS record")
    hs = sh_record[5:]
    if hs[0] != 0x02:
        raise AuthFailedError(f"Expected ServerHello (0x02), got {hs[0]:#x}")
    hs_len = int.from_bytes(hs[1:4], "big")
    body = hs[4 : 4 + hs_len]

    pos = 2  # legacy_version
    server_random = body[pos : pos + 32]
    pos += 32
    sid_len = body[pos]
    pos += 1
    echoed_sid = body[pos : pos + sid_len]
    pos += sid_len
    if echoed_sid != state.session_id:
        raise AuthFailedError("ServerHello session_id mismatch")
    pos += 3  # cipher_suite (2B) + compression (1B)

    if pos + 2 > len(body):
        raise AuthFailedError("ServerHello missing extensions")
    ext_len = struct.unpack(">H", body[pos : pos + 2])[0]
    pos += 2
    end_ext = pos + ext_len

    s_pub = b""
    while pos + 4 <= end_ext:
        etype, elen = struct.unpack(">HH", body[pos : pos + 4])
        pos += 4
        edata = body[pos : pos + elen]
        pos += elen
        if etype == 0x0033 and len(edata) >= 36:
            grp, klen = struct.unpack(">HH", edata[:4])
            if grp == 0x001D and klen == 32:
                s_pub = edata[4:36]

    if len(s_pub) != 32:
        raise AuthFailedError("ServerHello missing X25519 key_share")

    s_rand_prefix = server_random[:24]
    s_mac = server_random[24:]
    expected_mac = hmac.new(
        state.auth_key,
        b"ksp2-sh-auth" + state.client_random + s_rand_prefix + s_pub,
        hashlib.sha256,
    ).digest()[:8]
    if not hmac.compare_digest(s_mac, expected_mac):
        raise AuthFailedError("ServerHello authentication tag invalid")

    peer_pub = x25519.X25519PublicKey.from_public_bytes(s_pub)
    shared_secret = state.priv_key.exchange(peer_pub)
    return derive_session_keys(
        shared_secret=shared_secret,
        auth_key=state.auth_key,
        client_random=state.client_random,
        server_random=server_random,
        is_server=False,
        framing_mode=state.framing_mode,
        padding_mode=padding_mode,
        heartbeat_sec=heartbeat_sec,
        rotate_sec=rotate_sec,
    )


# ---------------------------------------------------------------------------
# Async TLS Record & RFC 6455 WebSocket Framing Helpers
# ---------------------------------------------------------------------------

async def read_tls_record(reader: asyncio.StreamReader) -> Optional[Tuple[bytes, bytes]]:
    """Read one 5-byte TLS record header and its body. Return None on clean EOF."""
    try:
        hdr = await reader.readexactly(5)
    except asyncio.IncompleteReadError as exc:
        if len(exc.partial) == 0:
            return None
        raise KSPProtocolError("Truncated TLS record header") from exc

    rec_len = struct.unpack(">H", hdr[3:5])[0]
    if rec_len > MAX_RECORD_LEN:
        raise KSPProtocolError(f"Oversized TLS record: {rec_len}")
    try:
        body = await reader.readexactly(rec_len)
    except asyncio.IncompleteReadError as exc:
        raise KSPProtocolError("Truncated TLS record body") from exc
    return hdr, body


def ws_accept_key(client_key: str) -> str:
    """Compute RFC 6455 Sec-WebSocket-Accept header value."""
    magic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    digest = hashlib.sha1((client_key.strip() + magic).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def ws_encode_frame(payload: bytes, mask: bool = False, opcode: int = 0x82) -> bytes:
    """Encode one RFC 6455 WebSocket binary/control frame."""
    header = bytearray([opcode])
    mask_bit = 0x80 if mask else 0x00
    n = len(payload)
    if n < 126:
        header.append(mask_bit | n)
    elif n <= 0xFFFF:
        header.append(mask_bit | 126)
        header.extend(struct.pack(">H", n))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack(">Q", n))
    if mask:
        mkey = os.urandom(4)
        header.extend(mkey)
        masked = bytes(payload[i] ^ mkey[i & 3] for i in range(n))
        return bytes(header) + masked
    return bytes(header) + payload


async def ws_read_message(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    server_side: bool = True,
) -> Optional[bytes]:
    """Read one complete RFC 6455 WebSocket message (handling Ping/Pong/Close)."""
    chunks = bytearray()
    while True:
        try:
            b0b1 = await reader.readexactly(2)
        except asyncio.IncompleteReadError as exc:
            if len(exc.partial) == 0 and not chunks:
                return None
            raise KSPProtocolError("Unexpected WebSocket EOF") from exc
        b0, b1 = b0b1[0], b0b1[1]
        fin = (b0 & 0x80) != 0
        opcode = b0 & 0x0F
        masked = (b1 & 0x80) != 0
        length = b1 & 0x7F
        if length == 126:
            length = struct.unpack(">H", await reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack(">Q", await reader.readexactly(8))[0]
        if length > 8 * 1024 * 1024:
            raise KSPProtocolError(f"WebSocket payload too large: {length}")
        mkey = await reader.readexactly(4) if masked else b""
        data = bytearray(await reader.readexactly(length)) if length > 0 else bytearray()
        if masked:
            for i in range(length):
                data[i] ^= mkey[i & 3]

        if opcode == 0x08:  # Close
            return None
        if opcode == 0x09:  # Ping -> reply Pong
            writer.write(ws_encode_frame(bytes(data), mask=not server_side, opcode=0x8A))
            await writer.drain()
            continue
        if opcode == 0x0A:  # Pong
            continue
        chunks.extend(data)
        if fin:
            return bytes(chunks)
