#!/usr/bin/env python3
"""Phantom-Tunnel (KSP-v2) Production Client Entrypoint (`client.py`).

Thin entrypoint delegating to `stealth_client.py` (Chrome TLS 1.3 JA3 mimicry,
1-byte ClientHello TCP Packet Splitting, `trueapp-insufficient.true.th` SNI
spoofing, Fake HTTP/2 JSON 400..1400B low-entropy stream, ChaCha20-Poly1305
AEAD, rotating 8-byte salt masking, jittered 10s +/- 3s heartbeats, and local
multiplexed SOCKS5 proxy).

Usage:
    SECRET_KEY="your-secret" python3 client.py --server YOUR_VPS_IP --port 443
    python3 client.py --server YOUR_VPS_IP --token your-secret --sni trueapp-insufficient.true.th
"""

from __future__ import annotations

import asyncio
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from stealth_client import ClientSettings, StealthAsyncClient, async_main, parse_args

__all__ = ["ClientSettings", "StealthAsyncClient", "parse_args", "async_main"]


if __name__ == "__main__":
    try:
        asyncio.run(async_main())
    except KeyboardInterrupt:
        pass
