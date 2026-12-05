#!/usr/bin/env python3
"""Phantom-Tunnel (KSP-v2) Production Server Entrypoint (`server.py`).

Thin entrypoint delegating to `stealth_server.py` (asyncio port-443 listener,
Chrome TLS 1.3 handshake verification, H2-JSON 400..1400B low-entropy framing,
ChaCha20-Poly1305 AEAD, 8-byte rotating salt masking, jittered 10s +/- 3s
heartbeats, multiplexing, SECRET_KEY authentication, and active-probe decoy).

Usage:
    SECRET_KEY="your-secret" python3 server.py --port 443
    python3 server.py --config /opt/kk-stealth-v2/server.properties
"""

from __future__ import annotations

import asyncio
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from stealth_server import ServerSettings, StealthAsyncServer, async_main, parse_args

__all__ = ["ServerSettings", "StealthAsyncServer", "parse_args", "async_main"]


if __name__ == "__main__":
    try:
        asyncio.run(async_main())
    except KeyboardInterrupt:
        pass
