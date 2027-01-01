"""integrityd — Unified Persistent Local Integrity Memory Daemon (v5 Phase 1).

Replaces 5 diverging vendor broker forks + multi-file JSON/lock IPC with:
- Single SQLite WAL state store (`store.py`)
- Persistent DPAPI/0600 key-epoch custody (`crypto_custody.py`)
- Unified declarative multi-vendor tool-risk & P0 custody policy (`policy.py`)
- Pluggable upstream adapter (`upstream.py`: legacy TurnBroker stdio & Phase 2 mux)
- Authenticated local IPC (`ipc.py`: Windows Named Pipe / Unix / authenticated TCP)
- Persistent daemon (`daemon.py`) with server-side turn binding & read-only auto-close
"""

from __future__ import annotations

__version__ = "5.0.0-p1"
PROTOCOL_VERSION = "integrityd/v5-p1"
