"""Module entrypoint for `python -m evidence_gate`."""

from __future__ import annotations

import sys

from evidence_gate.core import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
