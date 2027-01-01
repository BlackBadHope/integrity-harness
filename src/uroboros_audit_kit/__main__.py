"""Module entrypoint for `python -m uroboros_audit_kit`."""

from __future__ import annotations

import sys

from uroboros_audit_kit.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
