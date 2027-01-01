"""Module entrypoint for `python -m agent_token_forensics`."""

from __future__ import annotations

import sys

from agent_token_forensics.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
