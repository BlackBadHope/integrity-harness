"""Module entrypoint for `python -m swarm_consensus_kit`."""

from __future__ import annotations

import sys

from swarm_consensus_kit.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
