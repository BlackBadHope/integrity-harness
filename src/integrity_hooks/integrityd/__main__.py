"""CLI entrypoint for integrityd (`python -m integrityd serve|start-detached|status|gc|rotate-key`)."""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .crypto_custody import KeyCustody
from .daemon import IntegrityDaemon
from .ipc import DaemonUnavailableError, EndpointMacError, IntegritydClient
from .store import StateStore
from .upstream import InMemoryMockUpstream, LegacyTurnBrokerAdapter, discover_legacy_broker_command


def default_state_dir() -> Path:
    env = os.environ.get("INTEGRITYD_STATE_DIR")
    if env:
        return Path(env)
    return Path.home() / ".integrityd"


def _add_serve_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--transport", choices=("auto", "pipe", "tcp", "unix"), default="auto")
    parser.add_argument("--address", default=None)
    parser.add_argument("--upstream", choices=("legacy", "mock"), default="legacy")
    parser.add_argument("--broker-cmd", nargs="*", default=None)
    parser.add_argument("--upstream-config", type=Path, default=None)


def _build_detached_creationflags() -> int:
    if sys.platform != "win32":
        return 0
    detached = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
    new_group = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
    no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    return detached | new_group | no_window


def start_detached_daemon(
    state_dir: Path,
    *,
    transport: str = "auto",
    address: str | None = None,
    upstream: str = "legacy",
    broker_cmd: list[str] | None = None,
    upstream_config: Path | None = None,
    log_file: Path | None = None,
    wait_s: float = 5.0,
) -> dict[str, Any]:
    """Spawn a detached background `integrityd serve` surviving parent shell exit."""
    state_dir.mkdir(parents=True, exist_ok=True)

    # Validate legacy upstream configuration BEFORE spawning detached child
    if upstream == "legacy":
        resolved_cmd = list(broker_cmd) if broker_cmd else discover_legacy_broker_command(config_path=upstream_config)
        if not resolved_cmd:
            raise RuntimeError(
                "legacy-broker-unconfigured: pass --broker-cmd, --upstream-config, or configure upstream.toml"
            )

    log_path = Path(log_file) if log_file is not None else (state_dir / "integrityd.log")
    log_path.parent.mkdir(parents=True, exist_ok=True)

    # Remove stale endpoint descriptor before launching so readiness wait observes the new daemon
    ep_path = state_dir / "daemon-endpoint.json"
    if ep_path.exists():
        try:
            existing = IntegritydClient.from_state_dir(state_dir, timeout_s=1.0).call("health/status", {})
            return {
                "started": False,
                "already_running": True,
                "detached": True,
                "pid": existing.get("pid"),
                "transport": existing.get("transport"),
                "address": existing.get("address"),
                "log_file": str(log_path),
            }
        except EndpointMacError:
            # Safe rolling upgrade: never unlink daemon-endpoint.json on MAC mismatch /
            # unsigned pre-upgrade descriptor because an existing daemon may still own the pipe.
            raise
        except Exception:
            ep_path.unlink(missing_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "integrityd",
        "--state-dir",
        str(state_dir),
        "serve",
        "--transport",
        transport,
        "--upstream",
        upstream,
    ]
    if address:
        cmd.extend(["--address", address])
    if upstream_config is not None:
        cmd.extend(["--upstream-config", str(upstream_config)])
    if broker_cmd:
        cmd.append("--broker-cmd")
        cmd.extend(broker_cmd)

    child_env = dict(os.environ)
    pkg_parent = str(Path(__file__).resolve().parents[1])
    existing_pp = child_env.get("PYTHONPATH", "")
    if pkg_parent not in existing_pp.split(os.pathsep):
        child_env["PYTHONPATH"] = f"{pkg_parent}{os.pathsep}{existing_pp}" if existing_pp else pkg_parent

    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "close_fds": True,
        "env": child_env,
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = _build_detached_creationflags()
    else:
        popen_kwargs["start_new_session"] = True

    with open(log_path, "ab") as log_fp:
        popen_kwargs["stdout"] = log_fp
        popen_kwargs["stderr"] = log_fp
        proc = subprocess.Popen(cmd, **popen_kwargs)

    # Poll for daemon readiness so caller gets verified startup
    deadline = time.monotonic() + max(0.5, float(wait_s))
    last_err: str = "timed out waiting for daemon readiness"
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            raise RuntimeError(f"Detached integrityd exited prematurely (code={rc}); see {log_path}")
        try:
            health = IntegritydClient.from_state_dir(state_dir, timeout_s=1.0).call("health/status", {})
            return {
                "started": True,
                "detached": True,
                "pid": int(health.get("pid") or proc.pid),
                "transport": health.get("transport"),
                "address": health.get("address"),
                "upstream_mode": health.get("upstream_mode"),
                "log_file": str(log_path),
            }
        except (DaemonUnavailableError, OSError, ValueError) as exc:
            last_err = str(exc)
            time.sleep(0.05)

    raise RuntimeError(f"Detached integrityd (pid={proc.pid}) not ready within {wait_s}s: {last_err}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="integrityd", description="Unified Integrity Memory Local Daemon (v5)")
    parser.add_argument("--state-dir", type=Path, default=default_state_dir())
    sub = parser.add_subparsers(dest="cmd", required=True)

    serve_p = sub.add_parser("serve", help="Run persistent integrityd IPC server")
    _add_serve_arguments(serve_p)

    det_p = sub.add_parser("start-detached", help="Start integrityd detached in the background")
    _add_serve_arguments(det_p)
    det_p.add_argument("--log-file", type=Path, default=None)
    det_p.add_argument("--wait-s", type=float, default=5.0)

    sub.add_parser("status", help="Query running integrityd health/status")
    sub.add_parser("gc", help="Run immediate TTL garbage collection on integrityd.sqlite3")
    sub.add_parser("rotate-key", help="Rotate persistent daemon HMAC key epoch")

    args = parser.parse_args(argv)
    state_dir: Path = args.state_dir

    if args.cmd == "status":
        client = IntegritydClient.from_state_dir(state_dir)
        res = client.call("health/status", {})
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "gc":
        store = StateStore(state_dir / "integrityd.sqlite3")
        try:
            counts = store.gc_expired()
            print(json.dumps({"gc_reaped": counts}, indent=2, sort_keys=True))
        finally:
            store.close()
        return 0

    if args.cmd == "rotate-key":
        custody = KeyCustody(state_dir)
        new_ep = custody.rotate_epoch()
        print(json.dumps({"rotated_to_epoch": new_ep, "custody": custody.summary()}, indent=2, sort_keys=True))
        return 0

    if args.cmd == "start-detached":
        try:
            info = start_detached_daemon(
                state_dir,
                transport=args.transport,
                address=args.address,
                upstream=args.upstream,
                broker_cmd=args.broker_cmd,
                upstream_config=args.upstream_config,
                log_file=args.log_file,
                wait_s=args.wait_s,
            )
            print(json.dumps(info, ensure_ascii=False, separators=(",", ":")), flush=True)
            return 0
        except Exception as exc:
            print(
                json.dumps({"started": False, "error": str(exc)}, ensure_ascii=False, separators=(",", ":")),
                file=sys.stderr,
                flush=True,
            )
            return 2

    if args.cmd == "serve":
        if args.upstream == "mock":
            upstream: Any = InMemoryMockUpstream()
        else:
            upstream = LegacyTurnBrokerAdapter(
                command=args.broker_cmd or None,
                upstream_config=args.upstream_config,
                auto_discover=True,
            )
            if not upstream.command:
                print(
                    json.dumps(
                        {
                            "started": False,
                            "error_code": "legacy-broker-unconfigured",
                            "error": "No --broker-cmd or upstream.toml found for legacy upstream",
                        },
                        ensure_ascii=False,
                        separators=(",", ":"),
                    ),
                    file=sys.stderr,
                    flush=True,
                )
                return 2

        daemon = IntegrityDaemon(
            state_dir,
            upstream=upstream,
            transport=args.transport,
            address=args.address,
        )
        addr = daemon.start()
        print(
            json.dumps(
                {
                    "started": True,
                    "transport": daemon.transport,
                    "address": addr,
                    "upstream_mode": daemon.upstream.mode,
                    "broker_configured": bool(getattr(upstream, "command", True)),
                }
            ),
            flush=True,
        )

        stop_flag = False

        def _handle_sig(_signum: int, _frame: object) -> None:
            nonlocal stop_flag
            stop_flag = True

        signal.signal(signal.SIGINT, _handle_sig)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _handle_sig)
        try:
            while not stop_flag:
                time.sleep(0.25)
        finally:
            daemon.stop()
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
