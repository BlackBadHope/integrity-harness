"""Cold-Shell CLI entrypoint for live-evidence-verifier (spec v4.3 §4)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time

# Ensure Cold-Shell invocation works from C:\Windows\System32 with empty PYTHONPATH
_SELF_DIR = str(Path(__file__).resolve().parent)
if _SELF_DIR not in sys.path:
    sys.path.insert(0, _SELF_DIR)

from constants import (  # noqa: E402
    DEFAULT_DB_DIR,
    DEFAULT_FIXTURES_DIR,
    DEFAULT_RUNS_ROOT,
    EGRESS_PROFILES,
)
from runner import execute_verify  # noqa: E402
from safe_http import SafeHttpClient  # noqa: E402
import urllib.parse

from cn_notes import update_cn_notes_live  # noqa: E402
from constants import CONFIG_DIR  # noqa: E402
from egress import check_egress_allowed, load_policy_config  # noqa: E402
from ingest_hmac import IngestHmacError, verify_and_consume_ingest  # noqa: E402
from storage import open_state_db, purge_run  # noqa: E402
from strict_json import StrictJsonError, loads_strict  # noqa: E402
from win_paths import PathSecurityError, ensure_owner_acl_dir, file_lock, open_verified_read_bytes, validate_slug, verify_confined_path  # noqa: E402


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="verify_cli.py", description="live-evidence-verifier Stage 1 CLI (spec v4.3)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    pv = sub.add_parser("verify")
    grp = pv.add_mutually_exclusive_group(required=True)
    grp.add_argument("--url", default=None)
    grp.add_argument("--image", default=None)
    grp.add_argument("--text", default=None)
    grp.add_argument("--handle", default=None)
    pv.add_argument("--topic-slug", required=True)
    pv.add_argument("--query-terms", required=True)
    pv.add_argument("--mode", choices=("fast", "full", "replay"), required=True)
    pv.add_argument("--enable-adapter", action="append", default=[])
    pv.add_argument("--locale-pack", default=None)
    pv.add_argument("--db-dir", default=str(DEFAULT_DB_DIR))
    pv.add_argument("--x-max-posts", type=int, default=60)
    pv.add_argument("--x-max-profiles", type=int, default=20)
    pv.add_argument(
        "--egress-profile",
        choices=sorted(EGRESS_PROFILES),
        default="disabled_for_sensitive_regions",
    )
    pv.add_argument("--go-receipt", action="append", default=[])
    pv.add_argument("--run-id", default=None)
    pv.add_argument("--now-utc", default=None)
    pv.add_argument("--replay", default=None)
    pv.add_argument("--out", required=True)

    pi = sub.add_parser("ingest")
    pi.add_argument("--run-id", required=True)
    pi.add_argument("--plan", required=True)
    pi.add_argument("--input", required=True)
    pi.add_argument("--hmac-sidecar", required=True)
    pi.add_argument("--go-receipt", action="append", default=[])
    pi.add_argument("--egress-profile", choices=sorted(EGRESS_PROFILES), default="disabled_for_sensitive_regions")
    pi.add_argument("--db-dir", default=str(DEFAULT_DB_DIR))
    pi.add_argument("--out", required=True)

    pp = sub.add_parser("purge-run")
    pp.add_argument("--run-id", required=True)
    pp.add_argument("--db-dir", default=str(DEFAULT_DB_DIR))
    pp.add_argument("--out", required=True)

    pu = sub.add_parser("update-cn-notes")
    pu.add_argument("--db-dir", default=str(DEFAULT_DB_DIR))

    return ap


def _confine_out_and_db(out_raw: str, db_raw: str) -> tuple[Path, Path]:
    # Ensure canonical roots safely; reject existing non-directory files before applying ACLs!
    ensure_owner_acl_dir(DEFAULT_RUNS_ROOT)
    ensure_owner_acl_dir(DEFAULT_DB_DIR)
    runs_root = verify_confined_path(out_raw, (DEFAULT_RUNS_ROOT,), allow_missing_leaf=True, expect_dir=True)
    db_dir = verify_confined_path(db_raw, (DEFAULT_DB_DIR,), allow_missing_leaf=True, expect_dir=True)
    runs_root = ensure_owner_acl_dir(runs_root)
    db_dir = ensure_owner_acl_dir(db_dir)
    runs_root = verify_confined_path(runs_root, (DEFAULT_RUNS_ROOT,), allow_missing_leaf=False, expect_dir=True)
    db_dir = verify_confined_path(db_dir, (DEFAULT_DB_DIR,), allow_missing_leaf=False, expect_dir=True)
    return runs_root, db_dir


def main(argv: list[str] | None = None) -> int:
    ap = _build_parser()
    args = ap.parse_args(argv)

    try:
        if args.cmd == "verify":
            validate_slug(args.topic_slug, "topic_slug")
            if int(args.x_max_posts) < 0 or int(args.x_max_profiles) < 0:
                print(json.dumps({"error": "negative_x_limits_forbidden"}, ensure_ascii=True))
                return 2
            if args.run_id is not None:
                validate_slug(args.run_id, "run_id")
            runs_root, db_dir = _confine_out_and_db(args.out, args.db_dir)
            adapters: list[str] = []
            for raw in args.enable_adapter:
                adapters.extend([p.strip() for p in raw.split(",") if p.strip()])
            rc, summary = execute_verify(
                url=args.url,
                image=args.image,
                text=args.text,
                handle=args.handle,
                topic_slug=args.topic_slug,
                query_terms=args.query_terms,
                mode=args.mode,
                enable_adapters=adapters,
                locale_pack_path=Path(args.locale_pack) if args.locale_pack else None,
                db_dir=db_dir,
                runs_root=runs_root,
                x_max_posts=int(args.x_max_posts),
                x_max_profiles=int(args.x_max_profiles),
                egress_profile=args.egress_profile,
                go_receipts=[Path(p) for p in args.go_receipt],
                now_utc_raw=args.now_utc,
                replay_dir=Path(args.replay) if args.replay else None,
                run_id_override=args.run_id,
            )
            print(json.dumps(summary, ensure_ascii=True))
            return rc

        if args.cmd == "ingest":
            validate_slug(args.run_id, "run_id")
            runs_root, _db_dir = _confine_out_and_db(args.out, args.db_dir)
            run_dir = verify_confined_path(runs_root / args.run_id, (runs_root,), allow_missing_leaf=False, expect_dir=True)
            if args.egress_profile == "public_direct" or args.go_receipt:
                print(json.dumps({"error": "ingest_go_receipt_flow_requires_stage2_issuer"}, ensure_ascii=True))
                return 3
            key_path_raw = os.environ.get("LEV_HMAC_KEY_FILE")
            if not key_path_raw:
                print(json.dumps({"error": "hmac_key_env_unconfigured", "status": "OPTIONAL_UNCONFIGURED"}, ensure_ascii=True))
                return 3
            try:
                hmac_key = open_verified_read_bytes(Path(key_path_raw), allowed_roots=None, max_bytes=4096)
                if not hmac_key:
                    raise IngestHmacError("empty_hmac_key")
                plan_raw = open_verified_read_bytes(Path(args.plan), allowed_roots=(run_dir,), max_bytes=5 * 1024 * 1024)
                res_raw = open_verified_read_bytes(Path(args.input), allowed_roots=(run_dir,), max_bytes=5 * 1024 * 1024)
                sig_raw = open_verified_read_bytes(Path(args.hmac_sidecar), allowed_roots=(run_dir,), max_bytes=5 * 1024 * 1024)
                plan_obj = loads_strict(plan_raw)
                res_obj = loads_strict(res_raw)
                sig_obj = loads_strict(sig_raw)
                policy = load_policy_config(CONFIG_DIR)
                if not isinstance(sig_obj, dict):
                    raise IngestHmacError("sidecar_not_object")
                sig_payload = sig_obj.get("payload")
                if not isinstance(sig_payload, dict):
                    raise IngestHmacError("sidecar_payload_not_object")
                raw_final_url = sig_payload.get("final_url")
                raw_redirects = sig_payload.get("redirect_chain_domains")
                if not isinstance(raw_final_url, str) or not isinstance(raw_redirects, list) or not all(isinstance(d, str) for d in raw_redirects):
                    raise IngestHmacError("sidecar_host_fields_invalid")
                final_host = urllib.parse.urlsplit(raw_final_url).hostname or ""
                is_topic_query = isinstance(plan_obj, dict) and str(plan_obj.get("tool_name", "")).lower().startswith("gdelt")
                is_sensitive_pack = is_topic_query
                for chk_host in [final_host] + list(raw_redirects):
                    ok, reason = check_egress_allowed(
                        egress_profile=args.egress_profile,
                        host=chk_host,
                        policy=policy,
                        is_topic_query=is_topic_query,
                        is_sensitive_region_pack=is_sensitive_pack,
                    )
                    if not ok:
                        raise IngestHmacError(f"egress_denied:{reason}")
                if not isinstance(res_obj, dict):
                    raise IngestHmacError("res_json_not_object")
                st_conn, st_lock = open_state_db()
                try:
                    with file_lock(st_lock, exclusive=True):
                        verified = verify_and_consume_ingest(
                            state_conn=st_conn,
                            hmac_key=hmac_key,
                            expected_run_id=args.run_id,
                            expected_egress_profile=args.egress_profile,
                            plan_obj=plan_obj,
                            result_raw_bytes=res_raw,
                            sidecar_obj=sig_obj,
                        )
                finally:
                    st_conn.close()
                print(json.dumps({"status": "CONSUMED", "run_id": args.run_id, "relayed_via_ingest": True, "plan_nonce": verified["plan_nonce"]}, ensure_ascii=True))
                return 0
            except (IngestHmacError, StrictJsonError, OSError) as exc:
                print(json.dumps({"error": f"ingest_rejected:{exc}"}, ensure_ascii=True))
                return 3

        if args.cmd == "purge-run":
            validate_slug(args.run_id, "run_id")
            if args.run_id is not None:
                validate_slug(args.run_id, "run_id")
            runs_root, db_dir = _confine_out_and_db(args.out, args.db_dir)
            res = purge_run(run_id=args.run_id, db_dir=db_dir, runs_root=runs_root)
            print(json.dumps(res, ensure_ascii=True))
            return 0

        if args.cmd == "update-cn-notes":
            ensure_owner_acl_dir(DEFAULT_DB_DIR)
            db_dir = verify_confined_path(args.db_dir, (DEFAULT_DB_DIR,), allow_missing_leaf=True, expect_dir=True)
            db_dir = ensure_owner_acl_dir(db_dir)
            db_dir = verify_confined_path(db_dir, (DEFAULT_DB_DIR,), allow_missing_leaf=False, expect_dir=True)
            client = SafeHttpClient()
            res = update_cn_notes_live(db_dir=db_dir, client=client)
            print(json.dumps(res, ensure_ascii=True))
            return 0 if res.get("status") == "OK" else 1

    except PathSecurityError as exc:
        print(json.dumps({"error": f"path_security:{exc}"}, ensure_ascii=True))
        return 2
    except Exception as exc:
        print(json.dumps({"error": f"{type(exc).__name__}:{exc}"}, ensure_ascii=True))
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
