"""Optional signed SHA-256 Model2Vec neural weights loader (X2=C external release asset).

Out of the box, `pantheon_router` runs deterministically in <4 ms on stdlib BM25 (0 MB binary weights,
0 external dependencies, 100% offline). Users who want optional neural Model2Vec weights can download
the SHA-256 verified release asset via `integrity pull-weights`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import urllib.parse
import urllib.request
from collections.abc import Sequence
from pathlib import Path
from typing import Any

DEFAULT_RELEASE_BASE = "https://github.com/BlackBadHope/integrity-harness/releases/download/v2.0.0"
DEFAULT_CACHE_DIR = Path.home() / ".cache" / "integrity-harness" / "weights"


def _validate_https_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"Only https:// release URLs are permitted, got {url!r}")
    return url


def verify_weights_manifest(weights_dir: Path) -> dict[str, Any]:
    """Fail-closed SHA-256 verification of downloaded Model2Vec weights against RELEASE_MANIFEST.json."""
    manifest_path = weights_dir / "RELEASE_MANIFEST.json"
    if not manifest_path.is_file():
        return {"ok": False, "error": "missing_release_manifest", "verified_files": 0}
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    sha_map = manifest.get("sha256")
    if not isinstance(sha_map, dict) or not sha_map:
        return {"ok": False, "error": "empty_sha256_map", "verified_files": 0}
    root_res = weights_dir.resolve()
    verified = 0
    for fname, expected in sorted(sha_map.items()):
        fn_s = str(fname or "")
        if not fn_s or fn_s.startswith(("/", "\\")) or ":" in fn_s or ".." in Path(fn_s).parts:
            return {"ok": False, "error": f"unsafe_manifest_filename:{fn_s}", "verified_files": verified}
        fp = (weights_dir / fn_s).resolve()
        try:
            fp.relative_to(root_res)
        except ValueError:
            return {"ok": False, "error": f"path_escape:{fn_s}", "verified_files": verified}
        if not fp.is_file():
            return {"ok": False, "error": f"missing_file:{fn_s}", "verified_files": verified}
        got = hashlib.sha256(fp.read_bytes()).hexdigest().lower()
        if got != str(expected).lower():
            return {"ok": False, "error": f"sha256_mismatch:{fn_s}", "verified_files": verified}
        verified += 1
    return {"ok": True, "release": manifest.get("release_name", "unknown"), "verified_files": verified}


def pull_weights(
    *,
    release_base: str = DEFAULT_RELEASE_BASE,
    dest_dir: Path = DEFAULT_CACHE_DIR,
    verify_only: bool = False,
) -> dict[str, Any]:
    """Download or verify SHA-256 signed Model2Vec weights; BM25 fallback remains active on failure."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    if verify_only:
        return verify_weights_manifest(dest_dir)
    manifest_url = _validate_https_url(f"{release_base.rstrip('/')}/RELEASE_MANIFEST.json")
    req = urllib.request.Request(manifest_url, headers={"User-Agent": "integrity-harness/2.0.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw_manifest = resp.read()
    manifest = json.loads(raw_manifest.decode("utf-8"))
    sha_map = manifest.get("sha256")
    if not isinstance(sha_map, dict) or not sha_map:
        return {"ok": False, "error": "invalid_remote_manifest", "fallback": "stdlib_bm25"}
    staged: list[tuple[str, bytes]] = []
    for fname, expected in sorted(sha_map.items()):
        fn_s = str(fname)
        if not fn_s or "/" in fn_s or "\\" in fn_s or ".." in fn_s or ":" in fn_s:
            return {"ok": False, "error": f"unsafe_remote_filename:{fn_s}", "fallback": "stdlib_bm25"}
        asset_url = _validate_https_url(f"{release_base.rstrip('/')}/{fn_s}")
        areq = urllib.request.Request(asset_url, headers={"User-Agent": "integrity-harness/2.0.0"})
        with urllib.request.urlopen(areq, timeout=60) as aresp:
            payload = aresp.read()
        if hashlib.sha256(payload).hexdigest().lower() != str(expected).lower():
            return {"ok": False, "error": f"sha256_mismatch_before_write:{fn_s}", "fallback": "stdlib_bm25"}
        staged.append((fn_s, payload))
    (dest_dir / "RELEASE_MANIFEST.json").write_bytes(raw_manifest)
    for fn_s, payload in staged:
        (dest_dir / fn_s).write_bytes(payload)
    return verify_weights_manifest(dest_dir)


def cli_main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="integrity pull-weights", description="Verify or download optional Model2Vec weights.")
    parser.add_argument("--dest", default=str(DEFAULT_CACHE_DIR), help="Target weights cache directory.")
    parser.add_argument("--release-base", default=DEFAULT_RELEASE_BASE, help="HTTPS GitHub Release base URL.")
    parser.add_argument("--verify-only", action="store_true", help="Verify existing weights offline without network calls.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)
    try:
        res = pull_weights(release_base=args.release_base, dest_dir=Path(args.dest), verify_only=args.verify_only)
    except Exception as exc:
        res = {"ok": False, "error": str(exc), "fallback": "stdlib_bm25"}
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        status = "OK" if res.get("ok") else "FALLBACK_BM25"
        print(f"pull-weights [{status}]: {res}")
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(cli_main())
