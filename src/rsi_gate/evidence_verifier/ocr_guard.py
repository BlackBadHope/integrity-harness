"""Hardened --image validation and optional Pillow/Tesseract OCR pipeline (spec v4.3 §3.0)."""

from __future__ import annotations

import importlib.util
import io
import os
from pathlib import Path
import queue
import shutil
import subprocess
import tempfile
import threading
import time
import warnings

from constants import IMAGE_MAX_BYTES, IMAGE_MAX_PIXELS
from sanitize import sanitize_and_frame_untrusted
from win_paths import ensure_owner_acl_dir, get_known_local_appdata, open_verified_read_bytes

_PIL_LOCK = threading.Lock()
_MAX_OCR_DIM = 16384
_MAX_OCR_STDOUT_BYTES = 2 * 1024 * 1024
_MAX_TEXT_CHUNK = 1 * 1024 * 1024


def _resolve_tesseract() -> str | None:
    """Resolve tesseract once excluding CWD from PATH search."""
    sys_path = os.environ.get("PATH", "")
    safe_dirs = os.pathsep.join(d for d in sys_path.split(os.pathsep) if d and d not in (".", os.getcwd()))
    return shutil.which("tesseract", path=safe_dirs)


def detect_image_magic(raw: bytes) -> str:
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if raw.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "WEBP"
    raise ValueError("unsupported_image_format")


def ocr_available() -> bool:
    return bool(importlib.util.find_spec("PIL")) and bool(_resolve_tesseract())


def _secure_wipe_file(path: Path) -> None:
    if not path.exists():
        return
    try:
        size = path.stat().st_size
        with open(path, "r+b") as fh:
            remaining = size
            zeros = b"\x00" * 65536
            while remaining > 0:
                chunk = zeros if remaining >= len(zeros) else (b"\x00" * remaining)
                fh.write(chunk)
                remaining -= len(chunk)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError:
        pass
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def extract_ocr_from_image(
    image_path: Path,
    *,
    timeout_s: float = 15.0,
    allowed_roots: tuple[Path, ...] | None = None,
) -> dict[str, object]:
    """Validate handle/bounds/magic, strip metadata via Pillow, run tesseract with ACL tmp wipe."""
    raw = open_verified_read_bytes(image_path, allowed_roots=allowed_roots, max_bytes=IMAGE_MAX_BYTES)
    fmt = detect_image_magic(raw)
    tess = _resolve_tesseract()
    if not (importlib.util.find_spec("PIL") and tess):
        return {
            "status": "OPTIONAL_UNCONFIGURED",
            "coverage_status": "UNVERIFIED_OCR",
            "format": fmt,
            "reason": "pillow_or_tesseract_not_installed",
            "framed_text": None,
            "delimiter_sha256": None,
            "injection_flags": "[]",
        }

    from PIL import Image, PngImagePlugin  # type: ignore[import-not-found]

    with _PIL_LOCK:
        old_max_px = Image.MAX_IMAGE_PIXELS
        old_max_txt = getattr(PngImagePlugin, "MAX_TEXT_CHUNK", _MAX_TEXT_CHUNK)
        old_max_mem = getattr(PngImagePlugin, "MAX_TEXT_MEMORY", _MAX_TEXT_CHUNK)
        Image.MAX_IMAGE_PIXELS = IMAGE_MAX_PIXELS
        PngImagePlugin.MAX_TEXT_CHUNK = _MAX_TEXT_CHUNK
        PngImagePlugin.MAX_TEXT_MEMORY = _MAX_TEXT_CHUNK
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", Image.DecompressionBombWarning)
                with Image.open(io.BytesIO(raw), formats=("PNG", "JPEG", "WEBP")) as img:
                    if img.format != fmt:
                        raise ValueError("image_polyglot_format_mismatch")
                    if getattr(img, "is_animated", False) or int(getattr(img, "n_frames", 1)) != 1:
                        raise ValueError("animated_image_forbidden")
                    w, h = img.size
                    if w <= 0 or h <= 0 or w > _MAX_OCR_DIM or h > _MAX_OCR_DIM or (w * h) > IMAGE_MAX_PIXELS:
                        raise ValueError("image_pixel_limit_exceeded")
                    rgb = img.convert("RGB")
                    clean_img = Image.frombytes("RGB", rgb.size, rgb.tobytes())
        finally:
            Image.MAX_IMAGE_PIXELS = old_max_px
            PngImagePlugin.MAX_TEXT_CHUNK = old_max_txt
            PngImagePlugin.MAX_TEXT_MEMORY = old_max_mem

    base_tmp = ensure_owner_acl_dir(get_known_local_appdata() / "live-evidence-verifier" / "ocr_tmp")
    tdir_obj = tempfile.TemporaryDirectory(prefix="lev_ocr_", dir=str(base_tmp))
    tmp_png = Path(tdir_obj.name) / "clean.png"
    try:
        ensure_owner_acl_dir(Path(tdir_obj.name))
        clean_img.save(str(tmp_png), format="PNG")
        clean_env = {"PATH": os.path.dirname(tess), "OMP_THREAD_LIMIT": "1"}
        if os.name == "nt" and os.environ.get("SystemRoot"):
            clean_env["SystemRoot"] = os.environ["SystemRoot"]
        proc = subprocess.Popen(
            [tess, str(tmp_png), "stdout", "--psm", "6"],
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=clean_env,
        )
        assert proc.stdout is not None
        chunk_q: queue.Queue[bytes | None | BaseException] = queue.Queue()

        def _reader() -> None:
            try:
                assert proc.stdout is not None
                while True:
                    data = proc.stdout.read(65536)
                    if not data:
                        chunk_q.put(None)
                        break
                    chunk_q.put(data)
            except BaseException as exc:
                chunk_q.put(exc)

        rt = threading.Thread(target=_reader, daemon=True)
        rt.start()
        buf = bytearray()
        deadline = time.monotonic() + float(timeout_s)
        try:
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    proc.kill()
                    proc.wait(timeout=5)
                    raise TimeoutError("tesseract_timeout")
                try:
                    item = chunk_q.get(timeout=rem)
                except queue.Empty as exc:
                    proc.kill()
                    proc.wait(timeout=5)
                    raise TimeoutError("tesseract_timeout") from exc
                if item is None:
                    break
                if isinstance(item, BaseException):
                    raise item
                buf.extend(item)
                if len(buf) > _MAX_OCR_STDOUT_BYTES:
                    proc.kill()
                    proc.wait(timeout=5)
                    raise ValueError("ocr_stdout_limit_exceeded")
            rc = proc.wait(timeout=max(0.5, deadline - time.monotonic()))
        except Exception:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            raise
        finally:
            try:
                proc.stdout.close()
            except OSError:
                pass
        if rc != 0:
            raise RuntimeError(f"tesseract_exit_{rc}")
        out_text = bytes(buf).decode("utf-8", errors="replace")
        framed = sanitize_and_frame_untrusted(out_text, source_label="ocr_unverified")
        return {
            "status": "OBSERVED_LIVE",
            "coverage_status": "UNVERIFIED_OCR",
            "format": fmt,
            "reason": None,
            "framed_text": framed["framed_text"],
            "delimiter_sha256": framed["delimiter_sha256"],
            "injection_flags": framed["injection_flags_json"],
        }
    finally:
        _secure_wipe_file(tmp_png)
        tdir_obj.cleanup()
