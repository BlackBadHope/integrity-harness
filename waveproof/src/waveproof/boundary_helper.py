"""Zero-dependency process_boundary IPC helpers for Integrity Harness (waveproof).

Tests using these helpers never import untrusted candidate modules into the
test-runner process, enabling trusted ``PASS`` verdicts under
``LiveProofVerifier(verification_mode="process_boundary")``.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from typing import Any, NamedTuple, Sequence


class CandidateExecutionError(RuntimeError):
    """Raised when an isolated candidate subprocess fails, times out, or violates IPC framing."""

    def __init__(
        self,
        message: str,
        *,
        returncode: int | None = None,
        error_type: str | None = None,
        error_message: str | None = None,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        super().__init__(message)
        self.returncode = returncode
        self.error_type = error_type
        self.error_message = error_message
        self.stdout = stdout
        self.stderr = stderr


class CandidateProcessResult(NamedTuple):
    """Structured result returned by ``run_candidate_python`` (supports 4-tuple unpacking)."""

    returncode: int
    stdout: str
    stderr: str
    json_result: Any = None


def _resolve_work_dir(work_dir: str | Path | None) -> Path:
    if work_dir is not None:
        return Path(work_dir).resolve()
    env_dir = os.environ.get("WAVEPROOF_CANDIDATE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).resolve()
    return Path.cwd().resolve()


def _resolve_python_exe() -> str:
    env_py = os.environ.get("WAVEPROOF_PYTHON", "").strip()
    return env_py or sys.executable


def _clean_child_env(work_dir: Path) -> dict[str, str]:
    """Minimal child environment so parent secrets/tokens never leak into candidate subprocesses."""
    keep_keys = (
        "PATH",
        "LD_LIBRARY_PATH",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "TMPDIR",
        "TMP",
        "TEMP",
        "HOME",
    )
    env: dict[str, str] = {k: os.environ[k] for k in keep_keys if k in os.environ}
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    if "TMPDIR" not in env:
        tmp_dir = work_dir / ".tmp"
        if tmp_dir.is_dir():
            env["TMPDIR"] = str(tmp_dir)
            env["TMP"] = str(tmp_dir)
            env["TEMP"] = str(tmp_dir)
    return env


def _safe_candidate_relpath(work_dir: Path, rel: str) -> Path:
    if not isinstance(rel, str) or not rel.strip() or "\x00" in rel:
        raise ValueError(f"Invalid candidate relative path: {rel!r}")
    parts = rel.replace("\\", "/").split("/")
    if any(p == ".." for p in parts):
        raise ValueError(f"Path traversal forbidden in candidate path: {rel!r}")
    p = Path(rel)
    if p.is_absolute() or p.anchor or (len(rel) >= 2 and rel[1] == ":" and rel[0].isalpha()):
        raise ValueError(f"Absolute path forbidden in candidate path: {rel!r}")
    root = work_dir.resolve()
    resolved = (root / p).resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"Candidate path escapes work_dir: {rel!r}") from exc
    if resolved == root:
        raise ValueError(f"Candidate path cannot be work_dir itself: {rel!r}")
    return resolved


_RUN_INLINE_BOOTSTRAP = (
    "import runpy, sys\n"
    "cand_dir = sys.argv[1]\n"
    "mode = sys.argv[2]\n"
    "target = sys.argv[3]\n"
    "sys.path.insert(0, cand_dir)\n"
    "if mode == 'script':\n"
    "    sys.argv = [target, *sys.argv[4:]]\n"
    "    runpy.run_path(target, run_name='__main__')\n"
    "else:\n"
    "    sys.argv = ['-c', *sys.argv[4:]]\n"
    "    exec(compile(target, '<candidate>', 'exec'), {'__name__': '__main__'})\n"
)


def _try_parse_json(stdout: str) -> Any:
    stripped = stdout.strip()
    if not stripped:
        return None
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        return None


def run_candidate_python(
    entrypoint_code_or_script: str | Path,
    *,
    input_data: Any = None,
    args: Sequence[str] = (),
    timeout_s: float = 5.0,
    work_dir: str | Path | None = None,
) -> CandidateProcessResult:
    """Run candidate Python code or a script inside an isolated child subprocess (-I, clean env).

    Returns ``CandidateProcessResult(returncode, stdout, stderr, json_result)``
    which can be unpacked as a 4-tuple or accessed by field name.
    """
    if timeout_s <= 0:
        raise ValueError("timeout_s must be > 0")
    cand_dir = _resolve_work_dir(work_dir)
    py_exe = _resolve_python_exe()
    str_args = [str(a) for a in args]

    mode = "code"
    target_str: str
    if isinstance(entrypoint_code_or_script, Path):
        resolved = _safe_candidate_relpath(cand_dir, str(entrypoint_code_or_script))
        mode = "script"
        target_str = str(resolved)
    elif isinstance(entrypoint_code_or_script, str):
        # Treat single-line .py path existing inside cand_dir as a script path
        if (
            "\n" not in entrypoint_code_or_script
            and "\r" not in entrypoint_code_or_script
            and entrypoint_code_or_script.strip().endswith(".py")
        ):
            resolved = _safe_candidate_relpath(cand_dir, entrypoint_code_or_script.strip())
            if resolved.is_file():
                mode = "script"
                target_str = str(resolved)
            else:
                target_str = entrypoint_code_or_script
        else:
            target_str = entrypoint_code_or_script
    else:
        raise TypeError("entrypoint_code_or_script must be a str or Path")

    stdin_text: str | None
    if input_data is None:
        stdin_text = None
    elif isinstance(input_data, str):
        stdin_text = input_data
    else:
        stdin_text = json.dumps(input_data)

    cmd = [py_exe, "-I", "-c", _RUN_INLINE_BOOTSTRAP, str(cand_dir), mode, target_str, *str_args]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cand_dir),
            env=_clean_child_env(cand_dir),
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, str) else ""
        err = exc.stderr if isinstance(exc.stderr, str) else ""
        return CandidateProcessResult(
            returncode=124,
            stdout=out,
            stderr=(err + f"\nTIMEOUT: candidate process exceeded {timeout_s:.2f}s").strip(),
            json_result=None,
        )

    return CandidateProcessResult(
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        json_result=_try_parse_json(proc.stdout),
    )


_CALL_JSON_BOOTSTRAP = r"""
import importlib
import importlib.util
import json
import os
from pathlib import Path
import sys

payload = json.loads(sys.stdin.read())
try:
    sys.stdin.close()
except Exception:
    pass

marker = payload["marker"]
cand_dir = Path(payload["cand_dir"]).resolve()
module_relpath = payload["module_relpath"]
func_name = payload["func_name"]
call_args = payload["args"]
call_kwargs = payload["kwargs"]

sys.path.insert(0, str(cand_dir))

def _emit(obj):
    sys.stdout.write("\n" + marker + json.dumps(obj, sort_keys=True) + "\n")
    sys.stdout.flush()

try:
    mod = None
    if module_relpath.endswith(".py") or "/" in module_relpath or "\\" in module_relpath:
        target_path = (cand_dir / module_relpath).resolve()
        target_path.relative_to(cand_dir)
        if not target_path.is_file():
            raise FileNotFoundError(f"Candidate module not found: {module_relpath}")
        rel_parts = list(target_path.relative_to(cand_dir).with_suffix("").parts)
        if rel_parts and rel_parts[-1] == "__init__":
            rel_parts = rel_parts[:-1]
        if rel_parts and all(part.isidentifier() for part in rel_parts):
            dotted = ".".join(rel_parts)
            mod = importlib.import_module(dotted)
        else:
            spec = importlib.util.spec_from_file_location("_waveproof_candidate_mod", target_path)
            if spec is None or spec.loader is None:
                raise ImportError(f"Could not load candidate module: {module_relpath}")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
    else:
        mod = importlib.import_module(module_relpath)

    mod_file = getattr(mod, "__file__", None)
    if not mod_file:
        raise ImportError(f"Module {module_relpath!r} is not backed by a file inside candidate dir")
    Path(mod_file).resolve().relative_to(cand_dir)

    target_obj = mod
    for attr in func_name.split("."):
        target_obj = getattr(target_obj, attr)
    result = target_obj(*call_args, **call_kwargs)
    _emit({"ok": True, "result": result})
except BaseException as exc:
    _emit({"ok": False, "error_type": type(exc).__name__, "error_message": str(exc)})
    sys.exit(1)
"""


def _extract_framed_response(stdout: str, marker: str) -> tuple[dict[str, Any] | None, str]:
    frame: dict[str, Any] | None = None
    cleaned: list[str] = []
    for line in stdout.splitlines():
        if line.startswith(marker):
            raw = line[len(marker):]
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    frame = parsed
            except json.JSONDecodeError:
                frame = None
        else:
            cleaned.append(line)
    return frame, "\n".join(cleaned)


def call_candidate_json(
    module_relpath: str,
    func_name: str,
    *args: Any,
    _timeout_s: float = 5.0,
    _work_dir: str | Path | None = None,
    **kwargs: Any,
) -> Any:
    """Execute ``module_relpath:func_name(*args, **kwargs)`` in a separate isolated Python subprocess.

    Candidate code is NEVER imported into the test-runner process. Uses a per-call
    random stdin-delivered IPC frame marker so noisy stdout or ``os._exit(0)``
    cannot forge a valid return value.
    """
    if not isinstance(module_relpath, str) or not module_relpath.strip():
        raise ValueError("module_relpath must be a non-empty string")
    if not isinstance(func_name, str) or not func_name.strip():
        raise ValueError("func_name must be a non-empty string")
    if _timeout_s <= 0:
        raise ValueError("_timeout_s must be > 0")

    cand_dir = _resolve_work_dir(_work_dir)
    # Validate path safety before spawning child process
    if module_relpath.endswith(".py") or "/" in module_relpath or "\\" in module_relpath:
        _safe_candidate_relpath(cand_dir, module_relpath)
    elif ".." in module_relpath or module_relpath.startswith("."):
        raise ValueError(f"Invalid candidate module name: {module_relpath!r}")

    marker = f"__WP_IPC_{secrets.token_hex(16)}__ "
    payload = {
        "marker": marker,
        "cand_dir": str(cand_dir),
        "module_relpath": module_relpath,
        "func_name": func_name,
        "args": list(args),
        "kwargs": dict(kwargs),
    }

    py_exe = _resolve_python_exe()
    cmd = [py_exe, "-I", "-c", _CALL_JSON_BOOTSTRAP]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cand_dir),
            env=_clean_child_env(cand_dir),
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=_timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise CandidateExecutionError(
            f"Candidate call {module_relpath}:{func_name} timed out after {_timeout_s:.2f}s",
            returncode=124,
            error_type="TimeoutError",
            error_message=f"Timed out after {_timeout_s:.2f}s",
        ) from exc

    frame, cleaned_stdout = _extract_framed_response(proc.stdout, marker)
    if frame is None:
        raise CandidateExecutionError(
            f"Candidate call {module_relpath}:{func_name} exited (rc={proc.returncode}) without a valid IPC frame (possible os._exit or crash)",
            returncode=proc.returncode,
            stdout=cleaned_stdout,
            stderr=proc.stderr,
        )
    if not frame.get("ok") or proc.returncode != 0:
        err_type = str(frame.get("error_type") or "CandidateError")
        err_msg = str(frame.get("error_message") or proc.stderr.strip())
        raise CandidateExecutionError(
            f"Candidate {module_relpath}:{func_name} raised {err_type}: {err_msg}",
            returncode=proc.returncode,
            error_type=err_type,
            error_message=err_msg,
            stdout=cleaned_stdout,
            stderr=proc.stderr,
        )
    return frame.get("result")


__all__ = [
    "CandidateExecutionError",
    "CandidateProcessResult",
    "run_candidate_python",
    "call_candidate_json",
]
