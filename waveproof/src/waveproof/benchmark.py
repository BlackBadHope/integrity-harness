"""Built-in mini_kv_service synthetic benchmark (LOC-1, SEC-1, COUP-1) with deterministic replay."""
from __future__ import annotations

import json
import re
from .controller import TaskSpec


DEFAULT_ROLES = [
    "R01_TTL_BOUNDARY",
    "R02_AUTH_TIMING",
    "R03_PATH_SANITIZER",
    "R04_CONTRACT_ABI",
    "R05_CONCURRENCY_CAS",
    "R06_EXCEPTION_AUDIT",
    "R07_INPUT_FUZZ",
    "R08_STATE_INVARIANT",
    "R09_PERF_BUDGET",
    "R10_COUNTER_AUDITOR",
]


def build_mini_kv_tasks() -> list[TaskSpec]:
    """Return 3 self-contained benchmark tasks with real unittest suites."""

    # --- Task 1: LOC-1 (TTL off-by-one expiration boundary) ---
    loc_base = {
        "mini_kv/__init__.py": "",
        "mini_kv/cache.py": (
            "class TTLCache:\n"
            "    def __init__(self):\n"
            "        self._store = {}\n"
            "    def put(self, key: str, value: str, now_s: int, ttl_s: int) -> None:\n"
            "        self._store[key] = (value, now_s + ttl_s)\n"
            "    def get(self, key: str, now_s: int):\n"
            "        item = self._store.get(key)\n"
            "        if item is None:\n"
            "            return None\n"
            "        val, exp = item\n"
            "        # BUG: off-by-one (> instead of >=) leaks expired entries at exact boundary\n"
            "        if now_s > exp:\n"
            "            del self._store[key]\n"
            "            return None\n"
            "        return val\n"
        ),
        "tests/test_loc1.py": (
            "import json, os, subprocess, sys, unittest\n\n"
            "class TestTTLBoundary(unittest.TestCase):\n"
            "    def test_exact_expiry_boundary(self):\n"
            "        cand_dir = os.environ['WAVEPROOF_CANDIDATE_DIR']\n"
            "        probe = (\n"
            "            'import json, sys; sys.path.insert(0, sys.argv[1]); '\n"
            "            'from mini_kv.cache import TTLCache; '\n"
            "            'c = TTLCache(); c.put(\"k\", \"v\", now_s=100, ttl_s=10); '\n"
            "            'print(json.dumps([c.get(\"k\", now_s=109), c.get(\"k\", now_s=110)]))'\n"
            "        )\n"
            "        proc = subprocess.run(\n"
            "            [sys.executable, '-I', '-c', probe, cand_dir],\n"
            "            cwd=cand_dir, capture_output=True, text=True, timeout=5, check=False,\n"
            "        )\n"
            "        self.assertEqual(proc.returncode, 0, proc.stderr)\n"
            "        self.assertEqual(json.loads(proc.stdout.strip()), ['v', None])\n"
        ),
    }
    loc_patch = {
        "mini_kv/cache.py": loc_base["mini_kv/cache.py"].replace(
            "if now_s > exp:", "if now_s >= exp:"
        )
    }

    # --- Task 2: SEC-1 (Timing leak + Path traversal) ---
    sec_base = {
        "mini_kv/__init__.py": "",
        "mini_kv/security.py": (
            "from pathlib import Path\n\n"
            "def verify_token(provided: str, expected: str) -> bool:\n"
            "    # BUG: non-constant-time comparison\n"
            "    return provided == expected\n\n"
            "def safe_resolve(base_dir: Path, rel_name: str) -> Path:\n"
            "    # BUG: path traversal allowed\n"
            "    return (base_dir / rel_name).resolve()\n"
        ),
        "tests/test_sec1.py": (
            "import json, os, subprocess, sys, unittest\n\n"
            "class TestSecurity(unittest.TestCase):\n"
            "    def test_constant_time_compare(self):\n"
            "        cand_dir = os.environ['WAVEPROOF_CANDIDATE_DIR']\n"
            "        probe = (\n"
            "            'import inspect, json, sys; sys.path.insert(0, sys.argv[1]); '\n"
            "            'from mini_kv import security; '\n"
            "            'src = inspect.getsource(security.verify_token); '\n"
            "            'print(json.dumps([\"compare_digest\" in src, security.verify_token(\"abc\", \"abc\"), security.verify_token(\"abc\", \"abd\")]))'\n"
            "        )\n"
            "        proc = subprocess.run(\n"
            "            [sys.executable, '-I', '-c', probe, cand_dir],\n"
            "            cwd=cand_dir, capture_output=True, text=True, timeout=5, check=False,\n"
            "        )\n"
            "        self.assertEqual(proc.returncode, 0, proc.stderr)\n"
            "        self.assertEqual(json.loads(proc.stdout.strip()), [True, True, False])\n"
            "    def test_blocks_path_traversal(self):\n"
            "        cand_dir = os.environ['WAVEPROOF_CANDIDATE_DIR']\n"
            "        probe = (\n"
            "            'import json, pathlib, sys, tempfile; sys.path.insert(0, sys.argv[1]); '\n"
            "            'from mini_kv import security; '\n"
            "            'blocked = False\\n'\n"
            "            'with tempfile.TemporaryDirectory() as d:\\n'\n"
            "            '    try:\\n'\n"
            "            '        security.safe_resolve(pathlib.Path(d), \"../escape.txt\")\\n'\n"
            "            '    except ValueError:\\n'\n"
            "            '        blocked = True\\n'\n"
            "            'print(json.dumps(blocked))'\n"
            "        )\n"
            "        proc = subprocess.run(\n"
            "            [sys.executable, '-I', '-c', probe, cand_dir],\n"
            "            cwd=cand_dir, capture_output=True, text=True, timeout=5, check=False,\n"
            "        )\n"
            "        self.assertEqual(proc.returncode, 0, proc.stderr)\n"
            "        self.assertTrue(json.loads(proc.stdout.strip()))\n"
        ),
    }
    sec_patch = {
        "mini_kv/security.py": (
            "import hmac\n"
            "from pathlib import Path\n\n"
            "def verify_token(provided: str, expected: str) -> bool:\n"
            "    return hmac.compare_digest(provided.encode('utf-8'), expected.encode('utf-8'))\n\n"
            "def safe_resolve(base_dir: Path, rel_name: str) -> Path:\n"
            "    root = base_dir.resolve()\n"
            "    target = (root / rel_name).resolve()\n"
            "    if root != target and root not in target.parents:\n"
            "        raise ValueError('Path traversal blocked')\n"
            "    return target\n"
        )
    }

    # --- Task 3: COUP-1 (3-file coupled SessionStore.commit optimistic concurrency contract) ---
    coup_base = {
        "mini_kv/__init__.py": "",
        "mini_kv/models.py": (
            "from dataclasses import dataclass\n\n"
            "@dataclass\n"
            "class SessionRecord:\n"
            "    session_id: str\n"
            "    payload: str\n"
            "    version: int = 0\n"
        ),
        "mini_kv/store.py": (
            "from .models import SessionRecord\n\n"
            "class SessionStore:\n"
            "    def __init__(self):\n"
            "        self._rows = {}\n"
            "    def commit(self, rec: SessionRecord, expected_version: int) -> SessionRecord:\n"
            "        # BUG: ignores expected_version and never bumps version\n"
            "        self._rows[rec.session_id] = rec\n"
            "        return rec\n"
        ),
        "mini_kv/api.py": (
            "from .models import SessionRecord\n"
            "from .store import SessionStore\n\n"
            "def update_session(store: SessionStore, sid: str, payload: str, expected_version: int) -> int:\n"
            "    saved = store.commit(SessionRecord(sid, payload, expected_version), expected_version)\n"
            "    return saved.version\n"
        ),
        "tests/test_coup1.py": (
            "import json, os, subprocess, sys, unittest\n\n"
            "class TestCoupledCommit(unittest.TestCase):\n"
            "    def test_optimistic_concurrency_contract(self):\n"
            "        cand_dir = os.environ['WAVEPROOF_CANDIDATE_DIR']\n"
            "        probe = (\n"
            "            'import json, sys; sys.path.insert(0, sys.argv[1]); '\n"
            "            'from mini_kv.models import VersionConflictError; '\n"
            "            'from mini_kv.store import SessionStore; '\n"
            "            'from mini_kv.api import update_session; '\n"
            "            's = SessionStore(); '\n"
            "            'v1 = update_session(s, \"s1\", \"hello\", expected_version=0); '\n"
            "            'v2 = update_session(s, \"s1\", \"world\", expected_version=1); '\n"
            "            'conflict = False\\n'\n"
            "            'try:\\n'\n"
            "            '    update_session(s, \"s1\", \"stale\", expected_version=1)\\n'\n"
            "            'except VersionConflictError:\\n'\n"
            "            '    conflict = True\\n'\n"
            "            'print(json.dumps([v1, v2, conflict]))'\n"
            "        )\n"
            "        proc = subprocess.run(\n"
            "            [sys.executable, '-I', '-c', probe, cand_dir],\n"
            "            cwd=cand_dir, capture_output=True, text=True, timeout=5, check=False,\n"
            "        )\n"
            "        self.assertEqual(proc.returncode, 0, proc.stderr)\n"
            "        self.assertEqual(json.loads(proc.stdout.strip()), [1, 2, True])\n"
        ),
    }
    coup_patch = {
        "mini_kv/models.py": (
            "from dataclasses import dataclass\n\n"
            "class VersionConflictError(RuntimeError):\n"
            "    pass\n\n"
            "@dataclass\n"
            "class SessionRecord:\n"
            "    session_id: str\n"
            "    payload: str\n"
            "    version: int = 0\n"
        ),
        "mini_kv/store.py": (
            "from .models import SessionRecord, VersionConflictError\n\n"
            "class SessionStore:\n"
            "    def __init__(self):\n"
            "        self._rows = {}\n"
            "    def commit(self, rec: SessionRecord, expected_version: int) -> SessionRecord:\n"
            "        current = self._rows.get(rec.session_id)\n"
            "        cur_ver = 0 if current is None else current.version\n"
            "        if cur_ver != expected_version:\n"
            "            raise VersionConflictError(f'expected {expected_version}, got {cur_ver}')\n"
            "        updated = SessionRecord(rec.session_id, rec.payload, cur_ver + 1)\n"
            "        self._rows[rec.session_id] = updated\n"
            "        return updated\n"
        ),
        "mini_kv/api.py": (
            "from .models import SessionRecord\n"
            "from .store import SessionStore\n\n"
            "def update_session(store: SessionStore, sid: str, payload: str, expected_version: int) -> int:\n"
            "    saved = store.commit(SessionRecord(sid, payload, expected_version), expected_version)\n"
            "    return saved.version\n"
        ),
    }

    return [
        TaskSpec("LOC-1", "LOC", "TTL off-by-one boundary", loc_base, ["tests/test_loc1.py"], loc_patch, DEFAULT_ROLES),
        TaskSpec("SEC-1", "SEC", "Timing leak + path traversal", sec_base, ["tests/test_sec1.py"], sec_patch, DEFAULT_ROLES),
        TaskSpec("COUP-1", "COUP", "3-file SessionStore.commit contract", coup_base, ["tests/test_coup1.py"], coup_patch, DEFAULT_ROLES),
    ]


_TASK_TOKEN_RE = re.compile(r"\bTASK=([A-Za-z0-9_-]+)")


def replay_worker(suffix_prompt: str) -> str:
    """Deterministic $0.00 worker emitting JSON patch_files for built-in tasks (LIVE_PROOF runs real subprocesses)."""
    m = _TASK_TOKEN_RE.search(suffix_prompt)
    task_id = m.group(1) if m else ""
    tasks_by_id = {t.task_id: t for t in build_mini_kv_tasks()}
    task = tasks_by_id.get(task_id)
    if task is None:
        return json.dumps({"status": "diagnosed", "prompt_head": suffix_prompt[:48], "confidence": 0.99})
    return json.dumps(
        {
            "status": "patched",
            "task_id": task_id,
            "prompt_head": suffix_prompt[:48],
            "patch_files": dict(task.candidate_patch),
        },
        sort_keys=True,
    )
