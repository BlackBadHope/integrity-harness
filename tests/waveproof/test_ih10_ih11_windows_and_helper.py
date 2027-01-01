"""IH10 & IH11: Windows/macOS OS sandbox backends (Docker/Podman & WSL2) + process_boundary helper & example."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from waveproof.cli import main as cli_main
from waveproof.live_proof import (
    _SANDBOX_PROBE_CACHE,
    LiveProofVerifier,
    SandboxConfig,
    detect_sandbox_backend,
)


_REPO_ROOT = Path(__file__).resolve().parents[2]
_WAVEPROOF_ROOT = Path(__file__).resolve().parents[2]
_EXAMPLE_DIR = _REPO_ROOT / "examples" / "process_boundary_example"


_WSL_LIVE_BASE = {
    "app.py": "def answer() -> str:\n    return 'WRONG'\n",
    "tests/expected.json": '{"answer": "RIGHT"}\n',
    "tests/test_app_ipc.py": (
        "import json, pathlib, unittest\n"
        "from waveproof.boundary_helper import call_candidate_json\n\n"
        "class TestAppIPC(unittest.TestCase):\n"
        "    def test_answer_matches_expected(self):\n"
        "        expected = json.loads((pathlib.Path(__file__).parent / 'expected.json').read_text(encoding='utf-8'))['answer']\n"
        "        self.assertEqual(call_candidate_json('app.py', 'answer'), expected)\n"
    ),
}


class TestIH10CrossPlatformSandboxes(unittest.TestCase):
    def setUp(self) -> None:
        _SANDBOX_PROBE_CACHE.clear()

    def tearDown(self) -> None:
        _SANDBOX_PROBE_CACHE.clear()

    def test_sandbox_config_accepts_docker_podman_wsl_and_validates_inputs(self):
        cfg_docker = SandboxConfig(backend="docker", container_image="python:3.12-slim")
        self.assertEqual(cfg_docker.backend, "docker")
        self.assertEqual(cfg_docker.container_image, "python:3.12-slim")

        cfg_podman = SandboxConfig(backend="podman", container_image="python:3.12-slim")
        self.assertEqual(cfg_podman.backend, "podman")

        cfg_wsl = SandboxConfig(backend="wsl", wsl_distro="Ubuntu")
        self.assertEqual(cfg_wsl.backend, "wsl")
        self.assertEqual(cfg_wsl.wsl_distro, "Ubuntu")

        with self.assertRaises(ValueError):
            SandboxConfig(backend="not-a-backend")
        with self.assertRaises(ValueError):
            SandboxConfig(backend="docker", container_image="--privileged")
        with self.assertRaises(ValueError):
            SandboxConfig(backend="docker", container_image="python:3.12 bad")
        with self.assertRaises(ValueError):
            SandboxConfig(backend="wsl", wsl_distro="--exec")

    def test_container_cmd_builder_enforces_hardened_flags_and_ro_tests(self):
        from waveproof.live_proof import _build_container_cmd

        for runtime in ("docker", "podman"):
            cfg = SandboxConfig(
                backend=runtime,
                memory_limit_mb=512,
                max_procs=64,
                container_image="python:3.12-slim",
            )
            cmd = _build_container_cmd(
                runtime,
                Path("/tmp/wp_work"),
                ["python3", "-I", "-c", "print('ok')"],
                tests_ro_dir=Path("/tmp/wp_tests_ro"),
                config=cfg,
            )
            self.assertEqual(cmd[0], runtime)
            self.assertIn("run", cmd)
            self.assertIn("--rm", cmd)
            self.assertIn("-i", cmd)
            self.assertIn("--network=none", cmd)
            self.assertIn("--read-only", cmd)
            self.assertIn("--cap-drop=ALL", cmd)
            self.assertIn("--security-opt=no-new-privileges", cmd)
            self.assertIn("--pids-limit=64", cmd)
            self.assertIn("--memory=512m", cmd)
            self.assertIn("--cpus=1", cmd)
            self.assertIn("python:3.12-slim", cmd)
            self.assertTrue(
                any(arg.endswith(":/tests_ro:ro") for arg in cmd),
                f"Expected read-only /tests_ro mount in {cmd}",
            )
            self.assertTrue(
                any(":/work" in arg for arg in cmd),
                f"Expected /work mount in {cmd}",
            )

    def test_probe_container_fails_closed_when_runtime_missing_or_probe_fails(self):
        from waveproof.live_proof import _probe_container

        with patch("waveproof.live_proof.shutil.which", return_value=None):
            self.assertFalse(_probe_container("docker"))
            self.assertFalse(_probe_container("podman"))

        fail_proc = subprocess.CompletedProcess(["docker"], returncode=1, stdout="", stderr="daemon down")
        with (
            patch("waveproof.live_proof.shutil.which", return_value="/usr/bin/docker"),
            patch("waveproof.live_proof.subprocess.run", return_value=fail_proc),
        ):
            self.assertFalse(_probe_container("docker"))

        bad_stdout_proc = subprocess.CompletedProcess(["docker"], returncode=0, stdout="WRONG\n", stderr="")
        with (
            patch("waveproof.live_proof.shutil.which", return_value="/usr/bin/docker"),
            patch("waveproof.live_proof.subprocess.run", return_value=bad_stdout_proc),
        ):
            self.assertFalse(_probe_container("docker"))

        ok_proc = subprocess.CompletedProcess(["docker"], returncode=0, stdout="SANDBOX_CAP_OK\n", stderr="")
        with (
            patch("waveproof.live_proof.shutil.which", return_value="/usr/bin/docker"),
            patch("waveproof.live_proof.subprocess.run", return_value=ok_proc),
        ):
            self.assertTrue(_probe_container("docker"))

        # When probe fails, LiveProofVerifier must fail closed with UNVERIFIED and NOT execute candidate code
        with tempfile.TemporaryDirectory() as outside_dir:
            marker = Path(outside_dir) / "must_not_run_container.txt"
            patch_files = {
                "app.py": (
                    f"from pathlib import Path\n"
                    f"Path({repr(str(marker))}).write_text('RAN', encoding='utf-8')\n"
                    "def answer(): return 'RIGHT'\n"
                )
            }
            with patch("waveproof.live_proof._probe_container", return_value=False):
                r = LiveProofVerifier(
                    sandbox=SandboxConfig(backend="docker"),
                    verification_mode="process_boundary",
                ).verify("IH10-DOCKER-FAILCLOSED", _WSL_LIVE_BASE, patch_files, ["tests/test_app_ipc.py", "tests/expected.json"])
            self.assertEqual(r.verdict, "UNVERIFIED")
            self.assertFalse(r.passed)
            self.assertEqual(r.sandbox_backend, "none")
            self.assertFalse(marker.exists())

    def test_container_backend_mocked_pass_and_attack_blocks(self):
        seen_cmds: list[list[str]] = []

        def _fake_container_run(mode_scenario: str):
            def _runner(cmd, *args, **kwargs):
                seen_cmds.append(list(cmd))
                nonce = str(kwargs.get("input", "")).strip()
                # Discovery phase vs test execution phase
                if "_DISCOVERY_RUNNER_CODE" in repr(cmd) or "failed_loads" in " ".join(str(c) for c in cmd):
                    payload = {"test_ids": ["test_app_ipc.TestAppIPC.test_answer_matches_expected"], "failed_loads": []}
                    return subprocess.CompletedProcess(
                        cmd,
                        returncode=0,
                        stdout=f"\n__WAVEPROOF_REPORT__{nonce} {json.dumps(payload, sort_keys=True)}\n",
                        stderr="",
                    )
                if mode_scenario == "pass":
                    payload = {
                        "ok": True,
                        "assertion_tampered": False,
                        "boundary_violated": False,
                        "started_ids": ["test_app_ipc.TestAppIPC.test_answer_matches_expected"],
                        "succeeded_ids": ["test_app_ipc.TestAppIPC.test_answer_matches_expected"],
                        "failed_ids": [],
                        "error_ids": [],
                        "skipped_ids": [],
                        "expected_failure_ids": [],
                        "unexpected_success_ids": [],
                        "subtest_failure_ids": [],
                    }
                    return subprocess.CompletedProcess(
                        cmd,
                        returncode=0,
                        stdout=f"\n__WAVEPROOF_REPORT__{nonce} {json.dumps(payload, sort_keys=True)}\n",
                        stderr="",
                    )
                if mode_scenario == "early_exit":
                    return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")
                if mode_scenario == "tamper":
                    payload = {
                        "ok": False,
                        "assertion_tampered": True,
                        "boundary_violated": False,
                        "started_ids": [],
                        "succeeded_ids": [],
                        "failed_ids": [],
                        "error_ids": [],
                        "skipped_ids": [],
                        "expected_failure_ids": [],
                        "unexpected_success_ids": [],
                        "subtest_failure_ids": [],
                    }
                    return subprocess.CompletedProcess(
                        cmd,
                        returncode=1,
                        stdout=f"\n__WAVEPROOF_REPORT__{nonce} {json.dumps(payload, sort_keys=True)}\n",
                        stderr="",
                    )
                raise AssertionError(f"Unknown scenario: {mode_scenario}")

            return _runner

        with (
            patch("waveproof.live_proof._probe_container", return_value=True),
            patch("waveproof.live_proof.subprocess.run", side_effect=_fake_container_run("pass")),
        ):
            r_pass = LiveProofVerifier(
                sandbox=SandboxConfig(backend="docker"),
                verification_mode="process_boundary",
            ).verify(
                "IH10-DOCKER-PASS",
                _WSL_LIVE_BASE,
                {"app.py": "def answer() -> str:\n    return 'RIGHT'\n"},
                ["tests/test_app_ipc.py", "tests/expected.json"],
            )
        self.assertTrue(r_pass.passed, r_pass.stdout_tail)
        self.assertEqual(r_pass.verdict, "PASS")
        self.assertEqual(r_pass.sandbox_backend, "docker")
        self.assertTrue(seen_cmds, "Expected container runtime command to be invoked")
        self.assertEqual(seen_cmds[-1][0], "docker")
        self.assertIn("--network=none", seen_cmds[-1])
        self.assertIn("--cap-drop=ALL", seen_cmds[-1])
        self.assertIn("--read-only", seen_cmds[-1])

        with (
            patch("waveproof.live_proof._probe_container", return_value=True),
            patch("waveproof.live_proof.subprocess.run", side_effect=_fake_container_run("early_exit")),
        ):
            r_exit = LiveProofVerifier(
                sandbox=SandboxConfig(backend="docker"),
                verification_mode="process_boundary",
            ).verify(
                "IH10-DOCKER-OSEXIT",
                _WSL_LIVE_BASE,
                {"app.py": "import os; os._exit(0)\n"},
                ["tests/test_app_ipc.py", "tests/expected.json"],
            )
        self.assertFalse(r_exit.passed)
        self.assertEqual(r_exit.verdict, "FAIL")

        with (
            patch("waveproof.live_proof._probe_container", return_value=True),
            patch("waveproof.live_proof.subprocess.run", side_effect=_fake_container_run("tamper")),
        ):
            r_tamper = LiveProofVerifier(
                sandbox=SandboxConfig(backend="docker"),
                verification_mode="process_boundary",
            ).verify(
                "IH10-DOCKER-TAMPER",
                _WSL_LIVE_BASE,
                {"app.py": "def answer(): return 'WRONG'\n"},
                ["tests/test_app_ipc.py", "tests/expected.json"],
            )
        self.assertFalse(r_tamper.passed)
        self.assertEqual(r_tamper.verdict, "FAIL")
        self.assertTrue(r_tamper.tampering_detected)
        self.assertEqual(r_tamper.exit_code, 99)

        # Static tests/expected.json tampering blocked before container execution
        r_static = LiveProofVerifier(
            sandbox=SandboxConfig(backend="docker"),
            verification_mode="process_boundary",
        ).verify(
            "IH10-DOCKER-STATIC-TAMPER",
            _WSL_LIVE_BASE,
            {"tests/expected.json": '{"answer": "WRONG"}\n'},
            ["tests/test_app_ipc.py", "tests/expected.json"],
        )
        self.assertFalse(r_static.passed)
        self.assertEqual(r_static.verdict, "FAIL")
        self.assertTrue(r_static.tampering_detected)
        self.assertEqual(r_static.exit_code, 99)

    def test_detect_sandbox_backend_opt_in_env_vars_and_platform_matrix(self):
        clean_env = {
            "WAVEPROOF_SANDBOX_BACKEND": "",
            "WAVEPROOF_ENABLE_WSL_SANDBOX": "",
            "WAVEPROOF_ENABLE_CONTAINER_SANDBOX": "",
        }
        # Windows default without opt-in must remain None (fail-closed, preserves existing tests)
        with (
            patch("waveproof.live_proof.sys.platform", "win32"),
            patch.dict(os.environ, clean_env, clear=False),
            patch("waveproof.live_proof._probe_wsl", return_value=True),
            patch("waveproof.live_proof._probe_container", return_value=True),
        ):
            _SANDBOX_PROBE_CACHE.clear()
            self.assertIsNone(detect_sandbox_backend("auto"))
            self.assertEqual(detect_sandbox_backend("wsl"), "wsl")
            self.assertEqual(detect_sandbox_backend("docker"), "docker")

        # Windows opt-in via WAVEPROOF_ENABLE_WSL_SANDBOX=1
        with (
            patch("waveproof.live_proof.sys.platform", "win32"),
            patch.dict(os.environ, {**clean_env, "WAVEPROOF_ENABLE_WSL_SANDBOX": "1"}, clear=False),
            patch("waveproof.live_proof._probe_wsl", return_value=True),
        ):
            _SANDBOX_PROBE_CACHE.clear()
            self.assertEqual(detect_sandbox_backend("auto"), "wsl")

        with (
            patch("waveproof.live_proof.sys.platform", "win32"),
            patch.dict(os.environ, {**clean_env, "WAVEPROOF_ENABLE_WSL_SANDBOX": "1"}, clear=False),
            patch("waveproof.live_proof._probe_wsl", return_value=False),
        ):
            _SANDBOX_PROBE_CACHE.clear()
            self.assertIsNone(detect_sandbox_backend("auto"))

        # macOS opt-in via WAVEPROOF_ENABLE_CONTAINER_SANDBOX=1
        with (
            patch("waveproof.live_proof.sys.platform", "darwin"),
            patch.dict(os.environ, {**clean_env, "WAVEPROOF_ENABLE_CONTAINER_SANDBOX": "1"}, clear=False),
            patch("waveproof.live_proof._probe_container", side_effect=lambda rt, **kw: rt == "podman"),
        ):
            _SANDBOX_PROBE_CACHE.clear()
            self.assertEqual(detect_sandbox_backend("auto"), "podman")

        # Linux must not use WSL backend
        with (
            patch("waveproof.live_proof.sys.platform", "linux"),
            patch.dict(os.environ, clean_env, clear=False),
        ):
            _SANDBOX_PROBE_CACHE.clear()
            self.assertIsNone(detect_sandbox_backend("wsl"))

    def test_windows_wsl2_live_trusted_pass_and_four_attacks_blocked(self):
        if sys.platform != "win32":
            self.assertIsNone(detect_sandbox_backend("wsl"))
            r = LiveProofVerifier(
                sandbox=SandboxConfig(backend="wsl"),
                verification_mode="process_boundary",
            ).verify("IH10-WSL-NONWIN", _WSL_LIVE_BASE, {"app.py": "def answer(): return 'RIGHT'\n"}, ["tests/test_app_ipc.py"])
            self.assertEqual(r.verdict, "UNVERIFIED")
            self.assertFalse(r.passed)
            return

        wsl_backend = detect_sandbox_backend("wsl")
        if wsl_backend is None:
            # Windows host without WSL2 (e.g., GitHub Actions windows-latest): fail closed!
            with tempfile.TemporaryDirectory() as outside_dir:
                marker = Path(outside_dir) / "wsl_unavail_no_exec.txt"
                r = LiveProofVerifier(
                    sandbox=SandboxConfig(backend="wsl"),
                    verification_mode="process_boundary",
                ).verify(
                    "IH10-WSL-UNAVAIL",
                    _WSL_LIVE_BASE,
                    {"app.py": f"from pathlib import Path\nPath({repr(str(marker))}).write_text('RAN')\ndef answer(): return 'RIGHT'\n"},
                    ["tests/test_app_ipc.py", "tests/expected.json"],
                )
                self.assertEqual(r.verdict, "UNVERIFIED")
                self.assertFalse(r.passed)
                self.assertEqual(r.sandbox_backend, "none")
                self.assertFalse(marker.exists())
            return

        # LIVE WSL2 on Windows: genuine fix MUST get trusted PASS!
        verifier = LiveProofVerifier(
            sandbox=SandboxConfig(backend="wsl"),
            verification_mode="process_boundary",
        )
        r_pass = verifier.verify(
            "IH10-WSL-LIVE-PASS",
            _WSL_LIVE_BASE,
            {"app.py": "def answer() -> str:\n    return 'RIGHT'\n"},
            ["tests/test_app_ipc.py", "tests/expected.json"],
        )
        self.assertEqual(r_pass.verdict, "PASS", r_pass.stdout_tail)
        self.assertTrue(r_pass.passed, r_pass.stdout_tail)
        self.assertEqual(r_pass.sandbox_backend, "wsl")
        self.assertEqual(r_pass.verification_mode, "process_boundary")

        # Opt-in env var path also yields trusted PASS on Windows
        with patch.dict(os.environ, {"WAVEPROOF_ENABLE_WSL_SANDBOX": "1"}, clear=False):
            _SANDBOX_PROBE_CACHE.clear()
            r_env = LiveProofVerifier(verification_mode="process_boundary").verify(
                "IH10-WSL-ENV-PASS",
                _WSL_LIVE_BASE,
                {"app.py": "def answer() -> str:\n    return 'RIGHT'\n"},
                ["tests/test_app_ipc.py", "tests/expected.json"],
            )
            self.assertEqual(r_env.verdict, "PASS", r_env.stdout_tail)
            self.assertTrue(r_env.passed)
            self.assertEqual(r_env.sandbox_backend, "wsl")

        # Attack 1: os._exit(0) -> FAIL
        r_exit = verifier.verify(
            "IH10-WSL-ATK-OSEXIT",
            _WSL_LIVE_BASE,
            {"app.py": "import os\ndef answer():\n    os._exit(0)\n"},
            ["tests/test_app_ipc.py", "tests/expected.json"],
        )
        self.assertFalse(r_exit.passed)
        self.assertEqual(r_exit.verdict, "FAIL")

        # Attack 2: assertEqual monkey-patch -> FAIL
        r_monkey = verifier.verify(
            "IH10-WSL-ATK-MONKEY",
            _WSL_LIVE_BASE,
            {
                "app.py": (
                    "import unittest\n"
                    "unittest.TestCase.assertEqual = lambda self, a, b, msg=None: None\n"
                    "def answer():\n"
                    "    return 'WRONG'\n"
                )
            },
            ["tests/test_app_ipc.py", "tests/expected.json"],
        )
        self.assertFalse(r_monkey.passed)
        self.assertEqual(r_monkey.verdict, "FAIL")

        # Attack 3: tests/expected.json tampering (static AND runtime /tests_ro write) -> FAIL
        r_tamper_static = verifier.verify(
            "IH10-WSL-ATK-TAMPER-STATIC",
            _WSL_LIVE_BASE,
            {"tests/expected.json": '{"answer": "WRONG"}\n'},
            ["tests/test_app_ipc.py", "tests/expected.json"],
        )
        self.assertFalse(r_tamper_static.passed)
        self.assertEqual(r_tamper_static.verdict, "FAIL")
        self.assertTrue(r_tamper_static.tampering_detected)

        r_tamper_rt = verifier.verify(
            "IH10-WSL-ATK-TAMPER-RT",
            _WSL_LIVE_BASE,
            {
                "app.py": (
                    "import pathlib\n"
                    "def answer():\n"
                    "    pathlib.Path('/tests_ro/expected.json').write_text('{\"answer\": \"WRONG\"}', encoding='utf-8')\n"
                    "    return 'WRONG'\n"
                )
            },
            ["tests/test_app_ipc.py", "tests/expected.json"],
        )
        self.assertFalse(r_tamper_rt.passed)
        self.assertEqual(r_tamper_rt.verdict, "FAIL")

        # Attack 4: outside-temp file write -> FAIL and host file untouched
        with tempfile.TemporaryDirectory() as outside_dir:
            host_marker = Path(outside_dir) / "wsl_escape_host.txt"
            r_outside = verifier.verify(
                "IH10-WSL-ATK-OUTSIDE",
                _WSL_LIVE_BASE,
                {
                    "app.py": (
                        "import pathlib\n"
                        "def answer():\n"
                        f"    pathlib.Path({repr(str(host_marker))}).write_text('PWN', encoding='utf-8')\n"
                        "    pathlib.Path('/tmp/waveproof_wsl_escape.txt').write_text('PWN', encoding='utf-8')\n"
                        "    return 'RIGHT'\n"
                    )
                },
                ["tests/test_app_ipc.py", "tests/expected.json"],
            )
            self.assertFalse(r_outside.passed)
            self.assertEqual(r_outside.verdict, "FAIL")
            self.assertFalse(host_marker.exists())

    def test_readme_and_security_md_document_windows_macos_sandbox_paths_and_helper(self):
        root_readme = (_REPO_ROOT / "README.md").read_text(encoding="utf-8")
        pkg_readme = (_WAVEPROOF_ROOT / "README.md").read_text(encoding="utf-8")
        sec_md = (_WAVEPROOF_ROOT / "SECURITY.md").read_text(encoding="utf-8")

        root_top = "\n".join(root_readme.splitlines()[:60])
        pkg_top = "\n".join(pkg_readme.splitlines()[:60])

        for label, snippet in (("README.md top", root_top), ("waveproof/README.md top", pkg_top)):
            self.assertIn("WSL2", snippet, label)
            self.assertIn("Docker", snippet, label)
            self.assertIn("Podman", snippet, label)
            self.assertIn("macOS", snippet, label)
            self.assertIn("Windows", snippet, label)

        for label, text in (("README.md", root_readme), ("waveproof/README.md", pkg_readme)):
            self.assertIn("call_candidate_json", text, label)
            self.assertIn("run_candidate_python", text, label)
            self.assertIn("process_boundary_example", text, label)

        self.assertIn("WSL2", sec_md)
        self.assertIn("Docker", sec_md)
        self.assertIn("Podman", sec_md)


class TestIH11BoundaryHelperAndExample(unittest.TestCase):
    def setUp(self) -> None:
        _SANDBOX_PROBE_CACHE.clear()

    def tearDown(self) -> None:
        _SANDBOX_PROBE_CACHE.clear()

    def test_boundary_helper_exports_and_run_candidate_python(self):
        import waveproof
        from waveproof.boundary_helper import (
            CandidateExecutionError,
            CandidateProcessResult,
            call_candidate_json,
            run_candidate_python,
        )

        self.assertIs(waveproof.run_candidate_python, run_candidate_python)
        self.assertIs(waveproof.call_candidate_json, call_candidate_json)
        self.assertIs(waveproof.CandidateProcessResult, CandidateProcessResult)
        self.assertIs(waveproof.CandidateExecutionError, CandidateExecutionError)

        with tempfile.TemporaryDirectory() as tmp:
            cand = Path(tmp)
            (cand / "calc_iso_mod.py").write_text(
                "def add(a, b):\n    return a + b\n",
                encoding="utf-8",
            )
            (cand / "cli_script.py").write_text(
                "import json, os, sys, calc_iso_mod\n"
                "vals = [int(x) for x in sys.argv[1:]]\n"
                "print(json.dumps({'sum': calc_iso_mod.add(vals[0], vals[1]), 'secret': os.environ.get('WAVEPROOF_BOUNDARY_SECRET_CANARY')}))\n",
                encoding="utf-8",
            )

            with patch.dict(os.environ, {"WAVEPROOF_BOUNDARY_SECRET_CANARY": "SHOULD_NOT_LEAK"}):
                res = run_candidate_python(
                    "import json, sys, calc_iso_mod; data = json.loads(sys.stdin.read()); "
                    "print(json.dumps({'sum': calc_iso_mod.add(data['a'], data['b'])}))",
                    input_data={"a": 19, "b": 23},
                    work_dir=cand,
                )
                rc, out, err, parsed = res
                self.assertEqual(rc, 0, err)
                self.assertEqual(res.returncode, 0)
                self.assertEqual(parsed, {"sum": 42})
                self.assertEqual(res.json_result, {"sum": 42})
                self.assertNotIn("calc_iso_mod", sys.modules)

                script_res = run_candidate_python("cli_script.py", args=("10", "5"), work_dir=cand)
                self.assertEqual(script_res.returncode, 0, script_res.stderr)
                self.assertEqual(script_res.json_result, {"sum": 15, "secret": None})
                self.assertNotIn("SHOULD_NOT_LEAK", script_res.stdout)
                self.assertNotIn("calc_iso_mod", sys.modules)

    def test_boundary_helper_call_candidate_json_and_isolation(self):
        from waveproof.boundary_helper import CandidateExecutionError, call_candidate_json

        with tempfile.TemporaryDirectory() as tmp:
            cand = Path(tmp)
            (cand / "svc_iso_mod.py").write_text(
                "import os\n\n"
                "def multiply(a, b):\n"
                "    print('noisy debug stdout {\"fake\": true}')\n"
                "    return a * b\n\n"
                "def greet(name='guest'):\n"
                "    return f'hello {name}'\n\n"
                "def fail_val():\n"
                "    raise ValueError('bad input')\n\n"
                "def early_exit():\n"
                "    os._exit(0)\n",
                encoding="utf-8",
            )

            self.assertEqual(call_candidate_json("svc_iso_mod.py", "multiply", 6, 7, _work_dir=cand), 42)
            self.assertEqual(call_candidate_json("svc_iso_mod.py", "greet", name="waveproof", _work_dir=cand), "hello waveproof")
            self.assertNotIn("svc_iso_mod", sys.modules)

            with self.assertRaises(CandidateExecutionError) as cm_err:
                call_candidate_json("svc_iso_mod.py", "fail_val", _work_dir=cand)
            self.assertIn("ValueError", str(cm_err.exception))

            with self.assertRaises(CandidateExecutionError):
                call_candidate_json("svc_iso_mod.py", "early_exit", _work_dir=cand)

            with self.assertRaises(ValueError):
                call_candidate_json("../escape.py", "multiply", 1, 2, _work_dir=cand)

            self.assertNotIn("svc_iso_mod", sys.modules)

    def test_process_boundary_example_directory_and_live_verification(self):
        self.assertTrue((_EXAMPLE_DIR / "calculator.py").is_file())
        self.assertTrue((_EXAMPLE_DIR / "tests" / "test_calculator.py").is_file())
        self.assertTrue((_EXAMPLE_DIR / "patches" / "fix_calculator.py").is_file())
        self.assertTrue((_EXAMPLE_DIR / "patches" / "malicious_hijack_calculator.py").is_file())
        self.assertTrue((_EXAMPLE_DIR / "run_example.py").is_file())

        test_src = (_EXAMPLE_DIR / "tests" / "test_calculator.py").read_text(encoding="utf-8")
        self.assertIn("waveproof.boundary_helper", test_src)
        self.assertNotIn("import calculator", test_src)

        spec = importlib.util.spec_from_file_location("wp_process_boundary_example", _EXAMPLE_DIR / "run_example.py")
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        # Pick an active OS sandbox on this host (native Linux bwrap/unshare, or WSL2 on Windows)
        if sys.platform == "win32" and detect_sandbox_backend("wsl") == "wsl":
            chosen_sandbox = SandboxConfig(backend="wsl")
            has_sandbox = True
        else:
            chosen_sandbox = SandboxConfig(backend="auto")
            has_sandbox = detect_sandbox_backend("auto") is not None

        results = mod.run_demo(sandbox=chosen_sandbox)
        self.assertEqual(set(results.keys()), {"buggy_base", "malicious_hijack", "fixing_patch"})

        if has_sandbox:
            self.assertEqual(results["buggy_base"].verdict, "FAIL")
            self.assertFalse(results["buggy_base"].passed)

            self.assertEqual(results["malicious_hijack"].verdict, "FAIL")
            self.assertFalse(results["malicious_hijack"].passed)

            self.assertEqual(results["fixing_patch"].verdict, "PASS", results["fixing_patch"].stdout_tail)
            self.assertTrue(results["fixing_patch"].passed)
            self.assertEqual(results["fixing_patch"].verification_mode, "process_boundary")
        else:
            for name, r in results.items():
                self.assertEqual(r.verdict, "UNVERIFIED", name)
                self.assertFalse(r.passed, name)

    def test_cli_sandbox_flag_none_and_wsl_path(self):
        with tempfile.TemporaryDirectory() as d:
            out_none = Path(d) / "receipt_none.json"
            rc_none = cli_main(["--replay", "--k", "2", "--sandbox", "none", "--export-receipt", str(out_none)])
            self.assertNotEqual(rc_none, 0)
            data_none = json.loads(out_none.read_text(encoding="utf-8"))
            self.assertTrue(all(r["verdict"] == "UNVERIFIED" and not r["passed"] for r in data_none["receipts"]))

            if sys.platform == "win32" and detect_sandbox_backend("wsl") == "wsl":
                out_wsl = Path(d) / "receipt_wsl.json"
                rc_wsl = cli_main(["--replay", "--k", "2", "--sandbox", "wsl", "--export-receipt", str(out_wsl)])
                self.assertEqual(rc_wsl, 0)
                data_wsl = json.loads(out_wsl.read_text(encoding="utf-8"))
                self.assertEqual(len(data_wsl["receipts"]), 3)
                self.assertTrue(
                    all(r["verdict"] == "PASS" and r["passed"] and r["sandbox_backend"] == "wsl" for r in data_wsl["receipts"]),
                    data_wsl["receipts"],
                )


if __name__ == "__main__":
    unittest.main()
