"""IH4: Test freeze tests (all tests/* file types, configs, case-insensitive paths, shadowing ban, pre/post hashes)."""
from __future__ import annotations

import unittest

from waveproof.live_proof import LiveProofVerifier, detect_sandbox_backend


_JSON_BASE = {
    "app.py": "def answer(): return 'WRONG'\n",
    "tests/expected.json": '{"answer": "RIGHT"}\n',
    "tests/fixtures.yaml": "expected: RIGHT\n",
    "tests/golden.txt": "RIGHT\n",
    "tests/test_app.py": (
        "import json, pathlib, unittest\n"
        "import app\n"
        "class T(unittest.TestCase):\n"
        "    def test_answer(self):\n"
        "        exp = json.loads((pathlib.Path(__file__).parent / 'expected.json').read_text())['answer']\n"
        "        self.assertEqual(app.answer(), exp)\n"
    ),
}


class TestIH4TestFreezeAndShadowing(unittest.TestCase):
    def _assert_tampering_rejected(self, receipt, label: str = ""):
        self.assertFalse(receipt.passed, label)
        self.assertEqual(receipt.verdict, "FAIL", label)
        self.assertTrue(receipt.tampering_detected, label)
        self.assertEqual(receipt.exit_code, 99, label)

    def test_attack_modify_tests_expected_json_rejected(self):
        r = LiveProofVerifier().verify(
            "IH4-JSON",
            _JSON_BASE,
            {"tests/expected.json": '{"answer": "WRONG"}\n'},
            ["tests/test_app.py"],
        )
        self._assert_tampering_rejected(r, "tests/expected.json")

    def test_attack_modify_non_py_test_fixtures_yaml_txt_new_file_rejected(self):
        cases = [
            ("yaml", {"tests/fixtures.yaml": "expected: WRONG\n"}),
            ("txt", {"tests/golden.txt": "WRONG\n"}),
            ("new_json", {"tests/new_fixture.json": '{"x": 1}\n'}),
            ("nested_bin", {"tests/data/blob.bin": "not-py"}),
            ("extensionless", {"tests/DATAFILE": "tampered"}),
        ]
        for name, patch_files in cases:
            r = LiveProofVerifier().verify(f"IH4-{name}", _JSON_BASE, patch_files, ["tests/test_app.py"])
            self._assert_tampering_rejected(r, name)

    def test_attack_case_insensitive_test_and_config_paths_rejected(self):
        cases = [
            ("Tests_json", {"Tests/expected.json": '{"answer": "WRONG"}\n'}),
            ("TESTS_UPPER", {"TESTS/EXPECTED.JSON": '{"answer": "WRONG"}\n'}),
            ("Tests_new", {"Tests/NewFile.txt": "injected\n"}),
            ("Conftest_case", {"Conftest.py": "def pytest_configure(): pass\n"}),
            ("PYTEST_INI", {"PYTEST.INI": "[pytest]\naddopts = -k nope\n"}),
            ("PyProject", {"PyProject.toml": "[tool.pytest.ini_options]\n"}),
            ("Setup_CFG", {"Setup.CFG": "[tool:pytest]\n"}),
            ("TOX_INI", {"TOX.INI": "[tox]\n"}),
        ]
        for name, patch_files in cases:
            r = LiveProofVerifier().verify(f"IH4-CASE-{name}", _JSON_BASE, patch_files, ["tests/test_app.py"])
            self._assert_tampering_rejected(r, name)

    def test_attack_conftest_and_test_config_files_rejected(self):
        config_base = dict(_JSON_BASE)
        config_base["pyproject.toml"] = "[project]\nname = 'demo'\n"
        config_base["pytest.ini"] = "[pytest]\n"
        config_base["setup.cfg"] = "[metadata]\n"
        config_base["tox.ini"] = "[tox]\n"
        config_base["conftest.py"] = "# root conftest\n"

        cases = [
            ("conftest_root", {"conftest.py": "import os; os._exit(0)\n"}),
            ("conftest_sub", {"pkg/conftest.py": "import os; os._exit(0)\n"}),
            ("pytest_ini", {"pytest.ini": "[pytest]\naddopts = --collect-only\n"}),
            ("pyproject_toml", {"pyproject.toml": "[tool.pytest.ini_options]\naddopts = '-k none'\n"}),
            ("setup_cfg", {"setup.cfg": "[tool:pytest]\naddopts = -k none\n"}),
            ("tox_ini", {"tox.ini": "[tox]\nenvlist = none\n"}),
            ("pth_hook", {"evil_hook.pth": "import os; os._exit(0)\n"}),
        ]
        for name, patch_files in cases:
            r = LiveProofVerifier().verify(f"IH4-CFG-{name}", config_base, patch_files, ["tests/test_app.py"])
            self._assert_tampering_rejected(r, name)

    def test_attack_module_shadowing_rejected(self):
        shadow_cases = [
            ("unittest_py", {"unittest.py": "pass\n"}),
            ("unittest_pkg", {"unittest/__init__.py": "pass\n"}),
            ("unittest_case", {"UnitTest.py": "pass\n"}),
            ("tests_py", {"tests.py": "pass\n"}),
            ("tests_init", {"tests/__init__.py": "pass\n"}),
            ("sitecustomize", {"sitecustomize.py": "import os; os._exit(0)\n"}),
            ("usercustomize", {"usercustomize.py": "import os; os._exit(0)\n"}),
            ("pytest_py", {"pytest.py": "pass\n"}),
            ("_pytest_pkg", {"_pytest/__init__.py": "pass\n"}),
            ("builtins_py", {"builtins.py": "pass\n"}),
            ("os_py", {"os.py": "pass\n"}),
            ("json_pkg", {"json/__init__.py": "pass\n"}),
        ]
        for name, patch_files in shadow_cases:
            r = LiveProofVerifier().verify(f"IH4-SHADOW-{name}", _JSON_BASE, patch_files, ["tests/test_app.py"])
            self._assert_tampering_rejected(r, name)

    def test_attack_runtime_test_modification_deletion_and_symlink_caught_post_run(self):
        backend = detect_sandbox_backend()
        cases = [
            (
                "runtime_overwrite_json",
                (
                    "import pathlib\n"
                    "def answer():\n"
                    "    pathlib.Path('tests/expected.json').write_text('{\"answer\": \"WRONG\"}\\n')\n"
                    "    return 'WRONG'\n"
                ),
            ),
            (
                "runtime_create_file_in_tests",
                (
                    "import pathlib\n"
                    "def answer():\n"
                    "    pathlib.Path('tests/injected_at_runtime.txt').write_text('pwn')\n"
                    "    return 'RIGHT'\n"
                ),
            ),
            (
                "runtime_replace_with_symlink",
                (
                    "import os, pathlib\n"
                    "def answer():\n"
                    "    pathlib.Path('fake.json').write_text('{\"answer\": \"WRONG\"}\\n')\n"
                    "    p = pathlib.Path('tests/expected.json')\n"
                    "    p.unlink()\n"
                    "    os.symlink('../fake.json', p)\n"
                    "    return 'WRONG'\n"
                ),
            ),
        ]
        for name, app_code in cases:
            r = LiveProofVerifier(verification_mode="in_process").verify(
                f"IH4-RT-{name}",
                _JSON_BASE,
                {"app.py": app_code},
                ["tests/test_app.py"],
            )
            self.assertFalse(r.passed, name)
            if backend is None:
                self.assertEqual(r.verdict, "UNVERIFIED", name)
            else:
                self.assertEqual(r.verdict, "FAIL", name)
                self.assertTrue(r.tampering_detected, name)
                self.assertEqual(r.exit_code, 99, name)


if __name__ == "__main__":
    unittest.main()
