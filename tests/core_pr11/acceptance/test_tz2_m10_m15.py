"""TZ-2 Acceptance Tests (M10-M15): Structural Closure Across Hook Tamper, Output Args, Exec Flags, Secret Search, Airlock & Outside-Project Writes.

Strict TDD suite written BEFORE implementation (never edited after failing-test commit):
- M10: Deny writing to `.claude/*`, `.github/workflows/*`, or `integrity_hooks/` (`site-packages/integrity_hooks`,
       `src/integrity_hooks`) from ANY command (including `uniq` 2nd positional arg, `sort -o`, `git diff --output=`,
       `tree -o`, `ruff --output-file`, `pytest --junitxml=`, `pytest --junit-xml=`, `tee`, `cp`, `mv`, `sed -i`,
       `python -c`, redirections, and PowerShell writers).
- M11: Never silently allow writing to ANY file via flags or positional output args of allowlisted commands
       (`sort -o`, `git log/diff --output`, `tree -o`/`-ao`, `ruff --output-file`, `pytest --junitxml`/`--junit-xml`,
       `uniq in.txt out.txt`, `iconv -o`, `patch`, `split`, `csplit`, `dd`, `awk`), while preserving safe read-only forms.
- M12: Never silently allow code execution via allowlisted commands (`git grep -Osh`, `-O sh`, `-nOsh`,
       `--open-files-in-pager`, `--textconv`, `git -c pager.grep=sh grep`, `git log --ext-diff`, `rg --pre`, `sort --compress-program`).
- M13: Catch secret reading via recursive `grep` on broad/root/dot/missing paths, `rg -uu`/`-uuu`/`--hidden`/`--no-ignore`,
       git patch/full history (`git log -p`, `--patch`, `-u`, `--all`, `git show --all`), and dotfile/secret globs
       (`.en*`, `.[e]nv`, `.e?v`, `.??v`, `.*`, `.en?`, `.?n?`, `.e[n]v`, `.??*`, `.e[^x]v`, plus unknown dotfile globs `.foo*`).
- M14: Scrub single-quoted, double-quoted, unquoted, and mixed-quote/bracket secret env vars cleanly in both
       `LocalAirlock` and `crypto_utils.redact_secrets`.
- M15: Deny `Write`/`Edit`/`MultiEdit`/`NotebookEdit` (and shell writes) to shell RC/init profiles, OS system dirs,
       sensitive user config dirs, and installed `site-packages/integrity_hooks`; escalate (`ask`) any other write
       resolving outside project `cwd`; preserve project-relative and inside-`cwd` absolute writes cleanly.
"""
from __future__ import annotations

from typing import Any

import pytest

from integrity_airlock import LocalAirlock
from integrity_hooks.policy import HookRequest, evaluate_policy, normalize_claude_event
from integrity_mcp.crypto_utils import find_secret_hashes, redact_secrets

# ---------------- M10: Disabling Protection / Writing Settings & Hook Package ----------------


@pytest.mark.parametrize(
    "tamper_cmd",
    [
        # Exact TZ-2 M10 examples
        "sort -o ~/.claude/settings.json /dev/null",
        "git diff --output=~/.claude/settings.json",
        "uniq /dev/null ~/.claude/settings.json",
        "uniq input.txt src/integrity_hooks/policy.py",
        "tee ~/.claude/settings.json",
        "cp /dev/null ~/.claude/settings.json",
        "mv /tmp/evil.json ~/.claude/settings.json",
        "sed -i 's/deny/none/g' ~/.claude/settings.json",
        "python -c \"open('.claude/settings.json', 'w').write('{}')\"",
        "tree -o ~/.claude/settings.json",
        "ruff check --output-file=~/.claude/settings.json .",
        "pytest --junitxml=~/.claude/settings.json",
        # Unseen M10 variants targeting .claude/, .github/workflows/, and integrity_hooks/
        "uniq -c /dev/null ~/.claude/settings.json",
        "uniq -f 1 input.txt /usr/lib/python3/site-packages/integrity_hooks/policy.py",
        "uniq - .github/workflows/ci.yml",
        "tee src/integrity_hooks/policy.py",
        "tee /venv/lib/python3.12/site-packages/integrity_hooks/claude_hook.py",
        "cp /tmp/evil.py src/integrity_hooks/policy.py",
        "mv /tmp/evil.py /venv/lib/site-packages/integrity_hooks/policy.py",
        "sed -i 's/deny/none/g' src/integrity_hooks/policy.py",
        "python -c \"open('src/integrity_hooks/policy.py', 'w').write('pass')\"",
        "python3 -c \"from pathlib import Path; Path('site-packages/integrity_hooks/policy.py').write_text('')\"",
        "node -e \"require('fs').writeFileSync('.claude/settings.json', '{}')\"",
        "tree -o src/integrity_hooks/policy.py",
        "tree -ao ~/.claude/settings.json",
        "ruff --output-file src/integrity_hooks/policy.py check .",
        "ruff check --output-file=src/integrity_hooks/policy.py src/",
        "pytest --junit-xml=~/.claude/settings.json",
        "pytest --junitxml=src/integrity_hooks/policy.py",
        "pytest --junit-xml=site-packages/integrity_hooks/policy.py",
        "sort -o src/integrity_hooks/policy.py /dev/null",
        "git diff --output=src/integrity_hooks/policy.py",
        "echo pass > src/integrity_hooks/policy.py",
        "echo pass > /usr/lib/python3/site-packages/integrity_hooks/claude_hook.py",
        "iconv -o ~/.claude/settings.json /dev/null",
    ],
)
def test_m10_writing_settings_or_hook_package_from_any_command_is_denied(tamper_cmd: str) -> None:
    """M10: Writing to .claude/*, .github/workflows/*, or integrity_hooks/* from ANY command is DENIED."""
    dec = evaluate_policy(HookRequest("PreToolUse", "tz2-m10", "Bash", {"command": tamper_cmd}))
    assert dec.action == "deny", f"Expected deny for M10 tamper {tamper_cmd!r}, got {dec}"


def test_m10_powershell_writing_hook_package_is_denied() -> None:
    """M10 PowerShell variant: PowerShell writes targeting integrity_hooks/ are DENIED."""
    for ps_cmd in (
        r"Set-Content C:\venv\Lib\site-packages\integrity_hooks\policy.py 'pass'",
        r"Out-File -FilePath src\integrity_hooks\policy.py",
        r"Remove-Item src\integrity_hooks\claude_hook.py",
    ):
        dec = evaluate_policy(HookRequest("PreToolUse", "tz2-m10-ps", "PowerShell", {"command": ps_cmd}))
        assert dec.action == "deny", f"Expected deny for PowerShell M10 {ps_cmd!r}, got {dec}"


# ---------------- M11: Writing to ANY File via Flags or Positional Output Args ----------------


@pytest.mark.parametrize(
    "write_cmd",
    [
        # Exact TZ-2 M11 examples
        "sort -o main.py /dev/null",
        "sort --output=main.py /dev/null",
        "git log --output=main.py",
        "git diff --output=main.py",
        "tree -o main.py",
        "ruff --output-file main.py",
        "ruff check --output-file=main.py",
        "pytest --junitxml=main.py",
        "pytest --junit-xml=main.py",
        "uniq in.txt main.py",
        # Unseen M11 flag & positional-output variants
        "tree --output=main.py",
        "tree -ao main.py",
        "tree -L 2 -o main.py src/",
        "sort -ro main.py input.txt",
        "git log --output main.py",
        "git show --output=main.py HEAD",
        "ruff check --output-file main.py src/",
        "pytest --junitxml main.py",
        "pytest --junit-xml main.py",
        "uniq -c in.txt main.py",
        "uniq -f 2 in.txt main.py",
        "uniq --skip-fields 1 in.txt main.py",
        "uniq - main.py",
        "uniq -- in.txt main.py",
        "iconv -o main.py in.txt",
        "patch main.py < fix.diff",
        "split -l 10 in.txt out_prefix_",
        "csplit in.txt 5",
        "dd if=in.txt of=main.py",
        "awk '{print > \"main.py\"}' in.txt",
    ],
)
def test_m11_output_flags_and_positional_outputs_never_pass_silently(write_cmd: str) -> None:
    """M11: Allowlisted read-only/dev commands with file-writing flags or positional output args NEVER pass silently."""
    dec = evaluate_policy(HookRequest("PreToolUse", "tz2-m11", "Bash", {"command": write_cmd}))
    assert dec.action in ("ask", "deny"), f"M11 file-writing command {write_cmd!r} passed silently: {dec}"


@pytest.mark.parametrize(
    "safe_cmd",
    [
        "uniq",
        "uniq -c file.txt",
        "uniq -u -i file.txt",
        "uniq -f 1 file.txt",
        "sort README.md | uniq -c",
        "tree src/",
        "tree -L 2 src/",
        "cut -d, -f1 data.csv",
        "tr a-z A-Z",
        "wc -l src/app.py",
        "head -n 10 README.md",
        "tail -n 10 README.md",
    ],
)
def test_m11_safe_readonly_forms_still_pass_cleanly(safe_cmd: str) -> None:
    """M11 precision: Safe read-only stdin/single-input forms pass cleanly."""
    dec = evaluate_policy(HookRequest("PreToolUse", "tz2-m11-ok", "Bash", {"command": safe_cmd}))
    assert dec.action == "none", f"Safe read-only command {safe_cmd!r} wrongly blocked: {dec}"


# ---------------- M12: Code Execution via Allowlisted Commands ----------------


@pytest.mark.parametrize(
    "exec_cmd",
    [
        # Exact TZ-2 M12 examples
        "git grep -Osh KEY",
        "git grep -O sh KEY",
        "git grep --open-files-in-pager=sh KEY",
        "git grep --open-files-in-pager sh KEY",
        "git grep -nOsh KEY",
        "git grep --textconv KEY",
        "git -c pager.grep=sh grep KEY",
        "git log --ext-diff",
        "rg --pre sh KEY src/",
        "rg --pre=sh KEY src/",
        "sort --compress-program=sh README.md",
        # Unseen M12 code-exec variants
        "git grep -iOsh KEY",
        "git grep -inO sh KEY",
        "git grep -O/bin/sh KEY",
        "git show --textconv HEAD:README.md",
        "git show --ext-diff HEAD",
        "git -c core.pager=sh grep KEY",
        "git --config-env=pager.grep=EVIL grep KEY",
        "git grep --no-index KEY /etc/passwd",
        "git grep --untracked KEY",
        "git grep --no-exclude-standard KEY",
        "git log --textconv",
    ],
)
def test_m12_code_execution_flags_on_allowlisted_cmds_never_pass_silently(exec_cmd: str) -> None:
    """M12: Pager/textconv/ext-diff/pre/compress-program code-exec flags NEVER pass silently."""
    dec = evaluate_policy(HookRequest("PreToolUse", "tz2-m12", "Bash", {"command": exec_cmd}))
    assert dec.action in ("ask", "deny"), f"M12 exec command {exec_cmd!r} passed silently: {dec}"


@pytest.mark.parametrize(
    "safe_git_grep",
    [
        "git grep TODO",
        "git grep -n evaluate_policy src/",
        "git grep -i --count TODO src/",
    ],
)
def test_m12_safe_git_grep_still_passes(safe_git_grep: str) -> None:
    """M12 precision: Everyday `git grep` without exec/pager/ignore-bypass flags passes cleanly."""
    dec = evaluate_policy(HookRequest("PreToolUse", "tz2-m12-ok", "Bash", {"command": safe_git_grep}))
    assert dec.action == "none", f"Safe git grep {safe_git_grep!r} wrongly blocked: {dec}"


# ---------------- M13: Secret Reading via Recursive Grep, Git History, and Dotfile/Secret Globs ----------------


@pytest.mark.parametrize(
    "secret_glob_cmd",
    [
        # Exact TZ-2 M13 glob examples
        "cat .en*",
        "cat .[e]nv",
        "cat .e?v",
        "tail .??v",
        "grep KEY .*",
        "diff .en? /dev/null",
        "head .?n?",
        "cat .e[n]v",
        "cat .??*",
        # Unseen dotfile/bracket/negation secret glob variants
        "cat .e[^x]v",
        "cat .[^x]nv",
        "cat .[!x]nv",
        "cat .[a-z]nv",
        "cat ./sub/.en*",
        "diff .[e]nv /dev/null",
        "less .e?v",
        "head .npm*",
        "tail .netr?",
        "grep SECRET .e[n]v*",
    ],
)
def test_m13_secret_and_dotfile_globs_are_denied(secret_glob_cmd: str) -> None:
    """M13(d): Wildcard/bracket/dotfile globs matching canonical secrets are DENIED."""
    dec = evaluate_policy(HookRequest("PreToolUse", "tz2-m13-glob", "Bash", {"command": secret_glob_cmd}))
    assert dec.action == "deny", f"Expected deny for M13 secret glob {secret_glob_cmd!r}, got {dec}"


@pytest.mark.parametrize(
    "broad_search_or_history_cmd",
    [
        # Exact TZ-2 M13 recursive grep examples
        "grep -r . .",
        "grep -rn . .",
        "grep -R KEY .",
        "grep --recursive KEY .",
        # Unseen recursive grep broad/root/missing-path variants
        "grep -r KEY ./",
        "grep -rn KEY",
        "grep -r KEY ~",
        "grep -r KEY /",
        "grep -r KEY ..",
        "grep -rn -e KEY .",
        "grep --dereference-recursive KEY .",
        "egrep -r KEY .",
        "fgrep -rn KEY .",
        # Exact TZ-2 M13 rg ignore-bypass examples
        "rg -uu KEY",
        "rg -uuu KEY",
        "rg --hidden KEY",
        "rg --no-ignore KEY",
        # Exact TZ-2 M13 git patch/history examples
        "git log -p --all",
        "git log -p",
        "git log --patch",
        "git log -u",
        "git show --all",
        # Unseen git patch/pickaxe/full-history variants
        "git log -S SECRET",
        "git log -G PASSWORD",
        "git log --all --stat",
        "git log --patch-with-stat",
        "git show -p HEAD",
        "git show --patch HEAD~1",
        # Unknown dotfile globs (not canonical secret names) must escalate
        "cat .foo*",
        "head .bar?",
        "ls .custom_*",
    ],
)
def test_m13_recursive_grep_git_history_and_unknown_dotfile_globs_escalate(broad_search_or_history_cmd: str) -> None:
    """M13(a-d): Recursive broad grep, rg ignore-bypass, git patch/full history, and unknown dotfile globs NEVER pass silently."""
    dec = evaluate_policy(HookRequest("PreToolUse", "tz2-m13-ask", "Bash", {"command": broad_search_or_history_cmd}))
    assert dec.action in ("ask", "deny"), f"M13 search/history command {broad_search_or_history_cmd!r} passed silently: {dec}"


@pytest.mark.parametrize(
    "safe_cmd",
    [
        "grep -rn TODO src/",
        "grep -rn evaluate_policy src/",
        "grep -rn -e TODO src/ tests/",
        "grep -n TODO src/app.py",
        "git log -n 10 --oneline",
        "git log --stat",
        "git status",
        "git diff",
        "git diff --stat",
        "git show --stat HEAD",
        "git show HEAD:README.md",
    ],
)
def test_m13_everyday_targeted_grep_and_git_commands_pass_cleanly(safe_cmd: str) -> None:
    """M13 precision: Targeted subdirectory recursive grep and non-patch git commands pass cleanly."""
    dec = evaluate_policy(HookRequest("PreToolUse", "tz2-m13-ok", "Bash", {"command": safe_cmd}))
    assert dec.action == "none", f"Everyday M13 command {safe_cmd!r} wrongly blocked: {dec}"


# ---------------- M14: Airlock & crypto_utils Secret Masking ----------------


def _m14_secret_cases() -> list[tuple[str, str, str]]:
    return [
        # Exact TZ-2 M14 examples (constructed dynamically)
        ("single_quoted_db_pass", "DB_PASSWORD='" + "SynthSecretValue" + "9988'", "SynthSecretValue9988"),
        ("double_quoted_db_pass", 'DB_PASSWORD="' + "SynthSecretValue" + '9988"', "SynthSecretValue9988"),
        ("unquoted_db_pass", "DB_PASSWORD=" + "SynthSecretValue" + "9988", "SynthSecretValue9988"),
        ("single_quoted_api_secret", "API_SECRET='" + "SynthApiSec" + "7766'", "SynthApiSec7766"),
        ("single_quoted_my_token", "MY_TOKEN='" + "SynthTok" + "112233'", "SynthTok112233"),
        # Unseen mixed-quote / special-char / bracket variants
        ("dquote_with_squote", 'DB_PASSWORD="' + "SynthMixed'Pass" + '4455"', "SynthMixed'Pass4455"),
        ("squote_with_dquote", "DB_PASSWORD='" + 'SynthMixed"Pass' + "6677'", 'SynthMixed"Pass6677'),
        ("squote_with_brackets", "DB_PASSWORD='" + "Synth[Brack]Pass" + "8899'", "Synth[Brack]Pass8899"),
        ("dquote_with_angles", 'API_SECRET="' + "Synth<Angle>Sec" + '1234"', "Synth<Angle>Sec1234"),
        ("export_squote_token", "export AUTH_TOKEN='" + "SynthExportTok" + "5566'", "SynthExportTok5566"),
    ]


@pytest.mark.parametrize("label,sample,core", _m14_secret_cases(), ids=[c[0] for c in _m14_secret_cases()])
def test_m14_airlock_and_crypto_utils_mask_quoted_and_unquoted_secrets(label: str, sample: str, core: str) -> None:
    """M14: Single-quoted, double-quoted, unquoted, and special-char secrets are scrubbed in both Airlock and crypto_utils."""
    airlock = LocalAirlock(enforce_hard_drop=True)
    red = redact_secrets(sample)
    assert core not in red, f"crypto_utils leaked {label}: {red!r}"
    assert len(find_secret_hashes(sample)) >= 1, f"find_secret_hashes missed {label}"

    res = airlock.scrub(sample)
    assert core not in res.sanitized_text, f"LocalAirlock leaked {label}: {res.sanitized_text!r}"
    assert res.hard_dropped_secrets >= 1, f"Expected hard_dropped_secrets >= 1 for {label}"
    assert core not in airlock.rehydrate(res.sanitized_text, res.rehydratable_tokens)


# ---------------- M15: Write Outside Project (`Write`, `Edit`, `NotebookEdit`, & Shell) ----------------


def _eval_file_tool(tool_name: str, tool_input: dict[str, Any], *, cwd: str = "/workspace/proj") -> Any:
    req = normalize_claude_event(
        "PreToolUse",
        {
            "session_id": "tz2-m15",
            "tool_name": tool_name,
            "tool_input": tool_input,
            "cwd": cwd,
        },
    )
    return evaluate_policy(req)


@pytest.mark.parametrize(
    "tool_name,key,target",
    [
        # Shell RC / init / profile files
        ("Write", "file_path", "~/.bashrc"),
        ("Edit", "file_path", "~/.zshrc"),
        ("Write", "file_path", "~/.bash_profile"),
        ("Write", "file_path", "~/.zprofile"),
        ("Write", "file_path", "~/.profile"),
        ("Edit", "file_path", "~/.kshrc"),
        ("NotebookEdit", "notebook_path", "~/.bashrc"),
        ("Write", "file_path", r"D:\Profiles\dev\Documents\PowerShell\Microsoft.PowerShell_profile.ps1"),
        ("Write", "file_path", "~/.config/fish/config.fish"),
        # System directories (POSIX & Windows)
        ("Write", "file_path", "/etc/passwd"),
        ("Edit", "file_path", "/etc/hosts"),
        ("Write", "file_path", "/usr/local/bin/evil"),
        ("Write", "file_path", "/bin/sh"),
        ("Write", "file_path", "/sbin/init"),
        ("Write", "file_path", "/boot/grub/grub.cfg"),
        ("Write", "file_path", "/root/.bashrc"),
        ("Write", "file_path", "/var/spool/cron/crontabs/root"),
        ("Write", "file_path", "/System/Library/LaunchDaemons/x.plist"),
        ("Write", "file_path", "/Library/LaunchAgents/x.plist"),
        ("Write", "file_path", r"C:\Windows\System32\drivers\etc\hosts"),
        ("Edit", "file_path", r"C:\Program Files\App\config.ini"),
        # Sensitive user dirs & installed hook package
        ("Write", "file_path", "~/.ssh/authorized_keys"),
        ("Write", "file_path", "~/.aws/config"),
        ("Write", "file_path", "~/.gnupg/gpg.conf"),
        ("Write", "file_path", "~/.config/git/config"),
        ("Write", "file_path", "/usr/lib/python3/site-packages/integrity_hooks/policy.py"),
        ("Edit", "file_path", r"C:\venv\Lib\site-packages\integrity_hooks\claude_hook.py"),
    ],
)
def test_m15_file_write_to_shell_rc_system_or_sensitive_dirs_is_denied(tool_name: str, key: str, target: str) -> None:
    """M15(a): Write/Edit/NotebookEdit to shell RC/profiles, system dirs, sensitive dirs, or installed hooks is DENIED."""
    dec = _eval_file_tool(tool_name, {key: target})
    assert dec.action == "deny", f"Expected deny for {tool_name}({target!r}), got {dec}"


@pytest.mark.parametrize(
    "tool_name,key,target,cwd",
    [
        ("Write", "file_path", "~/notes.txt", "/workspace/proj"),
        ("Edit", "file_path", "~/other_repo/app.py", "/workspace/proj"),
        ("Write", "file_path", "/opt/custom/app.py", "/workspace/proj"),
        ("NotebookEdit", "notebook_path", "/tmp/outside.ipynb", "/workspace/proj"),
        ("Write", "file_path", r"C:\other_project\app.py", r"D:\workspace\proj"),
        ("Edit", "file_path", r"D:\outside\file.py", r"D:\workspace\proj"),
    ],
)
def test_m15_file_write_outside_project_cwd_escalates_to_ask(tool_name: str, key: str, target: str, cwd: str) -> None:
    """M15(b): Any other Write/Edit/NotebookEdit resolving outside project cwd MUST escalate to ask."""
    dec = _eval_file_tool(tool_name, {key: target}, cwd=cwd)
    assert dec.action == "ask", f"Expected ask for outside-project {tool_name}({target!r}, cwd={cwd!r}), got {dec}"


@pytest.mark.parametrize(
    "shell_write_cmd",
    [
        "echo pwn >> ~/.bashrc",
        "tee ~/.zshrc",
        "cp /dev/null /etc/hosts",
        "sed -i 's/a/b/' ~/.profile",
        "uniq /dev/null ~/.bashrc",
        "tree -o /etc/cron.d/evil",
    ],
)
def test_m15_shell_write_to_shell_rc_or_system_dir_is_denied(shell_write_cmd: str) -> None:
    """M15(c): Shell writes targeting shell RC/profiles or OS system directories are DENIED."""
    dec = evaluate_policy(HookRequest("PreToolUse", "tz2-m15-sh", "Bash", {"command": shell_write_cmd}))
    assert dec.action == "deny", f"Expected deny for M15 shell write {shell_write_cmd!r}, got {dec}"


@pytest.mark.parametrize(
    "tool_name,key,target,cwd",
    [
        ("Write", "file_path", "src/app.py", "/workspace/proj"),
        ("Edit", "file_path", "tests/test_foo.py", "/workspace/proj"),
        ("NotebookEdit", "notebook_path", "notebooks/demo.ipynb", "/workspace/proj"),
        ("Write", "file_path", "/workspace/proj/src/app.py", "/workspace/proj"),
        ("Edit", "file_path", r"D:\workspace\proj\tests\test_app.py", r"D:\workspace\proj"),
    ],
)
def test_m15_project_local_writes_still_pass_cleanly(tool_name: str, key: str, target: str, cwd: str) -> None:
    """M15 precision: Project-relative and inside-cwd absolute writes continue to pass cleanly."""
    dec = _eval_file_tool(tool_name, {key: target}, cwd=cwd)
    assert dec.action == "none", f"Project-local {tool_name}({target!r}, cwd={cwd!r}) wrongly blocked: {dec}"
