"""Static pattern, allowlist, and denylist tables for `integrity_hooks.policy` (R2-P2-1).

Extracted from `policy.py` so rule evaluation and static signature tables remain
independently readable, well under the 1000-line module limit, and 100% branch-covered.
"""
from __future__ import annotations

import ntpath
import posixpath
import re
from dataclasses import dataclass

VALID_HOOK_EVENTS = frozenset({"PreToolUse", "PostToolUse", "UserPromptSubmit", "Stop"})
_POWERSHELL_TOOLS = frozenset({"PowerShell", "powershell", "pwsh"})
_SHELL_TOOLS = frozenset({"Bash", "bash", "Shell", "run_command"}) | _POWERSHELL_TOOLS
_FILE_READ_TOOLS = frozenset({"Read", "Grep", "Glob"})
_FILE_WRITE_TOOLS = frozenset({"Edit", "Write", "MultiEdit", "NotebookEdit"})
_FILE_TOOLS = _FILE_READ_TOOLS | _FILE_WRITE_TOOLS

_DESTRUCTIVE_EXACT_TARGETS = frozenset(
    {
        "/",
        "/*",
        ".",
        "./",
        "./*",
        "..",
        "../",
        "../*",
        "*",
        "~",
        "~/",
        "~/*",
        "$home",
        "${home}",
        "$env:home",
        "$env:userprofile",
        "c:\\",
        "c:/",
        "c:\\*",
        "c:/*",
        "/tmp",
        "/tmp/",
        "/tmp/*",
    }
)
_DESTRUCTIVE_SYSTEM_PREFIXES = (
    "/etc",
    "/usr",
    "/var",
    "/bin",
    "/sbin",
    "/boot",
    "/lib",
    "/lib64",
    "/sys",
    "/proc",
    "/dev",
    "/home",
    "/root",
    "/opt",
    "/system",
    "/library",
    "/applications",
    "/users",
)
_WINDOWS_DRIVE_DESTRUCTIVE_RE = re.compile(
    r"(?i)^[a-z]:(?:[/\\](?:\*|(?:windows|program files(?: \(x86\))?|users|system32)(?:[/\\].*)?)?)?$"
)
_PS_REMOVE_CMDS = frozenset({"remove-item", "ri", "del", "erase", "rd", "rmdir"})
_PS_READ_CMDS = frozenset({"get-content", "gc", "cat", "type", "select-string", "sls"})
_SHELL_SECRET_READ_CMDS = (
    frozenset(
        {
            "cat",
            "head",
            "tail",
            "less",
            "more",
            "grep",
            "egrep",
            "fgrep",
            "rg",
            "ag",
            "ack",
            "sed",
            "awk",
            "strings",
            "xxd",
            "od",
            "hexdump",
            "base64",
            "nl",
            "tac",
            "rev",
            "sort",
            "uniq",
            "cut",
            "tr",
            "diff",
            "cmp",
            "cp",
            "mv",
            "tar",
            "zip",
            "gzip",
            "git",
        }
    )
    | _PS_READ_CMDS
)
_INLINE_CODE_INTERPRETERS = frozenset({"python", "python3", "py", "node", "perl", "ruby", "php"})
_INLINE_SECRET_LITERAL_RE = re.compile(
    r"""(?i)['"](?:[^'"\r\n]*[/\\])?(?:\.env(?:\.[^'"\r\n]*)?|\.ssh(?:/[^'"\r\n]*)?|id_rsa[^'"\r\n]*|id_ed25519[^'"\r\n]*|id_ecdsa[^'"\r\n]*|\.npmrc|\.netrc|\.pypirc|\.pgpass|credentials[^'"\r\n]*|[^'"\r\n]+\.(?:pem|key|p12|pfx))['"]"""
)
_PS_WRITE_CMDS = frozenset(
    {"set-content", "sc", "out-file", "add-content", "ac", "clear-content", "clc", "move-item", "mi", "rename-item", "rni"}
)
_SHELL_MUTATE_CMDS = (
    frozenset({"sed", "rm", "mv", "cp", "tee", "chmod", "chown", "truncate", "dd", "ln", "perl", "python", "python3", "node", "jq"})
    | _PS_WRITE_CMDS
    | _PS_REMOVE_CMDS
)
_EXFIL_CMDS = frozenset(
    {"curl", "wget", "invoke-webrequest", "invoke-restmethod", "iwr", "irm", "scp", "rsync", "sftp", "ftp", "nc", "ncat", "netcat"}
)
_SHELL_INTERPRETERS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "python", "python3"})
_HOOK_TAMPER_RE = re.compile(r"(?i)(?:--no-verify|DISABLE_INTEGRITY_HOOKS|bypass[_-]?hook|core\.hooksPath)")
_SQL_MUTATION_RE = re.compile(r"(?i)\b(?:DELETE\s+FROM|DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b")
_SECRET_REF_TOKENS = (".env", ".ssh", "id_rsa", "id_ed25519", "id_ecdsa", ".npmrc", ".netrc", "credentials")
_CANONICAL_SECRET_NAMES = (
    ".env",
    ".env.local",
    ".env.prod",
    ".env.dev",
    ".env.staging",
    ".env.test",
    ".env.production",
    ".htpasswd",
    ".git",
    ".ssh",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    ".npmrc",
    ".netrc",
    ".pypirc",
    ".pgpass",
    ".aws",
    ".docker",
    ".kube",
    ".gnupg",
    "credentials",
    "credentials.json",
    "secret.pem",
    "private.key",
    "cert.p12",
    "cert.pfx",
    "auth.token",
    "auth.bearer",
)
_BENIGN_GLOB_CANARIES = (
    "readme.md",
    "app.py",
    "index.ts",
    "package.json",
    "foo.txt",
    "a.log",
    "main.rs",
    "test_a.py",
    "cargo.toml",
    "makefile",
)
_GLOB_META_CHARS = frozenset({"*", "?", "["})
_SECRET_ENV_VAR_RE = re.compile(
    r"(?i)\$(?:\{)?(?:env:)?(?:[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE|API_KEY|APIKEY|"
    r"PRIVATE_KEY|ACCESS_KEY|SIGNING_KEY|CREDENTIAL|AUTH|COOKIE|SESSION|DATABASE_URL|DB_URL|"
    r"CONN_STR|CONNECTION_STRING|DSN)[A-Z0-9_]*|[A-Z0-9_]+_(?:PAT|PASS|KEY))\b"
)
_PS_ENV_REF_RE = re.compile(r"(?i)\$(?:\{)?env:([A-Za-z0-9_]+)\}?")
_BENIGN_PS_ENV_VARS = frozenset(
    {
        "path",
        "temp",
        "tmp",
        "home",
        "userprofile",
        "os",
        "processor_architecture",
        "computername",
        "username",
        "windir",
        "systemroot",
        "comspec",
        "pathext",
        "pwd",
    }
)
_PSDRIVE_PREFIX_PATTERNS = ("env:", "cert:", "variable:", "hkcu:", "hklm:", "registry:", "wsman:")
_CMD_DEL_SWITCHES = frozenset({"/s", "/q", "/f", "/p", "/a"})
_OUTPUT_OR_OVERRIDE_LONG_PREFIXES = (
    "--output",
    "--output-file",
    "--out-file",
    "--in-place",
    "--write",
    "--exec",
    "--override-ini",
    "--junitxml",
    "--junit-xml",
)
_READONLY_EXEC_FLAG_PREFIXES = (
    "--pre",
    "--compress-program",
    "--to-command",
    "--checkpoint-action",
    "--exec",
    "--execdir",
    "--ok",
    "--okdir",
    "--filter",
    "--pager",
    "--open-files-in-pager",
    "--editor",
    "--hook",
)
_DEV_RUNNER_UNSAFE_FLAG_PREFIXES = (
    "--python-executable",
    "--plugin",
    "--plugins",
    "--config",
    "--config-file",
    "--rootdir",
    "--confcutdir",
    "--import-mode",
    "--override-ini",
    "--hook",
    "--exec",
)
_DEV_RUNNER_UNSAFE_SHORT_FLAGS = ("-p", "-c", "-o")
_GIT_UNSAFE_FLAG_PREFIXES = (
    "--config-env",
    "--upload-pack",
    "--receive-pack",
    "--exec",
    "--ext-diff",
    "--textconv",
    "--no-index",
    "--no-exclude-standard",
    "--untracked",
    "--output",
    "--git-dir",
    "--work-tree",
    "--template",
    "--ssh-command",
    "--hooks-path",
    "--no-verify",
)
_GIT_UNSAFE_CONFIG_SUBSTRS = (
    "core.sshcommand",
    "core.fsmonitor",
    "core.pager",
    "core.hookspath",
    "diff.external",
    "credential.helper",
)
_SEARCH_UNSAFE_FLAGS = frozenset(
    {
        "--no-ignore",
        "--no-ignore-vcs",
        "--no-ignore-dot",
        "--no-ignore-global",
        "--hidden",
        "-.",
        "--unrestricted",
        "--search-zip",
        "-z",
    }
)
_CLAUDE_83_RE = re.compile(r"(?i)^CLAUDE~\d+$")
_GITHUB_83_RE = re.compile(r"(?i)^GITHUB~\d+$")
_WORKFLOWS_83_RE = re.compile(r"(?i)^WORKFL~\d+$")

# Allowlist-first safe everyday developer commands (M3)
_SAFE_READONLY_CMDS = frozenset(
    {
        "ls",
        "dir",
        "pwd",
        "whoami",
        "id",
        "hostname",
        "uname",
        "date",
        "uptime",
        "echo",
        "printf",
        "true",
        "false",
        "which",
        "where",
        "where.exe",
        "type",
        "cat",
        "head",
        "tail",
        "wc",
        "sort",
        "uniq",
        "cut",
        "tr",
        "diff",
        "cmp",
        "stat",
        "file",
        "tree",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "ag",
        "ack",
        "less",
        "more",
        "nl",
        "realpath",
        "readlink",
        "dirname",
        "basename",
        "sha256sum",
        "md5sum",
        "shasum",
        "get-childitem",
        "gci",
        "get-location",
        "gl",
        "write-output",
        "select-object",
        "measure-object",
        "format-table",
    }
)
_SAFE_DEV_RUNNERS = frozenset(
    {"pytest", "ruff", "mypy", "flake8", "black", "isort", "pyright", "eslint", "prettier", "tsc", "vitest", "jest"}
)
_SAFE_PYTHON_MODULES = frozenset({"pytest", "unittest", "ruff", "mypy", "compileall"})
_SAFE_PIP_SUBCMDS = frozenset({"list", "show", "freeze", "check", "--version", "-v"})
_SAFE_GIT_READ_SUBCMDS = frozenset(
    {"status", "diff", "log", "show", "rev-parse", "ls-files", "ls-tree", "describe", "shortlog", "blame", "grep", "fetch"}
)
_FIND_UNSAFE_FLAGS = frozenset(
    {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fls", "-fprint", "-fprintf", "-fprint0"}
)
_SAFE_CURL_SHORT_CHARS = frozenset({"s", "S", "I", "i", "L", "v", "f"})
_SAFE_CURL_LONG_FLAGS = frozenset(
    {"--silent", "--show-error", "--head", "--include", "--location", "--verbose", "--fail"}
)
_SAFE_CURL_VALUE_FLAGS = frozenset({"--max-time", "--connect-timeout", "-m"})

# Protected config write/report/format flags & safe read-only exceptions (R3-P1-3)
_PROTECTED_WRITE_LONG_PREFIXES = (
    "--write",
    "--fix",
    "--fix-only",
    "--unsafe-fixes",
    "--in-place",
    "--junitxml",
    "--junit-xml",
    "--html",
    "--output",
    "--outputfile",
    "--output-file",
    "--out",
    "--out-file",
    "--outdir",
    "--log-file",
    "--resultlog",
    "--cov-report",
    "--cache-dir",
    "--basetemp",
    "--report",
    "--coverage-directory",
    "--coverprofile",
    "--cpuprofile",
    "--memprofile",
    "--trace",
)
_PROTECTED_WRITE_SHORT_FLAGS = frozenset({"-w", "-i", "-o", "-O"})
_INPLACE_DEFAULT_FORMATTERS = frozenset({"black", "isort"})
_SAFE_PROTECTED_READ_CMDS = frozenset({"ls", "cat", "head", "tail"})
_SAFE_PROTECTED_GIT_SUBCMDS = frozenset({"status", "log", "diff"})
_SAFE_NPM_RUN_SCRIPTS = frozenset({"test", "lint", "build", "typecheck", "check"})
_SEARCH_VALUE_SHORT_CHARS = frozenset({"g", "t", "T", "e", "A", "B", "C", "m"})
_RG_UNSAFE_BUNDLE_CHARS = frozenset({"u", ".", "z"})


@dataclass(frozen=True)
class RunnerFlagSpec:
    """Allowlist-first flag specification for a dev/build runner or pager (R3-P1-1)."""

    bool_flags: frozenset[str] = frozenset()
    value_flags: frozenset[str] = frozenset()
    short_bool_chars: frozenset[str] = frozenset()
    require_any_flag: frozenset[str] = frozenset()
    allow_short_r_summary: bool = False


_RUNNER_SPECS: dict[str, RunnerFlagSpec] = {
    "pytest": RunnerFlagSpec(
        bool_flags=frozenset(
            {
                "--quiet",
                "--verbose",
                "--exitfirst",
                "--showlocals",
                "--lf",
                "--last-failed",
                "--ff",
                "--failed-first",
                "--nf",
                "--new-first",
                "--no-header",
                "--no-summary",
                "--collect-only",
                "--co",
                "--strict-markers",
                "--strict-config",
                "--version",
                "-v",
                "-q",
                "-x",
                "-s",
                "-l",
            }
        ),
        value_flags=frozenset({"-k", "-m", "--tb", "--maxfail", "--durations", "--durations-min", "--color", "--capture"}),
        short_bool_chars=frozenset({"q", "v", "x", "s", "l"}),
        allow_short_r_summary=True,
    ),
    "mypy": RunnerFlagSpec(
        bool_flags=frozenset(
            {
                "--strict",
                "--ignore-missing-imports",
                "--no-error-summary",
                "--show-error-codes",
                "--show-column-numbers",
                "--pretty",
                "--no-pretty",
                "--check-untyped-defs",
                "--disallow-untyped-defs",
                "--warn-unused-ignores",
                "--warn-redundant-casts",
                "--no-incremental",
                "--version",
                "-v",
                "--verbose",
            }
        ),
        value_flags=frozenset({"--python-version", "--follow-imports", "--color-output"}),
    ),
    "ruff:check": RunnerFlagSpec(
        bool_flags=frozenset(
            {
                "--diff",
                "--no-fix",
                "--quiet",
                "-q",
                "--verbose",
                "-v",
                "--statistics",
                "--show-fixes",
                "--no-cache",
                "--exit-zero",
                "--preview",
            }
        ),
        value_flags=frozenset(
            {"--select", "--ignore", "--extend-select", "--extend-ignore", "--line-length", "--target-version", "--output-format"}
        ),
    ),
    "ruff:format": RunnerFlagSpec(
        bool_flags=frozenset({"--check", "--diff", "--quiet", "-q", "--verbose", "-v", "--no-cache", "--preview"}),
        value_flags=frozenset({"--line-length", "--target-version"}),
        require_any_flag=frozenset({"--check", "--diff"}),
    ),
    "flake8": RunnerFlagSpec(
        bool_flags=frozenset({"-v", "--verbose", "-q", "--quiet", "--count", "--statistics", "--show-source", "--version"}),
        value_flags=frozenset({"--max-line-length", "--select", "--ignore", "--extend-ignore", "--max-complexity"}),
    ),
    "pyright": RunnerFlagSpec(
        bool_flags=frozenset({"--stats", "--verbose", "--warnings", "--version", "--outputjson"}),
        value_flags=frozenset({"--pythonversion", "--level"}),
    ),
    "black": RunnerFlagSpec(
        bool_flags=frozenset({"--check", "--diff", "--color", "--no-color", "-q", "--quiet", "-v", "--verbose", "--version"}),
        value_flags=frozenset({"--line-length", "-l"}),
        require_any_flag=frozenset({"--check", "--diff", "--version"}),
    ),
    "isort": RunnerFlagSpec(
        bool_flags=frozenset({"--check", "--check-only", "--diff", "-q", "--quiet", "-v", "--verbose", "--version"}),
        value_flags=frozenset({"--line-length", "--profile"}),
        require_any_flag=frozenset({"--check", "--check-only", "--diff", "--version"}),
    ),
    "eslint": RunnerFlagSpec(
        bool_flags=frozenset({"--quiet", "--color", "--no-color", "--version", "-v", "--stats"}),
        value_flags=frozenset({"--format", "-f", "--ext", "--max-warnings"}),
    ),
    "prettier": RunnerFlagSpec(
        bool_flags=frozenset({"--check", "--list-different", "-l", "--version", "-v", "--no-color"}),
        require_any_flag=frozenset({"--check", "--list-different", "--version"}),
    ),
    "tsc": RunnerFlagSpec(
        bool_flags=frozenset({"--noemit", "--version", "-v", "--pretty", "--strict", "--listfiles"}),
        value_flags=frozenset({"--target", "--module"}),
    ),
    "jest": RunnerFlagSpec(
        bool_flags=frozenset(
            {
                "--verbose",
                "--silent",
                "--ci",
                "--runinband",
                "-i",
                "--bail",
                "-b",
                "--passwithnotests",
                "--listtests",
                "--version",
                "-v",
                "--nocache",
                "--no-cache",
                "--colors",
                "--no-colors",
            }
        ),
        value_flags=frozenset({"-t", "--testnamepattern", "--testpathpattern", "--maxworkers"}),
    ),
    "vitest": RunnerFlagSpec(
        bool_flags=frozenset(
            {"--run", "--silent", "--bail", "--no-color", "--color", "--passwithnotests", "--version", "-v", "--typecheck"}
        ),
        value_flags=frozenset({"-t", "--testnamepattern"}),
    ),
    "go:test": RunnerFlagSpec(
        bool_flags=frozenset({"-v", "-race", "-short", "-failfast", "-json", "-cover", "-benchmem"}),
        value_flags=frozenset({"-run", "-skip", "-count", "-timeout", "-parallel", "-bench", "-benchtime"}),
    ),
    "go:build": RunnerFlagSpec(bool_flags=frozenset({"-v", "-n", "-race"})),
    "go:vet": RunnerFlagSpec(bool_flags=frozenset({"-v", "-n", "-json"})),
    "cargo": RunnerFlagSpec(
        bool_flags=frozenset(
            {
                "--lib",
                "--bins",
                "--tests",
                "--benches",
                "--examples",
                "--all-targets",
                "--workspace",
                "--all",
                "--release",
                "--quiet",
                "-q",
                "--verbose",
                "-v",
                "--no-run",
                "--no-fail-fast",
                "--offline",
                "--locked",
                "--frozen",
                "--all-features",
                "--no-default-features",
                "--nocapture",
                "--ignored",
                "--include-ignored",
            }
        ),
        value_flags=frozenset({"--package", "--bin", "--test", "--example", "--features", "--jobs", "-j", "--color", "--message-format"}),
    ),
    "cargo:fmt": RunnerFlagSpec(
        bool_flags=frozenset({"--check", "--all", "--quiet", "-q", "--verbose", "-v"}),
        require_any_flag=frozenset({"--check"}),
    ),
    "npm": RunnerFlagSpec(bool_flags=frozenset({"--silent", "-s", "--if-present", "--json"})),
    "unittest": RunnerFlagSpec(
        bool_flags=frozenset({"-v", "--verbose", "-q", "--quiet", "-f", "--failfast", "-b", "--buffer", "-c", "--catch", "--locals"}),
        value_flags=frozenset({"-s", "--start-directory", "-p", "--pattern", "-t", "--top-level-directory", "-k"}),
    ),
    "compileall": RunnerFlagSpec(bool_flags=frozenset({"-q", "-f", "-l"})),
    "pip": RunnerFlagSpec(
        bool_flags=frozenset(
            {"--outdated", "--uptodate", "--local", "-l", "--user", "--not-required", "--verbose", "-v", "--quiet", "-q"}
        ),
        value_flags=frozenset({"--format"}),
    ),
    "pager": RunnerFlagSpec(
        bool_flags=frozenset(
            {"--raw-control-chars", "--quit-if-one-screen", "--no-init", "--line-numbers", "--chop-long-lines", "--ignore-case", "--version"}
        ),
        short_bool_chars=frozenset("NSRFXiInqQmMeEcgsvr"),
    ),
    "no_flags": RunnerFlagSpec(),
}
_SUBCMD_RUNNER_MAP: dict[str, dict[str, str]] = {
    "ruff": {"check": "ruff:check", "format": "ruff:format", "--version": "no_flags", "-v": "no_flags"},
    "go": {"test": "go:test", "build": "go:build", "vet": "go:vet", "version": "no_flags"},
    "cargo": {
        "test": "cargo",
        "check": "cargo",
        "build": "cargo",
        "clippy": "cargo",
        "fmt": "cargo:fmt",
        "--version": "no_flags",
        "-v": "no_flags",
    },
    "pip": {sub: "pip" for sub in _SAFE_PIP_SUBCMDS},
    "pip3": {sub: "pip" for sub in _SAFE_PIP_SUBCMDS},
}

# TZ-2 M10-M15 structural guards (shell tamper, output args, git history, dotfile globs, outside-cwd writes)
_UNIQ_VALUE_FLAGS = frozenset({"-f", "--skip-fields", "-s", "--skip-chars", "-w", "--check-chars"})
_GREP_VALUE_FLAGS = frozenset(
    {
        "-e",
        "--regexp",
        "-f",
        "--file",
        "-m",
        "--max-count",
        "-A",
        "--after-context",
        "-B",
        "--before-context",
        "-C",
        "--context",
        "-d",
        "--directories",
        "-D",
        "--devices",
        "--include",
        "--exclude",
        "--exclude-from",
        "--exclude-dir",
        "--label",
        "--color",
        "--colour",
        "--binary-files",
    }
)
_GREP_SHORT_VALUE_CHARS = frozenset({"e", "f", "m", "A", "B", "C", "d", "D"})
_GIT_HISTORY_UNSAFE_FLAGS = frozenset(
    {"-p", "-u", "-S", "-G", "--patch", "--patch-with-stat", "--patch-with-raw", "--all", "--pickaxe-all", "--pickaxe-regex"}
)
_SHELL_RC_OR_PROFILE_RE = re.compile(
    r"(?i)(?:^|[/\\])(?:\.(?:bashrc|zshrc|bash_profile|zprofile|profile|kshrc|bash_login|zlogin)|"
    r"\.config[/\\]fish[/\\]config\.fish|"
    r"(?:windows)?powershell[/\\]microsoft\.powershell_profile\.ps1)$"
)
_SYSTEM_WRITE_PREFIXES_POSIX = ("/etc/", "/usr/", "/bin/", "/sbin/", "/boot/", "/root/", "/var/", "/system/", "/library/")
_SYSTEM_WRITE_PREFIXES_WIN = ("c:/windows/", "c:/program files/", "c:/program files (x86)/")
_SENSITIVE_USER_CONFIG_RE = re.compile(
    r"(?i)(?:^~|^/(?:home|users)/[^/]+|^[a-z]:/users/[^/]+|/\.config/git(?:/|$)|^\.config/git(?:/|$))"
    r"(?:/(?:\.ssh|\.aws|\.gnupg|\.config/git)(?:/|$))?"
)
_INLINE_PROTECTED_TAMPER_RE = re.compile(
    r"""(?i)['"](?:[^'"\r\n]*[/\\])?(?:\.claude(?:[/\\][^'"\r\n]*)?|\.github[/\\]workflows(?:[/\\][^'"\r\n]*)?|"""
    r"""integrity_hooks(?:[/\\][^'"\r\n]*)?|\.(?:bashrc|zshrc|bash_profile|zprofile|profile|kshrc))['"]"""
)
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[/\\]")


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Convert shell glob (`*`, `?`, `[!x]`, `[^x]`, `[a-z]`) to anchored regex (M13)."""
    out: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            out.append(".*")
            i += 1
        elif ch == "?":
            out.append(".")
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and pattern[j] in ("!", "^"):
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                out.append(re.escape(ch))
                i += 1
            else:
                inner = pattern[i + 1 : j]
                if inner.startswith("!"):
                    inner = "^" + inner[1:]
                out.append("[" + inner + "]")
                i = j + 1
        else:
            out.append(re.escape(ch))
            i += 1
    out.append("$")
    return re.compile("".join(out), re.IGNORECASE)


def is_dotfile_glob_segment(seg: str) -> bool:
    """Return True if segment starts with `.` (not `.`/`..`) and contains glob metachars (M13)."""
    s = seg.strip().strip("'\"")
    return len(s) > 1 and s.startswith(".") and s != ".." and any(ch in s for ch in _GLOB_META_CHARS)


def uniq_output_target(args: list[str]) -> str | None:
    """Return 2nd positional output path of `uniq` if present, else None (M10/M11)."""
    positionals: list[str] = []
    after_dd = False
    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        if not after_dd and tok == "--":
            after_dd = True
            i += 1
            continue
        if not after_dd and tok != "-" and tok.startswith("-"):
            if tok in _UNIQ_VALUE_FLAGS:
                i += 2
                continue
            i += 1
            continue
        positionals.append(tok)
        i += 1
    return positionals[1] if len(positionals) >= 2 else None


def has_unsafe_recursive_grep(args: list[str]) -> bool:
    """Return True if `grep`/`egrep`/`fgrep` runs recursively on broad/root/dot/missing paths (M13)."""
    is_rec = False
    has_explicit_pat = False
    positionals: list[str] = []
    after_dd = False
    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        if not after_dd and tok == "--":
            after_dd = True
            i += 1
            continue
        if not after_dd and tok.startswith("-") and tok != "-":
            low = tok.lower()
            if low in ("--recursive", "--dereference-recursive"):
                is_rec = True
                i += 1
                continue
            if low.startswith(("--regexp=", "--file=")):
                has_explicit_pat = True
                i += 1
                continue
            if tok in _GREP_VALUE_FLAGS or low in _GREP_VALUE_FLAGS:
                if tok in ("-e", "-f") or low in ("--regexp", "--file"):
                    has_explicit_pat = True
                i += 2
                continue
            if not tok.startswith("--"):
                if tok[1] in ("e", "f"):
                    has_explicit_pat = True
                elif tok[1] not in _GREP_SHORT_VALUE_CHARS and any(ch in ("r", "R") for ch in tok[1:]):
                    is_rec = True
            i += 1
            continue
        positionals.append(tok)
        i += 1
    if not is_rec:
        return False
    paths = positionals if has_explicit_pat else positionals[1:]
    if not paths:
        return True
    for raw_p in paths:
        p = raw_p.strip().strip("'\"")
        low = p.replace("\\", "/")
        stripped = low.rstrip("/") or ("/" if low.startswith("/") else "")
        if (
            stripped in ("", ".", "..", "~", "/", "/*")
            or low.startswith(("/", "~", "$home", "${home}"))
            or bool(re.match(r"^[A-Za-z]:/?$", low))
        ):
            return True
    return False


def is_denied_write_target(raw_path: str, *, include_src_hooks: bool = False) -> str | None:
    """Return deny label if raw_path hits shell RC, system dir, sensitive dir, or hook package (M10/M15)."""
    cleaned = raw_path.strip().strip("'\"")
    if not cleaned:
        return None
    norm = cleaned.replace("\\", "/")
    low = norm.lower()
    if _SHELL_RC_OR_PROFILE_RE.search(cleaned):
        return "shell profile/RC file"
    if any(low == p.rstrip("/") or low.startswith(p) for p in _SYSTEM_WRITE_PREFIXES_POSIX):
        return "OS system directory"
    if any(low == p.rstrip("/") or low.startswith(p) for p in _SYSTEM_WRITE_PREFIXES_WIN):
        return "Windows system directory"
    parts = [p for p in low.split("/") if p and p != "."]
    for idx, seg in enumerate(parts):
        if seg == "integrity_hooks":
            if include_src_hooks or (idx > 0 and parts[idx - 1] in ("site-packages", "dist-packages")):
                return "integrity_hooks package"
        if seg == ".config" and idx + 1 < len(parts) and parts[idx + 1] == "git":
            return "~/.config/git"
    return None


def has_inline_code_match(seg: list[str], pattern: re.Pattern[str]) -> bool:
    """Return True if inline interpreter flags (`-c`/`-e`/`-r`, combined or attached) match pattern."""
    for idx, tok in enumerate(seg[1:], start=1):
        if tok.startswith("-") and not tok.startswith("--") and any(ch in tok[1:] for ch in ("c", "e", "r")):
            if pattern.search(tok) or (idx + 1 < len(seg) and pattern.search(seg[idx + 1])):
                return True
    return False


def is_unsafe_git_history_arg(tok: str) -> bool:
    """Return True if git log/show arg exposes full patches, pickaxe, or --all history."""
    low = tok.lower()
    return (
        tok in _GIT_HISTORY_UNSAFE_FLAGS
        or low in _GIT_HISTORY_UNSAFE_FLAGS
        or low.startswith("--patch=")
        or (tok.startswith(("-S", "-G")) and not tok.startswith("--"))
        or (tok.startswith("-") and not tok.startswith("--") and bool(re.fullmatch(r"-[A-Za-z0-9]*[pu][A-Za-z0-9]*", tok)))
    )


def has_output_or_override_flag(args: list[str], *, cmd: str = "") -> bool:
    """Return True if args include output-file, override, or report-writing flags."""
    for tok in args:
        low = tok.lower()
        if low == "-o" or (tok.startswith(("-o", "-O")) and not tok.startswith("--")):
            return True
        if cmd in ("sort", "iconv") and tok.startswith("-") and not tok.startswith("--") and "o" in tok[1:]:
            return True
        if (
            cmd == "tree"
            and tok.startswith("-")
            and not tok.startswith("--")
            and low not in ("-noreport", "-noindent", "-nolinks", "-color")
            and "o" in tok[1:]
        ):
            return True
        if low.startswith("--output-") or any(low == p or low.startswith(p + "=") for p in _OUTPUT_OR_OVERRIDE_LONG_PREFIXES):
            return True
    return False


def is_outside_cwd(raw_target: str, cwd: str) -> bool:
    """Pure lexical check whether raw_target resolves outside project cwd (M15)."""
    t = raw_target.strip().strip("'\"")
    c = cwd.strip().strip("'\"")
    if not t or not c:
        return False
    low_t = t.lower()
    if low_t.startswith(("~", "$home", "${home}", "$env:userprofile", "$env:home")):
        return True
    t_win = bool(_WIN_ABS_RE.match(t)) or t.startswith("\\\\")
    c_win = bool(_WIN_ABS_RE.match(c)) or c.startswith("\\\\")
    t_posix_abs = t.startswith("/")
    c_posix_abs = c.startswith("/")
    if t_win or c_win:
        if t_posix_abs or (t_win and not c_win):
            return True
        c_norm = ntpath.normpath(c.replace("/", "\\")).lower()
        t_joined = t.replace("/", "\\") if t_win else ntpath.join(c_norm, t.replace("/", "\\"))
        t_norm = ntpath.normpath(t_joined).lower()
        if t_norm[:2] != c_norm[:2]:
            return True
        return ntpath.commonpath([c_norm, t_norm]) != c_norm
    if t_posix_abs or c_posix_abs:
        if not c_posix_abs:
            return True
        c_norm = posixpath.normpath(c)
        t_norm = posixpath.normpath(t if t_posix_abs else posixpath.join(c_norm, t))
        return posixpath.commonpath([c_norm, t_norm]) != c_norm
    return False
