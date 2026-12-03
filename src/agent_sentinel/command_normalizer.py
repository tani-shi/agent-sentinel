"""Command normalizer: strips prefix options between the program and its
subcommand so per-command rules can match through option clutter like
``git -c color.ui=never diff`` (which would otherwise match no rule and
defer).

Used by both ``rule_engine`` (for matching) and ``analyzer`` (for grouping
log records) so the two stay in sync.
"""

from __future__ import annotations

import os
import re
import shlex
from typing import NamedTuple

# Multi-token commands: the second token meaningfully changes intent
# (``git diff`` vs ``git status``). Shared with analyzer for consistent
# grouping keys.
_MULTI_TOKEN_COMMANDS: frozenset[str] = frozenset(
    {
        "git",
        "npm",
        "yarn",
        "pnpm",
        "bun",
        "uv",
        "pip",
        "pip3",
        "cargo",
        "docker",
        "make",
        "gh",
        "aws",
        "gcloud",
        "kubectl",
        "terraform",
        "pulumi",
        "helm",
        "brew",
        "apt",
        "apt-get",
        "conda",
        "go",
        "launchctl",
        "systemctl",
        "plutil",
        "defaults",
        "crontab",
    }
)


class _OptionSpec(NamedTuple):
    flag: str
    takes_value: bool


# Per-program known prefix options that may appear between the program
# and its subcommand. Whitelist-only — unknown options halt stripping
# (``normalize_for_matching`` returns the original string in that case).
_KNOWN_PREFIX_OPTIONS: dict[str, list[_OptionSpec]] = {
    "git": [
        _OptionSpec("-C", True),
        _OptionSpec("-c", True),
        _OptionSpec("--git-dir", True),
        _OptionSpec("--work-tree", True),
        _OptionSpec("--namespace", True),
        _OptionSpec("--super-prefix", True),
        _OptionSpec("--exec-path", True),
        _OptionSpec("--no-pager", False),
        _OptionSpec("--no-replace-objects", False),
        _OptionSpec("--bare", False),
        _OptionSpec("--no-optional-locks", False),
        _OptionSpec("--literal-pathspecs", False),
        _OptionSpec("-p", False),
        _OptionSpec("-P", False),
    ],
    "npm": [
        _OptionSpec("--silent", False),
        _OptionSpec("-s", False),
        _OptionSpec("--quiet", False),
        _OptionSpec("-q", False),
        _OptionSpec("--verbose", False),
        _OptionSpec("--no-fund", False),
        _OptionSpec("--no-audit", False),
        _OptionSpec("--no-progress", False),
        _OptionSpec("--prefix", True),
        _OptionSpec("--loglevel", True),
        _OptionSpec("--workspace", True),
        _OptionSpec("-w", True),
    ],
    "yarn": [
        _OptionSpec("--silent", False),
        _OptionSpec("-s", False),
        _OptionSpec("--verbose", False),
        _OptionSpec("--cwd", True),
    ],
    "pnpm": [
        _OptionSpec("--silent", False),
        _OptionSpec("-s", False),
        _OptionSpec("--filter", True),
        _OptionSpec("-w", False),
        _OptionSpec("--workspace-root", False),
    ],
    "bun": [
        _OptionSpec("--silent", False),
        _OptionSpec("--quiet", False),
        _OptionSpec("--verbose", False),
        _OptionSpec("--cwd", True),
    ],
    "docker": [
        _OptionSpec("-q", False),
        _OptionSpec("--quiet", False),
        _OptionSpec("--debug", False),
        _OptionSpec("-D", False),
        _OptionSpec("--config", True),
        _OptionSpec("-c", True),
        _OptionSpec("--context", True),
        _OptionSpec("-H", True),
        _OptionSpec("--host", True),
        _OptionSpec("-l", True),
        _OptionSpec("--log-level", True),
        _OptionSpec("--tlscacert", True),
        _OptionSpec("--tlscert", True),
        _OptionSpec("--tlskey", True),
    ],
    "gh": [
        _OptionSpec("-R", True),
        _OptionSpec("--repo", True),
        _OptionSpec("-H", True),
        _OptionSpec("--hostname", True),
    ],
    "make": [
        _OptionSpec("-C", True),
        _OptionSpec("--directory", True),
        _OptionSpec("-f", True),
        _OptionSpec("--file", True),
        _OptionSpec("--makefile", True),
        _OptionSpec("-j", True),
        _OptionSpec("--jobs", True),
        _OptionSpec("-l", True),
        _OptionSpec("--load-average", True),
        _OptionSpec("-I", True),
        _OptionSpec("--include-dir", True),
        _OptionSpec("-W", True),
        _OptionSpec("--what-if", True),
        _OptionSpec("-s", False),
        _OptionSpec("--silent", False),
        _OptionSpec("--quiet", False),
        _OptionSpec("-i", False),
        _OptionSpec("--ignore-errors", False),
        _OptionSpec("-k", False),
        _OptionSpec("--keep-going", False),
        _OptionSpec("-n", False),
        _OptionSpec("--dry-run", False),
        _OptionSpec("--just-print", False),
        _OptionSpec("-B", False),
        _OptionSpec("--always-make", False),
        _OptionSpec("-q", False),
        _OptionSpec("--question", False),
        _OptionSpec("-r", False),
        _OptionSpec("--no-builtin-rules", False),
        _OptionSpec("-R", False),
        _OptionSpec("--no-builtin-variables", False),
        _OptionSpec("-w", False),
        _OptionSpec("--print-directory", False),
        _OptionSpec("--no-print-directory", False),
    ],
    "kubectl": [
        _OptionSpec("-n", True),
        _OptionSpec("--namespace", True),
        _OptionSpec("--context", True),
        _OptionSpec("--cluster", True),
        _OptionSpec("--kubeconfig", True),
        _OptionSpec("-s", True),
        _OptionSpec("--server", True),
        _OptionSpec("--user", True),
        _OptionSpec("--token", True),
    ],
    "go": [
        _OptionSpec("-C", True),
    ],
    "uv": [
        _OptionSpec("-q", False),
        _OptionSpec("--quiet", False),
        _OptionSpec("-v", False),
        _OptionSpec("--verbose", False),
        _OptionSpec("--no-cache", False),
        _OptionSpec("--offline", False),
        _OptionSpec("--cache-dir", True),
        _OptionSpec("--directory", True),
        _OptionSpec("--project", True),
    ],
    "cargo": [
        _OptionSpec("-q", False),
        _OptionSpec("--quiet", False),
        _OptionSpec("-v", False),
        _OptionSpec("--verbose", False),
        _OptionSpec("--frozen", False),
        _OptionSpec("--locked", False),
        _OptionSpec("--offline", False),
        _OptionSpec("--manifest-path", True),
        _OptionSpec("--config", True),
        _OptionSpec("--target-dir", True),
    ],
    "aws": [
        _OptionSpec("--no-paginate", False),
        _OptionSpec("--no-sign-request", False),
        _OptionSpec("--region", True),
        _OptionSpec("--profile", True),
        _OptionSpec("--output", True),
        _OptionSpec("--endpoint-url", True),
        _OptionSpec("--ca-bundle", True),
    ],
    "gcloud": [
        _OptionSpec("--quiet", False),
        _OptionSpec("-q", False),
        _OptionSpec("--project", True),
        _OptionSpec("--account", True),
        _OptionSpec("--configuration", True),
        _OptionSpec("--billing-project", True),
        _OptionSpec("--verbosity", True),
    ],
}


# Leading tokens that wrap a real command without changing what it does, but
# defeat start-anchored rules: `!` negation, conditional and loop-body keywords,
# and single-token command runners (command/exec/builtin/time/nohup). Stripping
# them exposes the underlying command (`! kill` -> `kill`, `if sudo id` ->
# `sudo id`) so anchored DEFER/DENY rules match. Only argument-free runners are
# listed: `env`/`timeout` take their own args before the command and cannot be
# stripped by a plain leading-token rule. `while`/`until` stay, for the loop
# deny rules to see; `for`/`case` heads and `done`/`fi`/`esac` run no command.
_WRAPPER_PREFIXES: frozenset[str] = frozenset(
    {"!", "if", "elif", "do", "then", "else", "command", "exec", "builtin", "time", "nohup"}
)


def get_multi_token_commands() -> frozenset[str]:
    """Multi-token command names shared with analyzer for grouping."""
    return _MULTI_TOKEN_COMMANDS


def _strip_wrapper_prefixes(command: str) -> str:
    """Drop leading wrapper tokens so start-anchored rules see the real command."""
    s = command.lstrip()
    changed = False
    while True:
        parts = s.split(None, 1)
        if len(parts) < 2 or parts[0] not in _WRAPPER_PREFIXES:
            break
        s = parts[1].lstrip()
        changed = True
    return s if changed else command


# Command runners that prefix and then exec another command, consuming their
# own leading options/args first. Stripping them exposes the wrapped command to
# start-anchored rules (`env sudo ...` -> `sudo ...`, `timeout 5 kill -9 -1` ->
# `kill -9 -1`). Unlike _WRAPPER_PREFIXES these take arguments, so each carries
# the set of leading flags that consume a following value.
_RUNNER_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}),
    "timeout": frozenset({"-s", "--signal", "-k", "--kill-after"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "ionice": frozenset({"-c", "--class", "-n", "--classdata", "-p", "--pid"}),
    "stdbuf": frozenset({"-i", "--input", "-o", "--output", "-e", "--error"}),
}
_DURATION = re.compile(r"\d+(\.\d+)?[smhd]?")
_TRUSTED_EXECUTABLE_DIRS = frozenset({"/bin", "/sbin", "/usr/bin", "/usr/sbin"})


def _executable_name(token: str) -> str | None:
    if not token.startswith("/"):
        return token
    resolved = os.path.realpath(token)
    if os.path.dirname(resolved) not in _TRUSTED_EXECUTABLE_DIRS:
        return None
    return os.path.basename(resolved) or None


def _skip_runner_args(tokens: list[str], i: int) -> int:
    """``tokens[i]`` is a runner name; return the index of the wrapped command
    after consuming that runner's own assignments/options."""
    runner = _executable_name(tokens[i])
    if runner not in _RUNNER_VALUE_FLAGS:
        return i
    value_flags = _RUNNER_VALUE_FLAGS[runner]
    i += 1
    duration_seen = False
    while i < len(tokens):
        tok = tokens[i]
        if runner == "env" and re.fullmatch(r"\w+=.*", tok):
            i += 1
            continue
        if tok == "--":
            return i + 1
        if tok.startswith(("-", "+")):
            i += 1
            if tok in value_flags and i < len(tokens):
                i += 1
            continue
        if runner == "timeout" and not duration_seen and _DURATION.fullmatch(tok):
            duration_seen = True
            i += 1
            continue
        break
    return i


def _drop_leading_runners(tokens: list[str]) -> list[str]:
    """Drop leading wrapper prefixes (`!`/`do`/`exec`/…) and arg-taking command
    runners (`env`/`timeout`/`nice`/`ionice`/`stdbuf`), returning the wrapped
    command's tokens. Token-level so a dequoted script argument stays intact."""
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        command_name = _executable_name(tok)
        if command_name in _WRAPPER_PREFIXES:
            i += 1
        elif command_name in _RUNNER_VALUE_FLAGS:
            i = _skip_runner_args(tokens, i)
        else:
            break
    return tokens[i:]


# A redirection is part of the segment the splitter emits, and its filename is not
# something the command acts on: `rm -rf /tmp/x > build.log` must not be read as a
# deletion of `build.log`.
_REDIRECTION = re.compile(r"^\d*(?:>>|>&|>|<<<|<<|<&|<)")


def path_arguments(args: list[str]) -> list[str]:
    """The words a simple command names paths with: its arguments minus option
    flags and redirections. Everything after ``--`` is a path, whatever it starts
    with."""
    paths: list[str] = []
    literal = False
    redirect_filename = False
    for arg in args:
        if redirect_filename:
            redirect_filename = False
        elif not literal and arg == "--":
            literal = True
        elif not literal and _REDIRECTION.match(arg):
            redirect_filename = _REDIRECTION.fullmatch(arg) is not None
        elif not literal and arg.startswith("-") and arg != "-":
            continue
        else:
            paths.append(arg)
    return paths


def tokenize(command: str) -> list[str]:
    """Shell-split a command and drop its leading wrapper/runner prefixes,
    returning ``[]`` when it cannot be dequoted."""
    try:
        return _drop_leading_runners(shlex.split(command, posix=True))
    except ValueError:
        return []


def _strip_command_runners(command: str) -> str:
    """String form of :func:`_drop_leading_runners` for rule matching
    (`env sudo ...` -> `sudo ...`). Quote loss from the shlex round-trip is
    acceptable here because the result is only regex-matched, never executed."""
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        return command
    rest = _drop_leading_runners(tokens)
    if not rest or len(rest) == len(tokens):
        return command
    return " ".join(rest)


_XARGS_VALUE_OPTIONS = frozenset(
    {
        "-E",
        "-I",
        "-J",
        "-L",
        "-P",
        "-R",
        "-S",
        "-a",
        "-d",
        "-n",
        "-s",
        "--arg-file",
        "--delimiter",
        "--max-args",
        "--max-chars",
        "--max-procs",
        "--max-replacements",
        "--process-slot-var",
    }
)
_XARGS_OPTIONAL_VALUE_OPTIONS = frozenset(
    {"-e", "--eof", "--logical-eof", "--max-lines", "--replace"}
)
_XARGS_FLAG_OPTIONS = frozenset(
    {
        "-0",
        "-i",
        "-l",
        "-o",
        "-p",
        "-r",
        "-t",
        "-x",
        "--exit",
        "--interactive",
        "--no-run-if-empty",
        "--null",
        "--open-tty",
        "--show-limits",
        "--verbose",
    }
)
_XARGS_ATTACHED_VALUE_OPTIONS = (
    "-E",
    "-I",
    "-J",
    "-L",
    "-P",
    "-R",
    "-S",
    "-a",
    "-d",
    "-n",
    "-s",
)
_XARGS_ATTACHED_OPTIONAL_VALUE_OPTIONS = ("-e", "-i", "-l")
_XARGS_COMBINABLE_FLAGS = frozenset("0oprtx")


def _xargs_command_index(tokens: list[str]) -> int | None:
    index = 1
    while index < len(tokens):
        token = tokens[index]
        if token == "--":
            return index + 1 if index + 1 < len(tokens) else None
        if token in _XARGS_VALUE_OPTIONS:
            index += 2
            continue
        if token in _XARGS_FLAG_OPTIONS:
            index += 1
            continue
        if token in _XARGS_OPTIONAL_VALUE_OPTIONS:
            index += 1
            continue
        if token.startswith("--") and "=" in token:
            option = token.split("=", 1)[0]
            if option in _XARGS_VALUE_OPTIONS or option in _XARGS_OPTIONAL_VALUE_OPTIONS:
                index += 1
                continue
        has_attached_value = any(
            token.startswith(option) and token != option
            for option in _XARGS_ATTACHED_VALUE_OPTIONS
        )
        if has_attached_value:
            index += 1
            continue
        if any(
            token.startswith(option) and token != option
            for option in _XARGS_ATTACHED_OPTIONAL_VALUE_OPTIONS
        ):
            index += 1
            continue
        if token.startswith("-") and token != "-" and set(token[1:]) <= _XARGS_COMBINABLE_FLAGS:
            index += 1
            continue
        if token.startswith("-"):
            return None
        return index
    return None


def _strip_executable_paths(command: str) -> str:
    """Normalize trusted executable paths and xargs utility options."""
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        return command
    if not tokens:
        return command
    executable = tokens[0]
    path_changed = False
    if executable.startswith("/"):
        normalized = _executable_name(executable)
        if normalized is None:
            return command
        tokens[0] = executable = normalized
        path_changed = True
    if executable != "xargs":
        return " ".join(tokens) if path_changed else command

    utility_index = _xargs_command_index(tokens)
    if utility_index is None:
        return command
    utility = tokens[utility_index]
    if utility.startswith("/"):
        normalized = _executable_name(utility)
        if normalized is not None:
            utility = normalized
    tokens = [tokens[0], utility, *tokens[utility_index + 1 :]]
    return " ".join(tokens)


# Options a program also accepts between its command group and the verb
# (`gh pr -R owner/repo create`). gh's `-H` is left out: after `api` it is a
# request header, not the hostname.
_GROUP_VALUE_OPTIONS: dict[str, frozenset[str]] = {"gh": frozenset({"-R", "--repo"})}


def _strip_group_options(tokens: list[str], flags: frozenset[str]) -> list[str]:
    """``tokens[0]`` is the command group; drop ``flags`` and their values that
    directly follow it."""
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok in flags and i + 1 < len(tokens):
            i += 2
        elif tok.startswith("--") and tok.split("=", 1)[0] in flags and "=" in tok:
            i += 1
        else:
            break
    return tokens[:1] + tokens[i:]


_LEADING_ASSIGNMENTS = re.compile(
    r"""\s*(?:[A-Za-z_]\w*=(?:'[^']*'|"(?:[^"\\]|\\.)*"|[^\s'"])*\s+)+(?=\S)"""
)


def strip_leading_assignments(command: str) -> str:
    """Drop the ``NAME=value`` words before a command (``FOO=1 sudo id`` ->
    ``sudo id``). Only deny matching may use the result: the assignment can
    change what the command runs, so an allow must see it."""
    match = _LEADING_ASSIGNMENTS.match(command)
    return command[match.end() :] if match else command


def _strip_prefix_options(command: str) -> str:
    """Strip per-command prefix options between a program and its subcommand.

    ``git -c color.ui=never diff`` becomes ``git diff`` so the existing
    ``git-status`` allow-rule pattern (which only knows about ``-C``) can still
    match. Returns the input unchanged when stripping is unsafe or unnecessary:
    program not whitelisted, malformed bash, unknown option encountered,
    value-taking option without a value, or no prefix options present.
    """
    s = command.lstrip()
    if not s:
        return command

    try:
        tokens = shlex.split(s, posix=True)
    except ValueError:
        return command

    if not tokens:
        return command

    head = tokens[0]
    specs = _KNOWN_PREFIX_OPTIONS.get(head)
    if not specs:
        return command

    flag_set = {spec.flag for spec in specs if not spec.takes_value}
    value_set = {spec.flag for spec in specs if spec.takes_value}

    out: list[str] = [head]
    i = 1
    stripped_any = False
    while i < len(tokens):
        tok = tokens[i]
        if not tok.startswith("-"):
            rest = tokens[i:]
            group_flags = _GROUP_VALUE_OPTIONS.get(head)
            if group_flags:
                kept = _strip_group_options(rest, group_flags)
                stripped_any = stripped_any or len(kept) != len(rest)
                rest = kept
            out.extend(rest)
            break
        if "=" in tok and tok.startswith("--"):
            opt_name = tok.split("=", 1)[0]
            if opt_name in flag_set or opt_name in value_set:
                i += 1
                stripped_any = True
                continue
            out.extend(tokens[i:])
            break
        if tok in flag_set:
            i += 1
            stripped_any = True
            continue
        if tok in value_set:
            if i + 1 >= len(tokens):
                return command
            i += 2
            stripped_any = True
            continue
        out.extend(tokens[i:])
        break

    only_program_name_remains = len(out) == 1
    if not stripped_any or only_program_name_remains:
        return command
    return " ".join(out)


_NORMALIZATION_TRANSFORMS = (
    ("wrapper", _strip_wrapper_prefixes),
    ("runner", _strip_command_runners),
    ("executable_path", _strip_executable_paths),
    ("prefix_options", _strip_prefix_options),
)


def _normalize(command: str) -> tuple[str, list[dict[str, str]]]:
    trace: list[dict[str, str]] = []
    value = command
    for kind, transform in _NORMALIZATION_TRANSFORMS:
        normalized = transform(value)
        if normalized != value:
            trace.append({"kind": kind, "before": value, "after": normalized})
        value = normalized
    return value, trace


def normalize_for_matching(command: str) -> str:
    """Normalize a command for rule matching.

    Strips leading wrapper tokens (``! kill``, ``do rm -rf x``) and command
    runners (``env sudo ...`` -> ``sudo ...``) so start-anchored rules see the
    real command, then strips per-command prefix options (``git -c x=y diff``
    -> ``git diff``). Each pass returns its input unchanged when nothing
    applies, so an already-plain command is returned as-is.
    """
    normalized, _ = _normalize(command)
    return normalized


def normalization_trace(command: str) -> list[dict[str, str]]:
    """Return each transformation applied before rule matching."""
    _, trace = _normalize(command)
    return trace


def normalize_for_analysis(command: str) -> str | None:
    """Return the analyzer grouping key for a Bash command.

    Strips prefix options first so ``git -c x=y diff`` and ``git diff``
    group together under ``"git diff"`` rather than fragmenting under
    ``"git"``.
    """
    normalized = normalize_for_matching(command).strip()
    if not normalized:
        return None
    try:
        tokens = shlex.split(normalized, posix=True)
    except ValueError:
        tokens = normalized.split()
    if not tokens:
        return None
    head = tokens[0]
    if head in _MULTI_TOKEN_COMMANDS and len(tokens) >= 2:
        second = tokens[1]
        if not second.startswith("-"):
            return f"{head} {second}"
    return head
