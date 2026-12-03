"""TOML rule loading and regex matching."""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from importlib import resources
from typing import Any, Literal, NamedTuple

from agent_sentinel import deletion_scope, paths
from agent_sentinel.command_normalizer import (
    normalization_trace,
    normalize_for_matching,
    strip_leading_assignments,
    tokenize,
)


@dataclass
class Rule:
    name: str
    pattern: re.Pattern[str]
    path_globs: tuple[str, ...] = ()
    reason: str | None = None
    # Match only text the shell expands: not single-quoted words or the body
    # of a heredoc with a quoted delimiter. Deny rules only.
    live_text_only: bool = False


@dataclass
class RuleSet:
    command_rules: list[Rule] = field(default_factory=list)
    sensitive_path_rules: list[Rule] = field(default_factory=list)


# Module-level cache
_deny_rules: RuleSet | None = None
_allow_rules: RuleSet | None = None
_defer_rules: RuleSet | None = None


def _parse_rules(data: dict[str, Any], *, kind: str) -> RuleSet:
    """Parse TOML data into a RuleSet.

    DENY rules are compiled with re.MULTILINE so the unparseable-command
    pre-filter catches `^\\s*sudo\\s+` etc. inside heredoc bodies, and so
    parsed segments containing multi-line content (e.g. ``bash -c '<body>'``)
    still trip line-anchored deny patterns. DEFER and ALLOW rules use a plain
    anchor: a multi-line jq/awk/sed script in a single-quoted argument
    must not be interpreted line-by-line as bash commands.
    """
    ruleset = RuleSet()
    flags = re.MULTILINE if kind == "deny" else 0
    fragments = data.get("fragments", {})
    for entry in data.get("rules", []):
        ruleset.command_rules.append(
            Rule(
                name=entry["name"],
                pattern=re.compile(_expand_fragments(entry["command_regex"], fragments), flags),
                reason=entry.get("reason"),
                live_text_only=entry.get("live_text_only", False),
            )
        )
    for entry in data.get("sensitive_path_rules", []):
        ruleset.sensitive_path_rules.append(
            Rule(
                name=entry["name"],
                pattern=re.compile(_expand_fragments(entry["path_regex"], fragments)),
                path_globs=tuple(entry.get("path_glob", [])),
            )
        )
    return ruleset


def _expand_fragments(regex: str, fragments: dict[str, str]) -> str:
    """Substitute ``@name@`` tokens with shared regex fragments.

    Plain string replacement rather than ``str.format`` so literal ``{n,m}``
    quantifiers in patterns are left untouched.
    """
    for name, value in fragments.items():
        regex = regex.replace(f"@{name}@", value)
    return regex


def sensitive_path_globs() -> list[str]:
    """Gitignore-style glob equivalents of the sensitive path rules."""
    return [glob for rule in get_deny_rules().sensitive_path_rules for glob in rule.path_globs]


def load_rules(path: str | None = None, *, kind: str = "deny") -> RuleSet:
    """Load rules from a TOML file. Uses importlib.resources for bundled rules."""
    if path:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    else:
        rules_pkg = resources.files("agent_sentinel.rules")
        filename = f"{kind}.toml"
        content = (rules_pkg / filename).read_text(encoding="utf-8")
        data = tomllib.loads(content)
    return _parse_rules(data, kind=kind)


def get_deny_rules() -> RuleSet:
    """Get cached deny rules."""
    global _deny_rules
    if _deny_rules is None:
        _deny_rules = load_rules(kind="deny")
    return _deny_rules


def get_allow_rules() -> RuleSet:
    """Get cached allow rules."""
    global _allow_rules
    if _allow_rules is None:
        _allow_rules = load_rules(kind="allow")
    return _allow_rules


def get_defer_rules() -> RuleSet:
    """Get cached defer rules."""
    global _defer_rules
    if _defer_rules is None:
        _defer_rules = load_rules(kind="defer")
    return _defer_rules


def _match_command_rules(rules: list[Rule], command: str, live: str | None = None) -> Rule | None:
    """Match a command against rules, trying the original form first and
    then a prefix-option-stripped form (so ``git -c http.proxy= push
    --force origin main`` still hits the ``force-push-main`` deny rule).
    The OR combination keeps matching safe: if either form matches, the
    rule applies.

    ``live`` is the command with its literal text blanked; a ``live_text_only``
    rule matches it instead of the command.
    """
    normalized = normalize_for_matching(command)
    for rule in rules:
        if rule.live_text_only and live is not None:
            if rule.pattern.search(live):
                return rule
            continue
        if rule.pattern.search(command):
            return rule
        if normalized != command and rule.pattern.search(normalized):
            return rule
    return None


def match_deny(command: str, live: str | None = None) -> Rule | None:
    """Check if command matches any deny rule, with or without the variable
    assignments in front of it."""
    rules = get_deny_rules().command_rules
    matched = _match_command_rules(rules, command, live)
    if matched:
        return matched
    bare = strip_leading_assignments(command)
    return _match_command_rules(rules, bare, live) if bare != command else None


def match_allow(command: str) -> Rule | None:
    """Check if command matches any allow rule."""
    return _match_command_rules(get_allow_rules().command_rules, command)


def match_defer(command: str) -> Rule | None:
    """Check if command matches any defer rule.

    Critical for safety: ``git -c safecrlf=false reset --hard`` must
    still match the ``git-reset-hard`` defer rule rather than the broad
    ``git-local-ops`` allow rule.
    """
    return _match_command_rules(get_defer_rules().command_rules, command)


def match_sensitive_path(file_path: str) -> Rule | None:
    """Check if file path matches any sensitive path deny rule."""
    normalized = file_path.replace("\\", "/")
    for rule in get_deny_rules().sensitive_path_rules:
        if rule.pattern.search(normalized):
            return rule
    return None


def match_sensitive_directory(dir_path: str) -> Rule | None:
    """A sensitive path rule protecting the contents of ``dir_path``.

    The rules are written for the files a tool opens, so the directory holding
    them (``~/.ssh``) matches only with the separator appended — and only against
    the rules that protect a whole tree, identified by their ``**``-terminated
    glob. Appending it for the rest would defeat their exemptions: a file rule's
    suffix group reads ``.env.example/`` as a suffix it does not exempt.
    """
    with_separator = dir_path.replace("\\", "/").rstrip("/") + "/"
    for rule in get_deny_rules().sensitive_path_rules:
        protects_tree = any(glob.endswith("/**") for glob in rule.path_globs)
        if protects_tree and rule.pattern.search(with_separator):
            return rule
    return None


# The file tools refuse to read, write or edit these paths, so no bash command
# gets to either: a command that names one copies, moves, deletes, links or reads
# a secret out of the tree the rules protect, and the tool boundary would be the
# only thing left holding. There is no verb list here on purpose — `cp` alone
# would hand the content to an unprotected path, and the next verb after it is
# whichever one this list forgot.
_SECRET_OPERAND_GUIDANCE = (
    "Names a path these rules protect, which no bash command may read, copy, "
    "move or delete — the file tools are refused the same paths. Nothing here can "
    "create such a file, so nothing here needs to touch one; have the user do it "
    "themselves, or work from a template like `.env.example`."
)
_ENV_OPERAND_GUIDANCE = (
    "Names an env file, which no bash command may read, copy, move or delete. "
    "Use the Read tool on it instead: it returns the file with secret values "
    "masked."
)


def match_secret_operand(command: str, cwd: str) -> Rule | None:
    """Deny a command with a shell word that is itself a sensitive path, or the
    directory holding them. A word with whitespace is text (a message, a command
    string), left to :func:`match_secret_mention`."""
    for word in tokenize(command):
        if any(c.isspace() for c in word):
            continue
        hit = _secret_path_hit(word, cwd)
        if hit:
            return Rule(
                name=f"secret-path:{hit.name}",
                pattern=hit.pattern,
                reason=(
                    _ENV_OPERAND_GUIDANCE if hit.name == "env-files" else _SECRET_OPERAND_GUIDANCE
                ),
            )
    return None


# Raw-text split, independent of shlex: a heredoc shlex cannot dequote, `x>.env`
# and `--env-file=.env` all still expose the path.
_RAW_SEPARATORS = re.compile(r"[\s'\"`<>=;|&()]+")


def match_secret_mention(command: str, cwd: str) -> Rule | None:
    """Defer any other appearance of a sensitive path in the raw command text, so
    no form :func:`match_secret_operand` misses is allowed without review."""
    for piece in filter(None, _RAW_SEPARATORS.split(command)):
        hit = _secret_path_hit(piece, cwd)
        if hit:
            return Rule(name=f"secret-path-mention:{hit.name}", pattern=hit.pattern)
    return None


def _secret_path_hit(word: str, cwd: str) -> Rule | None:
    # A word with `$` is matched unexpanded: `$HOME/.ssh/x` still ends in a
    # protected suffix, and a bare `$S` matches nothing.
    resolved = paths.resolve(word, cwd)
    return match_sensitive_path(resolved) or match_sensitive_directory(resolved)


def reset_cache() -> None:
    """Reset the rule and temp-root caches (useful for testing)."""
    global _deny_rules, _allow_rules, _defer_rules
    _deny_rules = None
    _allow_rules = None
    _defer_rules = None
    deletion_scope.reset_temp_roots()


# --- Bash command splitter ----------------------------------------------------
#
# A small, dependency-free splitter that walks a bash command string and
# returns the individual commands within it. We need just enough of bash's
# syntax to find command boundaries — we do NOT execute, expand, or even
# fully parse arbitrary bash. The grammar we recognise is:
#
#   * Operators that separate commands at the current scope:
#       && || ; | & newline
#     (single & is backgrounding, also a separator)
#   * Quoting: '...' (literal), "..." (with $() and `` live), \X (escape)
#   * Substitutions whose contents are themselves commands:
#       $(...)   command substitution
#       `...`    command substitution (backtick form)
#       <(...)   process substitution (read)
#       >(...)   process substitution (write)
#       (...)    subshell
#   * Parameter expansion ${...} (contents are NOT commands, but may
#     contain $(...) which IS a command)
#   * Redirections that include & as a fd reference: >&N, <&N, &>, &>>
#
# Anything we don't recognise (ANSI-C $'...' quoting, control constructs like
# `case`, etc.) raises _ParseError, which the caller turns into a defer.
# Missing-but-safe is the design: a parser bug can never silently ALLOW a
# dangerous command — at worst it costs a host review.


class _ParseError(Exception):
    """Raised when the splitter encounters bash it cannot reason about."""


def _skip_ws(s: str, i: int, end: int) -> int:
    while i < end and s[i] in " \t":
        i += 1
    return i


def _skip_single_quote(s: str, i: int, end: int) -> int:
    """``i`` points at the opening ``'``. Returns position past the closing ``'``."""
    j = i + 1
    while j < end and s[j] != "'":
        j += 1
    if j >= end:
        raise _ParseError("unterminated single quote")
    return j + 1


def _skip_backtick(s: str, i: int, end: int) -> int:
    """``i`` points at opening `` ` ``. Returns position past closing `` ` ``."""
    j = i + 1
    while j < end and s[j] != "`":
        if s[j] == "\\" and j + 1 < end:
            j += 2
        else:
            j += 1
    if j >= end:
        raise _ParseError("unterminated backtick")
    return j + 1


def _skip_paren(s: str, i: int, end: int) -> int:
    """``i`` points at the opening ``(``. Returns position past the matching ``)``.

    Tracks quotes and nested constructs only enough to find the matching
    paren. Does NOT record substitutions for collection — the caller is
    expected to recursively process the inner span and discover them then.
    """
    depth = 1
    j = i + 1
    while j < end and depth > 0:
        c = s[j]
        if c == "'":
            j = _skip_single_quote(s, j, end)
        elif c == '"':
            j = _skip_double_quote(s, j, end, None)
        elif c == "`":
            j = _skip_backtick(s, j, end)
        elif c == "\\" and j + 1 < end:
            j += 2
        elif c == "$" and j + 1 < end and s[j + 1] == "(":
            j = _skip_paren(s, j + 1, end)
        elif c == "$" and j + 1 < end and s[j + 1] == "{":
            j = _skip_brace(s, j + 1, end, None)
        elif c == "(":
            depth += 1
            j += 1
        elif c == ")":
            depth -= 1
            j += 1
        else:
            j += 1
    if depth != 0:
        raise _ParseError("unbalanced (")
    return j


def _skip_double_quote(s: str, i: int, end: int, inner_subs: list[tuple[int, int]] | None) -> int:
    """``i`` points at the opening ``"``. Returns position past the closing ``"``.

    If ``inner_subs`` is given, any ``$(...)``, ``${...}``, or backtick
    substitution found directly inside the string contributes its inner
    span to the list (operators inside double-quoted strings are inert,
    but substitutions are live).
    """
    j = i + 1
    while j < end:
        c = s[j]
        if c == '"':
            return j + 1
        elif c == "\\" and j + 1 < end:
            j += 2
        elif c == "$" and j + 1 < end and s[j + 1] == "(":
            inner_start = j + 2
            j = _skip_paren(s, j + 1, end)
            if inner_subs is not None:
                inner_subs.append((inner_start, j - 1))
        elif c == "$" and j + 1 < end and s[j + 1] == "{":
            j = _skip_brace(s, j + 1, end, inner_subs)
        elif c == "`":
            inner_start = j + 1
            j = _skip_backtick(s, j, end)
            if inner_subs is not None:
                inner_subs.append((inner_start, j - 1))
        else:
            j += 1
    raise _ParseError("unterminated double quote")


def _skip_brace(s: str, i: int, end: int, inner_subs: list[tuple[int, int]] | None) -> int:
    """``i`` points at the opening ``{`` of a parameter expansion. Returns
    position past the matching ``}``. Records any substitutions inside.
    """
    depth = 1
    j = i + 1
    while j < end and depth > 0:
        c = s[j]
        if c == "\\" and j + 1 < end:
            j += 2
        elif c == "'":
            j = _skip_single_quote(s, j, end)
        elif c == '"':
            j = _skip_double_quote(s, j, end, inner_subs)
        elif c == "$" and j + 1 < end and s[j + 1] == "(":
            inner_start = j + 2
            j = _skip_paren(s, j + 1, end)
            if inner_subs is not None:
                inner_subs.append((inner_start, j - 1))
        elif c == "$" and j + 1 < end and s[j + 1] == "{":
            j = _skip_brace(s, j + 1, end, inner_subs)
        elif c == "`":
            inner_start = j + 1
            j = _skip_backtick(s, j, end)
            if inner_subs is not None:
                inner_subs.append((inner_start, j - 1))
        elif c == "{":
            depth += 1
            j += 1
        elif c == "}":
            depth -= 1
            j += 1
        else:
            j += 1
    if depth != 0:
        raise _ParseError("unbalanced {")
    return j


def _parse_heredoc_delim(s: str, i: int, end: int) -> tuple[str, bool, bool, int]:
    """``i`` points at the first ``<`` of ``<<``. Returns ``(delimiter,
    tab_strip, quoted, position_past_delimiter_token)``. The shell expands the
    body only when the delimiter is unquoted.

    Recognizes ``<<DELIM``, ``<<-DELIM`` (tab-stripping form), and quoted
    delimiters ``<<'DELIM'`` / ``<<"DELIM"``.
    """
    j = i + 2
    tab_strip = False
    if j < end and s[j] == "-":
        tab_strip = True
        j += 1
    while j < end and s[j] in " \t":
        j += 1
    if j >= end:
        raise _ParseError("heredoc missing delimiter")

    quoted = s[j] in ("'", '"')
    if quoted:
        quote = s[j]
        j += 1
        delim_start = j
        while j < end and s[j] != quote:
            if s[j] == "\\" and j + 1 < end:
                j += 2
            else:
                j += 1
        if j >= end:
            raise _ParseError("unterminated heredoc delimiter quote")
        delim = s[delim_start:j]
        j += 1  # consume closing quote
    else:
        delim_start = j
        while j < end and (s[j].isalnum() or s[j] == "_"):
            j += 1
        delim = s[delim_start:j]

    if not delim:
        raise _ParseError("empty heredoc delimiter")
    return delim, tab_strip, quoted, j


def _skip_heredoc_body(s: str, i: int, end: int, delim: str, tab_strip: bool) -> int:
    """``i`` points at the first char of the heredoc body (just after the
    newline that ended the command line containing ``<<DELIM``). Returns
    the position past the closing-delimiter line's terminating newline (or
    ``end`` if the file ends without one).
    """
    while i < end:
        line_start = i
        while i < end and s[i] != "\n":
            i += 1
        line = s[line_start:i]
        if tab_strip:
            line = line.lstrip("\t")
        if line == delim:
            if i < end:
                i += 1  # consume trailing \n
            return i
        if i < end:
            i += 1  # consume \n and keep scanning
    raise _ParseError(f"heredoc {delim!r} not closed")


def _split_range(
    s: str,
    start: int,
    end: int,
    all_segments: list[tuple[int, int]],
    literal_spans: list[tuple[int, int]],
) -> None:
    """Walk ``s[start:end]`` splitting on top-level command operators and
    appending each command's ``(start, end)`` span to ``all_segments``.
    Substitutions encountered are recursively processed so their inner
    commands are also collected. Spans the shell does not expand are appended
    to ``literal_spans``.
    """
    inner_subs: list[tuple[int, int]] = []
    # Heredoc bodies follow the next newline after their ``<<DELIM`` marker,
    # so we queue declarations here and drain them when ``\n`` is reached.
    pending_heredocs: list[tuple[str, bool, bool]] = []
    i = start
    cmd_start = _skip_ws(s, start, end)

    def emit(end_pos: int) -> None:
        e = end_pos
        while e > cmd_start and s[e - 1] in " \t":
            e -= 1
        if e > cmd_start:
            all_segments.append((cmd_start, e))

    while i < end:
        c = s[i]

        # --- Quoting ---
        if c == "'":
            closed = _skip_single_quote(s, i, end)
            literal_spans.append((i + 1, closed - 1))
            i = closed
            continue
        if c == '"':
            i = _skip_double_quote(s, i, end, inner_subs)
            continue
        if c == "`":
            inner_start = i + 1
            i = _skip_backtick(s, i, end)
            inner_subs.append((inner_start, i - 1))
            continue

        # --- Substitutions and groupings ---
        if c == "$" and i + 1 < end and s[i + 1] == "(":
            inner_start = i + 2
            i = _skip_paren(s, i + 1, end)
            inner_subs.append((inner_start, i - 1))
            continue
        if c == "$" and i + 1 < end and s[i + 1] == "{":
            i = _skip_brace(s, i + 1, end, inner_subs)
            continue
        if c == "$" and i + 1 < end and s[i + 1] == "'":
            # ANSI-C quoting $'...' has its own escape rules we don't model.
            raise _ParseError("$'...' ANSI-C quoting not supported")
        if c == "(":
            at_command_start = _skip_ws(s, cmd_start, i) == i
            inner_start = i + 1
            i = _skip_paren(s, i, end)
            inner_subs.append((inner_start, i - 1))
            if at_command_start:
                # A command-position subshell isn't a command itself; its body
                # is collected above for recursion. Drop the ``(...)`` wrapper
                # from the emitted segment (it matches no rule, forcing a
                # needless defer) while leaving any trailing redirection
                # as its own segment so deny rules still see it.
                cmd_start = i
            continue

        # A command-position ``{ …; }`` brace group. Bash requires whitespace
        # after the brace, which distinguishes it from ``${…}`` (handled above)
        # and literals like ``find … {} +``. Same treatment as a subshell:
        # unwrap to the inner commands, keep any trailing redirection.
        if c == "{" and _skip_ws(s, cmd_start, i) == i and i + 1 < end and s[i + 1] in " \t\n":
            inner_start = i + 1
            i = _skip_brace(s, i, end, None)
            inner_subs.append((inner_start, i - 1))
            cmd_start = i
            continue

        # --- Heredocs and here-strings ---
        if c == "<" and i + 1 < end and s[i + 1] == "<":
            if i + 2 < end and s[i + 2] == "<":
                # ``<<<`` here-string: the value is a normal token, skip the op.
                i += 3
                continue
            delim, tab_strip, quoted, i = _parse_heredoc_delim(s, i, end)
            pending_heredocs.append((delim, tab_strip, quoted))
            continue

        # --- Process substitution <(...) and >(...) ---
        if c in "<>" and i + 1 < end and s[i + 1] == "(":
            inner_start = i + 2
            i = _skip_paren(s, i + 1, end)
            inner_subs.append((inner_start, i - 1))
            continue

        # --- Plain redirections (>file, <file, 2>&1, &>file, &>>file) ---
        if c in "<>":
            i += 1
            # Append-form >> or fd-duplication >&N / <&N
            if i < end and s[i] in "<>&":
                i += 1
            continue

        # --- Escapes ---
        if c == "\\" and i + 1 < end:
            i += 2
            continue

        # --- Operators that separate commands ---
        if c == "&":
            if i + 1 < end and s[i + 1] == "&":
                emit(i)
                i += 2
                cmd_start = _skip_ws(s, i, end)
                continue
            if i + 1 < end and s[i + 1] == ">":
                # &> or &>> redirect (bash shorthand for >file 2>&1)
                i += 2
                if i < end and s[i] == ">":
                    i += 1
                continue
            # bare & — backgrounding, acts as a separator
            emit(i)
            i += 1
            cmd_start = _skip_ws(s, i, end)
            continue

        if c == "|":
            if i + 1 < end and s[i + 1] == "|":
                emit(i)
                i += 2
                cmd_start = _skip_ws(s, i, end)
                continue
            # |& is a pipe that also dup's stderr — same separator semantics
            emit(i)
            i += 1
            if i < end and s[i] == "&":
                i += 1
            cmd_start = _skip_ws(s, i, end)
            continue

        if c == ";":
            # ;; is a case terminator we don't support
            if i + 1 < end and s[i + 1] == ";":
                raise _ParseError(";; (case terminator) not supported")
            emit(i)
            i += 1
            cmd_start = _skip_ws(s, i, end)
            continue

        if c == "\n":
            if pending_heredocs:
                # Heredoc body+closing-delim are absorbed into the current
                # segment so MULTILINE deny rules still see body content.
                i += 1
                while pending_heredocs:
                    delim, tab_strip, quoted = pending_heredocs.pop(0)
                    body_start = i
                    i = _skip_heredoc_body(s, i, end, delim, tab_strip)
                    if quoted:
                        literal_spans.append((body_start, i))
                emit(i)
                cmd_start = _skip_ws(s, i, end)
                continue
            emit(i)
            i += 1
            cmd_start = _skip_ws(s, i, end)
            continue

        # --- Anything else: ordinary command character ---
        i += 1

    if pending_heredocs:
        raise _ParseError("unterminated heredoc at end of input")
    emit(end)

    # Recurse into substitution bodies — but only spans with content.
    # Each recursive call will discover its own nested substitutions.
    for a, b in inner_subs:
        if a < b:
            _split_range(s, a, b, all_segments, literal_spans)


# Constructs that run a STRING argument as an inline script. The char splitter
# treats that argument as one opaque quoted token, so without this the whole
# `bash -c "..."` / `eval "..."` is a single segment that matches a permissive
# allow rule — hiding whatever the script does (a loop, a mutation) from the
# start-anchored rules. We dequote the script and evaluate its commands too.
_SHELL_C_RUNNERS: frozenset[str] = frozenset({"bash", "sh", "zsh", "dash", "ash", "ksh"})
# A short-flag group ending in `c` (`-c`, `-lc`, `-euc`) introduces the script;
# one ending in `o` (`-o`, `-euo`) consumes the next token as its value
# (`-o pipefail`), so that value must be skipped, not treated as the command.
_DASH_C_FLAG = re.compile(r"[-+][a-zA-Z]*c")
_DASH_O_FLAG = re.compile(r"[-+][a-zA-Z]*o")


def _extract_inline_script(segment: str) -> str | None:
    """Return the inline script from a ``<shell> [opts] -c <script>`` or
    ``eval <script>`` segment, else ``None``.

    Leading wrapper/runner prefixes (``exec``/``nohup``/``env``/``timeout`` …)
    are stripped first, so ``exec bash -c '...'`` and ``timeout 5 bash -c '...'``
    are still unwrapped. Returns ``None`` when the segment is not such a form or
    cannot be dequoted.
    """
    tokens = tokenize(segment)
    if not tokens:
        return None
    if tokens[0] == "eval" and len(tokens) >= 2:
        return " ".join(tokens[1:])
    if len(tokens) < 3 or tokens[0] not in _SHELL_C_RUNNERS:
        return None
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if not tok.startswith(("-", "+")):
            return None  # command/script-file word reached before any -c
        if _DASH_C_FLAG.fullmatch(tok):
            return tokens[idx + 1] if idx + 1 < len(tokens) else None
        if _DASH_O_FLAG.fullmatch(tok):
            idx += 2  # e.g. -o pipefail / -euo pipefail — skip the value
            continue
        idx += 1
    return None


def extract_commands(command: str) -> list[str] | None:
    """Split a bash command into the individual commands it would execute.

    Returns:
        * ``[]`` if the input is empty/whitespace.
        * ``None`` if the input is malformed or uses unsupported syntax
          (caller resolves this to a defer).
        * Otherwise, a list of command strings — one for every simple
          command found at any nesting level (top-level, inside
          ``$(...)`` / `` `...` `` / ``<(...)`` / ``(...)`` subshells, and
          inside double-quoted strings or ``${...}`` parameter expansion).

    Each returned segment is sliced from the original input so quoting
    and redirections are preserved exactly as written, which is what the
    existing per-command regex rules expect.
    """
    segments = _extract_segments(command)
    return None if segments is None else [segment.text for segment in segments]


class _Segment(NamedTuple):
    """A command, and the same text with its literal spans blanked."""

    text: str
    live: str


def _extract_segments(command: str) -> list[_Segment] | None:
    if not command.strip():
        return []
    try:
        spans: list[tuple[int, int]] = []
        literal_spans: list[tuple[int, int]] = []
        _split_range(command, 0, len(command), spans, literal_spans)
    except _ParseError:
        return None

    chars = list(command)
    for a, b in literal_spans:
        chars[a:b] = [c if c == "\n" else " " for c in chars[a:b]]
    live = "".join(chars)

    seen: set[tuple[int, int]] = set()
    out: list[_Segment] = []
    for a, b in spans:
        if (a, b) in seen:
            continue
        seen.add((a, b))
        out.append(_Segment(command[a:b], live[a:b]))

    # Recurse into `bash -c <script>` / `eval <script>` inline scripts so their
    # commands face the same rules. If an inner script is itself unparseable, we
    # must not let the opaque wrapper segment be auto-allowed — treat the whole
    # command as unparseable so it goes through the deny prefilter and defers.
    for segment in list(out):
        script = _extract_inline_script(segment.text)
        if script is None:
            continue
        inner = _extract_segments(script)
        if inner is None:
            return None
        out.extend(inner)
    return out


def _is_shell_inline_wrapper(segment: str) -> bool:
    """True for a ``<shell> [opts] -c <script>`` segment. The script's commands
    are extracted and evaluated as segments of their own, so the wrapper adds
    nothing to judge; without this the ``script-interpreter`` defer rule would
    defer every ``bash -c 'ls'``."""
    tokens = tokenize(segment)
    return (
        bool(tokens)
        and tokens[0] in _SHELL_C_RUNNERS
        and (_extract_inline_script(segment) is not None)
    )


class SegmentVerdict(NamedTuple):
    """One segment's outcome. ``name`` is the rule (or scope verdict) behind it,
    empty where no rule spoke; ``reason`` carries deny guidance."""

    decision: str
    name: str = ""
    reason: str | None = None


class BashSegmentInspection(NamedTuple):
    raw: str
    normalized: str
    normalization: tuple[dict[str, str], ...]
    verdict: SegmentVerdict


class BashInspection(NamedTuple):
    parsed: bool
    segments: tuple[BashSegmentInspection, ...]


def _match_deny_forms(segment: str, cwd: str, live: str) -> Rule | None:
    return match_deny(segment, live) or match_secret_operand(segment, cwd)


def _evaluate_segment(
    segment: str, cwd: str, assignments: Mapping[str, str], live: str
) -> SegmentVerdict:
    """Evaluate a single segment through DENY -> deletion scope -> DEFER -> ALLOW.

    ``decision`` is one of 'deny', 'defer', 'allow', 'unmatched'.

    The deletion scope runs before DEFER so a recursive ``rm`` confined to a temp
    root is allowed and one aimed at ``/``, the home directory or a temp root is
    denied.
    """
    deny = _match_deny_forms(segment, cwd, live)
    if deny:
        return SegmentVerdict("deny", deny.name, deny.reason)
    scope = deletion_scope.classify(segment, cwd, assignments)
    if scope is not None:
        return SegmentVerdict(scope.decision, scope.name, scope.reason)
    if _is_shell_inline_wrapper(segment):
        return SegmentVerdict("allow", "shell-inline-script")
    defer = match_secret_mention(segment, cwd) or match_defer(segment)
    if defer:
        return SegmentVerdict("defer", defer.name)
    allow = match_allow(segment)
    if allow:
        return SegmentVerdict("allow", allow.name)
    return SegmentVerdict("unmatched")


def _evaluate_unparseable_segment(command: str, cwd: str) -> SegmentVerdict:
    deny = _match_deny_forms(command, cwd, command)
    if deny:
        return SegmentVerdict("deny", deny.name, deny.reason)
    defer = match_defer(command)
    if defer:
        return SegmentVerdict("defer", defer.name)
    return SegmentVerdict("unmatched")


def inspect_bash_command(command: str, cwd: str | None = None) -> BashInspection:
    """Inspect the exact segments and rule verdicts used for evaluation."""
    if cwd is None:
        cwd = os.getcwd()
    extracted = _extract_segments(command)
    parsed = extracted is not None
    segments = extracted if extracted is not None else [_Segment(command, command)]

    inspections: list[BashSegmentInspection] = []
    assignments = deletion_scope.Assignments()
    for segment, live in segments:
        assignments.record(segment)
        verdict = (
            _evaluate_segment(segment, cwd, assignments, live)
            if parsed
            else _evaluate_unparseable_segment(segment, cwd)
        )
        inspections.append(
            BashSegmentInspection(
                raw=segment,
                normalized=normalize_for_matching(segment),
                normalization=tuple(normalization_trace(segment)),
                verdict=verdict,
            )
        )
    return BashInspection(parsed, tuple(inspections))


Decision = Literal["deny", "defer", "allow"]


class BashEvaluation(NamedTuple):
    """Full result of evaluating a bash command. ``matched`` is False for a
    defer that no rule asked for: an unmatched or unparseable segment."""

    decision: Decision
    reason: str
    matched: bool = True


def _deny_reason(name: str, guidance: str | None) -> str:
    """Deny reason surfaced to the agent, with the rule's guidance appended.

    A rule's optional guidance redirects the agent to the native alternative
    (subagent completion notification, run_in_background, KillShell/TaskStop)
    so a reason-less block does not push it toward a bypass.
    """
    base = f"Blocked by deny rule: {name}"
    return f"{base}. {guidance}" if guidance else base


def evaluate_bash_command(command: str, cwd: str | None = None) -> BashEvaluation:
    """Evaluate a bash command by splitting it into segments, running each
    through :func:`_evaluate_segment`, and aggregating strictest-wins.

    Decision precedence (most-restrictive wins): deny > defer > allow. An
    unmatched segment defers, so a command is allowed only when every segment
    matched an allow rule or an allowing deletion scope.

    ``cwd`` is the working directory the command runs in; it decides which
    recursive ``rm`` targets are project-local. Defaults to ``os.getcwd()``.
    """
    if cwd is None:
        cwd = os.getcwd()
    inspection = inspect_bash_command(command, cwd)
    if not inspection.parsed:
        verdict = inspection.segments[0].verdict
        if verdict.decision == "deny":
            return BashEvaluation("deny", _deny_reason(verdict.name, verdict.reason))
        if verdict.decision == "defer":
            return BashEvaluation("defer", f"Matched defer rule: {verdict.name}")
        return BashEvaluation("defer", "Unparseable bash", matched=False)
    if not inspection.segments:
        return BashEvaluation("allow", "Empty command")

    deny_hit: SegmentVerdict | None = None
    defer_hit: SegmentVerdict | None = None
    has_unmatched = False
    allow_names: list[str] = []
    for segment in inspection.segments:
        verdict = segment.verdict
        if verdict.decision == "deny":
            deny_hit = deny_hit or verdict
        elif verdict.decision == "defer":
            defer_hit = defer_hit or verdict
        elif verdict.decision == "allow":
            if verdict.name not in allow_names:
                allow_names.append(verdict.name)
        else:
            has_unmatched = True

    if deny_hit is not None:
        return BashEvaluation("deny", _deny_reason(deny_hit.name, deny_hit.reason))
    if defer_hit is not None:
        return BashEvaluation("defer", f"Matched defer rule: {defer_hit.name}")
    if has_unmatched:
        return BashEvaluation("defer", "No rule matched", matched=False)
    return BashEvaluation("allow", f"Allowed by rules: {', '.join(allow_names)}")


def evaluate_command(command: str, cwd: str | None = None) -> tuple[Decision, str]:
    """Decision facade over :func:`evaluate_bash_command` for callers that need
    only the (decision, reason) verdict."""
    result = evaluate_bash_command(command, cwd)
    return result.decision, result.reason
