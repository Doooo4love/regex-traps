"""Scan source code for regexes that compile fine and misbehave.

A regular expression rarely complains about the mistakes that hurt.
``(a+)+$`` passes every test you write and then hangs the process
on ``aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!``. ``".*"`` matches from the
first quote to the last one on the line. ``example.com`` matches
``exampleXcom``. A validation pattern with no anchors happily
accepts ``junk user@example.com junk``. None of these error when
you write them. They just match something else, or take forever
deciding not to.

regex-traps pulls regex literals out of Python, JavaScript,
TypeScript, Java, Go, Ruby and PHP-ish source (plus plain
one-pattern-per-line files) and checks each pattern for that class
of trap, explaining in plain English what will actually happen,
with a stable rule id you can grep for.

It is a focused trap-finder, not a regex engine and not a linter
replacement. It never executes the code it scans, and it does not
try to prove a pattern correct -- it flags shapes that are known
to bite, and stays quiet about the rest. Standard library only.
"""

import argparse
import json
import os
import re
import sys
from typing import Dict, List, NamedTuple, Optional, Set, Tuple

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}

# Extensions picked up when scanning a directory.
CODE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".java",
    ".go", ".rb", ".php", ".cs", ".kt", ".kts", ".swift", ".rs",
    ".pl", ".pm", ".regex",
}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv",
             ".tox", "dist", "build", "vendor"}

LANG_BY_EXT = {
    ".py": "python",
    ".js": "js", ".ts": "js", ".jsx": "js", ".tsx": "js",
    ".mjs": "js", ".cjs": "js",
    ".java": "java", ".go": "go", ".rb": "ruby", ".php": "php",
    ".cs": "csharp", ".kt": "java", ".kts": "java",
    ".swift": "swift", ".rs": "rust", ".pl": "perl", ".pm": "perl",
    ".regex": "plain", ".txt": "plain",
}


class Finding(NamedTuple):
    file: str
    line: int
    severity: str  # "error", "warning" or "info"
    code: str
    message: str

    def __str__(self):
        return "%s:%d: %s %s: %s" % (self.file, self.line,
                                     self.severity, self.code,
                                     self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "severity": self.severity, "code": self.code,
                "message": self.message}


class _Hit(NamedTuple):
    """One extracted regex pattern plus where it was found."""
    pattern: str
    line: int
    lang: str
    context: str          # source text just before the literal
    flags: Set[str]       # i, m, s, x, a, u where known
    method: str           # compile/search/fullmatch/... or ""


# ------------------------------------------------------------------
# Extraction: find regex literals in source text.
#
# A quoted string only counts when it sits in a regex context: as
# the first argument of a known regex call (re.compile,
# Pattern.compile, regexp.MustCompile, new RegExp, preg_match,
# .match, ...), assigned to a regex-ish variable name, or written
# as a Python raw string that actually looks like a pattern. That
# keeps ordinary strings -- paths, messages, SQL -- out of the
# results. JavaScript/Ruby /.../ literals and Ruby %r{...} are
# recognized by position, so division is not mistaken for a regex.
# ------------------------------------------------------------------

_CALL_NAMES = (
    "compile|search|match|fullmatch|findall|finditer|find|findAll|"
    "sub|gsub|split|test|exec|matches|replace|replaceAll|"
    "replaceFirst|scan|preg_match|preg_match_all|preg_replace|"
    "preg_split|MustCompile|Compile|RegExp|Regexp|Regex|new|"
    "NSRegularExpression|matchAll"
)
_CALL_BEFORE = re.compile(
    r"(?:(?P<recv>[A-Za-z_$][\w$]*)\s*(?:\.|::)\s*)?"
    r"(?P<name>" + _CALL_NAMES + r")\s*"
    r"(?:<[^>]*>\s*)?\(\s*(?:pattern\s*[:=]\s*)?$")
# Things like re.compile(, Pattern.compile(, regexp.MustCompile(,
# new RegExp(, new Regex(, Regex::new(, preg_match(,
# NSRegularExpression(pattern:
_RECEIVER_CALL = re.compile(
    r"(?:NSRegularExpression|Regexp|Regex|regexp|regex|re|Pattern)"
    r"\s*(?:\.|::)?\s*(?:new\s*)?\(?\s*(?:pattern\s*[:=]\s*)?$",
    re.I)
_ASSIGN_BEFORE = re.compile(
    r"(?P<var>[A-Za-z_$][\w$]*)\s*(?::[^=;]{0,40})?=\s*$")
_KEY_BEFORE = re.compile(
    r"[\"']?(?:pattern|regexp|regex)[\"']?\s*[:=]\s*$", re.I)

_REGEXISH_VAR = re.compile(
    r"regexp|regex|pattern|valid|email|phone|username|password|"
    r"postal|zip|slug|hostname|matcher|expression|_re$|^re_|^RE$|"
    r"^re$|_regex$|^regex", re.I)
_HTML_CONTEXT = re.compile(
    r"html|body|multiline|document|webpage|markup", re.I)

# A body that looks like a pattern rather than prose or a path.
_PATTERN_SHAPE = re.compile(
    r"\\[dwsbBAzZ]|\[[^\]]+\][*+?{]|\(\?[:=!<>P]|\^[^ ]|\$$|"
    r"\.\*|\.\+|\|")


def _lang_for(filename):
    _, ext = os.path.splitext(filename or "")
    return LANG_BY_EXT.get(ext.lower(), "unknown")


def _line_of(text, offset):
    return text.count("\n", 0, offset) + 1


def _decode_string(body, raw, lang):
    """Turn a string literal body into the pattern it denotes.

    ``"\\d+"`` in Python/Java/JS source is the pattern ``\\d+``;
    a raw string ``r"\\d+"`` already is. Control escapes become
    the characters they denote, spelled as escapes again where
    that keeps the analysis honest (a real newline in the pattern
    is shown as ``\\n``). Unknown escapes keep their backslash,
    which is what Python and JavaScript both do with them.
    """
    if raw:
        return body
    out = []
    i = 0
    simple = {"n": "\\n", "r": "\\r", "t": "\\t", "f": "\\f",
              "v": "\\v", "a": "\\a", "b": "\x08", "e": "\x1b",
              "0": "\x00", "\\": "\\", '"': '"', "'": "'",
              "/": "/", "`": "`", "$": "$"}
    while i < len(body):
        c = body[i]
        if c != "\\" or i + 1 >= len(body):
            out.append(c)
            i += 1
            continue
        nxt = body[i + 1]
        if nxt == "x" and i + 3 < len(body) + 1 and \
                re.match(r"[0-9A-Fa-f]{2}", body[i + 2:i + 4] or ""):
            out.append(chr(int(body[i + 2:i + 4], 16)))
            i += 4
        elif nxt == "u" and re.match(r"[0-9A-Fa-f]{4}",
                                      body[i + 2:i + 6] or ""):
            out.append(chr(int(body[i + 2:i + 6], 16)))
            i += 6
        elif nxt in simple:
            out.append(simple[nxt])
            i += 2
        else:
            # \d, \w, \s, \q and friends: the backslash survives
            # into the pattern (or is an error the author will
            # meet soon enough; either way it is what we scan).
            out.append("\\" + nxt)
            i += 2
    return "".join(out)


def _string_literals(text, lang):
    """Yield (start, end, body, quote, prefix) for quoted strings."""
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        # Prefix letters directly before a quote: r"...", rb'...'
        prefix = ""
        start = i
        if c in "rRbBuUfF" and lang in ("python", "unknown"):
            j = i
            while j < n and text[j] in "rRbBuUfF" and j - i < 3:
                j += 1
            if j < n and text[j] in "\"'":
                prefix = text[i:j]
                i = j
                c = text[i]
            else:
                i += 1
                continue
        if c not in "\"'`":
            i += 1
            continue
        quote = c
        if text.startswith(quote * 3, i) and quote in "\"'":
            qlen = 3
        else:
            qlen = 1
        body_start = i + qlen
        j = body_start
        raw = "r" in prefix.lower()
        while j < n:
            ch = text[j]
            if ch == "\\" and not (lang == "go" and quote == "`"):
                # Even in a raw string a backslash keeps the quote
                # from ending the literal.
                j += 2
                continue
            if text.startswith(quote * qlen, j):
                break
            if ch == "\n" and qlen == 1 and quote != "`":
                break
            j += 1
        if j >= n or not text.startswith(quote * qlen, j):
            i = body_start
            continue
        yield (start, j + qlen, text[body_start:j], quote, prefix)
        i = j + qlen


def _flags_after(text, end):
    """Regex flags named just after a literal: re.I, Pattern.MULTILINE."""
    tail = text[end:end + 120]
    # Only look as far as the end of the call/statement.
    cut = len(tail)
    for sep in (")", ";", "\n"):
        pos = tail.find(sep)
        if pos != -1:
            cut = min(cut, pos + 1)
    tail = tail[:cut]
    flags = set()
    names = {"IGNORECASE": "i", "CASE_INSENSITIVE": "i",
             "MULTILINE": "m", "DOTALL": "s", "SINGLELINE": "s",
             "ASCII": "a", "VERBOSE": "x",
             "UNICODE_CHARACTER_CLASS": "u", "UNICODE_CASE": "u"}
    for name, flag in names.items():
        if name in tail:
            flags.add(flag)
    for letter in re.findall(r"(?:re|Pattern|Regexp)\.([IMSAXU])\b",
                              tail):
        flags.add(letter.lower())
    return flags


def _strip_delimiters(pattern, lang):
    """PHP preg_* patterns carry /.../flags delimiters; strip them."""
    if lang != "php" or len(pattern) < 2:
        return pattern, set()
    delim = pattern[0]
    if delim not in "/#~%!":
        return pattern, set()
    # Find the closing delimiter, respecting escapes and classes.
    i = 1
    in_class = False
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == delim and not in_class:
            flags = set(pattern[i + 1:]) & set("imsxuU")
            return pattern[1:i], flags
        i += 1
    return pattern, set()


def _extract_quoted(text, lang):
    hits = []
    literals = list(_string_literals(text, lang))
    if lang in ("python", "unknown"):
        # Implicit concatenation: r"foo|" r"bar" is one pattern,
        # not two fragments each ending in an empty branch.
        merged = []
        for lit in literals:
            if merged and text[merged[-1][1]:lit[0]].strip() == "":
                prev = merged[-1]

                def decoded(body, prefix, quote):
                    if prefix.startswith("decoded"):
                        return body
                    raw = "r" in prefix.lower()
                    return _decode_string(body, raw, lang)

                any_raw = "r" in prev[4].lower() or \
                    "r" in lit[4].lower()
                merged[-1] = (
                    prev[0], lit[1],
                    decoded(prev[2], prev[4], prev[3]) +
                    decoded(lit[2], lit[4], lit[3]),
                    prev[3], "decoded:r" if any_raw else "decoded")
            else:
                merged.append(lit)
        literals = merged
    for start, end, body, quote, prefix in literals:
        # Skip full-line comments cheaply: a literal that only
        # appears inside one is documentation, not a pattern.
        line_start = text.rfind("\n", 0, start) + 1
        before_on_line = text[line_start:start].strip()
        if before_on_line.startswith(("//", "#", "*", "/*")):
            continue
        context = text[max(0, start - 240):start]
        # The relevant context is the current statement.
        stmt = re.split(r"[;\n]", context)[-1] if lang != "python" \
            else context
        raw = "r" in prefix.lower() or (lang == "go" and quote == "`")
        pattern = body if prefix.startswith("decoded") else \
            _decode_string(body, raw, lang)
        if "${" in body or "#{" in body:
            continue  # interpolated: the real pattern is not here
        method = ""
        is_regex = False
        call = _CALL_BEFORE.search(stmt.rstrip())
        if call:
            method = call.group("name")
            recv = call.group("recv") or ""
            # .match/.search/.replace/.split on a string are regex
            # calls in JS/Ruby/Python-ish code; .split(",") is not,
            # and the pattern-shape check below sorts that out.
            if method in ("match", "search", "replace", "split",
                          "test", "exec", "scan", "gsub", "find",
                          "findAll", "matchAll"):
                is_regex = bool(_PATTERN_SHAPE.search(pattern)) or \
                    recv.lower() in ("re", "regex", "regexp")
            elif method == "new":
                is_regex = bool(re.search(
                    r"(?:RegExp|Regexp|Regex)\s*$",
                    stmt.rstrip()[:-3].rstrip())) or \
                    "RegExp" in stmt or "Regexp" in stmt or \
                    "Regex" in stmt
            else:
                is_regex = True
        elif _RECEIVER_CALL.search(stmt.rstrip()) and \
                re.search(r"(?:re|regex|regexp|Pattern|Regexp|Regex|"
                          r"NSRegularExpression)\b", stmt, re.I):
            is_regex = True
        elif _KEY_BEFORE.search(stmt.rstrip()):
            is_regex = True
        else:
            assign = _ASSIGN_BEFORE.search(stmt.rstrip())
            if assign:
                var = assign.group("var")
                if _REGEXISH_VAR.search(var):
                    is_regex = True
                elif raw and _PATTERN_SHAPE.search(pattern) and \
                        not re.match(r"[A-Za-z]:\\", pattern):
                    is_regex = True
                elif quote == "`" and lang == "go" and \
                        _PATTERN_SHAPE.search(pattern):
                    is_regex = True
            elif raw and _PATTERN_SHAPE.search(pattern) and \
                    re.search(r"\breturn\s*$", stmt.rstrip()):
                is_regex = True
        if not is_regex or not pattern:
            continue
        pattern, delim_flags = _strip_delimiters(pattern, lang)
        flags = _flags_after(text, end) | delim_flags
        hits.append(_Hit(pattern, _line_of(text, start), lang,
                         context, flags, method))
    return hits


_SLASH_FLAGS = {"js": set("gimsuyd"), "ruby": set("imxounse"),
                "php": set("imsxuU"), "unknown": set("gimsuyd")}


def _extract_slash_literals(text, lang):
    """JavaScript/Ruby /.../flags literals, told apart from division."""
    if lang not in ("js", "ruby", "unknown"):
        return []
    hits = []
    i = 0
    n = len(text)
    allowed_flags = _SLASH_FLAGS.get(lang, set("gimsuyd"))
    while i < n:
        if text[i] != "/" or text[i:i + 2] in ("//", "/*"):
            i += 1
            continue
        # What precedes it decides regex vs division.
        j = i - 1
        while j >= 0 and text[j] in " \t":
            j -= 1
        prev = text[j] if j >= 0 else ""
        word_before = ""
        if prev.isalnum() or prev in "_$":
            k = j
            while k >= 0 and (text[k].isalnum() or text[k] in "_$"):
                k -= 1
            word_before = text[k + 1:j + 1]
            if word_before not in ("return", "case", "if", "unless",
                                   "while", "until", "when", "and",
                                   "or", "not", "typeof", "in", "of"):
                i += 1
                continue
        elif prev not in "=(:,[!&|?;{}+-*%<>~^":
            i += 1
            continue
        # Scan the literal: no newline, \/ and [/] do not end it.
        k = i + 1
        in_class = False
        while k < n and text[k] != "\n":
            c = text[k]
            if c == "\\":
                k += 2
                continue
            if c == "[":
                in_class = True
            elif c == "]":
                in_class = False
            elif c == "/" and not in_class:
                break
            k += 1
        if k >= n or text[k] != "/" or k == i + 1:
            i += 1
            continue
        pattern = text[i + 1:k]
        f = k + 1
        while f < n and text[f].isalpha():
            f += 1
        flag_text = text[k + 1:f]
        if set(flag_text) - allowed_flags:
            i += 1
            continue
        # After the flags must come something that can follow a
        # regex literal, not more of a path or identifier.
        after = text[f] if f < n else ""
        if after and (after.isalnum() or after in "_$/"):
            i += 1
            continue
        line_start = text.rfind("\n", 0, i) + 1
        if text[line_start:i].strip().startswith(("//", "#", "*")):
            i = f
            continue
        context = text[max(0, i - 240):i]
        hits.append(_Hit(pattern, _line_of(text, i), lang, context,
                         set(flag_text), ""))
        i = f
    # Ruby %r{...} / %r(...) / %r[...]
    if lang == "ruby":
        pairs = {"{": "}", "(": ")", "[": "]", "<": ">"}
        for m in re.finditer(r"%r([\{\(\[<])", text):
            open_c = m.group(1)
            close_c = pairs[open_c]
            depth = 1
            k = m.end()
            while k < n and depth:
                if text[k] == "\\":
                    k += 2
                    continue
                if text[k] == open_c:
                    depth += 1
                elif text[k] == close_c:
                    depth -= 1
                k += 1
            if depth:
                continue
            pattern = text[m.end():k - 1]
            f = k
            while f < n and text[f].isalpha():
                f += 1
            context = text[max(0, m.start() - 240):m.start()]
            hits.append(_Hit(pattern, _line_of(text, m.start()),
                             lang, context, set(text[k:f]), ""))
    return hits


def _extract(text, filename, patterns_only=False):
    lang = _lang_for(filename)
    if patterns_only or lang == "plain":
        hits = []
        for idx, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            hits.append(_Hit(stripped, idx,
                             "plain" if lang == "plain" else lang,
                             "", set(), ""))
        return hits
    hits = _extract_quoted(text, lang)
    hits.extend(_extract_slash_literals(text, lang))
    # A slash literal inside a quoted string would have been
    # rejected by position; dedupe exact repeats on one line.
    seen = set()
    unique = []
    for hit in sorted(hits, key=lambda h: h.line):
        key = (hit.line, hit.pattern)
        if key in seen:
            continue
        seen.add(key)
        unique.append(hit)
    return unique


# ------------------------------------------------------------------
# Pattern parsing. Just enough structure for the rules: atoms,
# groups, alternation branches, quantifiers, character classes.
# Escapes and classes are respected, so a ``\(`` is a literal
# parenthesis and ``[*+]`` is a class, not two quantifiers.
# ------------------------------------------------------------------

_UNIVERSE = set(chr(c) for c in range(9, 127))
_DIGITS = set("0123456789")
_WORD = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
            "0123456789_")
_SPACE = set(" \t\n\r\f\v")


class _Tok(object):
    __slots__ = ("kind", "raw", "pos", "char", "quant", "group_type",
                 "match", "negated", "inner")

    def __init__(self, kind, raw, pos, char=None):
        self.kind = kind      # literal/dot/class/escape/anchor/
        #                       group_start/group_end/alt/flag
        self.raw = raw
        self.pos = pos
        self.char = char      # literal char, or escape letter
        self.quant = None     # (min, max_or_None, lazy)
        self.group_type = ""  # capture/noncapture/lookahead/...
        self.match = -1       # index of matching group token
        self.negated = False  # character class [^...]
        self.inner = ""       # character class body

    @property
    def quantified(self):
        return self.quant is not None

    @property
    def unbounded(self):
        return self.quant is not None and self.quant[1] is None


_QUANT_RE = re.compile(r"\{(\d+)(?:,(\d*))?\}")


def _parse(pattern):
    """Tokenize *pattern*. Returns (tokens, capturing_group_count)."""
    toks = []  # type: List[_Tok]
    stack = []
    groups = 0
    i = 0
    n = len(pattern)

    def last_atom():
        if toks and toks[-1].kind in ("literal", "dot", "class",
                                       "escape", "anchor",
                                       "group_end"):
            return toks[-1]
        return None

    while i < n:
        c = pattern[i]
        start = i
        if c == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            if nxt == "Q":
                end = pattern.find("\\E", i + 2)
                end = n if end == -1 else end
                for ch in pattern[i + 2:end]:
                    toks.append(_Tok("literal", ch, start, ch))
                i = end + 2 if end < n else n
                continue
            if nxt in "pP" and i + 2 < n and pattern[i + 2] == "{":
                end = pattern.find("}", i + 3)
                end = n - 1 if end == -1 else end
                toks.append(_Tok("escape", pattern[i:end + 1], start,
                                 nxt))
                i = end + 1
                continue
            if nxt in "kKg" and i + 2 < n and pattern[i + 2] in "<'":
                closer = ">" if pattern[i + 2] == "<" else "'"
                end = pattern.find(closer, i + 3)
                end = n - 1 if end == -1 else end
                toks.append(_Tok("escape", pattern[i:end + 1], start,
                                 nxt))
                i = end + 1
                continue
            if nxt == "x" and re.match(r"[0-9A-Fa-f]{2}",
                                       pattern[i + 2:i + 4] or ""):
                toks.append(_Tok("literal", pattern[i:i + 4], start,
                                 chr(int(pattern[i + 2:i + 4], 16))))
                i += 4
                continue
            if nxt == "u" and pattern[i + 2:i + 3] == "{":
                end = pattern.find("}", i + 3)
                if end != -1:
                    toks.append(_Tok("literal", pattern[i:end + 1],
                                     start, "\ufffd"))
                    i = end + 1
                    continue
            if nxt in "dDwWsShHvV":
                toks.append(_Tok("escape", pattern[i:i + 2], start, nxt))
            elif nxt in "bBAzZG":
                toks.append(_Tok("anchor", pattern[i:i + 2], start, nxt))
            elif nxt.isdigit() and nxt != "0":
                toks.append(_Tok("escape", pattern[i:i + 2], start, nxt))
            elif nxt.isalpha():
                # \n, \t, \r, \f, \v, \a, \e and unknown escapes.
                kind = "escape" if nxt in "nrtfvae" else "unknown"
                toks.append(_Tok(kind, pattern[i:i + 2], start, nxt))
            else:
                toks.append(_Tok("literal", pattern[i:i + 2], start, nxt))
            i += 2
            continue
        if c == "[":
            j = i + 1
            negated = False
            if j < n and pattern[j] == "^":
                negated = True
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n:
                if pattern[j] == "\\":
                    j += 2
                    continue
                if pattern[j] == "[" and pattern[j + 1:j + 2] == ":":
                    end = pattern.find(":]", j + 2)
                    if end != -1:
                        j = end + 2
                        continue
                if pattern[j] == "]":
                    break
                j += 1
            tok = _Tok("class", pattern[i:j + 1], start)
            tok.negated = negated
            inner_start = i + 2 if negated else i + 1
            tok.inner = pattern[inner_start:j]
            toks.append(tok)
            i = j + 1
            continue
        if c == "(":
            rest = pattern[i:]
            group_type = "capture"
            consumed = 1
            m = re.match(r"\(\?([A-Za-z-]*)([:)])", rest)
            if rest.startswith("(?#"):
                end = pattern.find(")", i + 3)
                i = n if end == -1 else end + 1
                continue
            elif rest.startswith("(?:"):
                group_type, consumed = "noncapture", 3
            elif rest.startswith("(?="):
                group_type, consumed = "lookahead", 3
            elif rest.startswith("(?!"):
                group_type, consumed = "neg_lookahead", 3
            elif rest.startswith("(?<="):
                group_type, consumed = "lookbehind", 4
            elif rest.startswith("(?<!"):
                group_type, consumed = "neg_lookbehind", 4
            elif rest.startswith("(?>"):
                group_type, consumed = "atomic", 3
            elif re.match(r"\(\?P<[^>]+>", rest):
                group_type = "capture"
                consumed = re.match(r"\(\?P<[^>]+>", rest).end()
            elif re.match(r"\(\?<[^>]+>", rest) or \
                    re.match(r"\(\?'[^']+'", rest):
                group_type = "capture"
                consumed = re.match(r"\(\?(?:<[^>]+>|'[^']+')",
                                    rest).end()
            elif re.match(r"\(\?P=[^)]+\)", rest):
                raw = re.match(r"\(\?P=[^)]+\)", rest).group(0)
                toks.append(_Tok("escape", raw, start, "P"))
                i += len(raw)
                continue
            elif m and m.group(2) == ")":
                # Inline flag directive: (?i), (?im-s), ...
                tok = _Tok("flag", m.group(0), start, m.group(1))
                toks.append(tok)
                i += m.end()
                continue
            elif m and m.group(2) == ":":
                group_type, consumed = "scoped_flags", m.end()
            elif rest.startswith("(?"):
                group_type, consumed = "noncapture", 2
            if group_type == "capture":
                groups += 1
            tok = _Tok("group_start", pattern[i:i + consumed], start)
            tok.group_type = group_type
            stack.append(len(toks))
            toks.append(tok)
            i += consumed
            continue
        if c == ")":
            tok = _Tok("group_end", c, start)
            if stack:
                open_idx = stack.pop()
                tok.match = open_idx
                toks[open_idx].match = len(toks)
                tok.group_type = toks[open_idx].group_type
            toks.append(tok)
            i += 1
            continue
        if c == "|":
            toks.append(_Tok("alt", c, start))
            i += 1
            continue
        if c in "*+?" or (c == "{" and _QUANT_RE.match(pattern, i)):
            atom = last_atom()
            if atom is not None and atom.quant is None:
                if c == "*":
                    quant, i = (0, None), i + 1
                elif c == "+":
                    quant, i = (1, None), i + 1
                elif c == "?":
                    quant, i = (0, 1), i + 1
                else:
                    m = _QUANT_RE.match(pattern, i)
                    lo = int(m.group(1))
                    if m.group(2) is None:
                        hi = lo
                    elif m.group(2) == "":
                        hi = None
                    else:
                        hi = int(m.group(2))
                    quant, i = (lo, hi), m.end()
                lazy = False
                if i < n and pattern[i] == "?":
                    lazy = True
                    i += 1
                elif i < n and pattern[i] == "+":
                    i += 1  # possessive marker
                atom.quant = (quant[0], quant[1], lazy)
                atom.raw = pattern[atom.pos:i] \
                    if atom.kind != "group_end" else atom.raw
                continue
            # No atom to quantify (or already quantified): in most
            # engines this is an error or a literal; either way it
            # is not one of the silent traps, so treat as literal.
            toks.append(_Tok("literal", c, start, c))
            i += 1
            continue
        if c in "^$":
            toks.append(_Tok("anchor", c, start, c))
            i += 1
            continue
        if c == ".":
            toks.append(_Tok("dot", c, start, c))
            i += 1
            continue
        toks.append(_Tok("literal", c, start, c))
        i += 1
    return toks, groups


def _branches(toks, lo, hi):
    """Split toks[lo:hi] into alternation branches at this level.

    Returns a list of (start, end) index ranges into *toks*.
    """
    branches = []
    depth = 0
    start = lo
    for idx in range(lo, hi):
        kind = toks[idx].kind
        if kind == "group_start":
            depth += 1
        elif kind == "group_end":
            depth -= 1
        elif kind == "alt" and depth == 0:
            branches.append((start, idx))
            start = idx + 1
    branches.append((start, hi))
    return branches


def _significant(toks, lo, hi):
    """Indices in toks[lo:hi] that are not flag directives."""
    return [i for i in range(lo, hi) if toks[i].kind != "flag"]


def _class_chars(tok):
    """Approximate character set of a [...] class token."""
    chars = set()
    inner = tok.inner
    items = []  # (char_or_None, escape_letter_or_None)
    i = 0
    while i < len(inner):
        c = inner[i]
        if c == "\\" and i + 1 < len(inner):
            nxt = inner[i + 1]
            if nxt in "dDwWsS":
                items.append((None, nxt))
            elif nxt == "n":
                items.append(("\n", None))
            elif nxt == "t":
                items.append(("\t", None))
            elif nxt == "r":
                items.append(("\r", None))
            else:
                items.append((nxt, None))
            i += 2
        elif c == "[" and inner[i + 1:i + 2] == ":":
            end = inner.find(":]", i + 2)
            if end == -1:
                items.append((c, None))
                i += 1
            else:
                name = inner[i + 2:end].lstrip("^")
                posix = {"digit": _DIGITS, "alpha": _WORD - _DIGITS
                         - {"_"}, "alnum": _WORD - {"_"},
                         "space": _SPACE, "word": _WORD,
                         "upper": set("ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
                         "lower": set("abcdefghijklmnopqrstuvwxyz")}
                chars |= posix.get(name, set())
                i = end + 2
        else:
            items.append((c, None))
            i += 1
    idx = 0
    while idx < len(items):
        char, esc = items[idx]
        if esc:
            base = {"d": _DIGITS, "w": _WORD, "s": _SPACE}[esc.lower()]
            chars |= (_UNIVERSE - base) if esc.isupper() else base
            idx += 1
            continue
        if idx + 2 < len(items) and items[idx + 1] == ("-", None) \
                and items[idx + 2][0] is not None:
            lo, hi = char, items[idx + 2][0]
            if ord(lo) <= ord(hi) and ord(hi) - ord(lo) < 512:
                chars |= set(chr(x) for x in range(ord(lo),
                                                   ord(hi) + 1))
            idx += 3
            continue
        if char is not None:
            chars.add(char)
        idx += 1
    if tok.negated:
        chars = _UNIVERSE - chars
    return chars


def _atom_chars(toks, idx):
    """Approximate set of characters atom toks[idx] can start with."""
    tok = toks[idx]
    if tok.kind == "literal":
        return {tok.char} if tok.char else set()
    if tok.kind == "dot":
        return set(_UNIVERSE)
    if tok.kind == "class":
        return _class_chars(tok)
    if tok.kind == "escape":
        letter = tok.char or ""
        if letter.lower() in "dws" and len(letter) == 1:
            base = {"d": _DIGITS, "w": _WORD, "s": _SPACE}[letter.lower()]
            return (_UNIVERSE - base) if letter.isupper() else set(base)
        if letter in "nrt":
            return {"\n" if letter == "n" else
                    "\r" if letter == "r" else "\t"}
        return set()
    if tok.kind == "group_end" and tok.match >= 0:
        chars = set()
        for lo, hi in _branches(toks, tok.match + 1, idx):
            first = _first_atom(toks, lo, hi)
            if first is not None:
                chars |= _atom_chars(toks, first)
        return chars
    return set()


def _first_atom(toks, lo, hi):
    """First consuming atom in toks[lo:hi], skipping anchors."""
    idx = lo
    while idx < hi:
        tok = toks[idx]
        if tok.kind in ("flag", "anchor"):
            idx += 1
            continue
        if tok.kind == "group_start":
            if tok.group_type in ("lookahead", "neg_lookahead",
                                  "lookbehind", "neg_lookbehind"):
                idx = (tok.match + 1) if tok.match >= 0 else idx + 1
                continue
            # A group atom is represented by its closing token.
            return tok.match if tok.match >= 0 else None
        return idx
    return None


def _branch_text(pattern, toks, lo, hi):
    if lo >= hi:
        return ""
    return pattern[toks[lo].pos:
                   toks[hi - 1].pos + len(toks[hi - 1].raw)]


def _literal_branch(toks, lo, hi):
    """The literal string of a branch, or None if it is not literal."""
    chars = []
    for idx in range(lo, hi):
        tok = toks[idx]
        if tok.kind != "literal" or tok.quantified:
            return None
        chars.append(tok.char or "")
    return "".join(chars)


def _snippet(pattern, limit=48):
    text = pattern.replace("\n", "\\n")
    if len(text) > limit:
        text = text[:limit - 3] + "..."
    return "`" + text + "`"


# ------------------------------------------------------------------
# Rules. Each returns (severity, code, message) tuples; analyze()
# keeps at most one finding per rule per pattern, so a pattern with
# three nested quantifiers is told about once, clearly.
# ------------------------------------------------------------------

_KNOWN_ESCAPES = {
    "python": set("dDwWsSbBAzZnrtfva xuUN"),
    "js": set("dDwWsSbBnrtvf0xupPc"),
    "java": set("dDwWsSbBAzZGnrtfaexupPQEhHvVRk"),
    "go": set("dDwWsSbBAznrtfvaxupPQE"),
    "ruby": set("dDwWsSbBAzZGnrtfvaexupPhHkg"),
    "php": set("dDwWsSbBAzZGnrtfvaexupPhHkQERK"),
    "csharp": set("dDwWsSbBAzZGnrtfvaexupP"),
    "swift": set("dDwWsSbBAzZnrtfvaxupP"),
    "rust": set("dDwWsSbBAzZnrtfvaxupP"),
    "perl": set("dDwWsSbBAzZGnrtfvaexupPhHkQERK"),
    "plain": set("dDwWsSbBAzZGnrtfvaexupPhHkQERKc0"),
    "unknown": set("dDwWsSbBAzZGnrtfvaexupPhHkQERKc0"),
}


def _analyze(hit):
    pattern = hit.pattern
    lang = hit.lang
    toks, group_count = _parse(pattern)
    found = []

    def add(severity, code, message):
        found.append((severity, code, message))

    # Global flags: from the call site, the literal, and any
    # leading (?imsxa) directive.
    flags = set(hit.flags)
    for tok in toks:
        if tok.kind == "flag" and tok.pos == 0:
            flags |= set(tok.char or "") & set("imsxau")
        elif tok.kind != "flag":
            break
    # Validation context means *this* literal's statement (or the
    # function/assignment line right above it), not some earlier
    # statement that happens to mention email.
    context_lines = hit.context.splitlines()
    current_line = context_lines[-1] if context_lines else ""

    def validation_name(name):
        if re.search(r"context|shape|hint|example", name, re.I):
            return False
        return bool(re.search(
            r"valid|email|phone|username|password|postal|zip|"
            r"slug|hostname", name, re.I))

    validation = False
    assign_m = re.search(
        r"([A-Za-z_$][\w$]*)\s*(?::[^=;]{0,40})?=\s*([^=]*)$",
        current_line)
    if assign_m and validation_name(assign_m.group(1)) and \
            not re.search(r"findall|finditer|\blen\s*\(",
                          assign_m.group(2)):
        validation = True
    def_m = re.search(r"\b(?:def|function|func)\s+(\w+)",
                      current_line)
    if def_m and validation_name(def_m.group(1)):
        validation = True
    if not validation and len(context_lines) >= 2:
        prev_line = context_lines[-2]
        prev_def = re.search(r"\b(?:def|function|func)\s+(\w+)",
                             prev_line)
        prev_assign = re.search(
            r"([A-Za-z_$][\w$]*)\s*(?::[^=;]{0,40})?=\s*$",
            prev_line)
        if (prev_def and validation_name(prev_def.group(1)) and
                current_line.lstrip().startswith("return")) or \
                (prev_assign and
                 validation_name(prev_assign.group(1))):
            validation = True
    near_context = current_line
    if len(context_lines) >= 2 and \
            context_lines[-2].rstrip().endswith(("=", "(")):
        near_context = context_lines[-2] + " " + current_line
    full_match = hit.method in ("fullmatch", "matches")
    top_branches = _branches(toks, 0, len(toks))

    def branch_anchored(lo, hi, at_start):
        sig = _significant(toks, lo, hi)
        if not sig:
            return False
        tok = toks[sig[0] if at_start else sig[-1]]
        if tok.kind != "anchor":
            return False
        return tok.char in ("^", "A") if at_start else \
            tok.char in ("$", "z", "Z")

    anchored_start = all(branch_anchored(lo, hi, True)
                         for lo, hi in top_branches)
    anchored_end = all(branch_anchored(lo, hi, False)
                       for lo, hi in top_branches)

    # --- nested-quantifier -------------------------------------
    # (a+)+, (.*)*, ([a-z]+)*, (\w+\s?)* : an unbounded quantifier
    # inside an unbounded quantified group, where the inner one
    # can hand characters back to the outer one. On a near-miss
    # input the engine tries every way of splitting the run.
    for idx, tok in enumerate(toks):
        if tok.kind != "group_end" or not tok.unbounded or \
                tok.match < 0:
            continue
        inner_lo, inner_hi = tok.match + 1, idx
        for j in range(inner_lo, inner_hi):
            inner = toks[j]
            if not inner.unbounded:
                continue
            if inner.kind not in ("literal", "dot", "class",
                                  "escape", "group_end"):
                continue
            # Only direct members of the group count; a quantified
            # atom buried in a subgroup is that subgroup's problem
            # (and gets flagged when we reach it, if it qualifies).
            depth = 0
            direct = True
            for k in range(inner_lo, j):
                if toks[k].kind == "group_start":
                    depth += 1
                elif toks[k].kind == "group_end":
                    depth -= 1
            if depth != 0:
                continue
            sig = _significant(toks, inner_lo, inner_hi)
            # Skip anchors when deciding what the group contains.
            sig = [s for s in sig if toks[s].kind != "anchor"]
            sole = len(sig) == 1
            # What follows the inner atom inside the group?
            after = [s for s in sig if s > j]
            risky = sole or not after
            if after:
                nxt = toks[after[0]]
                if nxt.quantified and nxt.quant[0] == 0:
                    risky = True  # (\w+\s?)* : separator is optional
                elif _atom_chars(toks, j) & _atom_chars(toks, after[0]):
                    risky = True  # inner can trade chars with next
            if risky:
                add("error", "nested-quantifier",
                    "nested quantifiers in %s: an unbounded repeat "
                    "inside an unbounded quantified group lets the "
                    "engine split the same run of characters "
                    "countless ways, so a near-miss input (the "
                    "right prefix, then one wrong character) can "
                    "hang the process -- this is the classic "
                    "catastrophic-backtracking shape. Keep one "
                    "quantifier: drop the inner or outer repeat, "
                    "or make the inner class unable to match what "
                    "follows it" % _snippet(pattern))
                break
        else:
            continue
        break

    # --- overlapping-alternation / duplicate / shadow / empty --
    levels = [(0, len(toks), None)]
    for idx, tok in enumerate(toks):
        if tok.kind == "group_end" and tok.match >= 0:
            levels.append((tok.match + 1, idx, tok))
    for lo, hi, group_tok in levels:
        branches = _branches(toks, lo, hi)
        if len(branches) < 2:
            continue
        texts = [_branch_text(pattern, toks, b_lo, b_hi)
                 for b_lo, b_hi in branches]
        # empty-alternation
        if any(not _significant(toks, b_lo, b_hi)
               for b_lo, b_hi in branches):
            add("warning", "empty-alternation",
                "empty branch in %s: one side of a `|` matches the "
                "empty string, so the pattern can succeed while "
                "consuming nothing -- usually a stray `|` or a "
                "generated list with a gap in it. Remove the empty "
                "branch, or write `(?:...)?` if optional is really "
                "what you mean" % _snippet(pattern))
        # duplicate-alternation
        seen = set()
        for text in texts:
            if text and text in seen:
                add("info", "duplicate-alternation",
                    "duplicate branch `%s` in %s: the same "
                    "alternative appears twice, so the second copy "
                    "can never be the one that matches -- harmless "
                    "to the engine, but it usually means a branch "
                    "was edited in one place and not the other"
                    % (text, _snippet(pattern)))
                break
            seen.add(text)
        quantified_group = group_tok is not None and \
            group_tok.unbounded
        if quantified_group:
            # overlapping-alternation: (a|aa)+, (foo|foobar)+
            done = False
            for a in range(len(branches)):
                for b in range(len(branches)):
                    if a == b or texts[a] == texts[b]:
                        continue
                    lit_a = _literal_branch(toks, *branches[a])
                    lit_b = _literal_branch(toks, *branches[b])
                    prefix = lit_a and lit_b and \
                        lit_b.startswith(lit_a) and lit_a != lit_b
                    first_a = _first_atom(toks, *branches[a])
                    first_b = _first_atom(toks, *branches[b])
                    overlap = False
                    if first_a is not None and first_b is not None:
                        overlap = bool(_atom_chars(toks, first_a) &
                                       _atom_chars(toks, first_b))
                    if prefix or overlap:
                        add("warning", "overlapping-alternation",
                            "overlapping alternatives under a "
                            "quantifier in %s: branches like `%s` "
                            "and `%s` can match the same text, so "
                            "on a near-miss input the engine retries "
                            "every way of dividing the run between "
                            "repetitions -- another catastrophic-"
                            "backtracking shape. Make the branches "
                            "start with different characters, or "
                            "drop the outer quantifier"
                            % (_snippet(pattern), texts[a], texts[b]))
                        done = True
                        break
                if done:
                    break
        else:
            # alternation-shadow: (cat|caterpillar) -- the shorter
            # branch wins first, but only when the match can
            # actually succeed stopping there. A required suffix
            # that cannot match the rest of the long branch
            # (a separator, an end anchor, \b) forces the engine
            # to backtrack into the longer branch, which is
            # correct, so those are not flagged.
            after = _significant(toks, hi + 1, len(toks)) \
                if group_tok is not None else []

            def can_stop_early(short, long):
                if anchored_end and group_tok is None:
                    return False
                if not after:
                    return True
                # Can the rest of the pattern match starting at
                # the remainder of the long branch? Track the
                # offsets into that remainder it can reach.
                rest = long[len(short):]
                positions = {0}
                idx = 0
                while idx < len(after) and positions:
                    tok_idx = after[idx]
                    tok = toks[tok_idx]
                    idx += 1
                    if tok.kind == "alt":
                        return True  # too complex; assume yes
                    if tok.kind == "group_start":
                        if tok.match < 0:
                            return True
                        # Treat the whole group as one atom.
                        end_pos = after.index(tok.match) \
                            if tok.match in after else len(after)
                        idx = end_pos + 1
                        tok_idx = tok.match
                        tok = toks[tok_idx]
                    if tok.kind == "group_end":
                        continue
                    if tok.kind == "anchor":
                        if tok.char in ("$", "z", "Z"):
                            positions = {pos for pos in positions
                                         if pos == len(rest)}
                        elif tok.char == "b":
                            positions = {
                                pos for pos in positions
                                if (pos < len(rest) and
                                    (rest[pos].isalnum() or
                                     rest[pos] == "_")) !=
                                bool(short and
                                     (short[-1].isalnum() or
                                      short[-1] == "_"))}
                        elif tok.char == "^":
                            positions = set()
                        continue
                    chars = _atom_chars(toks, tok_idx)
                    if not chars:
                        return True  # backreference etc; assume yes
                    lo_q, hi_q = (tok.quant[0], tok.quant[1]) \
                        if tok.quantified else (1, 1)
                    reached = set()
                    for pos in positions:
                        taken = 0
                        while True:
                            if taken >= lo_q:
                                reached.add(pos + taken)
                            if hi_q is not None and taken >= hi_q:
                                break
                            if pos + taken >= len(rest) or \
                                    rest[pos + taken] not in chars:
                                break
                            taken += 1
                    positions = reached
                return bool(positions)

            if True:
                lits = [_literal_branch(toks, b_lo, b_hi)
                        for b_lo, b_hi in branches]
                for a in range(len(lits)):
                    for b in range(a + 1, len(lits)):
                        if lits[a] and lits[b] and \
                                lits[b].startswith(lits[a]) and \
                                lits[a] != lits[b] and \
                                can_stop_early(lits[a], lits[b]):
                            add("warning", "alternation-shadow",
                                "`%s` comes before `%s` in %s: "
                                "alternation is ordered, so the "
                                "shorter branch matches first and "
                                "the longer one is never reached "
                                "for that text -- the match quietly "
                                "stops early. Put the longer "
                                "alternative first"
                                % (lits[a], lits[b],
                                   _snippet(pattern)))
                            a = len(lits)
                            break
                    else:
                        continue
                    break

    # --- adjacent-unbounded ------------------------------------
    # .*.* , \d+\d+, [a-z]*[a-z]* : two unbounded repeats side by
    # side over the same characters.
    sig_all = _significant(toks, 0, len(toks))
    for pos in range(len(sig_all) - 1):
        a_idx, b_idx = sig_all[pos], sig_all[pos + 1]
        a, b = toks[a_idx], toks[b_idx]
        if a.kind in ("group_start", "alt", "anchor") or \
                b.kind in ("group_start", "alt", "anchor",
                           "group_end"):
            continue
        if not (a.unbounded and b.unbounded):
            continue
        # Atoms in different branches/groups are not adjacent in
        # the match even if they are adjacent in the token list.
        if any(toks[k].kind in ("alt", "group_start", "group_end")
               for k in range(a_idx + 1, b_idx)):
            continue
        if _atom_chars(toks, a_idx) & _atom_chars(toks, b_idx):
            add("warning", "adjacent-unbounded",
                "adjacent unbounded repeats in %s: two repeats in "
                "a row can match the same characters, so the "
                "engine tries every split between them on a "
                "near-miss input. Merge them into one repeat, or "
                "separate them with something neither can match"
                % _snippet(pattern))
            break

    # --- greedy-delimiter --------------------------------------
    pairs = {'"': '"', "'": "'", "<": ">", ">": "<", "(": ")",
             "[": "]", "{": "}", "`": "`", "/": "/"}
    for pos in range(1, len(sig_all) - 1):
        prev_tok = toks[sig_all[pos - 1]]
        tok = toks[sig_all[pos]]
        next_tok = toks[sig_all[pos + 1]]
        if tok.kind != "dot" or not tok.unbounded or tok.quant[2]:
            continue
        if prev_tok.kind == "literal" and \
                next_tok.kind == "literal" and \
                pairs.get(prev_tok.char) == next_tok.char:
            add("warning", "greedy-delimiter",
                "greedy `.*` between delimiters in %s: it matches "
                "from the first %s to the *last* %s on the line, "
                "swallowing everything in between, including any "
                "closing delimiter you meant to stop at. Use a "
                "negated class like `[^%s]*`, or make it lazy "
                "(`.*?`) if the first closing delimiter is the "
                "one you want"
                % (_snippet(pattern), prev_tok.char, next_tok.char,
                   prev_tok.char if prev_tok.char == next_tok.char
                   else next_tok.char))
            break

    # --- unescaped-dot -----------------------------------------
    for pos, idx in enumerate(sig_all):
        tok = toks[idx]
        if tok.kind != "dot" or tok.quantified:
            continue
        prev_tok = toks[sig_all[pos - 1]] if pos > 0 else None
        next_tok = toks[sig_all[pos + 1]] \
            if pos + 1 < len(sig_all) else None
        if prev_tok is None or next_tok is None:
            continue
        prev_lit = prev_tok.kind == "literal" and \
            (prev_tok.char or "").isalnum()
        next_lit = next_tok.kind == "literal" and \
            (next_tok.char or "").isalnum()
        prev_digit = prev_tok.kind == "escape" and \
            prev_tok.char == "d"
        next_digit = next_tok.kind == "escape" and \
            next_tok.char == "d"
        prev_wordy = prev_tok.kind in ("class", "escape") and \
            prev_tok.quantified
        if (prev_lit and next_lit) or (prev_digit and next_digit) \
                or (prev_wordy and next_lit):
            add("warning", "unescaped-dot",
                "unescaped `.` in %s: between word characters it "
                "still means \"any character\", so this also "
                "matches the same text with any other character "
                "where the dot is -- `example.com` matches "
                "`exampleXcom`, and a version or IP pattern "
                "matches almost anything. Write `\\.` for a "
                "literal dot" % _snippet(pattern))
            break

    # --- missing-anchors ---------------------------------------
    password_shape = len(re.findall(r"\(\?=", pattern)) >= 2 and \
        pattern.lstrip().startswith("(?=")
    if (validation or password_shape) and not full_match and \
            not (anchored_start and anchored_end):
        missing = []
        if not anchored_start:
            missing.append("start anchor (`^` or `\\A`)")
        if not anchored_end:
            missing.append("end anchor (`$`, or `\\z` where the "
                           "engine has it)")
        add("warning", "missing-anchors",
            "validation pattern %s has no %s: searching and "
            "matching find a match *anywhere* in the string, so "
            "input with junk before or after the good part still "
            "passes. Anchor both ends, or use a full-match API "
            "where the language has one"
            % (_snippet(pattern), " or ".join(missing)))

    # --- anchor-alternation ------------------------------------
    if len(top_branches) > 1:
        starts = [branch_anchored(lo, hi, True)
                  for lo, hi in top_branches]
        ends = [branch_anchored(lo, hi, False)
                for lo, hi in top_branches]
        if (starts[0] and not all(starts)) or \
                (ends[-1] and not all(ends)):
            add("warning", "anchor-alternation",
                "anchors bind to one branch only in %s: `|` has "
                "the lowest precedence, so `^cat|dog$` means "
                "\"starts with cat, or ends with dog\", not "
                "\"cat or dog, whole string\". Group the "
                "alternation: `^(?:cat|dog)$`"
                % _snippet(pattern))

    # --- anchor-in-middle --------------------------------------
    if "m" not in flags:
        for idx, tok in enumerate(toks):
            if tok.kind != "anchor" or tok.char not in "^$":
                continue
            if tok.char == "^":
                prev_sig = [i for i in _significant(toks, 0, idx)]
                ok = not prev_sig or toks[prev_sig[-1]].kind in \
                    ("alt", "group_start")
            else:
                next_sig = _significant(toks, idx + 1, len(toks))
                ok = not next_sig or toks[next_sig[0]].kind in \
                    ("alt", "group_end")
            if not ok:
                add("warning", "anchor-in-middle",
                    "`%s` in the middle of %s: without multiline "
                    "mode it only matches at the %s of the whole "
                    "string, so this pattern can never match "
                    "where the anchor sits -- it does not mean "
                    "\"start/end of line\" here. Move it to the "
                    "end it belongs to, escape it (`\\%s`) if a "
                    "literal was meant, or turn on multiline mode "
                    "and say so in the pattern with `(?m)`"
                    % (tok.char, _snippet(pattern),
                       "start" if tok.char == "^" else "end",
                       tok.char))
                break

    # --- inline-flag-placement ---------------------------------
    for idx, tok in enumerate(toks):
        if tok.kind == "flag":
            if lang == "js":
                add("warning", "inline-flag-placement",
                    "inline flags %s in %s: JavaScript has no "
                    "`(?i)` syntax at all, so this throws when "
                    "the regex is constructed -- put the flag "
                    "after the literal (`/.../i`) or in the "
                    "RegExp flags argument" % (tok.raw,
                                               _snippet(pattern)))
                break
            if lang in ("python", "plain", "unknown") and \
                    _significant(toks, 0, idx):
                add("warning", "inline-flag-placement",
                    "inline flags %s not at the start of %s: in "
                    "Python a global flag group anywhere but the "
                    "very beginning is an error in 3.11+ (and "
                    "silently applied to the whole pattern "
                    "before that), so it does not mean \"from "
                    "here on\". Move it to the front, or scope "
                    "it: `(?i:...)`" % (tok.raw, _snippet(pattern)))
                break
        if tok.kind == "group_start" and \
                tok.group_type == "scoped_flags" and lang == "js":
            add("warning", "inline-flag-placement",
                "scoped flags in %s: JavaScript has no `(?i:...)` "
                "syntax, so this throws when the regex is "
                "constructed -- use the `i` flag on the whole "
                "literal instead" % _snippet(pattern))
            break

    # --- class-range-gap ---------------------------------------
    blocks = [(ord("0"), ord("9")), (ord("A"), ord("Z")),
              (ord("a"), ord("z"))]

    def block_of(ch):
        for num, (lo, hi) in enumerate(blocks):
            if lo <= ord(ch) <= hi:
                return num
        return None

    for tok in toks:
        if tok.kind != "class":
            continue
        inner = tok.inner
        items = []
        i = 0
        while i < len(inner):
            if inner[i] == "\\" and i + 1 < len(inner):
                items.append(None)
                i += 2
            else:
                items.append(inner[i])
                i += 1
        hit_range = None
        for j in range(len(items) - 2):
            lo_c, dash, hi_c = items[j], items[j + 1], items[j + 2]
            if dash != "-" or lo_c is None or hi_c is None:
                continue
            if ord(lo_c) > ord(hi_c):
                hit_range = (lo_c, hi_c, "reversed")
                break
            lo_b, hi_b = block_of(lo_c), block_of(hi_c)
            if lo_b is not None and hi_b is not None and lo_b < hi_b:
                hit_range = (lo_c, hi_c, "gap")
                break
        if hit_range:
            lo_c, hi_c, kind = hit_range
            if kind == "reversed":
                msg = ("reversed range `%s-%s` in %s: the range "
                       "starts after it ends, which most engines "
                       "reject outright and none interpret as the "
                       "two letters -- swap the ends if a range "
                       "was meant" % (lo_c, hi_c, _snippet(pattern)))
            else:
                msg = ("range `%s-%s` in %s crosses the gap "
                       "between character blocks: `[A-z]` also "
                       "matches `[`, `\\`, `]`, `^`, `_` and "
                       "backtick, and `[0-z]` sweeps in most "
                       "punctuation besides. Write the blocks "
                       "out: `[A-Za-z]`" % (lo_c, hi_c,
                                            _snippet(pattern)))
            add("warning", "class-range-gap", msg)
            break

    # --- zero-width-quantifier ---------------------------------
    for tok in toks:
        if not tok.quantified:
            continue
        zero_width = (tok.kind == "anchor") or \
            (tok.kind == "group_end" and tok.group_type in
             ("lookahead", "neg_lookahead", "lookbehind",
              "neg_lookbehind"))
        if zero_width and (tok.quant[1] is None or tok.quant[1] > 1):
            add("warning", "zero-width-quantifier",
                "quantifier on a zero-width assertion in %s: "
                "anchors, `\\b` and lookarounds consume no "
                "characters, so repeating one does not repeat "
                "anything -- engines reject it or quietly ignore "
                "the repeat, and either way the pattern does not "
                "mean what it looks like. Quantify the thing "
                "that actually consumes input"
                % _snippet(pattern))
            break

    # --- variable-lookbehind -----------------------------------
    if lang in ("python", "java", "plain", "unknown"):
        for idx, tok in enumerate(toks):
            if tok.kind != "group_start" or tok.group_type not in \
                    ("lookbehind", "neg_lookbehind") or \
                    tok.match < 0:
                continue
            inner = toks[idx + 1:tok.match]
            problem = False
            for inner_tok in inner:
                if inner_tok.quantified:
                    lo_q, hi_q = inner_tok.quant[0], inner_tok.quant[1]
                    if lang == "java":
                        problem = hi_q is None
                    else:
                        problem = lo_q != hi_q
                    if problem:
                        break
            if not problem and lang != "java":
                branches = _branches(toks, idx + 1, tok.match)
                if len(branches) > 1:
                    lengths = []
                    for b_lo, b_hi in branches:
                        length = 0
                        known = True
                        for j in range(b_lo, b_hi):
                            bt = toks[j]
                            if bt.kind in ("literal", "dot",
                                           "class", "escape"):
                                if bt.quantified:
                                    if bt.quant[0] == bt.quant[1]:
                                        length += bt.quant[0]
                                    else:
                                        known = False
                                else:
                                    length += 1
                            elif bt.kind == "anchor":
                                pass
                            else:
                                known = False
                        lengths.append(length if known else None)
                    if None not in lengths and \
                            len(set(lengths)) > 1:
                        problem = True
            if problem:
                add("error", "variable-lookbehind",
                    "variable-length lookbehind in %s: Python "
                    "requires lookbehinds to be fixed-width and "
                    "Java caps how far back they may reach, so "
                    "this raises when the pattern is compiled "
                    "rather than matching -- it is not portable "
                    "even where it works (JavaScript and Ruby "
                    "allow it). Restructure with a capturing "
                    "group, or check the prefix separately"
                    % _snippet(pattern))
                break

    # --- word-boundary-nonword ---------------------------------
    for pos, idx in enumerate(sig_all):
        tok = toks[idx]
        if tok.kind != "anchor" or tok.char != "b":
            continue
        neighbours = []
        if pos > 0:
            neighbours.append(toks[sig_all[pos - 1]])
        if pos + 1 < len(sig_all):
            neighbours.append(toks[sig_all[pos + 1]])
        bad = [t for t in neighbours if t.kind == "literal" and
               t.char and not (t.char.isalnum() or t.char in "_ ")]
        if bad:
            add("warning", "word-boundary-nonword",
                "`\\b` next to `%s` in %s: a word boundary is "
                "the seam between a word character (`[A-Za-z0-9_]`, "
                "plus Unicode letters in Python) and a non-word "
                "character, so next to punctuation it asserts "
                "the opposite of what it looks like -- `\\b'` "
                "requires a word character *before* the "
                "apostrophe, and `#tag\\b` style patterns fail "
                "on the very text they were written for. Anchor "
                "on the word characters themselves, or use "
                "lookarounds that say what you mean"
                % (bad[0].char, _snippet(pattern)))
            break

    # --- unknown-escape ----------------------------------------
    known = _KNOWN_ESCAPES.get(lang, _KNOWN_ESCAPES["unknown"])
    for tok in toks:
        letter = None
        if tok.kind == "unknown":
            letter = tok.char
        elif tok.kind == "escape" and tok.char and \
                len(tok.char) == 1 and tok.char.isalpha() and \
                tok.char not in known:
            letter = tok.char
        elif tok.kind == "anchor" and tok.char and \
                tok.char.isalpha() and tok.char not in known:
            letter = tok.char
        if letter:
            add("warning", "unknown-escape",
                "`\\%s` in %s is not an escape this language "
                "defines: depending on the engine it is an "
                "error, a deprecation warning on its way to "
                "being an error, or silently just the letter "
                "`%s` with the backslash dropped -- three "
                "different patterns wearing one spelling. If "
                "the letter itself was meant, write it plain; "
                "if a character class was meant, use one this "
                "engine has" % (letter, _snippet(pattern), letter))
            break

    # --- lazy-at-end -------------------------------------------
    sig = [i for i in sig_all if toks[i].kind != "anchor"]
    if sig:
        last = toks[sig[-1]]
        if last.quantified and last.quant[2] and \
                last.quant[1] is None and \
                last.kind in ("dot", "class", "escape", "literal",
                              "group_end"):
            add("info", "lazy-at-end",
                "lazy quantifier at the end of %s: with nothing "
                "after it that has to match, `.*?` and friends "
                "match as little as they are allowed to -- often "
                "nothing at all -- so the match stops far "
                "earlier than the pattern suggests. Drop the "
                "`?` if the rest of the string was meant, or "
                "give the lazy repeat something to stop at"
                % _snippet(pattern))

    # --- dollar-newline ----------------------------------------
    if sig_all and not full_match and "m" not in flags:
        last = toks[sig_all[-1]]
        if last.kind == "anchor" and last.char == "$" and \
                validation:
            add("info", "dollar-newline",
                "`$` at the end of %s also matches just before a "
                "trailing newline, so `\"abc\\n\"` passes a "
                "check written for `\"abc\"` -- a classic way "
                "for a pasted or file-read value to sneak past "
                "validation. Use `\\z` where the engine has it "
                "(Python 3.14+, Go, Ruby; `\\Z` in older Python), "
                "or strip/check the newline separately"
                % _snippet(pattern))

    # --- unicode-class -----------------------------------------
    unicode_engine = (
        (lang == "python" and "a" not in flags) or
        (lang == "js" and "u" in flags) or
        (lang == "php" and "u" in flags) or
        (lang == "java" and "u" in flags) or
        (lang in ("plain", "unknown") and validation))
    if unicode_engine:
        has_class_escape = any(
            tok.kind == "escape" and tok.char in "dws" for tok in toks)
        has_digit_or_word = any(
            tok.kind == "escape" and tok.char in "dw" for tok in toks)
        ascii_ranges = bool(re.search(r"\[(?:[^\]]*0-9|[^\]]*a-z|"
                                      r"[^\]]*A-Z)", pattern))
        if has_class_escape and (validation or
                                 (ascii_ranges and has_digit_or_word)):
            add("info", "unicode-class",
                "`\\d`, `\\w` or `\\s` in %s match more than "
                "ASCII here: in Python 3 (and JavaScript with "
                "the `u` flag) `\\d` takes other scripts' "
                "digits, `\\w` takes accented and CJK letters, "
                "and `\\s` takes non-breaking and other Unicode "
                "spaces. If only ASCII was meant, write "
                "`[0-9]` / `[A-Za-z0-9_]` or set the ASCII "
                "flag; if Unicode was meant, this is a "
                "reminder that the pattern already allows it"
                % _snippet(pattern))

    # --- negated-class-newline ---------------------------------
    for tok in toks:
        if tok.kind != "class" or not tok.negated or \
                not tok.unbounded:
            continue
        inner = tok.inner
        if "\\n" in inner or "\\r" in inner or "\\s" in inner:
            continue
        delimiters = set(inner) & set("\"'<>,;|")
        if delimiters or validation:
            suggestion = "[^%s\\n]*" % inner \
                if re.fullmatch(r"[A-Za-z0-9 \"'<>,;|]+", inner) \
                else "the same class with \\n added"
            add("info", "negated-class-newline",
                "negated class `%s` in %s matches newlines too: "
                "it excludes the characters listed and nothing "
                "else, so the repeat can run across lines where "
                "a greedy `.*` would have stopped. If the match "
                "should stay on one line, exclude the newline "
                "as well: `%s`"
                % (tok.raw, _snippet(pattern), suggestion))
            break

    # --- dot-no-newline ----------------------------------------
    if "s" not in flags:
        has_dot_repeat = any(tok.kind == "dot" and tok.unbounded
                             for tok in toks)
        multiline_hint = "\\n" in pattern or "\n" in pattern or \
            bool(_HTML_CONTEXT.search(near_context)) or \
            bool(re.search(r"</[A-Za-z]+>", pattern))
        if has_dot_repeat and multiline_hint:
            add("info", "dot-no-newline",
                "`.` in %s does not match a newline (no DOTALL/"
                "`s` flag), so the repeat stops at the end of "
                "the line -- fine for one-line text, a silent "
                "non-match the day the content wraps. Add the "
                "`s` flag, or use `[\\s\\S]` if matching across "
                "lines is the point" % _snippet(pattern))

    # --- backreference -----------------------------------------
    for tok in toks:
        if tok.kind != "escape":
            continue
        # Named backreferences are the fix, not the trap.
        is_backref = (tok.char and tok.char.isdigit() and
                      tok.char != "0" and
                      int(tok.char) <= group_count)
        if is_backref:
            add("info", "backreference",
                "numbered backreference in %s: `\\1` means "
                "\"whatever group 1 captured\", so adding or "
                "removing a capturing group earlier in the "
                "pattern silently renumbers it and the pattern "
                "starts matching something else. Name the group "
                "(`(?P<word>...)` in Python, `(?<word>...)` in "
                "JavaScript) and refer to the name, and make "
                "groups that do not need capturing `(?:...)`"
                % _snippet(pattern))
            break

    # --- email-pattern -----------------------------------------
    if "@" in pattern and re.search(
            r"\\S\+@|\\S\*\\.|[^@\s]\+@\[\^@|\\w\+@\\w\+\\\.",
            pattern):
        add("info", "email-pattern",
            "loose email pattern %s: shapes like `\\S+@\\S+` "
            "accept `a@b`, `a@b..c`, trailing dots and "
            "punctuation glued to the address, and no regex "
            "fully validates an address anyway. For extraction "
            "that looseness is fine; for validation, check the "
            "shape loosely and confirm by sending mail, or use "
            "a real address parser" % _snippet(pattern))

    # One finding per rule per pattern, in rule order above.
    seen_codes = set()
    result = []
    for severity, code, message in found:
        if code in seen_codes:
            continue
        seen_codes.add(code)
        result.append((severity, code, message))
    return result


def scan_text(text, filename="<stdin>", patterns_only=False):
    """Scan source *text* and return a list of Finding."""
    findings = []
    for hit in _extract(text, filename, patterns_only):
        for severity, code, message in _analyze(hit):
            findings.append(Finding(filename, hit.line, severity,
                                    code, message))
    findings.sort(key=lambda f: (f.line, SEVERITY_RANK[f.severity],
                                 f.code))
    return findings


def scan_file(path, patterns_only=False):
    """Read and scan one file. Raises OSError if unreadable."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return scan_text(raw.decode("utf-8", errors="replace"),
                     filename=path, patterns_only=patterns_only)


def _collect_paths(paths):
    """Expand directories to source files, recursively."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs
                                 if d not in SKIP_DIRS and
                                 not d.startswith("."))
                for name in sorted(names):
                    if os.path.splitext(name)[1].lower() in \
                            CODE_EXTENSIONS:
                        found.append(os.path.join(root, name))
            if not found:
                errors.append("regex-traps: no source files under %s"
                              % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append(
                "regex-traps: %s: no such file or directory" % path)
    return files, errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="regex-traps",
        description="Scan source code for regular expressions "
                    "that compile fine and then misbehave: nested "
                    "quantifiers that hang on near-miss input, "
                    "greedy .* between quotes, unescaped dots in "
                    "hostnames, validation patterns with no "
                    "anchors. Exit code: 0 clean (info findings "
                    "don't count), 1 findings, 2 usage problems "
                    "or unreadable files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="source files to scan; a directory is "
                             "scanned recursively for Python, "
                             "JavaScript/TypeScript, Java, Go, "
                             "Ruby, PHP and similar files, and - "
                             "reads standard input")
    parser.add_argument("--format", choices=("text", "json"),
                        default="text", help="output format")
    parser.add_argument("--patterns", action="store_true",
                        help="treat each input line as one regex "
                             "pattern (the default for .regex and "
                             ".txt files)")
    parser.add_argument("--version", action="version",
                        version="regex-traps " + __version__)
    args = parser.parse_args(argv)
    if not args.paths:
        parser.error("give at least one file, directory, or - "
                     "for stdin")

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = bool(errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>",
                                  patterns_only=args.patterns)
            else:
                found = scan_file(path,
                                  patterns_only=args.patterns)
        except OSError as exc:
            print("regex-traps: %s: %s" % (path,
                                           exc.strerror or exc),
                  file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        all_findings.extend(found)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if args.format == "json":
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2))
    else:
        for finding in all_findings:
            print(finding)
        print("regex-traps: %d file(s), %d error(s), %d warning(s), "
              "%d info" % (scanned, counts["error"],
                           counts["warning"], counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
