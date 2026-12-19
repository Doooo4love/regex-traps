# regex-traps

The name validator had been in production for months. It checked
that a display name was words separated by spaces, something like
`^([A-Z][a-z]+\s?)+$`, and it passed every test anyone wrote --
real names, empty names, names with numbers in them. Then one
request arrived with a long run of almost-names and a punctuation
mark at the end, the worker pinned a CPU trying every way of
splitting that run between the inner repeat and the outer one,
and the queue behind it stopped moving. The pattern was not
wrong about names. It was exponential about rejecting them.

That class of bug is what this tool is for. Regular expressions
rarely complain about the mistakes that hurt. `".*"` matches from
the first quote to the last one on the line. `example.com`
matches `exampleXcom`. `^cat|dog$` means "starts with cat, or
ends with dog". A validation pattern with no anchors accepts
`junk user@example.com junk`. `[a-zA-z]` also matches `[`, `\`,
`]`, `^`, `_` and backtick. None of these error when you write
them. They just match something else, or take forever deciding
not to.

regex-traps pulls regex literals out of Python, JavaScript,
TypeScript, Java, Go, Ruby and PHP-ish source and checks each
pattern for those traps, explaining in plain English what will
actually happen, with a stable rule id you can grep for. Point it
at files, a directory, or stdin. Standard-library Python 3.9+, no
dependencies, and it never executes the code it scans.

It is a focused trap-finder, not a regex engine and not a linter
replacement. It does not prove a pattern safe or correct, and it
does not check style. If you want full linting for one language,
use that language's linter as well; what regex-traps tries to do
is explain a short list of wrong-match and hang-the-process
traps, in words, across the languages a codebase tends to mix.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/regex-traps
regex-traps src/
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/regex-traps
cd regex-traps
python3 -m regex_traps examples/
```

## What it looks like

There's a deliberately trap-laden set of patterns in `examples/`,
in Python and JavaScript. Checking it (output trimmed) gives:

```console
$ regex-traps examples/
examples/app.js:5: warning overlapping-alternation: overlapping alternatives under a quantifier in `^(a|aa)+$`: branches like `a` and `aa` can match the same text, so on a near-miss input the engine retries every way of dividing the run between repetitions -- another catastrophic-backtracking shape. Make the branches start with different characters, or drop the outer quantifier
...
examples/validators.py:8: warning missing-anchors: validation pattern `\S+@\S+\.\S+` has no start anchor (`^` or `\A`) or end anchor (`$`, or `\z` where the engine has it): searching and matching find a match *anywhere* in the string, so input with junk before or after the good part still passes. Anchor both ends, or use a full-match API where the language has one
...
examples/validators.py:15: error nested-quantifier: nested quantifiers in `^([A-Z][a-z]+\s?)+$`: an unbounded repeat inside an unbounded quantified group lets the engine split the same run of characters countless ways, so a near-miss input (the right prefix, then one wrong character) can hang the process -- this is the classic catastrophic-backtracking shape. Keep one quantifier: drop the inner or outer repeat, or make the inner class unable to match what follows it
examples/validators.py:18: warning greedy-delimiter: greedy `.*` between delimiters in `".*"`: it matches from the first " to the *last* " on the line, swallowing everything in between, including any closing delimiter you meant to stop at. Use a negated class like `[^"]*`, or make it lazy (`.*?`) if the first closing delimiter is the one you want
...
examples/validators.py:24: warning anchor-alternation: anchors bind to one branch only in `^cat|dog$`: `|` has the lowest precedence, so `^cat|dog$` means "starts with cat, or ends with dog", not "cat or dog, whole string". Group the alternation: `^(?:cat|dog)$`
...
regex-traps: 2 file(s), 1 error(s), 10 warning(s), 7 info
```

## Usage

```bash
regex-traps app.py                 # one file
regex-traps a.py b.js              # several
regex-traps src/                   # a directory, recursively
regex-traps - < app.py             # stdin (source code)
regex-traps --patterns - < list    # stdin, one pattern per line
regex-traps patterns.regex         # .regex/.txt: one pattern per line
regex-traps --format json src/     # machine-readable findings
```

Findings print as `file:line: severity rule-id: explanation`,
followed by a one-line summary. Exit codes: 0 if everything is
clean (info findings don't count), 1 if any warning or error trap
was found, 2 for usage problems and unreadable files. That makes
it easy to drop into CI or a pre-commit hook.

A quoted string only counts as a pattern when it sits in a regex
context: the first argument of a known regex call (`re.compile`,
`Pattern.compile`, `regexp.MustCompile`, `new RegExp`,
`preg_match`, `.match`, and friends), assigned to a regex-ish
variable name (`EMAIL_RE`, `slug_pattern`, `is_valid_zip` and the
like), or written as a Python raw string that actually looks like
a pattern. JavaScript and Ruby `/.../flags` literals and Ruby
`%r{...}` are recognized by position, so division is not mistaken
for a regex, and ordinary strings -- paths, messages, SQL -- are
left alone. Replacement strings are not scanned as patterns.

## What it checks

| Rule | Severity | What it catches |
| --- | --- | --- |
| `nested-quantifier` | error | `(a+)+`, `(.*)*`, `(\w+\s?)*`: an unbounded repeat inside an unbounded quantified group, the classic catastrophic-backtracking shape; a mandatory separator the inner repeat cannot match (`(\w+\s)*`) is left alone |
| `overlapping-alternation` | warning | `(a|aa)+`, `(\d|[0-9])+`: branches under a quantifier that can match the same text, so a near-miss input is retried every way it can be divided between repetitions |
| `adjacent-unbounded` | warning | `.*.*`, `\d+\d+`: two unbounded repeats side by side over the same characters |
| `greedy-delimiter` | warning | `".*"`, `<.*>`: greedy `.*` between delimiters matches to the *last* closing delimiter on the line; `[^"]*` or `.*?` stops at the first |
| `unescaped-dot` | warning | `www.example.com`, `\d+.\d+`: the dot still means "any character", so the pattern matches `exampleXcom` and `1x2`; a literal dot is `\.` |
| `missing-anchors` | warning | A validation-shaped pattern (assigned to `EMAIL_RE`, inside `is_valid_zip`, password lookaheads) with no `^`/`$`: search and match find a match anywhere, so junk around the good part passes. Extraction with `findall` and full-match APIs are left alone |
| `anchor-alternation` | warning | `^cat|dog$` means "starts with cat, or ends with dog": anchors bind to one branch, because `|` has the lowest precedence. Group it: `^(?:cat|dog)$` |
| `anchor-in-middle` | warning | `a^b`, `foo$bar` without multiline mode: the anchor only matches at the start/end of the whole string, so the pattern can never match there |
| `empty-alternation` | warning | `(a||b)`, `(|a)`: one branch matches the empty string, so the pattern can succeed while consuming nothing |
| `duplicate-alternation` | info | `(cat|dog|cat)`: the second copy of a branch can never be the one that matches |
| `alternation-shadow` | warning | `(cat|caterpillar)`: alternation is ordered, so the shorter branch wins and the longer is never reached; an end anchor that forces backtracking suppresses this |
| `inline-flag-placement` | warning | `foo(?i)bar` in Python (an error in 3.11+, silently global before) and any `(?i)` in JavaScript, which has no such syntax; scoped `(?i:...)` and Ruby's mid-pattern flags are fine |
| `class-range-gap` | warning | `[a-zA-z]`, `[A-z]`, `[0-z]`: a range crossing between character blocks sweeps in the punctuation between them (`[\]^_` and backtick for `[A-z]`); reversed ranges like `[z-a]` are caught here too |
| `zero-width-quantifier` | warning | `^*`, `\b+`, `(?=foo)+`: repeating an assertion that consumes nothing; engines reject it or ignore the repeat |
| `variable-lookbehind` | error | `(?<=a+)` in Python, `(?<=ab|a)`, `(?<=a{2,3})`: Python requires fixed-width lookbehinds and Java caps their reach, so the pattern raises at compile time; JavaScript and Ruby allow it and are not flagged |
| `word-boundary-nonword` | warning | `\b#tag`, `\b'foo`, `foo-\b`: `\b` is the seam between a word and a non-word character, so next to punctuation it asserts the opposite of what it looks like |
| `unknown-escape` | warning | `\q` or `\p{L}` in Python, `\A` in JavaScript: an escape the language does not define is an error, a deprecation, or silently just the letter, depending on the engine |
| `lazy-at-end` | info | `foo.*?` with nothing after the lazy repeat: it matches as little as allowed, often nothing |
| `dollar-newline` | info | A validation pattern ending in `$` also matches before a trailing newline, so `"abc\n"` passes a check written for `"abc"`; `\z` (or `\Z` in older Python) is the strict end |
| `unicode-class` | info | `\d`, `\w`, `\s` in a validation pattern or next to ASCII ranges: in Python 3 they match other scripts' digits, accented and CJK letters, and Unicode spaces. Suppressed by the ASCII flag, and not raised for JavaScript without the `u` flag, where they are ASCII-only |
| `negated-class-newline` | info | `[^"]+` excludes the quote and nothing else, so it runs across lines where `.*` would stop; `[^"\n]+` stays on one line |
| `dot-no-newline` | info | `<body>.*</body>` and friends with no DOTALL/`s` flag: `.` stops at the end of the line, so the match silently fails the day the content wraps |
| `backreference` | info | `(\w+) \1`: adding a capturing group earlier renumbers the backreference and the pattern starts matching something else; named groups are the fix and are not flagged |
| `email-pattern` | info | `\S+@\S+`, `\w+@\w+\.\w+`: accepts `a@b`, `a@b..c` and trailing dots. Fine for extraction; for validation, confirm by sending mail or use a real parser |

Language notes, since they matter here: the backtracking traps
(`nested-quantifier`, `overlapping-alternation`,
`adjacent-unbounded`) bite in backtracking engines -- Python,
JavaScript, Java, Ruby, PHP -- while Go's RE2 and Rust's regex
crate guarantee linear time and cannot hang on them; the findings
are still worth reading there, because the pattern usually does
not mean what it looks like either, and the same pattern has a
way of being copied into a backtracking engine later.
`variable-lookbehind` and `inline-flag-placement` are
language-specific by design, as the table says. `\d` and `\w` are
Unicode-aware in Python 3, ASCII-only in Go, Ruby and Java by
default, and ASCII-only in JavaScript unless the `u` flag is set,
which is why `unicode-class` only fires where it is true.

## Limitations

Honest ones, so you know where the edges are:

- It is not a parser for any of these languages. Extraction is
  positional: known regex calls, regex-ish variable names, raw
  strings that look like patterns, and slash literals told apart
  from division by what precedes them. A pattern built by string
  concatenation, interpolation (`#{...}`, `${...}`), or a variable
  passed in from elsewhere is invisible to it, and a pattern in a
  docstring or a block comment can occasionally be picked up.
  Full-line comments are skipped.
- It does not prove anything. Catastrophic backtracking depends
  on the whole pattern and the input; the three backtracking
  rules flag known shapes, and a pattern can be exponential in a
  shape they do not cover, or flagged in a context where inputs
  are short and trusted. Treat a finding as "look here", not a
  verdict.
- Some rules work from context and say so. `missing-anchors`,
  `dollar-newline` and `unicode-class` fire when the surrounding
  code looks like validation, because the same unanchored pattern
  is correct for extraction. If your validator is named something
  the heuristics do not recognize, those rules stay quiet.
- One finding per rule per pattern. A pattern with three nested
  quantifiers is told about once; fix it and run again.
- Directory scans pick up `.py`, `.js`, `.ts`, `.jsx`, `.tsx`,
  `.mjs`, `.cjs`, `.java`, `.go`, `.rb`, `.php`, `.cs`, `.kt`,
  `.swift`, `.rs`, `.pl` and `.regex` files, skipping `.git`,
  `node_modules`, virtualenvs and the like. Anything else can be
  named explicitly, or piped in with `--patterns`.

## Development

```bash
python3 -m unittest discover -s tests -v
```

Contributions welcome: a new rule needs a positive and a negative
test, a message that explains what actually happens (not just
that the pattern is bad), and a false-positive story -- which
legitimate patterns look like this, and why the rule stays quiet
about them. That last part is most of the work.

MIT licensed.
