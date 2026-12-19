"""Deliberately trap-laden patterns. Every one of these compiles;
several of them quietly match the wrong thing, and one can hang.
"""

import re

# Accepts junk around the address, and almost anything as one.
EMAIL_RE = re.compile(r"\S+@\S+\.\S+")

# [a-zA-z] also matches [\]^_` -- the punctuation between Z and a.
USERNAME_RE = re.compile(r"^[a-zA-z][a-zA-z0-9_]*$")

# Fine on every real name in the test suite. Hangs on a long
# near-miss like "Abc Abc Abc Abc ... !".
NAME_RE = re.compile(r"^([A-Z][a-z]+\s?)+$")

# Matches from the first quote to the last quote on the line.
QUOTED_RE = re.compile(r'".*"')

# Also matches wwwXexampleYcom.
HOST_RE = re.compile(r"www.example.com")

# "Starts with cat, or ends with dog."
PET_RE = re.compile(r"^cat|dog$")

# The match stops at "cat"; "caterpillar" is never reached.
ANIMAL_RE = re.compile(r"(cat|caterpillar)")

# The second "red" can never be the branch that matches.
COLOR_RE = re.compile(r"(red|blue|red)")

# Nothing after the lazy repeat, so it matches as little as
# possible: usually nothing.
TAIL_RE = re.compile(r"foo.*?")

# [^"] excludes the quote, not the newline, so this runs across
# lines.
QUOTED_TEXT_RE = re.compile(r'"[^"]+"')

# Adding a capturing group earlier renumbers the \1.
DOUBLE_WORD_RE = re.compile(r"(\w+) \1")

# Greedy across tags, and blind to newlines in the body.
html_body = re.compile(r"<body>.*</body>")
