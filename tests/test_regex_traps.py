import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from regex_traps import Finding, main, scan_file, scan_text  # noqa: E402


def codes(text, filename="x.py"):
    return [f.code for f in scan_text(text, filename=filename)]


def pattern_codes(pattern):
    """Codes for a bare pattern, via the one-per-line format."""
    return codes(pattern + "\n", filename="x.regex")


def py(pattern):
    return 'import re\nre.compile(r"%s")\n' % pattern


class NestedQuantifierTest(unittest.TestCase):
    def test_classic(self):
        self.assertIn("nested-quantifier", pattern_codes(r"(a+)+$"))

    def test_dot_star_star(self):
        self.assertIn("nested-quantifier", pattern_codes(r"(.*)*"))

    def test_optional_separator(self):
        self.assertIn("nested-quantifier",
                      pattern_codes(r"(\w+\s?)*$"))

    def test_class_inside(self):
        self.assertIn("nested-quantifier",
                      pattern_codes(r"([a-zA-Z]+)*$"))

    def test_mandatory_separator_is_fine(self):
        self.assertNotIn("nested-quantifier",
                         pattern_codes(r"(\w+\s)*$"))

    def test_plain_group_repeat_is_fine(self):
        self.assertNotIn("nested-quantifier", pattern_codes(r"(ab)+"))

    def test_bounded_inner_is_fine(self):
        self.assertNotIn("nested-quantifier",
                         pattern_codes(r"([a-z]{2})+"))

    def test_optional_outer_is_fine(self):
        self.assertNotIn("nested-quantifier", pattern_codes(r"(a+)?"))

    def test_severity_is_error(self):
        found = scan_text("(a+)+\n", filename="x.regex")
        self.assertEqual(found[0].severity, "error")


class OverlappingAlternationTest(unittest.TestCase):
    def test_prefix_branches(self):
        self.assertIn("overlapping-alternation",
                      pattern_codes(r"(a|aa)+$"))

    def test_word_prefix_branches(self):
        self.assertIn("overlapping-alternation",
                      pattern_codes(r"(foo|foobar)+"))

    def test_class_overlap(self):
        self.assertIn("overlapping-alternation",
                      pattern_codes(r"(\d|[0-9])+"))

    def test_disjoint_branches_fine(self):
        self.assertNotIn("overlapping-alternation",
                         pattern_codes(r"(a|b)+"))

    def test_disjoint_classes_fine(self):
        self.assertNotIn("overlapping-alternation",
                         pattern_codes(r"([a-z]|[0-9])+"))

    def test_unquantified_overlap_is_not_this_rule(self):
        self.assertNotIn("overlapping-alternation",
                         pattern_codes(r"(a|aa)"))


class AdjacentUnboundedTest(unittest.TestCase):
    def test_dot_star_twice(self):
        self.assertIn("adjacent-unbounded", pattern_codes(r".*.*"))

    def test_digit_plus_twice(self):
        self.assertIn("adjacent-unbounded", pattern_codes(r"\d+\d+"))

    def test_separated_is_fine(self):
        self.assertNotIn("adjacent-unbounded",
                         pattern_codes(r"\w+\s+\w+"))

    def test_disjoint_is_fine(self):
        self.assertNotIn("adjacent-unbounded",
                         pattern_codes(r"[a-z]+[0-9]+"))


class GreedyDelimiterTest(unittest.TestCase):
    def test_quoted(self):
        self.assertIn("greedy-delimiter", pattern_codes(r'".*"'))

    def test_tag(self):
        self.assertIn("greedy-delimiter", pattern_codes(r"<.+>"))

    def test_lazy_is_fine(self):
        self.assertNotIn("greedy-delimiter", pattern_codes(r'".*?"'))

    def test_negated_class_is_fine(self):
        self.assertNotIn("greedy-delimiter", pattern_codes(r'"[^"]*"'))


class UnescapedDotTest(unittest.TestCase):
    def test_hostname(self):
        self.assertIn("unescaped-dot",
                      pattern_codes(r"www.example.com"))

    def test_version_like(self):
        self.assertIn("unescaped-dot", pattern_codes(r"\d+.\d+"))

    def test_escaped_is_fine(self):
        self.assertNotIn("unescaped-dot",
                         pattern_codes(r"www\.example\.com"))

    def test_dot_star_is_fine(self):
        self.assertNotIn("unescaped-dot", pattern_codes(r"a.*b"))


class MissingAnchorsTest(unittest.TestCase):
    def test_email_variable(self):
        text = 'EMAIL_RE = re.compile(r"[^@\\s]+@[^@\\s]+")\n'
        self.assertIn("missing-anchors", codes(text))

    def test_password_lookaheads(self):
        text = py(r"(?=.*[A-Z])(?=.*\d).{8,}")
        self.assertIn("missing-anchors", codes(text))

    def test_validator_function(self):
        text = ("def is_valid_zip(s):\n"
                '    return re.match(r"\\d{5}", s)\n')
        self.assertIn("missing-anchors", codes(text))

    def test_anchored_is_fine(self):
        text = 'EMAIL_RE = re.compile(r"^[^@\\s]+@[^@\\s]+$")\n'
        self.assertNotIn("missing-anchors", codes(text))

    def test_extraction_is_fine(self):
        text = 'found = re.findall(r"\\S+@\\S+", text)\n'
        self.assertNotIn("missing-anchors", codes(text))

    def test_fullmatch_is_fine(self):
        text = ('def is_valid_zip(s):\n'
                '    return re.fullmatch(r"\\d{5}", s)\n')
        self.assertNotIn("missing-anchors", codes(text))

    def test_plain_search_is_fine(self):
        self.assertNotIn("missing-anchors", codes(py(r"\d{5}")))


class AnchorAlternationTest(unittest.TestCase):
    def test_classic(self):
        self.assertIn("anchor-alternation",
                      pattern_codes(r"^cat|dog$"))

    def test_start_only_on_first(self):
        self.assertIn("anchor-alternation", pattern_codes(r"^cat|dog"))

    def test_grouped_is_fine(self):
        self.assertNotIn("anchor-alternation",
                         pattern_codes(r"^(?:cat|dog)$"))

    def test_no_anchors_is_fine(self):
        self.assertNotIn("anchor-alternation", pattern_codes(r"cat|dog"))

    def test_each_branch_anchored_is_fine(self):
        self.assertNotIn("anchor-alternation",
                         pattern_codes(r"^cat$|^dog$"))


class AnchorInMiddleTest(unittest.TestCase):
    def test_caret_middle(self):
        self.assertIn("anchor-in-middle", pattern_codes(r"a^b"))

    def test_dollar_middle(self):
        self.assertIn("anchor-in-middle", pattern_codes(r"foo$bar"))

    def test_ends_are_fine(self):
        self.assertNotIn("anchor-in-middle", pattern_codes(r"^foo$"))

    def test_multiline_is_fine(self):
        self.assertNotIn("anchor-in-middle",
                         pattern_codes(r"(?m)foo\n^bar$"))

    def test_escaped_is_fine(self):
        self.assertNotIn("anchor-in-middle", pattern_codes(r"a\^b\$"))

    def test_in_class_is_fine(self):
        self.assertNotIn("anchor-in-middle", pattern_codes(r"[\^$]"))


class EmptyAlternationTest(unittest.TestCase):
    def test_double_pipe(self):
        self.assertIn("empty-alternation", pattern_codes(r"(a||b)"))

    def test_leading_pipe(self):
        self.assertIn("empty-alternation", pattern_codes(r"(|a)"))

    def test_trailing_pipe(self):
        self.assertIn("empty-alternation", pattern_codes(r"(a|)"))

    def test_normal_is_fine(self):
        self.assertNotIn("empty-alternation", pattern_codes(r"(a|b)"))


class DuplicateAlternationTest(unittest.TestCase):
    def test_duplicate(self):
        self.assertIn("duplicate-alternation",
                      pattern_codes(r"(cat|dog|cat)"))

    def test_distinct_is_fine(self):
        self.assertNotIn("duplicate-alternation",
                         pattern_codes(r"(cat|dog)"))


class AlternationShadowTest(unittest.TestCase):
    def test_short_first(self):
        self.assertIn("alternation-shadow",
                      pattern_codes(r"(cat|caterpillar)"))

    def test_prefix_word(self):
        self.assertIn("alternation-shadow",
                      pattern_codes(r"(?:in|inside)"))

    def test_long_first_is_fine(self):
        self.assertNotIn("alternation-shadow",
                         pattern_codes(r"(caterpillar|cat)"))

    def test_end_anchor_forces_backtrack(self):
        self.assertNotIn("alternation-shadow",
                         pattern_codes(r"^(cat|caterpillar)$"))


class InlineFlagPlacementTest(unittest.TestCase):
    def test_python_middle(self):
        self.assertIn("inline-flag-placement",
                      codes(py(r"foo(?i)bar")))

    def test_js_anywhere(self):
        self.assertIn("inline-flag-placement",
                      codes("const re = /(?i)foo/;\n", "x.js"))

    def test_python_at_start_is_fine(self):
        self.assertNotIn("inline-flag-placement",
                         codes(py(r"(?i)foo")))

    def test_python_scoped_is_fine(self):
        self.assertNotIn("inline-flag-placement",
                         codes(py(r"foo(?i:bar)")))

    def test_ruby_middle_is_fine(self):
        self.assertNotIn("inline-flag-placement",
                         codes("re = /foo(?i)bar/\n", "x.rb"))


class ClassRangeGapTest(unittest.TestCase):
    def test_a_z_a_z(self):
        self.assertIn("class-range-gap", pattern_codes(r"[a-zA-z]+"))

    def test_capital_to_lower(self):
        self.assertIn("class-range-gap", pattern_codes(r"[A-z]+"))

    def test_digit_to_letter(self):
        self.assertIn("class-range-gap", pattern_codes(r"[0-z]+"))

    def test_reversed(self):
        self.assertIn("class-range-gap", pattern_codes(r"[z-a]+"))

    def test_written_out_is_fine(self):
        self.assertNotIn("class-range-gap",
                         pattern_codes(r"[a-zA-Z0-9]+"))

    def test_printable_ascii_is_fine(self):
        self.assertNotIn("class-range-gap", pattern_codes(r"[!-~]+"))


class ZeroWidthQuantifierTest(unittest.TestCase):
    def test_caret_star(self):
        self.assertIn("zero-width-quantifier", pattern_codes(r"^*foo"))

    def test_lookahead_plus(self):
        self.assertIn("zero-width-quantifier",
                      pattern_codes(r"(?=foo)+bar"))

    def test_boundary_plus(self):
        self.assertIn("zero-width-quantifier",
                      pattern_codes(r"\b+word"))

    def test_plain_lookahead_is_fine(self):
        self.assertNotIn("zero-width-quantifier",
                         pattern_codes(r"(?=foo)bar"))

    def test_optional_lookahead_is_fine(self):
        self.assertNotIn("zero-width-quantifier",
                         pattern_codes(r"(?=foo)?bar"))

    def test_boundaries_are_fine(self):
        self.assertNotIn("zero-width-quantifier",
                         pattern_codes(r"\bword\b"))


class VariableLookbehindTest(unittest.TestCase):
    def test_python_unbounded(self):
        self.assertIn("variable-lookbehind",
                      codes(py(r"(?<=a+)b")))

    def test_python_alternation_lengths(self):
        self.assertIn("variable-lookbehind",
                      codes(py(r"(?<=ab|a)b")))

    def test_python_bounded_range(self):
        self.assertIn("variable-lookbehind",
                      codes(py(r"(?<=a{2,3})b")))

    def test_python_fixed_is_fine(self):
        self.assertNotIn("variable-lookbehind",
                         codes(py(r"(?<=ab)c")))

    def test_js_allows_it(self):
        self.assertNotIn("variable-lookbehind",
                         codes("const re = /(?<=a+)b/;\n", "x.js"))

    def test_java_bounded_is_fine(self):
        text = 'Pattern p = Pattern.compile("(?<=a{2,3})b");\n'
        self.assertNotIn("variable-lookbehind", codes(text, "A.java"))


class WordBoundaryTest(unittest.TestCase):
    def test_before_apostrophe(self):
        self.assertIn("word-boundary-nonword",
                      pattern_codes(r"\b'foo"))

    def test_before_hash(self):
        self.assertIn("word-boundary-nonword",
                      pattern_codes(r"\b#tag"))

    def test_after_hyphen(self):
        self.assertIn("word-boundary-nonword",
                      pattern_codes(r"foo-\b"))

    def test_around_word_is_fine(self):
        self.assertNotIn("word-boundary-nonword",
                         pattern_codes(r"\bfoo\b"))

    def test_apostrophe_inside_word_is_fine(self):
        self.assertNotIn("word-boundary-nonword",
                         pattern_codes(r"\b\w+'\w+\b"))


class UnknownEscapeTest(unittest.TestCase):
    def test_python_q(self):
        self.assertIn("unknown-escape", codes(py(r"\q+")))

    def test_python_unicode_property(self):
        self.assertIn("unknown-escape", codes(py(r"\p{L}+")))

    def test_js_anchor_escape(self):
        self.assertIn("unknown-escape",
                      codes(r"const re = /\Afoo/;" + "\n", "x.js"))

    def test_common_escapes_are_fine(self):
        self.assertNotIn("unknown-escape", codes(py(r"\d\s\w")))

    def test_java_unicode_property_is_fine(self):
        text = r'Pattern p = Pattern.compile("\\p{L}+");' + "\n"
        self.assertNotIn("unknown-escape", codes(text, "A.java"))

    def test_escaped_punctuation_is_fine(self):
        self.assertNotIn("unknown-escape", codes(py(r"\.\*")))


class LazyAtEndTest(unittest.TestCase):
    def test_dot_star_lazy_end(self):
        self.assertIn("lazy-at-end", pattern_codes(r"foo.*?"))

    def test_word_lazy_end(self):
        self.assertIn("lazy-at-end", pattern_codes(r"\w+?"))

    def test_quoted_lazy_is_fine(self):
        self.assertNotIn("lazy-at-end", pattern_codes(r'".*?"'))

    def test_greedy_end_is_fine(self):
        self.assertNotIn("lazy-at-end", pattern_codes(r"foo.*"))

    def test_lazy_with_target_is_fine(self):
        self.assertNotIn("lazy-at-end", pattern_codes(r"foo.*?bar"))


class DollarNewlineTest(unittest.TestCase):
    def test_validation_dollar(self):
        text = 'EMAIL_RE = re.compile(r"^\\S+@\\S+$")\n'
        self.assertIn("dollar-newline", codes(text))

    def test_absolute_end_is_fine(self):
        text = 'ZIP_RE = re.compile(r"^\\d{5}\\Z")\n'
        self.assertNotIn("dollar-newline", codes(text))

    def test_multiline_is_fine(self):
        text = 'EMAIL_RE = re.compile(r"(?m)^\\S+@\\S+$")\n'
        self.assertNotIn("dollar-newline", codes(text))

    def test_plain_anchor_is_not_flagged(self):
        self.assertNotIn("dollar-newline", pattern_codes(r"^abc$"))


class UnicodeClassTest(unittest.TestCase):
    def test_python_validation_digit(self):
        text = 'ZIP_RE = re.compile(r"^\\d{5}$")\n'
        self.assertIn("unicode-class", codes(text))

    def test_mixed_ascii_range(self):
        self.assertIn("unicode-class", codes(py(r"[a-z]+\d+")))

    def test_ascii_flag_is_fine(self):
        text = 'ZIP_RE = re.compile(r"^\\d{5}$", re.ASCII)\n'
        self.assertNotIn("unicode-class", codes(text))

    def test_js_without_u_is_fine(self):
        self.assertNotIn("unicode-class",
                         codes("const zipRe = /^\\d{5}$/;\n", "x.js"))

    def test_plain_search_is_fine(self):
        self.assertNotIn("unicode-class", codes(py(r"\d+")))

    def test_explicit_range_is_fine(self):
        text = 'ZIP_RE = re.compile(r"^[0-9]{5}$")\n'
        self.assertNotIn("unicode-class", codes(text))


class NegatedClassNewlineTest(unittest.TestCase):
    def test_quoted(self):
        self.assertIn("negated-class-newline",
                      pattern_codes(r'"[^"]+"'))

    def test_excluding_newline_is_fine(self):
        self.assertNotIn("negated-class-newline",
                         pattern_codes(r'"[^"\n]+"'))

    def test_non_space_is_fine(self):
        self.assertNotIn("negated-class-newline",
                         pattern_codes(r"[^\s]+"))

    def test_generic_class_is_fine(self):
        self.assertNotIn("negated-class-newline",
                         pattern_codes(r"[^a-z]+"))


class DotNoNewlineTest(unittest.TestCase):
    def test_html_body(self):
        text = 'html_body = re.compile(r"<body>.*</body>")\n'
        self.assertIn("dot-no-newline", codes(text))

    def test_pattern_with_newline(self):
        self.assertIn("dot-no-newline",
                      pattern_codes(r"start.*end\nnext"))

    def test_dotall_flag_is_fine(self):
        text = ('html_body = re.compile(r"<body>.*</body>", '
                "re.DOTALL)\n")
        self.assertNotIn("dot-no-newline", codes(text))

    def test_inline_s_flag_is_fine(self):
        text = 'html_body = re.compile(r"(?s)<body>.*</body>")\n'
        self.assertNotIn("dot-no-newline", codes(text))

    def test_plain_search_is_fine(self):
        self.assertNotIn("dot-no-newline", codes(py(r"foo.*bar")))

    def test_any_char_class_is_fine(self):
        text = r'html_body = re.compile(r"<body>[\s\S]*</body>")' + "\n"
        self.assertNotIn("dot-no-newline", codes(text))


class BackreferenceTest(unittest.TestCase):
    def test_numbered(self):
        self.assertIn("backreference", pattern_codes(r"(\w+) \1"))

    def test_no_backreference_is_fine(self):
        self.assertNotIn("backreference",
                         pattern_codes(r"(?:\w+) \w+"))

    def test_named_is_fine(self):
        self.assertNotIn("backreference",
                         codes(py(r"(?P<word>\w+) (?P=word)")))


class EmailPatternTest(unittest.TestCase):
    def test_non_space_shape(self):
        self.assertIn("email-pattern",
                      pattern_codes(r"^\S+@\S+\.\S+$"))

    def test_word_shape(self):
        self.assertIn("email-pattern",
                      pattern_codes(r"\w+@\w+\.\w+"))

    def test_stricter_shape_is_fine(self):
        pattern = (r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+"
                   r"\.[A-Za-z]{2,}$")
        self.assertNotIn("email-pattern", pattern_codes(pattern))

    def test_no_at_sign_is_fine(self):
        self.assertNotIn("email-pattern", pattern_codes(r"^\w+$"))


class ExtractionTest(unittest.TestCase):
    def test_python_compile(self):
        self.assertIn("nested-quantifier", codes(py(r"(a+)+")))

    def test_python_assignment(self):
        text = 'pattern = r"(a+)+"\n'
        self.assertIn("nested-quantifier", codes(text))

    def test_python_ordinary_string_ignored(self):
        self.assertEqual(codes('msg = "(a+)+"\nprint("(a+)+")\n'), [])

    def test_python_windows_path_ignored(self):
        self.assertEqual(codes(r'path = r"C:\Users\test"' + "\n"), [])

    def test_python_replacement_not_scanned(self):
        text = 're.sub(r"a", r"(b+)+", s)\n'
        self.assertNotIn("nested-quantifier", codes(text))

    def test_python_comment_ignored(self):
        text = '# re.compile(r"(a+)+")\n'
        self.assertEqual(codes(text), [])

    def test_js_literal(self):
        self.assertIn("nested-quantifier",
                      codes("const re = /(a+)+/;\n", "x.js"))

    def test_js_division_ignored(self):
        self.assertEqual(codes("let x = a / b / c;\n", "x.js"), [])

    def test_js_new_regexp(self):
        text = 'const re = new RegExp("(a+)+");\n'
        self.assertIn("nested-quantifier", codes(text, "x.js"))

    def test_js_ordinary_string_ignored(self):
        self.assertEqual(codes('const s = "(a+)+";\n', "x.js"), [])

    def test_java_pattern_compile(self):
        text = r'Pattern p = Pattern.compile("(a+)+");' + "\n"
        self.assertIn("nested-quantifier", codes(text, "A.java"))

    def test_java_matches_is_full_match(self):
        text = r'boolean validEmail = s.matches("\\S+@\\S+");' + "\n"
        self.assertNotIn("missing-anchors", codes(text, "A.java"))

    def test_go_must_compile(self):
        text = "var re = regexp.MustCompile(`(a+)+`)\n"
        self.assertIn("nested-quantifier", codes(text, "x.go"))

    def test_ruby_literal(self):
        self.assertIn("nested-quantifier",
                      codes("re = /(a+)+/\n", "x.rb"))

    def test_ruby_percent_r(self):
        self.assertIn("nested-quantifier",
                      codes("re = %r{(a+)+}\n", "x.rb"))

    def test_php_preg_match(self):
        text = "<?php preg_match('/(a+)+$/', $s);\n"
        self.assertIn("nested-quantifier", codes(text, "x.php"))

    def test_plain_regex_file(self):
        found = scan_text("# comment\n\n(a+)+\n^[a-z]+$\n",
                          filename="x.regex")
        self.assertEqual([f.line for f in found], [3])

    def test_plain_txt_file(self):
        self.assertIn("nested-quantifier",
                      codes("(a+)+\n", filename="patterns.txt"))

    def test_line_numbers(self):
        text = "import re\n\nre.compile(r\"(a+)+\")\n"
        found = scan_text(text, filename="x.py")
        self.assertEqual(found[0].line, 3)

    def test_clean_pattern_no_findings(self):
        self.assertEqual(codes(py(r"^[a-z][a-z0-9_]*$")), [])



class PrecisionTest(unittest.TestCase):
    """False positives found by scanning this tool's own source."""

    def test_shadow_with_required_suffix_is_fine(self):
        self.assertNotIn("alternation-shadow",
                         pattern_codes(r"(?:re|regex)\.compile"))

    def test_shadow_with_end_anchor_is_fine(self):
        self.assertNotIn(
            "alternation-shadow",
            pattern_codes(r"(?:regex|regexp)[\"']?\s*[:=]\s*$"))

    def test_shadow_with_dot_star_still_flagged(self):
        self.assertIn("alternation-shadow",
                      pattern_codes(r"(cat|caterpillar).*"))

    def test_anchored_middle_branch_is_fine(self):
        self.assertNotIn("anchor-alternation",
                         pattern_codes(r"foo|\$$|bar"))

    def test_implicit_concatenation_is_one_pattern(self):
        text = 'pattern = re.compile(r"(a+)" r"+$")\n'
        self.assertIn("nested-quantifier", codes(text))
        self.assertNotIn("empty-alternation", codes(text))

    def test_validation_word_in_expression_is_not_validation(self):
        text = ("password_shape = len(re.findall("
                'r"\\(\\?=", pattern))\n')
        self.assertNotIn("missing-anchors", codes(text))


class FindingTest(unittest.TestCase):
    def test_str_format(self):
        finding = Finding("x.py", 3, "warning", "some-rule", "oops")
        self.assertEqual(str(finding),
                         "x.py:3: warning some-rule: oops")

    def test_as_dict(self):
        finding = Finding("x.py", 3, "info", "some-rule", "note")
        self.assertEqual(finding.as_dict()["code"], "some-rule")


class CliTest(unittest.TestCase):
    def run_main(self, argv, stdin_text=None):
        out, err = io.StringIO(), io.StringIO()
        stdin = io.StringIO(stdin_text or "")
        with mock.patch.object(sys, "stdin", stdin), \
                redirect_stdout(out), redirect_stderr(err):
            result = main(argv)
        return result, out.getvalue(), err.getvalue()

    def write(self, directory, name, text):
        path = os.path.join(directory, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_clean_file_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "ok.py",
                              'import re\nre.compile(r"^[a-z]+$")\n')
            result, out, _ = self.run_main([path])
        self.assertEqual(result, 0)
        self.assertIn("0 error(s), 0 warning(s), 0 info", out)

    def test_warning_exit_one_and_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "bad.py",
                              'import re\nre.compile(r"(a+)+")\n')
            result, out, _ = self.run_main([path])
        self.assertEqual(result, 1)
        self.assertIn("nested-quantifier", out)
        self.assertIn("regex-traps: 1 file(s), 1 error(s)", out)

    def test_info_only_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "note.py",
                              'import re\nre.compile(r"(cat|dog|cat)")\n')
            result, out, _ = self.run_main([path])
        self.assertEqual(result, 0)
        self.assertIn("duplicate-alternation", out)

    def test_missing_file_exit_two(self):
        result, _, err = self.run_main(["/no/such/file.py"])
        self.assertEqual(result, 2)
        self.assertIn("no such file", err)

    def test_no_paths_exit_two(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                main([])
        self.assertEqual(ctx.exception.code, 2)

    def test_stdin(self):
        result, out, _ = self.run_main(
            ["-"], stdin_text='import re\nre.compile(r"(a+)+")\n')
        self.assertEqual(result, 1)
        self.assertIn("<stdin>:2:", out)

    def test_stdin_patterns_flag(self):
        result, out, _ = self.run_main(["--patterns", "-"],
                                       stdin_text="(a+)+\n")
        self.assertEqual(result, 1)
        self.assertIn("nested-quantifier", out)

    def test_json_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "bad.py",
                              'import re\nre.compile(r"(a+)+")\n')
            result, out, _ = self.run_main(["--format", "json", path])
        self.assertEqual(result, 1)
        payload = json.loads(out)
        self.assertEqual(payload["files"], 1)
        self.assertEqual(payload["summary"]["error"], 1)
        self.assertEqual(payload["findings"][0]["code"],
                         "nested-quantifier")

    def test_directory_recursive(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "a.py", 'import re\nre.compile(r"(a+)+")\n')
            self.write(tmp, "sub/b.js", "const re = /(b+)+/;\n")
            self.write(tmp, "notes.md", "(c+)+\n")
            self.write(tmp, "node_modules/c.js",
                       "const re = /(c+)+/;\n")
            result, out, _ = self.run_main([tmp])
        self.assertEqual(result, 1)
        self.assertIn("2 file(s)", out)
        self.assertEqual(out.count("nested-quantifier"), 2)

    def test_empty_directory_exit_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, _, err = self.run_main([tmp])
        self.assertEqual(result, 2)
        self.assertIn("no source files", err)

    def test_scan_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "bad.regex", "(a+)+\n")
            found = scan_file(path)
        self.assertEqual(found[0].code, "nested-quantifier")

    def test_version(self):
        out = io.StringIO()
        with redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("regex-traps", out.getvalue())


if __name__ == "__main__":
    unittest.main()
