"""Tests of the rule matching and the reasons of scripts/docs_gate.py.

  python3 -m unittest discover -s scripts -p '*_test.py'
"""

import unittest

from docs_gate import Rule, evaluate, parse_reasons

RULES = (
    Rule("flow-rules", ("rust/flows/*/src/**",), ("spec/", "docs/guide/flows.md | docs/recipes/")),
    Rule("new-crate", ("rust/**/Cargo.toml",), ("docs/guide/map.md",), added=True),
    Rule("interfaces", ("rust/**.rs",), ("docs/guide/interfaces.md",), lines=r"^\s*pub trait \w"),
)


def run(changes, text="", lines=()):
    return {(rule.name, doc): (bool(files), reason)
            for rule, _, docs in evaluate(changes, parse_reasons(text), lambda _: list(lines), RULES)
            for doc, files, reason in docs}


class RulesTest(unittest.TestCase):
    def test_code_expects_its_docs_and_a_folder_or_an_alternative_counts(self):
        got = run({"rust/flows/session/src/lib.rs": "M", "spec/04-sessions.md": "M", "docs/recipes/a.md": "A"})
        self.assertEqual(got, {("flow-rules", "spec/"): (True, None),
                               ("flow-rules", "docs/guide/flows.md | docs/recipes/"): (True, None)})

    def test_tests_changelog_and_docs_expect_nothing(self):
        changes = {"rust/flows/session/tests/all/x.rs": "M", "rust/flows/session/src/tests.rs": "M",
                   "CHANGELOG.md": "M", "docs/guide/flows.md": "M"}
        self.assertEqual(run(changes), {})

    def test_added_and_lines_narrow_a_rule(self):
        self.assertEqual(run({"rust/x/Cargo.toml": "M", "rust/x/src/lib.rs": "M"}, lines=["    pub fn f() {}"]), {})
        got = run({"rust/x/Cargo.toml": "A", "rust/x/src/lib.rs": "M"}, lines=["pub trait Store {"])
        self.assertEqual(set(got), {("new-crate", "docs/guide/map.md"), ("interfaces", "docs/guide/interfaces.md")})


class ReasonsTest(unittest.TestCase):
    def test_a_reason_names_a_doc_a_rule_or_all(self):
        flows = {"rust/flows/session/src/lib.rs": "M"}
        text = "Fix a typo\n\nDocs-skip: spec: no behavior changes\n- docs-skip: `docs/guide/flows.md`: same\r\n"
        got = run(flows, text)
        self.assertEqual(got[("flow-rules", "spec/")], (False, "no behavior changes"))
        self.assertEqual(got[("flow-rules", "docs/guide/flows.md | docs/recipes/")], (False, "same"))
        self.assertEqual(run(flows, "Docs-skip: flow-rules: a refactor")[("flow-rules", "spec/")][1], "a refactor")
        self.assertEqual(run(flows, "Docs-skip: all: a refactor")[("flow-rules", "spec/")][1], "a refactor")

    def test_a_line_without_a_reason_or_in_a_sentence_is_no_reason(self):
        self.assertEqual(parse_reasons("Docs-skip: spec/:\nWe add no Docs-skip: all: here"), {})


if __name__ == "__main__":
    unittest.main()
