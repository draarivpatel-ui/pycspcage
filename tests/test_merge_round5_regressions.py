"""Round 5 regression tests for WebKit fallback CSP merge checks."""
from __future__ import annotations

import unittest

from helpers import PyCspCageTestCase
from pycspcage import merge_csp, parse_csp


def directive_tokens(header, name):
    directive = parse_csp(header).policies[0].directive(name)
    if directive is None:
        return None
    return list(directive.tokens)


class MergeRound5RegressionTests(PyCspCageTestCase):
    def test_webkit_fallback_does_not_restore_self_after_strict_dynamic(self):
        merged = merge_csp(
            "default-src 'STRICT-DYNAMIC' 'self'",
            "img-src 'self'",
        )
        self.assertEqual(directive_tokens(merged, "img-src"), ["'none'"])

    def test_webkit_fallback_does_not_restore_self_before_strict_dynamic(self):
        merged = merge_csp(
            "default-src 'self' 'STRICT-DYNAMIC'",
            "img-src 'self'",
        )
        self.assertEqual(directive_tokens(merged, "img-src"), ["'none'"])

    def test_none_widening_preserves_empty_webkit_fallback_restriction(self):
        merged = merge_csp(
            "default-src 'STRICT-DYNAMIC' https://assets.example 'none'",
            "img-src https://assets.example",
            options={"allow_none_widening": True},
        )
        self.assertEqual(directive_tokens(merged, "img-src"), ["'none'"])

    def test_exact_none_fallback_still_widens_only_with_explicit_option(self):
        merged = merge_csp(
            "default-src 'none'",
            "img-src 'self'",
            options={"allow_none_widening": True},
        )
        self.assertEqual(directive_tokens(merged, "img-src"), ["'self'"])

    def test_strict_dynamic_default_wildcard_still_guards_img_widening(self):
        self.assertCodeRaises(
            "CSPCAGE_INVALID_MERGE_INPUT",
            merge_csp,
            "default-src 'STRICT-DYNAMIC' * 'none'",
            "default-src 'strict-dynamic'; img-src *",
            options={"allow_none_widening": True},
        )


if __name__ == "__main__":
    unittest.main()
