"""Round 6 regression tests for inline permission CSP merge checks."""
from __future__ import annotations

import unittest

from helpers import PyCspCageTestCase, strong_nonce, valid_hash
from pycspcage import merge_csp, parse_csp


def directive_tokens(header, name):
    directive = parse_csp(header).policies[0].directive(name)
    if directive is None:
        return None
    return list(directive.tokens)


class MergeRound6RegressionTests(PyCspCageTestCase):
    def test_webkit_fallback_does_not_restore_inline_style(self):
        merged = merge_csp(
            "default-src 'strict-dynamic' 'unsafe-inline'",
            "style-src 'unsafe-inline'",
            options={"allow_unsafe_inline": True},
        )
        self.assertEqual(directive_tokens(merged, "style-src"), ["'none'"])

    def test_webkit_fallback_does_not_restore_script_attr_inline(self):
        merged = merge_csp(
            "default-src 'strict-dynamic' 'unsafe-inline'",
            "script-src-attr 'strict-dynamic' 'unsafe-inline'",
            options={"allow_unsafe_inline": True},
        )
        self.assertEqual(directive_tokens(merged, "script-src-attr"), ["'none'"])

    def test_nonce_suppressed_inline_cannot_be_activated_by_intersection(self):
        merged = merge_csp(
            "script-src 'nonce-abc123' 'unsafe-inline'",
            "script-src 'unsafe-inline'",
            options={"allow_unsafe_inline": True},
        )
        self.assertEqual(directive_tokens(merged, "script-src"), ["'none'"])

    def test_hash_suppressed_inline_cannot_be_activated_by_intersection(self):
        merged = merge_csp(
            "script-src '" + valid_hash("sha256") + "' 'unsafe-inline'",
            "script-src 'unsafe-inline'",
            options={"allow_unsafe_inline": True},
        )
        self.assertEqual(directive_tokens(merged, "script-src"), ["'none'"])

    def test_inline_can_remain_when_nonce_suppressor_survives(self):
        nonce = strong_nonce(41)
        merged = merge_csp(
            "script-src 'nonce-" + nonce + "' 'unsafe-inline'",
            "script-src 'nonce-" + nonce + "' 'unsafe-inline'",
            options={"allow_unsafe_inline": True},
        )
        self.assertEqual(directive_tokens(merged, "script-src"), ["'nonce-" + nonce + "'", "'unsafe-inline'"])

    def test_matching_script_attr_strict_inline_control_is_preserved(self):
        merged = merge_csp(
            "script-src-attr 'strict-dynamic' 'unsafe-inline'",
            "script-src-attr 'strict-dynamic' 'unsafe-inline'",
            options={"allow_unsafe_inline": True},
        )
        self.assertEqual(directive_tokens(merged, "script-src-attr"), ["'strict-dynamic'", "'unsafe-inline'"])


if __name__ == "__main__":
    unittest.main()
