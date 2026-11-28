"""Round 3 regression tests for CSP merge check semantics."""
from __future__ import annotations

import unittest

from helpers import PyCspCageTestCase
from pycspcage import merge_csp, parse_csp


def directive_tokens(header, name):
    directive = parse_csp(header).policies[0].directive(name)
    if directive is None:
        return None
    return list(directive.tokens)


class MergeRound3RegressionTests(PyCspCageTestCase):
    def test_webkit_strict_dynamic_order_is_preserved(self):
        merged = merge_csp(
            "default-src 'strict-dynamic' https://assets.example; object-src 'none'",
            "default-src 'strict-dynamic' https://assets.example",
        )
        self.assertEqual(directive_tokens(merged, "default-src"), ["'strict-dynamic'", "https://assets.example"])

    def test_webkit_strict_dynamic_never_restores_host_after_keyword(self):
        merged = merge_csp(
            "script-src https://cdn.example 'strict-dynamic'",
            "script-src 'strict-dynamic' https://cdn.example",
        )
        self.assertEqual(directive_tokens(merged, "script-src"), ["'strict-dynamic'", "https://cdn.example"])

    def test_worker_fallback_preserves_default_url_check(self):
        merged = merge_csp(
            "default-src https://assets.example 'strict-dynamic'; object-src 'none'",
            "script-src 'strict-dynamic' https://assets.example",
        )
        self.assertEqual(directive_tokens(merged, "worker-src"), ["https://assets.example"])

    def test_worker_fallback_keeps_url_restriction_when_script_host_differs(self):
        merged = merge_csp(
            "default-src https://assets.example 'strict-dynamic'; object-src 'none'",
            "script-src 'strict-dynamic' https://other.example",
        )
        self.assertEqual(directive_tokens(merged, "worker-src"), ["https://assets.example"])


if __name__ == "__main__":
    unittest.main()
