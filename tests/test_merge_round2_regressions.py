"""Round 2 regression tests for CSP merge fallback semantics."""
from __future__ import annotations

import unittest

from helpers import PyCspCageTestCase, strong_nonce
from pycspcage import merge_csp, parse_csp


class MergeRound2RegressionTests(PyCspCageTestCase):
    def test_worker_fallback_intersects_child_and_script_restrictions(self):
        merged = merge_csp("child-src https://child.example", "script-src 'self'")
        self.assertIn("worker-src 'none'", merged)
        parse_csp(merged)

    def test_worker_fallback_child_does_not_override_script_none(self):
        merged = merge_csp("child-src https://child.example", "script-src 'none'")
        self.assertIn("worker-src 'none'", merged)
        parse_csp(merged)

    def test_strict_dynamic_mismatch_is_rejected(self):
        nonce = strong_nonce(17)
        self.assertCodeRaises(
            "CSPCAGE_INVALID_MERGE_INPUT",
            merge_csp,
            "script-src 'nonce-" + nonce + "' 'strict-dynamic' https://cdn.example",
            "script-src https://cdn.example",
        )

    def test_strict_dynamic_fallback_mismatch_is_rejected(self):
        nonce = strong_nonce(19)
        self.assertCodeRaises(
            "CSPCAGE_INVALID_MERGE_INPUT",
            merge_csp,
            "default-src 'nonce-" + nonce + "' 'strict-dynamic' https://cdn.example",
            "script-src https://cdn.example",
        )

    def test_strict_dynamic_keyword_survives_case_insensitive_intersection(self):
        nonce = strong_nonce(23)
        merged = merge_csp(
            "script-src 'nonce-" + nonce + "' 'strict-dynamic' https://cdn.example",
            "script-src 'nonce-" + nonce + "' 'STRICT-DYNAMIC' https://cdn.example",
        )
        self.assertIn("'strict-dynamic'", merged)
        parse_csp(merged)

    def test_partial_parsed_input_with_empty_source_list_is_rejected(self):
        parsed = parse_csp("script-src; object-src 'none'", options={"strict": False})
        self.assertTrue(parsed.errors)
        self.assertCodeRaises("CSPCAGE_INVALID_MERGE_INPUT", merge_csp, parsed, "script-src 'self'")


if __name__ == "__main__":
    unittest.main()
