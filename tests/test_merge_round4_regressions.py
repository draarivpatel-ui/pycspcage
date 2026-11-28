"""Round 4 regression tests for browser specific CSP merge checks."""
from __future__ import annotations

import unittest

from helpers import PyCspCageTestCase
from pycspcage import merge_csp, parse_csp


def directive_tokens(header, name):
    directive = parse_csp(header).policies[0].directive(name)
    if directive is None:
        return None
    return list(directive.tokens)


class MergeRound4RegressionTests(PyCspCageTestCase):
    def test_webkit_fallback_intersection_does_not_restore_host_after_strict_dynamic(self):
        merged = merge_csp(
            "default-src 'STRICT-DYNAMIC' https://assets.example; object-src 'none'",
            "default-src 'strict-dynamic' https://assets.example",
        )
        img_tokens = directive_tokens(merged, "img-src") or []
        self.assertNotIn("https://assets.example", img_tokens)

    def test_strict_dynamic_default_fallback_context_is_not_needlessly_rewritten(self):
        merged = merge_csp("default-src 'strict-dynamic' https://assets.example")
        self.assertIsNone(directive_tokens(merged, "img-src"))

    def test_webkit_explicit_img_does_not_restore_host_after_strict_dynamic_default(self):
        merged = merge_csp(
            "default-src 'strict-dynamic' https://assets.example",
            "img-src https://assets.example",
        )
        self.assertEqual(directive_tokens(merged, "img-src"), ["'none'"])

    def test_script_strict_dynamic_alone_does_not_materialize_worker_src(self):
        merged = merge_csp("script-src 'strict-dynamic' 'self'")
        self.assertIsNone(directive_tokens(merged, "worker-src"))

    def test_worker_output_strips_strict_dynamic(self):
        merged = merge_csp(
            "script-src 'strict-dynamic' 'self'",
            "worker-src 'strict-dynamic' 'self'",
        )
        self.assertEqual(directive_tokens(merged, "worker-src"), ["'self'"])

    def test_webkit_worker_fallback_does_not_restore_host_after_strict_dynamic(self):
        merged = merge_csp(
            "default-src 'strict-dynamic' https://assets.example; object-src 'none'",
            "script-src 'strict-dynamic' https://assets.example",
        )
        worker_tokens = directive_tokens(merged, "worker-src") or []
        self.assertNotIn("https://assets.example", worker_tokens)

    def test_worker_none_survives_strict_dynamic_script_fallback(self):
        merged = merge_csp(
            "script-src 'none' 'strict-dynamic'",
            "worker-src 'self'",
        )
        self.assertEqual(directive_tokens(merged, "worker-src"), ["'none'"])

    def test_worker_none_widening_still_requires_explicit_option(self):
        merged = merge_csp(
            "script-src 'none' 'strict-dynamic'",
            "worker-src 'self'",
            options={"allow_none_widening": True},
        )
        self.assertEqual(directive_tokens(merged, "worker-src"), ["'self'"])

    def test_default_wildcard_is_not_moved_to_broader_img_wildcard(self):
        self.assertCodeRaises(
            "CSPCAGE_INVALID_MERGE_INPUT",
            merge_csp,
            "default-src *",
            "default-src 'none'; img-src *",
        )

    def test_default_wildcard_img_rejection_independent_of_none_widening(self):
        self.assertCodeRaises(
            "CSPCAGE_INVALID_MERGE_INPUT",
            merge_csp,
            "default-src *",
            "default-src 'none'; img-src *",
            options={"allow_none_widening": True},
        )

    def test_default_wildcard_is_not_moved_to_broader_media_wildcard(self):
        self.assertCodeRaises(
            "CSPCAGE_INVALID_MERGE_INPUT",
            merge_csp,
            "default-src *",
            "default-src 'none'; media-src *",
        )


if __name__ == "__main__":
    unittest.main()
