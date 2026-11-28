"""Round 7 regression tests for cross-browser inline suppression checks."""
from __future__ import annotations

import unittest

from helpers import PyCspCageTestCase, strong_nonce, valid_hash
from pycspcage import merge_csp, parse_csp


def directive_tokens(header, name):
    directive = parse_csp(header).policies[0].directive(name)
    if directive is None:
        return None
    return list(directive.tokens)


def mixed_alphabet_hash(fill="A"):
    return "sha256-" + fill * 41 + "+-="


def standard_base64_hash():
    return "sha256-" + "B" * 41 + "+/="


def base64url_hash():
    return "sha256-" + "B" * 41 + "-_="


class MergeRound7RegressionTests(PyCspCageTestCase):
    def test_mixed_alphabet_hash_does_not_preserve_inline_after_valid_hash_is_dropped(self):
        valid = valid_hash("sha256")
        mixed = mixed_alphabet_hash()
        merged = merge_csp(
            "default-src '" + valid + "' '" + mixed + "' 'unsafe-inline'",
            "style-src '" + mixed + "' 'unsafe-inline'",
            options={"allow_unsafe_inline": True},
        )
        tokens = directive_tokens(merged, "style-src") or []
        self.assertIn("'" + mixed + "'", tokens)
        self.assertNotIn("'unsafe-inline'", tokens)

    def test_different_mixed_hashes_cannot_be_dropped_to_activate_inline(self):
        merged = merge_csp(
            "style-src '" + mixed_alphabet_hash("A") + "' 'unsafe-inline'",
            "style-src '" + mixed_alphabet_hash("C") + "' 'unsafe-inline'",
            options={"allow_unsafe_inline": True},
        )
        self.assertEqual(directive_tokens(merged, "style-src"), ["'none'"])

    def test_single_alphabet_hashes_still_count_as_suppressors(self):
        for hash_token in (standard_base64_hash(), base64url_hash()):
            with self.subTest(hash_token=hash_token):
                merged = merge_csp(
                    "style-src '" + hash_token + "' 'unsafe-inline'",
                    "style-src '" + hash_token + "' 'unsafe-inline'",
                    options={"allow_unsafe_inline": True},
                )
                self.assertEqual(directive_tokens(merged, "style-src"), ["'" + hash_token + "'", "'unsafe-inline'"])

    def test_short_mapping_nonce_is_rejected_before_inline_intersection(self):
        for length in (1, 2, 3):
            with self.subTest(length=length):
                nonce = "a" * length
                self.assertCodeRaises(
                    "CSPCAGE_INVALID_MERGE_INPUT",
                    merge_csp,
                    {"style_src": ["'nonce-" + nonce + "'", "'unsafe-inline'"]},
                    {"style_src": ["'unsafe-inline'"]},
                    options={"allow_unsafe_inline": True},
                )

    def test_valid_mapping_nonce_still_counts_as_suppressor(self):
        nonce = strong_nonce(43)
        merged = merge_csp(
            {"style_src": ["'nonce-" + nonce + "'", "'unsafe-inline'"]},
            {"style_src": ["'nonce-" + nonce + "'", "'unsafe-inline'"]},
            options={"allow_unsafe_inline": True},
        )
        self.assertEqual(directive_tokens(merged, "style-src"), ["'nonce-" + nonce + "'", "'unsafe-inline'"])


if __name__ == "__main__":
    unittest.main()
