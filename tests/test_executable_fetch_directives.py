"""The directives for workers, frames and styles get a source analysis too.

Their broad sources are warnings, so a policy that was accepted stays accepted.
Only an executable scheme such as javascript: is an error everywhere.
"""
from __future__ import annotations

import unittest

from helpers import PyCspCageTestCase
from pycspcage import audit_csp, is_safe_csp

BASE = "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"


def with_directive(directive):
    return BASE + "; " + directive


class ExecutableFetchDirectiveTests(PyCspCageTestCase):
    def test_broad_sources_are_warnings(self):
        cases = (
            ("worker-src 'self' blob:", "DANGEROUS_DATA_SCHEME"),
            ("worker-src data:", "DANGEROUS_DATA_SCHEME"),
            ("child-src filesystem:", "DANGEROUS_DATA_SCHEME"),
            ("frame-src *", "WILDCARD_SOURCE"),
            ("frame-src https://*.player.example", "WILDCARD_HOST_SOURCE"),
            ("frame-src https://player.example:*", "WILDCARD_PORT_SOURCE"),
            ("frame-src https:", "BROAD_HTTPS_SCHEME"),
            ("style-src http:", "INSECURE_HTTP_SCHEME"),
            ("style-src-elem http://cdn.example", "INSECURE_HTTP_HOST"),
        )
        for directive, code in cases:
            with self.subTest(directive=directive):
                policy = with_directive(directive)
                report = audit_csp(policy)
                name = directive.split()[0]
                found = [item for item in report.findings if item.code == code and item.directive == name]
                self.assertEqual([item.severity for item in found], ["warning"])
                self.assertTrue(is_safe_csp(policy))

    def test_executable_scheme_is_an_error(self):
        for name in ("worker-src", "frame-src", "child-src", "style-src", "style-src-elem", "style-src-attr"):
            with self.subTest(directive=name):
                policy = with_directive(name + " javascript:")
                self.assertFinding(audit_csp(policy), "DANGEROUS_SCRIPT_SCHEME")
                self.assertFalse(is_safe_csp(policy))

    def test_script_directives_keep_their_errors(self):
        for directive in ("script-src-elem blob:", "script-src-elem *", "object-src http:", "connect-src *"):
            with self.subTest(directive=directive):
                self.assertFalse(is_safe_csp("default-src 'none'; " + directive))

    def test_clean_worker_src_self_stays_safe(self):
        report = audit_csp(with_directive("worker-src 'self'"))
        self.assertNoFinding(report, "DANGEROUS_DATA_SCHEME")
        self.assertNoFinding(report, "WILDCARD_SOURCE")
        self.assertTrue(report.counts["errors"] == 0)

    def test_clean_frame_src_exact_host_stays_safe(self):
        report = audit_csp(with_directive("frame-src https://player.example"))
        self.assertNoFinding(report, "DANGEROUS_SCRIPT_SCHEME")
        self.assertNoFinding(report, "WILDCARD_SOURCE")
        self.assertTrue(report.counts["errors"] == 0)

    def test_content_only_img_src_data_is_not_in_scope(self):
        # img/font/media/manifest/prefetch sources cannot execute script or frame
        # documents, so they keep their previous treatment.
        report = audit_csp(with_directive("img-src data:"))
        self.assertNoFinding(report, "DANGEROUS_DATA_SCHEME")


if __name__ == "__main__":
    unittest.main()
