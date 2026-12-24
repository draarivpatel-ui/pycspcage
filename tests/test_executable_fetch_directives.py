"""Regression tests: executable and framing fetch directives must receive source analysis.

Before the fix, audit_csp analyzed sources only for seven critical directives,
so worker-src blob:, frame-src javascript:, child-src data:, and style-src http:
produced zero findings and is_safe_csp returned True.
"""
from __future__ import annotations

import unittest

from helpers import PyCspCageTestCase
from pycspcage import audit_csp, is_safe_csp

BASE = "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"


def with_directive(directive):
    return BASE + "; " + directive


class ExecutableFetchDirectiveTests(PyCspCageTestCase):
    def test_frame_src_javascript_scheme_is_an_error(self):
        report = audit_csp(with_directive("frame-src javascript:"))
        self.assertFinding(report, "DANGEROUS_SCRIPT_SCHEME")
        self.assertFalse(is_safe_csp(with_directive("frame-src javascript:")))

    def test_worker_src_blob_is_an_error(self):
        report = audit_csp(with_directive("worker-src blob:"))
        self.assertFinding(report, "DANGEROUS_DATA_SCHEME")
        self.assertFalse(is_safe_csp(with_directive("worker-src blob:")))

    def test_worker_src_data_is_an_error(self):
        report = audit_csp(with_directive("worker-src data:"))
        self.assertFinding(report, "DANGEROUS_DATA_SCHEME")
        self.assertFalse(is_safe_csp(with_directive("worker-src data:")))

    def test_child_src_filesystem_is_an_error(self):
        report = audit_csp(with_directive("child-src filesystem:"))
        self.assertFinding(report, "DANGEROUS_DATA_SCHEME")
        self.assertFalse(is_safe_csp(with_directive("child-src filesystem:")))

    def test_frame_src_wildcard_is_an_error(self):
        report = audit_csp(with_directive("frame-src *"))
        self.assertFinding(report, "WILDCARD_SOURCE")
        self.assertFalse(is_safe_csp(with_directive("frame-src *")))

    def test_worker_src_broad_https_is_an_error(self):
        report = audit_csp(with_directive("worker-src https:"))
        self.assertFinding(report, "BROAD_HTTPS_SCHEME")
        self.assertFalse(is_safe_csp(with_directive("worker-src https:")))

    def test_style_src_http_is_an_error(self):
        report = audit_csp(with_directive("style-src http:"))
        self.assertFinding(report, "INSECURE_HTTP_SCHEME")
        self.assertFalse(is_safe_csp(with_directive("style-src http:")))

    def test_style_src_elem_http_host_is_an_error(self):
        report = audit_csp(with_directive("style-src-elem http://cdn.example"))
        self.assertFinding(report, "INSECURE_HTTP_HOST")

    def test_frame_src_http_is_an_error(self):
        report = audit_csp(with_directive("frame-src http:"))
        self.assertFinding(report, "INSECURE_HTTP_SCHEME")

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
