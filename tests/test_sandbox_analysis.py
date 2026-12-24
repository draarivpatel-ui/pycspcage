"""Regression tests: sandbox escape combinations must be reported.

Before the fix the auditor validated sandbox token syntax but never analyzed
the token semantics, so sandbox allow-scripts allow-same-origin produced no
finding even though the combination lets same-origin sandboxed content script
inside the embedding origin, which defeats the sandbox.
"""
from __future__ import annotations

import unittest

from helpers import PyCspCageTestCase
from pycspcage import audit_csp

BASE = "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"


def with_directive(directive):
    return BASE + "; " + directive


class SandboxAnalysisTests(PyCspCageTestCase):
    def test_scripts_and_same_origin_combination_is_reported(self):
        report = audit_csp(with_directive("sandbox allow-scripts allow-same-origin"))
        self.assertFinding(report, "SANDBOX_ESCAPE_COMBINATION")
        finding = next(item for item in report.findings if item.code == "SANDBOX_ESCAPE_COMBINATION")
        self.assertEqual(finding.severity, "warning")

    def test_combination_with_more_tokens_is_still_reported(self):
        report = audit_csp(with_directive("sandbox allow-forms allow-scripts allow-same-origin"))
        self.assertFinding(report, "SANDBOX_ESCAPE_COMBINATION")

    def test_allow_scripts_alone_is_not_reported(self):
        report = audit_csp(with_directive("sandbox allow-scripts"))
        self.assertNoFinding(report, "SANDBOX_ESCAPE_COMBINATION")

    def test_allow_same_origin_alone_is_not_reported(self):
        report = audit_csp(with_directive("sandbox allow-same-origin"))
        self.assertNoFinding(report, "SANDBOX_ESCAPE_COMBINATION")

    def test_empty_sandbox_is_not_reported(self):
        report = audit_csp(with_directive("sandbox"))
        self.assertNoFinding(report, "SANDBOX_ESCAPE_COMBINATION")

    def test_fully_locked_sandbox_has_no_error_findings(self):
        report = audit_csp(with_directive("sandbox"))
        self.assertEqual(report.counts["errors"], 0)


if __name__ == "__main__":
    unittest.main()
