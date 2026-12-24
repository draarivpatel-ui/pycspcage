"""Audit, parser and builder tests for the Trusted Types directives."""
from __future__ import annotations

from helpers import PyCspCageTestCase, strict_header, strong_nonce
from pycspcage import audit_csp, build_csp, create_strict_csp, is_safe_csp, parse_csp

CODE = "TRUSTED_TYPES_NOT_REQUIRED"
REQUIRED = "; require-trusted-types-for 'script'"


class TrustedTypesAuditTests(PyCspCageTestCase):
    def test_strict_policy_without_trusted_types_gets_a_notice(self):
        report = audit_csp(strict_header())
        found = [item for item in report.findings if item.code == CODE]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "notice")
        self.assertEqual(found[0].directive, "require-trusted-types-for")
        self.assertIn("Report-Only", found[0].recommendation)

    def test_notice_changes_no_decision(self):
        report = audit_csp(strict_header(), {"strict": True})
        self.assertFinding(report, CODE)
        self.assertEqual((report.score, report.grade), (100, "A+"))
        self.assertTrue(report.safe)
        self.assertTrue(report.strict_csp)
        self.assertEqual(report.counts, {"errors": 0, "warnings": 0, "notices": 1})
        self.assertTrue(is_safe_csp(strict_header(), {"strict": True}))

    def test_required_trusted_types_are_quiet(self):
        for extra in (REQUIRED, "; Require-Trusted-Types-For 'script'", REQUIRED + "; trusted-types default dompurify"):
            report = audit_csp(strict_header() + extra)
            self.assertNoFinding(report, CODE)
            self.assertEqual((report.score, report.safe), (100, True), extra)

    def test_policy_names_alone_do_not_require_trusted_types(self):
        for names in ("default", "'none'", "*"):
            self.assertFinding(audit_csp(strict_header() + "; trusted-types " + names), CODE)

    def test_policy_without_the_strict_shape_gets_no_notice(self):
        for header in (
            "default-src 'self'",
            "default-src 'self'; script-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            strict_header().replace("base-uri 'none'", "base-uri 'self'"),
        ):
            self.assertNoFinding(audit_csp(header), CODE)

    def test_one_policy_of_several_is_enough(self):
        second = "default-src 'self'" + REQUIRED
        self.assertNoFinding(audit_csp([strict_header(), second]), CODE)
        self.assertNoFinding(audit_csp([second, strict_header()]), CODE)

    def test_several_policies_get_one_notice(self):
        report = audit_csp([strict_header(strong_nonce(3)), strict_header(strong_nonce(9))])
        self.assertEqual([item.code for item in report.findings].count(CODE), 1)

    def test_malformed_value_is_an_error_and_not_a_requirement(self):
        for value in ("", " 'none'", " script", " 'style'", " 'SCRIPT'"):
            report = audit_csp(strict_header() + "; require-trusted-types-for" + value)
            self.assertFinding(report, "CSPCAGE_INVALID_SOURCE_EXPRESSION")
            self.assertFinding(report, CODE)
            self.assertFalse(report.safe, value)

    def test_duplicate_directive_counts_the_first_one(self):
        report = audit_csp(strict_header() + REQUIRED + "; REQUIRE-TRUSTED-TYPES-FOR 'none'")
        self.assertFinding(report, "CSPCAGE_DUPLICATE_DIRECTIVE")
        self.assertNoFinding(report, CODE)
        report = audit_csp(strict_header() + "; require-trusted-types-for 'none'" + REQUIRED)
        self.assertFinding(report, "CSPCAGE_DUPLICATE_DIRECTIVE")
        self.assertFinding(report, CODE)


class TrustedTypesParserBuilderTests(PyCspCageTestCase):
    def test_parser_keeps_policy_name_case(self):
        policy = parse_csp("default-src 'self'; Trusted-Types DOMPurify 'Allow-Duplicates'" + REQUIRED).policies[0]
        self.assertEqual(policy.directive_map["trusted-types"].tokens, ("DOMPurify", "'Allow-Duplicates'"))
        self.assertEqual(policy.directive_map["require-trusted-types-for"].tokens, ("'script'",))

    def test_parser_rejects_malformed_and_duplicate_directives(self):
        for directives, code in (
            ("trusted-types", "CSPCAGE_MISSING_DIRECTIVE_VALUE"),
            ("trusted-types 'default'", "CSPCAGE_INVALID_SOURCE_EXPRESSION"),
            ("require-trusted-types-for", "CSPCAGE_INVALID_SOURCE_EXPRESSION"),
            ("require-trusted-types-for 'script' 'style'", "CSPCAGE_INVALID_SOURCE_EXPRESSION"),
            ("trusted-types a; Trusted-Types b", "CSPCAGE_DUPLICATE_DIRECTIVE"),
        ):
            self.assertCodeRaises(code, parse_csp, "default-src 'self'; " + directives)

    def test_builder_accepts_every_key_style(self):
        base = {"default_src": ["'self'"], "object_src": ["'none'"], "base_uri": ["'none'"], "form_action": ["'self'"], "frame_ancestors": ["'none'"]}
        for key, names in (
            ("require-trusted-types-for", "trusted-types"),
            ("require_trusted_types_for", "trusted_types"),
            ("requireTrustedTypesFor", "trustedTypes"),
        ):
            header = build_csp(dict(base, **{key: "'script'", names: ["default", "dompurify"]}))
            self.assertIn("require-trusted-types-for 'script'", header)
            self.assertIn("trusted-types default dompurify", header)

    def test_strict_builder_option_clears_the_notice(self):
        self.assertFinding(audit_csp(create_strict_csp()), CODE)
        for option in ("require_trusted_types_for", "requireTrustedTypesFor"):
            self.assertNoFinding(audit_csp(create_strict_csp({option: True})), CODE)
