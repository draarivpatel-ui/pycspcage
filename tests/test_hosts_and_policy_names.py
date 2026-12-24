import unittest

from pycspcage import CspCageError, audit_csp, parse_csp

REST = "; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"


class HostAndPolicyNameTests(unittest.TestCase):
    def test_percent_encoded_gadget_path_is_found(self):
        for path in ("ajax/libs/angular.js/1.6.0/angular.min.js", "ajax/libs/%61ngular.js/1.6.0/angula%72.min.js", "x/%6Asonp.js"):
            report = audit_csp("default-src 'self'; script-src https://cdnjs.cloudflare.com/" + path + REST)
            self.assertIn("CDN_SCRIPT_GADGET_HOST", [item.code for item in report.findings], path)
            self.assertFalse(report.safe)
        self.assertTrue(audit_csp("default-src 'self'; script-src https://cdnjs.cloudflare.com/ajax/libs/%6Aquery.js" + REST).safe)

    def test_names_that_only_start_like_a_number(self):
        for host in ("https://0xproject.com", "https://007.com", "https://1.2.3.example.com", "0x.org", "https://012.a.com:8443/x"):
            parse_csp("default-src 'self'; connect-src " + host)
        for host in ("https://0x7f.1", "https://127.1", "https://2130706433", "https://0177.0.0.1", "https://1.2.3.4.5", "https://a.0x1", "https://1.2.3.08"):
            with self.assertRaises(CspCageError, msg=host):
                parse_csp("default-src 'self'; connect-src " + host)
        parse_csp("default-src 'self'; connect-src https://127.0.0.1 https://10.0.0.1.")

    def test_trusted_types_policy_names_of_real_libraries(self):
        parse_csp("default-src 'self'; trusted-types nextjs#bundler goog#html lit-html dompurify a/b x@1 c=d 'allow-duplicates'")
        for name in ("a b'", "a\"b", "'x'", "a<b", "a" * 65):
            with self.assertRaises(CspCageError, msg=name):
                parse_csp("default-src 'self'; trusted-types " + name)

    def test_half_of_the_script_policy_is_not_a_script_policy(self):
        for part in ("script-src-attr 'none'", "script-src-elem 'self'"):
            report = audit_csp(part + REST)
            self.assertIn("MISSING_SCRIPT_POLICY", [item.code for item in report.findings], part)
            self.assertFalse(report.safe)
            self.assertTrue(audit_csp("default-src 'self'; " + part + REST).safe)
            self.assertTrue(audit_csp("script-src 'self'; " + part + REST).safe)
        self.assertTrue(audit_csp("script-src-attr 'none'; script-src-elem 'self'" + REST).safe)


if __name__ == "__main__":
    unittest.main()
