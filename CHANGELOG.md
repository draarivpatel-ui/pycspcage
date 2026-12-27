# Changelog

## 1.3.0 - 2026-12-27

- A policy with the strict-CSP shape but no `require-trusted-types-for 'script'` now gets a `TRUSTED_TYPES_NOT_REQUIRED` notice. It does not change the score, `safe`, or the strict-CSP shape. Contributed by KaranDev316.
- Corrected the shell quoting in the README build command.

## 1.2.0 - 2026-12-24

- The audit now looks at the sources of `worker-src`, `frame-src`, `child-src` and the `style-src` family, which it passed over before. Broad ones such as `frame-src *`, `worker-src blob:` and `style-src http:` are warnings, so `is_safe_csp` gives the same answer for them as before. `javascript:` and `vbscript:` are errors there, as everywhere else.
- `sandbox` with both `allow-scripts` and `allow-same-origin` is a warning now. A page with these two can remove its own sandbox when the page around it has the same origin.

## 1.1.1 - 2026-12-24

- Corrected the README installation instructions for the published package.
- Made the README license link absolute.

## 1.1.0

- A policy with only one of `script-src-elem` and `script-src-attr`, and no `script-src` or `default-src`, is reported as `MISSING_SCRIPT_POLICY`.
- Known gadget paths are also found when they are percent-encoded.
- Host names such as `0xproject.com` and `007.com` are accepted. Only the last label can make a host an IP address.
- All characters of the Trusted Types policy name grammar are accepted, for example `nextjs#bundler`.

## 1.0.0

Initial production release.

### Added

- Strict bounded CSP Level 3 parser with multi-policy support and immutable parsed output.
- Real-world XSS-bypass auditor for unsafe inline script, eval, JSONP and CDN gadgets, weak nonces, missing object-src, base-uri, frame-ancestors, form-action, insecure schemes, wildcards, duplicate directives, and unsafe reporting endpoints.
- Safe deterministic header builder with parse-back and audit-before-return enforcement.
- Strict-dynamic CSP generator using fresh CSPRNG nonces.
- Conservative CSP merge API that does not silently widen none or introduce unsafe-inline.
- SHA-256, SHA-384, and SHA-512 CSP hash helper.
- Command line interface with parse, audit, build, strict, merge, nonce, and hash subcommands.
- Wheel typing marker, examples, distribution checks, documentation, CI matrix, and hardened release workflow.
