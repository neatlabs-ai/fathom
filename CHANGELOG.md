# Changelog

All notable changes to FATHOM are documented here.
This project adheres to [Semantic Versioning](https://semver.org/).

## [0.1.0] — 2026-06-27

Initial public release.

### Added
- **Scanner** — async TLS certificate harvesting across web and machine-identity
  ports (HTTPS, mail with STARTTLS, LDAPS, RDP, databases, and more).
- **Analyzer** — risk scoring against the CA/Browser Forum SC-081v3 phase-down
  (398 → 200 → 100 → 47-day validity through March 2029), the "waterline"
  classification (auto-renewing vs unmanaged), and a board-readable verdict.
- **Discovery** — Certificate Transparency (crt.sh) subdomain enumeration,
  certificate SAN pivoting (scope-bounded), and an opt-in DNS brute pass, all
  DNS-resolution filtered and deduplicated.
- **Four interfaces** — command line, an interactive web dashboard, a native
  PyQt6 desktop GUI, and a standalone, print-friendly HTML report.
- Quick Start / Help panel and disclaimers in the GUI.

### Security
- All certificate-supplied strings (issuer, subject, SANs) are HTML-escaped
  before rendering in the dashboard, the HTML report, and GUI tooltips, to
  prevent script injection from a malicious endpoint.
- Discovery hostnames are validated against a strict pattern and CT result size
  is capped.
