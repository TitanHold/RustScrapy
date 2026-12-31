# Security Policy — RustScrapy

## Security Model & Ethical Crawling Defaults

RustScrapy is designed to be **safe-by-default** for operators, target websites, and downstream data pipelines:

- **No `unsafe` Rust**: Every workspace crate inherits `unsafe_code = "forbid"` and `#![forbid(unsafe_code)]`, plus `[workspace.lints.clippy]` guards against undocumented unsafe blocks, raw pointer casts, and silent truncation.
- **RFC 9309 `robots.txt` Compliance**: `ROBOTSTXT_OBEY = true` by default.
- **SSRF & Scheme Protections**: `SecurityPolicy` allows only `http` and `https` schemes, blocks loopback, link-local, RFC 1918 private networks, CGNAT, cloud metadata endpoints (`169.254.169.254`), and unspecified/multicast addresses on every request and every redirect hop by default. Local/private targets require explicit opt-in (`allow_private_ips = true`, intended for local testing and authorized internal crawls).
- **Bounded Resource Consumption**: Enforces configurable caps on response body size, redirect count, URL length, crawl depth, XPath/JSONPath expression complexity and step count, and decompression output size (protecting against gzip bombs in `.xml.gz` sitemaps and HTTP responses).
- **No CAPTCHA Solving or Anti-Bot Evasion**: RustScrapy deliberately excludes automated CAPTCHA solving, challenge bypasses, and TLS/browser fingerprint spoofing. Instead, `ChallengeGuardMiddleware` detects HTTP `403`/`429` or challenge indicators and applies an explicit operator policy (`SkipAndLog`, `Pause`, or `Abort`) so humans or authorized API integrations can respond ethically.
- **Header & Credential Hygiene**: Secret proxy credentials and webhook tokens are never logged in `Debug` representations or telemetry snapshots.

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities in public issues, discussions, or pull requests.

1. **Primary Channel — GitHub Private Vulnerability Reporting:**
   Open the **Security** tab on [`TitanHold/RustScrapy`](https://github.com/TitanHold/RustScrapy/security/advisories/new) and select **Report a vulnerability**.
2. **Secondary Channel — Email:**
   Email **security@titanhold.ca** with the affected version/commit SHA, impact summary, and minimal reproduction steps.

## Response Targets

- Initial acknowledgment within **72 hours**.
- Triage and remediation plan once reproduced.
