# Contributing to RustScrapy

Thank you for contributing to RustScrapy!

## Requirements

- Rust `1.92+` (stable toolchain; `edition = "2024"`)
- Optional verification tools: `cargo-nextest`, `cargo-deny`, `cargo-vet`, `cargo-mutants`, nightly `miri`

## Engineering Standards

1. **Pure Safe Rust**: All crates enforce `#![forbid(unsafe_code)]`. Do not introduce `unsafe` blocks or bypass workspace lints.
2. **Tests & Verification**: Every change must include unit or integration tests and pass:
   ```sh
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo nextest run --workspace --profile ci --locked
   cargo deny --locked check advisories bans licenses sources
   cargo vet check --locked
   ```
3. **Ethical Crawling Boundaries**: Do not contribute CAPTCHA solvers, proof-of-work bypasses, stealth/anti-bot evasion patches, or changes that disable `robots.txt` or SSRF protections by default.
4. **Dependency Hygiene**: Check advisories before adding or bumping any crate and update `supply-chain/` audits accordingly.
5. **No External Network in Tests**: Tests must run deterministically against in-process loopback fixtures (`axum`), never live public websites.
