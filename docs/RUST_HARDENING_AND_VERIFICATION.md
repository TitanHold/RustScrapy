# Rust Hardening and Verification Standards — RustScrapy

This document captures the TitanHold Rust memory-safety, supply-chain governance, and multi-tier verification standards enforced across all 6 workspace crates.

## 1. Strict `unsafe` Containment & Workspace Lints

- `Cargo.toml` enforces `[workspace.lints.rust]`: `unsafe_code = "forbid"`, `unsafe_op_in_unsafe_fn = "deny"`, `unused_must_use = "deny"`, `unreachable_pub = "warn"`, `missing_debug_implementations = "warn"`, and `unexpected_cfgs = { level = "warn", check-cfg = ['cfg(kani)'] }`.
- `[workspace.lints.clippy]`: `all = { level = "deny", priority = -1 }`, `undocumented_unsafe_blocks = "deny"`, `multiple_unsafe_ops_per_block = "deny"`, `ptr_as_ptr = "deny"`, `borrow_as_ptr = "deny"`, and `cast_possible_truncation = "warn"`.
- Every crate root reinforces `#![forbid(unsafe_code)]`.

## 2. Supply-Chain Governance (`cargo-deny` & `cargo-vet`)

- `deny.toml` audits `advisories`, `bans`, `licenses`, and `sources` with zero advisory ignores.
- `supply-chain/` (`config.toml`, `audits.toml`, `imports.lock`) integrates `cargo-vet` importing `bytecode-alliance`, `google`, and `mozilla` audit sets.

## 3. Multi-Tier Verification Pyramid

1. **Deterministic Test Runner (`cargo-nextest`)**: `.config/nextest.toml` enforces zero-retry fail-closed execution across all workspace crates on both `ubuntu-latest` and `windows-latest`.
2. **Property-Based Fuzzing (`proptest`)**: `crates/rustscrapy-core/tests/proptest_core.rs` fuzzes `RobotsTxt`, XPath, JSONPath, CSS selectors, `CookieJar`, URL canonicalization idempotency, `BloomFilter`, `AutoThrottleState`, `RetryPolicy`, and SSRF IP blocking.
3. **Mutation Testing (`cargo-mutants`)**: `.config/mutants.toml` targets `robots.rs`, `security.rs`, `dedup.rs`, `throttle.rs`, `retry.rs`, `url_util.rs`, and `cookies.rs`.
4. **Dynamic UB Detection (`Miri`)**: `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-disable-isolation" cargo +nightly miri test -p rustscrapy-core --lib --locked` (of **42** unit tests in `rustscrapy-core --lib`, **34** execute cleanly under Miri; **8** HTML5 DOM unit tests in `forms.rs`, `item.rs`, `link.rs`, `markdown.rs` [2 tests], `metadata.rs`, `selector.rs`, and `xpath.rs` carry `#[cfg_attr(miri, ignore)]` due to upstream `servo_arc-0.5.0` / `tendril-0.5.1` Tree Borrows and int-to-ptr limitations inside `scraper`/`html5ever`).
5. **Bounded Model Checking (`Kani`)**: 5 proofs in `robots.rs`, `dedup.rs`, `retry.rs`, `throttle.rs`, and `security.rs` verify bounds, precedence, retry gating, and circuit-breaker transition invariants.
6. **GitHub Actions Security (`zizmor`) & CodeQL**: All workflow actions are pinned to full 40-char commit SHAs with minimal `permissions: contents: read`, audited by `zizmor` and CodeQL (`rust` + `actions`).

> For the full CI/CD matrix, Kani unwind bounds, hardened Windows MSVC release flags, and `cargo-vet` counts, see the [Building, Testing, and CI/CD](https://github.com/TitanHold/RustScrapy/wiki/Building-Testing-and-CI-CD) wiki page.
