# Changelog

All notable changes to RustScrapy are documented in this file.

## [0.1.0] - 2026-12-31

### Added
- Complete 6-crate pure-Rust workspace (`edition = "2024"`, `rust-version = "1.92"`, `#![forbid(unsafe_code)]`):
  - `rustscrapy-core`: HTTP types, encoding detection (`encoding_rs`), URL canonicalization, SHA-256 request fingerprinting, bounded gzip decompression, SSRF & challenge-detection policies, RFC 9309 `robots.txt` parser, RFC 6265 cookie jar with JSON persistence, `HashSetFilter` & pure-Rust `BloomFilter`, `RetryPolicy`, `AutoThrottleState`, layered `Settings`, `Item`/`ItemLoader` with 12 processors, CSS (`::text`/`::alltext`/`::attr()`), HTML5-native pure-Rust XPath 1.0+ evaluator, pure-Rust JSONPath/JSON Pointer evaluator, `LinkExtractor`, `FeedFormat` codecs (JSON/JSONL/CSV/XML/Markdown), and `DeclarativeSpiderSpec`/`SpiderContract`.
  - `rustscrapy-macros`: `#[derive(FromResponse)]` proc-macro supporting `css`, `xpath`, `json`, `regex`, `attr`, `html`, `trim`, `lowercase`, `uppercase`, `urljoin`, `default`, `nested`, `Option<T>`, `Vec<T>`, and container-level `extract_all`.
  - `rustscrapy-engine`: Async Tokio `Crawler`, priority `Scheduler` with atomic `JOBDIR` checkpointing, SSRF-safe `HttpDownloader` (manual redirect validation, DNS IP guard, mid-stream body caps, `rustls` + `ring`), 10 downloader middlewares (including `HttpCache` with `Dummy`/`Rfc7234` and `ChallengeGuard`), 4 spider middlewares, 8 item pipelines (including optional `rusqlite` SQLite export and SSRF-safe batched `WebhookPipeline`), optional CDP WebSocket `CdpRenderer`, 6 spider archetypes (`DeclarativeSpider`, `CrawlSpider`, `SitemapSpider` with `.xml.gz`, `XmlFeedSpider`, `CsvFeedSpider`, `JsonFeedSpider`), `ContractChecker`, and project scaffolding (`startproject`, `genspider`, `discover_project`).
  - `rustscrapy-tui`: Live `ratatui` terminal dashboard with RPS sparkline, status counts, latency quantiles, `AutoThrottle` table, scrollable event log, keyboard controls, and non-TTY fallback.
  - `rustscrapy-cli`: `rustscrapy` binary implementing `startproject`, `genspider`, `crawl`, `runspider`, `fetch`, `parse`, `shell`, `list`, `check`, `settings`, `robots`, `export`, `bench`, and `version`.
  - `rustscrapy`: Facade crate re-exporting `prelude::*`.
- Full TitanHold Rust hardening & CI parity: `cargo-deny`, `cargo-vet`, `cargo-nextest`, `proptest` fuzz suites, Miri Tree Borrows, Kani bounded model checking proofs, `cargo-mutants` configuration, `zizmor`, CodeQL, and release workflow.
