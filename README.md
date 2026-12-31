# RustScrapy

**A modern pure-Rust rewrite of Python's [Scrapy](https://github.com/scrapy/scrapy) and [GoScrapy](https://github.com/tech-engine/goscrapy).**

[![Rust 1.92+](https://img.shields.io/badge/rust-1.92%2B-orange.svg)](https://www.rust-lang.org/)
[![Edition 2024](https://img.shields.io/badge/edition-2024-blue.svg)](https://doc.rust-lang.org/edition-guide/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-green.svg)](LICENSE)
[![unsafe: forbid](https://img.shields.io/badge/unsafe__code-forbid-brightgreen.svg)](SECURITY.md)

RustScrapy combines Scrapy's battle-tested asynchronous crawling architecture (Engine, Scheduler, Downloader, Middlewares, Item Pipelines, Signals, `AutoThrottle`, `HttpCache`, `robots.txt`, `JOBDIR` pause/resume, Spider Contracts, and interactive Shell) with GoScrapy's modern developer ergonomics (declarative struct mapping via `#[derive(FromResponse)]`, live terminal telemetry dashboard, persistent shared cookie jars, optional CDP headless Chrome rendering, SQLite/Webhook exporters, and zero-compile TOML/JSON spiders) — in **100% safe Rust (`#![forbid(unsafe_code)]`)**.

---

## Key Features

### Scrapy Architecture Parity
- **Async Tokio Engine & Scheduler**: Priority queue (`BinaryHeap` with FIFO tie-breaking), global & per-domain concurrency semaphores, BFS/DFS `depth_priority`, exact SHA-256 `HashSetFilter` or pure-Rust deterministic `BloomFilter`, and atomic `JOBDIR` checkpoint pause/resume.
- **Unified Selector Engine**:
  - **CSS selectors** (`scraper` / `html5ever`) with Scrapy/Parsel `::text`, `::alltext`, and `::attr(name)` pseudo-elements.
  - **HTML5-native pure-Rust XPath 1.0+ evaluator** directly over `scraper::Html` DOM (works cleanly on messy real-world HTML5; supports axes, predicates, unions `|`, string/node/math functions, `/text()`, `/@attr`, bounded depth & evaluation steps).
  - **Pure-Rust JSONPath & RFC 6901 JSON Pointer** (`$.store.book[*].author`, `$..price`, slices `[1:3]`, negative indices, filters `[?(@.price < 20)]`).
  - **Regex extraction** (`re()`, `re_first()`) and full selector chaining.
- **Item & `ItemLoader`**: Ordered `Item` maps and composable input/output `Processor`s (`CleanWhitespace`, `Strip`, `Lowercase`, `Uppercase`, `TakeFirst`, `Join`, `Unique`, `DefaultIfEmpty`, `RegexReplace`, `ParseInt`, `ParseFloat`).
- **Built-in Spider Archetypes**: `DeclarativeSpider` (TOML/JSON, no compile required), `CrawlSpider` (`CrawlRule` + `LinkExtractor`), `SitemapSpider` (`<sitemapindex>`, `<urlset>`, bounded `.xml.gz`), `XmlFeedSpider` (streaming `quick-xml`), `CsvFeedSpider`, and `JsonFeedSpider`.
- **Full Middleware Chains**:
  - *Downloader*: `DefaultHeaders`, `UserAgent` (single/rotating), `RobotsTxt` (RFC 9309, enabled by default), `Offsite`, `HttpProxy` (round-robin, credential redaction), `Cookies` (RFC 6265, JSON persistence), `HttpCache` (`Dummy` & `Rfc7234` with `ETag`/`304`), `ChallengeGuard`, `AutoThrottle`, `Retry` (exponential backoff + jitter + `Retry-After`).
  - *Spider*: `HttpError`, `Depth`, `Referer` (no HTTPS→HTTP leak), `UrlLength`.
- **Item Pipelines & Feed Exports**: `TrimWhitespace`, `RequiredFields`, `JsonSchemaPipeline`, `DropDuplicates`, `Validation`, `Transform`, `FeedExportPipeline` (**JSON**, **JSONL**, **CSV**, **XML**, **Markdown**, optional **SQLite**), and batched **Webhook** POST delivery.
- **Content Intelligence & Incremental Crawling**: Clean HTML-to-Markdown and Readability article extraction (`spider-rs`/`Trafilatura` style), OpenGraph/Twitter/JSON-LD metadata harvesting, read-only `<form>` extraction, `DeltaFetchMiddleware` incremental state across runs, per-domain/byte `CrawlBudget` limits, and Crawlee-style persistent `KeyValueStore` snapshots.
- **Defensive Blocker Classification & Circuit Breaking**: Identifies Cloudflare, Turnstile, reCAPTCHA, hCaptcha, AWS WAF, DataDome, Akamai, PerimeterX, Arkose, Altcha, Fastly, HTTP 429, and HTTP 401 auth walls (`ray_id`, `Retry-After`, evidence headers/markers) with `DomainCircuitBreaker`, structured JSONL quarantine export (`challenge_quarantine_path`), and `rustscrapy probe-blockers` — **never** solving or bypassing challenges.
- **Spider Contracts & Interactive Shell**: `rustscrapy check` validates `@url`/`@returns`/`@scrapes` contracts; `rustscrapy shell <url|file>` tests CSS, XPath, JSONPath, regex, links, `md`, `readable`, `meta`, `forms`, and `blockers` interactively.

### GoScrapy Ergonomics Parity
- **Declarative Mapping (`#[derive(FromResponse)]`)**: Compile-time zero-reflection equivalent of GoScrapy's `gosm` struct tags — supports `css`, `xpath`, `json`, `regex`, `attr`, `html`, `trim`, `lowercase`, `uppercase`, `urljoin`, `default`, `nested`, `Option<T>`, `Vec<T>`, and container-level `extract_all(&resp)`.
- **Live Terminal Dashboard (`--tui`)**: Real-time `ratatui` dashboard showing RPS sparkline, HTTP status breakdown, latency quantiles (`p50`/`p95`/`p99`), queue/in-flight/item counters, per-domain `AutoThrottle` delays, scrollable event log, pause/resume (`p`), and save/quit (`q`). Gracefully falls back to plain logs when non-TTY.
- **Shared Persistent Cookie Jars**: Named RFC 6265 cookie jars saved/loaded as JSON and bidirectionally synchronized with optional CDP browser sessions.
- **Optional CDP Headless Browser Renderer (`feature = "browser"`)**: Connects to an operator-started headless Chrome/Chromium debugging WebSocket endpoint (`ws://127.0.0.1:9222/...`) for JS-rendered pages and PNG screenshots.

### Safety-by-Default & Ethical Crawling
- **SSRF Protection**: Blocks loopback, RFC 1918 private networks, link-local, CGNAT, IPv4-mapped IPv6, and cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`) on **every request and every redirect hop** by default (`allow_private_ips = true` required for loopback/internal testing).
- **No CAPTCHA Solving or Anti-Bot Evasion**: Deliberately omits automated CAPTCHA solvers and fingerprint spoofing. `ChallengeGuardMiddleware` detects HTTP `429`/`403` challenges and applies an explicit operator policy (`skip_and_log`, `pause`, or `abort`).
- **RFC 9309 `robots.txt` Enabled by Default**: Honors `Allow`/`Disallow` longest-match precedence, `*`/`$` wildcards, and `Crawl-delay`.
- **Bounded Resource Caps**: Enforces limits on URL length, response body size (mid-stream abort), redirects, gzip decompression output, XPath/JSONPath recursion depth and step counts, and cookie jar capacity.

---

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| [`rustscrapy-core`](crates/rustscrapy-core) | Pure-Rust core models, CSS/XPath/JSONPath/Regex selectors, `robots.txt`, cookies, Bloom/HashSet dedup, `AutoThrottle`, retry, security policy, feed codecs (Miri/Kani/proptest friendly) |
| [`rustscrapy-macros`](crates/rustscrapy-macros) | `#[derive(FromResponse)]` procedural macro |
| [`rustscrapy-engine`](crates/rustscrapy-engine) | Async Tokio engine, scheduler (`JOBDIR`), SSRF-safe downloader, middlewares, pipelines, built-in spiders, CDP renderer, SQLite exporter, project scaffolding |
| [`rustscrapy-tui`](crates/rustscrapy-tui) | Live `ratatui` terminal telemetry dashboard with non-TTY fallback |
| [`rustscrapy-cli`](crates/rustscrapy-cli) | `rustscrapy` CLI binary |
| [`rustscrapy`](crates/rustscrapy) | Unified facade crate (`use rustscrapy::prelude::*;`) |

---

## Quick Start

### Declarative Extraction (`#[derive(FromResponse)]`)

```rust
use rustscrapy::prelude::*;

#[derive(Debug, serde::Serialize, FromResponse)]
#[scrape(container_css = "article.product_pod")]
struct Book {
    #[scrape(css = "h3 a", attr = "title")]
    title: String,
    #[scrape(css = ".price_color::text", regex = r"([0-9.]+)")]
    price: f64,
    #[scrape(css = "h3 a::attr(href)", urljoin)]
    url: String,
    #[scrape(css = ".availability::text")]
    availability: Option<String>,
}
```

### CLI Workflow

```sh
# Install from source
cargo install --path crates/rustscrapy-cli --locked

# Scaffold a new project & spider
rustscrapy startproject my_crawler
cd my_crawler
rustscrapy genspider news example.com --template crawl
rustscrapy list

# Run a spider with live TUI dashboard and JSONL export
rustscrapy crawl news -O items.jsonl --tui --jobdir .jobdir

# Run a standalone TOML spider with Scrapy-style overrides
rustscrapy runspider spiders/example.toml -s CONCURRENT_REQUESTS=32 -s AUTOTHROTTLE_ENABLED=true -O out.csv

# Inspect selectors interactively or one-shot
rustscrapy parse examples/page.html --css "h1::text"
rustscrapy shell https://example.com/

# Check spider contracts & robots.txt
rustscrapy check
rustscrapy robots https://example.com/admin

# Convert feeds (JSON, JSONL, CSV, XML, Markdown, SQLite)
rustscrapy export items.jsonl items.sqlite --overwrite

# Run in-process loopback benchmark (zero external traffic)
rustscrapy bench --pages 200 --concurrency 16
```

---

## Documentation

- **Full Companion Wiki:** [RustScrapy Wiki](https://github.com/TitanHold/RustScrapy/wiki) (20 guides covering [Tutorial](https://github.com/TitanHold/RustScrapy/wiki/Tutorial), [Requests & Responses](https://github.com/TitanHold/RustScrapy/wiki/Requests-and-Responses), [Migration Guide](https://github.com/TitanHold/RustScrapy/wiki/Migration-Guide), [Common Practices & Recipes](https://github.com/TitanHold/RustScrapy/wiki/Common-Practices-and-Recipes), [Errors & Troubleshooting](https://github.com/TitanHold/RustScrapy/wiki/Errors-and-Troubleshooting), [Deployment & Operations](https://github.com/TitanHold/RustScrapy/wiki/Deployment-and-Operations), and more)
- [Architecture](docs/ARCHITECTURE.md)
- [Selectors & `#[derive(FromResponse)]`](docs/SELECTORS_AND_DERIVE.md)
- [Middlewares & Pipelines](docs/MIDDLEWARES_AND_PIPELINES.md)
- [CLI Reference](docs/CLI_REFERENCE.md)
- [Rust Hardening & Verification Standards](docs/RUST_HARDENING_AND_VERIFICATION.md)
- [Security Policy](SECURITY.md)

---

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo nextest run --workspace --profile ci --locked
cargo deny --locked check advisories bans licenses sources
cargo vet check --locked
MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test -p rustscrapy-core --lib --locked
```

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).  
Copyright 2026 Andrew D. Paolucci / TitanHold.ca.
