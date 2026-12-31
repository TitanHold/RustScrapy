# RustScrapy Architecture

RustScrapy mirrors Python Scrapy's decoupled, event-driven architecture on top of Rust's `tokio` async runtime while preserving strict compile-time memory safety (`#![forbid(unsafe_code)]` workspace-wide).

## Data Flow

```text
Spider.start_requests()
        │
        ▼
   Scheduler (BinaryHeap priority queue + FIFO tie-break)
        │  ├── HashSetFilter (exact SHA-256) or BloomFilter (bounded memory)
        │  └── Atomic JOBDIR checkpoint.json (pause / resume)
        ▼
 Downloader Middlewares (priority 100 -> 800)
   DefaultHeaders -> UserAgent -> DeltaFetch -> Budget -> RobotsTxt -> Offsite ->
   HttpProxy -> Cookies -> HttpCache -> ChallengeGuard -> AutoThrottle -> Retry
        │
        ▼
  HttpDownloader (reqwest + rustls/ring)  ──or──  CdpRenderer (optional WS)
   ├── SecurityPolicy SSRF check (scheme, host, DNS IP, redirect hops)
   └── Streaming response body size cap
        │
        ▼ (reverse middleware order: 800 -> 100)
 Spider Middlewares (input: 100 -> 400)
   HttpError
        │
        ▼
   Spider.parse(&Response) -> Vec<SpiderOutput::{Item, Request}>
        │
        ▼ (reverse middleware order: 400 -> 100)
   Depth -> Referer -> UrlLength
        │
        ├── Requests ──> Scheduler
        └── Items ─────> Item Pipelines (priority 100 -> 950)
                           TrimWhitespace -> RequiredFields -> JsonSchema ->
                           DropDuplicates -> Validation -> Transform ->
                           FeedExport -> Webhook
```

`CrawlContext` also exposes optional `KeyValueStore` snapshot storage (`kv_store_dir`), `DomainCircuitBreaker`, `BudgetTracker`, JSONL quarantine records (`challenge_quarantine_path`), and `DeltaFetch` fingerprint persistence (`deltafetch_path`).

> See the [Architecture](https://github.com/TitanHold/RustScrapy/wiki/Architecture) wiki page for Mermaid diagrams, signal definitions, `StatsSnapshot` fields, and close conditions.

## Crate Dependency Graph

- `rustscrapy-core` — Zero async HTTP/OS runtime deps; pure logic verified with `proptest`, Miri, Kani, and `cargo-mutants`.
- `rustscrapy-macros` — Proc-macro crate generating `FromElement` / `FromResponse` impls targeting `rustscrapy-core`.
- `rustscrapy-engine` — Async runtime, `reqwest`, optional `tokio-tungstenite` (`browser` feature), optional `rusqlite` (`sqlite` feature).
- `rustscrapy-tui` — `ratatui` + `crossterm` consumer of `watch::Receiver<StatsSnapshot>` and `CrawlControl`.
- `rustscrapy-cli` — `clap` 4 binary wiring all subcommands and Ctrl-C graceful checkpointing.
- `rustscrapy` — Facade crate providing `rustscrapy::prelude::*`.
