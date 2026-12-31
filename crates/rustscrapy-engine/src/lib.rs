#![forbid(unsafe_code)]
//! Async Tokio crawling engine for RustScrapy.
//!
//! Implements the Scrapy architecture (Engine, Scheduler, Downloader,
//! Downloader Middlewares, Spider Middlewares, Item Pipelines, Signals,
//! `AutoThrottle`, `HttpCache`, `robots.txt`, `JOBDIR` pause/resume, and
//! built-in spider archetypes) plus GoScrapy ergonomics (shared persistent
//! cookie jars, optional CDP browser rendering, SQLite/Webhook pipelines,
//! and live telemetry snapshots).

pub mod browser;
pub mod context;
pub mod downloader;
pub mod engine;
pub mod error;
pub mod kv_store;
pub mod middleware;
pub mod pipeline;
pub mod project;
pub mod scheduler;
pub mod spider;

pub use context::{CrawlContext, CrawlControl};
pub use downloader::HttpDownloader;
pub use engine::{ContractResult, CrawlReport, Crawler};
pub use error::{EngineError, Result};
pub use kv_store::{KeyValueStore, KvRecordMeta};
pub use middleware::{
    AutoThrottleMiddleware, BudgetMiddleware, ChallengeGuardMiddleware, CookiesMiddleware, DefaultHeadersMiddleware,
    DeltaFetchMiddleware, DepthMiddleware, DownloaderMiddleware, HttpCacheMiddleware, HttpErrorMiddleware,
    HttpProxyMiddleware, MiddlewareAction, OffsiteMiddleware, RefererMiddleware, RetryMiddleware, RobotsTxtMiddleware,
    SpiderMiddleware, UrlLengthMiddleware, UserAgentMiddleware,
};
#[cfg(feature = "sqlite")]
pub use pipeline::SqliteFeedExporter;
pub use pipeline::{
    DropDuplicatesPipeline, FeedExportPipeline, ItemPipeline, JsonSchemaPipeline, RequiredFieldsPipeline,
    TransformPipeline, TrimWhitespacePipeline, ValidationPipeline, WebhookPipeline,
};
pub use project::{ProjectInfo, discover_project, genspider, startproject};
pub use scheduler::{JobCheckpoint, Scheduler};
pub use spider::{
    CrawlRule, CrawlSpider, CsvFeedSpider, DeclarativeSpider, JsonFeedSpider, SitemapSpider, Spider, SpiderOutput,
    XmlFeedSpider,
};
