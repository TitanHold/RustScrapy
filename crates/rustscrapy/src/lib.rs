#![forbid(unsafe_code)]
//! Unified facade crate for **RustScrapy** — a modern pure-Rust rewrite of
//! Python's Scrapy and GoScrapy.
//!
//! Import `rustscrapy::prelude::*` for ergonomic access to requests, responses,
//! selectors (CSS/XPath/JSONPath/Regex), `#[derive(FromResponse)]`, spiders,
//! middlewares, pipelines, settings, and the async `Crawler`.

pub use rustscrapy_core as core;
pub use rustscrapy_engine as engine;
pub use rustscrapy_macros::FromResponse;
#[cfg(feature = "tui")]
pub use rustscrapy_tui as tui;

/// Convenient re-exports for building spiders and crawlers.
pub mod prelude {
    pub use rustscrapy_core::{
        AutoThrottleConfig, BlockedUrlRecord, BloomFilter, BudgetTracker, ChallengeConfidence, ChallengeDetection,
        ChallengeKind, ChallengePolicy, ChallengeVendor, Cookie, CookieJar, CrawlBudget, DeclarativeSpiderSpec,
        DomainCircuitBreaker, DupeFilter, DupeFilterBackend, FeedConfig, FeedFormat, FieldExtractor, FormField,
        FormRequest, FromElement, FromResponse, HashSetFilter, Headers, HtmlForm, HttpCachePolicy, Item, ItemLoader,
        Link, LinkExtractor, Method, PageMetadata, PaginationSpec, Processor, ReadableDocument, RecommendedAction,
        Request, Response, RetryPolicy, RobotsTxt, RustScrapyError, SecurityPolicy, Selector, SelectorList, Settings,
        Signal, SpiderContract, SpiderKind, StatsSnapshot, extract_forms, extract_metadata, extract_readable,
        html_to_markdown, validate_json_schema,
    };
    pub use rustscrapy_engine::{
        AutoThrottleMiddleware, BudgetMiddleware, ChallengeGuardMiddleware, ContractResult, CookiesMiddleware,
        CrawlContext, CrawlControl, CrawlReport, CrawlRule, CrawlSpider, Crawler, CsvFeedSpider, DeclarativeSpider,
        DefaultHeadersMiddleware, DeltaFetchMiddleware, DepthMiddleware, DownloaderMiddleware, DropDuplicatesPipeline,
        EngineError, FeedExportPipeline, HttpCacheMiddleware, HttpDownloader, HttpErrorMiddleware, HttpProxyMiddleware,
        ItemPipeline, JsonFeedSpider, JsonSchemaPipeline, KeyValueStore, KvRecordMeta, MiddlewareAction,
        OffsiteMiddleware, RefererMiddleware, RequiredFieldsPipeline, RetryMiddleware, RobotsTxtMiddleware, Scheduler,
        SitemapSpider, Spider, SpiderMiddleware, SpiderOutput, TransformPipeline, TrimWhitespacePipeline,
        UrlLengthMiddleware, UserAgentMiddleware, ValidationPipeline, WebhookPipeline, XmlFeedSpider,
    };
    pub use rustscrapy_macros::FromResponse;
}
