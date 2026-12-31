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
        AutoThrottleConfig, BloomFilter, ChallengePolicy, Cookie, CookieJar, DeclarativeSpiderSpec, DupeFilter,
        DupeFilterBackend, FeedConfig, FeedFormat, FieldExtractor, FormRequest, FromElement, FromResponse,
        HashSetFilter, Headers, HttpCachePolicy, Item, ItemLoader, Link, LinkExtractor, Method, PaginationSpec,
        Processor, Request, Response, RetryPolicy, RobotsTxt, RustScrapyError, SecurityPolicy, Selector, SelectorList,
        Settings, Signal, SpiderContract, SpiderKind, StatsSnapshot,
    };
    pub use rustscrapy_engine::{
        AutoThrottleMiddleware, ChallengeGuardMiddleware, ContractResult, CookiesMiddleware, CrawlContext,
        CrawlControl, CrawlReport, CrawlRule, CrawlSpider, Crawler, CsvFeedSpider, DeclarativeSpider,
        DefaultHeadersMiddleware, DepthMiddleware, DownloaderMiddleware, DropDuplicatesPipeline, EngineError,
        FeedExportPipeline, HttpCacheMiddleware, HttpDownloader, HttpErrorMiddleware, HttpProxyMiddleware,
        ItemPipeline, JsonFeedSpider, MiddlewareAction, OffsiteMiddleware, RefererMiddleware, RequiredFieldsPipeline,
        RetryMiddleware, RobotsTxtMiddleware, Scheduler, SitemapSpider, Spider, SpiderMiddleware, SpiderOutput,
        TransformPipeline, TrimWhitespacePipeline, UrlLengthMiddleware, UserAgentMiddleware, ValidationPipeline,
        WebhookPipeline, XmlFeedSpider,
    };
    pub use rustscrapy_macros::FromResponse;
}
