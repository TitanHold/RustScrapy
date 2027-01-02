#![forbid(unsafe_code)]
//! Pure-Rust core primitives for RustScrapy.
//!
//! Contains HTTP request/response types, encoding detection, URL canonicalization,
//! SSRF and challenge-handling policies, RFC 9309 `robots.txt` parsing, RFC 6265
//! cookie jar management, deduplication filters, `AutoThrottle`, retry policy,
//! settings, items and `ItemLoader`, unified CSS/XPath/JSONPath/Regex selectors,
//! link extraction, declarative spider specs, and pure-Rust feed codecs.

pub mod budget;
pub mod cookies;
pub mod dedup;
pub mod error;
pub mod feed;
pub mod forms;
pub mod http;
pub mod item;
pub mod jsonpath;
pub mod link;
pub mod markdown;
pub mod metadata;
pub mod retry;
pub mod robots;
pub mod sanitize;
pub mod schema;
pub mod security;
pub mod selector;
pub mod settings;
pub mod spec;
pub mod stats;
pub mod throttle;
pub mod url_util;
pub mod xpath;

pub use budget::{BudgetTracker, CrawlBudget};
pub use cookies::{Cookie, CookieJar, SameSite};
pub use dedup::{BloomFilter, DupeFilter, HashSetFilter};
pub use error::{Result, RustScrapyError};
pub use feed::{FeedFormat, decode_items, encode_items};
pub use forms::{FormField, HtmlForm, extract_forms};
pub use http::{
    Body, FormRequest, Headers, Method, Request, Response, decompress_gzip_bounded, detect_encoding,
    request_fingerprint,
};
pub use item::{FromElement, FromResponse, Item, ItemLoader, Processor, extract_helpers};
pub use link::{Link, LinkExtractor};
pub use markdown::{ReadableDocument, extract_readable, html_to_markdown};
pub use metadata::{PageMetadata, extract_metadata};
pub use retry::RetryPolicy;
pub use robots::RobotsTxt;
pub use sanitize::{compile_bounded_regex, sanitize_for_terminal};
pub use schema::validate_json_schema;
pub use security::{
    BlockedUrlRecord, ChallengeConfidence, ChallengeDetection, ChallengeKind, ChallengePolicy, ChallengeVendor,
    DomainCircuitBreaker, RecommendedAction, SecurityPolicy, detect_challenge,
};
pub use selector::{Selector, SelectorList};
pub use settings::{DupeFilterBackend, FeedConfig, HttpCachePolicy, Settings};
pub use spec::{DeclarativeSpiderSpec, FieldExtractor, PaginationSpec, SpiderContract, SpiderKind};
pub use stats::{CrawlEvent, LatencySummary, Signal, StatsCollector, StatsSnapshot};
pub use throttle::{AutoThrottleConfig, AutoThrottleState};
pub use url;
