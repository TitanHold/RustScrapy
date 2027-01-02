//! Priority-ordered Downloader and Spider middleware chains modeled on Python Scrapy.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use jiff::Timestamp;
use rustscrapy_core::url_util::{domain_of, is_domain_allowed};
use rustscrapy_core::{
    ChallengePolicy, CookieJar, Headers, HttpCachePolicy, Request, Response, RetryPolicy, RobotsTxt, Signal,
    detect_challenge,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::context::CrawlContext;
use crate::downloader::HttpDownloader;
use crate::error::{EngineError, Result};
use crate::spider::SpiderOutput;

/// Boxed async future used in middleware traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Action returned by a [`DownloaderMiddleware`].
#[derive(Debug)]
pub enum MiddlewareAction {
    /// Continue passing the request/response down the chain.
    Continue,
    /// Short-circuit the chain and return this cached/synthetic response directly.
    ReturnResponse(Box<Response>),
    /// Drop the request/response cleanly with an explanatory reason.
    Drop(String),
    /// Re-schedule a modified request (used by `RetryMiddleware`).
    Reschedule(Box<Request>, Duration),
}

/// Hook framework around outbound HTTP requests and inbound responses.
pub trait DownloaderMiddleware: Send + Sync + std::fmt::Debug {
    /// Priority ordering (lower runs first on requests; reverse on responses).
    fn priority(&self) -> i32;

    /// Called before the downloader sends `request`.
    fn process_request<'a>(
        &'a self,
        _request: &'a mut Request,
        _ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async { Ok(MiddlewareAction::Continue) })
    }

    /// Called after the downloader receives `response`.
    fn process_response<'a>(
        &'a self,
        _request: &'a Request,
        _response: &'a mut Response,
        _ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async { Ok(MiddlewareAction::Continue) })
    }

    /// Called when the downloader returns a transport error.
    fn process_exception<'a>(
        &'a self,
        _request: &'a Request,
        _err: &'a EngineError,
        _ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async { Ok(MiddlewareAction::Continue) })
    }
}

/// Hook framework around spider inputs and outputs.
pub trait SpiderMiddleware: Send + Sync + std::fmt::Debug {
    /// Priority ordering (lower runs first on input).
    fn priority(&self) -> i32;

    /// Inspects or filters a response before the spider parses it. Return `false` to drop.
    fn process_spider_input(&self, _response: &Response, _ctx: &CrawlContext) -> bool {
        true
    }

    /// Transforms or filters items and follow-up requests emitted by the spider.
    fn process_spider_output(
        &self,
        _response: &Response,
        output: Vec<SpiderOutput>,
        _ctx: &CrawlContext,
    ) -> Vec<SpiderOutput> {
        output
    }
}

// ---------------------------------------------------------------------------
// Built-in Downloader Middlewares
// ---------------------------------------------------------------------------

/// Injects `DEFAULT_REQUEST_HEADERS` without overwriting spider-specific headers.
#[derive(Debug, Default)]
pub struct DefaultHeadersMiddleware;

impl DownloaderMiddleware for DefaultHeadersMiddleware {
    fn priority(&self) -> i32 {
        100
    }

    fn process_request<'a>(
        &'a self,
        request: &'a mut Request,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            for (k, v) in &ctx.settings.default_request_headers {
                request.headers.insert_if_absent(k, v.clone());
            }
            Ok(MiddlewareAction::Continue)
        })
    }
}

/// Sets `User-Agent` from either `USER_AGENT` or round-robin rotation over `USER_AGENTS`.
#[derive(Debug, Default)]
pub struct UserAgentMiddleware {
    cursor: AtomicUsize,
}

impl DownloaderMiddleware for UserAgentMiddleware {
    fn priority(&self) -> i32 {
        200
    }

    fn process_request<'a>(
        &'a self,
        request: &'a mut Request,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            if !request.headers.contains("user-agent") {
                let ua = if ctx.settings.user_agents.is_empty() {
                    ctx.settings.user_agent.clone()
                } else {
                    let idx = self.cursor.fetch_add(1, Ordering::Relaxed) % ctx.settings.user_agents.len();
                    ctx.settings.user_agents[idx].clone()
                };
                request.headers.insert("user-agent", ua);
            }
            Ok(MiddlewareAction::Continue)
        })
    }
}

/// RFC 9309 `robots.txt` compliance middleware (enabled by default).
#[derive(Debug)]
pub struct RobotsTxtMiddleware {
    downloader: Arc<HttpDownloader>,
}

impl RobotsTxtMiddleware {
    /// Creates a `robots.txt` middleware backed by `downloader`.
    pub fn new(downloader: Arc<HttpDownloader>) -> Self {
        Self { downloader }
    }

    async fn fetch_or_get(&self, request: &Request, ctx: &CrawlContext) -> RobotsTxt {
        let origin = format!(
            "{}://{}{}",
            request.url.scheme(),
            request.url.host_str().unwrap_or(""),
            request.url.port().map(|p| format!(":{p}")).unwrap_or_default()
        );
        if let Some(cached) = ctx.robots.read().await.get(&origin) {
            return cached.clone();
        }
        let robots_url = format!("{origin}/robots.txt");
        let (parsed, should_cache) = match Request::get(&robots_url) {
            Ok(mut r) => {
                r.proxy = request.proxy.clone();
                r.headers.insert("user-agent", ctx.settings.user_agent.clone());
                match self
                    .downloader
                    .fetch_bounded(&r, rustscrapy_core::robots::MAX_ROBOTS_BYTES)
                    .await
                {
                    Ok(resp) if resp.is_success() => (RobotsTxt::parse(resp.text()), true),
                    // Treat 429 Too Many Requests as transient (like 5xx) so temporary rate limits do not cache allow_all().
                    Ok(resp) if (400..500).contains(&resp.status) && resp.status != 429 => {
                        (RobotsTxt::allow_all(), true)
                    }
                    _ => (RobotsTxt::allow_all(), false),
                }
            }
            Err(_) => (RobotsTxt::allow_all(), false),
        };
        if should_cache {
            ctx.robots.write().await.insert(origin, parsed.clone());
        }
        parsed
    }
}

impl DownloaderMiddleware for RobotsTxtMiddleware {
    fn priority(&self) -> i32 {
        300
    }

    fn process_request<'a>(
        &'a self,
        request: &'a mut Request,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            if !ctx.settings.robotstxt_obey {
                return Ok(MiddlewareAction::Continue);
            }
            if request.url.path() == "/robots.txt" {
                return Ok(MiddlewareAction::Continue);
            }
            let robots = self.fetch_or_get(request, ctx).await;
            let ua = request.headers.get("user-agent").unwrap_or(&ctx.settings.user_agent);
            if !robots.is_allowed_url(ua, &request.url) {
                let mut stats = ctx.stats.lock().await;
                stats.snapshot.requests_dropped_robots = stats.snapshot.requests_dropped_robots.saturating_add(1);
                return Ok(MiddlewareAction::Drop(format!("disallowed by robots.txt for {ua}")));
            }
            if let Some(delay) = robots.crawl_delay(ua) {
                request.meta.insert(
                    "robots_crawl_delay_ms".to_string(),
                    serde_json::Value::from(u64::try_from(delay.as_millis()).unwrap_or(u64::MAX)),
                );
            }
            Ok(MiddlewareAction::Continue)
        })
    }
}

/// Drops requests outside `allowed_domains`.
#[derive(Debug)]
pub struct OffsiteMiddleware {
    allowed_domains: Vec<String>,
}

impl OffsiteMiddleware {
    /// Creates an offsite filter for `allowed_domains`.
    pub fn new(allowed_domains: Vec<String>) -> Self {
        Self { allowed_domains }
    }
}

impl DownloaderMiddleware for OffsiteMiddleware {
    fn priority(&self) -> i32 {
        285
    }

    fn process_request<'a>(
        &'a self,
        request: &'a mut Request,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            let effective = if !self.allowed_domains.is_empty() {
                &self.allowed_domains
            } else {
                &ctx.settings.allowed_domains
            };
            if !is_domain_allowed(&request.url, effective) {
                let mut stats = ctx.stats.lock().await;
                stats.snapshot.requests_dropped_policy = stats.snapshot.requests_dropped_policy.saturating_add(1);
                return Ok(MiddlewareAction::Drop("offsite domain".to_string()));
            }
            Ok(MiddlewareAction::Continue)
        })
    }
}

/// Rotates outbound proxies round-robin across `settings.proxies`.
#[derive(Debug, Default)]
pub struct HttpProxyMiddleware {
    cursor: AtomicUsize,
}

impl DownloaderMiddleware for HttpProxyMiddleware {
    fn priority(&self) -> i32 {
        400
    }

    fn process_request<'a>(
        &'a self,
        request: &'a mut Request,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            if request.proxy.is_none() && !ctx.settings.proxies.is_empty() {
                let idx = self.cursor.fetch_add(1, Ordering::Relaxed) % ctx.settings.proxies.len();
                request.proxy = Some(ctx.settings.proxies[idx].clone());
            }
            Ok(MiddlewareAction::Continue)
        })
    }
}

/// Named RFC 6265 cookie jar middleware (shared with CDP sessions when enabled).
#[derive(Debug, Default)]
pub struct CookiesMiddleware;

impl DownloaderMiddleware for CookiesMiddleware {
    fn priority(&self) -> i32 {
        450
    }

    fn process_request<'a>(
        &'a self,
        request: &'a mut Request,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            if !ctx.settings.cookies_enabled {
                return Ok(MiddlewareAction::Continue);
            }
            let now = CookieJar::now_unix();
            let jars = ctx.cookies.lock().await;
            if let Some(jar) = jars.get(&request.cookie_jar)
                && let Some(header_val) = jar.cookie_header_for(&request.url, now)
            {
                request.headers.insert("cookie", header_val);
            }
            Ok(MiddlewareAction::Continue)
        })
    }

    fn process_response<'a>(
        &'a self,
        request: &'a Request,
        response: &'a mut Response,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            if !ctx.settings.cookies_enabled {
                return Ok(MiddlewareAction::Continue);
            }
            let now = CookieJar::now_unix();
            let mut jars = ctx.cookies.lock().await;
            let jar = jars.entry(request.cookie_jar.clone()).or_insert_with(CookieJar::new);
            jar.store_from_headers(&response.url, &response.headers, now);
            Ok(MiddlewareAction::Continue)
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct CachedMeta {
    url: String,
    status: u16,
    headers: Headers,
    stored_unix: i64,
    max_age_secs: Option<u64>,
    etag: Option<String>,
}

/// Disk-backed HTTP cache middleware supporting Scrapy `Dummy` and `Rfc7234` policies.
#[derive(Debug)]
pub struct HttpCacheMiddleware {
    dir: PathBuf,
    expiration_secs: u64,
    ignore_codes: Vec<u16>,
    policy: HttpCachePolicy,
}

impl HttpCacheMiddleware {
    /// Creates an HTTP cache middleware persisting entries under `dir`.
    pub fn new(dir: PathBuf, expiration_secs: u64, ignore_codes: Vec<u16>, policy: HttpCachePolicy) -> Self {
        Self {
            dir,
            expiration_secs,
            ignore_codes,
            policy,
        }
    }

    fn entry_paths(&self, request: &Request) -> (PathBuf, PathBuf) {
        let mut h = Sha256::new();
        h.update(request.fingerprint(false).as_bytes());
        let key = hex::encode(h.finalize());
        let sub = &key[..2];
        let bucket = self.dir.join(sub);
        (
            bucket.join(format!("{key}.meta.json")),
            bucket.join(format!("{key}.body")),
        )
    }

    fn is_fresh(&self, meta: &CachedMeta, now_unix: i64) -> bool {
        let age = now_unix.saturating_sub(meta.stored_unix).max(0) as u64;
        match self.policy {
            HttpCachePolicy::Dummy => self.expiration_secs == 0 || age <= self.expiration_secs,
            HttpCachePolicy::Rfc7234 => {
                if let Some(ma) = meta.max_age_secs {
                    age <= ma
                } else {
                    self.expiration_secs == 0 || age <= self.expiration_secs
                }
            }
        }
    }
}

fn parse_cache_control(headers: &Headers) -> (bool, Option<u64>) {
    let Some(cc) = headers.get("cache-control") else {
        return (false, None);
    };
    let mut no_store = false;
    let mut max_age = None;
    for part in cc.split(',') {
        let p = part.trim().to_ascii_lowercase();
        if p == "no-store" || p == "no-cache" {
            no_store = true;
        } else if let Some(val) = p.strip_prefix("max-age=")
            && let Ok(secs) = val.trim().parse::<u64>()
        {
            max_age = Some(secs);
        }
    }
    (no_store, max_age)
}

impl DownloaderMiddleware for HttpCacheMiddleware {
    fn priority(&self) -> i32 {
        500
    }

    fn process_request<'a>(
        &'a self,
        request: &'a mut Request,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            let (meta_path, body_path) = self.entry_paths(request);
            if !meta_path.exists() || !body_path.exists() {
                ctx.stats.lock().await.snapshot.cache_misses += 1;
                return Ok(MiddlewareAction::Continue);
            }
            let Ok(meta_bytes) = std::fs::read(&meta_path) else {
                return Ok(MiddlewareAction::Continue);
            };
            let Ok(meta) = serde_json::from_slice::<CachedMeta>(&meta_bytes) else {
                return Ok(MiddlewareAction::Continue);
            };
            let now = Timestamp::now().as_second();
            if self.is_fresh(&meta, now)
                && let Ok(body) = std::fs::read(&body_path)
                && let Ok(url) = url::Url::parse(&meta.url)
            {
                let mut resp = Response::new(url, meta.status, meta.headers, body, request.clone());
                resp.flags.push("cached".to_string());
                ctx.stats.lock().await.snapshot.cache_hits += 1;
                return Ok(MiddlewareAction::ReturnResponse(Box::new(resp)));
            }
            if self.policy == HttpCachePolicy::Rfc7234
                && let Some(etag) = meta.etag
            {
                request.headers.insert_if_absent("if-none-match", etag);
            }
            ctx.stats.lock().await.snapshot.cache_misses += 1;
            Ok(MiddlewareAction::Continue)
        })
    }

    fn process_response<'a>(
        &'a self,
        request: &'a Request,
        response: &'a mut Response,
        _ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            if response.flags.iter().any(|f| f == "cached") {
                return Ok(MiddlewareAction::Continue);
            }
            let (meta_path, body_path) = self.entry_paths(request);
            // Revalidate 304 Not Modified from disk cache.
            if response.status == 304
                && meta_path.exists()
                && body_path.exists()
                && let Ok(meta_bytes) = std::fs::read(&meta_path)
                && let Ok(meta) = serde_json::from_slice::<CachedMeta>(&meta_bytes)
                && let Ok(body) = std::fs::read(&body_path)
                && let Ok(url) = url::Url::parse(&meta.url)
            {
                let mut cached_resp = Response::new(url, meta.status, meta.headers, body, request.clone());
                cached_resp.flags.push("cached".to_string());
                return Ok(MiddlewareAction::ReturnResponse(Box::new(cached_resp)));
            }
            if self.ignore_codes.contains(&response.status) {
                return Ok(MiddlewareAction::Continue);
            }
            let (no_store, max_age_secs) = parse_cache_control(&response.headers);
            if self.policy == HttpCachePolicy::Rfc7234 && no_store {
                return Ok(MiddlewareAction::Continue);
            }
            if let Some(parent) = meta_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let meta = CachedMeta {
                url: response.url.to_string(),
                status: response.status,
                headers: response.headers.clone(),
                stored_unix: Timestamp::now().as_second(),
                max_age_secs,
                etag: response.headers.get("etag").map(str::to_string),
            };
            if let Ok(encoded) = serde_json::to_vec(&meta) {
                let _ = std::fs::write(&meta_path, encoded);
                let _ = std::fs::write(&body_path, response.body.as_ref());
            }
            Ok(MiddlewareAction::Continue)
        })
    }
}

/// Incremental crawl middleware (`scrapy-deltafetch` / `CrawlOnce` parity).
/// Skips URLs already recorded in `settings.deltafetch_path` from prior runs.
#[derive(Debug, Default)]
pub struct DeltaFetchMiddleware;

impl DownloaderMiddleware for DeltaFetchMiddleware {
    fn priority(&self) -> i32 {
        250
    }

    fn process_request<'a>(
        &'a self,
        request: &'a mut Request,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            if ctx.settings.deltafetch_path.is_none() || request.dont_filter {
                return Ok(MiddlewareAction::Continue);
            }
            let fp = request.fingerprint(ctx.settings.keep_fragments);
            if ctx.deltafetch_seen.lock().await.contains(&fp) {
                ctx.stats.lock().await.snapshot.requests_dropped_deltafetch += 1;
                return Ok(MiddlewareAction::Drop(
                    "already crawled in previous DeltaFetch run".to_string(),
                ));
            }
            Ok(MiddlewareAction::Continue)
        })
    }

    fn process_response<'a>(
        &'a self,
        request: &'a Request,
        response: &'a mut Response,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            if ctx.settings.deltafetch_path.is_some() && response.is_success() {
                let fp = request.fingerprint(ctx.settings.keep_fragments);
                ctx.deltafetch_seen.lock().await.insert(fp);
            }
            Ok(MiddlewareAction::Continue)
        })
    }
}

/// Enforces global byte and per-domain page budgets (`spider-rs` / `Colly` `LimitRule` parity).
#[derive(Debug, Default)]
pub struct BudgetMiddleware;

impl DownloaderMiddleware for BudgetMiddleware {
    fn priority(&self) -> i32 {
        275
    }

    fn process_request<'a>(
        &'a self,
        request: &'a mut Request,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            let domain = domain_of(&request.url).unwrap_or_default();
            if let Some(reason) = ctx.budget.lock().await.exhausted_reason(&domain) {
                ctx.stats.lock().await.snapshot.requests_dropped_budget += 1;
                return Ok(MiddlewareAction::Drop(reason));
            }
            Ok(MiddlewareAction::Continue)
        })
    }

    fn process_response<'a>(
        &'a self,
        _request: &'a Request,
        response: &'a mut Response,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            let domain = domain_of(&response.url).unwrap_or_default();
            ctx.budget.lock().await.record(&domain, response.body.len());
            Ok(MiddlewareAction::Continue)
        })
    }
}

/// Ethical blocker/WAF/CAPTCHA detector with per-domain circuit breaking and quarantine reporting.
/// Never solves CAPTCHAs, bypasses Turnstile/reCAPTCHA/WAF challenges, or spoofs fingerprints.
#[derive(Debug, Default)]
pub struct ChallengeGuardMiddleware;

impl DownloaderMiddleware for ChallengeGuardMiddleware {
    fn priority(&self) -> i32 {
        600
    }

    fn process_request<'a>(
        &'a self,
        request: &'a mut Request,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            let domain = domain_of(&request.url).unwrap_or_default();
            if let Some(reason) = ctx.breaker.lock().await.open_reason(&domain).map(str::to_string) {
                ctx.stats.lock().await.snapshot.requests_dropped_policy += 1;
                return Ok(MiddlewareAction::Drop(format!(
                    "domain circuit breaker open for '{domain}': {reason}"
                )));
            }
            Ok(MiddlewareAction::Continue)
        })
    }

    fn process_response<'a>(
        &'a self,
        request: &'a Request,
        response: &'a mut Response,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            let domain = domain_of(&response.url).unwrap_or_default();
            let Some(det) = detect_challenge(response) else {
                if response.is_success() {
                    ctx.breaker.lock().await.record_success(&domain);
                }
                return Ok(MiddlewareAction::Continue);
            };
            {
                let mut st = ctx.stats.lock().await;
                st.snapshot.challenges_detected += 1;
                *st.snapshot
                    .challenge_vendor_counts
                    .entry(det.vendor.as_str().to_string())
                    .or_insert(0) += 1;
            }
            ctx.emit(Signal::ChallengeDetected {
                url: request.url.to_string(),
                kind: format!("{}:{}", det.vendor.as_str(), det.kind),
                reason: det.reason.clone(),
            });
            ctx.log_event(
                "WARN",
                format!(
                    "Blocker detected on {}: vendor={} category={:?} action={:?} ({})",
                    request.url,
                    det.vendor.as_str(),
                    det.category,
                    det.recommended_action,
                    det.reason
                ),
            )
            .await;

            let tripped = if ctx.settings.challenge_policy == ChallengePolicy::CircuitBreakDomain {
                ctx.breaker
                    .lock()
                    .await
                    .record_block(&domain, format!("{}: {}", det.vendor.as_str(), det.reason))
            } else {
                false
            };

            let should_quarantine = ctx.settings.challenge_quarantine_path.is_some()
                || matches!(
                    ctx.settings.challenge_policy,
                    ChallengePolicy::QuarantineAndSkip | ChallengePolicy::CircuitBreakDomain
                );
            if should_quarantine {
                let rec = rustscrapy_core::BlockedUrlRecord {
                    timestamp_unix_ms: Timestamp::now().as_millisecond(),
                    url: request.url.to_string(),
                    domain: domain.clone(),
                    status: response.status,
                    vendor: det.vendor,
                    category: det.category,
                    confidence: det.confidence,
                    reason: det.reason.clone(),
                    ray_id: det.ray_id.clone(),
                    retry_after_secs: det.retry_after_secs,
                    evidence: det.evidence.clone(),
                    recommended_action: det.recommended_action,
                    circuit_broken: tripped,
                };
                ctx.blocked_records.lock().await.push(rec);
                ctx.stats.lock().await.snapshot.quarantined_urls += 1;
            }

            match ctx.settings.challenge_policy {
                ChallengePolicy::SkipAndLog => {
                    // Let RetryMiddleware still honor plain HTTP 429 Retry-After backoff if enabled.
                    if response.status == 429 && ctx.settings.retry_enabled {
                        Ok(MiddlewareAction::Continue)
                    } else {
                        Ok(MiddlewareAction::Drop(format!(
                            "blocker detected ({}): {}",
                            det.vendor.as_str(),
                            det.reason
                        )))
                    }
                }
                ChallengePolicy::QuarantineAndSkip => Ok(MiddlewareAction::Drop(format!(
                    "quarantined ({}): {}",
                    det.vendor.as_str(),
                    det.reason
                ))),
                ChallengePolicy::CircuitBreakDomain => {
                    if tripped {
                        ctx.log_event(
                            "WARN",
                            format!("Circuit breaker opened for domain '{domain}' ({})", det.vendor.as_str()),
                        )
                        .await;
                    }
                    Ok(MiddlewareAction::Drop(format!(
                        "quarantined ({}, circuit_tripped={tripped}): {}",
                        det.vendor.as_str(),
                        det.reason
                    )))
                }
                ChallengePolicy::Pause => {
                    ctx.control.set_paused(true);
                    Ok(MiddlewareAction::Drop(format!(
                        "crawl paused on blocker ({}): {}",
                        det.vendor.as_str(),
                        det.reason
                    )))
                }
                ChallengePolicy::Abort => {
                    let msg = format!("{} ({})", det.reason, det.vendor.as_str());
                    ctx.control.abort_with(msg.clone()).await;
                    Err(EngineError::ChallengeAborted {
                        url: request.url.to_string(),
                        reason: msg,
                    })
                }
            }
        })
    }
}

/// Feeds observed response latency back into `AutoThrottleState`.
#[derive(Debug, Default)]
pub struct AutoThrottleMiddleware;

impl DownloaderMiddleware for AutoThrottleMiddleware {
    fn priority(&self) -> i32 {
        700
    }

    fn process_response<'a>(
        &'a self,
        _request: &'a Request,
        response: &'a mut Response,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            if !ctx.settings.autothrottle_enabled || response.flags.iter().any(|f| f == "cached") {
                return Ok(MiddlewareAction::Continue);
            }
            if let Some(domain) = domain_of(&response.url) {
                let lat = Duration::from_millis(response.latency_ms);
                ctx.throttle.lock().await.record_response(&domain, response.status, lat);
            }
            Ok(MiddlewareAction::Continue)
        })
    }
}

/// Exponential backoff retry middleware honoring `Retry-After` headers.
#[derive(Debug)]
pub struct RetryMiddleware {
    policy: RetryPolicy,
}

impl RetryMiddleware {
    /// Creates a retry middleware from `policy`.
    pub fn new(policy: RetryPolicy) -> Self {
        Self { policy }
    }
}

impl DownloaderMiddleware for RetryMiddleware {
    fn priority(&self) -> i32 {
        800
    }

    fn process_response<'a>(
        &'a self,
        request: &'a Request,
        response: &'a mut Response,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            let current = request.retry_times();
            if !self.policy.should_retry_status(response.status, current) {
                return Ok(MiddlewareAction::Continue);
            }
            let retry_after = RetryPolicy::parse_retry_after(response.headers.get("retry-after"));
            let delay = self.policy.backoff_delay(current, retry_after, current as u64 + 17);
            let mut next = request.clone();
            next.set_retry_times(current + 1);
            next.dont_filter = true;
            next.priority = next.priority.saturating_sub(1);
            ctx.stats.lock().await.snapshot.retries += 1;
            ctx.log_event(
                "WARN",
                format!(
                    "Retrying {} (HTTP {}, attempt {}/{}) in {:?}",
                    request.url,
                    response.status,
                    current + 1,
                    self.policy.max_retries,
                    delay
                ),
            )
            .await;
            Ok(MiddlewareAction::Reschedule(Box::new(next), delay))
        })
    }

    fn process_exception<'a>(
        &'a self,
        request: &'a Request,
        err: &'a EngineError,
        ctx: &'a CrawlContext,
    ) -> BoxFuture<'a, Result<MiddlewareAction>> {
        Box::pin(async move {
            // Never retry security policy blocks or challenge aborts.
            if matches!(
                err,
                EngineError::Core(rustscrapy_core::RustScrapyError::SecurityBlocked { .. })
                    | EngineError::ChallengeAborted { .. }
            ) {
                return Ok(MiddlewareAction::Continue);
            }
            let current = request.retry_times();
            if !self.policy.should_retry_error(current) {
                return Ok(MiddlewareAction::Continue);
            }
            let delay = self.policy.backoff_delay(current, None, current as u64 + 31);
            let mut next = request.clone();
            next.set_retry_times(current + 1);
            next.dont_filter = true;
            ctx.stats.lock().await.snapshot.retries += 1;
            ctx.log_event(
                "WARN",
                format!(
                    "Retrying {} after error '{}' (attempt {}/{}) in {:?}",
                    request.url,
                    err,
                    current + 1,
                    self.policy.max_retries,
                    delay
                ),
            )
            .await;
            Ok(MiddlewareAction::Reschedule(Box::new(next), delay))
        })
    }
}

// ---------------------------------------------------------------------------
// Built-in Spider Middlewares
// ---------------------------------------------------------------------------

/// Filters out non-2xx responses unless listed in `HTTPERROR_ALLOWED_CODES`.
#[derive(Debug, Default)]
pub struct HttpErrorMiddleware;

impl SpiderMiddleware for HttpErrorMiddleware {
    fn priority(&self) -> i32 {
        100
    }

    fn process_spider_input(&self, response: &Response, ctx: &CrawlContext) -> bool {
        if response.is_success() {
            return true;
        }
        ctx.settings.httperror_allowed_codes.contains(&response.status)
    }
}

/// Tracks crawl depth, enforces `DEPTH_LIMIT`, and adjusts priority by `DEPTH_PRIORITY`.
#[derive(Debug, Default)]
pub struct DepthMiddleware;

impl SpiderMiddleware for DepthMiddleware {
    fn priority(&self) -> i32 {
        200
    }

    fn process_spider_output(
        &self,
        response: &Response,
        output: Vec<SpiderOutput>,
        ctx: &CrawlContext,
    ) -> Vec<SpiderOutput> {
        let parent_depth = response.request.depth();
        output
            .into_iter()
            .filter_map(|item| match item {
                SpiderOutput::Request(mut req) => {
                    let next_depth = parent_depth.saturating_add(1);
                    if ctx.settings.depth_limit > 0 && next_depth > ctx.settings.depth_limit {
                        return None;
                    }
                    req.set_depth(next_depth);
                    if ctx.settings.depth_priority != 0 {
                        req.priority = req.priority.saturating_sub(ctx.settings.depth_priority);
                    }
                    Some(SpiderOutput::Request(req))
                }
                other => Some(other),
            })
            .collect()
    }
}

/// Adds `Referer` header pointing at the source page on followed requests.
#[derive(Debug, Default)]
pub struct RefererMiddleware;

impl SpiderMiddleware for RefererMiddleware {
    fn priority(&self) -> i32 {
        300
    }

    fn process_spider_output(
        &self,
        response: &Response,
        output: Vec<SpiderOutput>,
        ctx: &CrawlContext,
    ) -> Vec<SpiderOutput> {
        if !ctx.settings.referer_enabled {
            return output;
        }
        let referer = response.url.to_string();
        output
            .into_iter()
            .map(|item| match item {
                SpiderOutput::Request(mut req) => {
                    // Do not leak HTTPS referrer onto plain HTTP downgrades.
                    if !(response.url.scheme() == "https" && req.url.scheme() == "http") {
                        req.headers.insert_if_absent("referer", referer.clone());
                    }
                    SpiderOutput::Request(req)
                }
                other => other,
            })
            .collect()
    }
}

/// Drops spider-emitted requests exceeding `URLLENGTH_LIMIT`.
#[derive(Debug, Default)]
pub struct UrlLengthMiddleware;

impl SpiderMiddleware for UrlLengthMiddleware {
    fn priority(&self) -> i32 {
        400
    }

    fn process_spider_output(
        &self,
        _response: &Response,
        output: Vec<SpiderOutput>,
        ctx: &CrawlContext,
    ) -> Vec<SpiderOutput> {
        let limit = ctx.settings.url_length_limit;
        output
            .into_iter()
            .filter(|entry| match entry {
                SpiderOutput::Request(req) => req.url.as_str().len() <= limit,
                SpiderOutput::Item(_) => true,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustscrapy_core::{SecurityPolicy, Settings};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn robots_txt_429_is_not_cached_permanently() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let srv = tokio::spawn(async move {
            for idx in 0..2 {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let resp = if idx == 0 {
                    "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 32\r\nConnection: close\r\n\r\nUser-agent: *\nDisallow: /secret\n"
                };
                sock.write_all(resp.as_bytes()).await.expect("write");
            }
        });

        let security = SecurityPolicy {
            allow_private_ips: true,
            allow_http: true,
            ..SecurityPolicy::default()
        };
        let downloader = Arc::new(HttpDownloader::new(security, Duration::from_secs(5), false).expect("downloader"));
        let mw = RobotsTxtMiddleware::new(downloader);
        let settings = Settings {
            robotstxt_obey: true,
            ..Settings::default()
        };
        let ctx = CrawlContext::new(settings);

        let url = format!("http://{addr}/secret");
        let mut req1 = Request::get(&url).expect("req1");
        let act1 = mw.process_request(&mut req1, &ctx).await.expect("act1");
        assert!(matches!(act1, MiddlewareAction::Continue));

        let mut req2 = Request::get(&url).expect("req2");
        let act2 = mw.process_request(&mut req2, &ctx).await.expect("act2");
        assert!(
            matches!(act2, MiddlewareAction::Drop(_)),
            "expected second request to refetch robots.txt after 429 and drop /secret, got {act2:?}"
        );

        srv.await.expect("server task");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }
}
