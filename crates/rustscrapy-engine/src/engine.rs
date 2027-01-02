//! Async Scrapy-architecture crawling engine and spider contract verifier.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustscrapy_core::url_util::domain_of;
use rustscrapy_core::{Item, Request, Response, Settings, Signal, SpiderContract, StatsSnapshot};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;

use crate::browser::BrowserRenderer;
use crate::context::{CrawlContext, CrawlControl};
use crate::downloader::HttpDownloader;
use crate::error::{EngineError, Result};
use crate::middleware::{
    AutoThrottleMiddleware, BudgetMiddleware, ChallengeGuardMiddleware, CookiesMiddleware, DefaultHeadersMiddleware,
    DeltaFetchMiddleware, DepthMiddleware, DownloaderMiddleware, HttpCacheMiddleware, HttpErrorMiddleware,
    HttpProxyMiddleware, MiddlewareAction, OffsiteMiddleware, RefererMiddleware, RetryMiddleware, RobotsTxtMiddleware,
    SpiderMiddleware, UrlLengthMiddleware, UserAgentMiddleware,
};
use crate::pipeline::{
    DropDuplicatesPipeline, FeedExportPipeline, ItemPipeline, JsonSchemaPipeline, RequiredFieldsPipeline,
    TrimWhitespacePipeline, WebhookPipeline,
};
use crate::scheduler::Scheduler;
use crate::spider::{Spider, SpiderOutput};

/// Summary returned when [`Crawler::run`] finishes.
#[derive(Debug, Clone)]
pub struct CrawlReport {
    pub spider_name: String,
    pub close_reason: String,
    pub stats: StatsSnapshot,
    pub items: Vec<Item>,
    pub blocked: Vec<rustscrapy_core::BlockedUrlRecord>,
}

/// Outcome of checking one Scrapy Spider Contract (`@url`, `@returns`, `@scrapes`).
#[derive(Debug, Clone)]
pub struct ContractResult {
    pub url: String,
    pub passed: bool,
    pub items_count: usize,
    pub requests_count: usize,
    pub failures: Vec<String>,
}

/// Async crawling engine combining Scheduler, Downloader, Middlewares, Pipelines, and Signals.
pub struct Crawler {
    context: CrawlContext,
    downloader: Arc<HttpDownloader>,
    browser: Option<Arc<dyn BrowserRenderer>>,
    downloader_mws: Vec<Arc<dyn DownloaderMiddleware>>,
    spider_mws: Vec<Arc<dyn SpiderMiddleware>>,
    pipelines: Vec<Arc<dyn ItemPipeline>>,
    collect_items_in_memory: bool,
}

impl std::fmt::Debug for Crawler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Crawler")
            .field("downloader_mws", &self.downloader_mws.len())
            .field("spider_mws", &self.spider_mws.len())
            .field("pipelines", &self.pipelines.len())
            .finish()
    }
}

impl Crawler {
    /// Builds a crawler configured with the full standard Scrapy/GoScrapy middleware and pipeline stacks.
    pub fn new(settings: Settings) -> Result<Self> {
        let context = CrawlContext::new(settings.clone());
        let downloader = Arc::new(
            HttpDownloader::new(
                settings.security_policy(),
                Duration::from_secs(settings.download_timeout_secs),
                settings.redirect_enabled,
            )?
            .with_allowed_domains(settings.allowed_domains.clone()),
        );

        #[cfg(feature = "browser")]
        let browser: Option<Arc<dyn BrowserRenderer>> = settings
            .cdp_endpoint
            .as_ref()
            .filter(|s| !s.trim().is_empty())
            .map(|ep| Arc::new(crate::browser::CdpRenderer::new(ep.clone())) as Arc<dyn BrowserRenderer>);
        #[cfg(not(feature = "browser"))]
        let browser: Option<Arc<dyn BrowserRenderer>> = None;

        let mut downloader_mws: Vec<Arc<dyn DownloaderMiddleware>> = vec![
            Arc::new(DefaultHeadersMiddleware),
            Arc::new(UserAgentMiddleware::default()),
            Arc::new(DeltaFetchMiddleware),
            Arc::new(BudgetMiddleware),
            Arc::new(RobotsTxtMiddleware::new(Arc::clone(&downloader))),
            Arc::new(OffsiteMiddleware::new(settings.allowed_domains.clone())),
            Arc::new(HttpProxyMiddleware::default()),
            Arc::new(CookiesMiddleware),
            Arc::new(ChallengeGuardMiddleware),
            Arc::new(AutoThrottleMiddleware),
            Arc::new(RetryMiddleware::new(settings.retry_policy())),
        ];
        if settings.httpcache_enabled {
            let cache_dir = settings
                .httpcache_dir
                .clone()
                .unwrap_or_else(|| std::path::PathBuf::from("httpcache"));
            downloader_mws.push(Arc::new(HttpCacheMiddleware::new(
                cache_dir,
                settings.httpcache_expiration_secs,
                settings.httpcache_ignore_http_codes.clone(),
                settings.httpcache_policy,
            )));
        }
        downloader_mws.sort_by_key(|m| m.priority());

        let mut spider_mws: Vec<Arc<dyn SpiderMiddleware>> = vec![
            Arc::new(HttpErrorMiddleware),
            Arc::new(DepthMiddleware),
            Arc::new(RefererMiddleware),
            Arc::new(UrlLengthMiddleware),
        ];
        spider_mws.sort_by_key(|m| m.priority());

        let mut pipelines: Vec<Arc<dyn ItemPipeline>> = Vec::new();
        if settings.trim_whitespace {
            pipelines.push(Arc::new(TrimWhitespacePipeline));
        }
        if !settings.required_fields.is_empty() {
            pipelines.push(Arc::new(RequiredFieldsPipeline::new(settings.required_fields.clone())));
        }
        if let Some(ref schema_path) = settings.item_schema_path {
            pipelines.push(Arc::new(JsonSchemaPipeline::from_file(schema_path)?));
        }
        if !settings.drop_duplicate_item_fields.is_empty() {
            pipelines.push(Arc::new(DropDuplicatesPipeline::new(
                settings.drop_duplicate_item_fields.clone(),
            )));
        }
        for feed in &settings.feeds {
            pipelines.push(Arc::new(FeedExportPipeline::new(
                std::path::PathBuf::from(&feed.path),
                feed.format,
                feed.overwrite,
            )));
        }
        if let Some(ref webhook) = settings.webhook_url
            && !webhook.trim().is_empty()
        {
            pipelines.push(Arc::new(WebhookPipeline::new(
                webhook.clone(),
                settings.webhook_batch_size,
                Arc::clone(&downloader),
            )));
        }
        pipelines.sort_by_key(|p| p.priority());

        Ok(Self {
            context,
            downloader,
            browser,
            downloader_mws,
            spider_mws,
            pipelines,
            collect_items_in_memory: true,
        })
    }

    /// Registers an additional custom downloader middleware (re-sorted by priority).
    pub fn add_downloader_middleware(mut self, mw: Arc<dyn DownloaderMiddleware>) -> Self {
        self.downloader_mws.push(mw);
        self.downloader_mws.sort_by_key(|m| m.priority());
        self
    }

    /// Registers an additional custom spider middleware (re-sorted by priority).
    pub fn add_spider_middleware(mut self, mw: Arc<dyn SpiderMiddleware>) -> Self {
        self.spider_mws.push(mw);
        self.spider_mws.sort_by_key(|m| m.priority());
        self
    }

    /// Registers an additional custom item pipeline (re-sorted by priority).
    pub fn add_pipeline(mut self, pipeline: Arc<dyn ItemPipeline>) -> Self {
        self.pipelines.push(pipeline);
        self.pipelines.sort_by_key(|p| p.priority());
        self
    }

    /// Registers a custom browser renderer backend (useful for tests or non-CDP engines).
    pub fn with_browser_renderer(mut self, renderer: Arc<dyn BrowserRenderer>) -> Self {
        self.browser = Some(renderer);
        self
    }

    /// Controls whether finalized items are retained in `CrawlReport::items` (set `false` for huge crawls).
    pub fn collect_in_memory(mut self, collect: bool) -> Self {
        self.collect_items_in_memory = collect;
        self
    }

    /// Returns a handle to control pause/resume/cancel externally (e.g. from TUI or Ctrl-C).
    pub fn control(&self) -> CrawlControl {
        self.context.control.clone()
    }

    /// Subscribes to live telemetry snapshots (for `rustscrapy-tui`).
    pub fn subscribe_telemetry(&self) -> tokio::sync::watch::Receiver<StatsSnapshot> {
        self.context.subscribe_telemetry()
    }

    /// Subscribes to lifecycle signals.
    pub fn subscribe_signals(&self) -> tokio::sync::broadcast::Receiver<Signal> {
        self.context.subscribe_signals()
    }

    /// Fetches a single URL through the HTTP downloader without running a spider.
    pub async fn fetch_once(&self, mut req: Request) -> Result<Response> {
        for mw in &self.downloader_mws {
            match mw.process_request(&mut req, &self.context).await? {
                MiddlewareAction::Continue => {}
                MiddlewareAction::ReturnResponse(resp) => return Ok(*resp),
                MiddlewareAction::Drop(reason) => {
                    return Err(EngineError::Http {
                        url: req.url.to_string(),
                        reason: format!("dropped by middleware: {reason}"),
                    });
                }
                MiddlewareAction::Reschedule(_, _) => {}
            }
        }
        let mut resp = self.execute_download(&req).await?;
        for mw in self.downloader_mws.iter().rev() {
            if let MiddlewareAction::ReturnResponse(r) = mw.process_response(&req, &mut resp, &self.context).await? {
                return Ok(*r);
            }
        }
        Ok(resp)
    }

    /// Runs `spider` to completion (or close-spider / pause-cancel checkpoint).
    pub async fn run(&self, spider: Arc<dyn Spider>) -> Result<CrawlReport> {
        let settings = &self.context.settings;
        let ctx = &self.context;
        ctx.emit(Signal::EngineStarted);
        ctx.emit(Signal::SpiderOpened {
            spider: spider.name().to_string(),
        });
        ctx.log_event("INFO", format!("Spider '{}' opened", spider.name()))
            .await;

        for pipe in &self.pipelines {
            pipe.open(ctx).await?;
        }

        // Enforce spider-level allowed_domains if set.
        let spider_domains = spider.allowed_domains().to_vec();
        let effective_mws: Vec<Arc<dyn DownloaderMiddleware>> = if !spider_domains.is_empty() {
            let mut list = self.downloader_mws.clone();
            list.push(Arc::new(OffsiteMiddleware::new(spider_domains)));
            list.sort_by_key(|m| m.priority());
            list
        } else {
            self.downloader_mws.clone()
        };

        let mut scheduler = Scheduler::from_settings(settings);
        let resumed = if let Some(ref jobdir) = settings.jobdir {
            scheduler.load_checkpoint(jobdir)?
        } else {
            None
        };
        if let Some((prev_items, prev_resps)) = resumed {
            let mut st = ctx.stats.lock().await;
            st.snapshot.items_scraped = prev_items;
            st.snapshot.responses_received = prev_resps;
            drop(st);
            ctx.log_event(
                "INFO",
                format!(
                    "Resumed JOBDIR checkpoint ({} pending, {} prior items)",
                    scheduler.len(),
                    prev_items
                ),
            )
            .await;
        } else {
            for req in spider.start_requests()? {
                if scheduler.enqueue(req) {
                    ctx.stats.lock().await.snapshot.requests_scheduled += 1;
                }
            }
        }

        let global_sem = Arc::new(Semaphore::new(settings.concurrent_requests.max(1)));
        let domain_sems: Arc<Mutex<BTreeMap<String, Arc<Semaphore>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let mut join_set: JoinSet<WorkerOutcome> = JoinSet::new();
        let mut collected_items: Vec<Item> = Vec::new();
        let mut last_rps_tick = Instant::now();
        let mut last_resp_count = 0u64;
        let close_reason: String;

        loop {
            // Check close-spider limits and external cancel signal.
            if ctx.control.is_cancelled() {
                close_reason = ctx
                    .control
                    .abort_reason()
                    .await
                    .unwrap_or_else(|| "cancelled".to_string());
                break;
            }
            if let Some(reason) = self.check_close_limits().await {
                close_reason = reason;
                break;
            }

            // Pause loop (responds to Ctrl-C / cancel).
            if ctx.control.is_paused() {
                ctx.publish_telemetry(scheduler.len(), join_set.len()).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }

            // Spawn as many tasks as concurrency budget and scheduler allow.
            while global_sem.available_permits() > 0 {
                let Some(req) = scheduler.next_request() else {
                    break;
                };
                let permit = Arc::clone(&global_sem).acquire_owned().await.expect("semaphore open");
                let domain_key = domain_of(&req.url).unwrap_or_default();
                let domain_sem =
                    {
                        let mut map = domain_sems.lock().await;
                        Arc::clone(map.entry(domain_key.clone()).or_insert_with(|| {
                            Arc::new(Semaphore::new(settings.concurrent_requests_per_domain.max(1)))
                        }))
                    };
                let ctx_c = ctx.clone();
                let dl_c = Arc::clone(&self.downloader);
                let br_c = self.browser.clone();
                let dmws_c = effective_mws.clone();
                let smws_c = self.spider_mws.clone();
                let spider_c = Arc::clone(&spider);

                join_set.spawn(async move {
                    let _global_permit = permit;
                    let _domain_permit = domain_sem.acquire_owned().await.expect("domain sem open");
                    process_single_request(req, domain_key, ctx_c, dl_c, br_c, dmws_c, smws_c, spider_c).await
                });
            }

            // Update RPS sparkline roughly once per second.
            if last_rps_tick.elapsed() >= Duration::from_secs(1) {
                let mut st = ctx.stats.lock().await;
                let cur = st.snapshot.responses_received;
                let delta = cur.saturating_sub(last_resp_count);
                last_resp_count = cur;
                st.snapshot.rps_history.push(delta);
                if st.snapshot.rps_history.len() > 60 {
                    st.snapshot.rps_history.remove(0);
                }
                drop(st);
                last_rps_tick = Instant::now();
            }

            ctx.stats.lock().await.snapshot.requests_dropped_dupe = scheduler.dropped_dupes();
            ctx.publish_telemetry(scheduler.len(), join_set.len()).await;

            if join_set.is_empty() && scheduler.is_empty() {
                close_reason = "finished".to_string();
                break;
            }

            if let Some(joined) = join_set.join_next().await {
                match joined {
                    Ok(outcome) => {
                        for (req, delay) in outcome.reschedule {
                            if !delay.is_zero() {
                                tokio::time::sleep(delay.min(Duration::from_secs(5))).await;
                            }
                            if scheduler.enqueue(req) {
                                ctx.stats.lock().await.snapshot.requests_scheduled += 1;
                            }
                        }
                        for req in outcome.new_requests {
                            if scheduler.enqueue(req) {
                                ctx.stats.lock().await.snapshot.requests_scheduled += 1;
                            }
                        }
                        for item in outcome.items {
                            match self.run_pipelines(item).await {
                                Ok(Some(processed)) => {
                                    ctx.stats.lock().await.snapshot.items_scraped += 1;
                                    ctx.emit(Signal::ItemScraped {
                                        spider: spider.name().to_string(),
                                    });
                                    if self.collect_items_in_memory {
                                        collected_items.push(processed);
                                    }
                                }
                                Ok(None) => {
                                    ctx.stats.lock().await.snapshot.items_dropped += 1;
                                    ctx.emit(Signal::ItemDropped {
                                        reason: "pipeline dropped item".to_string(),
                                    });
                                }
                                Err(err) => {
                                    ctx.stats.lock().await.snapshot.errors += 1;
                                    ctx.log_event("ERROR", format!("Pipeline error: {err}")).await;
                                }
                            }
                        }
                    }
                    Err(join_err) => {
                        ctx.stats.lock().await.snapshot.errors += 1;
                        ctx.log_event("ERROR", format!("Worker task panicked: {join_err}"))
                            .await;
                    }
                }
            }
        }

        // Wait briefly for in-flight tasks on clean close, then persist JOBDIR on cancel.
        if close_reason != "finished"
            && let Some(ref jobdir) = settings.jobdir
        {
            let st = ctx.stats.lock().await;
            let (items_n, resp_n) = (st.snapshot.items_scraped, st.snapshot.responses_received);
            drop(st);
            scheduler.save_checkpoint(jobdir, items_n, resp_n)?;
            ctx.log_event("INFO", format!("Saved JOBDIR checkpoint to {}", jobdir.display()))
                .await;
        } else if close_reason == "finished"
            && let Some(ref jobdir) = settings.jobdir
        {
            let cp = jobdir.join("checkpoint.json");
            if cp.exists() {
                let _ = std::fs::remove_file(cp);
            }
        }

        join_set.abort_all();
        for pipe in &self.pipelines {
            pipe.close(ctx).await?;
        }
        ctx.persist_cookies().await;
        ctx.persist_quarantine().await;
        ctx.persist_deltafetch().await;
        spider.closed(&close_reason);
        ctx.emit(Signal::SpiderClosed {
            spider: spider.name().to_string(),
            reason: close_reason.clone(),
        });
        ctx.emit(Signal::EngineStopped);
        ctx.publish_telemetry(0, 0).await;

        let stats = ctx.stats.lock().await.finalized_snapshot(ctx.elapsed_ms());
        let blocked = ctx.blocked_records.lock().await.clone();
        Ok(CrawlReport {
            spider_name: spider.name().to_string(),
            close_reason,
            stats,
            items: collected_items,
            blocked,
        })
    }

    async fn run_pipelines(&self, mut item: Item) -> Result<Option<Item>> {
        for pipe in &self.pipelines {
            match pipe.process_item(item, &self.context).await? {
                Some(next) => item = next,
                None => return Ok(None),
            }
        }
        Ok(Some(item))
    }

    async fn check_close_limits(&self) -> Option<String> {
        let s = &self.context.settings;
        let st = self.context.stats.lock().await;
        if s.closespider_itemcount > 0 && st.snapshot.items_scraped >= s.closespider_itemcount {
            return Some("closespider_itemcount".to_string());
        }
        if s.closespider_pagecount > 0 && st.snapshot.responses_received >= s.closespider_pagecount {
            return Some("closespider_pagecount".to_string());
        }
        if s.closespider_errorcount > 0 && st.snapshot.errors >= s.closespider_errorcount {
            return Some("closespider_errorcount".to_string());
        }
        if s.closespider_timeout_secs > 0
            && self.context.elapsed_ms() >= s.closespider_timeout_secs.saturating_mul(1000)
        {
            return Some("closespider_timeout".to_string());
        }
        None
    }

    async fn execute_download(&self, req: &Request) -> Result<Response> {
        if req.render_js
            && let Some(ref browser) = self.browser
        {
            let mut jars = self.context.cookies.lock().await;
            let jar = jars
                .entry(req.cookie_jar.clone())
                .or_insert_with(rustscrapy_core::CookieJar::new);
            return browser
                .render(
                    req,
                    jar,
                    &self.context.settings.security_policy(),
                    Duration::from_secs(self.context.settings.download_timeout_secs),
                )
                .await;
        }
        self.downloader.fetch(req).await
    }

    /// Checks declarative Scrapy Spider Contracts (`@url`, `@returns`, `@scrapes`).
    pub async fn check_contracts(&self, spider: &dyn Spider, contracts: &[SpiderContract]) -> Vec<ContractResult> {
        let mut results = Vec::new();
        for c in contracts {
            let mut failures = Vec::new();
            let req = match Request::get(&c.url) {
                Ok(r) => r,
                Err(err) => {
                    results.push(ContractResult {
                        url: c.url.clone(),
                        passed: false,
                        items_count: 0,
                        requests_count: 0,
                        failures: vec![err.to_string()],
                    });
                    continue;
                }
            };
            let resp = match self.fetch_once(req).await {
                Ok(r) => r,
                Err(err) => {
                    results.push(ContractResult {
                        url: c.url.clone(),
                        passed: false,
                        items_count: 0,
                        requests_count: 0,
                        failures: vec![format!("fetch failed: {err}")],
                    });
                    continue;
                }
            };
            let mut items = Vec::new();
            let mut reqs = 0usize;
            match spider.parse(&resp) {
                Ok(outputs) => {
                    for o in outputs {
                        match o {
                            SpiderOutput::Item(i) => items.push(i),
                            SpiderOutput::Request(_) => reqs += 1,
                        }
                    }
                }
                Err(err) => failures.push(format!("parse error: {err}")),
            }
            if let Some(min_i) = c.min_items
                && items.len() < min_i
            {
                failures.push(format!("expected >= {min_i} items, got {}", items.len()));
            }
            if let Some(max_i) = c.max_items
                && items.len() > max_i
            {
                failures.push(format!("expected <= {max_i} items, got {}", items.len()));
            }
            if let Some(min_r) = c.min_requests
                && reqs < min_r
            {
                failures.push(format!("expected >= {min_r} requests, got {reqs}"));
            }
            for field in &c.scrapes {
                if items.is_empty() || items.iter().any(|it| !it.has_non_empty(field)) {
                    failures.push(format!("field '{field}' missing or empty in scraped items"));
                }
            }
            results.push(ContractResult {
                url: c.url.clone(),
                passed: failures.is_empty(),
                items_count: items.len(),
                requests_count: reqs,
                failures,
            });
        }
        results
    }
}

#[derive(Default)]
struct WorkerOutcome {
    items: Vec<Item>,
    new_requests: Vec<Request>,
    reschedule: Vec<(Request, Duration)>,
}

#[allow(clippy::too_many_arguments)]
async fn process_single_request(
    mut req: Request,
    domain_key: String,
    ctx: CrawlContext,
    downloader: Arc<HttpDownloader>,
    browser: Option<Arc<dyn BrowserRenderer>>,
    dmws: Vec<Arc<dyn DownloaderMiddleware>>,
    smws: Vec<Arc<dyn SpiderMiddleware>>,
    spider: Arc<dyn Spider>,
) -> WorkerOutcome {
    let mut outcome = WorkerOutcome::default();

    for mw in &dmws {
        match mw.process_request(&mut req, &ctx).await {
            Ok(MiddlewareAction::Continue) => {}
            Ok(MiddlewareAction::ReturnResponse(resp)) => {
                return handle_response(req, *resp, &ctx, &dmws, &smws, &spider).await;
            }
            Ok(MiddlewareAction::Drop(reason)) => {
                ctx.emit(Signal::RequestDropped {
                    url: req.url.to_string(),
                    reason: reason.clone(),
                });
                ctx.log_event("DEBUG", format!("Dropped {}: {reason}", req.url)).await;
                return outcome;
            }
            Ok(MiddlewareAction::Reschedule(next, delay)) => {
                outcome.reschedule.push((*next, delay));
                return outcome;
            }
            Err(err) => {
                ctx.stats.lock().await.snapshot.errors += 1;
                ctx.log_event("ERROR", format!("Middleware error on {}: {err}", req.url))
                    .await;
                return outcome;
            }
        }
    }

    // Apply polite per-domain delay (download_delay / AutoThrottle / robots.txt Crawl-delay).
    let robots_delay = req
        .meta
        .get("robots_crawl_delay_ms")
        .and_then(serde_json::Value::as_u64)
        .map(Duration::from_millis);
    let wait = ctx.reserve_domain_slot(&domain_key, robots_delay).await;
    if !wait.is_zero() {
        tokio::time::sleep(wait).await;
    }

    let dl_result = if req.render_js
        && let Some(ref br) = browser
    {
        let mut jars = ctx.cookies.lock().await;
        let jar = jars
            .entry(req.cookie_jar.clone())
            .or_insert_with(rustscrapy_core::CookieJar::new);
        br.render(
            &req,
            jar,
            &ctx.settings.security_policy(),
            Duration::from_secs(ctx.settings.download_timeout_secs),
        )
        .await
    } else {
        downloader
            .fetch_with_allowed_domains(&req, spider.allowed_domains())
            .await
    };

    match dl_result {
        Ok(resp) => handle_response(req, resp, &ctx, &dmws, &smws, &spider).await,
        Err(err) => {
            for mw in dmws.iter().rev() {
                if let Ok(MiddlewareAction::Reschedule(next, delay)) = mw.process_exception(&req, &err, &ctx).await {
                    outcome.reschedule.push((*next, delay));
                    return outcome;
                }
            }
            ctx.stats.lock().await.snapshot.errors += 1;
            ctx.emit(Signal::SpiderError {
                url: req.url.to_string(),
                error: err.to_string(),
            });
            ctx.log_event("ERROR", format!("Download failed for {}: {err}", req.url))
                .await;
            outcome
        }
    }
}

async fn handle_response(
    req: Request,
    mut resp: Response,
    ctx: &CrawlContext,
    dmws: &[Arc<dyn DownloaderMiddleware>],
    smws: &[Arc<dyn SpiderMiddleware>],
    spider: &Arc<dyn Spider>,
) -> WorkerOutcome {
    let mut outcome = WorkerOutcome::default();
    ctx.stats
        .lock()
        .await
        .record_response(resp.status, resp.body.len(), resp.latency_ms);
    ctx.emit(Signal::ResponseDownloaded {
        url: resp.url.to_string(),
        bytes: resp.body.len(),
    });
    ctx.emit(Signal::ResponseReceived {
        url: resp.url.to_string(),
        status: resp.status,
        latency_ms: resp.latency_ms,
    });

    for mw in dmws.iter().rev() {
        match mw.process_response(&req, &mut resp, ctx).await {
            Ok(MiddlewareAction::Continue) => {}
            Ok(MiddlewareAction::ReturnResponse(replacement)) => {
                resp = *replacement;
            }
            Ok(MiddlewareAction::Drop(reason)) => {
                ctx.log_event("DEBUG", format!("Response dropped for {}: {reason}", resp.url))
                    .await;
                return outcome;
            }
            Ok(MiddlewareAction::Reschedule(next, delay)) => {
                outcome.reschedule.push((*next, delay));
                return outcome;
            }
            Err(err) => {
                ctx.stats.lock().await.snapshot.errors += 1;
                ctx.log_event("ERROR", format!("Response middleware error: {err}"))
                    .await;
                return outcome;
            }
        }
    }

    for smw in smws {
        if !smw.process_spider_input(&resp, ctx) {
            return outcome;
        }
    }

    let mut outputs = match spider.parse(&resp) {
        Ok(o) => o,
        Err(err) => {
            ctx.stats.lock().await.snapshot.errors += 1;
            ctx.emit(Signal::SpiderError {
                url: resp.url.to_string(),
                error: err.to_string(),
            });
            ctx.log_event("ERROR", format!("Spider parse error on {}: {err}", resp.url))
                .await;
            return outcome;
        }
    };

    for smw in smws.iter().rev() {
        outputs = smw.process_spider_output(&resp, outputs, ctx);
    }

    for entry in outputs {
        match entry {
            SpiderOutput::Item(i) => outcome.items.push(i),
            SpiderOutput::Request(r) => outcome.new_requests.push(*r),
        }
    }
    outcome
}
