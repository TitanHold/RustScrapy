//! Shared crawl state, pause/cancel coordination, cookie jars, `robots.txt` cache, and signals.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rustscrapy_core::{
    AutoThrottleState, BlockedUrlRecord, BudgetTracker, CookieJar, CrawlBudget, DomainCircuitBreaker, RobotsTxt,
    Settings, Signal, StatsCollector, StatsSnapshot,
};
use tokio::sync::{Mutex, RwLock, broadcast, watch};

use crate::kv_store::KeyValueStore;

/// Thread-safe pause/resume/cancel handle shared with the TUI dashboard and signal handlers.
#[derive(Debug, Clone)]
pub struct CrawlControl {
    paused: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
    abort_reason: Arc<RwLock<Option<String>>>,
}

impl Default for CrawlControl {
    fn default() -> Self {
        Self::new()
    }
}

impl CrawlControl {
    /// Creates an active, unpaused control handle.
    pub fn new() -> Self {
        Self {
            paused: Arc::new(AtomicBool::new(false)),
            cancelled: Arc::new(AtomicBool::new(false)),
            abort_reason: Arc::new(RwLock::new(None)),
        }
    }

    /// Returns `true` if crawling is currently paused.
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    /// Sets paused state.
    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
    }

    /// Toggles pause state and returns the new value.
    pub fn toggle_pause(&self) -> bool {
        let next = !self.paused.load(Ordering::Acquire);
        self.paused.store(next, Ordering::Release);
        next
    }

    /// Requests a graceful stop (saves `JOBDIR` checkpoint if configured).
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Returns `true` if cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Records a fatal abort reason and cancels the crawl.
    pub async fn abort_with(&self, reason: impl Into<String>) {
        *self.abort_reason.write().await = Some(reason.into());
        self.cancel();
    }

    /// Returns the abort reason, if any.
    pub async fn abort_reason(&self) -> Option<String> {
        self.abort_reason.read().await.clone()
    }
}

/// Shared execution context passed across engine, downloader, middlewares, and pipelines.
#[derive(Debug, Clone)]
pub struct CrawlContext {
    pub settings: Arc<Settings>,
    pub stats: Arc<Mutex<StatsCollector>>,
    pub cookies: Arc<Mutex<BTreeMap<String, CookieJar>>>,
    pub throttle: Arc<Mutex<AutoThrottleState>>,
    pub robots: Arc<RwLock<BTreeMap<String, RobotsTxt>>>,
    pub breaker: Arc<Mutex<DomainCircuitBreaker>>,
    pub budget: Arc<Mutex<BudgetTracker>>,
    pub blocked_records: Arc<Mutex<Vec<BlockedUrlRecord>>>,
    pub deltafetch_seen: Arc<Mutex<HashSet<String>>>,
    pub kv_store: Option<Arc<KeyValueStore>>,
    pub control: CrawlControl,
    pub signals: broadcast::Sender<Signal>,
    pub telemetry_tx: watch::Sender<StatsSnapshot>,
    pub started_at: Instant,
    domain_next_allowed: Arc<Mutex<BTreeMap<String, Instant>>>,
}

impl CrawlContext {
    /// Initializes a fresh context from `settings`.
    pub fn new(settings: Settings) -> Self {
        let (signals, _) = broadcast::channel(1024);
        let stats = StatsCollector::default();
        let initial_snap = stats.finalized_snapshot(0);
        let (telemetry_tx, _) = watch::channel(initial_snap);
        let throttle = AutoThrottleState::new(settings.autothrottle_config());
        let breaker = DomainCircuitBreaker::new(settings.challenge_circuit_breaker_threshold);
        let budget = BudgetTracker::new(CrawlBudget {
            max_total_pages: settings.closespider_pagecount,
            max_total_bytes: settings.max_total_bytes,
            default_domain_pages: settings.default_domain_pages,
            domain_pages: BTreeMap::new(),
        });
        let deltafetch_seen: HashSet<String> = settings
            .deltafetch_path
            .as_ref()
            .filter(|p| p.exists())
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .map(|v| v.into_iter().collect())
            .unwrap_or_default();
        let kv_store = settings
            .kv_store_dir
            .as_ref()
            .and_then(|d| KeyValueStore::open(d).ok())
            .map(Arc::new);
        let mut jars = BTreeMap::new();
        if let Some(ref p) = settings.cookies_persist_path
            && p.exists()
            && let Ok(loaded) = CookieJar::load_json(p)
        {
            jars.insert("default".to_string(), loaded);
        } else {
            jars.insert("default".to_string(), CookieJar::new());
        }
        Self {
            settings: Arc::new(settings),
            stats: Arc::new(Mutex::new(stats)),
            cookies: Arc::new(Mutex::new(jars)),
            throttle: Arc::new(Mutex::new(throttle)),
            robots: Arc::new(RwLock::new(BTreeMap::new())),
            breaker: Arc::new(Mutex::new(breaker)),
            budget: Arc::new(Mutex::new(budget)),
            blocked_records: Arc::new(Mutex::new(Vec::new())),
            deltafetch_seen: Arc::new(Mutex::new(deltafetch_seen)),
            kv_store,
            control: CrawlControl::new(),
            signals,
            telemetry_tx,
            started_at: Instant::now(),
            domain_next_allowed: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Subscribes to live telemetry snapshots (used by `rustscrapy-tui`).
    pub fn subscribe_telemetry(&self) -> watch::Receiver<StatsSnapshot> {
        self.telemetry_tx.subscribe()
    }

    /// Subscribes to lifecycle signals.
    pub fn subscribe_signals(&self) -> broadcast::Receiver<Signal> {
        self.signals.subscribe()
    }

    /// Emits a signal (non-blocking; drops silently if no subscriber is attached).
    pub fn emit(&self, signal: Signal) {
        let _ = self.signals.send(signal);
    }

    /// Records a log event in the stats ring buffer and emits it via `tracing`.
    pub async fn log_event(&self, level: &str, message: impl Into<String>) {
        let msg = message.into();
        match level {
            "ERROR" => tracing::error!("{msg}"),
            "WARN" => tracing::warn!("{msg}"),
            "DEBUG" => tracing::debug!("{msg}"),
            _ => tracing::info!("{msg}"),
        }
        self.stats.lock().await.log_event(level, msg);
    }

    /// Returns elapsed crawl duration in milliseconds.
    pub fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Publishes an updated snapshot to all telemetry watchers.
    pub async fn publish_telemetry(&self, queue_depth: usize, in_flight: usize) {
        let delays = self.throttle.lock().await.snapshot_ms();
        let open_domains: Vec<String> = self.breaker.lock().await.open_domains().keys().cloned().collect();
        let mut stats = self.stats.lock().await;
        stats.snapshot.paused = self.control.is_paused();
        stats.snapshot.queue_depth = queue_depth;
        stats.snapshot.in_flight = in_flight;
        stats.snapshot.domain_delays_ms = delays;
        stats.snapshot.circuit_broken_domains = open_domains;
        let snap = stats.finalized_snapshot(self.elapsed_ms());
        let _ = self.telemetry_tx.send(snap);
    }

    /// Reserves the next polite download slot for `domain` honoring configured `download_delay`,
    /// `AutoThrottle`, and optional `robots.txt` `Crawl-delay`.
    pub async fn reserve_domain_slot(&self, domain: &str, robots_delay: Option<Duration>) -> Duration {
        let mut delay = Duration::from_millis(self.settings.download_delay_ms);
        if self.settings.autothrottle_enabled {
            let at = self.throttle.lock().await.delay_for(domain);
            delay = delay.max(at);
        }
        if let Some(rd) = robots_delay {
            delay = delay.max(rd);
        }
        if delay.is_zero() {
            return Duration::ZERO;
        }
        if self.settings.randomize_download_delay {
            // Deterministic jitter in [0.5x, 1.5x] matching Scrapy's convention.
            let nanos = u64::try_from(self.started_at.elapsed().as_nanos()).unwrap_or(0);
            let frac =
                ((nanos.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1)) >> 33) as f64 / (u32::MAX as f64);
            let factor = 0.5 + frac;
            delay = Duration::from_secs_f64((delay.as_secs_f64() * factor).max(0.0));
        }

        let now = Instant::now();
        let mut slots = self.domain_next_allowed.lock().await;
        let next = slots.get(domain).copied().unwrap_or(now).max(now);
        let wait = next.saturating_duration_since(now);
        slots.insert(domain.to_string(), next + delay);
        wait
    }

    /// Persists the default cookie jar when `cookies_persist_path` is configured.
    pub async fn persist_cookies(&self) {
        if let Some(ref path) = self.settings.cookies_persist_path {
            let jars = self.cookies.lock().await;
            if let Some(jar) = jars.get("default")
                && let Err(err) = jar.save_json(path)
            {
                tracing::warn!("failed to persist cookies to {}: {err}", path.display());
            }
        }
    }

    /// Writes blocked/challenged URL quarantine records as JSONL when configured.
    pub async fn persist_quarantine(&self) {
        if let Some(ref path) = self.settings.challenge_quarantine_path {
            let records = self.blocked_records.lock().await.clone();
            if records.is_empty() {
                return;
            }
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            let mut buf = String::new();
            for rec in &records {
                if let Ok(line) = serde_json::to_string(rec) {
                    buf.push_str(&line);
                    buf.push('\n');
                }
            }
            let tmp = path.with_extension("tmp");
            if std::fs::write(&tmp, buf).is_ok() {
                if path.exists() {
                    let _ = std::fs::remove_file(path);
                }
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }

    /// Persists incremental `DeltaFetch` fingerprints when configured.
    pub async fn persist_deltafetch(&self) {
        if let Some(ref path) = self.settings.deltafetch_path {
            let mut seen: Vec<String> = self.deltafetch_seen.lock().await.iter().cloned().collect();
            seen.sort();
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(bytes) = serde_json::to_vec_pretty(&seen) {
                let tmp = path.with_extension("tmp");
                if std::fs::write(&tmp, bytes).is_ok() {
                    if path.exists() {
                        let _ = std::fs::remove_file(path);
                    }
                    let _ = std::fs::rename(&tmp, path);
                }
            }
        }
    }
}
