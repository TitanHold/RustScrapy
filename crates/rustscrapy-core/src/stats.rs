//! Crawl signals, statistics collector, and bounded latency quantiles.

use std::collections::{BTreeMap, VecDeque};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// Lifecycle signals emitted by the RustScrapy engine (matching Scrapy signals).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    EngineStarted,
    EngineStopped,
    SpiderOpened { spider: String },
    SpiderClosed { spider: String, reason: String },
    RequestScheduled { url: String, depth: usize },
    RequestDropped { url: String, reason: String },
    ResponseReceived { url: String, status: u16, latency_ms: u64 },
    ResponseDownloaded { url: String, bytes: usize },
    ItemScraped { spider: String },
    ItemDropped { reason: String },
    ChallengeDetected { url: String, kind: String, reason: String },
    SpiderError { url: String, error: String },
}

/// Recent event displayed in the live TUI dashboard and JSON telemetry logs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlEvent {
    pub timestamp_unix_ms: i64,
    pub level: String,
    pub message: String,
}

/// Quantile summary computed over recent response latencies.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencySummary {
    pub min_ms: u64,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub p99_ms: u64,
    pub max_ms: u64,
}

/// Point-in-time snapshot exported to the TUI dashboard, metrics JSON, and close-spider reports.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatsSnapshot {
    pub started_unix_ms: i64,
    pub elapsed_ms: u64,
    pub paused: bool,
    pub queue_depth: usize,
    pub in_flight: usize,
    pub requests_scheduled: u64,
    pub requests_dropped_dupe: u64,
    pub requests_dropped_robots: u64,
    pub requests_dropped_policy: u64,
    pub responses_received: u64,
    pub bytes_downloaded: u64,
    pub retries: u64,
    pub errors: u64,
    pub items_scraped: u64,
    pub items_dropped: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub challenges_detected: u64,
    pub quarantined_urls: u64,
    pub requests_dropped_budget: u64,
    pub requests_dropped_deltafetch: u64,
    pub status_counts: BTreeMap<u16, u64>,
    pub challenge_vendor_counts: BTreeMap<String, u64>,
    pub circuit_broken_domains: Vec<String>,
    pub domain_delays_ms: BTreeMap<String, u64>,
    pub latency: LatencySummary,
    pub custom_counters: BTreeMap<String, u64>,
    pub rps_history: Vec<u64>,
    pub recent_events: Vec<CrawlEvent>,
}

/// Mutable crawl statistics collector with bounded ring buffers for latencies and log events.
#[derive(Debug, Clone)]
pub struct StatsCollector {
    max_latencies: usize,
    max_events: usize,
    latencies: VecDeque<u64>,
    events: VecDeque<CrawlEvent>,
    pub snapshot: StatsSnapshot,
}

impl Default for StatsCollector {
    fn default() -> Self {
        Self::new(2048, 200)
    }
}

impl StatsCollector {
    /// Creates a new collector keeping at most `max_latencies` samples and `max_events` recent logs.
    pub fn new(max_latencies: usize, max_events: usize) -> Self {
        let now = Timestamp::now().as_millisecond();
        Self {
            max_latencies: max_latencies.max(16),
            max_events: max_events.max(8),
            latencies: VecDeque::new(),
            events: VecDeque::new(),
            snapshot: StatsSnapshot {
                started_unix_ms: now,
                ..StatsSnapshot::default()
            },
        }
    }

    /// Records a response status, size, and latency.
    pub fn record_response(&mut self, status: u16, bytes: usize, latency_ms: u64) {
        self.snapshot.responses_received = self.snapshot.responses_received.saturating_add(1);
        self.snapshot.bytes_downloaded = self
            .snapshot
            .bytes_downloaded
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
        *self.snapshot.status_counts.entry(status).or_insert(0) += 1;
        if self.latencies.len() >= self.max_latencies {
            self.latencies.pop_front();
        }
        self.latencies.push_back(latency_ms);
    }

    /// Increments a named custom counter.
    pub fn inc(&mut self, key: impl Into<String>, delta: u64) {
        let k = key.into();
        let entry = self.snapshot.custom_counters.entry(k).or_insert(0);
        *entry = entry.saturating_add(delta);
    }

    /// Appends a bounded event line.
    pub fn log_event(&mut self, level: impl Into<String>, message: impl Into<String>) {
        if self.events.len() >= self.max_events {
            self.events.pop_front();
        }
        self.events.push_back(CrawlEvent {
            timestamp_unix_ms: Timestamp::now().as_millisecond(),
            level: level.into(),
            message: message.into(),
        });
    }

    /// Builds a finalized snapshot including quantiles and elapsed time.
    pub fn finalized_snapshot(&self, elapsed_ms: u64) -> StatsSnapshot {
        let mut snap = self.snapshot.clone();
        snap.elapsed_ms = elapsed_ms;
        snap.latency = compute_latency_summary(&self.latencies);
        snap.recent_events = self.events.iter().cloned().collect();
        snap
    }
}

fn compute_latency_summary(samples: &VecDeque<u64>) -> LatencySummary {
    if samples.is_empty() {
        return LatencySummary::default();
    }
    let mut sorted: Vec<u64> = samples.iter().copied().collect();
    sorted.sort_unstable();
    let n = sorted.len();
    let pct = |p: usize| -> u64 {
        let idx = ((n.saturating_sub(1)) * p) / 100;
        sorted[idx]
    };
    LatencySummary {
        min_ms: sorted[0],
        p50_ms: pct(50),
        p95_ms: pct(95),
        p99_ms: pct(99),
        max_ms: sorted[n - 1],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_quantiles_and_bounded_events() {
        let mut sc = StatsCollector::new(100, 10);
        for ms in 1..=100u64 {
            sc.record_response(200, 50, ms);
        }
        for i in 0..25 {
            sc.log_event("INFO", format!("msg-{i}"));
        }
        let snap = sc.finalized_snapshot(1000);
        assert_eq!(snap.responses_received, 100);
        assert_eq!(snap.bytes_downloaded, 5000);
        assert_eq!(snap.latency.min_ms, 1);
        assert_eq!(snap.latency.max_ms, 100);
        assert!((49..=52).contains(&snap.latency.p50_ms));
        assert!((94..=96).contains(&snap.latency.p95_ms));
        assert_eq!(snap.recent_events.len(), 10);
        assert_eq!(snap.recent_events[0].message, "msg-15");
    }
}
