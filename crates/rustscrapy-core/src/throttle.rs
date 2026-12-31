//! Pure state machine implementing Scrapy's `AutoThrottle` adaptive delay algorithm.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Configuration parameters for `AutoThrottle`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoThrottleConfig {
    pub enabled: bool,
    pub start_delay: Duration,
    pub max_delay: Duration,
    pub target_concurrency: f64,
}

impl Default for AutoThrottleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            start_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(60),
            target_concurrency: 1.0,
        }
    }
}

/// Per-domain adaptive delay tracker matching Scrapy's `AutoThrottle` formula:
/// - `target_delay = latency / target_concurrency`
/// - `new_delay = (current_delay + target_delay) / 2.0`
/// - Never decreases delay on non-200 responses
/// - Always clamped to `[start_delay, max_delay]`
#[derive(Debug, Clone, Default)]
pub struct AutoThrottleState {
    config: AutoThrottleConfig,
    delays_secs: BTreeMap<String, f64>,
}

impl AutoThrottleState {
    /// Creates a new `AutoThrottle` state machine from `config`.
    pub fn new(config: AutoThrottleConfig) -> Self {
        Self {
            config,
            delays_secs: BTreeMap::new(),
        }
    }

    /// Returns the current download delay for `domain`.
    pub fn delay_for(&self, domain: &str) -> Duration {
        let min_d = self.min_delay_secs();
        let max_d = self.max_delay_secs(min_d);
        let secs = self
            .delays_secs
            .get(&domain.to_ascii_lowercase())
            .copied()
            .unwrap_or(min_d)
            .clamp(min_d, max_d);
        Duration::from_secs_f64(secs)
    }

    /// Updates the delay for `domain` based on an observed response `latency` and HTTP `status`.
    pub fn record_response(&mut self, domain: &str, status: u16, latency: Duration) -> Duration {
        if !self.config.enabled {
            return Duration::ZERO;
        }
        let key = domain.to_ascii_lowercase();
        let min_d = self.min_delay_secs();
        let max_d = self.max_delay_secs(min_d);
        let old = self.delays_secs.get(&key).copied().unwrap_or(min_d);

        let tc = if self.config.target_concurrency.is_finite() && self.config.target_concurrency > 0.0 {
            self.config.target_concurrency
        } else {
            1.0
        };
        let latency_secs = latency.as_secs_f64().max(0.0);
        let target = latency_secs / tc;

        // Scrapy invariant: do not reduce delay on non-200 responses.
        let updated = clamp_throttle_delay(old, target, status, min_d, max_d);

        self.delays_secs.insert(key, updated);
        Duration::from_secs_f64(updated)
    }

    /// Returns a snapshot of per-domain delays in milliseconds.
    pub fn snapshot_ms(&self) -> BTreeMap<String, u64> {
        self.delays_secs
            .iter()
            .map(|(k, v)| {
                let ms = (*v * 1000.0).max(0.0).round();
                let clamped = if !ms.is_finite() || ms >= u64::MAX as f64 {
                    u64::MAX
                } else {
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        ms as u64
                    }
                };
                (k.clone(), clamped)
            })
            .collect()
    }

    fn min_delay_secs(&self) -> f64 {
        self.config.start_delay.as_secs_f64().max(0.0)
    }

    fn max_delay_secs(&self, min_d: f64) -> f64 {
        self.config.max_delay.as_secs_f64().max(min_d)
    }
}

fn clamp_throttle_delay(old: f64, target: f64, status: u16, min_d: f64, max_d: f64) -> f64 {
    let averaged = (old + target) / 2.0;
    let chosen = if status != 200 && averaged < old { old } else { averaged };
    chosen.clamp(min_d, max_d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autothrottle_ramps_up_on_slow_and_holds_on_errors() {
        let cfg = AutoThrottleConfig {
            enabled: true,
            start_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(10),
            target_concurrency: 1.0,
        };
        let mut st = AutoThrottleState::new(cfg);
        assert_eq!(st.delay_for("example.com"), Duration::from_millis(500));

        // Slow 200 response (4.5s) => (0.5 + 4.5) / 2 = 2.5s
        let d1 = st.record_response("example.com", 200, Duration::from_millis(4500));
        assert!((d1.as_secs_f64() - 2.5).abs() < 1e-6);

        // Fast 503 error must NOT lower delay below 2.5s
        let d2 = st.record_response("example.com", 503, Duration::from_millis(50));
        assert!((d2.as_secs_f64() - 2.5).abs() < 1e-6);

        // Fast 200 response lowers delay: (2.5 + 0.1) / 2 = 1.3s
        let d3 = st.record_response("example.com", 200, Duration::from_millis(100));
        assert!((d3.as_secs_f64() - 1.3).abs() < 1e-6);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(4)]
    fn proof_autothrottle_clamps_within_bounds() {
        let min_d = 0.1_f64;
        let max_d = 5.0_f64;
        let old: f64 = kani::any();
        let target: f64 = kani::any();
        let status: u16 = kani::any();
        kani::assume(old.is_finite() && old >= min_d && old <= max_d);
        kani::assume(target.is_finite() && target >= 0.0 && target <= 1000.0);
        let updated = clamp_throttle_delay(old, target, status, min_d, max_d);
        assert!(updated >= min_d);
        assert!(updated <= max_d);
        if status != 200 {
            assert!(updated >= old);
        }
    }
}
