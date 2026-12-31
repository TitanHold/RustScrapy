//! Exponential backoff retry policy with `Retry-After` parsing and deterministic jitter.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Configuration and decision logic for retrying transient HTTP failures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryPolicy {
    pub enabled: bool,
    pub max_retries: u32,
    pub retry_http_codes: Vec<u16>,
    pub base_backoff: Duration,
    pub max_backoff: Duration,
    pub backoff_factor: f64,
    /// Optional jitter fraction in `[0.0, 0.5]`.
    pub jitter_ratio: f64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            max_retries: 3,
            // Matches Scrapy defaults: 500, 502, 503, 504, 522, 524, 408, 429
            retry_http_codes: vec![408, 429, 500, 502, 503, 504, 522, 524],
            base_backoff: Duration::from_millis(250),
            max_backoff: Duration::from_secs(30),
            backoff_factor: 2.0,
            jitter_ratio: 0.2,
        }
    }
}

impl RetryPolicy {
    /// Returns `true` if `status` should be retried given `current_retries`.
    pub fn should_retry_status(&self, status: u16, current_retries: u32) -> bool {
        self.enabled && current_retries < self.max_retries && self.retry_http_codes.contains(&status)
    }

    /// Returns `true` if a transport/network error should be retried given `current_retries`.
    pub fn should_retry_error(&self, current_retries: u32) -> bool {
        self.enabled && current_retries < self.max_retries
    }

    /// Computes bounded exponential backoff for `attempt` (0-indexed: 0 = first retry),
    /// honoring an optional numeric `Retry-After` header value.
    pub fn backoff_delay(&self, attempt: u32, retry_after_secs: Option<u64>, seed: u64) -> Duration {
        let max_ms = self.max_backoff.as_secs_f64() * 1000.0;
        let base_ms = self.base_backoff.as_secs_f64() * 1000.0;
        let factor = if self.backoff_factor.is_finite() && self.backoff_factor >= 1.0 {
            self.backoff_factor
        } else {
            1.0
        };
        let exp = attempt.min(16);
        let raw_ms = (base_ms * factor.powi(i32::try_from(exp).unwrap_or(16))).min(max_ms);
        let jitter_ratio = self.jitter_ratio.clamp(0.0, 0.5);
        // Deterministic centered jitter in [1 - j, 1 + j] derived from SplitMix64(seed ^ attempt).
        let mix = splitmix64(seed ^ u64::from(attempt));
        let unit = (mix as f64) / (u64::MAX as f64); // [0, 1]
        let multiplier = 1.0 + (unit * 2.0 - 1.0) * jitter_ratio;
        let computed_ms = (raw_ms * multiplier).clamp(0.0, max_ms);

        let final_ms = match retry_after_secs {
            Some(secs) => {
                let ra_ms = (secs as f64 * 1000.0).min(max_ms);
                computed_ms.max(ra_ms)
            }
            None => computed_ms,
        };
        Duration::from_secs_f64(final_ms / 1000.0)
    }

    /// Parses a numeric `Retry-After` delta-seconds header value.
    pub fn parse_retry_after(header_value: Option<&str>) -> Option<u64> {
        let v = header_value?.trim();
        v.parse::<u64>().ok()
    }
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_policy_respects_status_and_max() {
        let p = RetryPolicy::default();
        assert!(p.should_retry_status(503, 0));
        assert!(p.should_retry_status(429, 2));
        assert!(!p.should_retry_status(503, 3));
        assert!(!p.should_retry_status(404, 0));
    }

    #[test]
    fn backoff_is_bounded_and_honors_retry_after() {
        let p = RetryPolicy {
            base_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(5),
            jitter_ratio: 0.0,
            ..Default::default()
        };
        assert_eq!(p.backoff_delay(0, None, 1), Duration::from_millis(100));
        assert_eq!(p.backoff_delay(1, None, 1), Duration::from_millis(200));
        assert_eq!(p.backoff_delay(20, None, 1), Duration::from_secs(5));
        assert_eq!(p.backoff_delay(0, Some(3), 1), Duration::from_secs(3));
        assert_eq!(p.backoff_delay(0, Some(99), 1), Duration::from_secs(5));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(8)]
    fn proof_retry_policy_invariants() {
        let p = RetryPolicy {
            enabled: kani::any(),
            max_retries: kani::any(),
            retry_http_codes: Vec::new(),
            base_backoff: Duration::from_millis(250),
            max_backoff: Duration::from_secs(30),
            backoff_factor: 2.0,
            jitter_ratio: 0.2,
        };
        let current: u32 = kani::any();
        // When retries are disabled or exhausted, neither errors nor statuses retry.
        if !p.enabled || current >= p.max_retries {
            assert!(!p.should_retry_error(current));
            let status: u16 = kani::any();
            assert!(!p.should_retry_status(status, current));
        } else {
            assert!(p.should_retry_error(current));
        }
        // Determinism and non-overflow of SplitMix64 jitter mixing.
        let seed: u64 = kani::any();
        let attempt: u32 = kani::any();
        let m1 = splitmix64(seed ^ u64::from(attempt));
        let m2 = splitmix64(seed ^ u64::from(attempt));
        assert_eq!(m1, m2);
    }
}
