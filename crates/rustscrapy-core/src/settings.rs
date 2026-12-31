//! Layered crawl settings modeled on Python Scrapy's `settings.py` and GoScrapy's `settings.go`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{Result, RustScrapyError};
use crate::feed::FeedFormat;
use crate::security::ChallengePolicy;

/// Deduplication filter implementation selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DupeFilterBackend {
    /// Exact SHA-256 fingerprint set.
    #[default]
    HashSet,
    /// Fixed-memory probabilistic Bloom filter.
    Bloom,
}

/// HTTP caching policy matching Scrapy's `DummyPolicy` and `RFC2616Policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpCachePolicy {
    /// Cache every non-ignored response until expiration.
    #[default]
    Dummy,
    /// Honor `Cache-Control: no-store`, `max-age`, `Expires`, `ETag`, and `Last-Modified`.
    Rfc7234,
}

/// Declarative feed export destination (analogous to Scrapy `FEEDS`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedConfig {
    pub path: String,
    pub format: FeedFormat,
    #[serde(default)]
    pub overwrite: bool,
}

/// Complete layered crawl configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub bot_name: String,
    pub user_agent: String,
    pub user_agents: Vec<String>,
    pub concurrent_requests: usize,
    pub concurrent_requests_per_domain: usize,
    pub download_delay_ms: u64,
    pub randomize_download_delay: bool,
    pub download_timeout_secs: u64,
    pub max_response_bytes: usize,
    pub robotstxt_obey: bool,
    pub depth_limit: usize,
    /// Positive = prefer shallower (BFS); negative = prefer deeper (DFS); 0 = equal depth priority.
    pub depth_priority: i32,
    pub url_length_limit: usize,
    pub allowed_domains: Vec<String>,
    pub allow_private_ips: bool,
    pub allow_http: bool,
    pub retry_enabled: bool,
    pub retry_times: u32,
    pub retry_http_codes: Vec<u16>,
    pub redirect_enabled: bool,
    pub redirect_max_times: usize,
    pub cookies_enabled: bool,
    pub cookies_persist_path: Option<PathBuf>,
    pub referer_enabled: bool,
    pub httperror_allowed_codes: Vec<u16>,
    pub autothrottle_enabled: bool,
    pub autothrottle_start_delay_ms: u64,
    pub autothrottle_max_delay_ms: u64,
    pub autothrottle_target_concurrency: f64,
    pub httpcache_enabled: bool,
    pub httpcache_dir: Option<PathBuf>,
    pub httpcache_expiration_secs: u64,
    pub httpcache_ignore_http_codes: Vec<u16>,
    pub httpcache_policy: HttpCachePolicy,
    pub default_request_headers: BTreeMap<String, String>,
    /// Proxy URLs rotated round-robin by `HttpProxyMiddleware`. Credentials redacted in logs.
    pub proxies: Vec<String>,
    pub challenge_policy: ChallengePolicy,
    /// Consecutive blocks/challenges per domain before `CircuitBreakDomain` opens the breaker.
    pub challenge_circuit_breaker_threshold: u32,
    /// Optional JSONL file capturing structured metadata for blocked/challenged/circuit-broken URLs.
    pub challenge_quarantine_path: Option<PathBuf>,
    /// Optional JSON state file enabling incremental `DeltaFetch` crawls across runs.
    pub deltafetch_path: Option<PathBuf>,
    /// Optional JSON Schema file validated by `JsonSchemaPipeline`.
    pub item_schema_path: Option<PathBuf>,
    /// Optional directory for Crawlee-style `KeyValueStore` page snapshots.
    pub kv_store_dir: Option<PathBuf>,
    /// Maximum total bytes downloaded across the crawl (`0` = unlimited).
    pub max_total_bytes: u64,
    /// Default per-domain page cap (`0` = unlimited).
    pub default_domain_pages: u64,
    pub jobdir: Option<PathBuf>,
    pub closespider_itemcount: u64,
    pub closespider_pagecount: u64,
    pub closespider_errorcount: u64,
    pub closespider_timeout_secs: u64,
    pub dupefilter_backend: DupeFilterBackend,
    pub bloom_expected_items: usize,
    pub bloom_fp_rate: f64,
    pub keep_fragments: bool,
    pub cdp_endpoint: Option<String>,
    pub webhook_url: Option<String>,
    pub webhook_batch_size: usize,
    pub required_fields: Vec<String>,
    pub drop_duplicate_item_fields: Vec<String>,
    pub trim_whitespace: bool,
    pub feeds: Vec<FeedConfig>,
    pub log_level: String,
    pub custom: BTreeMap<String, String>,
}

impl Default for Settings {
    fn default() -> Self {
        let mut headers = BTreeMap::new();
        headers.insert(
            "Accept".to_string(),
            "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7".to_string(),
        );
        headers.insert("Accept-Language".to_string(), "en".to_string());
        Self {
            bot_name: "rustscrapy".to_string(),
            user_agent: "RustScrapy/0.1 (+https://github.com/TitanHold/RustScrapy)".to_string(),
            user_agents: Vec::new(),
            concurrent_requests: 16,
            concurrent_requests_per_domain: 8,
            download_delay_ms: 0,
            randomize_download_delay: true,
            download_timeout_secs: 30,
            max_response_bytes: 16 * 1024 * 1024,
            robotstxt_obey: true,
            depth_limit: 0,
            depth_priority: 0,
            url_length_limit: crate::url_util::DEFAULT_MAX_URL_LENGTH,
            allowed_domains: Vec::new(),
            allow_private_ips: false,
            allow_http: true,
            retry_enabled: true,
            retry_times: 3,
            retry_http_codes: vec![408, 429, 500, 502, 503, 504, 522, 524],
            redirect_enabled: true,
            redirect_max_times: 10,
            cookies_enabled: true,
            cookies_persist_path: None,
            referer_enabled: true,
            httperror_allowed_codes: Vec::new(),
            autothrottle_enabled: false,
            autothrottle_start_delay_ms: 1000,
            autothrottle_max_delay_ms: 60_000,
            autothrottle_target_concurrency: 1.0,
            httpcache_enabled: false,
            httpcache_dir: None,
            httpcache_expiration_secs: 3600,
            httpcache_ignore_http_codes: vec![500, 502, 503, 504, 429],
            httpcache_policy: HttpCachePolicy::Dummy,
            default_request_headers: headers,
            proxies: Vec::new(),
            challenge_policy: ChallengePolicy::SkipAndLog,
            challenge_circuit_breaker_threshold: 3,
            challenge_quarantine_path: None,
            deltafetch_path: None,
            item_schema_path: None,
            kv_store_dir: None,
            max_total_bytes: 0,
            default_domain_pages: 0,
            jobdir: None,
            closespider_itemcount: 0,
            closespider_pagecount: 0,
            closespider_errorcount: 0,
            closespider_timeout_secs: 0,
            dupefilter_backend: DupeFilterBackend::HashSet,
            bloom_expected_items: 100_000,
            bloom_fp_rate: 0.001,
            keep_fragments: false,
            cdp_endpoint: None,
            webhook_url: None,
            webhook_batch_size: 50,
            required_fields: Vec::new(),
            drop_duplicate_item_fields: Vec::new(),
            trim_whitespace: true,
            feeds: Vec::new(),
            log_level: "info".to_string(),
            custom: BTreeMap::new(),
        }
    }
}

impl Settings {
    /// Loads settings from a TOML file.
    pub fn from_toml_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Self::from_toml_str(&content)
    }

    /// Parses settings from TOML text (accepting either top-level fields or `[settings]` table).
    pub fn from_toml_str(input: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct Wrapper {
            settings: Option<Settings>,
        }
        let table: toml::Value = toml::from_str(input).map_err(|err| RustScrapyError::InvalidSetting {
            key: "toml".to_string(),
            reason: err.to_string(),
        })?;
        if table.get("settings").is_some() {
            let w: Wrapper = table.try_into().map_err(|err| RustScrapyError::InvalidSetting {
                key: "settings".to_string(),
                reason: err.to_string(),
            })?;
            Ok(w.settings.unwrap_or_default())
        } else {
            table.try_into().map_err(|err| RustScrapyError::InvalidSetting {
                key: "toml".to_string(),
                reason: err.to_string(),
            })
        }
    }

    /// Applies a CLI override of the form `KEY=VALUE` (accepting Scrapy uppercase keys too).
    pub fn apply_override(&mut self, kv: &str) -> Result<()> {
        let (raw_k, raw_v) = kv.split_once('=').ok_or_else(|| RustScrapyError::InvalidSetting {
            key: kv.to_string(),
            reason: "expected KEY=VALUE".to_string(),
        })?;
        self.set_str(raw_k.trim(), raw_v.trim())
    }

    /// Applies a single key/value override by canonical lowercase or Scrapy uppercase name.
    pub fn set_str(&mut self, key: &str, value: &str) -> Result<()> {
        let norm = key.trim().to_ascii_lowercase();
        let parse_bool = |v: &str| -> Result<bool> {
            match v.to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" | "on" => Ok(true),
                "false" | "0" | "no" | "off" => Ok(false),
                _ => Err(RustScrapyError::InvalidSetting {
                    key: key.to_string(),
                    reason: format!("invalid boolean '{v}'"),
                }),
            }
        };
        let parse_usize = |v: &str| -> Result<usize> {
            v.parse::<usize>().map_err(|err| RustScrapyError::InvalidSetting {
                key: key.to_string(),
                reason: err.to_string(),
            })
        };
        let parse_u64 = |v: &str| -> Result<u64> {
            v.parse::<u64>().map_err(|err| RustScrapyError::InvalidSetting {
                key: key.to_string(),
                reason: err.to_string(),
            })
        };
        let parse_f64 = |v: &str| -> Result<f64> {
            let n = v.parse::<f64>().map_err(|err| RustScrapyError::InvalidSetting {
                key: key.to_string(),
                reason: err.to_string(),
            })?;
            if !n.is_finite() {
                return Err(RustScrapyError::InvalidSetting {
                    key: key.to_string(),
                    reason: "value must be finite".to_string(),
                });
            }
            Ok(n)
        };
        let secs_to_ms = |v: &str| -> Result<u64> {
            let secs = parse_f64(v)?;
            let ms = (secs.max(0.0) * 1000.0).round();
            if !ms.is_finite() || ms >= u64::MAX as f64 {
                Ok(u64::MAX)
            } else {
                #[allow(clippy::cast_possible_truncation)]
                Ok(ms as u64)
            }
        };
        let split_csv = |v: &str| -> Vec<String> {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        };

        match norm.as_str() {
            "bot_name" => self.bot_name = value.to_string(),
            "user_agent" => self.user_agent = value.to_string(),
            "user_agents" => self.user_agents = split_csv(value),
            "concurrent_requests" => self.concurrent_requests = parse_usize(value)?.max(1),
            "concurrent_requests_per_domain" => {
                self.concurrent_requests_per_domain = parse_usize(value)?.max(1);
            }
            "download_delay" => self.download_delay_ms = secs_to_ms(value)?,
            "download_delay_ms" => self.download_delay_ms = parse_u64(value)?,
            "randomize_download_delay" => self.randomize_download_delay = parse_bool(value)?,
            "download_timeout" | "download_timeout_secs" => {
                self.download_timeout_secs = parse_u64(value)?.max(1);
            }
            "max_response_bytes" | "download_maxsize" => self.max_response_bytes = parse_usize(value)?,
            "robotstxt_obey" => self.robotstxt_obey = parse_bool(value)?,
            "depth_limit" => self.depth_limit = parse_usize(value)?,
            "depth_priority" => {
                self.depth_priority = value.parse::<i32>().map_err(|err| RustScrapyError::InvalidSetting {
                    key: key.to_string(),
                    reason: err.to_string(),
                })?;
            }
            "urllength_limit" | "url_length_limit" => self.url_length_limit = parse_usize(value)?.max(32),
            "allowed_domains" => self.allowed_domains = split_csv(value),
            "allow_private_ips" => self.allow_private_ips = parse_bool(value)?,
            "allow_http" => self.allow_http = parse_bool(value)?,
            "retry_enabled" => self.retry_enabled = parse_bool(value)?,
            "retry_times" => {
                self.retry_times = value.parse::<u32>().map_err(|err| RustScrapyError::InvalidSetting {
                    key: key.to_string(),
                    reason: err.to_string(),
                })?;
            }
            "retry_http_codes" => {
                let mut codes = Vec::new();
                for s in split_csv(value) {
                    codes.push(s.parse::<u16>().map_err(|err| RustScrapyError::InvalidSetting {
                        key: key.to_string(),
                        reason: err.to_string(),
                    })?);
                }
                self.retry_http_codes = codes;
            }
            "redirect_enabled" => self.redirect_enabled = parse_bool(value)?,
            "redirect_max_times" => self.redirect_max_times = parse_usize(value)?,
            "cookies_enabled" => self.cookies_enabled = parse_bool(value)?,
            "cookies_persist_path" => {
                self.cookies_persist_path = if value.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(value))
                };
            }
            "referer_enabled" => self.referer_enabled = parse_bool(value)?,
            "httperror_allowed_codes" => {
                let mut codes = Vec::new();
                for s in split_csv(value) {
                    codes.push(s.parse::<u16>().map_err(|err| RustScrapyError::InvalidSetting {
                        key: key.to_string(),
                        reason: err.to_string(),
                    })?);
                }
                self.httperror_allowed_codes = codes;
            }
            "autothrottle_enabled" => self.autothrottle_enabled = parse_bool(value)?,
            "autothrottle_start_delay" => {
                self.autothrottle_start_delay_ms = secs_to_ms(value)?;
            }
            "autothrottle_start_delay_ms" => self.autothrottle_start_delay_ms = parse_u64(value)?,
            "autothrottle_max_delay" => {
                self.autothrottle_max_delay_ms = secs_to_ms(value)?;
            }
            "autothrottle_max_delay_ms" => self.autothrottle_max_delay_ms = parse_u64(value)?,
            "autothrottle_target_concurrency" => {
                self.autothrottle_target_concurrency = parse_f64(value)?.max(0.1);
            }
            "httpcache_enabled" => self.httpcache_enabled = parse_bool(value)?,
            "httpcache_dir" => {
                self.httpcache_dir = if value.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(value))
                };
            }
            "httpcache_expiration_secs" => self.httpcache_expiration_secs = parse_u64(value)?,
            "httpcache_policy" => {
                self.httpcache_policy = match value.to_ascii_lowercase().as_str() {
                    "dummy" => HttpCachePolicy::Dummy,
                    "rfc7234" | "rfc2616" => HttpCachePolicy::Rfc7234,
                    other => {
                        return Err(RustScrapyError::InvalidSetting {
                            key: key.to_string(),
                            reason: format!("unknown policy '{other}'"),
                        });
                    }
                };
            }
            "proxies" => self.proxies = split_csv(value),
            "challenge_policy" => {
                self.challenge_policy = match value.to_ascii_lowercase().as_str() {
                    "skip" | "skip_and_log" => ChallengePolicy::SkipAndLog,
                    "quarantine" | "quarantine_and_skip" => ChallengePolicy::QuarantineAndSkip,
                    "circuit_break" | "circuit_break_domain" => ChallengePolicy::CircuitBreakDomain,
                    "pause" => ChallengePolicy::Pause,
                    "abort" => ChallengePolicy::Abort,
                    other => {
                        return Err(RustScrapyError::InvalidSetting {
                            key: key.to_string(),
                            reason: format!("unknown challenge_policy '{other}'"),
                        });
                    }
                };
            }
            "challenge_circuit_breaker_threshold" => {
                self.challenge_circuit_breaker_threshold = value
                    .parse::<u32>()
                    .map_err(|err| RustScrapyError::InvalidSetting {
                        key: key.to_string(),
                        reason: err.to_string(),
                    })?
                    .max(1);
            }
            "challenge_quarantine_path" => {
                self.challenge_quarantine_path = if value.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(value))
                };
            }
            "deltafetch_path" => {
                self.deltafetch_path = if value.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(value))
                };
            }
            "item_schema_path" => {
                self.item_schema_path = if value.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(value))
                };
            }
            "kv_store_dir" => {
                self.kv_store_dir = if value.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(value))
                };
            }
            "max_total_bytes" => self.max_total_bytes = parse_u64(value)?,
            "default_domain_pages" => self.default_domain_pages = parse_u64(value)?,
            "jobdir" => {
                self.jobdir = if value.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(value))
                };
            }
            "closespider_itemcount" => self.closespider_itemcount = parse_u64(value)?,
            "closespider_pagecount" => self.closespider_pagecount = parse_u64(value)?,
            "closespider_errorcount" => self.closespider_errorcount = parse_u64(value)?,
            "closespider_timeout" | "closespider_timeout_secs" => {
                self.closespider_timeout_secs = parse_u64(value)?;
            }
            "dupefilter_backend" => {
                self.dupefilter_backend = match value.to_ascii_lowercase().as_str() {
                    "hashset" | "exact" => DupeFilterBackend::HashSet,
                    "bloom" => DupeFilterBackend::Bloom,
                    other => {
                        return Err(RustScrapyError::InvalidSetting {
                            key: key.to_string(),
                            reason: format!("unknown dupefilter_backend '{other}'"),
                        });
                    }
                };
            }
            "bloom_expected_items" => self.bloom_expected_items = parse_usize(value)?.max(16),
            "bloom_fp_rate" => self.bloom_fp_rate = parse_f64(value)?.clamp(1e-7, 0.5),
            "keep_fragments" => self.keep_fragments = parse_bool(value)?,
            "cdp_endpoint" => {
                self.cdp_endpoint = if value.is_empty() {
                    None
                } else {
                    Some(value.to_string())
                };
            }
            "webhook_url" => {
                self.webhook_url = if value.is_empty() {
                    None
                } else {
                    Some(value.to_string())
                };
            }
            "webhook_batch_size" => self.webhook_batch_size = parse_usize(value)?.max(1),
            "required_fields" => self.required_fields = split_csv(value),
            "drop_duplicate_item_fields" => self.drop_duplicate_item_fields = split_csv(value),
            "trim_whitespace" => self.trim_whitespace = parse_bool(value)?,
            "log_level" | "gos_log_level" => self.log_level = value.to_ascii_lowercase(),
            _ => {
                self.custom.insert(norm, value.to_string());
            }
        }
        Ok(())
    }

    /// Reads a setting value by key as a display string (safe: redacts proxy credentials).
    pub fn get_str_redacted(&self, key: &str) -> Option<String> {
        let norm = key.trim().to_ascii_lowercase();
        let val = match norm.as_str() {
            "bot_name" => self.bot_name.clone(),
            "user_agent" => self.user_agent.clone(),
            "concurrent_requests" => self.concurrent_requests.to_string(),
            "concurrent_requests_per_domain" => self.concurrent_requests_per_domain.to_string(),
            "download_delay_ms" => self.download_delay_ms.to_string(),
            "download_delay" => format!("{:.3}", self.download_delay_ms as f64 / 1000.0),
            "randomize_download_delay" => self.randomize_download_delay.to_string(),
            "download_timeout_secs" | "download_timeout" => self.download_timeout_secs.to_string(),
            "max_response_bytes" => self.max_response_bytes.to_string(),
            "robotstxt_obey" => self.robotstxt_obey.to_string(),
            "depth_limit" => self.depth_limit.to_string(),
            "depth_priority" => self.depth_priority.to_string(),
            "urllength_limit" | "url_length_limit" => self.url_length_limit.to_string(),
            "allowed_domains" => self.allowed_domains.join(","),
            "allow_private_ips" => self.allow_private_ips.to_string(),
            "retry_enabled" => self.retry_enabled.to_string(),
            "retry_times" => self.retry_times.to_string(),
            "redirect_enabled" => self.redirect_enabled.to_string(),
            "redirect_max_times" => self.redirect_max_times.to_string(),
            "cookies_enabled" => self.cookies_enabled.to_string(),
            "autothrottle_enabled" => self.autothrottle_enabled.to_string(),
            "httpcache_enabled" => self.httpcache_enabled.to_string(),
            "dupefilter_backend" => format!("{:?}", self.dupefilter_backend),
            "challenge_policy" => format!("{:?}", self.challenge_policy),
            "proxies" => self
                .proxies
                .iter()
                .map(|p| {
                    url::Url::parse(p)
                        .map(|u| crate::security::redact_url_userinfo(&u))
                        .unwrap_or_else(|_| "<invalid-proxy>".to_string())
                })
                .collect::<Vec<_>>()
                .join(","),
            "log_level" => self.log_level.clone(),
            other => self.custom.get(other)?.clone(),
        };
        Some(val)
    }

    /// Builds a `SecurityPolicy` derived from these settings.
    pub fn security_policy(&self) -> crate::security::SecurityPolicy {
        crate::security::SecurityPolicy {
            allow_private_ips: self.allow_private_ips,
            allow_http: self.allow_http,
            max_response_bytes: self.max_response_bytes,
            max_redirects: self.redirect_max_times,
            max_url_length: self.url_length_limit,
            allowed_ports: Vec::new(),
        }
    }

    /// Builds a `RetryPolicy` derived from these settings.
    pub fn retry_policy(&self) -> crate::retry::RetryPolicy {
        crate::retry::RetryPolicy {
            enabled: self.retry_enabled,
            max_retries: self.retry_times,
            retry_http_codes: self.retry_http_codes.clone(),
            ..Default::default()
        }
    }

    /// Builds an `AutoThrottleConfig` derived from these settings.
    pub fn autothrottle_config(&self) -> crate::throttle::AutoThrottleConfig {
        crate::throttle::AutoThrottleConfig {
            enabled: self.autothrottle_enabled,
            start_delay: Duration::from_millis(self.autothrottle_start_delay_ms),
            max_delay: Duration::from_millis(self.autothrottle_max_delay_ms),
            target_concurrency: self.autothrottle_target_concurrency,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_override_and_redaction() {
        let mut s = Settings::default();
        s.apply_override("CONCURRENT_REQUESTS=32").expect("ok");
        s.apply_override("ROBOTSTXT_OBEY=false").expect("ok");
        s.apply_override("DOWNLOAD_DELAY=0.5").expect("ok");
        s.apply_override("PROXIES=http://user:secret@proxy.example.com:8080")
            .expect("ok");
        assert_eq!(s.concurrent_requests, 32);
        assert!(!s.robotstxt_obey);
        assert_eq!(s.download_delay_ms, 500);
        let shown = s.get_str_redacted("proxies").expect("proxies");
        assert!(!shown.contains("secret"));
        assert!(shown.contains("proxy.example.com:8080"));
    }

    #[test]
    fn settings_parse_toml_table_or_flat() {
        let flat = Settings::from_toml_str("bot_name = \"demo\"\nconcurrent_requests = 4\n").expect("flat");
        assert_eq!(flat.bot_name, "demo");
        assert_eq!(flat.concurrent_requests, 4);

        let wrapped =
            Settings::from_toml_str("[settings]\nbot_name = \"wrap\"\nautothrottle_enabled = true\n").expect("wrap");
        assert_eq!(wrapped.bot_name, "wrap");
        assert!(wrapped.autothrottle_enabled);
    }
}
