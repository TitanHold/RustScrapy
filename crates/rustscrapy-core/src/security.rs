//! SSRF protections, scheme validation, ethical challenge/WAF classification,
//! and per-domain circuit breaking.
//!
//! RustScrapy **never** solves CAPTCHAs, bypasses Cloudflare Turnstile/reCAPTCHA/hCaptcha/
//! Altcha/PoW challenges, waits out anti-bot interstitials, or spoofs browser/TLS fingerprints.
//! Instead, [`detect_challenge`] identifies and classifies blockers so operators can enforce
//! explicit policies (`SkipAndLog`, `QuarantineAndSkip`, `CircuitBreakDomain`, `Pause`, or `Abort`)
//! and export blocked URLs for manual review or official API migration.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::error::{Result, RustScrapyError};
use crate::http::Response;

/// Security guardrails applied to every outbound request and redirect hop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityPolicy {
    /// Allow requests to loopback, RFC 1918 private, and link-local IP addresses.
    /// Defaults to `false` (fail-closed against SSRF).
    pub allow_private_ips: bool,
    /// Allow plain `http://` in addition to `https://`.
    pub allow_http: bool,
    /// Maximum allowed response body size in bytes (default: 16 MiB).
    pub max_response_bytes: usize,
    /// Maximum allowed HTTP redirects per request (default: 10).
    pub max_redirects: usize,
    /// Maximum allowed URL byte length (default: 2083).
    pub max_url_length: usize,
    /// Optional explicit port allowlist; empty allows standard HTTP/HTTPS and valid ports.
    pub allowed_ports: Vec<u16>,
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self {
            allow_private_ips: false,
            allow_http: true,
            max_response_bytes: 16 * 1024 * 1024,
            max_redirects: 10,
            max_url_length: crate::url_util::DEFAULT_MAX_URL_LENGTH,
            allowed_ports: Vec::new(),
        }
    }
}

impl SecurityPolicy {
    /// Permissive policy suitable strictly for in-process loopback tests and local benchmarks.
    pub fn for_local_tests() -> Self {
        Self {
            allow_private_ips: true,
            ..Self::default()
        }
    }

    /// Validates a URL's scheme, length, port, and literal IP (if present).
    pub fn validate_url(&self, url: &Url) -> Result<()> {
        let s = url.as_str();
        if s.len() > self.max_url_length {
            return Err(RustScrapyError::LimitExceeded {
                resource: "url_length",
                actual: s.len(),
                max: self.max_url_length,
            });
        }
        match url.scheme() {
            "https" => {}
            "http" if self.allow_http => {}
            other => {
                return Err(RustScrapyError::SecurityBlocked {
                    target: s.to_string(),
                    reason: format!("scheme '{other}' is disallowed by policy"),
                });
            }
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(RustScrapyError::SecurityBlocked {
                target: redact_url_userinfo(url),
                reason: "embedded URL userinfo credentials are disallowed".to_string(),
            });
        }
        let port = url.port_or_known_default().unwrap_or(0);
        if !self.allowed_ports.is_empty() && !self.allowed_ports.contains(&port) {
            return Err(RustScrapyError::SecurityBlocked {
                target: s.to_string(),
                reason: format!("port {port} is not in allowed_ports"),
            });
        }
        match url.host() {
            Some(Host::Ipv4(ip)) => self.validate_ip(IpAddr::V4(ip), s)?,
            Some(Host::Ipv6(ip)) => self.validate_ip(IpAddr::V6(ip), s)?,
            Some(Host::Domain(domain)) => {
                let d = domain.trim_end_matches('.').to_ascii_lowercase();
                if !self.allow_private_ips && is_blocked_hostname(&d) {
                    return Err(RustScrapyError::SecurityBlocked {
                        target: s.to_string(),
                        reason: format!("private/local hostname '{d}' blocked"),
                    });
                }
            }
            None => {
                return Err(RustScrapyError::InvalidUrl {
                    url: s.to_string(),
                    reason: "missing host".to_string(),
                });
            }
        }
        Ok(())
    }

    /// Validates a resolved socket IP address against SSRF rules.
    pub fn validate_ip(&self, ip: IpAddr, target: &str) -> Result<()> {
        if self.allow_private_ips {
            return Ok(());
        }
        if is_non_public_ip(ip) {
            return Err(RustScrapyError::SecurityBlocked {
                target: target.to_string(),
                reason: format!("non-public IP address '{ip}' blocked by SSRF policy"),
            });
        }
        Ok(())
    }
}

/// Returns `true` if `ip` is non-global / internal / metadata / reserved.
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => is_non_public_ipv6(v6),
    }
}

/// Returns `true` if a lowercased, trailing-dot-trimmed hostname targets local/metadata space.
pub fn is_blocked_hostname(host: &str) -> bool {
    let d = host.trim_end_matches('.').to_ascii_lowercase();
    d == "localhost"
        || d.ends_with(".localhost")
        || d == "localhost.localdomain"
        || d.ends_with(".localdomain")
        || d.ends_with(".local")
        || d.ends_with(".internal")
        || d.ends_with(".arpa")
        || d == "metadata.google.internal"
        || d == "metadata.goog"
        || d == "metadata"
        || d == "instance-data"
        || d == "ip6-localhost"
        || d == "ip6-loopback"
}

fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
        || oct[0] == 0
        || (oct[0] == 100 && (64..=127).contains(&oct[1]))
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)
        || (oct[0] == 192 && oct[1] == 88 && oct[2] == 99)
        || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
        || oct[0] >= 240
}

fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_non_public_ipv4(mapped);
    }
    let segs = ip.segments();
    // 6to4 (2002::/16): extract embedded IPv4 address and enforce IPv4 SSRF checks.
    if segs[0] == 0x2002 {
        let hi = segs[1].to_be_bytes();
        let lo = segs[2].to_be_bytes();
        let embedded = Ipv4Addr::new(hi[0], hi[1], lo[0], lo[1]);
        return is_non_public_ipv4(embedded);
    }
    let is_v4_compat = segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0;
    let is_nat64_well_known =
        segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0;
    let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
    let is_siit_v4_translated =
        segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0xffff && segs[5] == 0;
    let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
    let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
    let is_discard_only = segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
    let is_benchmark = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0;
    let is_orchid = segs[0] == 0x2001 && ((segs[1] & 0xfff0) == 0x0010 || (segs[1] & 0xfff0) == 0x0020);
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_v4_compat
        || is_nat64_well_known
        || is_nat64_local
        || is_siit_v4_translated
        || is_teredo
        || is_site_local
        || is_discard_only
        || is_benchmark
        || is_orchid
        || (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
}

/// Removes username and password from a URL before logging or displaying.
pub fn redact_url_userinfo(url: &Url) -> String {
    let mut copy = url.clone();
    let _ = copy.set_username("");
    let _ = copy.set_password(None);
    copy.to_string()
}

/// Policy enforced when `ChallengeGuardMiddleware` detects a WAF block, CAPTCHA, or rate limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengePolicy {
    /// Drop the response, emit a signal, and continue crawling remaining URLs.
    #[default]
    SkipAndLog,
    /// Record the blocked URL to the quarantine JSONL report and continue with other URLs.
    QuarantineAndSkip,
    /// Record the blocked URL and trip the per-domain circuit breaker once threshold is reached.
    CircuitBreakDomain,
    /// Pause the crawl so an operator can review the target manually.
    Pause,
    /// Immediately abort the crawl with an error.
    Abort,
}

/// Vendor / protection platform identified on a blocked or challenged HTTP response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeVendor {
    Cloudflare,
    Turnstile,
    ReCaptcha,
    HCaptcha,
    AwsWaf,
    DataDome,
    Akamai,
    PerimeterX,
    Arkose,
    Fastly,
    Altcha,
    AuthWall,
    RateLimit,
    Unknown,
}

impl ChallengeVendor {
    /// Stable lowercase identifier used in JSONL reports and telemetry maps.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::Turnstile => "turnstile",
            Self::ReCaptcha => "recaptcha",
            Self::HCaptcha => "hcaptcha",
            Self::AwsWaf => "aws_waf",
            Self::DataDome => "datadome",
            Self::Akamai => "akamai",
            Self::PerimeterX => "perimeterx",
            Self::Arkose => "arkose",
            Self::Fastly => "fastly",
            Self::Altcha => "altcha",
            Self::AuthWall => "auth_wall",
            Self::RateLimit => "rate_limit",
            Self::Unknown => "unknown",
        }
    }
}

/// High-level blocker category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeKind {
    RateLimit,
    ManagedChallenge,
    Captcha,
    ProofOfWork,
    WafBlock,
    AuthRequired,
}

/// Detection confidence level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeConfidence {
    /// Confirmed via authoritative response header (e.g. `cf-mitigated`, `x-amzn-waf-action`, HTTP 429/401).
    High,
    /// Matched well-known HTML/script widget markers on a 403/503/202 page.
    Medium,
    /// Heuristic text indicator only.
    Low,
}

/// Safe, compliant next step recommended for an operator encountering a blocker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendedAction {
    /// Honor `Retry-After` and reduce concurrency / enable `AutoThrottle`.
    BackoffAndThrottle,
    /// Halt crawling this endpoint and review manually or request official API access.
    ManualReviewOrApi,
    /// Stop crawling this domain to respect access controls.
    StopDomain,
    /// Target requires operator-supplied authentication credentials.
    ProvideAuthorizedCredentials,
}

/// Structured classification result produced by [`detect_challenge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeDetection {
    pub vendor: ChallengeVendor,
    pub kind: String,
    pub category: ChallengeKind,
    pub confidence: ChallengeConfidence,
    pub reason: String,
    pub ray_id: Option<String>,
    pub retry_after_secs: Option<u64>,
    pub evidence: Vec<String>,
    pub recommended_action: RecommendedAction,
}

/// Structured dead-letter / quarantine record emitted when a URL is blocked or circuit-broken.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedUrlRecord {
    pub timestamp_unix_ms: i64,
    pub url: String,
    pub domain: String,
    pub status: u16,
    pub vendor: ChallengeVendor,
    pub category: ChallengeKind,
    pub confidence: ChallengeConfidence,
    pub reason: String,
    pub ray_id: Option<String>,
    pub retry_after_secs: Option<u64>,
    pub evidence: Vec<String>,
    pub recommended_action: RecommendedAction,
    pub circuit_broken: bool,
}

/// Detects rate limits, WAF blocks, CAPTCHA widgets, proof-of-work gates, and auth walls.
///
/// Detection is strictly defensive — used to **report, quarantine, pause, circuit-break, or stop**,
/// never to solve or bypass any protection.
pub fn detect_challenge(resp: &Response) -> Option<ChallengeDetection> {
    let ray_id = resp
        .headers
        .get("cf-ray")
        .or_else(|| resp.headers.get("x-fastly-request-id"))
        .or_else(|| resp.headers.get("x-amz-cf-id"))
        .map(str::to_string);
    let retry_after_secs = crate::retry::RetryPolicy::parse_retry_after(resp.headers.get("retry-after"));

    // 1. Authoritative HTTP 429 Too Many Requests
    if resp.status == 429 {
        let mut evidence = vec!["status:429".to_string()];
        let vendor = if resp.headers.contains("cf-ray") {
            evidence.push("header:cf-ray".to_string());
            ChallengeVendor::Cloudflare
        } else if resp.headers.contains("x-fastly-request-id") {
            evidence.push("header:x-fastly-request-id".to_string());
            ChallengeVendor::Fastly
        } else {
            ChallengeVendor::RateLimit
        };
        if retry_after_secs.is_some() {
            evidence.push("header:retry-after".to_string());
        }
        return Some(ChallengeDetection {
            vendor,
            kind: "rate_limit".to_string(),
            category: ChallengeKind::RateLimit,
            confidence: ChallengeConfidence::High,
            reason: "HTTP 429 Too Many Requests".to_string(),
            ray_id,
            retry_after_secs,
            evidence,
            recommended_action: RecommendedAction::BackoffAndThrottle,
        });
    }

    // 2. Authoritative HTTP 401 Unauthorized auth wall
    if resp.status == 401 {
        let mut evidence = vec!["status:401".to_string()];
        if resp.headers.contains("www-authenticate") {
            evidence.push("header:www-authenticate".to_string());
        }
        return Some(ChallengeDetection {
            vendor: ChallengeVendor::AuthWall,
            kind: "auth_required".to_string(),
            category: ChallengeKind::AuthRequired,
            confidence: ChallengeConfidence::High,
            reason: "HTTP 401 authentication required".to_string(),
            ray_id,
            retry_after_secs,
            evidence,
            recommended_action: RecommendedAction::ProvideAuthorizedCredentials,
        });
    }

    // 3. Authoritative Cloudflare `cf-mitigated: challenge`
    if resp
        .headers
        .get("cf-mitigated")
        .is_some_and(|v| v.eq_ignore_ascii_case("challenge"))
    {
        return Some(ChallengeDetection {
            vendor: ChallengeVendor::Cloudflare,
            kind: "cloudflare_challenge".to_string(),
            category: ChallengeKind::ManagedChallenge,
            confidence: ChallengeConfidence::High,
            reason: "cf-mitigated: challenge header".to_string(),
            ray_id,
            retry_after_secs,
            evidence: vec!["header:cf-mitigated=challenge".to_string()],
            recommended_action: RecommendedAction::ManualReviewOrApi,
        });
    }

    // 4. Authoritative AWS WAF `x-amzn-waf-action`
    if let Some(action) = resp.headers.get("x-amzn-waf-action") {
        let a = action.trim().to_ascii_lowercase();
        if matches!(a.as_str(), "block" | "challenge" | "captcha") {
            let category = match a.as_str() {
                "captcha" => ChallengeKind::Captcha,
                "challenge" => ChallengeKind::ManagedChallenge,
                _ => ChallengeKind::WafBlock,
            };
            return Some(ChallengeDetection {
                vendor: ChallengeVendor::AwsWaf,
                kind: format!("aws_waf_{a}"),
                category,
                confidence: ChallengeConfidence::High,
                reason: format!("x-amzn-waf-action: {a}"),
                ray_id,
                retry_after_secs,
                evidence: vec![format!("header:x-amzn-waf-action={a}")],
                recommended_action: if a == "block" {
                    RecommendedAction::StopDomain
                } else {
                    RecommendedAction::ManualReviewOrApi
                },
            });
        }
    }

    // 5. Authoritative DataDome header on block status
    if matches!(resp.status, 403 | 401 | 503)
        && (resp.headers.contains("x-datadome") || resp.headers.contains("x-datadomeresponse"))
    {
        return Some(ChallengeDetection {
            vendor: ChallengeVendor::DataDome,
            kind: "datadome_challenge".to_string(),
            category: ChallengeKind::Captcha,
            confidence: ChallengeConfidence::High,
            reason: format!("HTTP {} with DataDome header", resp.status),
            ray_id,
            retry_after_secs,
            evidence: vec!["header:x-datadome".to_string()],
            recommended_action: RecommendedAction::ManualReviewOrApi,
        });
    }

    // 6. Authoritative PerimeterX / HUMAN Security headers on block status
    if matches!(resp.status, 403 | 503) {
        let px_hdr = resp
            .headers
            .iter()
            .find(|(k, _)| k.starts_with("x-px-"))
            .map(|(k, _)| k.to_string());
        if let Some(hname) = px_hdr {
            return Some(ChallengeDetection {
                vendor: ChallengeVendor::PerimeterX,
                kind: "perimeterx_block".to_string(),
                category: ChallengeKind::WafBlock,
                confidence: ChallengeConfidence::High,
                reason: format!("HTTP {} with PerimeterX header '{hname}'", resp.status),
                ray_id,
                retry_after_secs,
                evidence: vec![format!("header:{hname}")],
                recommended_action: RecommendedAction::StopDomain,
            });
        }
    }

    // 7. Bounded body signature inspection on challenge/block status codes (403, 503, 202).
    if matches!(resp.status, 403 | 503 | 202) {
        let text = resp.text();
        let end = crate::sanitize::floor_char_boundary(text, 16_384);
        let lower = text[..end].to_ascii_lowercase();

        const BODY_SIGNATURES: &[(
            &str,
            ChallengeVendor,
            ChallengeKind,
            ChallengeConfidence,
            &str,
            RecommendedAction,
        )] = &[
            (
                "challenges.cloudflare.com/turnstile",
                ChallengeVendor::Turnstile,
                ChallengeKind::Captcha,
                ChallengeConfidence::Medium,
                "Cloudflare Turnstile script",
                RecommendedAction::ManualReviewOrApi,
            ),
            (
                "cf-turnstile",
                ChallengeVendor::Turnstile,
                ChallengeKind::Captcha,
                ChallengeConfidence::Medium,
                "Cloudflare Turnstile widget",
                RecommendedAction::ManualReviewOrApi,
            ),
            (
                "cf-challenge-running",
                ChallengeVendor::Cloudflare,
                ChallengeKind::ManagedChallenge,
                ChallengeConfidence::Medium,
                "Cloudflare interstitial challenge",
                RecommendedAction::ManualReviewOrApi,
            ),
            (
                "attention required! | cloudflare",
                ChallengeVendor::Cloudflare,
                ChallengeKind::WafBlock,
                ChallengeConfidence::Medium,
                "Cloudflare WAF block page",
                RecommendedAction::StopDomain,
            ),
            (
                "www.google.com/recaptcha",
                ChallengeVendor::ReCaptcha,
                ChallengeKind::Captcha,
                ChallengeConfidence::Medium,
                "Google reCAPTCHA script",
                RecommendedAction::ManualReviewOrApi,
            ),
            (
                "g-recaptcha",
                ChallengeVendor::ReCaptcha,
                ChallengeKind::Captcha,
                ChallengeConfidence::Medium,
                "Google reCAPTCHA widget",
                RecommendedAction::ManualReviewOrApi,
            ),
            (
                "js.hcaptcha.com",
                ChallengeVendor::HCaptcha,
                ChallengeKind::Captcha,
                ChallengeConfidence::Medium,
                "hCaptcha script",
                RecommendedAction::ManualReviewOrApi,
            ),
            (
                "h-captcha",
                ChallengeVendor::HCaptcha,
                ChallengeKind::Captcha,
                ChallengeConfidence::Medium,
                "hCaptcha widget",
                RecommendedAction::ManualReviewOrApi,
            ),
            (
                "altcha-widget",
                ChallengeVendor::Altcha,
                ChallengeKind::ProofOfWork,
                ChallengeConfidence::Medium,
                "Altcha proof-of-work widget",
                RecommendedAction::ManualReviewOrApi,
            ),
            (
                "client-api.arkoselabs.com",
                ChallengeVendor::Arkose,
                ChallengeKind::Captcha,
                ChallengeConfidence::Medium,
                "Arkose Labs / FunCaptcha script",
                RecommendedAction::ManualReviewOrApi,
            ),
            (
                "geo.captcha-delivery.com",
                ChallengeVendor::DataDome,
                ChallengeKind::Captcha,
                ChallengeConfidence::Medium,
                "DataDome captcha delivery endpoint",
                RecommendedAction::ManualReviewOrApi,
            ),
            (
                "awswafintegration",
                ChallengeVendor::AwsWaf,
                ChallengeKind::ManagedChallenge,
                ChallengeConfidence::Medium,
                "AWS WAF browser challenge",
                RecommendedAction::ManualReviewOrApi,
            ),
            (
                "access denied",
                ChallengeVendor::Akamai,
                ChallengeKind::WafBlock,
                ChallengeConfidence::Low,
                "potential Akamai/WAF access denied page",
                RecommendedAction::StopDomain,
            ),
            (
                "just a moment...",
                ChallengeVendor::Cloudflare,
                ChallengeKind::ManagedChallenge,
                ChallengeConfidence::Medium,
                "browser verification interstitial",
                RecommendedAction::ManualReviewOrApi,
            ),
            (
                "verify you are human",
                ChallengeVendor::Unknown,
                ChallengeKind::Captcha,
                ChallengeConfidence::Low,
                "human verification prompt",
                RecommendedAction::ManualReviewOrApi,
            ),
        ];

        for (needle, vendor, category, confidence, desc, rec) in BODY_SIGNATURES {
            if lower.contains(needle) {
                // Only attribute generic "access denied" to Akamai if Akamai marker is present.
                if *needle == "access denied"
                    && !lower.contains("edgesuite.net")
                    && !lower.contains("akamai")
                    && !lower.contains("reference #")
                {
                    continue;
                }
                return Some(ChallengeDetection {
                    vendor: *vendor,
                    kind: "challenge_interstitial".to_string(),
                    category: *category,
                    confidence: *confidence,
                    reason: format!("HTTP {} containing {desc}", resp.status),
                    ray_id,
                    retry_after_secs,
                    evidence: vec![format!("body:{needle}")],
                    recommended_action: *rec,
                });
            }
        }
    }

    None
}

/// Per-domain circuit breaker that stops sending requests to domains repeatedly returning
/// WAF blocks, CAPTCHAs, or challenge interstitials.
#[derive(Debug, Clone)]
pub struct DomainCircuitBreaker {
    threshold: u32,
    consecutive_blocks: BTreeMap<String, u32>,
    open_domains: BTreeMap<String, String>,
}

impl Default for DomainCircuitBreaker {
    fn default() -> Self {
        Self::new(3)
    }
}

impl DomainCircuitBreaker {
    /// Creates a circuit breaker that opens a domain after `threshold` consecutive blocks.
    pub fn new(threshold: u32) -> Self {
        Self {
            threshold: threshold.max(1),
            consecutive_blocks: BTreeMap::new(),
            open_domains: BTreeMap::new(),
        }
    }

    /// Returns the open reason if `domain` is currently circuit-broken.
    pub fn open_reason(&self, domain: &str) -> Option<&str> {
        self.open_domains.get(&domain.to_ascii_lowercase()).map(String::as_str)
    }

    /// Records a successful non-challenge response, resetting consecutive block counts.
    pub fn record_success(&mut self, domain: &str) {
        let key = domain.to_ascii_lowercase();
        if !self.open_domains.contains_key(&key) {
            self.consecutive_blocks.remove(&key);
        }
    }

    /// Records a blocker/challenge hit. Returns `true` if the circuit just tripped open.
    pub fn record_block(&mut self, domain: &str, reason: impl Into<String>) -> bool {
        let key = domain.to_ascii_lowercase();
        if self.open_domains.contains_key(&key) {
            return false;
        }
        let count = self.consecutive_blocks.entry(key.clone()).or_insert(0);
        let (next, tripped) = next_breaker_state(*count, self.threshold);
        *count = next;
        if tripped {
            self.open_domains.insert(key, reason.into());
            return true;
        }
        false
    }

    /// Returns all currently circuit-broken domains and reasons.
    pub fn open_domains(&self) -> &BTreeMap<String, String> {
        &self.open_domains
    }
}

/// Pure counter transition used by [`DomainCircuitBreaker`] (Kani-verifiable without heap maps).
fn next_breaker_state(current: u32, threshold: u32) -> (u32, bool) {
    let eff_threshold = threshold.max(1);
    let next = current.saturating_add(1);
    (next, next >= eff_threshold)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{Headers, Request};

    #[test]
    fn ssrf_blocks_private_loopback_metadata_and_mapped_v6() {
        let policy = SecurityPolicy::default();
        for url in [
            "http://127.0.0.1/",
            "http://localhost:8080/",
            "http://10.0.0.1/",
            "http://172.16.5.4/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.1/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[fd00:ec2::254]/",
            "http://metadata.google.internal/",
            "http://metadata.goog/",
            "http://metadata/",
            "http://instance-data/",
            "http://localhost.localdomain/",
            "http://svc.localdomain/",
            "http://1.0.0.127.in-addr.arpa/",
            "http://ip6-localhost/",
            "http://ip6-loopback/",
            "http://192.0.0.1/",
            "http://192.88.99.1/",
            "http://[::127.0.0.1]/",
            "http://[64:ff9b::127.0.0.1]/",
            "http://[64:ff9b:1::1]/",
            "http://[::ffff:0:127.0.0.1]/",
            "http://[2002:7f00:0001::]/",
            "http://[2002:a9fe:a9fe::]/",
            "http://[2001:0::1]/",
            "http://[fec0::1]/",
            "http://[100::1]/",
            "http://[2001:2::1]/",
            "http://[2001:10::1]/",
            "http://[2001:20::1]/",
            "http://user:pass@example.com/",
        ] {
            let parsed = Url::parse(url).expect("parse");
            assert!(policy.validate_url(&parsed).is_err(), "expected blocked: {url}");
        }
        assert!(
            policy
                .validate_url(&Url::parse("https://93.184.216.34/page").expect("parse"))
                .is_ok()
        );
        assert!(
            policy
                .validate_url(&Url::parse("https://example.com/page").expect("parse"))
                .is_ok()
        );
    }

    #[test]
    fn local_test_policy_allows_loopback() {
        let policy = SecurityPolicy::for_local_tests();
        assert!(
            policy
                .validate_url(&Url::parse("http://127.0.0.1:8080/test").expect("parse"))
                .is_ok()
        );
    }

    #[test]
    fn detect_challenge_classifies_vendors_and_headers() {
        let req = Request::get("https://example.com/").expect("req");

        let mut h429 = Headers::new();
        h429.insert("retry-after", "12");
        h429.insert("cf-ray", "abc123-YYZ");
        let r429 = Response::new(req.url.clone(), 429, h429, b"slow down".to_vec(), req.clone());
        let d429 = detect_challenge(&r429).expect("429");
        assert_eq!(d429.vendor, ChallengeVendor::Cloudflare);
        assert_eq!(d429.retry_after_secs, Some(12));
        assert_eq!(d429.ray_id.as_deref(), Some("abc123-YYZ"));
        assert_eq!(d429.recommended_action, RecommendedAction::BackoffAndThrottle);

        let mut h_waf = Headers::new();
        h_waf.insert("x-amzn-waf-action", "challenge");
        let r_waf = Response::new(req.url.clone(), 202, h_waf, b"<script></script>".to_vec(), req.clone());
        let d_waf = detect_challenge(&r_waf).expect("aws waf");
        assert_eq!(d_waf.vendor, ChallengeVendor::AwsWaf);
        assert_eq!(d_waf.category, ChallengeKind::ManagedChallenge);

        let mut h_dd = Headers::new();
        h_dd.insert("x-datadome", "protected");
        let r_dd = Response::new(req.url.clone(), 403, h_dd, b"blocked".to_vec(), req.clone());
        assert_eq!(detect_challenge(&r_dd).expect("dd").vendor, ChallengeVendor::DataDome);

        let mut h_px = Headers::new();
        h_px.insert("x-px-block-score", "100");
        let r_px = Response::new(req.url.clone(), 403, h_px, b"blocked".to_vec(), req.clone());
        assert_eq!(detect_challenge(&r_px).expect("px").vendor, ChallengeVendor::PerimeterX);

        let r_turnstile = Response::new(
            req.url.clone(),
            403,
            Headers::new(),
            b"<title>Just a moment...</title><div class=\"cf-turnstile\"></div>".to_vec(),
            req.clone(),
        );
        assert_eq!(
            detect_challenge(&r_turnstile).expect("ts").vendor,
            ChallengeVendor::Turnstile
        );

        let r_recaptcha = Response::new(
            req.url.clone(),
            403,
            Headers::new(),
            b"<div class=\"g-recaptcha\"></div>".to_vec(),
            req.clone(),
        );
        assert_eq!(
            detect_challenge(&r_recaptcha).expect("rc").vendor,
            ChallengeVendor::ReCaptcha
        );

        let r_altcha = Response::new(
            req.url.clone(),
            403,
            Headers::new(),
            b"<altcha-widget></altcha-widget>".to_vec(),
            req.clone(),
        );
        assert_eq!(
            detect_challenge(&r_altcha).expect("altcha").category,
            ChallengeKind::ProofOfWork
        );

        let r_401 = Response::new(req.url.clone(), 401, Headers::new(), b"auth".to_vec(), req);
        assert_eq!(detect_challenge(&r_401).expect("401").vendor, ChallengeVendor::AuthWall);

        let r200 = Response::from_html("https://example.com/", "<p>ok</p>").expect("ok");
        assert!(detect_challenge(&r200).is_none());
    }

    #[test]
    fn circuit_breaker_trips_and_resets() {
        let mut cb = DomainCircuitBreaker::new(2);
        assert!(!cb.record_block("a.example", "cf"));
        cb.record_success("a.example");
        assert!(!cb.record_block("a.example", "cf"));
        assert!(cb.record_block("a.example", "cf"));
        assert_eq!(cb.open_reason("a.example"), Some("cf"));
        // Stays open once tripped.
        cb.record_success("a.example");
        assert!(cb.open_reason("a.example").is_some());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(4)]
    fn proof_circuit_breaker_trips_at_threshold() {
        let current: u32 = kani::any();
        let threshold: u32 = kani::any();
        let (next, tripped) = next_breaker_state(current, threshold);
        assert!(next >= current);
        if threshold >= 1 && current >= threshold.saturating_sub(1) && current < u32::MAX {
            assert!(tripped);
        }
    }
}
