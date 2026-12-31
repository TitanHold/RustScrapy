//! SSRF protections, scheme validation, and ethical challenge-detection policies.
//!
//! RustScrapy never solves CAPTCHAs or bypasses anti-bot challenges. Instead,
//! `detect_challenge` flags likely challenge/block responses so operators can
//! enforce an explicit policy (`SkipAndLog`, `Pause`, or `Abort`).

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
                if !self.allow_private_ips
                    && (d == "localhost"
                        || d.ends_with(".localhost")
                        || d.ends_with(".local")
                        || d.ends_with(".internal")
                        || d == "metadata.google.internal")
                {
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

fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
        // 0.0.0.0/8 ("this network")
        || oct[0] == 0
        // 100.64.0.0/10 (CGNAT RFC 6598)
        || (oct[0] == 100 && (64..=127).contains(&oct[1]))
        // 198.18.0.0/15 (benchmarking RFC 2544)
        || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
        // 240.0.0.0/4 (reserved)
        || oct[0] >= 240
}

fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_non_public_ipv4(mapped);
    }
    let segs = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Unique Local Addresses fc00::/7 (includes AWS IPv6 metadata fd00:ec2::254)
        || (segs[0] & 0xfe00) == 0xfc00
        // Link-local unicast fe80::/10
        || (segs[0] & 0xffc0) == 0xfe80
        // Documentation 2001:db8::/32
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
}

/// Removes username and password from a URL before logging or displaying.
pub fn redact_url_userinfo(url: &Url) -> String {
    let mut copy = url.clone();
    let _ = copy.set_username("");
    let _ = copy.set_password(None);
    copy.to_string()
}

/// Policy enforced when `ChallengeGuardMiddleware` detects a bot challenge or rate-limit block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengePolicy {
    /// Drop the response, emit a signal, and continue crawling remaining URLs.
    #[default]
    SkipAndLog,
    /// Pause the crawl so an operator can review the target manually.
    Pause,
    /// Immediately abort the crawl with an error.
    Abort,
}

/// Result of inspecting a response for anti-bot / rate-limit / challenge pages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeDetection {
    pub kind: String,
    pub reason: String,
}

/// Detects common HTTP rate-limit or human-verification challenge responses.
///
/// Detection is used strictly to **halt, pause, or skip** — never to solve or bypass.
pub fn detect_challenge(resp: &Response) -> Option<ChallengeDetection> {
    if resp.status == 429 {
        return Some(ChallengeDetection {
            kind: "rate_limit".to_string(),
            reason: "HTTP 429 Too Many Requests".to_string(),
        });
    }
    if resp
        .headers
        .get("cf-mitigated")
        .is_some_and(|v| v.eq_ignore_ascii_case("challenge"))
    {
        return Some(ChallengeDetection {
            kind: "cloudflare_challenge".to_string(),
            reason: "cf-mitigated: challenge header".to_string(),
        });
    }
    if matches!(resp.status, 403 | 503) {
        let sample = &resp.text()[..resp.text().len().min(8192)];
        let lower = sample.to_ascii_lowercase();
        const MARKERS: &[(&str, &str)] = &[
            ("cf-turnstile", "Cloudflare Turnstile widget"),
            ("cf-challenge-running", "Cloudflare interstitial challenge"),
            ("g-recaptcha", "reCAPTCHA challenge"),
            ("h-captcha", "hCaptcha challenge"),
            ("attention required! | cloudflare", "Cloudflare block page"),
            ("just a moment...", "browser verification interstitial"),
            ("verify you are human", "human verification prompt"),
        ];
        for (needle, desc) in MARKERS {
            if lower.contains(needle) {
                return Some(ChallengeDetection {
                    kind: "challenge_interstitial".to_string(),
                    reason: format!("HTTP {} containing {desc}", resp.status),
                });
            }
        }
    }
    None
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
    fn detect_challenge_flags_429_and_interstitials() {
        let req = Request::get("https://example.com/").expect("req");
        let r429 = Response::new(req.url.clone(), 429, Headers::new(), b"slow down".to_vec(), req.clone());
        assert_eq!(detect_challenge(&r429).expect("detected").kind, "rate_limit");

        let mut h = Headers::new();
        h.insert("content-type", "text/html");
        let r403 = Response::new(
            req.url.clone(),
            403,
            h,
            b"<title>Just a moment...</title><div class=\"cf-turnstile\"></div>".to_vec(),
            req.clone(),
        );
        assert_eq!(
            detect_challenge(&r403).expect("detected").kind,
            "challenge_interstitial"
        );

        let r200 = Response::from_html("https://example.com/", "<p>ok</p>").expect("ok");
        assert!(detect_challenge(&r200).is_none());
    }
}
