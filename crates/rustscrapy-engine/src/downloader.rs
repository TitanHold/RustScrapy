//! SSRF-safe async HTTP downloader powered by `reqwest` + `rustls` (`ring`).
//!
//! Enforces `SecurityPolicy` before every request and on every manual redirect hop,
//! resolves DNS and rejects non-public IPs when `!allow_private_ips`, caps streamed
//! response body size mid-flight, and caches per-proxy HTTP clients.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{Client, Proxy, redirect::Policy as RedirectPolicy};
use rustscrapy_core::url_util::{domain_of, is_domain_allowed, resolve_url};
use rustscrapy_core::{Body, Headers, Method, Request, Response, RustScrapyError, SecurityPolicy};
use tokio::sync::Mutex;
use url::{Host, Url};

use crate::error::{EngineError, Result};

/// Maximum cached per-proxy HTTP clients held by [`HttpDownloader`].
pub const MAX_PROXY_CLIENTS: usize = 64;

const SENSITIVE_REDIRECT_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "cookie2",
    "x-api-key",
    "x-auth-token",
];

static CRYPTO_INIT: OnceLock<()> = OnceLock::new();

#[derive(Debug, Clone)]
struct SsrfSafeResolver {
    security: SecurityPolicy,
}

impl Resolve for SsrfSafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let security = self.security.clone();
        Box::pin(async move {
            let lookup = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?;
            let mut addrs = Vec::new();
            for addr in lookup {
                security
                    .validate_ip(addr.ip(), &host)
                    .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?;
                addrs.push(addr);
            }
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("DNS returned no addresses for '{host}'"),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// Validates a target URL's DNS resolution against `security` when `!allow_private_ips`.
pub(crate) async fn validate_target_dns(security: &SecurityPolicy, url: &Url) -> Result<()> {
    if !security.allow_private_ips
        && let Some(Host::Domain(domain)) = url.host()
    {
        let port = url.port_or_known_default().unwrap_or(80);
        let lookup = tokio::net::lookup_host((domain, port))
            .await
            .map_err(|err| EngineError::Http {
                url: url.to_string(),
                reason: format!("DNS resolution failed for '{domain}': {err}"),
            })?;
        let mut saw_any = false;
        for addr in lookup {
            saw_any = true;
            security.validate_ip(addr.ip(), url.as_str())?;
        }
        if !saw_any {
            return Err(EngineError::Http {
                url: url.to_string(),
                reason: format!("DNS returned no addresses for '{domain}'"),
            });
        }
    }
    Ok(())
}

/// Installs the `rustls` `ring` crypto provider once per process.
/// Keeps `ring` instead of `aws-lc-rs` so builds remain portable without `cmake`/`nasm`.
pub fn ensure_rustls_provider() {
    CRYPTO_INIT.get_or_init(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Async HTTP downloader with SSRF validation, manual redirect handling, and proxy pooling.
#[derive(Debug)]
pub struct HttpDownloader {
    default_client: Client,
    proxy_clients: Mutex<BTreeMap<String, Client>>,
    timeout: Duration,
    security: SecurityPolicy,
    redirect_enabled: bool,
    allowed_domains: Vec<String>,
}

impl HttpDownloader {
    /// Builds a downloader honoring `security`, `timeout`, and `redirect_enabled`.
    pub fn new(security: SecurityPolicy, timeout: Duration, redirect_enabled: bool) -> Result<Self> {
        ensure_rustls_provider();
        let default_client = build_client(timeout, None, &security)?;
        Ok(Self {
            default_client,
            proxy_clients: Mutex::new(BTreeMap::new()),
            timeout,
            security,
            redirect_enabled,
            allowed_domains: Vec::new(),
        })
    }

    /// Configures domain allowlist enforcement on every redirect hop.
    pub fn with_allowed_domains(mut self, allowed_domains: Vec<String>) -> Self {
        self.allowed_domains = allowed_domains;
        self
    }

    /// Executes `request` with SSRF checks, manual redirect following, and bounded body reading.
    pub async fn fetch(&self, request: &Request) -> Result<Response> {
        self.fetch_inner(request, self.security.max_response_bytes, &self.allowed_domains, &[])
            .await
    }

    /// Executes `request` with an explicit response byte limit (capped by `security.max_response_bytes`).
    pub async fn fetch_bounded(&self, request: &Request, max_bytes: usize) -> Result<Response> {
        let effective_max = max_bytes.min(self.security.max_response_bytes);
        self.fetch_inner(request, effective_max, &self.allowed_domains, &[])
            .await
    }

    /// Executes `request` enforcing the intersection of downloader-level and per-spider `allowed_domains` on redirect hops.
    pub async fn fetch_with_allowed_domains(&self, request: &Request, allowed_domains: &[String]) -> Result<Response> {
        self.fetch_inner(
            request,
            self.security.max_response_bytes,
            &self.allowed_domains,
            allowed_domains,
        )
        .await
    }

    async fn fetch_inner(
        &self,
        request: &Request,
        max_bytes: usize,
        downloader_allowed: &[String],
        spider_allowed: &[String],
    ) -> Result<Response> {
        let started = Instant::now();
        let mut current_url = request.url.clone();
        let mut current_method = request.method;
        let mut current_body = request.body.clone();
        let mut current_headers = request.headers.clone();
        let mut redirects_followed = 0usize;

        loop {
            self.validate_target(&current_url).await?;
            let client = self.client_for_proxy(request.proxy.as_deref()).await?;

            let req_method = match current_method {
                Method::Get => reqwest::Method::GET,
                Method::Post => reqwest::Method::POST,
                Method::Put => reqwest::Method::PUT,
                Method::Delete => reqwest::Method::DELETE,
                Method::Head => reqwest::Method::HEAD,
                Method::Options => reqwest::Method::OPTIONS,
                Method::Patch => reqwest::Method::PATCH,
            };

            let mut header_map = HeaderMap::new();
            for (name, vals) in current_headers.iter() {
                if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
                    for v in vals {
                        if let Ok(hv) = HeaderValue::from_str(v) {
                            header_map.append(hn.clone(), hv);
                        }
                    }
                }
            }

            let mut builder = client.request(req_method, current_url.clone()).headers(header_map);
            if !current_body.is_empty() && current_method != Method::Get && current_method != Method::Head {
                builder = builder.body(current_body.as_bytes().to_vec());
            }

            let resp = builder.send().await.map_err(|err| EngineError::Http {
                url: current_url.to_string(),
                reason: err.to_string(),
            })?;
            let status = resp.status().as_u16();
            let mut resp_headers = Headers::new();
            for (k, v) in resp.headers() {
                if let Ok(vs) = v.to_str() {
                    resp_headers.append(k.as_str(), vs.to_string());
                }
            }

            // Manual redirect loop so every hop re-passes SSRF / scheme / IP / origin / domain checks.
            if self.redirect_enabled
                && matches!(status, 301 | 302 | 303 | 307 | 308)
                && let Some(location) = resp_headers.get("location")
            {
                redirects_followed += 1;
                if redirects_followed > self.security.max_redirects {
                    return Err(EngineError::Redirect {
                        url: current_url.to_string(),
                        reason: format!("exceeded max redirects ({})", self.security.max_redirects),
                    });
                }
                let next_url = resolve_url(&current_url, location).ok_or_else(|| EngineError::Redirect {
                    url: current_url.to_string(),
                    reason: format!("invalid redirect location '{location}'"),
                })?;
                if !is_redirect_target_allowed(&next_url, downloader_allowed, spider_allowed) {
                    return Err(EngineError::Redirect {
                        url: next_url.to_string(),
                        reason: "redirect target outside allowed_domains".to_string(),
                    });
                }
                apply_redirect_hop(
                    &current_url,
                    &next_url,
                    status,
                    &mut current_method,
                    &mut current_body,
                    &mut current_headers,
                );
                current_url = next_url;
                continue;
            }

            let body_bytes = read_bounded_body(resp, max_bytes, &current_url).await?;
            let mut out = Response::new(current_url, status, resp_headers, body_bytes, request.clone());
            out.latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            return Ok(out);
        }
    }

    async fn validate_target(&self, url: &Url) -> Result<()> {
        self.security.validate_url(url)?;
        validate_target_dns(&self.security, url).await
    }

    async fn client_for_proxy(&self, proxy: Option<&str>) -> Result<Client> {
        let Some(proxy_url) = proxy.filter(|s| !s.trim().is_empty()) else {
            return Ok(self.default_client.clone());
        };
        validate_proxy_url(&self.security, proxy_url).await?;
        let mut pool = self.proxy_clients.lock().await;
        if let Some(existing) = pool.get(proxy_url) {
            return Ok(existing.clone());
        }
        if pool.len() >= MAX_PROXY_CLIENTS
            && let Some(evict_key) = pool.keys().next().cloned()
        {
            pool.remove(&evict_key);
        }
        let client = build_client(self.timeout, Some(proxy_url), &self.security)?;
        pool.insert(proxy_url.to_string(), client.clone());
        Ok(client)
    }
}

fn origin_key(url: &Url) -> (String, String, u16) {
    (
        url.scheme().to_ascii_lowercase(),
        domain_of(url).unwrap_or_default(),
        url.port_or_known_default().unwrap_or(0),
    )
}

fn apply_redirect_hop(
    from_url: &Url,
    to_url: &Url,
    status: u16,
    method: &mut Method,
    body: &mut Body,
    headers: &mut Headers,
) {
    let cross_origin = origin_key(from_url) != origin_key(to_url);
    let downgrade = from_url.scheme() == "https" && to_url.scheme() == "http";
    if cross_origin || downgrade {
        for name in SENSITIVE_REDIRECT_HEADERS {
            headers.remove(name);
        }
    }
    if matches!(status, 301..=303) && *method != Method::Head {
        *method = Method::Get;
        *body = Body::Empty;
        headers.remove("content-type");
        headers.remove("content-length");
    } else if matches!(status, 307 | 308) && cross_origin {
        *body = Body::Empty;
        headers.remove("content-type");
        headers.remove("content-length");
    }
}

async fn validate_proxy_url(security: &SecurityPolicy, proxy_url: &str) -> Result<()> {
    let parsed = Url::parse(proxy_url).map_err(|err| EngineError::Http {
        url: "<proxy>".to_string(),
        reason: format!("invalid proxy URL: {err}"),
    })?;
    if !matches!(parsed.scheme(), "http" | "https" | "socks5h") {
        return Err(EngineError::Http {
            url: "<proxy>".to_string(),
            reason: format!("unsupported proxy scheme '{}'", parsed.scheme()),
        });
    }
    if proxy_url.len() > security.max_url_length {
        return Err(EngineError::Core(RustScrapyError::LimitExceeded {
            resource: "proxy_url_length",
            actual: proxy_url.len(),
            max: security.max_url_length,
        }));
    }
    let port = parsed.port_or_known_default().unwrap_or(0);
    if !security.allowed_ports.is_empty() && !security.allowed_ports.contains(&port) {
        return Err(EngineError::Core(RustScrapyError::SecurityBlocked {
            target: "<proxy>".to_string(),
            reason: format!("proxy port {port} is not in allowed_ports"),
        }));
    }
    match parsed.host() {
        Some(Host::Ipv4(ip)) => security.validate_ip(std::net::IpAddr::V4(ip), "<proxy>")?,
        Some(Host::Ipv6(ip)) => security.validate_ip(std::net::IpAddr::V6(ip), "<proxy>")?,
        Some(Host::Domain(domain)) => {
            if !security.allow_private_ips && rustscrapy_core::security::is_blocked_hostname(domain) {
                return Err(EngineError::Core(RustScrapyError::SecurityBlocked {
                    target: "<proxy>".to_string(),
                    reason: format!("private/local proxy hostname '{domain}' blocked"),
                }));
            }
            validate_target_dns(security, &parsed).await?;
        }
        None => {
            return Err(EngineError::Http {
                url: "<proxy>".to_string(),
                reason: "proxy URL missing host".to_string(),
            });
        }
    }
    Ok(())
}

fn build_client(timeout: Duration, proxy_url: Option<&str>, security: &SecurityPolicy) -> Result<Client> {
    let resolver = Arc::new(SsrfSafeResolver {
        security: security.clone(),
    });
    let mut builder = Client::builder()
        .redirect(RedirectPolicy::none())
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(15)))
        .pool_max_idle_per_host(32)
        .dns_resolver(resolver);

    if let Some(p) = proxy_url {
        let parsed = Proxy::all(p).map_err(|err| EngineError::Http {
            url: "<proxy>".to_string(),
            reason: format!("invalid proxy configuration: {err}"),
        })?;
        builder = builder.proxy(parsed);
    } else {
        builder = builder.no_proxy();
    }

    builder.build().map_err(|err| EngineError::Http {
        url: "<client-init>".to_string(),
        reason: err.to_string(),
    })
}

async fn read_bounded_body(resp: reqwest::Response, max_bytes: usize, url: &Url) -> Result<Vec<u8>> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(EngineError::Core(RustScrapyError::LimitExceeded {
            resource: "response_body_bytes",
            actual: usize::try_from(cl).unwrap_or(usize::MAX),
            max: max_bytes,
        }));
    }
    let mut out = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|err| EngineError::Http {
            url: url.to_string(),
            reason: format!("stream read failed: {err}"),
        })?;
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(EngineError::Core(RustScrapyError::LimitExceeded {
                resource: "response_body_bytes",
                actual: out.len().saturating_add(chunk.len()),
                max: max_bytes,
            }));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Returns `true` when `next_url` satisfies every non-empty domain allowlist (intersection).
fn is_redirect_target_allowed(next_url: &Url, downloader_allowed: &[String], spider_allowed: &[String]) -> bool {
    let ok_downloader = downloader_allowed.is_empty() || is_domain_allowed(next_url, downloader_allowed);
    let ok_spider = spider_allowed.is_empty() || is_domain_allowed(next_url, spider_allowed);
    ok_downloader && ok_spider
}

/// Helper converting an `Arc<HttpDownloader>` target to clean trait usage.
#[allow(dead_code)]
fn _assert_send_sync() {
    fn check<T: Send + Sync>() {}
    check::<Arc<HttpDownloader>>();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_strips_credentials_and_rewrites_methods() {
        let from = Url::parse("https://a.example.com/login").expect("url");
        let cross = Url::parse("https://b.example.com/next").expect("url");
        let down = Url::parse("http://a.example.com/next").expect("url");

        let mut hdrs = Headers::new();
        for name in SENSITIVE_REDIRECT_HEADERS {
            hdrs.insert(*name, "secret");
        }
        hdrs.insert("content-type", "application/json");
        hdrs.insert("content-length", "4");
        let mut method = Method::Post;
        let mut body = Body::Bytes(b"{  }".to_vec());
        apply_redirect_hop(&from, &cross, 303, &mut method, &mut body, &mut hdrs);
        assert_eq!(method, Method::Get);
        assert!(body.is_empty());
        for name in SENSITIVE_REDIRECT_HEADERS {
            assert!(!hdrs.contains(name), "expected stripped: {name}");
        }
        assert!(!hdrs.contains("content-type"));
        assert!(!hdrs.contains("content-length"));

        let mut hdrs2 = Headers::new();
        hdrs2.insert("authorization", "Bearer tok");
        hdrs2.insert("content-type", "text/plain");
        let mut m2 = Method::Post;
        let mut b2 = Body::Bytes(b"payload".to_vec());
        apply_redirect_hop(&from, &down, 307, &mut m2, &mut b2, &mut hdrs2);
        assert_eq!(m2, Method::Post);
        assert!(b2.is_empty());
        assert!(!hdrs2.contains("authorization"));
        assert!(!hdrs2.contains("content-type"));
    }

    #[tokio::test]
    async fn proxy_url_validation_blocks_private_and_bad_schemes() {
        let sec = SecurityPolicy::default();
        assert!(validate_proxy_url(&sec, "http://127.0.0.1:8080").await.is_err());
        assert!(validate_proxy_url(&sec, "file:///etc/passwd").await.is_err());
        assert!(validate_proxy_url(&sec, "socks4://93.184.216.34:1080").await.is_err());
        assert!(
            validate_proxy_url(&sec, "http://user:pass@93.184.216.34:8080")
                .await
                .is_ok()
        );
    }

    #[test]
    fn redirect_domain_allowlists_intersect_when_both_non_empty() {
        let a = Url::parse("https://a.example.com/page").expect("url");
        let b = Url::parse("https://b.example.com/page").expect("url");
        let c = Url::parse("https://c.example.org/page").expect("url");
        let dl = vec!["a.example.com".to_string(), "b.example.com".to_string()];
        let sp = vec!["b.example.com".to_string(), "c.example.org".to_string()];

        assert!(!is_redirect_target_allowed(&a, &dl, &sp));
        assert!(is_redirect_target_allowed(&b, &dl, &sp));
        assert!(!is_redirect_target_allowed(&c, &dl, &sp));
        assert!(is_redirect_target_allowed(&a, &dl, &[]));
        assert!(is_redirect_target_allowed(&c, &[], &sp));
        assert!(is_redirect_target_allowed(&c, &[], &[]));
    }
}
