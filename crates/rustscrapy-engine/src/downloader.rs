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
use reqwest::{Client, Proxy, redirect::Policy as RedirectPolicy};
use rustscrapy_core::url_util::resolve_url;
use rustscrapy_core::{Headers, Method, Request, Response, RustScrapyError, SecurityPolicy};
use tokio::sync::Mutex;
use url::{Host, Url};

use crate::error::{EngineError, Result};

static CRYPTO_INIT: OnceLock<()> = OnceLock::new();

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
}

impl HttpDownloader {
    /// Builds a downloader honoring `security`, `timeout`, and `redirect_enabled`.
    pub fn new(security: SecurityPolicy, timeout: Duration, redirect_enabled: bool) -> Result<Self> {
        ensure_rustls_provider();
        let default_client = build_client(timeout, None)?;
        Ok(Self {
            default_client,
            proxy_clients: Mutex::new(BTreeMap::new()),
            timeout,
            security,
            redirect_enabled,
        })
    }

    /// Executes `request` with SSRF checks, manual redirect following, and bounded body reading.
    pub async fn fetch(&self, request: &Request) -> Result<Response> {
        let started = Instant::now();
        let mut current_url = request.url.clone();
        let mut current_method = request.method;
        let mut current_body = request.body.clone();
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
            for (name, vals) in request.headers.iter() {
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

            // Manual redirect loop so every hop re-passes SSRF / scheme / IP checks.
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
                if matches!(status, 301..=303) && current_method != Method::Head {
                    current_method = Method::Get;
                    current_body = rustscrapy_core::Body::Empty;
                }
                current_url = next_url;
                continue;
            }

            let max_bytes = self.security.max_response_bytes;
            let body_bytes = read_bounded_body(resp, max_bytes, &current_url).await?;
            let mut out = Response::new(current_url, status, resp_headers, body_bytes, request.clone());
            out.latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            return Ok(out);
        }
    }

    async fn validate_target(&self, url: &Url) -> Result<()> {
        self.security.validate_url(url)?;
        if !self.security.allow_private_ips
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
                self.security.validate_ip(addr.ip(), url.as_str())?;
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

    async fn client_for_proxy(&self, proxy: Option<&str>) -> Result<Client> {
        let Some(proxy_url) = proxy.filter(|s| !s.trim().is_empty()) else {
            return Ok(self.default_client.clone());
        };
        let mut pool = self.proxy_clients.lock().await;
        if let Some(existing) = pool.get(proxy_url) {
            return Ok(existing.clone());
        }
        let client = build_client(self.timeout, Some(proxy_url))?;
        pool.insert(proxy_url.to_string(), client.clone());
        Ok(client)
    }
}

fn build_client(timeout: Duration, proxy_url: Option<&str>) -> Result<Client> {
    let mut builder = Client::builder()
        .redirect(RedirectPolicy::none())
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(15)))
        .pool_max_idle_per_host(32);

    if let Some(p) = proxy_url {
        let parsed = Proxy::all(p).map_err(|err| EngineError::Http {
            url: "<proxy>".to_string(),
            reason: format!("invalid proxy configuration: {err}"),
        })?;
        builder = builder.proxy(parsed);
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

/// Helper converting an `Arc<HttpDownloader>` target to clean trait usage.
#[allow(dead_code)]
fn _assert_send_sync() {
    fn check<T: Send + Sync>() {}
    check::<Arc<HttpDownloader>>();
}
