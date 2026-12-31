//! Optional Chrome DevTools Protocol (CDP) headless browser renderer hook.
//!
//! Connects to an operator-started headless Chrome/Chromium debugging endpoint
//! (`ws://127.0.0.1:9222/devtools/...`), synchronizes cookies with RustScrapy's
//! [`CookieJar`], navigates, optionally waits for a CSS selector, and extracts
//! the rendered DOM HTML. Deliberately excludes any stealth/anti-bot evasion or
//! CAPTCHA solving logic.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use rustscrapy_core::{CookieJar, Headers, Request, Response, SecurityPolicy};

use crate::error::{EngineError, Result};

/// Trait implemented by JavaScript rendering backends.
pub trait BrowserRenderer: Send + Sync + std::fmt::Debug {
    /// Renders `request` in a headless browser context, optionally syncing `cookie_jar`.
    fn render<'a>(
        &'a self,
        request: &'a Request,
        cookie_jar: &'a mut CookieJar,
        security: &'a SecurityPolicy,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Response>> + Send + 'a>>;
}

/// CDP WebSocket client connecting to an external Chrome/Chromium instance.
#[cfg(feature = "browser")]
#[derive(Debug, Clone)]
pub struct CdpRenderer {
    endpoint: String,
}

#[cfg(feature = "browser")]
impl CdpRenderer {
    /// Creates a renderer pointing at a CDP WebSocket URL (e.g. `ws://127.0.0.1:9222/devtools/page/<id>`).
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
        }
    }

    /// Captures a PNG screenshot of `url` as raw bytes via `Page.captureScreenshot`.
    pub async fn screenshot_png(
        &self,
        request: &Request,
        security: &SecurityPolicy,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        use base64::Engine;
        use futures_util::SinkExt;
        use tokio_tungstenite::tungstenite::Message;

        security.validate_url(&request.url)?;
        crate::downloader::ensure_rustls_provider();

        let (mut ws, _) = tokio::time::timeout(timeout, tokio_tungstenite::connect_async(&self.endpoint))
            .await
            .map_err(|_| EngineError::Browser("CDP connect timed out".to_string()))?
            .map_err(|err| EngineError::Browser(format!("CDP connect failed: {err}")))?;

        let nav = serde_json::json!({
            "id": 1,
            "method": "Page.navigate",
            "params": { "url": request.url.as_str() }
        });
        ws.send(Message::Text(nav.to_string().into()))
            .await
            .map_err(|err| EngineError::Browser(err.to_string()))?;
        wait_for_cdp_id(&mut ws, 1, timeout).await?;

        let shot = serde_json::json!({
            "id": 2,
            "method": "Page.captureScreenshot",
            "params": { "format": "png" }
        });
        ws.send(Message::Text(shot.to_string().into()))
            .await
            .map_err(|err| EngineError::Browser(err.to_string()))?;
        let resp = wait_for_cdp_id(&mut ws, 2, timeout).await?;
        let b64 = resp
            .pointer("/result/data")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| EngineError::Browser("CDP screenshot returned no data".to_string()))?;
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|err| EngineError::Browser(format!("invalid base64 screenshot: {err}")))
    }
}

#[cfg(feature = "browser")]
impl BrowserRenderer for CdpRenderer {
    fn render<'a>(
        &'a self,
        request: &'a Request,
        cookie_jar: &'a mut CookieJar,
        security: &'a SecurityPolicy,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Response>> + Send + 'a>> {
        Box::pin(async move {
            use futures_util::SinkExt;
            use tokio_tungstenite::tungstenite::Message;

            security.validate_url(&request.url)?;
            crate::downloader::ensure_rustls_provider();

            let (mut ws, _) = tokio::time::timeout(timeout, tokio_tungstenite::connect_async(&self.endpoint))
                .await
                .map_err(|_| EngineError::Browser("CDP connect timed out".to_string()))?
                .map_err(|err| EngineError::Browser(format!("CDP connect failed: {err}")))?;

            let mut id = 1u64;
            // Push existing cookies into the browser session (GoScrapy shared cookie jar parity).
            let now = CookieJar::now_unix();
            let matching_cookies: Vec<serde_json::Value> = cookie_jar
                .cookies()
                .iter()
                .filter(|c| c.matches_url(&request.url, now))
                .map(|c| {
                    serde_json::json!({
                        "name": c.name,
                        "value": c.value,
                        "domain": c.domain,
                        "path": c.path,
                        "secure": c.secure,
                        "httpOnly": c.http_only,
                    })
                })
                .collect();
            if !matching_cookies.is_empty() {
                let cmd = serde_json::json!({
                    "id": id,
                    "method": "Network.setCookies",
                    "params": { "cookies": matching_cookies }
                });
                ws.send(Message::Text(cmd.to_string().into()))
                    .await
                    .map_err(|err| EngineError::Browser(err.to_string()))?;
                let _ = wait_for_cdp_id(&mut ws, id, timeout).await?;
                id += 1;
            }

            let nav = serde_json::json!({
                "id": id,
                "method": "Page.navigate",
                "params": { "url": request.url.as_str() }
            });
            ws.send(Message::Text(nav.to_string().into()))
                .await
                .map_err(|err| EngineError::Browser(err.to_string()))?;
            let _ = wait_for_cdp_id(&mut ws, id, timeout).await?;
            id += 1;

            // Poll document.readyState and optional wait_for_selector.
            let deadline = tokio::time::Instant::now() + timeout;
            loop {
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                let check_expr = if let Some(sel) = &request.wait_for_selector {
                    let sel_json = serde_json::to_string(sel).unwrap_or_else(|_| "\"body\"".to_string());
                    format!("document.readyState === 'complete' && Boolean(document.querySelector({sel_json}))")
                } else {
                    "document.readyState === 'complete'".to_string()
                };
                let eval = serde_json::json!({
                    "id": id,
                    "method": "Runtime.evaluate",
                    "params": { "expression": check_expr, "returnByValue": true }
                });
                ws.send(Message::Text(eval.to_string().into()))
                    .await
                    .map_err(|err| EngineError::Browser(err.to_string()))?;
                let res = wait_for_cdp_id(&mut ws, id, timeout).await?;
                id += 1;
                if res.pointer("/result/result/value").and_then(serde_json::Value::as_bool) == Some(true) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }

            let html_cmd = serde_json::json!({
                "id": id,
                "method": "Runtime.evaluate",
                "params": { "expression": "document.documentElement.outerHTML", "returnByValue": true }
            });
            ws.send(Message::Text(html_cmd.to_string().into()))
                .await
                .map_err(|err| EngineError::Browser(err.to_string()))?;
            let html_res = wait_for_cdp_id(&mut ws, id, timeout).await?;
            id += 1;

            let html = html_res
                .pointer("/result/result/value")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();

            // Pull cookies back from the browser session.
            let get_cookies = serde_json::json!({
                "id": id,
                "method": "Network.getCookies",
                "params": { "urls": [request.url.as_str()] }
            });
            ws.send(Message::Text(get_cookies.to_string().into()))
                .await
                .map_err(|err| EngineError::Browser(err.to_string()))?;
            let cookies_res = wait_for_cdp_id(&mut ws, id, timeout).await?;
            if let Some(arr) = cookies_res
                .pointer("/result/cookies")
                .and_then(serde_json::Value::as_array)
            {
                for c in arr {
                    if let (Some(name), Some(val)) = (
                        c.get("name").and_then(serde_json::Value::as_str),
                        c.get("value").and_then(serde_json::Value::as_str),
                    ) {
                        let domain = c
                            .get("domain")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or_else(|| request.url.host_str().unwrap_or(""));
                        let path = c.get("path").and_then(serde_json::Value::as_str).unwrap_or("/");
                        cookie_jar.insert_cookie(
                            rustscrapy_core::Cookie {
                                name: name.to_string(),
                                value: val.to_string(),
                                domain: domain.trim_start_matches('.').to_ascii_lowercase(),
                                host_only: false,
                                path: path.to_string(),
                                secure: c.get("secure").and_then(serde_json::Value::as_bool).unwrap_or(false),
                                http_only: c.get("httpOnly").and_then(serde_json::Value::as_bool).unwrap_or(false),
                                same_site: rustscrapy_core::SameSite::Lax,
                                expires_unix: c
                                    .get("expires")
                                    .and_then(serde_json::Value::as_f64)
                                    .filter(|e| e.is_finite() && *e > 0.0 && *e < i64::MAX as f64)
                                    .map(|e| {
                                        #[allow(clippy::cast_possible_truncation)]
                                        {
                                            e as i64
                                        }
                                    }),
                            },
                            now,
                        );
                    }
                }
            }

            let mut headers = Headers::new();
            headers.insert("content-type", "text/html; charset=utf-8");
            let mut resp = Response::new(request.url.clone(), 200, headers, html.into_bytes(), request.clone());
            resp.flags.push("cdp_rendered".to_string());
            Ok(resp)
        })
    }
}

#[cfg(feature = "browser")]
async fn wait_for_cdp_id<S>(ws: &mut S, target_id: u64, timeout: Duration) -> Result<serde_json::Value>
where
    S: futures_util::StreamExt<
            Item = std::result::Result<tokio_tungstenite::tungstenite::Message, tokio_tungstenite::tungstenite::Error>,
        > + Unpin,
{
    use tokio_tungstenite::tungstenite::Message;
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(EngineError::Browser(format!(
                "timed out waiting for CDP response id={target_id}"
            )));
        }
        let msg = tokio::time::timeout(remaining, ws.next())
            .await
            .map_err(|_| EngineError::Browser(format!("timed out waiting for CDP id={target_id}")))?
            .ok_or_else(|| EngineError::Browser("CDP WebSocket closed unexpectedly".to_string()))?
            .map_err(|err| EngineError::Browser(format!("CDP read error: {err}")))?;
        if let Message::Text(txt) = msg
            && let Ok(json) = serde_json::from_str::<serde_json::Value>(&txt)
            && json.get("id").and_then(serde_json::Value::as_u64) == Some(target_id)
        {
            if let Some(err) = json.get("error") {
                return Err(EngineError::Browser(format!("CDP error: {err}")));
            }
            return Ok(json);
        }
    }
}
