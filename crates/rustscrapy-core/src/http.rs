//! Core HTTP request/response types, encoding detection, fingerprinting, and safe decompression.

use std::collections::BTreeMap;
use std::io::Read;

use bytes::Bytes;
use encoding_rs::Encoding;
use flate2::read::GzDecoder;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::error::{Result, RustScrapyError};
use crate::url_util::{DEFAULT_MAX_URL_LENGTH, canonicalize_url, parse_http_url};

/// Default maximum decompressed bytes allowed for gzip payloads (64 MiB).
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// HTTP method supported by RustScrapy requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    #[default]
    Get,
    Post,
    Put,
    Delete,
    Head,
    Options,
    Patch,
}

impl Method {
    /// Returns the uppercase HTTP method token.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Patch => "PATCH",
        }
    }
}

/// Case-insensitive multi-value HTTP header map preserving insertion order.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Headers {
    entries: IndexMap<String, Vec<String>>,
}

impl Headers {
    /// Creates an empty header map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts (replaces) a single header value.
    pub fn insert(&mut self, name: impl AsRef<str>, value: impl Into<String>) {
        let key = name.as_ref().trim().to_ascii_lowercase();
        self.entries.insert(key, vec![value.into()]);
    }

    /// Appends an additional header value (used for multi-value headers like `Set-Cookie`).
    pub fn append(&mut self, name: impl AsRef<str>, value: impl Into<String>) {
        let key = name.as_ref().trim().to_ascii_lowercase();
        self.entries.entry(key).or_default().push(value.into());
    }

    /// Returns the first value for `name` (case-insensitive).
    pub fn get(&self, name: &str) -> Option<&str> {
        let key = name.trim().to_ascii_lowercase();
        self.entries.get(&key)?.first().map(String::as_str)
    }

    /// Returns all values for `name` (case-insensitive).
    pub fn get_all(&self, name: &str) -> &[String] {
        let key = name.trim().to_ascii_lowercase();
        self.entries.get(&key).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Removes a header (case-insensitive).
    pub fn remove(&mut self, name: &str) -> Option<Vec<String>> {
        let key = name.trim().to_ascii_lowercase();
        self.entries.shift_remove(&key)
    }

    /// Returns `true` if `name` is present (case-insensitive).
    pub fn contains(&self, name: &str) -> bool {
        self.entries.contains_key(&name.trim().to_ascii_lowercase())
    }

    /// Iterates over `(lowercase_name, values)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &[String])> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v.as_slice()))
    }

    /// Returns the number of distinct header names.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes a header only if it is absent and inserts `value`.
    pub fn insert_if_absent(&mut self, name: impl AsRef<str>, value: impl Into<String>) {
        let key = name.as_ref().trim().to_ascii_lowercase();
        self.entries.entry(key).or_insert_with(|| vec![value.into()]);
    }
}

/// Request body variants.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Body {
    #[default]
    Empty,
    Bytes(Vec<u8>),
    Text(String),
}

impl Body {
    /// Returns the raw byte slice of the body.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Empty => &[],
            Self::Bytes(b) => b.as_slice(),
            Self::Text(s) => s.as_bytes(),
        }
    }

    /// Returns `true` if empty.
    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }
}

/// Per-request metadata dictionary (analogous to Scrapy's `request.meta`).
pub type Meta = BTreeMap<String, serde_json::Value>;

/// Scheduling priority (higher value runs first; matches Scrapy's `priority`).
pub type Priority = i32;

/// An outbound HTTP crawl request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub url: Url,
    pub method: Method,
    pub headers: Headers,
    pub body: Body,
    pub callback: String,
    pub priority: Priority,
    pub dont_filter: bool,
    pub meta: Meta,
    /// Optional explicit proxy URL overriding pool rotation (credentials redacted in logs).
    pub proxy: Option<String>,
    /// Optional named cookie jar (matching GoScrapy shared cookie jar sessions).
    pub cookie_jar: String,
    /// Optional encoding hint for decoding the response.
    pub encoding: Option<String>,
    /// Opt-in flag indicating the spider wants browser JS rendering via CDP when configured.
    pub render_js: bool,
    /// Optional CSS selector to wait for when rendering via CDP.
    pub wait_for_selector: Option<String>,
}

impl Request {
    /// Constructs a `GET` request targeting `url` with default callback `"parse"`.
    pub fn get(url: impl AsRef<str>) -> Result<Self> {
        let parsed = parse_http_url(url.as_ref(), DEFAULT_MAX_URL_LENGTH)?;
        Ok(Self::from_url(parsed))
    }

    /// Constructs a `GET` request from an already parsed `Url`.
    pub fn from_url(url: Url) -> Self {
        Self {
            url,
            method: Method::Get,
            headers: Headers::new(),
            body: Body::Empty,
            callback: "parse".to_string(),
            priority: 0,
            dont_filter: false,
            meta: Meta::new(),
            proxy: None,
            cookie_jar: "default".to_string(),
            encoding: None,
            render_js: false,
            wait_for_selector: None,
        }
    }

    /// Constructs a `POST` request with a JSON payload.
    pub fn post_json(url: impl AsRef<str>, value: &serde_json::Value) -> Result<Self> {
        let mut req = Self::get(url)?;
        req.method = Method::Post;
        let payload = serde_json::to_vec(value).map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
        req.headers.insert("content-type", "application/json");
        req.body = Body::Bytes(payload);
        Ok(req)
    }

    /// Builder helper to set the callback name.
    pub fn with_callback(mut self, callback: impl Into<String>) -> Self {
        self.callback = callback.into();
        self
    }

    /// Builder helper to set request priority (higher executes earlier).
    pub fn with_priority(mut self, priority: Priority) -> Self {
        self.priority = priority;
        self
    }

    /// Builder helper to disable duplicate filtering for this request.
    pub fn with_dont_filter(mut self, dont_filter: bool) -> Self {
        self.dont_filter = dont_filter;
        self
    }

    /// Builder helper to add a header.
    pub fn with_header(mut self, name: impl AsRef<str>, value: impl Into<String>) -> Self {
        self.headers.insert(name, value);
        self
    }

    /// Builder helper to set a metadata key.
    pub fn with_meta(mut self, key: impl Into<String>, value: serde_json::Value) -> Self {
        self.meta.insert(key.into(), value);
        self
    }

    /// Builder helper to request CDP browser rendering for this request.
    pub fn with_render_js(mut self, render_js: bool) -> Self {
        self.render_js = render_js;
        self
    }

    /// Builder helper to select a named cookie jar.
    pub fn with_cookie_jar(mut self, jar: impl Into<String>) -> Self {
        self.cookie_jar = jar.into();
        self
    }

    /// Builder helper to set HTTP method.
    pub fn with_method(mut self, method: Method) -> Self {
        self.method = method;
        self
    }

    /// Builder helper to set body bytes.
    pub fn with_body(mut self, body: Body) -> Self {
        self.body = body;
        self
    }

    /// Returns the current crawl depth stored in `meta["depth"]`.
    pub fn depth(&self) -> usize {
        self.meta
            .get("depth")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0)
    }

    /// Sets `meta["depth"]`.
    pub fn set_depth(&mut self, depth: usize) {
        self.meta
            .insert("depth".to_string(), serde_json::Value::from(depth as u64));
    }

    /// Returns the retry count stored in `meta["retry_times"]`.
    pub fn retry_times(&self) -> u32 {
        self.meta
            .get("retry_times")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0)
    }

    /// Sets `meta["retry_times"]`.
    pub fn set_retry_times(&mut self, count: u32) {
        self.meta
            .insert("retry_times".to_string(), serde_json::Value::from(count));
    }

    /// Computes a deterministic SHA-256 request fingerprint (Scrapy-style).
    pub fn fingerprint(&self, keep_fragments: bool) -> String {
        request_fingerprint(self, keep_fragments, &[])
    }
}

/// Helper builder matching Scrapy's `FormRequest` for `application/x-www-form-urlencoded` submissions.
#[derive(Debug, Clone)]
pub struct FormRequest;

impl FormRequest {
    /// Creates a `POST` request with URL-encoded form fields.
    pub fn post(url: impl AsRef<str>, fields: &[(&str, &str)]) -> Result<Request> {
        let mut req = Request::get(url)?;
        req.method = Method::Post;
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in fields {
            ser.append_pair(k, v);
        }
        req.headers.insert("content-type", "application/x-www-form-urlencoded");
        req.body = Body::Text(ser.finish());
        Ok(req)
    }
}

/// Computes a deterministic SHA-256 request fingerprint over method, canonical URL, body,
/// and optionally a list of case-insensitive header names.
pub fn request_fingerprint(req: &Request, keep_fragments: bool, include_headers: &[String]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(req.method.as_str().as_bytes());
    hasher.update(b"\n");
    let canonical = canonicalize_url(&req.url, keep_fragments, true);
    hasher.update(canonical.as_bytes());
    hasher.update(b"\n");
    hasher.update(req.body.as_bytes());
    if !include_headers.is_empty() {
        let mut sorted: Vec<String> = include_headers.iter().map(|h| h.to_ascii_lowercase()).collect();
        sorted.sort();
        sorted.dedup();
        for name in sorted {
            hasher.update(b"\nH:");
            hasher.update(name.as_bytes());
            hasher.update(b"=");
            for val in req.headers.get_all(&name) {
                hasher.update(val.as_bytes());
                hasher.update(b"\x1f");
            }
        }
    }
    hex::encode(hasher.finalize())
}

/// An inbound HTTP response received by a spider or middleware.
#[derive(Debug, Clone)]
pub struct Response {
    pub url: Url,
    pub status: u16,
    pub headers: Headers,
    pub body: Bytes,
    pub request: Request,
    pub latency_ms: u64,
    pub flags: Vec<String>,
    pub encoding: String,
    decoded_text: String,
}

impl Response {
    /// Creates a new `Response`, automatically detecting text encoding from `Content-Type`,
    /// BOM, or HTML `<meta charset>` declarations.
    pub fn new(url: Url, status: u16, headers: Headers, body: impl Into<Bytes>, request: Request) -> Self {
        let bytes = body.into();
        let enc = request
            .encoding
            .as_deref()
            .and_then(|label| Encoding::for_label(label.as_bytes()))
            .unwrap_or_else(|| detect_encoding(&headers, &bytes));
        let decoded_text = if enc == encoding_rs::UTF_8 {
            String::from_utf8_lossy(&bytes).into_owned()
        } else {
            let (decoded, _, _) = enc.decode(&bytes);
            decoded.into_owned()
        };
        Self {
            url,
            status,
            headers,
            body: bytes,
            request,
            latency_ms: 0,
            flags: Vec::new(),
            encoding: enc.name().to_string(),
            decoded_text,
        }
    }

    /// Creates a synthetic HTML response useful for unit tests, contracts, and local parsing.
    pub fn from_html(url: impl AsRef<str>, html: impl Into<String>) -> Result<Self> {
        let req = Request::get(url)?;
        let mut headers = Headers::new();
        headers.insert("content-type", "text/html; charset=utf-8");
        let parsed_url = req.url.clone();
        Ok(Self::new(parsed_url, 200, headers, html.into().into_bytes(), req))
    }

    /// Creates a synthetic JSON response useful for tests and local parsing.
    pub fn from_json(url: impl AsRef<str>, json: impl Into<String>) -> Result<Self> {
        let req = Request::get(url)?;
        let mut headers = Headers::new();
        headers.insert("content-type", "application/json; charset=utf-8");
        let parsed_url = req.url.clone();
        Ok(Self::new(parsed_url, 200, headers, json.into().into_bytes(), req))
    }

    /// Returns the decoded Unicode text of the response body.
    pub fn text(&self) -> &str {
        &self.decoded_text
    }

    /// Returns `true` if the HTTP status is 2xx.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Parses the body as JSON.
    pub fn json(&self) -> Result<serde_json::Value> {
        serde_json::from_str(&self.decoded_text).map_err(|err| RustScrapyError::Serialization(err.to_string()))
    }

    /// Returns a `Selector` bound to this response.
    pub fn selector(&self) -> crate::selector::Selector {
        let ct = self.headers.get("content-type").unwrap_or("");
        if ct.contains("json") || is_likely_json(self.text()) {
            crate::selector::Selector::from_json_text(self.text())
        } else {
            crate::selector::Selector::from_html(self.text())
        }
    }

    /// Queries the response using a CSS selector (supports `::text` and `::attr(name)`).
    pub fn css(&self, expr: &str) -> Result<crate::selector::SelectorList> {
        self.selector().css(expr)
    }

    /// Queries the response using an XPath 1.0 expression (supports `/text()` and `/@attr`).
    pub fn xpath(&self, expr: &str) -> Result<crate::selector::SelectorList> {
        self.selector().xpath(expr)
    }

    /// Queries the response using a JSONPath or JSON Pointer expression.
    pub fn jsonpath(&self, expr: &str) -> Result<crate::selector::SelectorList> {
        self.selector().jsonpath(expr)
    }

    /// Extracts all regex matches (first capture group if present, else full match).
    pub fn regex(&self, pattern: &str) -> Result<Vec<String>> {
        self.selector().re(pattern)
    }

    /// Resolves a relative link against the response URL.
    pub fn urljoin(&self, href: &str) -> Option<Url> {
        crate::url_util::resolve_url(&self.url, href)
    }

    /// Creates a follow-up request preserving default callback override and resolving relative URLs.
    pub fn follow(&self, href: &str, callback: impl Into<String>) -> Result<Request> {
        let target = self.urljoin(href).ok_or_else(|| RustScrapyError::InvalidUrl {
            url: href.to_string(),
            reason: "could not resolve against response URL".to_string(),
        })?;
        let mut req = Request::from_url(target).with_callback(callback);
        req.set_depth(self.request.depth().saturating_add(1));
        req.cookie_jar = self.request.cookie_jar.clone();
        Ok(req)
    }

    /// Returns `true` if the response body looks like HTML.
    pub fn is_html(&self) -> bool {
        let ct = self.headers.get("content-type").unwrap_or("").to_ascii_lowercase();
        ct.contains("text/html") || ct.contains("application/xhtml")
    }

    /// Converts HTML response content to clean Markdown (optionally stripping boilerplate chrome).
    pub fn markdown(&self, strip_boilerplate: bool) -> String {
        crate::markdown::html_to_markdown(self.text(), Some(&self.url), strip_boilerplate)
    }

    /// Extracts primary readable article/main content as Markdown, plain text, and word count.
    pub fn readable(&self) -> crate::markdown::ReadableDocument {
        crate::markdown::extract_readable(self.text(), Some(&self.url))
    }

    /// Extracts structured metadata (OpenGraph, Twitter Cards, canonical URL, `<meta>`, JSON-LD).
    pub fn metadata(&self) -> crate::metadata::PageMetadata {
        crate::metadata::extract_metadata(self.text(), Some(&self.url))
    }

    /// Extracts HTML `<form>` elements with resolved `action` URLs and field definitions.
    pub fn forms(&self) -> Vec<crate::forms::HtmlForm> {
        crate::forms::extract_forms(self.text(), &self.url)
    }

    /// Classifies any rate limit, WAF block, CAPTCHA, PoW challenge, or auth wall on this response.
    pub fn detect_blocker(&self) -> Option<crate::security::ChallengeDetection> {
        crate::security::detect_challenge(self)
    }
}

fn is_likely_json(text: &str) -> bool {
    let trimmed = text.trim_start();
    trimmed.starts_with('{') || trimmed.starts_with('[')
}

/// Detects character encoding from BOM, HTTP `Content-Type` header, or HTML `<meta>` tags,
/// defaulting to UTF-8.
pub fn detect_encoding(headers: &Headers, body: &[u8]) -> &'static Encoding {
    if let Some((enc, _)) = Encoding::for_bom(body) {
        return enc;
    }
    if let Some(ct) = headers.get("content-type")
        && let Some(charset) = extract_charset_param(ct)
        && let Some(enc) = Encoding::for_label(charset.as_bytes())
    {
        return enc;
    }
    let prefix_len = body.len().min(4096);
    let prefix = String::from_utf8_lossy(&body[..prefix_len]);
    if let Some(meta_charset) = sniff_html_meta_charset(&prefix)
        && let Some(enc) = Encoding::for_label(meta_charset.as_bytes())
    {
        return enc;
    }
    encoding_rs::UTF_8
}

fn extract_charset_param(content_type: &str) -> Option<String> {
    for part in content_type.split(';').skip(1) {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("charset")
        {
            let clean = v.trim().trim_matches('"').trim_matches('\'');
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn sniff_html_meta_charset(prefix: &str) -> Option<String> {
    let lower = prefix.to_ascii_lowercase();
    let mut search = lower.as_str();
    while let Some(idx) = search.find("<meta") {
        let after = &search[idx + 5..];
        let end = after.find('>').unwrap_or(after.len());
        let tag = &after[..end];
        if let Some(pos) = tag.find("charset=") {
            let rest = tag[pos + 8..].trim_start();
            let unquoted = rest.trim_start_matches('"').trim_start_matches('\'');
            let token: String = unquoted
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .collect();
            if !token.is_empty() {
                return Some(token);
            }
        }
        search = &after[end..];
    }
    None
}

/// Decompresses gzip bytes while enforcing a strict upper bound to defeat gzip bombs.
pub fn decompress_gzip_bounded(input: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let decoder = GzDecoder::new(input);
    let mut bounded = decoder.take((max_bytes as u64).saturating_add(1));
    let mut out = Vec::new();
    bounded
        .read_to_end(&mut out)
        .map_err(|err| RustScrapyError::Codec(format!("gzip decode failed: {err}")))?;
    if out.len() > max_bytes {
        return Err(RustScrapyError::LimitExceeded {
            resource: "gzip_decompressed_bytes",
            actual: out.len(),
            max: max_bytes,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_are_case_insensitive_and_multivalue() {
        let mut h = Headers::new();
        h.append("Set-Cookie", "a=1");
        h.append("set-cookie", "b=2");
        assert_eq!(h.get("SET-COOKIE"), Some("a=1"));
        assert_eq!(h.get_all("Set-Cookie"), &["a=1".to_string(), "b=2".to_string()]);
    }

    #[test]
    fn request_fingerprint_matches_across_query_order_and_fragments() {
        let r1 = Request::get("https://example.com/p?b=2&a=1#top").expect("r1");
        let r2 = Request::get("https://EXAMPLE.COM:443/p?a=1&b=2#bottom").expect("r2");
        assert_eq!(r1.fingerprint(false), r2.fingerprint(false));
        assert_ne!(r1.fingerprint(true), r2.fingerprint(true));
    }

    #[test]
    fn detect_encoding_honors_header_and_meta() {
        let mut h = Headers::new();
        h.insert("content-type", "text/html; charset=windows-1252");
        assert_eq!(detect_encoding(&h, b"hello").name(), "windows-1252");

        let empty = Headers::new();
        let meta = br#"<html><head><meta charset="iso-8859-1"></head></html>"#;
        assert_eq!(detect_encoding(&empty, meta).name(), "windows-1252");
    }

    #[test]
    fn gzip_decompression_enforces_limit() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&vec![b'A'; 4096]).expect("write");
        let compressed = enc.finish().expect("finish");

        assert_eq!(decompress_gzip_bounded(&compressed, 8192).expect("ok").len(), 4096);
        assert!(matches!(
            decompress_gzip_bounded(&compressed, 1024),
            Err(RustScrapyError::LimitExceeded { .. })
        ));
    }

    #[test]
    fn form_request_encodes_fields() {
        let req = FormRequest::post("https://example.com/login", &[("user", "a b"), ("p", "1")]).expect("form");
        assert_eq!(req.method, Method::Post);
        assert_eq!(req.body.as_bytes(), b"user=a+b&p=1");
        assert_eq!(
            req.headers.get("content-type"),
            Some("application/x-www-form-urlencoded")
        );
    }
}
