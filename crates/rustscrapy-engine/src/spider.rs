//! Spider trait and built-in Scrapy-compatible spiders:
//! `DeclarativeSpider`, `CrawlSpider`, `SitemapSpider`, `XmlFeedSpider`, `CsvFeedSpider`, `JsonFeedSpider`.

use std::collections::BTreeMap;
use std::io::Cursor;

use quick_xml::Reader;
use quick_xml::events::Event;
use regex::Regex;
use rustscrapy_core::http::decompress_gzip_bounded;
use rustscrapy_core::{
    DeclarativeSpiderSpec, FieldExtractor, Item, LinkExtractor, Request, Response, Settings, SpiderKind,
    extract_helpers,
};
use serde_json::Value;

use crate::error::{EngineError, Result};

/// Default cap for decompressed sitemap XML payloads (16 MiB, matching `Settings::default().max_response_bytes`).
const DEFAULT_MAX_SITEMAP_BYTES: usize = 16 * 1024 * 1024;
/// Maximum `<loc>` entries extracted from a single sitemap document.
const MAX_SITEMAP_LOCS: usize = 50_000;

/// Boxed callback mapping a downloaded response to extracted items.
pub type ItemExtractor = Box<dyn Fn(&Response) -> Result<Vec<Item>> + Send + Sync>;

/// Output emitted from a spider callback (mirrors Scrapy yielding `Item` or `Request`).
#[derive(Debug, Clone)]
pub enum SpiderOutput {
    Item(Item),
    Request(Box<Request>),
}

impl SpiderOutput {
    /// Wraps a follow-up request in `SpiderOutput::Request`.
    pub fn request(req: Request) -> Self {
        Self::Request(Box::new(req))
    }
}

/// Core trait implemented by custom spiders and built-in spider archetypes.
pub trait Spider: Send + Sync + std::fmt::Debug {
    /// Unique spider identifier.
    fn name(&self) -> &str;

    /// Initial requests seeded into the scheduler.
    fn start_requests(&self) -> Result<Vec<Request>>;

    /// Processes a downloaded response and emits items and/or follow-up requests.
    fn parse(&self, response: &Response) -> Result<Vec<SpiderOutput>>;

    /// Optional allowed domains overriding settings.
    fn allowed_domains(&self) -> &[String] {
        &[]
    }

    /// Optional spider-level settings overrides.
    fn custom_settings(&self) -> Option<Settings> {
        None
    }

    /// Hook called when the crawl concludes.
    fn closed(&self, _reason: &str) {}
}

// ---------------------------------------------------------------------------
// CrawlSpider (Scrapy Rules + LinkExtractor)
// ---------------------------------------------------------------------------

/// Navigation/extraction rule for [`CrawlSpider`].
#[derive(Debug, Clone)]
pub struct CrawlRule {
    pub link_extractor: LinkExtractor,
    pub follow: bool,
    pub callback: Option<String>,
}

/// Generic crawling spider driven by [`CrawlRule`] + [`LinkExtractor`] rules.
pub struct CrawlSpider {
    name: String,
    start_urls: Vec<String>,
    allowed_domains: Vec<String>,
    rules: Vec<CrawlRule>,
    extractor: ItemExtractor,
}

impl std::fmt::Debug for CrawlSpider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CrawlSpider")
            .field("name", &self.name)
            .field("start_urls", &self.start_urls)
            .field("rules", &self.rules.len())
            .finish()
    }
}

impl CrawlSpider {
    /// Creates a `CrawlSpider` with explicit rules and an item parser callback.
    pub fn new(
        name: impl Into<String>,
        start_urls: Vec<String>,
        allowed_domains: Vec<String>,
        rules: Vec<CrawlRule>,
        extractor: impl Fn(&Response) -> Result<Vec<Item>> + Send + Sync + 'static,
    ) -> Self {
        Self {
            name: name.into(),
            start_urls,
            allowed_domains,
            rules,
            extractor: Box::new(extractor),
        }
    }
}

impl Spider for CrawlSpider {
    fn name(&self) -> &str {
        &self.name
    }

    fn start_requests(&self) -> Result<Vec<Request>> {
        self.start_urls
            .iter()
            .map(|u| Ok(Request::get(u)?.with_callback("parse_start")))
            .collect()
    }

    fn allowed_domains(&self) -> &[String] {
        &self.allowed_domains
    }

    fn parse(&self, response: &Response) -> Result<Vec<SpiderOutput>> {
        let mut out = Vec::new();
        if response.request.callback != "follow_only" {
            for item in (self.extractor)(response)? {
                out.push(SpiderOutput::Item(item));
            }
        }
        for rule in &self.rules {
            let links = rule.link_extractor.extract_links(response)?;
            for link in links {
                let cb = if let Some(ref c) = rule.callback {
                    c.clone()
                } else if rule.follow {
                    "follow_only".to_string()
                } else {
                    continue;
                };
                if rule.follow || rule.callback.is_some() {
                    let mut req = Request::from_url(link.url).with_callback(cb);
                    req.set_depth(response.request.depth().saturating_add(1));
                    out.push(SpiderOutput::request(req));
                }
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// SitemapSpider (handles <sitemapindex>, <urlset>, and .xml.gz)
// ---------------------------------------------------------------------------

/// Crawls XML sitemaps (including nested `<sitemapindex>` and gzip-compressed `.xml.gz`).
pub struct SitemapSpider {
    name: String,
    sitemap_urls: Vec<String>,
    allowed_domains: Vec<String>,
    allow_patterns: Vec<Regex>,
    deny_patterns: Vec<Regex>,
    parser: ItemExtractor,
}

impl std::fmt::Debug for SitemapSpider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SitemapSpider")
            .field("name", &self.name)
            .field("sitemap_urls", &self.sitemap_urls)
            .finish()
    }
}

impl SitemapSpider {
    /// Creates a `SitemapSpider` with optional regex allow/deny filters.
    pub fn new(
        name: impl Into<String>,
        sitemap_urls: Vec<String>,
        allowed_domains: Vec<String>,
        allow: &[String],
        deny: &[String],
        parser: impl Fn(&Response) -> Result<Vec<Item>> + Send + Sync + 'static,
    ) -> Result<Self> {
        Ok(Self {
            name: name.into(),
            sitemap_urls,
            allowed_domains,
            allow_patterns: compile_regexes(allow)?,
            deny_patterns: compile_regexes(deny)?,
            parser: Box::new(parser),
        })
    }
}

impl Spider for SitemapSpider {
    fn name(&self) -> &str {
        &self.name
    }

    fn start_requests(&self) -> Result<Vec<Request>> {
        self.sitemap_urls
            .iter()
            .map(|u| Ok(Request::get(u)?.with_callback("sitemap")))
            .collect()
    }

    fn allowed_domains(&self) -> &[String] {
        &self.allowed_domains
    }

    fn parse(&self, response: &Response) -> Result<Vec<SpiderOutput>> {
        if response.request.callback != "sitemap" {
            let items = (self.parser)(response)?;
            return Ok(items.into_iter().map(SpiderOutput::Item).collect());
        }
        let xml_bytes = maybe_decompress_sitemap(response, DEFAULT_MAX_SITEMAP_BYTES)?;
        let (sub_sitemaps, urls) = parse_sitemap_xml(&xml_bytes)?;
        let mut out = Vec::new();
        for sm in sub_sitemaps {
            if let Ok(req) = Request::get(&sm) {
                out.push(SpiderOutput::request(req.with_callback("sitemap")));
            }
        }
        for u in urls {
            if !self.allow_patterns.is_empty() && !self.allow_patterns.iter().any(|r| r.is_match(&u)) {
                continue;
            }
            if self.deny_patterns.iter().any(|r| r.is_match(&u)) {
                continue;
            }
            if let Ok(req) = Request::get(&u) {
                out.push(SpiderOutput::request(req.with_callback("parse")));
            }
        }
        Ok(out)
    }
}

fn maybe_decompress_sitemap(response: &Response, max_bytes: usize) -> Result<Vec<u8>> {
    let raw = response.body.as_ref();
    let is_gz = response.url.path().ends_with(".gz") || raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b;
    if is_gz {
        Ok(decompress_gzip_bounded(raw, max_bytes)?)
    } else if raw.len() > max_bytes {
        Err(EngineError::Core(rustscrapy_core::RustScrapyError::LimitExceeded {
            resource: "sitemap_bytes",
            actual: raw.len(),
            max: max_bytes,
        }))
    } else {
        Ok(raw.to_vec())
    }
}

fn parse_sitemap_xml(bytes: &[u8]) -> Result<(Vec<String>, Vec<String>)> {
    let mut reader = Reader::from_reader(Cursor::new(bytes));
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut in_sitemap = false;
    let mut in_url = false;
    let mut in_loc = false;
    let mut sitemaps = Vec::new();
    let mut urls = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => match e.local_name().as_ref() {
                "sitemap" => in_sitemap = true,
                "url" => in_url = true,
                "loc" => in_loc = true,
                _ => {}
            },
            Ok(Event::End(e)) => match e.local_name().as_ref() {
                "sitemap" => in_sitemap = false,
                "url" => in_url = false,
                "loc" => in_loc = false,
                _ => {}
            },
            Ok(Event::Text(e)) if in_loc => {
                if sitemaps.len().saturating_add(urls.len()) >= MAX_SITEMAP_LOCS {
                    break;
                }
                let txt = e.as_ref();
                let unescaped = quick_xml::escape::unescape(txt)
                    .map(|c| c.into_owned())
                    .unwrap_or_else(|_| txt.to_string());
                let clean = unescaped.trim().to_string();
                if !clean.is_empty() {
                    if in_sitemap {
                        sitemaps.push(clean);
                    } else if in_url {
                        urls.push(clean);
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(EngineError::Spider {
                    url: "<sitemap>".to_string(),
                    reason: format!("invalid sitemap XML: {err}"),
                });
            }
            _ => {}
        }
        buf.clear();
    }
    Ok((sitemaps, urls))
}

// ---------------------------------------------------------------------------
// XmlFeedSpider (streaming quick-xml node iteration)
// ---------------------------------------------------------------------------

/// Iterates matching XML elements (`itertag`) into `Item` records (Scrapy `XMLFeedSpider`).
#[derive(Debug, Clone)]
pub struct XmlFeedSpider {
    name: String,
    start_urls: Vec<String>,
    itertag: String,
}

impl XmlFeedSpider {
    /// Creates an `XmlFeedSpider` iterating elements named `itertag`.
    pub fn new(name: impl Into<String>, start_urls: Vec<String>, itertag: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            start_urls,
            itertag: itertag.into(),
        }
    }
}

impl Spider for XmlFeedSpider {
    fn name(&self) -> &str {
        &self.name
    }

    fn start_requests(&self) -> Result<Vec<Request>> {
        self.start_urls.iter().map(|u| Ok(Request::get(u)?)).collect()
    }

    fn parse(&self, response: &Response) -> Result<Vec<SpiderOutput>> {
        let items = parse_xml_feed_items(response.text().as_bytes(), &self.itertag)?;
        Ok(items.into_iter().map(SpiderOutput::Item).collect())
    }
}

/// Streams XML bytes extracting child element text values under every `itertag` record.
pub fn parse_xml_feed_items(bytes: &[u8], itertag: &str) -> Result<Vec<Item>> {
    let mut reader = Reader::from_reader(Cursor::new(bytes));
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut current_item: Option<Item> = None;
    let mut current_field: Option<String> = None;
    let mut items = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                if local.as_ref() == itertag {
                    current_item = Some(Item::new());
                } else if current_item.is_some() {
                    current_field = Some(local.as_ref().to_string());
                }
            }
            Ok(Event::End(e)) => {
                let local = e.local_name();
                if local.as_ref() == itertag {
                    if let Some(item) = current_item.take() {
                        items.push(item);
                    }
                    current_field = None;
                } else if current_field.as_deref() == Some(local.as_ref()) {
                    current_field = None;
                }
            }
            Ok(Event::Text(e)) => {
                if let (Some(item), Some(field)) = (current_item.as_mut(), current_field.as_deref()) {
                    let txt = e.as_ref();
                    let trimmed = txt.trim();
                    if !trimmed.is_empty() {
                        item.set(field, Value::String(trimmed.to_string()));
                    }
                }
            }
            Ok(Event::CData(e)) => {
                if let (Some(item), Some(field)) = (current_item.as_mut(), current_field.as_deref()) {
                    let txt = e.as_ref();
                    let trimmed = txt.trim();
                    if !trimmed.is_empty() {
                        item.set(field, Value::String(trimmed.to_string()));
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(EngineError::Spider {
                    url: "<xml-feed>".to_string(),
                    reason: format!("XML parse error: {err}"),
                });
            }
            _ => {}
        }
        buf.clear();
    }
    Ok(items)
}

// ---------------------------------------------------------------------------
// CsvFeedSpider
// ---------------------------------------------------------------------------

/// Iterates CSV rows into `Item` records (Scrapy `CSVFeedSpider`).
#[derive(Debug, Clone)]
pub struct CsvFeedSpider {
    name: String,
    start_urls: Vec<String>,
}

impl CsvFeedSpider {
    /// Creates a `CsvFeedSpider`.
    pub fn new(name: impl Into<String>, start_urls: Vec<String>) -> Self {
        Self {
            name: name.into(),
            start_urls,
        }
    }
}

impl Spider for CsvFeedSpider {
    fn name(&self) -> &str {
        &self.name
    }

    fn start_requests(&self) -> Result<Vec<Request>> {
        self.start_urls.iter().map(|u| Ok(Request::get(u)?)).collect()
    }

    fn parse(&self, response: &Response) -> Result<Vec<SpiderOutput>> {
        let items = rustscrapy_core::decode_items(response.text().as_bytes(), rustscrapy_core::FeedFormat::Csv)?;
        Ok(items.into_iter().map(SpiderOutput::Item).collect())
    }
}

// ---------------------------------------------------------------------------
// JsonFeedSpider
// ---------------------------------------------------------------------------

/// Iterates JSON arrays or JSONPath selections into `Item` records.
#[derive(Debug, Clone)]
pub struct JsonFeedSpider {
    name: String,
    start_urls: Vec<String>,
    item_jsonpath: String,
}

impl JsonFeedSpider {
    /// Creates a `JsonFeedSpider` selecting records via `item_jsonpath`.
    pub fn new(name: impl Into<String>, start_urls: Vec<String>, item_jsonpath: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            start_urls,
            item_jsonpath: item_jsonpath.into(),
        }
    }
}

impl Spider for JsonFeedSpider {
    fn name(&self) -> &str {
        &self.name
    }

    fn start_requests(&self) -> Result<Vec<Request>> {
        self.start_urls.iter().map(|u| Ok(Request::get(u)?)).collect()
    }

    fn parse(&self, response: &Response) -> Result<Vec<SpiderOutput>> {
        let list = response.jsonpath(&self.item_jsonpath)?;
        let mut out = Vec::new();
        for node in list.nodes() {
            if let Some(val) = node.as_json() {
                if val.is_object() {
                    out.push(SpiderOutput::Item(Item::from_json_value(val.clone())?));
                } else {
                    out.push(SpiderOutput::Item(Item::new().with("value", val.clone())));
                }
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// DeclarativeSpider (run TOML/JSON spiders without compiling!)
// ---------------------------------------------------------------------------

/// Runtime spider executing a [`DeclarativeSpiderSpec`] loaded from TOML/JSON.
#[derive(Debug, Clone)]
pub struct DeclarativeSpider {
    spec: DeclarativeSpiderSpec,
    allow_sitemap_re: Vec<Regex>,
    deny_sitemap_re: Vec<Regex>,
}

impl DeclarativeSpider {
    /// Builds a validated `DeclarativeSpider`.
    pub fn new(spec: DeclarativeSpiderSpec) -> Result<Self> {
        spec.validate()?;
        Ok(Self {
            allow_sitemap_re: compile_regexes(&spec.sitemap_allow)?,
            deny_sitemap_re: compile_regexes(&spec.sitemap_deny)?,
            spec,
        })
    }

    /// Accesses the underlying declarative spec.
    pub fn spec(&self) -> &DeclarativeSpiderSpec {
        &self.spec
    }

    fn extract_items(&self, response: &Response) -> Result<Vec<Item>> {
        let root_sel = response.selector();
        let containers = if let Some(ref css) = self.spec.item_selector_css {
            root_sel.css(css)?.into_selectors()
        } else if let Some(ref xp) = self.spec.item_selector_xpath {
            root_sel.xpath(xp)?.into_selectors()
        } else if let Some(ref jp) = self.spec.item_selector_json {
            root_sel.jsonpath(jp)?.into_selectors()
        } else {
            vec![root_sel]
        };

        let mut items = Vec::new();
        for container in containers {
            if self.spec.fields.is_empty() {
                continue;
            }
            let item = extract_fields(&container, &self.spec.fields, &response.url)?;
            if !item.fields.is_empty() {
                items.push(item);
            }
        }
        Ok(items)
    }
}

impl Spider for DeclarativeSpider {
    fn name(&self) -> &str {
        &self.spec.name
    }

    fn allowed_domains(&self) -> &[String] {
        &self.spec.allowed_domains
    }

    fn custom_settings(&self) -> Option<Settings> {
        self.spec.settings.clone()
    }

    fn start_requests(&self) -> Result<Vec<Request>> {
        let cb = match self.spec.kind {
            SpiderKind::Sitemap => "sitemap",
            _ => "parse",
        };
        self.spec
            .start_urls
            .iter()
            .map(|u| Ok(Request::get(u)?.with_callback(cb).with_render_js(self.spec.render_js)))
            .collect()
    }

    fn parse(&self, response: &Response) -> Result<Vec<SpiderOutput>> {
        match self.spec.kind {
            SpiderKind::Sitemap if response.request.callback == "sitemap" => {
                let max_bytes = self
                    .spec
                    .settings
                    .as_ref()
                    .map_or(DEFAULT_MAX_SITEMAP_BYTES, |s| s.max_response_bytes);
                let bytes = maybe_decompress_sitemap(response, max_bytes)?;
                let (subs, urls) = parse_sitemap_xml(&bytes)?;
                let mut out = Vec::new();
                for s in subs {
                    if let Ok(req) = Request::get(&s) {
                        out.push(SpiderOutput::request(req.with_callback("sitemap")));
                    }
                }
                for u in urls {
                    if !self.allow_sitemap_re.is_empty() && !self.allow_sitemap_re.iter().any(|r| r.is_match(&u)) {
                        continue;
                    }
                    if self.deny_sitemap_re.iter().any(|r| r.is_match(&u)) {
                        continue;
                    }
                    if let Ok(req) = Request::get(&u) {
                        out.push(SpiderOutput::request(
                            req.with_callback("parse").with_render_js(self.spec.render_js),
                        ));
                    }
                }
                return Ok(out);
            }
            SpiderKind::XmlFeed => {
                let tag = self.spec.itertag.as_deref().unwrap_or("item");
                let items = parse_xml_feed_items(response.text().as_bytes(), tag)?;
                return Ok(items.into_iter().map(SpiderOutput::Item).collect());
            }
            SpiderKind::CsvFeed => {
                let items =
                    rustscrapy_core::decode_items(response.text().as_bytes(), rustscrapy_core::FeedFormat::Csv)?;
                return Ok(items.into_iter().map(SpiderOutput::Item).collect());
            }
            SpiderKind::JsonFeed if self.spec.fields.is_empty() => {
                let jp = self.spec.item_selector_json.as_deref().unwrap_or("$[*]");
                let spider = JsonFeedSpider::new(&self.spec.name, self.spec.start_urls.clone(), jp);
                return spider.parse(response);
            }
            _ => {}
        }

        let mut out = Vec::new();
        if response.request.callback != "follow_only" {
            for item in self.extract_items(response)? {
                out.push(SpiderOutput::Item(item));
            }
        }

        // Crawl rules (LinkExtractor).
        for rule in &self.spec.rules {
            let links = rule.link_extractor.extract_links(response)?;
            for link in links {
                let cb = if rule.parse_items {
                    "parse"
                } else if rule.follow {
                    "follow_only"
                } else {
                    continue;
                };
                out.push(SpiderOutput::request(
                    Request::from_url(link.url)
                        .with_callback(cb)
                        .with_render_js(self.spec.render_js),
                ));
            }
        }

        // Pagination.
        if let Some(ref pag) = self.spec.pagination {
            let page_num = response
                .request
                .meta
                .get("page_num")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(1);
            let within_limit = pag.max_pages.is_none_or(|m| page_num < m);
            if within_limit {
                let next_href = if let Some(ref css) = pag.css {
                    response.css(css)?.get()
                } else if let Some(ref xp) = pag.xpath {
                    response.xpath(xp)?.get()
                } else {
                    None
                };
                if let Some(href) = next_href
                    && let Ok(mut next_req) = response.follow(&href, "parse")
                {
                    next_req.render_js = self.spec.render_js;
                    next_req
                        .meta
                        .insert("page_num".to_string(), Value::from((page_num + 1) as u64));
                    out.push(SpiderOutput::request(next_req));
                }
            }
        }

        Ok(out)
    }
}

fn extract_fields(
    sel: &rustscrapy_core::Selector,
    fields: &BTreeMap<String, FieldExtractor>,
    base_url: &url::Url,
) -> Result<Item> {
    let mut item = Item::new();
    for (name, spec) in fields {
        let base_opt = if spec.urljoin { Some(base_url) } else { None };
        let vals = extract_helpers::query_values(
            sel,
            spec.css.as_deref(),
            spec.xpath.as_deref(),
            spec.json.as_deref(),
            spec.regex.as_deref(),
            spec.attr.as_deref(),
            false,
            spec.trim,
            false,
            false,
            base_opt,
        )?;
        if spec.all {
            let arr: Vec<Value> = vals.into_iter().map(Value::String).collect();
            item.set(name, Value::Array(arr));
        } else if let Some(first) = vals.into_iter().find(|s| !s.is_empty()) {
            item.set(name, Value::String(first));
        } else if let Some(ref def) = spec.default {
            item.set(name, Value::String(def.clone()));
        }
    }
    Ok(item)
}

fn compile_regexes(patterns: &[String]) -> Result<Vec<Regex>> {
    patterns
        .iter()
        .map(|p| {
            rustscrapy_core::sanitize::compile_bounded_regex(p).map_err(|err| {
                EngineError::Core(rustscrapy_core::RustScrapyError::InvalidSelector {
                    kind: "regex",
                    expr: p.clone(),
                    reason: err.to_string(),
                })
            })
        })
        .collect()
}
