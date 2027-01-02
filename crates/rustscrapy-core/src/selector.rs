//! Unified CSS (with `::text` / `::attr(name)` pseudo-elements), XPath, JSONPath, and Regex selectors.

use regex::Regex;
use scraper::{Html, Selector as CssSelector};
use serde_json::Value;

use crate::error::{Result, RustScrapyError};
use crate::jsonpath::eval_json;
use crate::xpath::{XPathItem, eval_xpath};

/// Underlying parsed document backing a [`Selector`].
#[derive(Debug, Clone)]
enum SelectorSource {
    Html(String),
    Json(Value),
    Text(String),
}

/// Unified selector modeled on Scrapy's Parsel `Selector`.
#[derive(Debug, Clone)]
pub struct Selector {
    source: SelectorSource,
}

/// A matched fragment returned inside a [`SelectorList`].
#[derive(Debug, Clone)]
pub enum SelectedNode {
    HtmlFragment(String),
    Text(String),
    Json(Value),
}

impl SelectedNode {
    /// Returns the extracted text representation (for HTML fragments, strips tags and concatenates text nodes).
    pub fn text(&self) -> String {
        match self {
            Self::Text(s) => s.clone(),
            Self::HtmlFragment(html) => {
                let doc = Html::parse_fragment(html);
                doc.root_element().text().collect::<Vec<_>>().join("")
            }
            Self::Json(v) => json_value_to_string(v),
        }
    }

    /// Returns raw HTML for fragments, text for strings, or serialized JSON for values.
    pub fn raw(&self) -> String {
        match self {
            Self::HtmlFragment(h) => h.clone(),
            Self::Text(t) => t.clone(),
            Self::Json(v) => serde_json::to_string(v).unwrap_or_default(),
        }
    }

    /// Returns an HTML attribute value if this node is an HTML element fragment.
    pub fn attr(&self, name: &str) -> Option<String> {
        match self {
            Self::HtmlFragment(html) => {
                let doc = Html::parse_fragment(html);
                let root = doc.root_element();
                // `parse_fragment` wraps the fragment in `<html>`; inspect its first element child.
                let el = root.children().find_map(scraper::ElementRef::wrap).unwrap_or(root);
                el.value().attr(name).map(str::to_string)
            }
            _ => None,
        }
    }

    /// Converts this node into a nested [`Selector`] for chaining (`.css(...).xpath(...)`).
    pub fn into_selector(self) -> Selector {
        match self {
            Self::HtmlFragment(h) => Selector::from_html(h),
            Self::Text(t) => Selector::from_text(t),
            Self::Json(v) => Selector::from_json(v),
        }
    }

    /// Returns the underlying JSON value if available.
    pub fn as_json(&self) -> Option<&Value> {
        match self {
            Self::Json(v) => Some(v),
            _ => None,
        }
    }
}

/// Ordered collection of selector matches providing Scrapy's `get()` / `getall()` / `re()` API.
#[derive(Debug, Clone, Default)]
pub struct SelectorList {
    items: Vec<SelectedNode>,
}

impl SelectorList {
    /// Creates a `SelectorList` from nodes.
    pub fn new(items: Vec<SelectedNode>) -> Self {
        Self { items }
    }

    /// Returns the first extracted string value (analogous to Scrapy `.get()`).
    pub fn get(&self) -> Option<String> {
        self.items.first().map(SelectedNode::text)
    }

    /// Returns the first extracted string value, or `default` if empty.
    pub fn get_or(&self, default: &str) -> String {
        self.get().unwrap_or_else(|| default.to_string())
    }

    /// Returns all extracted string values (analogous to Scrapy `.getall()`).
    pub fn getall(&self) -> Vec<String> {
        self.items.iter().map(SelectedNode::text).collect()
    }

    /// Returns the raw HTML/JSON string of the first match.
    pub fn get_raw(&self) -> Option<String> {
        self.items.first().map(SelectedNode::raw)
    }

    /// Returns raw HTML/JSON strings for all matches.
    pub fn getall_raw(&self) -> Vec<String> {
        self.items.iter().map(SelectedNode::raw).collect()
    }

    /// Returns the first matched node as a [`Selector`] list item.
    pub fn nodes(&self) -> &[SelectedNode] {
        &self.items
    }

    /// Consumes into nested [`Selector`] objects for iterating records cleanly.
    pub fn into_selectors(self) -> Vec<Selector> {
        self.items.into_iter().map(SelectedNode::into_selector).collect()
    }

    /// Chains a CSS query across every matched item.
    pub fn css(&self, expr: &str) -> Result<Self> {
        let mut out = Vec::new();
        for item in &self.items {
            let sel = item.clone().into_selector();
            out.extend(sel.css(expr)?.items);
        }
        Ok(Self { items: out })
    }

    /// Chains an XPath query across every matched item.
    pub fn xpath(&self, expr: &str) -> Result<Self> {
        let mut out = Vec::new();
        for item in &self.items {
            let sel = item.clone().into_selector();
            out.extend(sel.xpath(expr)?.items);
        }
        Ok(Self { items: out })
    }

    /// Chains a JSONPath query across every matched item.
    pub fn jsonpath(&self, expr: &str) -> Result<Self> {
        let mut out = Vec::new();
        for item in &self.items {
            let sel = item.clone().into_selector();
            out.extend(sel.jsonpath(expr)?.items);
        }
        Ok(Self { items: out })
    }

    /// Applies a regex across every matched item's text.
    pub fn re(&self, pattern: &str) -> Result<Vec<String>> {
        let re = crate::sanitize::compile_bounded_regex(pattern).map_err(|err| RustScrapyError::InvalidSelector {
            kind: "regex",
            expr: pattern.to_string(),
            reason: err.to_string(),
        })?;
        let mut out = Vec::new();
        for item in &self.items {
            let text = item.text();
            collect_regex_matches(&re, &text, &mut out);
        }
        Ok(out)
    }

    /// Returns the first regex match across all items.
    pub fn re_first(&self, pattern: &str) -> Result<Option<String>> {
        Ok(self.re(pattern)?.into_iter().next())
    }

    /// Number of matches.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` if empty.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

impl Selector {
    /// Creates an HTML selector.
    pub fn from_html(html: impl Into<String>) -> Self {
        Self {
            source: SelectorSource::Html(html.into()),
        }
    }

    /// Creates a JSON selector from an already parsed value.
    pub fn from_json(val: Value) -> Self {
        Self {
            source: SelectorSource::Json(val),
        }
    }

    /// Creates a JSON selector from raw JSON text (falling back to plain text on invalid JSON).
    pub fn from_json_text(text: &str) -> Self {
        match serde_json::from_str::<Value>(text) {
            Ok(v) => Self::from_json(v),
            Err(_) => Self::from_text(text),
        }
    }

    /// Creates a plain-text selector.
    pub fn from_text(text: impl Into<String>) -> Self {
        Self {
            source: SelectorSource::Text(text.into()),
        }
    }

    /// Returns raw source text.
    pub fn raw_text(&self) -> String {
        match &self.source {
            SelectorSource::Html(h) => h.clone(),
            SelectorSource::Text(t) => t.clone(),
            SelectorSource::Json(v) => serde_json::to_string(v).unwrap_or_default(),
        }
    }

    /// Evaluates a CSS selector with Scrapy/Parsel pseudo-element support:
    /// - `a::attr(href)` extracts the `href` attribute
    /// - `h1::text` extracts direct text nodes
    /// - `h1::alltext` extracts all descendant text
    pub fn css(&self, expr: &str) -> Result<SelectorList> {
        let html = match &self.source {
            SelectorSource::Html(h) => h.as_str(),
            SelectorSource::Text(t) => t.as_str(),
            SelectorSource::Json(_) => return Ok(SelectorList::default()),
        };
        let (base_css, pseudo) = split_css_pseudo(expr.trim());
        let doc = if looks_like_full_document(html) {
            Html::parse_document(html)
        } else {
            Html::parse_fragment(html)
        };
        let parsed = CssSelector::parse(base_css).map_err(|err| RustScrapyError::InvalidSelector {
            kind: "css",
            expr: expr.to_string(),
            reason: format!("{err:?}"),
        })?;
        let mut items = Vec::new();
        for el in doc.select(&parsed) {
            match &pseudo {
                CssPseudo::None => {
                    items.push(SelectedNode::HtmlFragment(el.html()));
                }
                CssPseudo::Text => {
                    // Scrapy `::text` returns direct text children (not deep nested tags unless `::alltext`).
                    let mut found_direct = false;
                    for child in el.children() {
                        if let scraper::Node::Text(t) = child.value() {
                            items.push(SelectedNode::Text(t.text.to_string()));
                            found_direct = true;
                        }
                    }
                    if !found_direct {
                        let all: String = el.text().collect();
                        if !all.is_empty() {
                            items.push(SelectedNode::Text(all));
                        }
                    }
                }
                CssPseudo::AllText => {
                    let all: String = el.text().collect();
                    items.push(SelectedNode::Text(all));
                }
                CssPseudo::Attr(attr_name) => {
                    if let Some(val) = el.value().attr(attr_name) {
                        items.push(SelectedNode::Text(val.to_string()));
                    }
                }
            }
        }
        Ok(SelectorList::new(items))
    }

    /// Evaluates an XPath 1.0+ expression against HTML content.
    pub fn xpath(&self, expr: &str) -> Result<SelectorList> {
        let html = match &self.source {
            SelectorSource::Html(h) => h.as_str(),
            SelectorSource::Text(t) => t.as_str(),
            SelectorSource::Json(_) => return Ok(SelectorList::default()),
        };
        let doc = if looks_like_full_document(html) {
            Html::parse_document(html)
        } else {
            Html::parse_fragment(html)
        };
        let results = eval_xpath(&doc, expr)?;
        let items = results
            .into_iter()
            .map(|item| match item {
                XPathItem::Element { .. } => SelectedNode::HtmlFragment(item.html_value(&doc)),
                XPathItem::Text(s) => SelectedNode::Text(s),
                XPathItem::Number(_) | XPathItem::Bool(_) => SelectedNode::Text(item.into_string_value(&doc)),
            })
            .collect();
        Ok(SelectorList::new(items))
    }

    /// Evaluates a JSONPath (`$.a.b[*]`) or JSON Pointer (`/a/b/0`) expression.
    pub fn jsonpath(&self, expr: &str) -> Result<SelectorList> {
        let parsed = match &self.source {
            SelectorSource::Json(v) => std::borrow::Cow::Borrowed(v),
            SelectorSource::Text(t) | SelectorSource::Html(t) => {
                let v: Value = serde_json::from_str(t).map_err(|err| RustScrapyError::InvalidSelector {
                    kind: "json",
                    expr: expr.to_string(),
                    reason: format!("source is not valid JSON: {err}"),
                })?;
                std::borrow::Cow::Owned(v)
            }
        };
        let matches = eval_json(&parsed, expr)?;
        let items = matches.into_iter().cloned().map(SelectedNode::Json).collect();
        Ok(SelectorList::new(items))
    }

    /// Extracts regex matches from the source text.
    pub fn re(&self, pattern: &str) -> Result<Vec<String>> {
        let re = crate::sanitize::compile_bounded_regex(pattern).map_err(|err| RustScrapyError::InvalidSelector {
            kind: "regex",
            expr: pattern.to_string(),
            reason: err.to_string(),
        })?;
        let text = self.raw_text();
        let mut out = Vec::new();
        collect_regex_matches(&re, &text, &mut out);
        Ok(out)
    }

    /// Returns the first regex match from the source text.
    pub fn re_first(&self, pattern: &str) -> Result<Option<String>> {
        Ok(self.re(pattern)?.into_iter().next())
    }
}

enum CssPseudo {
    None,
    Text,
    AllText,
    Attr(String),
}

fn split_css_pseudo(expr: &str) -> (&str, CssPseudo) {
    if let Some(base) = expr.strip_suffix("::alltext") {
        let b = if base.trim().is_empty() { "*" } else { base.trim() };
        return (b, CssPseudo::AllText);
    }
    if let Some(base) = expr.strip_suffix("::text") {
        let b = if base.trim().is_empty() { "*" } else { base.trim() };
        return (b, CssPseudo::Text);
    }
    if let Some(idx) = expr.rfind("::attr(")
        && expr.ends_with(')')
    {
        let attr_name = expr[idx + 7..expr.len() - 1].trim();
        let base = expr[..idx].trim();
        let b = if base.is_empty() { "*" } else { base };
        return (b, CssPseudo::Attr(attr_name.to_string()));
    }
    (expr, CssPseudo::None)
}

fn looks_like_full_document(html: &str) -> bool {
    let end = crate::sanitize::floor_char_boundary(html, 256);
    let head = html[..end].to_ascii_lowercase();
    head.contains("<!doctype") || head.contains("<html")
}

fn collect_regex_matches(re: &Regex, text: &str, out: &mut Vec<String>) {
    if re.captures_len() > 1 {
        for cap in re.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                out.push(m.as_str().to_string());
            } else if let Some(m) = cap.get(0) {
                out.push(m.as_str().to_string());
            }
        }
    } else {
        for m in re.find_iter(text) {
            out.push(m.as_str().to_string());
        }
    }
}

/// Converts a JSON scalar/value to a display string without extra quotes around strings.
pub(crate) fn json_value_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(
        miri,
        ignore = "upstream servo_arc-0.5.0 / tendril-0.5.1 Tree Borrows / int-to-ptr limitation inside scraper/html5ever"
    )]
    fn css_pseudo_elements_and_chaining() {
        let sel = Selector::from_html(
            r#"<div class="card"><h2><a href="/x">Hello</a></h2><p>Price: <b>$12.50</b></p></div>"#,
        );
        assert_eq!(sel.css("h2 a::text").expect("ok").get().as_deref(), Some("Hello"));
        assert_eq!(sel.css("h2 a::attr(href)").expect("ok").get().as_deref(), Some("/x"));
        assert_eq!(
            sel.css("p::alltext").expect("ok").get().as_deref(),
            Some("Price: $12.50")
        );
        assert_eq!(
            sel.css("p")
                .expect("ok")
                .re_first(r"\$([0-9.]+)")
                .expect("ok")
                .as_deref(),
            Some("12.50")
        );
    }

    #[test]
    fn json_selector_extracts_values() {
        let sel = Selector::from_json_text(r#"{"items":[{"name":"a"},{"name":"b"}]}"#);
        assert_eq!(sel.jsonpath("$.items[*].name").expect("ok").getall(), vec!["a", "b"]);
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "upstream servo_arc-0.5.0 / tendril-0.5.1 Tree Borrows / int-to-ptr limitation inside scraper/html5ever"
    )]
    fn utf8_straddling_byte_256_does_not_panic() {
        let html = format!("{}é<p>ok</p>", "a".repeat(255));
        let sel = Selector::from_html(html);
        assert_eq!(sel.css("p::text").expect("ok").get().as_deref(), Some("ok"));
        assert!(!looks_like_full_document(&format!("{}é", "x".repeat(255))));
    }
}
