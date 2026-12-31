//! Structured page metadata extraction: HTML `<meta>`, canonical URL, OpenGraph,
//! Twitter Cards, and JSON-LD (`<script type="application/ld+json">`).

use std::collections::BTreeMap;

use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::url_util::resolve_url;

/// Structured metadata harvested from an HTML document's `<head>` and JSON-LD scripts.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PageMetadata {
    pub title: Option<String>,
    pub description: Option<String>,
    pub author: Option<String>,
    pub language: Option<String>,
    pub canonical_url: Option<String>,
    pub robots: Option<String>,
    pub keywords: Vec<String>,
    pub open_graph: BTreeMap<String, String>,
    pub twitter_card: BTreeMap<String, String>,
    pub json_ld: Vec<Value>,
}

/// Extracts metadata, OpenGraph, Twitter Card, and JSON-LD blocks from HTML.
pub fn extract_metadata(html: &str, base_url: Option<&Url>) -> PageMetadata {
    let doc = Html::parse_document(html);
    let mut meta = PageMetadata::default();

    if let Ok(sel) = Selector::parse("html")
        && let Some(el) = doc.select(&sel).next()
        && let Some(lang) = el.value().attr("lang")
    {
        let clean = lang.trim();
        if !clean.is_empty() {
            meta.language = Some(clean.to_string());
        }
    }

    if let Ok(sel) = Selector::parse("title")
        && let Some(el) = doc.select(&sel).next()
    {
        let t = el
            .text()
            .collect::<Vec<_>>()
            .join("")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if !t.is_empty() {
            meta.title = Some(t);
        }
    }

    if let Ok(sel) = Selector::parse("link[rel~='canonical']")
        && let Some(el) = doc.select(&sel).next()
        && let Some(href) = el.value().attr("href")
    {
        let resolved = base_url
            .and_then(|b| resolve_url(b, href))
            .map(|u| u.to_string())
            .unwrap_or_else(|| href.trim().to_string());
        if !resolved.is_empty() {
            meta.canonical_url = Some(resolved);
        }
    }

    if let Ok(sel) = Selector::parse("meta") {
        for el in doc.select(&sel) {
            let content = el.value().attr("content").unwrap_or("").trim();
            if content.is_empty() {
                continue;
            }
            if let Some(prop) = el.value().attr("property") {
                let p = prop.trim().to_ascii_lowercase();
                if let Some(og_key) = p.strip_prefix("og:") {
                    meta.open_graph.insert(og_key.to_string(), content.to_string());
                } else if let Some(tw_key) = p.strip_prefix("twitter:") {
                    meta.twitter_card.insert(tw_key.to_string(), content.to_string());
                }
            }
            if let Some(name) = el.value().attr("name") {
                let n = name.trim().to_ascii_lowercase();
                match n.as_str() {
                    "description" if meta.description.is_none() => meta.description = Some(content.to_string()),
                    "author" if meta.author.is_none() => meta.author = Some(content.to_string()),
                    "robots" if meta.robots.is_none() => meta.robots = Some(content.to_string()),
                    "keywords" => {
                        for kw in content.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            meta.keywords.push(kw.to_string());
                        }
                    }
                    _ => {
                        if let Some(tw_key) = n.strip_prefix("twitter:") {
                            meta.twitter_card.insert(tw_key.to_string(), content.to_string());
                        }
                    }
                }
            }
        }
    }

    if let Ok(sel) = Selector::parse("script[type='application/ld+json']") {
        for el in doc.select(&sel) {
            let raw: String = el.text().collect();
            if let Ok(val) = serde_json::from_str::<Value>(raw.trim()) {
                meta.json_ld.push(val);
            }
        }
    }

    meta
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(
        miri,
        ignore = "upstream servo_arc-0.5.0 / tendril-0.5.1 Tree Borrows / int-to-ptr limitation inside scraper/html5ever"
    )]
    fn extracts_og_twitter_canonical_and_json_ld() {
        let html = r#"
        <html lang="en"><head>
          <title>Article Title</title>
          <link rel="canonical" href="/post/42">
          <meta name="description" content="Summary text">
          <meta name="author" content="Ada">
          <meta name="keywords" content="rust, scraping, web">
          <meta property="og:title" content="OG Title">
          <meta name="twitter:card" content="summary_large_image">
          <script type="application/ld+json">{"@type":"Article","headline":"Hello"}</script>
        </head><body></body></html>
        "#;
        let base = Url::parse("https://example.com/blog/").expect("url");
        let m = extract_metadata(html, Some(&base));
        assert_eq!(m.language.as_deref(), Some("en"));
        assert_eq!(m.title.as_deref(), Some("Article Title"));
        assert_eq!(m.canonical_url.as_deref(), Some("https://example.com/post/42"));
        assert_eq!(m.open_graph.get("title").map(String::as_str), Some("OG Title"));
        assert_eq!(
            m.twitter_card.get("card").map(String::as_str),
            Some("summary_large_image")
        );
        assert_eq!(m.keywords, vec!["rust", "scraping", "web"]);
        assert_eq!(m.json_ld.len(), 1);
    }
}
