//! Declarative TOML/JSON spider specifications and Scrapy Spider Contracts.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Result, RustScrapyError};
use crate::link::LinkExtractor;
use crate::settings::Settings;

/// Built-in spider archetype.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpiderKind {
    #[default]
    Basic,
    Crawl,
    Sitemap,
    XmlFeed,
    CsvFeed,
    JsonFeed,
}

/// Declarative field extraction rule used by TOML/JSON spiders (no compile needed!).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FieldExtractor {
    pub css: Option<String>,
    pub xpath: Option<String>,
    pub json: Option<String>,
    pub regex: Option<String>,
    pub attr: Option<String>,
    #[serde(default)]
    pub all: bool,
    #[serde(default = "default_true")]
    pub trim: bool,
    #[serde(default)]
    pub urljoin: bool,
    pub default: Option<String>,
}

fn default_true() -> bool {
    true
}

/// Next-page pagination rule.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PaginationSpec {
    pub css: Option<String>,
    pub xpath: Option<String>,
    pub max_pages: Option<usize>,
}

/// Rule mapping extracted links to a callback action (analogous to Scrapy `CrawlSpider.Rule`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSpec {
    pub link_extractor: LinkExtractor,
    #[serde(default)]
    pub follow: bool,
    #[serde(default)]
    pub parse_items: bool,
}

/// Declarative Scrapy Spider Contract (`@url`, `@returns`, `@scrapes`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpiderContract {
    pub url: String,
    #[serde(default)]
    pub min_items: Option<usize>,
    #[serde(default)]
    pub max_items: Option<usize>,
    #[serde(default)]
    pub min_requests: Option<usize>,
    #[serde(default)]
    pub scrapes: Vec<String>,
}

/// Full declarative spider definition loadable from `.toml` or `.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeclarativeSpiderSpec {
    pub name: String,
    #[serde(default)]
    pub kind: SpiderKind,
    #[serde(default)]
    pub start_urls: Vec<String>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// Optional container selector repeating once per extracted item.
    pub item_selector_css: Option<String>,
    pub item_selector_xpath: Option<String>,
    pub item_selector_json: Option<String>,
    /// Optional XML node tag for `XmlFeed` spiders.
    pub itertag: Option<String>,
    /// Optional sitemap regex filters for `Sitemap` spiders.
    #[serde(default)]
    pub sitemap_allow: Vec<String>,
    #[serde(default)]
    pub sitemap_deny: Vec<String>,
    #[serde(default)]
    pub fields: BTreeMap<String, FieldExtractor>,
    pub pagination: Option<PaginationSpec>,
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
    #[serde(default)]
    pub render_js: bool,
    #[serde(default)]
    pub contracts: Vec<SpiderContract>,
    #[serde(default)]
    pub settings: Option<Settings>,
}

impl DeclarativeSpiderSpec {
    /// Loads a declarative spider from a `.toml` or `.json` file.
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "json" {
            serde_json::from_str(&raw).map_err(|err| RustScrapyError::Serialization(err.to_string()))
        } else {
            toml::from_str(&raw).map_err(|err| RustScrapyError::Serialization(err.to_string()))
        }
    }

    /// Validates minimal invariants on the spider spec.
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(RustScrapyError::InvalidSetting {
                key: "name".to_string(),
                reason: "spider name must not be empty".to_string(),
            });
        }
        if self.start_urls.is_empty() {
            return Err(RustScrapyError::InvalidSetting {
                key: "start_urls".to_string(),
                reason: "spider must declare at least one start URL".to_string(),
            });
        }
        for u in &self.start_urls {
            crate::url_util::parse_http_url(u, crate::url_util::DEFAULT_MAX_URL_LENGTH)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarative_spec_parses_toml() {
        let raw = r#"
name = "books"
kind = "basic"
start_urls = ["https://example.com/books"]
allowed_domains = ["example.com"]
item_selector_css = "article.book"

[fields.title]
css = "h3 a::text"

[fields.price]
css = ".price::text"
regex = '([0-9.]+)'

[pagination]
css = "li.next a::attr(href)"
max_pages = 5
"#;
        let spec: DeclarativeSpiderSpec = toml::from_str(raw).expect("toml");
        spec.validate().expect("valid");
        assert_eq!(spec.name, "books");
        assert!(spec.fields.contains_key("title"));
    }
}
