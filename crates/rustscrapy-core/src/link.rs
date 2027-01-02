//! Scrapy-compatible `LinkExtractor` for `CrawlSpider` and automatic link discovery.

use std::collections::HashSet;

use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{Result, RustScrapyError};
use crate::http::Response;
use crate::url_util::{canonicalize_url, is_domain_allowed, is_domain_denied, path_extension, resolve_url};

/// Default binary/non-HTML extensions skipped by `LinkExtractor` (matches Scrapy).
pub const IGNORED_EXTENSIONS: &[&str] = &[
    "7z", "avi", "bin", "bmp", "bz2", "css", "dmg", "doc", "docx", "eot", "eps", "exe", "flac", "gif", "gz", "ico",
    "iso", "jpeg", "jpg", "js", "mkv", "mov", "mp3", "mp4", "mpeg", "mpg", "odt", "ogg", "otf", "pdf", "png", "ppt",
    "pptx", "rar", "svg", "swf", "tar", "tif", "tiff", "ttf", "wav", "webm", "webp", "woff", "woff2", "xls", "xlsx",
    "xz", "zip",
];

/// An extracted hyperlink together with anchor text and `rel="nofollow"` metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    pub url: Url,
    pub text: String,
    pub fragment: String,
    pub nofollow: bool,
}

/// Declarative filter rules for extracting links from HTML responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LinkExtractor {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub allow_domains: Vec<String>,
    pub deny_domains: Vec<String>,
    pub restrict_css: Vec<String>,
    pub restrict_xpath: Vec<String>,
    pub deny_extensions: Vec<String>,
    pub tags: Vec<String>,
    pub attrs: Vec<String>,
    pub canonicalize: bool,
    pub unique: bool,
    pub follow_nofollow: bool,
}

impl Default for LinkExtractor {
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            deny: Vec::new(),
            allow_domains: Vec::new(),
            deny_domains: Vec::new(),
            restrict_css: Vec::new(),
            restrict_xpath: Vec::new(),
            deny_extensions: IGNORED_EXTENSIONS.iter().map(|s| (*s).to_string()).collect(),
            tags: vec!["a".to_string(), "area".to_string()],
            attrs: vec!["href".to_string()],
            canonicalize: true,
            unique: true,
            follow_nofollow: true,
        }
    }
}

impl LinkExtractor {
    /// Extracts matching links from `resp`.
    pub fn extract_links(&self, resp: &Response) -> Result<Vec<Link>> {
        let allow_re = compile_all(&self.allow)?;
        let deny_re = compile_all(&self.deny)?;

        // Scope search to restricted CSS/XPath containers when provided.
        let root_sel = resp.selector();
        let scopes = if !self.restrict_css.is_empty() {
            let mut list = Vec::new();
            for css in &self.restrict_css {
                list.extend(root_sel.css(css)?.into_selectors());
            }
            list
        } else if !self.restrict_xpath.is_empty() {
            let mut list = Vec::new();
            for xp in &self.restrict_xpath {
                list.extend(root_sel.xpath(xp)?.into_selectors());
            }
            list
        } else {
            vec![root_sel]
        };

        let mut links = Vec::new();
        let mut seen = HashSet::new();

        for scope in scopes {
            for tag in &self.tags {
                let nodes = scope.css(tag)?;
                for node in nodes.nodes() {
                    let rel = node.attr("rel").unwrap_or_default().to_ascii_lowercase();
                    let nofollow = rel.split_whitespace().any(|t| t == "nofollow");
                    if nofollow && !self.follow_nofollow {
                        continue;
                    }
                    let text = node.text().split_whitespace().collect::<Vec<_>>().join(" ");
                    for attr in &self.attrs {
                        let Some(raw_href) = node.attr(attr) else {
                            continue;
                        };
                        let Some(resolved) = resolve_url(&resp.url, &raw_href) else {
                            continue;
                        };
                        if !is_domain_allowed(&resolved, &self.allow_domains) {
                            continue;
                        }
                        if is_domain_denied(&resolved, &self.deny_domains) {
                            continue;
                        }
                        if let Some(ext) = path_extension(&resolved)
                            && self.deny_extensions.iter().any(|d| d.eq_ignore_ascii_case(&ext))
                        {
                            continue;
                        }
                        let canon_str = if self.canonicalize {
                            canonicalize_url(&resolved, false, true)
                        } else {
                            resolved.to_string()
                        };
                        if !allow_re.is_empty() && !allow_re.iter().any(|r| r.is_match(&canon_str)) {
                            continue;
                        }
                        if deny_re.iter().any(|r| r.is_match(&canon_str)) {
                            continue;
                        }
                        if self.unique && !seen.insert(canon_str.clone()) {
                            continue;
                        }
                        let fragment = resolved.fragment().unwrap_or("").to_string();
                        let final_url = Url::parse(&canon_str).unwrap_or(resolved);
                        links.push(Link {
                            url: final_url,
                            text: text.clone(),
                            fragment,
                            nofollow,
                        });
                    }
                }
            }
        }
        Ok(links)
    }
}

fn compile_all(patterns: &[String]) -> Result<Vec<Regex>> {
    patterns
        .iter()
        .map(|p| {
            crate::sanitize::compile_bounded_regex(p).map_err(|err| RustScrapyError::InvalidSelector {
                kind: "regex",
                expr: p.clone(),
                reason: err.to_string(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(
        miri,
        ignore = "upstream servo_arc-0.5.0 / tendril-0.5.1 Tree Borrows / int-to-ptr limitation inside scraper/html5ever"
    )]
    fn link_extractor_filters_domains_extensions_and_css_scope() {
        let html = r#"
        <nav><a href="/products/1">Prod 1</a><a href="/products/1#frag">Dup</a><a href="/img/a.png">Img</a></nav>
        <footer><a href="/admin">Admin</a><a href="https://other.org/x">Ext</a></footer>
        "#;
        let resp = Response::from_html("https://example.com/", html).expect("resp");
        let extractor = LinkExtractor {
            allow: vec![r"/products/\d+".to_string()],
            restrict_css: vec!["nav".to_string()],
            allow_domains: vec!["example.com".to_string()],
            ..Default::default()
        };
        let links = extractor.extract_links(&resp).expect("links");
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url.as_str(), "https://example.com/products/1");
        assert_eq!(links[0].text, "Prod 1");
    }

    #[test]
    fn link_extractor_toml_uses_defaults_for_omitted_fields() {
        let parsed: LinkExtractor = toml::from_str(
            r#"
allow = ['/article/\d+']
allow_domains = ["example.com"]
"#,
        )
        .expect("toml");
        assert_eq!(parsed.allow, vec![r"/article/\d+".to_string()]);
        assert_eq!(parsed.allow_domains, vec!["example.com".to_string()]);
        assert!(parsed.deny.is_empty());
        assert!(parsed.deny_domains.is_empty());
        assert!(parsed.restrict_xpath.is_empty());
        assert_eq!(parsed.tags, vec!["a".to_string(), "area".to_string()]);
        assert_eq!(parsed.attrs, vec!["href".to_string()]);
        assert!(parsed.canonicalize);
        assert!(parsed.unique);
        assert!(parsed.follow_nofollow);
        assert_eq!(parsed.deny_extensions.len(), IGNORED_EXTENSIONS.len());
    }
}
