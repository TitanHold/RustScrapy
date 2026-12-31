//! Project scaffolding (`startproject`, `genspider`) and `rustscrapy.toml` discovery.

use std::path::{Path, PathBuf};

use rustscrapy_core::SpiderKind;
use serde::{Deserialize, Serialize};

use crate::error::{EngineError, Result};

/// Metadata describing a discovered RustScrapy project directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectInfo {
    pub root: PathBuf,
    pub name: String,
    pub settings_path: PathBuf,
    pub spiders_dir: PathBuf,
    pub spiders: Vec<PathBuf>,
}

/// Scaffolds a new RustScrapy project directory (`rustscrapy startproject <name>`).
pub fn startproject(parent: &Path, name: &str) -> Result<PathBuf> {
    let clean = sanitize_project_name(name)?;
    let root = parent.join(&clean);
    if root.exists() {
        return Err(EngineError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("directory '{}' already exists", root.display()),
        )));
    }
    let spiders_dir = root.join("spiders");
    let src_dir = root.join("src");
    std::fs::create_dir_all(&spiders_dir)?;
    std::fs::create_dir_all(&src_dir)?;

    let toml_cfg = format!(
        r#"[settings]
bot_name = "{clean}"
user_agent = "{clean}/0.1 (+https://example.com)"
concurrent_requests = 16
concurrent_requests_per_domain = 8
download_delay_ms = 250
randomize_download_delay = true
robotstxt_obey = true
autothrottle_enabled = true
autothrottle_start_delay_ms = 500
autothrottle_max_delay_ms = 10000
autothrottle_target_concurrency = 2.0
cookies_enabled = true
retry_enabled = true
retry_times = 3
challenge_policy = "skip_and_log"
dupefilter_backend = "hash_set"
log_level = "info"
"#
    );
    std::fs::write(root.join("rustscrapy.toml"), toml_cfg)?;

    let cargo_toml = format!(
        r#"[package]
name = "{clean}"
version = "0.1.0"
edition = "2024"

[dependencies]
rustscrapy = "0.1"
serde = {{ version = "1", features = ["derive"] }}
tokio = {{ version = "1", features = ["full"] }}
"#
    );
    std::fs::write(root.join("Cargo.toml"), cargo_toml)?;

    let main_rs = r#"use rustscrapy::prelude::*;

#[derive(Debug, serde::Serialize, FromResponse)]
struct PageSummary {
    #[scrape(css = "title::text", default = "Untitled")]
    title: String,
    #[scrape(css = "h1::text")]
    heading: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let settings = Settings::from_toml_file(std::path::Path::new("rustscrapy.toml"))?;
    let spec = DeclarativeSpiderSpec::from_file(std::path::Path::new("spiders/example.toml"))?;
    let spider = std::sync::Arc::new(DeclarativeSpider::new(spec)?);
    let report = Crawler::new(settings)?.run(spider).await?;
    println!("Scraped {} items ({})", report.items.len(), report.close_reason);
    Ok(())
}
"#;
    std::fs::write(src_dir.join("main.rs"), main_rs)?;

    let gitignore = "/target/\n/.jobdir/\n/httpcache/\noutput.*\n";
    std::fs::write(root.join(".gitignore"), gitignore)?;

    let readme = format!(
        "# {clean}\n\nScaffolded with `rustscrapy startproject {clean}`.\n\n\
         ## Quick Commands\n\n\
         - `rustscrapy list`\n\
         - `rustscrapy genspider news example.com --template crawl`\n\
         - `rustscrapy crawl example -o items.jsonl`\n\
         - `rustscrapy check`\n"
    );
    std::fs::write(root.join("README.md"), readme)?;

    genspider(&spiders_dir, "example", "example.com", SpiderKind::Basic)?;
    Ok(root)
}

/// Generates a declarative `.toml` spider template (`rustscrapy genspider <name> <domain>`).
pub fn genspider(spiders_dir: &Path, name: &str, domain: &str, kind: SpiderKind) -> Result<PathBuf> {
    let clean = sanitize_project_name(name)?;
    std::fs::create_dir_all(spiders_dir)?;
    let path = spiders_dir.join(format!("{clean}.toml"));
    let clean_domain = domain
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');

    let content = match kind {
        SpiderKind::Basic => format!(
            r#"name = "{clean}"
kind = "basic"
start_urls = ["https://{clean_domain}/"]
allowed_domains = ["{clean_domain}"]
# item_selector_css = "article.item"

[fields.title]
css = "h1::text"
default = ""

[fields.links]
css = "a::attr(href)"
all = true
urljoin = true

[[contracts]]
url = "https://{clean_domain}/"
min_items = 1
scrapes = ["title"]
"#
        ),
        SpiderKind::Crawl => format!(
            r#"name = "{clean}"
kind = "crawl"
start_urls = ["https://{clean_domain}/"]
allowed_domains = ["{clean_domain}"]

[fields.title]
css = "title::text"

[[rules]]
follow = true
parse_items = true
[rules.link_extractor]
allow = [".*"]
deny = ["/logout", "/admin"]
allow_domains = ["{clean_domain}"]
deny_domains = []
restrict_css = []
restrict_xpath = []
deny_extensions = ["png", "jpg", "jpeg", "gif", "pdf", "zip", "css", "js"]
tags = ["a"]
attrs = ["href"]
canonicalize = true
unique = true
follow_nofollow = true
"#
        ),
        SpiderKind::Sitemap => format!(
            r#"name = "{clean}"
kind = "sitemap"
start_urls = ["https://{clean_domain}/sitemap.xml"]
allowed_domains = ["{clean_domain}"]
sitemap_allow = []
sitemap_deny = []

[fields.title]
css = "title::text"
"#
        ),
        SpiderKind::XmlFeed => format!(
            r#"name = "{clean}"
kind = "xml_feed"
start_urls = ["https://{clean_domain}/feed.xml"]
allowed_domains = ["{clean_domain}"]
itertag = "item"
"#
        ),
        SpiderKind::CsvFeed => format!(
            r#"name = "{clean}"
kind = "csv_feed"
start_urls = ["https://{clean_domain}/data.csv"]
allowed_domains = ["{clean_domain}"]
"#
        ),
        SpiderKind::JsonFeed => format!(
            r#"name = "{clean}"
kind = "json_feed"
start_urls = ["https://{clean_domain}/api/items.json"]
allowed_domains = ["{clean_domain}"]
item_selector_json = "$.items[*]"
"#
        ),
    };
    std::fs::write(&path, content)?;
    Ok(path)
}

/// Searches `start_dir` and its ancestors for `rustscrapy.toml` and enumerates spider specs.
pub fn discover_project(start_dir: &Path) -> Option<ProjectInfo> {
    let mut cur = start_dir.to_path_buf();
    loop {
        let cfg = cur.join("rustscrapy.toml");
        if cfg.exists() {
            let settings = rustscrapy_core::Settings::from_toml_file(&cfg).unwrap_or_default();
            let spiders_dir = cur.join("spiders");
            let mut spiders = Vec::new();
            if spiders_dir.is_dir()
                && let Ok(rd) = std::fs::read_dir(&spiders_dir)
            {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if matches!(p.extension().and_then(|e| e.to_str()), Some("toml" | "json")) {
                        spiders.push(p);
                    }
                }
                spiders.sort();
            }
            return Some(ProjectInfo {
                root: cur,
                name: settings.bot_name,
                settings_path: cfg,
                spiders_dir,
                spiders,
            });
        }
        if !cur.pop() {
            return None;
        }
    }
}

fn sanitize_project_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(EngineError::Core(rustscrapy_core::RustScrapyError::InvalidSetting {
            key: "name".to_string(),
            reason: format!("invalid name '{trimmed}' (use ASCII letters, digits, '_', or '-')"),
        }));
    }
    Ok(trimmed.to_string())
}
