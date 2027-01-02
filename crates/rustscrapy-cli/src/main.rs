#![forbid(unsafe_code)]
//! RustScrapy CLI — a modern pure-Rust rewrite of Python's Scrapy and GoScrapy.

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use rustscrapy_core::{
    DeclarativeSpiderSpec, FeedConfig, FeedFormat, LinkExtractor, Request, Response, RobotsTxt, Settings, SpiderKind,
    decode_items, encode_items, sanitize_for_terminal,
};
use rustscrapy_engine::{Crawler, DeclarativeSpider, HttpDownloader, discover_project, genspider, startproject};
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "rustscrapy",
    version,
    about = "A modern pure-Rust rewrite of Python's Scrapy and GoScrapy"
)]
struct Cli {
    /// Increase log verbosity (`debug`, `trace`, `info`, `warn`, `error`).
    #[arg(long, global = true, env = "RUSTSCRAPY_LOG")]
    log_level: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SpiderTemplate {
    Basic,
    Crawl,
    Sitemap,
    Xml,
    Csv,
    Json,
}

impl From<SpiderTemplate> for SpiderKind {
    fn from(t: SpiderTemplate) -> Self {
        match t {
            SpiderTemplate::Basic => Self::Basic,
            SpiderTemplate::Crawl => Self::Crawl,
            SpiderTemplate::Sitemap => Self::Sitemap,
            SpiderTemplate::Xml => Self::XmlFeed,
            SpiderTemplate::Csv => Self::CsvFeed,
            SpiderTemplate::Json => Self::JsonFeed,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scaffold a new RustScrapy project directory.
    Startproject {
        /// Name of the project directory to create.
        name: String,
        /// Parent directory where the project should be created.
        #[arg(long, default_value = ".")]
        dir: PathBuf,
    },
    /// Generate a declarative spider template inside `./spiders/` (or `--dir`).
    Genspider {
        /// Spider name.
        name: String,
        /// Target domain (e.g. example.com).
        domain: String,
        /// Spider template archetype.
        #[arg(short = 't', long, value_enum, default_value_t = SpiderTemplate::Basic)]
        template: SpiderTemplate,
        /// Directory where the spider TOML should be written.
        #[arg(long, default_value = "spiders")]
        dir: PathBuf,
    },
    /// Crawl a named spider in the current RustScrapy project.
    Crawl {
        /// Spider name (matches `spiders/<name>.toml` or `name` field inside).
        spider: String,
        /// Append scraped items to output file (format inferred from extension).
        #[arg(short = 'o', long = "output")]
        output_append: Vec<PathBuf>,
        /// Overwrite output file with scraped items (format inferred from extension).
        #[arg(short = 'O', long = "overwrite-output")]
        output_overwrite: Vec<PathBuf>,
        /// Override a setting (`KEY=VALUE`, accepts Scrapy uppercase names).
        #[arg(short = 's', long = "set")]
        settings: Vec<String>,
        /// Persistent JOBDIR checkpoint directory for pause/resume.
        #[arg(long)]
        jobdir: Option<PathBuf>,
        /// Launch the live Ratatui terminal telemetry dashboard.
        #[arg(long)]
        tui: bool,
    },
    /// Run a standalone declarative spider TOML/JSON file without compiling.
    Runspider {
        /// Path to the `.toml` or `.json` spider specification.
        file: PathBuf,
        #[arg(short = 'o', long = "output")]
        output_append: Vec<PathBuf>,
        #[arg(short = 'O', long = "overwrite-output")]
        output_overwrite: Vec<PathBuf>,
        #[arg(short = 's', long = "set")]
        settings: Vec<String>,
        #[arg(long)]
        jobdir: Option<PathBuf>,
        #[arg(long)]
        tui: bool,
    },
    /// Download a single URL through RustScrapy's SSRF-safe downloader and display metadata/body.
    Fetch {
        /// URL to download.
        url: String,
        /// Request header (`Key: Value`).
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,
        /// Include response headers in output.
        #[arg(long)]
        show_headers: bool,
        /// Allow loopback/private IPs (for local development).
        #[arg(long)]
        allow_private: bool,
        /// Optional CDP WebSocket endpoint for JS rendering.
        #[arg(long)]
        cdp: Option<String>,
        /// Override a setting (`KEY=VALUE`).
        #[arg(short = 's', long = "set")]
        settings: Vec<String>,
    },
    /// Extract data from a URL or local HTML/JSON file using CSS, XPath, JSONPath, or Regex.
    Parse {
        /// HTTP(S) URL or local file path.
        target: String,
        #[arg(long)]
        css: Option<String>,
        #[arg(long)]
        xpath: Option<String>,
        #[arg(long)]
        json: Option<String>,
        #[arg(long)]
        regex: Option<String>,
        /// Print all matches as a JSON array instead of one line per match.
        #[arg(long)]
        as_json: bool,
        /// Allow loopback/private IPs when fetching a URL.
        #[arg(long)]
        allow_private: bool,
    },
    /// Launch an interactive REPL shell to test CSS, XPath, JSONPath, regex, links, and robots.txt.
    Shell {
        /// HTTP(S) URL or local file path.
        target: String,
        /// Allow loopback/private IPs when fetching a URL.
        #[arg(long)]
        allow_private: bool,
    },
    /// List spiders discovered in the current RustScrapy project.
    List,
    /// Run declarative spider contracts (`@url`, `@returns`, `@scrapes`).
    Check {
        /// Optional spider file path (checks all project spiders when omitted).
        spider: Option<PathBuf>,
        /// Allow loopback/private IPs during contract fetches.
        #[arg(long)]
        allow_private: bool,
    },
    /// Inspect effective settings (secrets/proxy credentials are redacted).
    Settings {
        /// Fetch a single setting by key.
        #[arg(long)]
        get: Option<String>,
        /// Dump full effective settings as TOML.
        #[arg(long)]
        all: bool,
        #[arg(short = 's', long = "set")]
        settings: Vec<String>,
    },
    /// Fetch and evaluate a target site's RFC 9309 `robots.txt`.
    Robots {
        /// URL to test against its origin's `/robots.txt` (or local robots.txt path).
        url: String,
        #[arg(long, default_value = "RustScrapy/0.1")]
        user_agent: String,
        #[arg(long)]
        allow_private: bool,
    },
    /// Convert a scraped feed file between JSON, JSONL, CSV, XML, Markdown, and SQLite.
    Export {
        /// Input file path (JSON, JSONL, CSV, or SQLite).
        input: PathBuf,
        /// Output file path.
        output: PathBuf,
        /// Explicit output format override.
        #[arg(short = 'f', long)]
        format: Option<String>,
        /// Overwrite existing output instead of appending.
        #[arg(long)]
        overwrite: bool,
    },
    /// Run an in-process loopback crawl benchmark (zero external network traffic).
    Bench {
        /// Number of synthetic HTML pages served locally.
        #[arg(long, default_value_t = 200)]
        pages: usize,
        /// Global concurrent request count.
        #[arg(long, default_value_t = 16)]
        concurrency: usize,
    },
    /// Defensively classify WAF blocks, CAPTCHAs, rate limits, or auth walls on a URL or saved response.
    ProbeBlockers {
        /// HTTP(S) URL or local HTML file path.
        target: String,
        /// Emit structured JSON classification.
        #[arg(long)]
        as_json: bool,
        /// Allow loopback/private IPs when fetching a URL.
        #[arg(long)]
        allow_private: bool,
    },
    /// Convert an HTML page (URL or local file) into clean Markdown or readable article text.
    Markdown {
        /// HTTP(S) URL or local HTML file path.
        target: String,
        /// Isolate the main readable article and strip nav/header/footer chrome.
        #[arg(long)]
        readable: bool,
        /// Allow loopback/private IPs when fetching a URL.
        #[arg(long)]
        allow_private: bool,
    },
    /// Extract OpenGraph, Twitter Card, canonical URL, meta tags, and JSON-LD as JSON.
    Metadata {
        /// HTTP(S) URL or local HTML file path.
        target: String,
        /// Allow loopback/private IPs when fetching a URL.
        #[arg(long)]
        allow_private: bool,
    },
    /// Extract HTML forms, resolved action URLs, methods, and input fields as JSON.
    Forms {
        /// HTTP(S) URL or local HTML file path.
        target: String,
        /// Allow loopback/private IPs when fetching a URL.
        #[arg(long)]
        allow_private: bool,
    },
    /// Print version and compiled feature flags.
    Version,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(cli.log_level.as_deref());

    match cli.command {
        Commands::Startproject { name, dir } => {
            let root = startproject(&dir, &name)?;
            println!("Created RustScrapy project at {}", root.display());
            println!(
                "Next steps:\n  cd {name}\n  rustscrapy list\n  rustscrapy runspider spiders/example.toml -O items.jsonl"
            );
        }
        Commands::Genspider {
            name,
            domain,
            template,
            dir,
        } => {
            let path = genspider(&dir, &name, &domain, template.into())?;
            println!("Created spider template at {}", path.display());
        }
        Commands::Crawl {
            spider,
            output_append,
            output_overwrite,
            settings,
            jobdir,
            tui,
        } => {
            let cwd = std::env::current_dir()?;
            let project = discover_project(&cwd).context(
                "no rustscrapy.toml found in current or parent directories (use `runspider` for standalone files)",
            )?;
            let spec_path = find_spider_in_project(&project.spiders, &spider)?;
            let base_settings = Settings::from_toml_file(&project.settings_path)?;
            run_declarative_spider(
                base_settings,
                &spec_path,
                output_append,
                output_overwrite,
                settings,
                jobdir,
                tui,
            )
            .await?;
        }
        Commands::Runspider {
            file,
            output_append,
            output_overwrite,
            settings,
            jobdir,
            tui,
        } => {
            let cwd = std::env::current_dir()?;
            let base_settings = discover_project(&cwd)
                .and_then(|p| Settings::from_toml_file(&p.settings_path).ok())
                .unwrap_or_default();
            run_declarative_spider(
                base_settings,
                &file,
                output_append,
                output_overwrite,
                settings,
                jobdir,
                tui,
            )
            .await?;
        }
        Commands::Fetch {
            url,
            headers,
            show_headers,
            allow_private,
            cdp,
            settings,
        } => {
            let mut s = Settings {
                allow_private_ips: allow_private,
                cdp_endpoint: cdp,
                ..Settings::default()
            };
            for ov in &settings {
                s.apply_override(ov)?;
            }
            let mut req = Request::get(&url)?;
            if s.cdp_endpoint.is_some() {
                req.render_js = true;
            }
            for h in &headers {
                if let Some((k, v)) = h.split_once(':') {
                    req.headers.insert(k.trim(), v.trim().to_string());
                }
            }
            let crawler = Crawler::new(s)?;
            let resp = crawler.fetch_once(req).await?;
            if show_headers {
                println!(
                    "HTTP {} ({} ms, encoding={})",
                    resp.status,
                    resp.latency_ms,
                    sanitize_for_terminal(&resp.encoding, 128)
                );
                for (k, vals) in resp.headers.iter() {
                    let sk = sanitize_for_terminal(k, 256);
                    for v in vals {
                        println!("{sk}: {}", sanitize_for_terminal(v, 4096));
                    }
                }
                println!();
            }
            print!("{}", resp.text());
            if !resp.text().ends_with('\n') {
                println!();
            }
        }
        Commands::Parse {
            target,
            css,
            xpath,
            json,
            regex,
            as_json,
            allow_private,
        } => {
            let resp = load_response(&target, allow_private).await?;
            let results = if let Some(expr) = css {
                resp.css(&expr)?.getall()
            } else if let Some(expr) = xpath {
                resp.xpath(&expr)?.getall()
            } else if let Some(expr) = json {
                resp.jsonpath(&expr)?.getall()
            } else if let Some(pat) = regex {
                resp.regex(&pat)?
            } else {
                bail!("specify one of --css, --xpath, --json, or --regex");
            };
            if as_json {
                println!("{}", serde_json::to_string_pretty(&results)?);
            } else {
                for r in results {
                    println!("{r}");
                }
            }
        }
        Commands::Shell { target, allow_private } => {
            let resp = load_response(&target, allow_private).await?;
            run_shell(&resp)?;
        }
        Commands::List => {
            let cwd = std::env::current_dir()?;
            let project =
                discover_project(&cwd).context("no rustscrapy.toml found in current or parent directories")?;
            if project.spiders.is_empty() {
                println!("No spiders found in {}", project.spiders_dir.display());
            } else {
                for p in project.spiders {
                    if let Ok(spec) = DeclarativeSpiderSpec::from_file(&p) {
                        println!("{} ({:?}) — {}", spec.name, spec.kind, p.display());
                    }
                }
            }
        }
        Commands::Check { spider, allow_private } => {
            let paths = if let Some(p) = spider {
                vec![p]
            } else {
                let cwd = std::env::current_dir()?;
                discover_project(&cwd)
                    .context("specify a spider file or run inside a project")?
                    .spiders
            };
            let mut failed = 0usize;
            let mut passed = 0usize;
            for p in paths {
                let spec = DeclarativeSpiderSpec::from_file(&p)?;
                if spec.contracts.is_empty() {
                    println!("[SKIP] {} (no contracts declared)", spec.name);
                    continue;
                }
                let mut s = spec.settings.clone().unwrap_or_default();
                if allow_private {
                    s.allow_private_ips = true;
                }
                let spider_impl = DeclarativeSpider::new(spec.clone())?;
                let crawler = Crawler::new(s)?;
                let results = crawler.check_contracts(&spider_impl, &spec.contracts).await;
                for r in results {
                    if r.passed {
                        passed += 1;
                        println!(
                            "[PASS] {} {} (items={}, reqs={})",
                            spec.name, r.url, r.items_count, r.requests_count
                        );
                    } else {
                        failed += 1;
                        println!("[FAIL] {} {} — {}", spec.name, r.url, r.failures.join("; "));
                    }
                }
            }
            println!("Contracts summary: {passed} passed, {failed} failed");
            if failed > 0 {
                bail!("{failed} spider contract(s) failed");
            }
        }
        Commands::Settings { get, all, settings } => {
            let cwd = std::env::current_dir()?;
            let mut s = discover_project(&cwd)
                .and_then(|p| Settings::from_toml_file(&p.settings_path).ok())
                .unwrap_or_default();
            for ov in &settings {
                s.apply_override(ov)?;
            }
            if let Some(key) = get {
                match s.get_str_redacted(&key) {
                    Some(v) => println!("{v}"),
                    None => bail!("unknown setting '{key}'"),
                }
            } else if all {
                let mut redacted = s.clone();
                redacted.proxies = redacted
                    .proxies
                    .into_iter()
                    .map(|p| {
                        url::Url::parse(&p)
                            .map(|u| rustscrapy_core::security::redact_url_userinfo(&u))
                            .unwrap_or_else(|_| "<invalid-proxy>".to_string())
                    })
                    .collect();
                println!("{}", toml::to_string_pretty(&redacted)?);
            } else {
                println!(
                    "bot_name={}\nconcurrent_requests={}\nrobotstxt_obey={}\nallow_private_ips={}\nchallenge_policy={:?}",
                    s.bot_name, s.concurrent_requests, s.robotstxt_obey, s.allow_private_ips, s.challenge_policy
                );
            }
        }
        Commands::Robots {
            url,
            user_agent,
            allow_private,
        } => {
            let target = url::Url::parse(&url).context("invalid URL")?;
            let origin_robots = format!(
                "{}://{}{}/robots.txt",
                target.scheme(),
                target.host_str().context("missing host")?,
                target.port().map(|p| format!(":{p}")).unwrap_or_default()
            );
            let policy = rustscrapy_core::SecurityPolicy {
                allow_private_ips: allow_private,
                ..rustscrapy_core::SecurityPolicy::default()
            };
            let dl = HttpDownloader::new(policy, Duration::from_secs(15), true)?;
            let resp = dl.fetch(&Request::get(&origin_robots)?).await?;
            let parsed = RobotsTxt::parse(resp.text());
            let allowed = parsed.is_allowed_url(&user_agent, &target);
            println!(
                "robots.txt URL: {} (HTTP {})",
                sanitize_for_terminal(&origin_robots, 512),
                resp.status
            );
            println!("User-Agent: {}", sanitize_for_terminal(&user_agent, 256));
            println!(
                "Allowed for {}: {allowed}",
                sanitize_for_terminal(target.as_str(), 1024)
            );
            if let Some(delay) = parsed.crawl_delay(&user_agent) {
                println!("Crawl-delay: {:?}", delay);
            }
            for sm in parsed.sitemaps() {
                println!("Sitemap: {}", sanitize_for_terminal(sm, 1024));
            }
        }
        Commands::Export {
            input,
            output,
            format,
            overwrite,
        } => {
            let in_fmt = FeedFormat::from_path(&input).context("cannot infer input format from extension")?;
            let out_fmt = if let Some(ref f) = format {
                FeedFormat::parse_name(f).context("unknown output format")?
            } else {
                FeedFormat::from_path(&output).context("cannot infer output format from extension")?
            };
            let items = if in_fmt == FeedFormat::Sqlite {
                #[cfg(feature = "sqlite")]
                {
                    rustscrapy_engine::SqliteFeedExporter::read_items(&input)?
                }
                #[cfg(not(feature = "sqlite"))]
                {
                    bail!("SQLite support not compiled into this binary");
                }
            } else {
                let raw = std::fs::read(&input)?;
                decode_items(&raw, in_fmt)?
            };
            if out_fmt == FeedFormat::Sqlite {
                #[cfg(feature = "sqlite")]
                {
                    rustscrapy_engine::SqliteFeedExporter::write_items(&output, &items, overwrite)?;
                }
                #[cfg(not(feature = "sqlite"))]
                {
                    bail!("SQLite support not compiled into this binary");
                }
            } else {
                let encoded = encode_items(&items, out_fmt)?;
                if !overwrite && output.exists() {
                    let existing = std::fs::read(&output)?;
                    let mut merged = decode_items(&existing, out_fmt).unwrap_or_default();
                    merged.extend(items.clone());
                    std::fs::write(&output, encode_items(&merged, out_fmt)?)?;
                } else {
                    std::fs::write(&output, encoded)?;
                }
            }
            println!(
                "Exported {} items from {} to {} ({out_fmt:?})",
                items.len(),
                input.display(),
                output.display()
            );
        }
        Commands::Bench { pages, concurrency } => {
            run_bench(pages.max(1), concurrency.max(1)).await?;
        }
        Commands::ProbeBlockers {
            target,
            as_json,
            allow_private,
        } => {
            let resp = load_response(&target, allow_private).await?;
            let det = resp.detect_blocker();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&det)?);
            } else if let Some(d) = det {
                let ev: Vec<String> = d.evidence.iter().map(|e| sanitize_for_terminal(e, 256)).collect();
                println!(
                    "Blocker detected: vendor={} category={:?} confidence={:?}\nReason: {}\nEvidence: {}\nRecommended action: {:?}",
                    d.vendor.as_str(),
                    d.category,
                    d.confidence,
                    sanitize_for_terminal(&d.reason, 512),
                    ev.join(", "),
                    d.recommended_action
                );
                if let Some(ray) = d.ray_id {
                    println!("Ray / Request ID: {}", sanitize_for_terminal(&ray, 256));
                }
                if let Some(ra) = d.retry_after_secs {
                    println!("Retry-After: {ra}s");
                }
            } else {
                println!("No WAF/CAPTCHA/rate-limit blocker detected (HTTP {}).", resp.status);
            }
        }
        Commands::Markdown {
            target,
            readable,
            allow_private,
        } => {
            let resp = load_response(&target, allow_private).await?;
            if readable {
                let doc = resp.readable();
                if let Some(title) = doc.title {
                    let safe_title = sanitize_for_terminal(&title, 512).replace("-->", "-- >");
                    println!("<!-- title: {safe_title} | words: {} -->", doc.word_count);
                }
                println!("{}", doc.markdown);
            } else {
                println!("{}", resp.markdown(true));
            }
        }
        Commands::Metadata { target, allow_private } => {
            let resp = load_response(&target, allow_private).await?;
            println!("{}", serde_json::to_string_pretty(&resp.metadata())?);
        }
        Commands::Forms { target, allow_private } => {
            let resp = load_response(&target, allow_private).await?;
            println!("{}", serde_json::to_string_pretty(&resp.forms())?);
        }
        Commands::Version => {
            println!(
                "rustscrapy {} (edition=2024, browser={}, sqlite={}, tui=true)",
                env!("CARGO_PKG_VERSION"),
                cfg!(feature = "browser"),
                cfg!(feature = "sqlite")
            );
        }
    }
    Ok(())
}

fn init_tracing(explicit_level: Option<&str>) {
    let filter = explicit_level
        .map(EnvFilter::new)
        .or_else(|| EnvFilter::try_from_default_env().ok())
        .unwrap_or_else(|| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

fn find_spider_in_project(spiders: &[PathBuf], name: &str) -> Result<PathBuf> {
    for p in spiders {
        if p.file_stem().and_then(|s| s.to_str()) == Some(name) {
            return Ok(p.clone());
        }
        if let Ok(spec) = DeclarativeSpiderSpec::from_file(p)
            && spec.name == name
        {
            return Ok(p.clone());
        }
    }
    bail!("spider '{name}' not found in project spiders/")
}

async fn run_declarative_spider(
    mut settings: Settings,
    spec_path: &Path,
    output_append: Vec<PathBuf>,
    output_overwrite: Vec<PathBuf>,
    overrides: Vec<String>,
    jobdir: Option<PathBuf>,
    tui: bool,
) -> Result<()> {
    let spec = DeclarativeSpiderSpec::from_file(spec_path)
        .with_context(|| format!("loading spider spec {}", spec_path.display()))?;
    if let Some(ref custom) = spec.settings {
        settings = custom.clone();
    }
    for ov in &overrides {
        settings.apply_override(ov)?;
    }
    if let Some(jd) = jobdir {
        settings.jobdir = Some(jd);
    }
    for path in output_append {
        let format = FeedFormat::from_path(&path).context("cannot infer output format from extension")?;
        settings.feeds.push(FeedConfig {
            path: path.to_string_lossy().into_owned(),
            format,
            overwrite: false,
        });
    }
    for path in output_overwrite {
        let format = FeedFormat::from_path(&path).context("cannot infer output format from extension")?;
        settings.feeds.push(FeedConfig {
            path: path.to_string_lossy().into_owned(),
            format,
            overwrite: true,
        });
    }

    let spider_name = spec.name.clone();
    let spider = Arc::new(DeclarativeSpider::new(spec)?);
    let crawler = Arc::new(Crawler::new(settings)?);
    let control = crawler.control();

    // Wire Ctrl-C to graceful cancellation so JOBDIR checkpoints flush cleanly.
    let ctrl_sig = control.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            ctrl_sig.cancel();
        }
    });

    let report = if tui {
        let (done_tx, done_rx) = watch::channel(false);
        let rx = crawler.subscribe_telemetry();
        let tui_name = spider_name.clone();
        let tui_ctrl = control.clone();
        let tui_task = tokio::spawn(async move {
            let _ = rustscrapy_tui::run_dashboard(tui_name, rx, tui_ctrl, done_rx).await;
        });
        let rep = crawler.run(spider).await?;
        let _ = done_tx.send(true);
        let _ = tui_task.await;
        rep
    } else {
        crawler.run(spider).await?
    };

    println!(
        "Crawl finished: spider={} reason={} responses={} items={} dropped={} retries={} errors={} elapsed={}ms",
        report.spider_name,
        report.close_reason,
        report.stats.responses_received,
        report.stats.items_scraped,
        report.stats.items_dropped,
        report.stats.retries,
        report.stats.errors,
        report.stats.elapsed_ms
    );
    Ok(())
}

async fn load_response(target: &str, allow_private: bool) -> Result<Response> {
    if target.starts_with("http://") || target.starts_with("https://") {
        let policy = rustscrapy_core::SecurityPolicy {
            allow_private_ips: allow_private,
            ..rustscrapy_core::SecurityPolicy::default()
        };
        let dl = HttpDownloader::new(policy, Duration::from_secs(30), true)?;
        Ok(dl.fetch(&Request::get(target)?).await?)
    } else {
        let path = Path::new(target);
        let content =
            std::fs::read_to_string(path).with_context(|| format!("reading local file '{}'", path.display()))?;
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "json" {
            Ok(Response::from_json("https://local.invalid/", content)?)
        } else {
            Ok(Response::from_html("https://local.invalid/", content)?)
        }
    }
}

fn run_shell(resp: &Response) -> Result<()> {
    println!(
        "RustScrapy Shell — {} (HTTP {}, {} bytes, encoding={})",
        sanitize_for_terminal(resp.url.as_str(), 1024),
        resp.status,
        resp.body.len(),
        sanitize_for_terminal(&resp.encoding, 128)
    );
    println!(
        "Commands: css <expr> | xpath <expr> | json <expr> | re <pat> | links | md | readable | meta | forms | blockers | headers | status | text [N] | help | quit"
    );

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line_res in stdin.lock().lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            print!("rustscrapy> ");
            stdout.flush()?;
            continue;
        }
        if matches!(trimmed, "quit" | "exit" | ":q") {
            break;
        }
        let (cmd, arg) = trimmed.split_once(' ').unwrap_or((trimmed, ""));
        match cmd {
            "css" => match resp.css(arg) {
                Ok(list) => print_values(&list.getall()),
                Err(err) => println!("error: {err}"),
            },
            "xpath" => match resp.xpath(arg) {
                Ok(list) => print_values(&list.getall()),
                Err(err) => println!("error: {err}"),
            },
            "json" => match resp.jsonpath(arg) {
                Ok(list) => print_values(&list.getall()),
                Err(err) => println!("error: {err}"),
            },
            "re" => match resp.regex(arg) {
                Ok(list) => print_values(&list),
                Err(err) => println!("error: {err}"),
            },
            "links" => match LinkExtractor::default().extract_links(resp) {
                Ok(links) => {
                    for l in links {
                        println!(
                            "{}  [{}]",
                            sanitize_for_terminal(l.url.as_str(), 1024),
                            sanitize_for_terminal(&l.text, 256)
                        );
                    }
                }
                Err(err) => println!("error: {err}"),
            },
            "md" => println!("{}", resp.markdown(true)),
            "readable" => {
                let doc = resp.readable();
                println!("{}", doc.markdown);
            }
            "meta" => {
                if let Ok(j) = serde_json::to_string_pretty(&resp.metadata()) {
                    println!("{j}");
                }
            }
            "forms" => {
                if let Ok(j) = serde_json::to_string_pretty(&resp.forms()) {
                    println!("{j}");
                }
            }
            "blockers" => match resp.detect_blocker() {
                Some(d) => println!(
                    "vendor={} category={:?} action={:?} reason={}",
                    d.vendor.as_str(),
                    d.category,
                    d.recommended_action,
                    sanitize_for_terminal(&d.reason, 512)
                ),
                None => println!("No blocker detected."),
            },
            "headers" => {
                for (k, vs) in resp.headers.iter() {
                    let vals: Vec<String> = vs.iter().map(|v| sanitize_for_terminal(v, 4096)).collect();
                    println!("{}: {}", sanitize_for_terminal(k, 256), vals.join(", "));
                }
            }
            "status" => println!("{}", resp.status),
            "text" => {
                let n: usize = arg.trim().parse().unwrap_or(500);
                let snippet: String = resp.text().chars().take(n).collect();
                println!("{}", sanitize_for_terminal(&snippet, n));
            }
            "help" => {
                println!(
                    "css <expr>, xpath <expr>, json <expr>, re <pat>, links, md, readable, meta, forms, blockers, headers, status, text [N], quit"
                );
            }
            other => println!("unknown command '{other}' (type 'help')"),
        }
        print!("rustscrapy> ");
        stdout.flush()?;
    }
    Ok(())
}

fn print_values(vals: &[String]) {
    if vals.is_empty() {
        println!("(0 matches)");
    } else {
        for (i, v) in vals.iter().enumerate() {
            println!("[{i}] {}", sanitize_for_terminal(v, 4096));
        }
    }
}

async fn run_bench(pages: usize, concurrency: usize) -> Result<()> {
    use axum::Router;
    use axum::extract::Path as AxPath;
    use axum::response::Html;
    use axum::routing::get;

    let app = Router::new()
        .route(
            "/robots.txt",
            get(|| async { "User-agent: *\nAllow: /\n" }),
        )
        .route(
            "/page/{id}",
            get(move |AxPath(id): AxPath<usize>| async move {
                Html(format!(
                    "<html><body><article class=\"card\"><h1>Item {id}</h1><span class=\"price\">${}.99</span></article></body></html>",
                    (id % 90) + 10
                ))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut fields = std::collections::BTreeMap::new();
    fields.insert(
        "title".to_string(),
        rustscrapy_core::FieldExtractor {
            css: Some("h1::text".to_string()),
            ..Default::default()
        },
    );
    fields.insert(
        "price".to_string(),
        rustscrapy_core::FieldExtractor {
            css: Some(".price::text".to_string()),
            regex: Some(r"\$([0-9.]+)".to_string()),
            ..Default::default()
        },
    );
    let start_urls: Vec<String> = (0..pages).map(|i| format!("http://{addr}/page/{i}")).collect();
    let spec = DeclarativeSpiderSpec {
        name: "bench".to_string(),
        kind: SpiderKind::Basic,
        start_urls,
        allowed_domains: vec!["127.0.0.1".to_string()],
        item_selector_css: Some("article.card".to_string()),
        item_selector_xpath: None,
        item_selector_json: None,
        itertag: None,
        sitemap_allow: Vec::new(),
        sitemap_deny: Vec::new(),
        fields,
        pagination: None,
        rules: Vec::new(),
        render_js: false,
        contracts: Vec::new(),
        settings: None,
    };

    let settings = Settings {
        allow_private_ips: true,
        concurrent_requests: concurrency,
        concurrent_requests_per_domain: concurrency,
        ..Settings::default()
    };

    let report = Crawler::new(settings)?
        .collect_in_memory(false)
        .run(Arc::new(DeclarativeSpider::new(spec)?))
        .await?;
    server.abort();

    let secs = (report.stats.elapsed_ms as f64 / 1000.0).max(0.001);
    println!(
        "RustScrapy loopback benchmark:\n  pages={} concurrency={} elapsed={}ms\n  throughput={:.1} req/s  items={} ({:.1} items/s)\n  latency p50={}ms p95={}ms p99={}ms max={}ms  errors={}",
        pages,
        concurrency,
        report.stats.elapsed_ms,
        report.stats.responses_received as f64 / secs,
        report.stats.items_scraped,
        report.stats.items_scraped as f64 / secs,
        report.stats.latency.p50_ms,
        report.stats.latency.p95_ms,
        report.stats.latency.p99_ms,
        report.stats.latency.max_ms,
        report.stats.errors
    );
    Ok(())
}
