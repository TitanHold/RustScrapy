#![forbid(unsafe_code)]
//! Comprehensive loopback end-to-end integration tests for RustScrapy.
//! Zero external network traffic — every scenario runs against in-process `axum`.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect};
use axum::routing::{get, post};
use rustscrapy::prelude::*;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, FromResponse)]
#[scrape(container_css = "article.book")]
struct Book {
    #[scrape(css = "h3 a", attr = "title")]
    title: String,
    #[scrape(css = ".price::text", regex = r"([0-9.]+)")]
    price: f64,
    #[scrape(css = "h3 a::attr(href)", urljoin)]
    url: String,
    #[scrape(css = ".tag::text")]
    tags: Vec<String>,
    #[scrape(css = ".subtitle::text")]
    subtitle: Option<String>,
    #[scrape(css = ".stock::text", default = "unknown")]
    stock: String,
}

#[derive(Debug, Clone, PartialEq, FromResponse)]
struct AuthorCard {
    #[scrape(css = ".name::text")]
    name: String,
}

#[derive(Debug, Clone, PartialEq, FromResponse)]
#[scrape(container_xpath = "//div[@class='post']")]
struct PostRecord {
    #[scrape(xpath = ".//h2/text()")]
    title: String,
    #[scrape(css = ".author", nested)]
    author: AuthorCard,
}

#[derive(Debug, Clone, PartialEq, FromResponse)]
#[scrape(container_json = "$.items[*]")]
struct JsonProduct {
    #[scrape(json = "$.name")]
    name: String,
    #[scrape(json = "$.price")]
    price: f64,
}

#[test]
fn derive_from_response_css_xpath_json_and_nested() {
    let html = r#"
    <html><body>
      <article class="book">
        <h3><a href="/books/1" title="Rust Book">Rust Book</a></h3>
        <span class="price">$19.99</span>
        <span class="tag">systems</span><span class="tag">safe</span>
        <span class="subtitle">2nd ed</span>
        <span class="stock">in stock</span>
      </article>
      <article class="book">
        <h3><a href="/books/2" title="Async Rust">Async Rust</a></h3>
        <span class="price">$29.50</span>
      </article>
    </body></html>
    "#;
    let resp = Response::from_html("https://example.com/catalog/", html).expect("resp");
    let books = Book::extract_all(&resp).expect("extract");
    assert_eq!(books.len(), 2);
    assert_eq!(books[0].title, "Rust Book");
    assert!((books[0].price - 19.99).abs() < 1e-6);
    assert_eq!(books[0].url, "https://example.com/books/1");
    assert_eq!(books[0].tags, vec!["systems", "safe"]);
    assert_eq!(books[0].subtitle.as_deref(), Some("2nd ed"));
    assert_eq!(books[1].subtitle, None);
    assert_eq!(books[1].stock, "unknown");

    let post_html = r#"<div class="post"><h2>Hello</h2><div class="author"><span class="name">Ada</span></div></div>"#;
    let post_resp = Response::from_html("https://example.com/", post_html).expect("resp");
    let posts = PostRecord::extract_all(&post_resp).expect("posts");
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].title, "Hello");
    assert_eq!(posts[0].author.name, "Ada");

    let json_resp = Response::from_json(
        "https://api.example.com/",
        r#"{"items":[{"name":"Widget","price":4.5},{"name":"Gadget","price":12.0}]}"#,
    )
    .expect("json");
    let products = JsonProduct::extract_all(&json_resp).expect("products");
    assert_eq!(products.len(), 2);
    assert_eq!(products[0].name, "Widget");
    assert!((products[1].price - 12.0).abs() < 1e-6);
}

async fn spawn_server(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn full_crawl_robots_pagination_cache_cookies_retry_feeds_and_webhook() {
    let flaky_hits = Arc::new(AtomicUsize::new(0));
    let webhook_batches: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let flaky_c = Arc::clone(&flaky_hits);
    let wb_c = Arc::clone(&webhook_batches);

    let app = Router::new()
        .route(
            "/robots.txt",
            get(|| async { "User-agent: *\nDisallow: /secret/\nAllow: /\n" }),
        )
        .route(
            "/page/1",
            get(|| async {
                (
                    [(header::SET_COOKIE, "session=xyz; Path=/")],
                    Html(
                        r#"<html><body>
                          <article class="card"><h1> One </h1><span class="price">$10.00</span></article>
                          <a class="next" href="/page/2">Next</a>
                          <a href="/secret/hidden">Secret</a>
                        </body></html>"#,
                    ),
                )
            }),
        )
        .route(
            "/page/2",
            get(|headers: HeaderMap| async move {
                let has_cookie = headers
                    .get(header::COOKIE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|c| c.contains("session=xyz"));
                let tag = if has_cookie { "auth-ok" } else { "no-cookie" };
                Html(format!(
                    r#"<html><body>
                      <article class="card"><h1>Two</h1><span class="price">$20.00</span><span class="tag">{tag}</span></article>
                      <article class="card"><h1>Two</h1><span class="price">$20.00</span><span class="tag">{tag}</span></article>
                    </body></html>"#
                ))
            }),
        )
        .route(
            "/secret/hidden",
            get(|| async { Html(r#"<article class="card"><h1>Forbidden</h1></article>"#) }),
        )
        .route(
            "/flaky",
            get(move || {
                let n = flaky_c.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n < 2 {
                        (StatusCode::SERVICE_UNAVAILABLE, "retry").into_response()
                    } else {
                        Html(r#"<article class="card"><h1>Recovered</h1><span class="price">$5.00</span></article>"#)
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/webhook",
            post(move |body: axum::body::Bytes| {
                let wb = Arc::clone(&wb_c);
                async move {
                    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                        wb.lock().await.push(v);
                    }
                    StatusCode::OK
                }
            }),
        );

    let base = spawn_server(app).await;
    let tmp = tempfile::tempdir().expect("tmp");
    let cache_dir = tmp.path().join("httpcache");
    let jsonl_path = tmp.path().join("out.jsonl");
    let csv_path = tmp.path().join("out.csv");
    let xml_path = tmp.path().join("out.xml");
    let md_path = tmp.path().join("out.md");
    let cookie_path = tmp.path().join("cookies.json");
    #[cfg(feature = "sqlite")]
    let sqlite_path = tmp.path().join("out.sqlite");

    let mut fields = BTreeMap::new();
    fields.insert(
        "title".to_string(),
        FieldExtractor {
            css: Some("h1::text".to_string()),
            ..Default::default()
        },
    );
    fields.insert(
        "price".to_string(),
        FieldExtractor {
            css: Some(".price::text".to_string()),
            regex: Some(r"\$([0-9.]+)".to_string()),
            ..Default::default()
        },
    );
    fields.insert(
        "tag".to_string(),
        FieldExtractor {
            css: Some(".tag::text".to_string()),
            default: Some("none".to_string()),
            ..Default::default()
        },
    );
    let spec = DeclarativeSpiderSpec {
        name: "e2e".to_string(),
        kind: SpiderKind::Basic,
        start_urls: vec![
            format!("{base}/page/1"),
            format!("{base}/secret/hidden"),
            format!("{base}/flaky"),
        ],
        allowed_domains: vec!["127.0.0.1".to_string()],
        item_selector_css: Some("article.card".to_string()),
        item_selector_xpath: None,
        item_selector_json: None,
        itertag: None,
        sitemap_allow: Vec::new(),
        sitemap_deny: Vec::new(),
        fields,
        pagination: Some(PaginationSpec {
            css: Some("a.next::attr(href)".to_string()),
            xpath: None,
            max_pages: Some(5),
        }),
        rules: Vec::new(),
        render_js: false,
        contracts: vec![SpiderContract {
            url: format!("{base}/page/1"),
            min_items: Some(1),
            max_items: Some(1),
            min_requests: Some(1),
            scrapes: vec!["title".to_string(), "price".to_string()],
        }],
        settings: None,
    };

    let settings = Settings {
        allow_private_ips: true,
        robotstxt_obey: true,
        cookies_enabled: true,
        cookies_persist_path: Some(cookie_path.clone()),
        httpcache_enabled: true,
        httpcache_dir: Some(cache_dir),
        autothrottle_enabled: true,
        autothrottle_start_delay_ms: 5,
        autothrottle_max_delay_ms: 100,
        retry_enabled: true,
        retry_times: 3,
        required_fields: vec!["title".to_string()],
        drop_duplicate_item_fields: vec!["title".to_string()],
        webhook_url: Some(format!("{base}/webhook")),
        webhook_batch_size: 2,
        feeds: vec![
            FeedConfig {
                path: jsonl_path.to_string_lossy().into_owned(),
                format: FeedFormat::JsonLines,
                overwrite: true,
            },
            FeedConfig {
                path: csv_path.to_string_lossy().into_owned(),
                format: FeedFormat::Csv,
                overwrite: true,
            },
            FeedConfig {
                path: xml_path.to_string_lossy().into_owned(),
                format: FeedFormat::Xml,
                overwrite: true,
            },
            FeedConfig {
                path: md_path.to_string_lossy().into_owned(),
                format: FeedFormat::Markdown,
                overwrite: true,
            },
            #[cfg(feature = "sqlite")]
            FeedConfig {
                path: sqlite_path.to_string_lossy().into_owned(),
                format: FeedFormat::Sqlite,
                overwrite: true,
            },
        ],
        ..Settings::default()
    };

    let spider = Arc::new(DeclarativeSpider::new(spec.clone()).expect("spider"));
    let crawler = Crawler::new(settings.clone()).expect("crawler");
    let report = crawler.run(Arc::clone(&spider) as Arc<dyn Spider>).await.expect("run");

    assert_eq!(report.close_reason, "finished");
    // Expect 3 unique items: One (page/1), Two (page/2, duplicate dropped), Recovered (flaky). Secret blocked by robots.txt!
    assert_eq!(report.items.len(), 3, "items: {:?}", report.items);
    assert_eq!(report.stats.items_dropped, 1);
    assert!(report.stats.requests_dropped_robots >= 1);
    assert_eq!(report.stats.retries, 2);
    assert!(cookie_path.exists());
    assert!(
        report
            .items
            .iter()
            .any(|i| i.get_str("title") == Some("Two") && i.get_str("tag") == Some("auth-ok"))
    );
    assert!(jsonl_path.exists() && csv_path.exists() && xml_path.exists() && md_path.exists());
    assert!(!webhook_batches.lock().await.is_empty());

    #[cfg(feature = "sqlite")]
    {
        let db_items = rustscrapy::engine::SqliteFeedExporter::read_items(&sqlite_path).expect("sqlite read");
        assert_eq!(db_items.len(), 3);
    }

    // Verify Spider Contracts pass.
    let contract_results = crawler.check_contracts(spider.as_ref(), &spec.contracts).await;
    assert_eq!(contract_results.len(), 1);
    assert!(contract_results[0].passed, "{:?}", contract_results[0]);

    // Second run with the same HttpCache dir must score cache hits!
    let crawler2 = Crawler::new(settings).expect("crawler2");
    let report2 = crawler2.run(spider).await.expect("run2");
    assert!(report2.stats.cache_hits >= 1);
}

#[tokio::test]
async fn sitemap_xml_gz_xml_csv_json_and_crawl_spiders() {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(b"").expect("init");
    drop(gz);

    let base_holder: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let b1 = Arc::clone(&base_holder);
    let b2 = Arc::clone(&base_holder);

    let app = Router::new()
        .route("/robots.txt", get(|| async { "User-agent: *\nAllow: /\n" }))
        .route(
            "/sitemap_index.xml",
            get(move || {
                let b = Arc::clone(&b1);
                async move {
                    let base = b.lock().await.clone();
                    format!(r#"<sitemapindex><sitemap><loc>{base}/sitemap.xml.gz</loc></sitemap></sitemapindex>"#)
                }
            }),
        )
        .route(
            "/sitemap.xml.gz",
            get(move || {
                let b = Arc::clone(&b2);
                async move {
                    let base = b.lock().await.clone();
                    let xml = format!(r#"<urlset><url><loc>{base}/doc/1</loc></url></urlset>"#);
                    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                    enc.write_all(xml.as_bytes()).expect("write");
                    let bytes = enc.finish().expect("finish");
                    ([(header::CONTENT_TYPE, "application/gzip")], bytes)
                }
            }),
        )
        .route(
            "/doc/1",
            get(|| async { Html("<html><body><h1>Doc One</h1><a href=\"/doc/2\">Two</a></body></html>") }),
        )
        .route(
            "/doc/2",
            get(|| async { Html("<html><body><h1>Doc Two</h1></body></html>") }),
        )
        .route(
            "/feed.xml",
            get(|| async { "<feed><entry><title>Alpha</title></entry><entry><title>Beta</title></entry></feed>" }),
        )
        .route("/data.csv", get(|| async { "name,qty\nbolt,42\nnut,100\n" }))
        .route(
            "/api.json",
            get(|| async { r#"{"records":[{"id":1,"name":"A"},{"id":2,"name":"B"}]}"# }),
        );

    let base = spawn_server(app).await;
    *base_holder.lock().await = base.clone();

    let settings = Settings {
        allow_private_ips: true,
        robotstxt_obey: true,
        ..Settings::default()
    };

    let sm_spider = Arc::new(
        SitemapSpider::new(
            "sm",
            vec![format!("{base}/sitemap_index.xml")],
            vec!["127.0.0.1".to_string()],
            &[r"/doc/".to_string()],
            &[],
            |resp| Ok(vec![Item::new().with("title", resp.css("h1::text")?.get_or(""))]),
        )
        .expect("sm"),
    );
    let sm_rep = Crawler::new(settings.clone())
        .expect("c")
        .run(sm_spider)
        .await
        .expect("run");
    assert_eq!(sm_rep.items.len(), 1);
    assert_eq!(sm_rep.items[0].get_str("title"), Some("Doc One"));

    let xml_rep = Crawler::new(settings.clone())
        .expect("c")
        .run(Arc::new(XmlFeedSpider::new(
            "x",
            vec![format!("{base}/feed.xml")],
            "entry",
        )))
        .await
        .expect("run");
    assert_eq!(xml_rep.items.len(), 2);

    let csv_rep = Crawler::new(settings.clone())
        .expect("c")
        .run(Arc::new(CsvFeedSpider::new("csv", vec![format!("{base}/data.csv")])))
        .await
        .expect("run");
    assert_eq!(csv_rep.items.len(), 2);
    assert_eq!(csv_rep.items[0].get_str("name"), Some("bolt"));

    let json_rep = Crawler::new(settings.clone())
        .expect("c")
        .run(Arc::new(JsonFeedSpider::new(
            "j",
            vec![format!("{base}/api.json")],
            "$.records[*]",
        )))
        .await
        .expect("run");
    assert_eq!(json_rep.items.len(), 2);

    let crawl_spider = Arc::new(CrawlSpider::new(
        "cs",
        vec![format!("{base}/doc/1")],
        vec!["127.0.0.1".to_string()],
        vec![CrawlRule {
            link_extractor: LinkExtractor {
                allow: vec![r"/doc/\d+".to_string()],
                ..Default::default()
            },
            follow: true,
            callback: Some("parse".to_string()),
        }],
        |resp| {
            Ok(vec![
                Item::new()
                    .with("title", resp.css("h1::text")?.get_or(""))
                    .with("ref", resp.request.headers.get("referer").unwrap_or("")),
            ])
        },
    ));
    let cs_rep = Crawler::new(settings).expect("c").run(crawl_spider).await.expect("run");
    assert_eq!(cs_rep.items.len(), 2);
    assert!(
        cs_rep
            .items
            .iter()
            .any(|i| i.get_str("title") == Some("Doc Two") && i.get_str("ref").is_some_and(|r| r.ends_with("/doc/1")))
    );
}

#[tokio::test]
async fn ssrf_and_challenge_guard_policies_fail_closed() {
    let app = Router::new()
        .route("/robots.txt", get(|| async { "User-agent: *\nAllow: /\n" }))
        .route(
            "/challenge",
            get(|| async {
                (
                    StatusCode::FORBIDDEN,
                    Html("<title>Just a moment...</title><div class=\"cf-turnstile\"></div>"),
                )
            }),
        )
        .route(
            "/redir-meta",
            get(|| async { Redirect::temporary("http://169.254.169.254/latest/meta-data/") }),
        );
    let base = spawn_server(app).await;

    // Default SecurityPolicy blocks loopback without opt-in.
    let default_dl =
        HttpDownloader::new(SecurityPolicy::default(), std::time::Duration::from_secs(5), true).expect("dl");
    assert!(
        default_dl
            .fetch(&Request::get(format!("{base}/challenge")).expect("r"))
            .await
            .is_err()
    );

    // Redirect-to-metadata is rejected even on non-private redirect hop checks.
    let redir_err = default_dl
        .fetch(&Request::get(format!("{base}/redir-meta")).expect("r"))
        .await;
    assert!(redir_err.is_err());

    // ChallengeGuardMiddleware with ChallengePolicy::Abort stops the crawl cleanly.
    let settings = Settings {
        allow_private_ips: true,
        robotstxt_obey: false,
        challenge_policy: ChallengePolicy::Abort,
        ..Settings::default()
    };
    let spider = Arc::new(CsvFeedSpider::new("chlg", vec![format!("{base}/challenge")]));
    let rep = Crawler::new(settings).expect("c").run(spider).await.expect("run");
    assert_eq!(rep.stats.challenges_detected, 1);
    assert!(rep.close_reason.contains("challenge") || rep.close_reason.contains("403"));
}

#[test]
fn project_scaffolding_and_discovery() {
    let tmp = tempfile::tempdir().expect("tmp");
    let proj_dir = rustscrapy::engine::startproject(tmp.path(), "my_crawler").expect("start");
    let info = rustscrapy::engine::discover_project(&proj_dir).expect("discover");
    assert_eq!(info.name, "my_crawler");
    assert_eq!(info.spiders.len(), 1);
    rustscrapy::engine::genspider(&info.spiders_dir, "sitemap_demo", "example.com", SpiderKind::Sitemap).expect("gen");
    let info2 = rustscrapy::engine::discover_project(&proj_dir).expect("discover2");
    assert_eq!(info2.spiders.len(), 2);
}

#[tokio::test]
async fn circuit_breaker_quarantine_deltafetch_schema_and_budget() {
    let hit_counts = Arc::new(AtomicUsize::new(0));
    let hc = Arc::clone(&hit_counts);
    let app = Router::new()
        .route("/robots.txt", get(|| async { "User-agent: *\nAllow: /\n" }))
        .route(
            "/waf/{id}",
            get(move || {
                hc.fetch_add(1, Ordering::SeqCst);
                async {
                    (
                        StatusCode::FORBIDDEN,
                        [("cf-mitigated", "challenge"), ("cf-ray", "ray-test-1")],
                        Html("<title>Just a moment...</title><div class=\"cf-turnstile\"></div>"),
                    )
                }
            }),
        )
        .route(
            "/item/{id}",
            get(|axum::extract::Path(id): axum::extract::Path<usize>| async move {
                if id == 1 {
                    Html(r#"<article class="card"><h1>Valid Item</h1><span class="price">42</span></article>"#)
                } else {
                    Html(r#"<article class="card"><h1>X</h1><span class="price">999999</span></article>"#)
                }
            }),
        );
    let base = spawn_server(app).await;
    let tmp = tempfile::tempdir().expect("tmp");
    let quarantine_path = tmp.path().join("blocked.jsonl");
    let delta_path = tmp.path().join("delta.json");
    let schema_path = tmp.path().join("schema.json");
    let kv_dir = tmp.path().join("kv");

    // 1. CircuitBreakDomain opens after 2 consecutive Cloudflare challenges and quarantines records.
    let cb_settings = Settings {
        allow_private_ips: true,
        robotstxt_obey: false,
        concurrent_requests: 1,
        concurrent_requests_per_domain: 1,
        challenge_policy: ChallengePolicy::CircuitBreakDomain,
        challenge_circuit_breaker_threshold: 2,
        challenge_quarantine_path: Some(quarantine_path.clone()),
        ..Settings::default()
    };
    let urls: Vec<String> = (1..=5).map(|i| format!("{base}/waf/{i}")).collect();
    let rep = Crawler::new(cb_settings)
        .expect("c")
        .run(Arc::new(CsvFeedSpider::new("waf", urls)))
        .await
        .expect("run");
    assert_eq!(hit_counts.load(Ordering::SeqCst), 2, "breaker must stop requests 3..=5");
    assert_eq!(rep.blocked.len(), 2);
    assert_eq!(rep.blocked[0].vendor, ChallengeVendor::Cloudflare);
    assert_eq!(rep.blocked[0].ray_id.as_deref(), Some("ray-test-1"));
    assert!(rep.blocked[1].circuit_broken);
    assert!(quarantine_path.exists());
    assert!(std::fs::read_to_string(&quarantine_path).expect("q").lines().count() == 2);

    // 2. JsonSchemaPipeline + DeltaFetch + KeyValueStore
    std::fs::write(
        &schema_path,
        serde_json::to_string(&serde_json::json!({
            "type": "object",
            "required": ["title", "price"],
            "properties": {
                "title": { "type": "string", "minLength": 3 },
                "price": { "type": "string", "pattern": "^[0-9]{1,3}$" }
            }
        }))
        .expect("json"),
    )
    .expect("write schema");

    let mut fields = BTreeMap::new();
    fields.insert(
        "title".to_string(),
        FieldExtractor {
            css: Some("h1::text".to_string()),
            ..Default::default()
        },
    );
    fields.insert(
        "price".to_string(),
        FieldExtractor {
            css: Some(".price::text".to_string()),
            ..Default::default()
        },
    );
    let spec = DeclarativeSpiderSpec {
        name: "delta_schema".to_string(),
        kind: SpiderKind::Basic,
        start_urls: vec![format!("{base}/item/1"), format!("{base}/item/2")],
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
    let ds_settings = Settings {
        allow_private_ips: true,
        robotstxt_obey: false,
        deltafetch_path: Some(delta_path.clone()),
        item_schema_path: Some(schema_path),
        kv_store_dir: Some(kv_dir.clone()),
        ..Settings::default()
    };
    let spider = Arc::new(DeclarativeSpider::new(spec).expect("sp"));
    let r1 = Crawler::new(ds_settings.clone())
        .expect("c")
        .run(Arc::clone(&spider) as Arc<dyn Spider>)
        .await
        .expect("r1");
    assert_eq!(r1.items.len(), 1);
    assert_eq!(r1.items[0].get_str("title"), Some("Valid Item"));
    assert_eq!(r1.stats.items_dropped, 1);
    assert!(delta_path.exists());

    // Second run skips both previously crawled URLs via DeltaFetch.
    let r2 = Crawler::new(ds_settings).expect("c2").run(spider).await.expect("r2");
    assert_eq!(r2.stats.requests_dropped_deltafetch, 2);
    assert_eq!(r2.items.len(), 0);

    // KeyValueStore sanity check.
    let kv = KeyValueStore::open(&kv_dir).expect("kv");
    kv.put_bytes("snapshot.md", b"# OK", "text/markdown").expect("put");
    assert_eq!(
        kv.get_bytes("snapshot.md").expect("get").as_deref(),
        Some(b"# OK".as_slice())
    );

    // 3. BudgetMiddleware caps per-domain pages.
    let bud_settings = Settings {
        allow_private_ips: true,
        robotstxt_obey: false,
        concurrent_requests: 1,
        concurrent_requests_per_domain: 1,
        default_domain_pages: 1,
        ..Settings::default()
    };
    let bud_rep = Crawler::new(bud_settings)
        .expect("cb")
        .run(Arc::new(CsvFeedSpider::new(
            "bud",
            vec![format!("{base}/item/1"), format!("{base}/item/2")],
        )))
        .await
        .expect("bud_rep");
    assert_eq!(bud_rep.stats.requests_dropped_budget, 1);
}
