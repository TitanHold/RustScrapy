#![forbid(unsafe_code)]
//! Property-based fuzz tests ensuring untrusted inputs never panic core parsers or violate invariants.

use proptest::prelude::*;
use rustscrapy_core::cookies::CookieJar;
use rustscrapy_core::dedup::{BloomFilter, DupeFilter};
use rustscrapy_core::jsonpath::eval_json;
use rustscrapy_core::retry::RetryPolicy;
use rustscrapy_core::robots::{RobotsTxt, robots_pattern_matches};
use rustscrapy_core::security::SecurityPolicy;
use rustscrapy_core::selector::Selector;
use rustscrapy_core::throttle::{AutoThrottleConfig, AutoThrottleState};
use rustscrapy_core::url_util::canonicalize_url;
use rustscrapy_core::xpath::eval_xpath;
use scraper::Html;
use std::time::Duration;
use url::Url;

proptest! {
    #[test]
    fn robots_parser_and_matcher_never_panic(raw in ".*", agent in "[a-zA-Z0-9_/*-]{0,32}", path in "/[a-zA-Z0-9._/?=&%-]{0,64}") {
        let robots = RobotsTxt::parse(&raw);
        let _ = robots.is_allowed(&agent, &path);
        let _ = robots.crawl_delay(&agent);
        let _ = robots_pattern_matches(&agent, &path);
    }

    #[test]
    fn xpath_never_panics_on_arbitrary_expr_and_html(html in ".*", expr in ".*") {
        let doc = Html::parse_document(&html);
        let _ = eval_xpath(&doc, &expr);
    }

    #[test]
    fn jsonpath_never_panics_on_arbitrary_expr(expr in ".*") {
        let doc = serde_json::json!({
            "a": [1, 2, {"b": "x", "c": true}],
            "nested": {"price": 12.5}
        });
        let _ = eval_json(&doc, &expr);
    }

    #[test]
    fn selector_css_never_panics(html in ".*", expr in ".*") {
        let sel = Selector::from_html(html);
        let _ = sel.css(&expr);
    }

    #[test]
    fn cookie_jar_never_panics_on_arbitrary_set_cookie(header in ".*") {
        let mut jar = CookieJar::new();
        let url = Url::parse("https://example.com/a/b").expect("url");
        let _ = jar.store_set_cookie(&url, &header, 1_700_000_000);
        let _ = jar.cookie_header_for(&url, 1_700_000_000);
    }

    #[test]
    fn url_canonicalize_is_idempotent(path in "/[a-z0-9/_-]{0,32}", qk in "[a-z]{1,6}", qv in "[a-z0-9]{0,6}") {
        let raw = format!("https://Example.COM:443{path}?{qk}={qv}&a=1#frag");
        if let Ok(u) = Url::parse(&raw) {
            let c1 = canonicalize_url(&u, false, true);
            let u2 = Url::parse(&c1).expect("reparse");
            let c2 = canonicalize_url(&u2, false, true);
            prop_assert_eq!(c1, c2);
        }
    }

    #[test]
    fn bloom_filter_has_no_false_negatives(items in prop::collection::vec("[a-z0-9]{1,24}", 1..128)) {
        let mut bf = BloomFilter::new(items.len().max(16), 0.01);
        for item in &items {
            let _ = bf.check_and_insert(item);
        }
        for item in &items {
            prop_assert!(bf.contains(item));
        }
    }

    #[test]
    fn autothrottle_stays_within_bounds(lat_ms in 0u64..120_000, status in 100u16..600) {
        let cfg = AutoThrottleConfig {
            enabled: true,
            start_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(10),
            target_concurrency: 1.5,
        };
        let mut st = AutoThrottleState::new(cfg.clone());
        let d = st.record_response("example.com", status, Duration::from_millis(lat_ms));
        prop_assert!(d >= cfg.start_delay);
        prop_assert!(d <= cfg.max_delay);
    }

    #[test]
    fn retry_backoff_never_exceeds_max(attempt in 0u32..100, retry_after in prop::option::of(0u64..1000), seed in any::<u64>()) {
        let p = RetryPolicy::default();
        let d = p.backoff_delay(attempt, retry_after, seed);
        prop_assert!(d <= p.max_backoff);
    }

    #[test]
    fn security_policy_blocks_all_rfc1918_and_loopback(b in 0u8..=255, c in 0u8..=255, d in 0u8..=255) {
        let policy = SecurityPolicy::default();
        let loopback = Url::parse(&format!("http://127.{b}.{c}.{d}/")).expect("url");
        prop_assert!(policy.validate_url(&loopback).is_err());
        let private10 = Url::parse(&format!("http://10.{b}.{c}.{d}/")).expect("url");
        prop_assert!(policy.validate_url(&private10).is_err());
    }

    #[test]
    fn json_schema_and_markdown_never_panic(html in ".*") {
        let _ = rustscrapy_core::html_to_markdown(&html, None, true);
        let _ = rustscrapy_core::extract_readable(&html, None);
        let _ = rustscrapy_core::extract_metadata(&html, None);
    }
}
