//! Example: `CrawlSpider` with `LinkExtractor` and `FeedExportPipeline`.

use std::sync::Arc;

use rustscrapy::prelude::*;

fn main() {
    let rule = CrawlRule {
        link_extractor: LinkExtractor {
            allow: vec![r"/article/\d+".to_string()],
            restrict_css: vec!["main".to_string()],
            allow_domains: vec!["example.com".to_string()],
            ..Default::default()
        },
        follow: true,
        callback: Some("parse_article".to_string()),
    };

    let spider = Arc::new(CrawlSpider::new(
        "news_crawler",
        vec!["https://example.com/".to_string()],
        vec!["example.com".to_string()],
        vec![rule],
        |resp| {
            let title = resp.css("h1::text")?.get_or("Untitled");
            Ok(vec![Item::new().with("url", resp.url.as_str()).with("title", title)])
        },
    ));
    println!("Configured CrawlSpider '{}'", spider.name());
}
