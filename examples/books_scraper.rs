//! Example: declarative struct extraction using `#[derive(FromResponse)]` (GoScrapy `gosm` parity).

use rustscrapy::prelude::*;

#[derive(Debug, serde::Serialize, FromResponse)]
#[scrape(container_css = "article.product_pod")]
struct Book {
    #[scrape(css = "h3 a", attr = "title")]
    title: String,
    #[scrape(css = ".price_color::text", regex = r"([0-9.]+)")]
    price: f64,
    #[scrape(css = "h3 a::attr(href)", urljoin)]
    url: String,
    #[scrape(css = ".availability::text")]
    availability: Option<String>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let html = r#"
    <html><body>
      <article class="product_pod">
        <h3><a href="catalogue/rust-in-action_1/index.html" title="Rust in Action">Rust in Action</a></h3>
        <p class="price_color">£29.99</p>
        <p class="availability">In stock</p>
      </article>
      <article class="product_pod">
        <h3><a href="catalogue/zero-cost_2/index.html" title="Zero-Cost Abstractions">Zero-Cost</a></h3>
        <p class="price_color">£42.50</p>
      </article>
    </body></html>
    "#;
    let resp = Response::from_html("https://books.toscrape.com/", html)?;
    let books = Book::extract_all(&resp)?;
    println!("{}", serde_json::to_string_pretty(&books)?);
    Ok(())
}
