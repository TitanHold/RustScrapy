//! Pure-Rust HTML-to-Markdown conversion and Readability boilerplate stripping
//! (inspired by `spider-rs` and `Trafilatura` for LLM/RAG ingestion pipelines).

use ego_tree::NodeRef;
use scraper::{ElementRef, Html, Node};
use url::Url;

use crate::url_util::resolve_url;

/// Maximum DOM nesting depth rendered by [`html_to_markdown`] / [`extract_readable`].
pub const MAX_DOM_DEPTH: usize = 128;

/// Tags excluded entirely from Markdown and readable text extraction.
const STRIP_TAGS: &[&str] = &[
    "script", "style", "noscript", "svg", "canvas", "iframe", "template", "object", "embed",
];

/// Chrome/boilerplate tags stripped in readability mode.
const BOILERPLATE_TAGS: &[&str] = &["nav", "header", "footer", "aside", "form", "menu"];

/// Result of extracting readable article content from an HTML document.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReadableDocument {
    pub title: Option<String>,
    pub markdown: String,
    pub text: String,
    pub word_count: usize,
}

/// Converts an HTML document to clean Markdown, resolving relative links and images against `base_url`.
pub fn html_to_markdown(html: &str, base_url: Option<&Url>, strip_boilerplate: bool) -> String {
    let doc = Html::parse_document(html);
    let root = doc.tree.root();
    let mut ctx = MdCtx {
        base_url,
        strip_boilerplate,
        depth: 0,
        out: String::new(),
    };
    ctx.render_children(root);
    normalize_markdown(&ctx.out)
}

/// Isolates the primary readable content block (article/main/highest text-density container),
/// strips navigation/boilerplate, and returns clean Markdown + plain text + word count.
pub fn extract_readable(html: &str, base_url: Option<&Url>) -> ReadableDocument {
    let doc = Html::parse_document(html);
    let title = extract_title(&doc);

    let main_node = find_primary_content_node(&doc).unwrap_or_else(|| {
        doc.tree
            .root()
            .descendants()
            .find(|nr| nr.value().as_element().is_some_and(|e| e.name() == "body"))
            .unwrap_or_else(|| doc.tree.root())
    });

    let mut ctx = MdCtx {
        base_url,
        strip_boilerplate: true,
        depth: 0,
        out: String::new(),
    };
    ctx.render_node(main_node);
    let markdown = normalize_markdown(&ctx.out);
    let text = markdown_to_plain(&markdown);
    let word_count = text.split_whitespace().count();

    ReadableDocument {
        title,
        markdown,
        text,
        word_count,
    }
}

fn extract_title(doc: &Html) -> Option<String> {
    let sel = scraper::Selector::parse("title").ok()?;
    let raw: String = doc.select(&sel).next()?.text().collect();
    let trimmed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    (!trimmed.is_empty()).then_some(trimmed)
}

fn find_primary_content_node(doc: &Html) -> Option<NodeRef<'_, Node>> {
    // Iterative single-pass pre-order + reverse bottom-up aggregation: O(N) time, zero recursion.
    let mut order: Vec<(ego_tree::NodeId, Option<ego_tree::NodeId>, bool, bool)> = Vec::new();
    let mut stack: Vec<(NodeRef<'_, Node>, bool, bool)> = vec![(doc.tree.root(), false, false)];
    let mut own_text: std::collections::HashMap<ego_tree::NodeId, (usize, usize, usize)> =
        std::collections::HashMap::new();
    let mut candidates: Vec<(ego_tree::NodeId, &'static str)> = Vec::new();

    while let Some((nr, in_p, in_a)) = stack.pop() {
        let id = nr.id();
        let parent_id = nr.parent().map(|p| p.id());
        let (next_p, next_a) = match nr.value() {
            Node::Text(t) => {
                let len = t.text.trim().len();
                if len > 0 {
                    own_text.insert(id, (len, if in_p { len } else { 0 }, if in_a { len } else { 0 }));
                }
                (in_p, in_a)
            }
            Node::Element(el) => {
                let name = el.name();
                if matches!(name, "article" | "main" | "div" | "section") {
                    let tag = match name {
                        "article" => "article",
                        "main" => "main",
                        "div" => "div",
                        _ => "section",
                    };
                    candidates.push((id, tag));
                }
                (in_p || name == "p", in_a || name == "a")
            }
            _ => (in_p, in_a),
        };
        order.push((id, parent_id, next_p, next_a));
        for child in nr.children() {
            stack.push((child, next_p, next_a));
        }
    }

    for (id, parent_id, _, _) in order.into_iter().rev() {
        if let Some(pid) = parent_id
            && let Some(&(tot, p_len, a_len)) = own_text.get(&id)
        {
            let entry = own_text.entry(pid).or_insert((0, 0, 0));
            entry.0 = entry.0.saturating_add(tot);
            entry.1 = entry.1.saturating_add(p_len);
            entry.2 = entry.2.saturating_add(a_len);
        }
    }

    for preferred in ["article", "main"] {
        let mut best: Option<(usize, ego_tree::NodeId)> = None;
        for &(id, tag) in &candidates {
            if tag != preferred {
                continue;
            }
            let len = own_text.get(&id).map_or(0, |v| v.0);
            if len >= 40 && best.as_ref().is_none_or(|(b, _)| len > *b) {
                best = Some((len, id));
            }
        }
        if let Some((_, id)) = best {
            return doc.tree.get(id);
        }
    }

    let mut best: Option<(isize, ego_tree::NodeId)> = None;
    for &(id, tag) in &candidates {
        if !matches!(tag, "div" | "section") {
            continue;
        }
        let Some(nr) = doc.tree.get(id) else {
            continue;
        };
        if ElementRef::wrap(nr).is_some_and(|el| is_boilerplate_element(&el)) {
            continue;
        }
        let (_, p_chars, link_chars) = own_text.get(&id).copied().unwrap_or((0, 0, 0));
        if p_chars < 60 {
            continue;
        }
        let score = (p_chars as isize).saturating_sub(link_chars as isize);
        if best.as_ref().is_none_or(|(b, _)| score > *b) {
            best = Some((score, id));
        }
    }
    best.and_then(|(_, id)| doc.tree.get(id))
}

fn is_boilerplate_element(el: &ElementRef<'_>) -> bool {
    let tag = el.value().name();
    if BOILERPLATE_TAGS.contains(&tag) {
        return true;
    }
    if let Some(role) = el.value().attr("role")
        && matches!(
            role.to_ascii_lowercase().as_str(),
            "navigation" | "banner" | "contentinfo" | "complementary" | "dialog"
        )
    {
        return true;
    }
    // Match exact whitespace-delimited id/class tokens rather than raw substrings so
    // layout modifier classes like `Layout--sidebarPosition-end` or `has-sidebar`
    // do not prune primary content containers.
    const NOISE_TOKENS: &[&str] = &[
        "cookie-banner",
        "cookie-consent",
        "breadcrumb",
        "breadcrumbs",
        "sidebar",
        "left-sidebar",
        "right-sidebar",
        "site-sidebar",
        "navbar",
        "site-footer",
        "site-header",
        "newsletter-signup",
    ];
    let id_tok = el.value().attr("id").unwrap_or("").trim().to_ascii_lowercase();
    if !id_tok.is_empty() && NOISE_TOKENS.contains(&id_tok.as_str()) {
        return true;
    }
    el.value()
        .attr("class")
        .unwrap_or("")
        .split_whitespace()
        .any(|tok| NOISE_TOKENS.contains(&tok.to_ascii_lowercase().as_str()))
}

struct MdCtx<'a> {
    base_url: Option<&'a Url>,
    strip_boilerplate: bool,
    depth: usize,
    out: String,
}

impl<'a> MdCtx<'a> {
    fn render_children(&mut self, nr: NodeRef<'_, Node>) {
        if self.depth >= MAX_DOM_DEPTH {
            return;
        }
        self.depth += 1;
        for child in nr.children() {
            self.render_node(child);
        }
        self.depth -= 1;
    }

    fn render_node(&mut self, nr: NodeRef<'_, Node>) {
        if self.depth >= MAX_DOM_DEPTH {
            return;
        }
        match nr.value() {
            Node::Text(t) => {
                let text = collapse_inline_ws(&t.text);
                if !text.is_empty() {
                    if self.out.ends_with(['\n', ' ', '(']) || self.out.is_empty() {
                        self.out.push_str(text.trim_start());
                    } else {
                        self.out.push_str(&text);
                    }
                }
            }
            Node::Element(el) => {
                let tag = el.name();
                if STRIP_TAGS.contains(&tag) {
                    return;
                }
                if self.strip_boilerplate
                    && let Some(er) = ElementRef::wrap(nr)
                    && is_boilerplate_element(&er)
                {
                    return;
                }
                match tag {
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                        let level = tag[1..].parse::<usize>().unwrap_or(1).clamp(1, 6);
                        self.ensure_block_break();
                        self.out.push_str(&"#".repeat(level));
                        self.out.push(' ');
                        self.render_children(nr);
                        self.out.push_str("\n\n");
                    }
                    "p" | "div" | "section" | "article" | "main" => {
                        let is_p = tag == "p";
                        if is_p {
                            self.ensure_block_break();
                        }
                        self.render_children(nr);
                        if is_p {
                            self.out.push_str("\n\n");
                        } else if !self.out.ends_with('\n') && !self.out.is_empty() {
                            self.out.push('\n');
                        }
                    }
                    "br" => self.out.push('\n'),
                    "hr" => {
                        self.ensure_block_break();
                        self.out.push_str("---\n\n");
                    }
                    "strong" | "b" => {
                        self.out.push_str("**");
                        self.render_children(nr);
                        self.out.push_str("**");
                    }
                    "em" | "i" => {
                        self.out.push('*');
                        self.render_children(nr);
                        self.out.push('*');
                    }
                    "pre" => {
                        self.ensure_block_break();
                        let code_text: String = nr
                            .descendants()
                            .filter_map(|d| match d.value() {
                                Node::Text(t) => Some(t.text.as_ref()),
                                _ => None,
                            })
                            .collect();
                        self.out.push_str("```\n");
                        self.out.push_str(code_text.trim_matches('\n'));
                        self.out.push_str("\n```\n\n");
                    }
                    "code" => {
                        self.out.push('`');
                        self.render_children(nr);
                        self.out.push('`');
                    }
                    "blockquote" => {
                        self.ensure_block_break();
                        let mut inner = MdCtx {
                            base_url: self.base_url,
                            strip_boilerplate: self.strip_boilerplate,
                            depth: self.depth + 1,
                            out: String::new(),
                        };
                        inner.render_children(nr);
                        for line in normalize_markdown(&inner.out).lines() {
                            self.out.push_str("> ");
                            self.out.push_str(line);
                            self.out.push('\n');
                        }
                        self.out.push('\n');
                    }
                    "a" => {
                        let href = el.attr("href").unwrap_or("");
                        let resolved = self
                            .base_url
                            .and_then(|b| resolve_url(b, href))
                            .map(|u| u.to_string())
                            .unwrap_or_else(|| href.trim().to_string());
                        let mut inner = MdCtx {
                            base_url: self.base_url,
                            strip_boilerplate: self.strip_boilerplate,
                            depth: self.depth + 1,
                            out: String::new(),
                        };
                        inner.render_children(nr);
                        let label = escape_md_label(inner.out.trim());
                        if !label.is_empty() && !resolved.is_empty() && is_safe_markdown_url(&resolved) {
                            self.out.push('[');
                            self.out.push_str(&label);
                            self.out.push_str("](");
                            self.out.push_str(&escape_md_url(&resolved));
                            self.out.push(')');
                        } else {
                            self.out.push_str(&label);
                        }
                    }
                    "img" => {
                        let alt = escape_md_label(el.attr("alt").unwrap_or("").trim());
                        if let Some(src) = el.attr("src") {
                            let resolved = self
                                .base_url
                                .and_then(|b| resolve_url(b, src))
                                .map(|u| u.to_string())
                                .unwrap_or_else(|| src.trim().to_string());
                            if !resolved.is_empty() && is_safe_markdown_url(&resolved) {
                                self.out.push_str("![");
                                self.out.push_str(&alt);
                                self.out.push_str("](");
                                self.out.push_str(&escape_md_url(&resolved));
                                self.out.push(')');
                            }
                        }
                    }
                    "ul" => {
                        self.ensure_block_break();
                        for child in nr.children() {
                            if child.value().as_element().is_some_and(|e| e.name() == "li") {
                                self.out.push_str("- ");
                                let mut inner = MdCtx {
                                    base_url: self.base_url,
                                    strip_boilerplate: self.strip_boilerplate,
                                    depth: self.depth + 1,
                                    out: String::new(),
                                };
                                inner.render_children(child);
                                self.out.push_str(inner.out.trim());
                                self.out.push('\n');
                            }
                        }
                        self.out.push('\n');
                    }
                    "ol" => {
                        self.ensure_block_break();
                        let mut idx = 1usize;
                        for child in nr.children() {
                            if child.value().as_element().is_some_and(|e| e.name() == "li") {
                                self.out.push_str(&format!("{idx}. "));
                                let mut inner = MdCtx {
                                    base_url: self.base_url,
                                    strip_boilerplate: self.strip_boilerplate,
                                    depth: self.depth + 1,
                                    out: String::new(),
                                };
                                inner.render_children(child);
                                self.out.push_str(inner.out.trim());
                                self.out.push('\n');
                                idx += 1;
                            }
                        }
                        self.out.push('\n');
                    }
                    "table" => {
                        self.ensure_block_break();
                        self.render_table(nr);
                        self.out.push('\n');
                    }
                    _ => self.render_children(nr),
                }
            }
            _ => self.render_children(nr),
        }
    }

    fn render_table(&mut self, table: NodeRef<'_, Node>) {
        let mut tr_nodes: Vec<NodeRef<'_, Node>> = Vec::new();
        for child in table.children() {
            let Some(el) = child.value().as_element() else {
                continue;
            };
            match el.name() {
                "tr" => tr_nodes.push(child),
                "thead" | "tbody" | "tfoot" => {
                    for section_child in child.children() {
                        if section_child.value().as_element().is_some_and(|e| e.name() == "tr") {
                            tr_nodes.push(section_child);
                        }
                    }
                }
                _ => {}
            }
        }
        let mut rows: Vec<Vec<String>> = Vec::new();
        for tr in tr_nodes {
            let mut cells = Vec::new();
            for child in tr.children() {
                if child
                    .value()
                    .as_element()
                    .is_some_and(|e| matches!(e.name(), "th" | "td"))
                {
                    let mut inner = MdCtx {
                        base_url: self.base_url,
                        strip_boilerplate: false,
                        depth: self.depth + 1,
                        out: String::new(),
                    };
                    inner.render_children(child);
                    let cleaned = inner.out.trim().replace('|', "\\|").replace('\n', " ");
                    cells.push(cleaned);
                }
            }
            if !cells.is_empty() {
                rows.push(cells);
            }
        }
        let Some(header) = rows.first() else {
            return;
        };
        let cols = header.len();
        self.out.push_str("| ");
        self.out.push_str(&header.join(" | "));
        self.out.push_str(" |\n|");
        for _ in 0..cols {
            self.out.push_str(" --- |");
        }
        self.out.push('\n');
        for row in rows.iter().skip(1) {
            self.out.push_str("| ");
            self.out.push_str(&row.join(" | "));
            self.out.push_str(" |\n");
        }
    }

    fn ensure_block_break(&mut self) {
        if self.out.is_empty() {
            return;
        }
        if !self.out.ends_with("\n\n") {
            if self.out.ends_with('\n') {
                self.out.push('\n');
            } else {
                self.out.push_str("\n\n");
            }
        }
    }
}

fn is_safe_markdown_url(raw: &str) -> bool {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_ascii_control() && !c.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return false;
    }
    let prefix = cleaned.split(['/', '?', '#']).next().unwrap_or("");
    if let Some((scheme, _)) = prefix.split_once(':') {
        let lower = scheme.to_ascii_lowercase();
        matches!(lower.as_str(), "http" | "https" | "mailto")
    } else {
        true
    }
}

fn escape_md_label(raw: &str) -> String {
    raw.replace(['\r', '\n'], " ").replace('[', "\\[").replace(']', "\\]")
}

fn escape_md_url(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '(' => out.push_str("%28"),
            ')' => out.push_str("%29"),
            ' ' => out.push_str("%20"),
            '<' => out.push_str("%3C"),
            '>' => out.push_str("%3E"),
            c if c.is_ascii_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn collapse_inline_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last_ws = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !last_ws {
                out.push(' ');
                last_ws = true;
            }
        } else {
            out.push(ch);
            last_ws = false;
        }
    }
    out
}

fn normalize_markdown(raw: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut blank_run = 0usize;
    for line in raw.lines() {
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !lines.is_empty() {
                lines.push(String::new());
            }
        } else {
            blank_run = 0;
            lines.push(trimmed.to_string());
        }
    }
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    lines.join("\n")
}

fn markdown_to_plain(md: &str) -> String {
    md.lines()
        .map(|l| {
            l.trim_start_matches('#')
                .trim_start_matches('>')
                .trim_start_matches("- ")
                .trim()
        })
        .filter(|l| !l.is_empty() && !l.starts_with("```"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(
        miri,
        ignore = "upstream servo_arc-0.5.0 / tendril-0.5.1 Tree Borrows / int-to-ptr limitation inside scraper/html5ever"
    )]
    fn markdown_and_readability_strip_boilerplate() {
        let html = r#"
        <html><head><title>Rust Guide</title><style>body{color:red}</style></head>
        <body>
          <nav><a href="/home">Home</a> | <a href="/about">About</a></nav>
          <article>
            <h1>Zero-Cost Crawling</h1>
            <p>Read the <a href="/docs">documentation</a> for safe async scraping pipelines in Rust.</p>
            <ul><li>Fast</li><li>Safe</li></ul>
            <table><tr><th>Key</th><th>Val</th></tr><tr><td>Lang</td><td>Rust</td></tr></table>
          </article>
          <footer>Copyright 2026</footer>
        </body></html>
        "#;
        let base = Url::parse("https://example.com/guide/").expect("url");
        let readable = extract_readable(html, Some(&base));
        assert_eq!(readable.title.as_deref(), Some("Rust Guide"));
        assert!(readable.markdown.contains("# Zero-Cost Crawling"));
        assert!(readable.markdown.contains("[documentation](https://example.com/docs)"));
        assert!(readable.markdown.contains("- Fast"));
        assert!(readable.markdown.contains("| Lang | Rust |"));
        assert!(!readable.markdown.contains("Copyright 2026"));
        assert!(!readable.markdown.contains("color:red"));
        assert!(readable.word_count >= 10);
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "upstream servo_arc-0.5.0 / tendril-0.5.1 Tree Borrows / int-to-ptr limitation inside scraper/html5ever"
    )]
    fn layout_modifier_classes_with_sidebar_substring_keep_main_content() {
        let html = r#"
        <html><head><title>Wiki Page</title></head>
        <body>
          <div class="Layout Layout--flowRow-until-md Layout--sidebarPosition-end">
            <main>
              <div id="wiki-body">
                <h1>Architecture</h1>
                <p>RustScrapy implements Scrapy's decoupled event-driven architecture on Tokio.</p>
              </div>
            </main>
            <div class="sidebar"><a href="/other">Related Link</a></div>
          </div>
        </body></html>
        "#;
        let base = Url::parse("https://github.com/TitanHold/RustScrapy/wiki/Architecture").expect("url");
        let readable = extract_readable(html, Some(&base));
        assert!(readable.markdown.contains("# Architecture"));
        assert!(readable.markdown.contains("decoupled event-driven architecture"));
        assert!(readable.word_count >= 8);

        let full_md = html_to_markdown(html, Some(&base), true);
        assert!(full_md.contains("decoupled event-driven architecture"));
        assert!(!full_md.contains("Related Link"));
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "upstream servo_arc-0.5.0 / tendril-0.5.1 Tree Borrows / int-to-ptr limitation inside scraper/html5ever"
    )]
    fn deep_dom_and_unsafe_schemes_are_bounded_and_filtered() {
        let depth = 500;
        let deep = format!("{}<p>deep</p>{}", "<div>".repeat(depth), "</div>".repeat(depth));
        let _ = html_to_markdown(&deep, None, true);
        let _ = extract_readable(&deep, None);

        let unsafe_html = r#"<a href="JaVaScRiPt:alert(1)">bad</a><a href="data:text/html,x">d</a><a href="https://example.com/a(b)">ok</a><img src="java	script:alert(2)" alt="x">"#;
        let md = html_to_markdown(unsafe_html, None, true);
        assert!(!md.to_ascii_lowercase().contains("javascript:"));
        assert!(!md.to_ascii_lowercase().contains("data:text/html"));
        assert!(md.contains("[ok](https://example.com/a%28b%29)"));
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "upstream servo_arc-0.5.0 / tendril-0.5.1 Tree Borrows / int-to-ptr limitation inside scraper/html5ever"
    )]
    fn nested_tables_do_not_exponentially_retraverse() {
        let depth = 30;
        let open = "<table><tbody><tr><td>".repeat(depth);
        let close = "</td></tr></tbody></table>".repeat(depth);
        let html = format!("<html><body>{open}leaf{close}</body></html>");
        let md = html_to_markdown(&html, None, true);
        assert!(md.contains("leaf"));
        assert!(md.len() < 4096, "expected linear output size, got {} bytes", md.len());
    }
}
