//! RFC 9309 `robots.txt` parser and matcher with `Crawl-delay` and `Sitemap` extraction.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

/// Maximum `robots.txt` size processed per RFC 9309 (500 KiB).
pub const MAX_ROBOTS_BYTES: usize = 512 * 1024;
/// Maximum rules retained per `robots.txt` to prevent denial-of-service.
pub const MAX_ROBOTS_RULES: usize = 4096;
/// Maximum byte length of a single Allow/Disallow rule pattern.
pub const MAX_ROBOTS_PATTERN_BYTES: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RobotRule {
    allow: bool,
    pattern: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RobotGroup {
    agents: Vec<String>,
    rules: Vec<RobotRule>,
    crawl_delay: Option<Duration>,
}

/// Parsed `robots.txt` document.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RobotsTxt {
    groups: Vec<RobotGroup>,
    sitemaps: Vec<String>,
}

impl RobotsTxt {
    /// Returns a permissive empty `robots.txt` (everything allowed).
    pub fn allow_all() -> Self {
        Self::default()
    }

    /// Parses raw `robots.txt` text adhering to RFC 9309.
    pub fn parse(input: &str) -> Self {
        let bounded = truncate_utf8_bytes(input, MAX_ROBOTS_BYTES);
        let stripped = bounded.strip_prefix('\u{feff}').unwrap_or(bounded);

        let mut groups: Vec<RobotGroup> = Vec::new();
        let mut sitemaps: Vec<String> = Vec::new();
        let mut current: Option<RobotGroup> = None;
        let mut last_was_agent = false;
        let mut rule_count = 0usize;

        for raw_line in stripped.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let Some((raw_field, raw_val)) = line.split_once(':') else {
                continue;
            };
            let field = raw_field.trim().to_ascii_lowercase();
            let value = raw_val.trim();

            match field.as_str() {
                "user-agent" => {
                    if value.is_empty() {
                        continue;
                    }
                    if !last_was_agent && let Some(g) = current.take() {
                        groups.push(g);
                    }
                    current
                        .get_or_insert_with(RobotGroup::default)
                        .agents
                        .push(value.to_ascii_lowercase());
                    last_was_agent = true;
                }
                "allow" | "disallow" => {
                    last_was_agent = false;
                    if let Some(g) = current.as_mut()
                        && !value.is_empty()
                        && value.len() <= MAX_ROBOTS_PATTERN_BYTES
                        && rule_count < MAX_ROBOTS_RULES
                    {
                        g.rules.push(RobotRule {
                            allow: field == "allow",
                            pattern: value.to_string(),
                        });
                        rule_count += 1;
                    }
                }
                "crawl-delay" => {
                    last_was_agent = false;
                    if let Some(g) = current.as_mut()
                        && let Ok(secs) = value.parse::<f64>()
                        && secs.is_finite()
                        && (0.0..=3600.0).contains(&secs)
                    {
                        g.crawl_delay = Some(Duration::from_secs_f64(secs));
                    }
                }
                "sitemap" => {
                    if !value.is_empty() && sitemaps.len() < 1024 {
                        sitemaps.push(value.to_string());
                    }
                }
                _ => {
                    // RFC 9309 ignores unknown directives.
                    last_was_agent = false;
                }
            }
        }
        if let Some(g) = current {
            groups.push(g);
        }

        Self { groups, sitemaps }
    }

    /// Returns all `Sitemap:` directives declared in the file.
    pub fn sitemaps(&self) -> &[String] {
        &self.sitemaps
    }

    /// Returns the effective `Crawl-delay` for `user_agent`, if specified.
    pub fn crawl_delay(&self, user_agent: &str) -> Option<Duration> {
        let matched = self.matching_groups(user_agent);
        matched.into_iter().filter_map(|g| g.crawl_delay).max()
    }

    /// Returns `true` if `user_agent` is allowed to fetch `url`.
    pub fn is_allowed_url(&self, user_agent: &str, url: &Url) -> bool {
        let mut path_and_query = url.path().to_string();
        if path_and_query.is_empty() {
            path_and_query.push('/');
        }
        if let Some(q) = url.query() {
            path_and_query.push('?');
            path_and_query.push_str(q);
        }
        self.is_allowed(user_agent, &path_and_query)
    }

    /// Returns `true` if `user_agent` is allowed to fetch `path_and_query`.
    ///
    /// Per RFC 9309: longest matching rule wins; on equal length, `Allow` wins.
    pub fn is_allowed(&self, user_agent: &str, path_and_query: &str) -> bool {
        let matched = self.matching_groups(user_agent);
        if matched.is_empty() {
            return true;
        }
        let target = if path_and_query.is_empty() { "/" } else { path_and_query };
        let mut best: Option<(usize, bool)> = None;
        for group in matched {
            for rule in &group.rules {
                if robots_pattern_matches(&rule.pattern, target) {
                    let score = rule.pattern.len();
                    best = match best {
                        None => Some((score, rule.allow)),
                        Some((best_len, best_allow)) => {
                            if score > best_len || (score == best_len && rule.allow && !best_allow) {
                                Some((score, rule.allow))
                            } else {
                                Some((best_len, best_allow))
                            }
                        }
                    };
                }
            }
        }
        best.map(|(_, allow)| allow).unwrap_or(true)
    }

    fn matching_groups(&self, user_agent: &str) -> Vec<&RobotGroup> {
        let ua = user_agent.to_ascii_lowercase();
        let product_token = ua.split(['/', ' ', '(']).next().unwrap_or(ua.as_str()).trim();
        let mut best_specific_len = 0usize;
        let mut specific: Vec<&RobotGroup> = Vec::new();
        let mut wildcard: Vec<&RobotGroup> = Vec::new();

        for group in &self.groups {
            let mut matched_len = 0usize;
            let mut is_wild = false;
            for agent in &group.agents {
                if agent == "*" {
                    is_wild = true;
                } else if !agent.is_empty() && product_token.starts_with(agent.as_str()) {
                    matched_len = matched_len.max(agent.len());
                }
            }
            if matched_len > 0 {
                if matched_len > best_specific_len {
                    best_specific_len = matched_len;
                    specific.clear();
                    specific.push(group);
                } else if matched_len == best_specific_len {
                    specific.push(group);
                }
            } else if is_wild {
                wildcard.push(group);
            }
        }
        if !specific.is_empty() { specific } else { wildcard }
    }
}

/// Linear-time wildcard matcher for RFC 9309 `robots.txt` rules supporting `*` and trailing `$`.
/// Uses two-pointer backtracking without regex compilation (ReDoS-free).
pub fn robots_pattern_matches(pattern: &str, path: &str) -> bool {
    let anchored_end = pattern.ends_with('$');
    let pat = if anchored_end {
        &pattern[..pattern.len() - 1]
    } else {
        pattern
    };
    let p = pat.as_bytes();
    let t = path.as_bytes();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
        if pi == p.len() && !anchored_end {
            return true;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    &s[..crate::sanitize::floor_char_boundary(s, max_bytes)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_match_and_allow_tie_break() {
        let robots = RobotsTxt::parse(
            "User-agent: *\n\
             Disallow: /admin/\n\
             Allow: /admin/public/\n\
             Disallow: /*.pdf$\n\
             Crawl-delay: 1.5\n\
             Sitemap: https://example.com/sitemap.xml\n",
        );
        assert!(!robots.is_allowed("RustScrapy/0.1", "/admin/secret"));
        assert!(robots.is_allowed("RustScrapy/0.1", "/admin/public/info"));
        assert!(!robots.is_allowed("RustScrapy/0.1", "/docs/report.pdf"));
        assert!(robots.is_allowed("RustScrapy/0.1", "/docs/report.pdf?download=1"));
        assert_eq!(robots.crawl_delay("RustScrapy/0.1"), Some(Duration::from_secs_f64(1.5)));
        assert_eq!(robots.sitemaps(), &["https://example.com/sitemap.xml".to_string()]);
    }

    #[test]
    fn specific_agent_overrides_wildcard() {
        let robots = RobotsTxt::parse(
            "User-agent: *\n\
             Disallow: /\n\
             \n\
             User-agent: RustScrapy\n\
             Allow: /\n\
             Disallow: /private/\n",
        );
        assert!(robots.is_allowed("RustScrapy/0.1 (+https://titanhold.ca)", "/public"));
        assert!(!robots.is_allowed("RustScrapy/0.1", "/private/x"));
        assert!(!robots.is_allowed("OtherBot/1.0", "/public"));
    }

    #[test]
    fn empty_disallow_allows_all() {
        let robots = RobotsTxt::parse("User-agent: *\nDisallow:\n");
        assert!(robots.is_allowed("AnyBot", "/anything"));
    }

    #[test]
    fn product_token_match_and_pattern_cap() {
        let robots = RobotsTxt::parse("User-agent: *\nDisallow: /private/\n\nUser-agent: OtherBot\nAllow: /private/\n");
        // "OtherBot" appearing only in a comment does not match product token "RustScrapy".
        assert!(!robots.is_allowed("RustScrapy/0.1 (compatible; OtherBot)", "/private/x"));
        assert!(robots.is_allowed("OtherBot/1.0", "/private/x"));

        let oversized = format!(
            "User-agent: *\nDisallow: /{}\n",
            "a".repeat(MAX_ROBOTS_PATTERN_BYTES + 10)
        );
        let parsed = RobotsTxt::parse(&oversized);
        assert!(parsed.is_allowed("RustScrapy/0.1", "/anything"));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(16)]
    fn proof_robots_empty_pattern_behavior() {
        let allow_all = RobotsTxt::allow_all();
        assert!(allow_all.is_allowed("RustScrapy", "/"));
        assert!(robots_pattern_matches("/*", "/abc"));
        assert!(robots_pattern_matches("/a$", "/a"));
        assert!(!robots_pattern_matches("/a$", "/ab"));
    }
}
