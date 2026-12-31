//! URL canonicalization, joining, domain matching, and length validation.

use std::collections::BTreeMap;

use url::Url;

use crate::error::{Result, RustScrapyError};

/// Default maximum URL length matching Scrapy's `URLLENGTH_LIMIT`.
pub const DEFAULT_MAX_URL_LENGTH: usize = 2083;

/// Parses and validates an HTTP/HTTPS URL against `max_len`.
pub fn parse_http_url(raw: &str, max_len: usize) -> Result<Url> {
    if raw.len() > max_len {
        return Err(RustScrapyError::LimitExceeded {
            resource: "url_length",
            actual: raw.len(),
            max: max_len,
        });
    }
    let parsed = Url::parse(raw.trim()).map_err(|err| RustScrapyError::InvalidUrl {
        url: raw.to_string(),
        reason: err.to_string(),
    })?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(RustScrapyError::InvalidUrl {
                url: raw.to_string(),
                reason: format!("unsupported scheme '{other}' (expected http or https)"),
            });
        }
    }
    if parsed.host_str().is_none() {
        return Err(RustScrapyError::InvalidUrl {
            url: raw.to_string(),
            reason: "missing host".to_string(),
        });
    }
    Ok(parsed)
}

/// Resolves a potentially relative `href` against `base`.
pub fn resolve_url(base: &Url, href: &str) -> Option<Url> {
    let trimmed = href.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("javascript:")
        || trimmed.starts_with("mailto:")
        || trimmed.starts_with("tel:")
        || trimmed.starts_with("data:")
    {
        return None;
    }
    let joined = base.join(trimmed).ok()?;
    match joined.scheme() {
        "http" | "https" => Some(joined),
        _ => None,
    }
}

/// Canonicalizes a URL for deduplication (matching Scrapy/w3lib semantics):
/// - Lowercases scheme and host
/// - Removes default ports (`:80` for http, `:443` for https)
/// - Drops fragment (`#...`)
/// - Normalizes empty path to `/`
/// - Sorts query parameters deterministically (preserving duplicate keys' values sorted)
/// - Removes trailing `?` when no query parameters remain
pub fn canonicalize_url(url: &Url, keep_fragments: bool, keep_blank_values: bool) -> String {
    let mut out = url.clone();
    if !keep_fragments {
        out.set_fragment(None);
    }
    if out.path().is_empty() {
        out.set_path("/");
    }
    // `url::Url` already lowercases scheme/host and omits default ports when serialized.
    if let Some(query) = out.query() {
        let mut pairs: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            if !keep_blank_values && v.is_empty() {
                continue;
            }
            pairs.entry(k.into_owned()).or_default().push(v.into_owned());
        }
        if pairs.is_empty() {
            out.set_query(None);
        } else {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for (k, mut vals) in pairs {
                vals.sort();
                for v in vals {
                    serializer.append_pair(&k, &v);
                }
            }
            let encoded = serializer.finish();
            out.set_query(Some(&encoded));
        }
    }
    out.to_string()
}

/// Extracts the lowercased host/domain (without port or IPv6 brackets).
pub fn domain_of(url: &Url) -> Option<String> {
    url.host_str().map(|h| {
        h.trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase()
    })
}

/// Returns `true` if `url`'s domain matches any entry in `allowed_domains` (exact or subdomain).
/// If `allowed_domains` is empty, all domains are allowed.
pub fn is_domain_allowed(url: &Url, allowed_domains: &[String]) -> bool {
    if allowed_domains.is_empty() {
        return true;
    }
    let Some(host) = domain_of(url) else {
        return false;
    };
    allowed_domains.iter().any(|raw| {
        let allowed = raw
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if allowed.is_empty() {
            return false;
        }
        host == allowed || host.ends_with(&format!(".{allowed}"))
    })
}

/// Returns `true` if `url`'s domain matches any entry in `denied_domains` (exact or subdomain).
pub fn is_domain_denied(url: &Url, denied_domains: &[String]) -> bool {
    if denied_domains.is_empty() {
        return false;
    }
    is_domain_allowed(url, denied_domains)
}

/// Returns the lowercased file extension of a URL path (without leading `.`), if any.
pub fn path_extension(url: &Url) -> Option<String> {
    let last_segment = url.path().rsplit('/').next()?;
    let dot = last_segment.rfind('.')?;
    if dot == 0 || dot + 1 >= last_segment.len() {
        return None;
    }
    Some(last_segment[dot + 1..].to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_sorts_query_and_strips_fragment_and_default_port() {
        let u = Url::parse("HTTPS://Example.COM:443/search?z=1&a=3&a=2&empty=#section").expect("url");
        assert_eq!(
            canonicalize_url(&u, false, false),
            "https://example.com/search?a=2&a=3&z=1"
        );
    }

    #[test]
    fn canonicalize_preserves_blank_values_when_requested() {
        let u = Url::parse("http://example.com:80/list?b=&a=1").expect("url");
        assert_eq!(canonicalize_url(&u, false, true), "http://example.com/list?a=1&b=");
    }

    #[test]
    fn domain_matching_handles_subdomains_and_prevents_suffix_spoof() {
        let ok = Url::parse("https://docs.example.com/a").expect("url");
        let spoof = Url::parse("https://notexample.com/a").expect("url");
        let allowed = vec!["example.com".to_string()];
        assert!(is_domain_allowed(&ok, &allowed));
        assert!(!is_domain_allowed(&spoof, &allowed));
        assert!(is_domain_allowed(&spoof, &[]));
    }

    #[test]
    fn resolve_url_rejects_non_http_schemes() {
        let base = Url::parse("https://example.com/dir/page.html").expect("url");
        assert_eq!(
            resolve_url(&base, "../about").map(|u| u.to_string()),
            Some("https://example.com/about".to_string())
        );
        assert!(resolve_url(&base, "javascript:void(0)").is_none());
        assert!(resolve_url(&base, "mailto:hi@example.com").is_none());
        assert!(resolve_url(&base, "data:text/html,hi").is_none());
    }

    #[test]
    fn path_extension_extracts_lowercase() {
        let u = Url::parse("https://example.com/assets/file.PDF?dl=1").expect("url");
        assert_eq!(path_extension(&u).as_deref(), Some("pdf"));
        let u2 = Url::parse("https://example.com/noext").expect("url");
        assert_eq!(path_extension(&u2), None);
    }
}
