//! RFC 6265 cookie storage, matching, JSON persistence, and CDP interchange.

use std::path::Path;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{Result, RustScrapyError};
use crate::http::Headers;
use crate::url_util::domain_of;

/// Maximum cookies stored per jar to bound memory consumption.
pub const MAX_COOKIES_PER_JAR: usize = 8192;

/// `SameSite` cookie attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SameSite {
    Strict,
    #[default]
    Lax,
    None,
}

/// A parsed HTTP cookie stored in a [`CookieJar`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub host_only: bool,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: SameSite,
    /// Optional UNIX epoch seconds expiration timestamp.
    pub expires_unix: Option<i64>,
}

impl Cookie {
    /// Returns `true` if the cookie has expired at `now_unix`.
    pub fn is_expired(&self, now_unix: i64) -> bool {
        self.expires_unix.is_some_and(|exp| exp <= now_unix)
    }

    /// Returns `true` if this cookie matches `url` according to RFC 6265 Section 5.4.
    pub fn matches_url(&self, url: &Url, now_unix: i64) -> bool {
        if self.is_expired(now_unix) {
            return false;
        }
        if self.secure && url.scheme() != "https" {
            return false;
        }
        let Some(host) = domain_of(url) else {
            return false;
        };
        let domain_ok = if self.host_only {
            host == self.domain
        } else {
            host == self.domain || host.ends_with(&format!(".{}", self.domain))
        };
        if !domain_ok {
            return false;
        }
        let req_path = if url.path().is_empty() { "/" } else { url.path() };
        path_matches(req_path, &self.path)
    }
}

/// RFC 6265 path-matching algorithm.
fn path_matches(req_path: &str, cookie_path: &str) -> bool {
    if req_path == cookie_path {
        return true;
    }
    req_path
        .strip_prefix(cookie_path)
        .is_some_and(|rest| cookie_path.ends_with('/') || rest.starts_with('/'))
}

/// Default cookie path per RFC 6265 Section 5.1.4.
fn default_path(url: &Url) -> String {
    let p = url.path();
    if !p.starts_with('/') {
        return "/".to_string();
    }
    match p.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(idx) => p[..idx].to_string(),
    }
}

/// Named, serializable RFC 6265 cookie jar shareable between HTTP and CDP browser sessions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CookieJar {
    cookies: Vec<Cookie>,
}

/// Validates that a cookie name is an RFC 6265 token and that the value contains
/// no C0 control characters, CR/LF, DEL, or `;` delimiters.
pub fn is_valid_cookie_name_value(name: &str, value: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(is_rfc6265_token_byte)
        && value.bytes().all(|b| b >= 0x20 && b != 0x7F && b != b';')
}

fn is_rfc6265_token_byte(b: u8) -> bool {
    (0x21..=0x7E).contains(&b)
        && !matches!(
            b,
            b'(' | b')'
                | b'<'
                | b'>'
                | b'@'
                | b','
                | b';'
                | b':'
                | b'\\'
                | b'"'
                | b'/'
                | b'['
                | b']'
                | b'?'
                | b'='
                | b'{'
                | b'}'
        )
}

/// Validates a cookie `Domain=` attribute against `host` per RFC 6265 while blocking
/// single-label TLD supercookies and `Domain=` attributes on IP-literal hosts.
pub fn is_valid_cookie_domain(host: &str, domain_attr: &str) -> bool {
    let h = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let cleaned = domain_attr
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if cleaned.is_empty() || !cleaned.contains('.') {
        return false;
    }
    if h.parse::<std::net::IpAddr>().is_ok() || cleaned.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    h == cleaned || h.ends_with(&format!(".{cleaned}"))
}

impl CookieJar {
    /// Creates an empty cookie jar.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses a single `Set-Cookie` header value in the context of `url` and inserts it.
    pub fn store_set_cookie(&mut self, url: &Url, header_value: &str, now_unix: i64) -> Option<()> {
        let host = domain_of(url)?;
        let mut parts = header_value.split(';');
        let pair = parts.next()?.trim();
        let (raw_name, raw_val) = pair.split_once('=')?;
        let name = raw_name.trim();
        let value = raw_val.trim();
        if !is_valid_cookie_name_value(name, value) {
            return None;
        }

        let mut domain = host.clone();
        let mut host_only = true;
        let mut path = default_path(url);
        let mut secure = false;
        let mut http_only = false;
        let mut same_site = SameSite::Lax;
        let mut max_age: Option<i64> = None;
        let mut expires_unix: Option<i64> = None;

        for attr in parts {
            let attr = attr.trim();
            if attr.is_empty() {
                continue;
            }
            if let Some((k, v)) = attr.split_once('=') {
                let k = k.trim().to_ascii_lowercase();
                let v = v.trim();
                match k.as_str() {
                    "domain" => {
                        let cleaned = v.trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
                        if !cleaned.is_empty() {
                            if is_valid_cookie_domain(&host, &cleaned) {
                                domain = cleaned;
                                host_only = false;
                            } else {
                                // Reject foreign, single-label TLD supercookie, or IP-literal Domain attributes.
                                return None;
                            }
                        }
                    }
                    "path" => {
                        if v.starts_with('/') {
                            path = v.to_string();
                        }
                    }
                    "max-age" => {
                        if let Ok(secs) = v.parse::<i64>() {
                            max_age = Some(secs);
                        }
                    }
                    "expires" => {
                        if let Some(ts) = parse_http_date_unix(v) {
                            expires_unix = Some(ts);
                        }
                    }
                    "samesite" => {
                        same_site = match v.to_ascii_lowercase().as_str() {
                            "strict" => SameSite::Strict,
                            "none" => SameSite::None,
                            _ => SameSite::Lax,
                        };
                    }
                    _ => {}
                }
            } else {
                match attr.to_ascii_lowercase().as_str() {
                    "secure" => secure = true,
                    "httponly" => http_only = true,
                    _ => {}
                }
            }
        }

        // Max-Age takes precedence over Expires per RFC 6265.
        let final_expires = if let Some(ma) = max_age {
            if ma <= 0 {
                Some(now_unix.saturating_sub(1))
            } else {
                Some(now_unix.saturating_add(ma))
            }
        } else {
            expires_unix
        };

        let cookie = Cookie {
            name: name.to_string(),
            value: value.to_string(),
            domain,
            host_only,
            path,
            secure,
            http_only,
            same_site,
            expires_unix: final_expires,
        };
        self.insert_cookie(cookie, now_unix);
        Some(())
    }

    /// Inserts or updates a cookie by `(name, domain, path)` key, dropping it if expired.
    pub fn insert_cookie(&mut self, cookie: Cookie, now_unix: i64) {
        self.cookies
            .retain(|c| !(c.name == cookie.name && c.domain == cookie.domain && c.path == cookie.path));
        if cookie.is_expired(now_unix) {
            return;
        }
        if self.cookies.len() >= MAX_COOKIES_PER_JAR {
            self.prune_expired(now_unix);
            if self.cookies.len() >= MAX_COOKIES_PER_JAR {
                self.cookies.remove(0);
            }
        }
        self.cookies.push(cookie);
    }

    /// Extracts all `Set-Cookie` headers from `headers` for `url`.
    pub fn store_from_headers(&mut self, url: &Url, headers: &Headers, now_unix: i64) {
        for raw in headers.get_all("set-cookie") {
            let _ = self.store_set_cookie(url, raw, now_unix);
        }
    }

    /// Builds the `Cookie` request header value for `url`, if any cookies match.
    pub fn cookie_header_for(&self, url: &Url, now_unix: i64) -> Option<String> {
        let mut matched: Vec<&Cookie> = self.cookies.iter().filter(|c| c.matches_url(url, now_unix)).collect();
        if matched.is_empty() {
            return None;
        }
        // RFC 6265: longer paths come first.
        matched.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then_with(|| a.name.cmp(&b.name)));
        let joined = matched
            .into_iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect::<Vec<_>>()
            .join("; ");
        Some(joined)
    }

    /// Removes expired cookies.
    pub fn prune_expired(&mut self, now_unix: i64) {
        self.cookies.retain(|c| !c.is_expired(now_unix));
    }

    /// Returns all stored cookies.
    pub fn cookies(&self) -> &[Cookie] {
        &self.cookies
    }

    /// Returns the number of cookies currently held.
    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    /// Returns `true` if empty.
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    /// Returns current UNIX epoch seconds.
    pub fn now_unix() -> i64 {
        Timestamp::now().as_second()
    }

    /// Saves the cookie jar as formatted JSON (GoScrapy persistent jar parity).
    pub fn save_json(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self).map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(path)?;
            f.write_all(json.as_bytes())?;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        #[cfg(not(unix))]
        {
            std::fs::write(path, json)?;
        }
        Ok(())
    }

    /// Loads a cookie jar from a JSON file.
    pub fn load_json(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        serde_json::from_str(&raw).map_err(|err| RustScrapyError::Serialization(err.to_string()))
    }
}

/// Parses common IMF-fixdate HTTP `Expires` strings (e.g. `Wed, 21 Oct 2026 07:28:00 GMT`).
fn parse_http_date_unix(s: &str) -> Option<i64> {
    let trimmed = s.trim();
    if let Ok(ts) = trimmed.parse::<Timestamp>() {
        return Some(ts.as_second());
    }
    // RFC 7231 IMF-fixdate: "Wed, 21 Oct 2026 07:28:00 GMT"
    let after_comma = trimmed.split_once(',').map(|(_, r)| r.trim()).unwrap_or(trimmed);
    let mut toks = after_comma.split([' ', '-']).filter(|t| !t.is_empty());
    let day: i32 = toks.next()?.parse().ok()?;
    let month: i32 = match toks.next()?.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year: i32 = toks.next()?.parse().ok()?;
    let hms = toks.next()?;
    let mut hms_parts = hms.split(':');
    let hour: i32 = hms_parts.next()?.parse().ok()?;
    let minute: i32 = hms_parts.next()?.parse().ok()?;
    let second: i32 = hms_parts.next()?.parse().ok()?;
    let days = days_from_civil(year, month, day)?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=60).contains(&second) {
        return None;
    }
    Some(days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
}

/// Howard Hinnant's civil-from-days inverse algorithm.
fn days_from_civil(year: i32, month: i32, day: i32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || !(1970..=9999).contains(&year) {
        return None;
    }
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_jar_matches_domain_path_secure_and_expiry() {
        let mut jar = CookieJar::new();
        let login_url = Url::parse("https://app.example.com/auth/login").expect("url");
        let now = 1_700_000_000i64;
        jar.store_set_cookie(
            &login_url,
            "sid=abc123; Domain=example.com; Path=/; Secure; HttpOnly; Max-Age=3600",
            now,
        )
        .expect("store");
        jar.store_set_cookie(&login_url, "local=1; Path=/auth", now)
            .expect("store");
        // Foreign domain must be rejected.
        assert!(
            jar.store_set_cookie(&login_url, "evil=1; Domain=other.com", now)
                .is_none()
        );

        let api_https = Url::parse("https://api.example.com/v1").expect("url");
        assert_eq!(jar.cookie_header_for(&api_https, now).as_deref(), Some("sid=abc123"));

        let api_http = Url::parse("http://api.example.com/v1").expect("url");
        assert!(jar.cookie_header_for(&api_http, now).is_none());

        let app_auth = Url::parse("https://app.example.com/auth/me").expect("url");
        assert_eq!(
            jar.cookie_header_for(&app_auth, now).as_deref(),
            Some("local=1; sid=abc123")
        );

        // After expiry, sid is gone.
        assert!(jar.cookie_header_for(&api_https, now + 3601).is_none());
    }

    #[test]
    fn parse_imf_fixdate_works() {
        let ts = parse_http_date_unix("Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(ts, Some(0));
        let ts2 = parse_http_date_unix("Wed, 21 Oct 2026 07:28:00 GMT");
        assert!(ts2.is_some_and(|v| v > 1_700_000_000));
    }

    #[test]
    fn cookie_jar_rejects_supercookie_ip_domain_and_controls() {
        let mut jar = CookieJar::new();
        let now = 1_700_000_000i64;
        let site = Url::parse("https://app.example.com/").expect("url");
        assert!(jar.store_set_cookie(&site, "a=1; Domain=com", now).is_none());
        assert!(jar.store_set_cookie(&site, "a=1; Domain=.com", now).is_none());
        assert!(jar.store_set_cookie(&site, "a\r\nb=1", now).is_none());
        assert!(jar.store_set_cookie(&site, "a=1\x002", now).is_none());
        let ip_site = Url::parse("http://127.0.0.1/").expect("url");
        assert!(jar.store_set_cookie(&ip_site, "a=1; Domain=127.0.0.1", now).is_none());
        assert!(jar.store_set_cookie(&ip_site, "hostonly=1", now).is_some());
        assert!(!jar.is_empty());
    }

    #[test]
    fn cookie_name_and_value_enforce_rfc6265_tokens_and_semicolon_ban() {
        assert!(is_valid_cookie_name_value("sid_1.0-alpha", "abc=123"));
        for bad_name in [
            "", "a b", "a\tb", "a;b", "a=b", "a(b", "a)b", "a<b", "a>b", "a@b", "a,b", "a:b", "a\\b", "a\"b", "a/b",
            "a[b", "a]b", "a?b", "a{b", "a}b",
        ] {
            assert!(
                !is_valid_cookie_name_value(bad_name, "ok"),
                "expected cookie name {bad_name:?} to be rejected"
            );
        }
        assert!(!is_valid_cookie_name_value("sid", "abc; injected=1"));
        assert!(!is_valid_cookie_name_value("sid", "abc\r\nX-Test: 1"));
    }
}
