//! Scraped `Item`, Scrapy-compatible `ItemLoader` with processors, and `FromResponse` traits.

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Result, RustScrapyError};
use crate::http::Response;
use crate::selector::Selector;

/// Dynamic ordered item dictionary emitted by spiders and processed by pipelines.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Item {
    pub fields: IndexMap<String, Value>,
}

impl Item {
    /// Creates an empty item.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces a field value.
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<Value>) -> &mut Self {
        self.fields.insert(key.into(), value.into());
        self
    }

    /// Builder-style field setter.
    pub fn with(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.fields.insert(key.into(), value.into());
        self
    }

    /// Gets a field reference by name.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.fields.get(key)
    }

    /// Gets a field value as a string slice if it is a JSON string.
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.fields.get(key)?.as_str()
    }

    /// Removes a field.
    pub fn remove(&mut self, key: &str) -> Option<Value> {
        self.fields.shift_remove(key)
    }

    /// Returns `true` if `key` exists and is non-null / non-empty string.
    pub fn has_non_empty(&self, key: &str) -> bool {
        match self.fields.get(key) {
            None | Some(Value::Null) => false,
            Some(Value::String(s)) => !s.trim().is_empty(),
            Some(Value::Array(a)) => !a.is_empty(),
            Some(_) => true,
        }
    }

    /// Converts any `Serialize` Rust struct (e.g. a `#[derive(FromResponse)]` record) into an `Item`.
    pub fn from_serializable<T: Serialize>(value: &T) -> Result<Self> {
        let json = serde_json::to_value(value).map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
        match json {
            Value::Object(map) => Ok(Self {
                fields: map.into_iter().collect(),
            }),
            other => Err(RustScrapyError::Serialization(format!(
                "expected JSON object for Item, got {other}"
            ))),
        }
    }

    /// Converts this `Item` into a `serde_json::Value::Object`.
    pub fn to_json_value(&self) -> Value {
        let map: serde_json::Map<String, Value> = self.fields.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        Value::Object(map)
    }

    /// Converts this `Item` back from a JSON object.
    pub fn from_json_value(value: Value) -> Result<Self> {
        match value {
            Value::Object(map) => Ok(Self {
                fields: map.into_iter().collect(),
            }),
            other => Err(RustScrapyError::Serialization(format!(
                "expected JSON object for Item, got {other}"
            ))),
        }
    }
}

/// Composable field processors modeled on Scrapy's `itemloaders.processors`.
#[derive(Debug, Clone)]
pub enum Processor {
    Identity,
    Strip,
    CleanWhitespace,
    Lowercase,
    Uppercase,
    TakeFirst,
    Join(String),
    Unique,
    DefaultIfEmpty(String),
    RegexReplace { pattern: String, replacement: String },
    ParseInt,
    ParseFloat,
}

impl Processor {
    /// Applies this processor to a list of string values, returning the transformed values.
    pub fn apply(&self, values: Vec<String>) -> Vec<String> {
        match self {
            Self::Identity => values,
            Self::Strip => values.into_iter().map(|s| s.trim().to_string()).collect(),
            Self::CleanWhitespace => values
                .into_iter()
                .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
                .collect(),
            Self::Lowercase => values.into_iter().map(|s| s.to_lowercase()).collect(),
            Self::Uppercase => values.into_iter().map(|s| s.to_uppercase()).collect(),
            Self::TakeFirst => values.into_iter().find(|s| !s.trim().is_empty()).into_iter().collect(),
            Self::Join(sep) => {
                if values.is_empty() {
                    Vec::new()
                } else {
                    vec![values.join(sep)]
                }
            }
            Self::Unique => {
                let mut seen = Vec::new();
                for v in values {
                    if !seen.contains(&v) {
                        seen.push(v);
                    }
                }
                seen
            }
            Self::DefaultIfEmpty(def) => {
                if values.is_empty() || values.iter().all(|s| s.trim().is_empty()) {
                    vec![def.clone()]
                } else {
                    values
                }
            }
            Self::RegexReplace { pattern, replacement } => {
                let Ok(re) = crate::sanitize::compile_bounded_regex(pattern) else {
                    return values;
                };
                values
                    .into_iter()
                    .map(|s| re.replace_all(&s, replacement.as_str()).into_owned())
                    .collect()
            }
            Self::ParseInt => values
                .into_iter()
                .filter_map(|s| {
                    let digits: String = s.chars().filter(|c| c.is_ascii_digit() || *c == '-').collect();
                    digits.parse::<i64>().ok().map(|n| n.to_string())
                })
                .collect(),
            Self::ParseFloat => values
                .into_iter()
                .filter_map(|s| {
                    let cleaned: String = s
                        .chars()
                        .filter(|c| c.is_ascii_digit() || matches!(c, '.' | '-'))
                        .collect();
                    cleaned.parse::<f64>().ok().map(|n| n.to_string())
                })
                .collect(),
        }
    }
}

/// Scrapy-compatible `ItemLoader` accumulating values from CSS, XPath, JSONPath, or literals
/// and applying input/output processors when finalizing into an [`Item`].
#[derive(Debug, Clone)]
pub struct ItemLoader {
    selector: Selector,
    values: IndexMap<String, Vec<String>>,
    input_processors: IndexMap<String, Vec<Processor>>,
    output_processors: IndexMap<String, Vec<Processor>>,
    default_input: Vec<Processor>,
    default_output: Vec<Processor>,
}

impl ItemLoader {
    /// Creates an `ItemLoader` bound to a [`Response`].
    pub fn from_response(resp: &Response) -> Self {
        Self::from_selector(resp.selector())
    }

    /// Creates an `ItemLoader` bound to a [`Selector`] (useful for nested loaders).
    pub fn from_selector(selector: Selector) -> Self {
        Self {
            selector,
            values: IndexMap::new(),
            input_processors: IndexMap::new(),
            output_processors: IndexMap::new(),
            default_input: vec![Processor::CleanWhitespace],
            default_output: Vec::new(),
        }
    }

    /// Overrides the default input processor pipeline.
    pub fn with_default_input(mut self, processors: Vec<Processor>) -> Self {
        self.default_input = processors;
        self
    }

    /// Overrides the default output processor pipeline.
    pub fn with_default_output(mut self, processors: Vec<Processor>) -> Self {
        self.default_output = processors;
        self
    }

    /// Registers field-specific input processors.
    pub fn set_input_processor(&mut self, field: impl Into<String>, processors: Vec<Processor>) {
        self.input_processors.insert(field.into(), processors);
    }

    /// Registers field-specific output processors.
    pub fn set_output_processor(&mut self, field: impl Into<String>, processors: Vec<Processor>) {
        self.output_processors.insert(field.into(), processors);
    }

    /// Adds literal string values to `field`.
    pub fn add_value(&mut self, field: impl Into<String>, vals: Vec<String>) {
        let key = field.into();
        let procs = self
            .input_processors
            .get(&key)
            .cloned()
            .unwrap_or_else(|| self.default_input.clone());
        let mut cur = vals;
        for p in &procs {
            cur = p.apply(cur);
        }
        self.values.entry(key).or_default().extend(cur);
    }

    /// Extracts CSS selector values into `field`.
    pub fn add_css(&mut self, field: impl Into<String>, expr: &str) -> Result<()> {
        let vals = self.selector.css(expr)?.getall();
        self.add_value(field, vals);
        Ok(())
    }

    /// Extracts XPath values into `field`.
    pub fn add_xpath(&mut self, field: impl Into<String>, expr: &str) -> Result<()> {
        let vals = self.selector.xpath(expr)?.getall();
        self.add_value(field, vals);
        Ok(())
    }

    /// Extracts JSONPath values into `field`.
    pub fn add_jsonpath(&mut self, field: impl Into<String>, expr: &str) -> Result<()> {
        let vals = self.selector.jsonpath(expr)?.getall();
        self.add_value(field, vals);
        Ok(())
    }

    /// Finalizes all accumulated fields through output processors into an [`Item`].
    pub fn load_item(self) -> Item {
        let mut item = Item::new();
        for (k, mut vals) in self.values {
            let procs = self
                .output_processors
                .get(&k)
                .cloned()
                .unwrap_or_else(|| self.default_output.clone());
            for p in &procs {
                vals = p.apply(vals);
            }
            if vals.len() == 1 {
                item.set(k, Value::String(vals.remove(0)));
            } else if !vals.is_empty() {
                item.set(k, Value::Array(vals.into_iter().map(Value::String).collect()));
            }
        }
        item
    }
}

/// Trait implemented manually or via `#[derive(FromResponse)]` (GoScrapy's `gosm` in pure Rust).
pub trait FromResponse: Sized {
    /// Extracts an instance of `Self` from a [`Response`].
    fn from_response(resp: &Response) -> Result<Self>;
}

/// Trait implemented manually or via `#[derive(FromResponse)]` for extracting from any [`Selector`] fragment.
pub trait FromElement: Sized {
    /// Extracts an instance of `Self` from a [`Selector`] (base URL optional for `urljoin`).
    fn from_selector(sel: &Selector, base_url: Option<&url::Url>) -> Result<Self>;
}

/// Helper functions invoked by `#[derive(FromResponse)]` generated code.
pub mod extract_helpers {
    use super::*;

    /// Runs CSS, XPath, JSONPath, or Regex selection and returns all raw/text matches.
    #[allow(clippy::too_many_arguments)]
    pub fn query_values(
        sel: &Selector,
        css: Option<&str>,
        xpath: Option<&str>,
        json: Option<&str>,
        regex: Option<&str>,
        attr: Option<&str>,
        html: bool,
        trim: bool,
        lowercase: bool,
        uppercase: bool,
        urljoin_base: Option<&url::Url>,
    ) -> Result<Vec<String>> {
        let mut out: Vec<String> = if let Some(expr) = css {
            let list = sel.css(expr)?;
            if let Some(a) = attr {
                list.nodes().iter().filter_map(|n| n.attr(a)).collect()
            } else if html {
                list.getall_raw()
            } else {
                list.getall()
            }
        } else if let Some(expr) = xpath {
            let list = sel.xpath(expr)?;
            if let Some(a) = attr {
                list.nodes().iter().filter_map(|n| n.attr(a)).collect()
            } else if html {
                list.getall_raw()
            } else {
                list.getall()
            }
        } else if let Some(expr) = json {
            let list = sel.jsonpath(expr)?;
            if html { list.getall_raw() } else { list.getall() }
        } else if let Some(pat) = regex {
            sel.re(pat)?
        } else {
            vec![sel.raw_text()]
        };

        if let Some(pat) = regex
            && (css.is_some() || xpath.is_some() || json.is_some())
        {
            let re = crate::sanitize::compile_bounded_regex(pat).map_err(|err| RustScrapyError::InvalidSelector {
                kind: "regex",
                expr: pat.to_string(),
                reason: err.to_string(),
            })?;
            let mut narrowed = Vec::new();
            for s in out {
                if re.captures_len() > 1 {
                    for cap in re.captures_iter(&s) {
                        if let Some(m) = cap.get(1) {
                            narrowed.push(m.as_str().to_string());
                        }
                    }
                } else {
                    for m in re.find_iter(&s) {
                        narrowed.push(m.as_str().to_string());
                    }
                }
            }
            out = narrowed;
        }

        out = out
            .into_iter()
            .map(|mut s| {
                if trim {
                    s = s.trim().to_string();
                }
                if lowercase {
                    s = s.to_lowercase();
                }
                if uppercase {
                    s = s.to_uppercase();
                }
                if let Some(base) = urljoin_base
                    && let Some(resolved) = crate::url_util::resolve_url(base, &s)
                {
                    s = resolved.to_string();
                }
                s
            })
            .collect();
        Ok(out)
    }

    /// Parses a single extracted string into `T`.
    pub fn parse_one<T: std::str::FromStr>(field: &str, raw: Option<String>, default: Option<&str>) -> Result<T>
    where
        T::Err: std::fmt::Display,
    {
        let text = match raw.filter(|s| !s.is_empty()).or_else(|| default.map(str::to_string)) {
            Some(v) => v,
            None => {
                return Err(RustScrapyError::Extraction {
                    field: field.to_string(),
                    reason: "selector returned no value".to_string(),
                });
            }
        };
        text.parse::<T>().map_err(|err| RustScrapyError::Extraction {
            field: field.to_string(),
            reason: format!("cannot parse '{text}': {err}"),
        })
    }

    /// Parses an optional extracted string into `Option<T>`.
    pub fn parse_opt<T: std::str::FromStr>(raw: Option<String>, default: Option<&str>) -> Option<T> {
        let text = raw.filter(|s| !s.is_empty()).or_else(|| default.map(str::to_string))?;
        text.parse::<T>().ok()
    }

    /// Parses all extracted strings into `Vec<T>`, skipping unparseable items for numeric types.
    pub fn parse_vec<T: std::str::FromStr>(field: &str, raw: Vec<String>) -> Result<Vec<T>>
    where
        T::Err: std::fmt::Display,
    {
        let mut out = Vec::with_capacity(raw.len());
        for s in raw {
            if s.is_empty() {
                continue;
            }
            let parsed = s.parse::<T>().map_err(|err| RustScrapyError::Extraction {
                field: field.to_string(),
                reason: format!("cannot parse '{s}': {err}"),
            })?;
            out.push(parsed);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(
        miri,
        ignore = "upstream servo_arc-0.5.0 / tendril-0.5.1 Tree Borrows / int-to-ptr limitation inside scraper/html5ever"
    )]
    fn item_loader_applies_processors() {
        let resp = Response::from_html(
            "https://example.com/",
            r#"<h1>  Hello   World </h1><span class="p">$19.99</span><span class="tag">Rust</span><span class="tag">Rust</span><span class="tag">Web</span>"#,
        )
        .expect("resp");
        let mut loader = ItemLoader::from_response(&resp);
        loader.set_output_processor("title", vec![Processor::TakeFirst]);
        loader.set_output_processor("price", vec![Processor::TakeFirst, Processor::ParseFloat]);
        loader.set_output_processor("tags", vec![Processor::Unique, Processor::Join(",".to_string())]);
        loader.add_css("title", "h1::text").expect("css");
        loader.add_css("price", ".p::text").expect("css");
        loader.add_css("tags", ".tag::text").expect("css");

        let item = loader.load_item();
        assert_eq!(item.get_str("title"), Some("Hello World"));
        assert_eq!(item.get_str("price"), Some("19.99"));
        assert_eq!(item.get_str("tags"), Some("Rust,Web"));
    }
}
