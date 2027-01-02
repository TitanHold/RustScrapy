//! Pure-Rust feed export codecs: JSON, JSON Lines, CSV, XML, Markdown (plus SQLite format tag).

use std::collections::BTreeSet;
use std::path::Path;

use quick_xml::Writer;
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Result, RustScrapyError};
use crate::item::Item;

/// Supported feed export formats (matching Scrapy + GoScrapy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FeedFormat {
    Json,
    JsonLines,
    Csv,
    Xml,
    Markdown,
    Sqlite,
}

impl FeedFormat {
    /// Infers feed format from a file extension.
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "json" => Some(Self::Json),
            "jsonl" | "ndjson" | "jl" => Some(Self::JsonLines),
            "csv" => Some(Self::Csv),
            "xml" => Some(Self::Xml),
            "md" | "markdown" => Some(Self::Markdown),
            "sqlite" | "db" | "sqlite3" => Some(Self::Sqlite),
            _ => None,
        }
    }

    /// Parses format name from CLI flag.
    pub fn parse_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "json" => Some(Self::Json),
            "jsonl" | "ndjson" | "jl" | "jsonlines" => Some(Self::JsonLines),
            "csv" => Some(Self::Csv),
            "xml" => Some(Self::Xml),
            "md" | "markdown" => Some(Self::Markdown),
            "sqlite" | "db" | "sqlite3" => Some(Self::Sqlite),
            _ => None,
        }
    }
}

/// Encodes scraped items into UTF-8 bytes in any pure-Rust feed format.
/// (`FeedFormat::Sqlite` requires `rustscrapy-engine` with the `sqlite` feature.)
pub fn encode_items(items: &[Item], format: FeedFormat) -> Result<Vec<u8>> {
    match format {
        FeedFormat::Json => {
            let vals: Vec<Value> = items.iter().map(Item::to_json_value).collect();
            serde_json::to_vec_pretty(&vals).map_err(|err| RustScrapyError::Serialization(err.to_string()))
        }
        FeedFormat::JsonLines => {
            let mut out = Vec::new();
            for item in items {
                let line = serde_json::to_vec(&item.to_json_value())
                    .map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
                out.extend_from_slice(&line);
                out.push(b'\n');
            }
            Ok(out)
        }
        FeedFormat::Csv => encode_csv(items),
        FeedFormat::Xml => encode_xml(items),
        FeedFormat::Markdown => Ok(encode_markdown(items).into_bytes()),
        FeedFormat::Sqlite => Err(RustScrapyError::Codec(
            "SQLite binary encoding requires rustscrapy-engine SqliteFeedExporter".to_string(),
        )),
    }
}

/// Decodes items from JSON, JSON Lines, or CSV bytes.
pub fn decode_items(bytes: &[u8], format: FeedFormat) -> Result<Vec<Item>> {
    match format {
        FeedFormat::Json => {
            let vals: Vec<Value> =
                serde_json::from_slice(bytes).map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
            vals.into_iter().map(Item::from_json_value).collect()
        }
        FeedFormat::JsonLines => {
            let text = std::str::from_utf8(bytes).map_err(|err| RustScrapyError::Codec(err.to_string()))?;
            let mut out = Vec::new();
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let val: Value =
                    serde_json::from_str(trimmed).map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
                out.push(Item::from_json_value(val)?);
            }
            Ok(out)
        }
        FeedFormat::Csv => decode_csv(bytes),
        other => Err(RustScrapyError::Codec(format!(
            "decoding format {other:?} is not supported"
        ))),
    }
}

fn collect_headers(items: &[Item]) -> Vec<String> {
    let mut order = Vec::new();
    let mut seen = BTreeSet::new();
    for item in items {
        for key in item.fields.keys() {
            if seen.insert(key.clone()) {
                order.push(key.clone());
            }
        }
    }
    order
}

fn encode_csv(items: &[Item]) -> Result<Vec<u8>> {
    let headers = collect_headers(items);
    let mut wtr = csv::Writer::from_writer(Vec::new());
    if !headers.is_empty() {
        wtr.write_record(&headers)
            .map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
        for item in items {
            let row: Vec<String> = headers
                .iter()
                .map(|h| match item.get(h) {
                    None | Some(Value::Null) => String::new(),
                    Some(Value::String(s)) => s.clone(),
                    Some(other) => other.to_string(),
                })
                .collect();
            wtr.write_record(&row)
                .map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
        }
    }
    wtr.into_inner()
        .map_err(|err| RustScrapyError::Serialization(err.to_string()))
}

fn decode_csv(bytes: &[u8]) -> Result<Vec<Item>> {
    let mut rdr = csv::Reader::from_reader(bytes);
    let headers = rdr
        .headers()
        .map_err(|err| RustScrapyError::Serialization(err.to_string()))?
        .clone();
    let mut items = Vec::new();
    for rec in rdr.records() {
        let record = rec.map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
        let mut item = Item::new();
        for (h, val) in headers.iter().zip(record.iter()) {
            item.set(h, Value::String(val.to_string()));
        }
        items.push(item);
    }
    Ok(items)
}

fn encode_xml(items: &[Item]) -> Result<Vec<u8>> {
    let mut writer = Writer::new_with_indent(Vec::new(), ' ', 2);
    writer
        .write_event(Event::Decl(BytesDecl::new("1.0", Some("UTF-8"), None)))
        .map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
    writer
        .write_event(Event::Start(BytesStart::new("items")))
        .map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
    for item in items {
        writer
            .write_event(Event::Start(BytesStart::new("item")))
            .map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
        for (k, v) in &item.fields {
            let tag = sanitize_xml_tag(k);
            writer
                .write_event(Event::Start(BytesStart::new(tag.as_str())))
                .map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
            let text = strip_xml_illegal_controls(match v {
                Value::Null => "",
                Value::String(s) => s.as_str(),
                other => {
                    let owned = other.to_string();
                    writer
                        .write_event(Event::Text(BytesText::new(&strip_xml_illegal_controls(&owned))))
                        .map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
                    writer
                        .write_event(Event::End(BytesEnd::new(tag.as_str())))
                        .map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
                    continue;
                }
            });
            writer
                .write_event(Event::Text(BytesText::new(&text)))
                .map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
            writer
                .write_event(Event::End(BytesEnd::new(tag.as_str())))
                .map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
        }
        writer
            .write_event(Event::End(BytesEnd::new("item")))
            .map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
    }
    writer
        .write_event(Event::End(BytesEnd::new("items")))
        .map_err(|err| RustScrapyError::Serialization(err.to_string()))?;
    Ok(writer.into_inner())
}

fn strip_xml_illegal_controls(raw: &str) -> String {
    raw.chars()
        .filter(|&ch| {
            matches!(ch, '\u{09}' | '\u{0A}' | '\u{0D}')
                || ('\u{20}'..='\u{D7FF}').contains(&ch)
                || ('\u{E000}'..='\u{FFFD}').contains(&ch)
                || ('\u{10000}'..='\u{10FFFF}').contains(&ch)
        })
        .collect()
}

fn sanitize_xml_tag(raw: &str) -> String {
    let mut out = String::new();
    for (i, ch) in raw.chars().enumerate() {
        let valid = if i == 0 {
            ch.is_ascii_alphabetic() || ch == '_'
        } else {
            ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.')
        };
        out.push(if valid { ch } else { '_' });
    }
    if out.is_empty() { "field".to_string() } else { out }
}

fn encode_markdown(items: &[Item]) -> String {
    let headers = collect_headers(items);
    if headers.is_empty() {
        return String::new();
    }
    let escape = |s: &str| s.replace('|', "\\|").replace('\n', " ").replace('\r', "");
    let mut out = String::new();
    out.push('|');
    for h in &headers {
        out.push(' ');
        out.push_str(&escape(h));
        out.push_str(" |");
    }
    out.push('\n');
    out.push('|');
    for _ in &headers {
        out.push_str(" --- |");
    }
    out.push('\n');
    for item in items {
        out.push('|');
        for h in &headers {
            let val = match item.get(h) {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(s)) => s.clone(),
                Some(other) => other.to_string(),
            };
            out.push(' ');
            out.push_str(&escape(&val));
            out.push_str(" |");
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrips_json_jsonl_csv_xml_md() {
        let items = vec![
            Item::new().with("title", "Rust Book").with("price", "19.99"),
            Item::new().with("title", "Async | Tokio").with("price", "29.00"),
        ];
        let json = encode_items(&items, FeedFormat::Json).expect("json");
        assert_eq!(decode_items(&json, FeedFormat::Json).expect("dec"), items);

        let jl = encode_items(&items, FeedFormat::JsonLines).expect("jl");
        assert_eq!(decode_items(&jl, FeedFormat::JsonLines).expect("dec"), items);

        let csv_bytes = encode_items(&items, FeedFormat::Csv).expect("csv");
        assert_eq!(decode_items(&csv_bytes, FeedFormat::Csv).expect("dec"), items);

        let xml = String::from_utf8(encode_items(&items, FeedFormat::Xml).expect("xml")).expect("utf8");
        assert!(xml.contains("<title>Rust Book</title>"));

        let md = String::from_utf8(encode_items(&items, FeedFormat::Markdown).expect("md")).expect("utf8");
        assert!(md.contains("Async \\| Tokio"));
    }

    #[test]
    fn encode_xml_strips_illegal_xml10_controls() {
        let items = vec![Item::new().with("title", "Good\x00\x07\x0b\x0c\x1f\t\nTitle")];
        let xml = String::from_utf8(encode_items(&items, FeedFormat::Xml).expect("xml")).expect("utf8");
        assert!(xml.contains("<title>Good\t\nTitle</title>"));
        assert!(!xml.contains('\x00'));
        assert!(!xml.contains('\x07'));
        assert!(!xml.contains('\x0b'));
    }
}
