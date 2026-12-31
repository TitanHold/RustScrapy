//! Item processing pipelines: whitespace trimming, validation, deduplication,
//! feed export (JSON, JSONL, CSV, XML, Markdown, optional SQLite), and webhook delivery.

use std::collections::HashSet;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use rustscrapy_core::{FeedFormat, Item, encode_items};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::context::CrawlContext;
use crate::downloader::HttpDownloader;
use crate::error::{EngineError, Result};

/// Boxed async future used in pipeline traits.
pub type PipeFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Stage in the sequential item post-processing pipeline.
pub trait ItemPipeline: Send + Sync + std::fmt::Debug {
    /// Execution priority (lower runs earlier).
    fn priority(&self) -> i32;

    /// Called once when the crawl starts.
    fn open<'a>(&'a self, _ctx: &'a CrawlContext) -> PipeFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    /// Processes a single item. Return `Ok(None)` to drop the item cleanly.
    fn process_item<'a>(&'a self, item: Item, _ctx: &'a CrawlContext) -> PipeFuture<'a, Result<Option<Item>>>;

    /// Called once when the crawl stops (flush buffers, finalize files/DB).
    fn close<'a>(&'a self, _ctx: &'a CrawlContext) -> PipeFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// Recursively trims leading/trailing whitespace from string fields.
#[derive(Debug, Default)]
pub struct TrimWhitespacePipeline;

impl ItemPipeline for TrimWhitespacePipeline {
    fn priority(&self) -> i32 {
        100
    }

    fn process_item<'a>(&'a self, mut item: Item, _ctx: &'a CrawlContext) -> PipeFuture<'a, Result<Option<Item>>> {
        Box::pin(async move {
            for val in item.fields.values_mut() {
                trim_value(val);
            }
            Ok(Some(item))
        })
    }
}

fn trim_value(val: &mut Value) {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.len() != s.len() {
                *s = trimmed.to_string();
            }
        }
        Value::Array(arr) => {
            for v in arr {
                trim_value(v);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                trim_value(v);
            }
        }
        _ => {}
    }
}

/// Drops items missing any configured non-empty required field.
#[derive(Debug)]
pub struct RequiredFieldsPipeline {
    fields: Vec<String>,
}

impl RequiredFieldsPipeline {
    /// Creates a required-fields validator pipeline.
    pub fn new(fields: Vec<String>) -> Self {
        Self { fields }
    }
}

impl ItemPipeline for RequiredFieldsPipeline {
    fn priority(&self) -> i32 {
        200
    }

    fn process_item<'a>(&'a self, item: Item, _ctx: &'a CrawlContext) -> PipeFuture<'a, Result<Option<Item>>> {
        Box::pin(async move {
            for f in &self.fields {
                if !item.has_non_empty(f) {
                    return Ok(None);
                }
            }
            Ok(Some(item))
        })
    }
}

/// Drops duplicate items keyed on specific fields (or the full canonical JSON object when empty).
#[derive(Debug)]
pub struct DropDuplicatesPipeline {
    key_fields: Vec<String>,
    seen: Mutex<HashSet<String>>,
}

impl DropDuplicatesPipeline {
    /// Creates a duplicate-item filter pipeline.
    pub fn new(key_fields: Vec<String>) -> Self {
        Self {
            key_fields,
            seen: Mutex::new(HashSet::new()),
        }
    }
}

impl ItemPipeline for DropDuplicatesPipeline {
    fn priority(&self) -> i32 {
        300
    }

    fn process_item<'a>(&'a self, item: Item, _ctx: &'a CrawlContext) -> PipeFuture<'a, Result<Option<Item>>> {
        Box::pin(async move {
            let mut h = Sha256::new();
            if self.key_fields.is_empty() {
                let s = serde_json::to_string(&item.to_json_value()).unwrap_or_default();
                h.update(s.as_bytes());
            } else {
                for f in &self.key_fields {
                    h.update(f.as_bytes());
                    h.update(b"=");
                    let s = item.get(f).map(Value::to_string).unwrap_or_default();
                    h.update(s.as_bytes());
                    h.update(b"\x1f");
                }
            }
            let digest = hex::encode(h.finalize());
            let inserted = self.seen.lock().await.insert(digest);
            Ok(if inserted { Some(item) } else { None })
        })
    }
}

/// Validates every item against a JSON Schema subset before feed export.
#[derive(Debug, Clone)]
pub struct JsonSchemaPipeline {
    schema: Value,
}

impl JsonSchemaPipeline {
    /// Creates a pipeline enforcing `schema`.
    pub fn new(schema: Value) -> Self {
        Self { schema }
    }

    /// Loads a JSON Schema from disk.
    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        let schema: Value = serde_json::from_str(&raw)
            .map_err(|err| EngineError::Core(rustscrapy_core::RustScrapyError::Serialization(err.to_string())))?;
        Ok(Self::new(schema))
    }
}

impl ItemPipeline for JsonSchemaPipeline {
    fn priority(&self) -> i32 {
        250
    }

    fn process_item<'a>(&'a self, item: Item, ctx: &'a CrawlContext) -> PipeFuture<'a, Result<Option<Item>>> {
        Box::pin(async move {
            let errs = rustscrapy_core::validate_json_schema(&self.schema, &item.to_json_value());
            if !errs.is_empty() {
                ctx.log_event(
                    "WARN",
                    format!("Item failed JSON Schema validation: {}", errs.join("; ")),
                )
                .await;
                return Ok(None);
            }
            Ok(Some(item))
        })
    }
}

/// Custom predicate validation pipeline.
pub struct ValidationPipeline {
    name: String,
    predicate: Arc<dyn Fn(&Item) -> bool + Send + Sync>,
}

impl std::fmt::Debug for ValidationPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidationPipeline").field("name", &self.name).finish()
    }
}

impl ValidationPipeline {
    /// Creates a custom item validator.
    pub fn new(name: impl Into<String>, predicate: impl Fn(&Item) -> bool + Send + Sync + 'static) -> Self {
        Self {
            name: name.into(),
            predicate: Arc::new(predicate),
        }
    }
}

impl ItemPipeline for ValidationPipeline {
    fn priority(&self) -> i32 {
        350
    }

    fn process_item<'a>(&'a self, item: Item, _ctx: &'a CrawlContext) -> PipeFuture<'a, Result<Option<Item>>> {
        Box::pin(async move { Ok(if (self.predicate)(&item) { Some(item) } else { None }) })
    }
}

/// Custom transformation pipeline.
pub struct TransformPipeline {
    name: String,
    func: Arc<dyn Fn(Item) -> Option<Item> + Send + Sync>,
}

impl std::fmt::Debug for TransformPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransformPipeline").field("name", &self.name).finish()
    }
}

impl TransformPipeline {
    /// Creates a custom item transformer.
    pub fn new(name: impl Into<String>, func: impl Fn(Item) -> Option<Item> + Send + Sync + 'static) -> Self {
        Self {
            name: name.into(),
            func: Arc::new(func),
        }
    }
}

impl ItemPipeline for TransformPipeline {
    fn priority(&self) -> i32 {
        400
    }

    fn process_item<'a>(&'a self, item: Item, _ctx: &'a CrawlContext) -> PipeFuture<'a, Result<Option<Item>>> {
        Box::pin(async move { Ok((self.func)(item)) })
    }
}

/// Buffers and writes scraped items to JSON, JSONL, CSV, XML, Markdown, or SQLite on close.
#[derive(Debug)]
pub struct FeedExportPipeline {
    path: PathBuf,
    format: FeedFormat,
    overwrite: bool,
    items: Mutex<Vec<Item>>,
}

impl FeedExportPipeline {
    /// Creates a feed exporter writing to `path` in `format`.
    pub fn new(path: PathBuf, format: FeedFormat, overwrite: bool) -> Self {
        Self {
            path,
            format,
            overwrite,
            items: Mutex::new(Vec::new()),
        }
    }
}

impl ItemPipeline for FeedExportPipeline {
    fn priority(&self) -> i32 {
        900
    }

    fn process_item<'a>(&'a self, item: Item, _ctx: &'a CrawlContext) -> PipeFuture<'a, Result<Option<Item>>> {
        Box::pin(async move {
            self.items.lock().await.push(item.clone());
            Ok(Some(item))
        })
    }

    fn close<'a>(&'a self, _ctx: &'a CrawlContext) -> PipeFuture<'a, Result<()>> {
        Box::pin(async move {
            let items = self.items.lock().await.clone();
            if let Some(parent) = self.path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            if self.format == FeedFormat::Sqlite {
                #[cfg(feature = "sqlite")]
                {
                    SqliteFeedExporter::write_items(&self.path, &items, self.overwrite)?;
                    return Ok(());
                }
                #[cfg(not(feature = "sqlite"))]
                {
                    return Err(EngineError::Database(
                        "rustscrapy-engine compiled without 'sqlite' feature".to_string(),
                    ));
                }
            }
            let final_items = if !self.overwrite && self.path.exists() {
                match self.format {
                    FeedFormat::Json | FeedFormat::JsonLines | FeedFormat::Csv => {
                        let existing = std::fs::read(&self.path)?;
                        let mut merged = rustscrapy_core::decode_items(&existing, self.format).unwrap_or_default();
                        merged.extend(items);
                        merged
                    }
                    _ => items,
                }
            } else {
                items
            };
            let bytes = encode_items(&final_items, self.format)?;
            let tmp = self.path.with_extension("tmp");
            std::fs::write(&tmp, &bytes)?;
            if self.path.exists() {
                let _ = std::fs::remove_file(&self.path);
            }
            std::fs::rename(&tmp, &self.path)?;
            Ok(())
        })
    }
}

/// Optional bundled SQLite feed exporter (GoScrapy database pipeline parity).
#[cfg(feature = "sqlite")]
#[derive(Debug)]
pub struct SqliteFeedExporter;

#[cfg(feature = "sqlite")]
impl SqliteFeedExporter {
    /// Writes `items` into a SQLite database table `items` (atomic transaction).
    pub fn write_items(path: &std::path::Path, items: &[Item], overwrite: bool) -> Result<()> {
        if overwrite && path.exists() {
            std::fs::remove_file(path)?;
        }
        let mut conn = rusqlite::Connection::open(path).map_err(|err| EngineError::Database(err.to_string()))?;
        conn.execute(
            "CREATE TABLE IF NOT EXISTS items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scraped_at_unix INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            )",
            [],
        )
        .map_err(|err| EngineError::Database(err.to_string()))?;

        let tx = conn
            .transaction()
            .map_err(|err| EngineError::Database(err.to_string()))?;
        let now = jiff::Timestamp::now().as_second();
        {
            let mut stmt = tx
                .prepare("INSERT INTO items (scraped_at_unix, payload_json) VALUES (?1, ?2)")
                .map_err(|err| EngineError::Database(err.to_string()))?;
            for item in items {
                let json = serde_json::to_string(&item.to_json_value())
                    .map_err(|err| rustscrapy_core::RustScrapyError::Serialization(err.to_string()))?;
                stmt.execute(rusqlite::params![now, json])
                    .map_err(|err| EngineError::Database(err.to_string()))?;
            }
        }
        tx.commit().map_err(|err| EngineError::Database(err.to_string()))?;
        Ok(())
    }

    /// Reads all JSON items stored in a RustScrapy SQLite export database.
    pub fn read_items(path: &std::path::Path) -> Result<Vec<Item>> {
        let conn = rusqlite::Connection::open(path).map_err(|err| EngineError::Database(err.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT payload_json FROM items ORDER BY id ASC")
            .map_err(|err| EngineError::Database(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|err| EngineError::Database(err.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(|err| EngineError::Database(err.to_string()))?;
            let val: Value = serde_json::from_str(&json)
                .map_err(|err| rustscrapy_core::RustScrapyError::Serialization(err.to_string()))?;
            out.push(Item::from_json_value(val)?);
        }
        Ok(out)
    }
}

/// Batched HTTP JSON webhook exporter respecting SSRF policy via [`HttpDownloader`].
#[derive(Debug)]
pub struct WebhookPipeline {
    url: String,
    batch_size: usize,
    downloader: Arc<HttpDownloader>,
    buffer: Mutex<Vec<Item>>,
}

impl WebhookPipeline {
    /// Creates a webhook pipeline posting JSON batches to `url`.
    pub fn new(url: String, batch_size: usize, downloader: Arc<HttpDownloader>) -> Self {
        Self {
            url,
            batch_size: batch_size.max(1),
            downloader,
            buffer: Mutex::new(Vec::new()),
        }
    }

    async fn flush_batch(&self, batch: Vec<Item>) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let payload = Value::Array(batch.iter().map(Item::to_json_value).collect());
        let req = rustscrapy_core::Request::post_json(&self.url, &payload)?;
        let resp = self.downloader.fetch(&req).await?;
        if !resp.is_success() {
            return Err(EngineError::Http {
                url: self.url.clone(),
                reason: format!("webhook rejected batch with HTTP {}", resp.status),
            });
        }
        Ok(())
    }
}

impl ItemPipeline for WebhookPipeline {
    fn priority(&self) -> i32 {
        950
    }

    fn process_item<'a>(&'a self, item: Item, _ctx: &'a CrawlContext) -> PipeFuture<'a, Result<Option<Item>>> {
        Box::pin(async move {
            let batch_to_send = {
                let mut buf = self.buffer.lock().await;
                buf.push(item.clone());
                if buf.len() >= self.batch_size {
                    Some(std::mem::take(&mut *buf))
                } else {
                    None
                }
            };
            if let Some(batch) = batch_to_send {
                self.flush_batch(batch).await?;
            }
            Ok(Some(item))
        })
    }

    fn close<'a>(&'a self, _ctx: &'a CrawlContext) -> PipeFuture<'a, Result<()>> {
        Box::pin(async move {
            let remaining = std::mem::take(&mut *self.buffer.lock().await);
            self.flush_batch(remaining).await
        })
    }
}
