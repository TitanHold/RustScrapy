//! Error types for `rustscrapy-engine`.

use thiserror::Error;

/// Crate-wide result alias.
pub type Result<T> = std::result::Result<T, EngineError>;

/// Errors produced by the crawling engine, downloader, middlewares, or pipelines.
#[derive(Debug, Error)]
pub enum EngineError {
    /// Error from `rustscrapy-core`.
    #[error(transparent)]
    Core(#[from] rustscrapy_core::RustScrapyError),

    /// HTTP client or transport failure.
    #[error("HTTP error for '{url}': {reason}")]
    Http { url: String, reason: String },

    /// Redirect exceeded configured limit or lacked a valid `Location` header.
    #[error("redirect error for '{url}': {reason}")]
    Redirect { url: String, reason: String },

    /// Challenge detected under `ChallengePolicy::Abort`.
    #[error("crawl aborted due to challenge on '{url}': {reason}")]
    ChallengeAborted { url: String, reason: String },

    /// CDP browser rendering failure.
    #[error("browser renderer error: {0}")]
    Browser(String),

    /// Database / SQLite pipeline failure.
    #[error("database error: {0}")]
    Database(String),

    /// Spider failed during start or parsing.
    #[error("spider error on '{url}': {reason}")]
    Spider { url: String, reason: String },

    /// Persistence or I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
