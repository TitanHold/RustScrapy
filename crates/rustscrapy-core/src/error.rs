//! Error types for `rustscrapy-core`.

use thiserror::Error;

/// Crate-wide result alias.
pub type Result<T> = std::result::Result<T, RustScrapyError>;

/// Errors returned by `rustscrapy-core` parsing, validation, and extraction APIs.
#[derive(Debug, Error)]
pub enum RustScrapyError {
    /// Invalid URL syntax or unsupported URL scheme.
    #[error("invalid URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },

    /// Request rejected by the configured SSRF / security policy.
    #[error("security policy blocked '{target}': {reason}")]
    SecurityBlocked { target: String, reason: String },

    /// Payload exceeded a configured safety or resource cap.
    #[error("limit exceeded for {resource}: {actual} > {max}")]
    LimitExceeded {
        resource: &'static str,
        actual: usize,
        max: usize,
    },

    /// Invalid selector syntax (CSS, XPath, JSONPath, or regex).
    #[error("invalid {kind} selector '{expr}': {reason}")]
    InvalidSelector {
        kind: &'static str,
        expr: String,
        reason: String,
    },

    /// Failed to extract or parse a required field into a target type.
    #[error("extraction failed for field '{field}': {reason}")]
    Extraction { field: String, reason: String },

    /// Invalid configuration setting or override.
    #[error("invalid setting '{key}': {reason}")]
    InvalidSetting { key: String, reason: String },

    /// Serialization or deserialization error.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Decompression or encoding error.
    #[error("codec error: {0}")]
    Codec(String),

    /// I/O error (used only by explicit file load/save helpers).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
