//! Priority-ordered request scheduler with deduplication and atomic `JOBDIR` checkpointing.

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::path::Path;

use rustscrapy_core::{BloomFilter, DupeFilter, DupeFilterBackend, HashSetFilter, Request, Settings};
use serde::{Deserialize, Serialize};

use crate::error::{EngineError, Result};

/// A prioritized request entry stored inside a scheduler queue or checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduledEntry {
    pub priority: i32,
    pub sequence: u64,
    pub request: Request,
}

impl PartialEq for ScheduledEntry {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority && self.sequence == other.sequence
    }
}

impl Eq for ScheduledEntry {}

impl Ord for ScheduledEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        // Higher priority pops first; ties break FIFO (lower sequence pops first).
        self.priority
            .cmp(&other.priority)
            .then_with(|| other.sequence.cmp(&self.sequence))
    }
}

impl PartialOrd for ScheduledEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Serializable frontier checkpoint stored inside `JOBDIR` for pause/resume.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobCheckpoint {
    pub backend: DupeFilterBackend,
    pub next_sequence: u64,
    pub pending: Vec<ScheduledEntry>,
    pub filter_state: serde_json::Value,
    pub items_scraped: u64,
    pub responses_received: u64,
}

/// In-memory priority scheduler with optional `JOBDIR` pause/resume persistence.
#[derive(Debug)]
pub struct Scheduler {
    queue: BinaryHeap<ScheduledEntry>,
    dupefilter: Box<dyn DupeFilter>,
    backend: DupeFilterBackend,
    keep_fragments: bool,
    next_sequence: u64,
    dropped_dupes: u64,
}

impl Scheduler {
    /// Creates a new scheduler configured from `settings`.
    pub fn from_settings(settings: &Settings) -> Self {
        let dupefilter: Box<dyn DupeFilter> = match settings.dupefilter_backend {
            DupeFilterBackend::HashSet => Box::new(HashSetFilter::new()),
            DupeFilterBackend::Bloom => {
                Box::new(BloomFilter::new(settings.bloom_expected_items, settings.bloom_fp_rate))
            }
        };
        Self {
            queue: BinaryHeap::new(),
            dupefilter,
            backend: settings.dupefilter_backend,
            keep_fragments: settings.keep_fragments,
            next_sequence: 0,
            dropped_dupes: 0,
        }
    }

    /// Enqueues `request` unless filtered as a duplicate. Returns `true` if queued.
    pub fn enqueue(&mut self, request: Request) -> bool {
        if !request.dont_filter {
            let fp = request.fingerprint(self.keep_fragments);
            if self.dupefilter.check_and_insert(&fp) {
                self.dropped_dupes = self.dropped_dupes.saturating_add(1);
                return false;
            }
        }
        let seq = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        let priority = request.priority;
        self.queue.push(ScheduledEntry {
            priority,
            sequence: seq,
            request,
        });
        true
    }

    /// Pops the highest-priority pending request (FIFO tie-break).
    pub fn next_request(&mut self) -> Option<Request> {
        self.queue.pop().map(|e| e.request)
    }

    /// Number of queued requests waiting to execute.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Returns `true` if no requests are queued.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Total requests dropped due to duplicate fingerprints.
    pub fn dropped_dupes(&self) -> u64 {
        self.dropped_dupes
    }

    /// Saves scheduler frontier and dupefilter state atomically to `<jobdir>/checkpoint.json`.
    pub fn save_checkpoint(&self, jobdir: &Path, items_scraped: u64, responses_received: u64) -> Result<()> {
        std::fs::create_dir_all(jobdir)?;
        let pending: Vec<ScheduledEntry> = self.queue.iter().cloned().collect();
        let cp = JobCheckpoint {
            backend: self.backend,
            next_sequence: self.next_sequence,
            pending,
            filter_state: self.dupefilter.snapshot_json(),
            items_scraped,
            responses_received,
        };
        let bytes = serde_json::to_vec_pretty(&cp)
            .map_err(|err| rustscrapy_core::RustScrapyError::Serialization(err.to_string()))?;
        let target = jobdir.join("checkpoint.json");
        let tmp = jobdir.join("checkpoint.json.tmp");
        std::fs::write(&tmp, &bytes)?;
        if target.exists() {
            let _ = std::fs::remove_file(&target);
        }
        std::fs::rename(&tmp, &target)?;
        Ok(())
    }

    /// Restores scheduler frontier and dupefilter state from `<jobdir>/checkpoint.json` if present.
    pub fn load_checkpoint(&mut self, jobdir: &Path) -> Result<Option<(u64, u64)>> {
        let target = jobdir.join("checkpoint.json");
        if !target.exists() {
            return Ok(None);
        }
        let raw = std::fs::read(&target)?;
        let cp: JobCheckpoint = serde_json::from_slice(&raw)
            .map_err(|err| EngineError::Core(rustscrapy_core::RustScrapyError::Serialization(err.to_string())))?;
        let restored_filter: Box<dyn DupeFilter> = match cp.backend {
            DupeFilterBackend::HashSet => Box::new(HashSetFilter::from_snapshot(&cp.filter_state).unwrap_or_default()),
            DupeFilterBackend::Bloom => {
                if let Some(bf) = BloomFilter::from_snapshot(&cp.filter_state) {
                    Box::new(bf)
                } else {
                    Box::new(HashSetFilter::new())
                }
            }
        };
        self.backend = cp.backend;
        self.dupefilter = restored_filter;
        self.next_sequence = cp.next_sequence;
        self.queue.clear();
        for entry in cp.pending {
            self.queue.push(entry);
        }
        Ok(Some((cp.items_scraped, cp.responses_received)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheduler_orders_by_priority_then_fifo_and_dedupes() {
        let mut s = Scheduler::from_settings(&Settings::default());
        assert!(s.enqueue(Request::get("https://example.com/1").expect("u").with_priority(1)));
        assert!(s.enqueue(Request::get("https://example.com/2").expect("u").with_priority(5)));
        assert!(s.enqueue(Request::get("https://example.com/3").expect("u").with_priority(5)));
        assert!(!s.enqueue(Request::get("https://example.com/2").expect("u").with_priority(9)));
        assert_eq!(s.dropped_dupes(), 1);
        assert_eq!(s.next_request().expect("r").url.as_str(), "https://example.com/2");
        assert_eq!(s.next_request().expect("r").url.as_str(), "https://example.com/3");
        assert_eq!(s.next_request().expect("r").url.as_str(), "https://example.com/1");
    }

    #[test]
    fn scheduler_checkpoint_roundtrip() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut s = Scheduler::from_settings(&Settings::default());
        s.enqueue(Request::get("https://example.com/a").expect("u"));
        s.enqueue(Request::get("https://example.com/b").expect("u"));
        s.save_checkpoint(dir.path(), 12, 34).expect("save");

        let mut s2 = Scheduler::from_settings(&Settings::default());
        let counts = s2.load_checkpoint(dir.path()).expect("load").expect("present");
        assert_eq!(counts, (12, 34));
        assert_eq!(s2.len(), 2);
        // Previously seen URL must remain filtered after restore.
        assert!(!s2.enqueue(Request::get("https://example.com/a").expect("u")));
    }
}
