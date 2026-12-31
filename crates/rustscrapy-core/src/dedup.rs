//! Request deduplication filters: exact `HashSetFilter` and pure-Rust `BloomFilter`.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

/// Trait implemented by request fingerprint deduplication backends.
pub trait DupeFilter: Send + Sync + std::fmt::Debug {
    /// Checks whether `fingerprint` has been seen; if not, records it and returns `false`.
    /// Returns `true` if the fingerprint was already present (duplicate).
    fn check_and_insert(&mut self, fingerprint: &str) -> bool;

    /// Returns `true` if `fingerprint` appears to have been seen already.
    fn contains(&self, fingerprint: &str) -> bool;

    /// Returns the approximate number of unique fingerprints inserted.
    fn len(&self) -> usize;

    /// Returns `true` if no fingerprints have been recorded.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Exports filter state as JSON for `JOBDIR` pause/resume persistence.
    fn snapshot_json(&self) -> serde_json::Value;
}

/// Exact in-memory SHA-256 fingerprint set.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HashSetFilter {
    seen: HashSet<String>,
}

impl HashSetFilter {
    /// Creates an empty exact deduplication filter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Restores from a previously saved snapshot.
    pub fn from_snapshot(val: &serde_json::Value) -> Option<Self> {
        serde_json::from_value(val.clone()).ok()
    }
}

impl DupeFilter for HashSetFilter {
    fn check_and_insert(&mut self, fingerprint: &str) -> bool {
        !self.seen.insert(fingerprint.to_string())
    }

    fn contains(&self, fingerprint: &str) -> bool {
        self.seen.contains(fingerprint)
    }

    fn len(&self) -> usize {
        self.seen.len()
    }

    fn snapshot_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// Pure-Rust deterministic Bloom filter using Kirsch-Mitzenmacher double hashing
/// over two independent 64-bit FNV-1a/SplitMix64 hashes. Zero `unsafe`, bounded memory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloomFilter {
    bits: Vec<u64>,
    num_bits: usize,
    num_hashes: u32,
    count: usize,
}

impl BloomFilter {
    /// Maximum bit-vector allocation (32 MiB = 268,435,456 bits).
    pub const MAX_WORDS: usize = 4 * 1024 * 1024;

    /// Builds a Bloom filter sized for `expected_items` and target `false_positive_rate`.
    pub fn new(expected_items: usize, false_positive_rate: f64) -> Self {
        let n = expected_items.max(16) as f64;
        let p = false_positive_rate.clamp(1e-7, 0.5);
        let ln2 = std::f64::consts::LN_2;
        let raw_bits = (-n * p.ln() / (ln2 * ln2)).ceil();
        let clamped_bits = if raw_bits.is_finite() {
            #[allow(clippy::cast_possible_truncation)]
            {
                raw_bits.clamp(64.0, (Self::MAX_WORDS * 64) as f64) as usize
            }
        } else {
            Self::MAX_WORDS * 64
        };
        let words = clamped_bits.div_ceil(64).clamp(1, Self::MAX_WORDS);
        let num_bits = words * 64;
        let raw_k = ((num_bits as f64 / n) * ln2).round();
        let num_hashes = if raw_k.is_finite() {
            #[allow(clippy::cast_possible_truncation)]
            {
                raw_k.clamp(1.0, 16.0) as u32
            }
        } else {
            7
        };
        Self {
            bits: vec![0u64; words],
            num_bits,
            num_hashes,
            count: 0,
        }
    }

    /// Restores from a previously saved JSON snapshot.
    pub fn from_snapshot(val: &serde_json::Value) -> Option<Self> {
        let parsed: Self = serde_json::from_value(val.clone()).ok()?;
        if parsed.bits.is_empty()
            || parsed.bits.len() > Self::MAX_WORDS
            || parsed.num_bits != parsed.bits.len().saturating_mul(64)
            || parsed.num_hashes == 0
            || parsed.num_hashes > 32
        {
            return None;
        }
        Some(parsed)
    }

    /// Number of hash probes per item.
    pub fn num_hashes(&self) -> u32 {
        self.num_hashes
    }

    /// Total bit capacity.
    pub fn num_bits(&self) -> usize {
        self.num_bits
    }

    fn hash_pair(item: &str) -> (u64, u64) {
        let h1 = fnv1a_64(item.as_bytes(), 0xcbf2_9ce4_8422_2325);
        let h2 = splitmix64(h1 ^ fnv1a_64(item.as_bytes(), 0x9e37_79b9_7f4a_7c15)).max(1);
        (h1, h2)
    }

    fn bit_index(&self, h1: u64, h2: u64, i: u32) -> (usize, u64) {
        let combined = h1.wrapping_add(u64::from(i).wrapping_mul(h2));
        let modulus = u64::try_from(self.num_bits).unwrap_or(64);
        let idx = usize::try_from(combined % modulus).unwrap_or(0);
        let word = idx / 64;
        let mask = 1u64 << (idx % 64);
        (word, mask)
    }
}

impl DupeFilter for BloomFilter {
    fn check_and_insert(&mut self, fingerprint: &str) -> bool {
        let (h1, h2) = Self::hash_pair(fingerprint);
        let mut all_set = true;
        for i in 0..self.num_hashes {
            let (word, mask) = self.bit_index(h1, h2, i);
            if let Some(slot) = self.bits.get_mut(word)
                && (*slot & mask) == 0
            {
                all_set = false;
                *slot |= mask;
            }
        }
        if !all_set {
            self.count = self.count.saturating_add(1);
        }
        all_set
    }

    fn contains(&self, fingerprint: &str) -> bool {
        let (h1, h2) = Self::hash_pair(fingerprint);
        for i in 0..self.num_hashes {
            let (word, mask) = self.bit_index(h1, h2, i);
            match self.bits.get(word) {
                Some(slot) if (*slot & mask) != 0 => {}
                _ => return false,
            }
        }
        true
    }

    fn len(&self) -> usize {
        self.count
    }

    fn snapshot_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

fn fnv1a_64(bytes: &[u8], seed: u64) -> u64 {
    let mut hash = seed;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_set_filter_exact_and_roundtrip() {
        let mut f = HashSetFilter::new();
        assert!(!f.check_and_insert("abc"));
        assert!(f.check_and_insert("abc"));
        assert!(f.contains("abc"));
        assert!(!f.contains("def"));
        let snap = f.snapshot_json();
        let restored = HashSetFilter::from_snapshot(&snap).expect("restore");
        assert!(restored.contains("abc"));
    }

    #[test]
    fn bloom_filter_zero_false_negatives_and_low_fp_rate() {
        let mut bf = BloomFilter::new(1000, 0.01);
        let mut insert_fps = 0usize;
        for i in 0..1000 {
            let key = format!("fp-item-{i}");
            if bf.check_and_insert(&key) {
                insert_fps += 1;
            }
        }
        assert!(insert_fps < 20, "unexpectedly high insert FP count: {insert_fps}");
        for i in 0..1000 {
            assert!(bf.contains(&format!("fp-item-{i}")));
        }
        let mut false_pos = 0usize;
        for i in 10_000..11_000 {
            if bf.contains(&format!("fp-item-{i}")) {
                false_pos += 1;
            }
        }
        // Expect ~10 false positives; allow generous ceiling for deterministic test stability.
        assert!(false_pos < 40, "unexpectedly high FP count: {false_pos}");
        let restored = BloomFilter::from_snapshot(&bf.snapshot_json()).expect("restore");
        assert!(restored.contains("fp-item-42"));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(4)]
    fn proof_bloom_index_always_in_bounds() {
        let bf = BloomFilter {
            bits: vec![0u64; 2],
            num_bits: 128,
            num_hashes: 3,
            count: 0,
        };
        let h1: u64 = kani::any();
        let h2: u64 = kani::any();
        let i: u32 = kani::any();
        let (word, mask) = bf.bit_index(h1, h2, i);
        assert!(word < bf.bits.len());
        assert!(mask.is_power_of_two());
    }
}
