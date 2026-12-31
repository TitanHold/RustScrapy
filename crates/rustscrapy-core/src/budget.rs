//! Per-domain crawl budgets and total byte caps (inspired by `spider-rs` `.withBudget()`
//! and `Colly` `LimitRule`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Configures hard page and byte limits across domains and for the entire crawl.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CrawlBudget {
    /// Maximum total pages downloaded across all domains (`0` = unlimited).
    pub max_total_pages: u64,
    /// Maximum total response bytes downloaded across all domains (`0` = unlimited).
    pub max_total_bytes: u64,
    /// Default per-domain page cap (`0` = unlimited).
    pub default_domain_pages: u64,
    /// Explicit per-domain page overrides (`domain -> max_pages`).
    pub domain_pages: BTreeMap<String, u64>,
}

/// Runtime tracker enforcing [`CrawlBudget`].
#[derive(Debug, Clone, Default)]
pub struct BudgetTracker {
    budget: CrawlBudget,
    total_pages: u64,
    total_bytes: u64,
    per_domain_pages: BTreeMap<String, u64>,
}

impl BudgetTracker {
    /// Creates a new tracker from `budget`.
    pub fn new(budget: CrawlBudget) -> Self {
        Self {
            budget,
            total_pages: 0,
            total_bytes: 0,
            per_domain_pages: BTreeMap::new(),
        }
    }

    /// Returns `Some(reason)` if `domain` has exhausted its crawl budget.
    pub fn exhausted_reason(&self, domain: &str) -> Option<String> {
        if self.budget.max_total_pages > 0 && self.total_pages >= self.budget.max_total_pages {
            return Some(format!("total page budget exhausted ({})", self.budget.max_total_pages));
        }
        if self.budget.max_total_bytes > 0 && self.total_bytes >= self.budget.max_total_bytes {
            return Some(format!("total byte budget exhausted ({})", self.budget.max_total_bytes));
        }
        let key = domain.to_ascii_lowercase();
        let cap = self
            .budget
            .domain_pages
            .get(&key)
            .copied()
            .unwrap_or(self.budget.default_domain_pages);
        if cap > 0 {
            let used = self.per_domain_pages.get(&key).copied().unwrap_or(0);
            if used >= cap {
                return Some(format!("domain page budget exhausted for '{key}' ({cap})"));
            }
        }
        None
    }

    /// Records a completed page download against total and per-domain budgets.
    pub fn record(&mut self, domain: &str, bytes: usize) {
        self.total_pages = self.total_pages.saturating_add(1);
        self.total_bytes = self
            .total_bytes
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
        let key = domain.to_ascii_lowercase();
        let entry = self.per_domain_pages.entry(key).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    /// Total pages consumed so far.
    pub fn total_pages(&self) -> u64 {
        self.total_pages
    }

    /// Total bytes consumed so far.
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_enforces_domain_and_global_limits() {
        let mut domain_pages = BTreeMap::new();
        domain_pages.insert("a.example".to_string(), 2);
        let mut tracker = BudgetTracker::new(CrawlBudget {
            max_total_pages: 4,
            max_total_bytes: 1000,
            default_domain_pages: 0,
            domain_pages,
        });
        assert!(tracker.exhausted_reason("a.example").is_none());
        tracker.record("a.example", 200);
        tracker.record("a.example", 200);
        assert!(tracker.exhausted_reason("a.example").is_some());
        assert!(tracker.exhausted_reason("b.example").is_none());
        tracker.record("b.example", 700);
        assert!(tracker.exhausted_reason("c.example").is_some());
    }
}
