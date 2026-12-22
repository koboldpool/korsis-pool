//! Duplicate shares (22 Dec 2026): what was already submitted, kept per parent block. A share is remembered by the
//! work itself (the hashed header), not by job id, and nothing is forgotten when a miner logs in again or when a new
//! job arrives on the same parent. Only the oldest parents fall out.
#![allow(dead_code)]

use std::collections::{HashSet, VecDeque};
use std::hash::Hash;

/// Parents remembered. Shares are only accepted on the current parent; the older ones cover a reorg back.
pub const KEEP_PARENTS: usize = 8;

pub struct Seen<P, K>(VecDeque<(P, HashSet<K>)>);

impl<P: PartialEq, K: Eq + Hash> Seen<P, K> {
    pub fn new() -> Self {
        Seen(VecDeque::new())
    }

    pub fn contains(&self, parent: &P, key: &K) -> bool {
        self.0.iter().any(|(p, set)| p == parent && set.contains(key))
    }

    /// Remembers it; false if it was there already.
    pub fn insert(&mut self, parent: P, key: K) -> bool {
        if let Some((_, set)) = self.0.iter_mut().find(|(p, _)| *p == parent) {
            return set.insert(key);
        }
        self.0.push_back((parent, HashSet::from([key])));
        while self.0.len() > KEEP_PARENTS {
            self.0.pop_front();
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembered_per_parent_until_eight_newer_ones() {
        let mut s: Seen<u32, u32> = Seen::new();
        assert!(s.insert(1, 7));
        assert!(!s.insert(1, 7));
        for p in 2..=8 {
            assert!(s.insert(p, 7));
        }
        assert!(!s.insert(1, 7), "the chain going back to an older parent");
        assert!(s.insert(9, 7));
        assert!(!s.contains(&1, &7) && s.contains(&2, &7));
    }
}
