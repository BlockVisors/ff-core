//! Sparse Merkle tree of depth D (24..=64) storing only non-default nodes.
//! Every update returns an exact sibling witness, the input the step circuit consumes.

use crate::hasher::TreeHasher;
use std::collections::BTreeMap;

pub const EMPTY_LEAF: [u8; 32] = [0u8; 32];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateWitness {
    pub key: u64,
    pub old_leaf: [u8; 32],
    pub new_leaf: [u8; 32],
    /// siblings[0] is the leaf's sibling; siblings[D-1] is the child of the root.
    pub siblings: Vec<[u8; 32]>,
    pub old_root: [u8; 32],
    pub new_root: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct Smt<H: TreeHasher> {
    h: H,
    depth: u32,
    /// defaults[l] = hash of an empty subtree whose root is at level l (0 = leaf).
    defaults: Vec<[u8; 32]>,
    /// (level, index) -> node, only non-default nodes. BTreeMap: ordered, no unordered iteration.
    nodes: BTreeMap<(u32, u64), [u8; 32]>,
}

impl<H: TreeHasher> Smt<H> {
    pub fn new(h: H, depth: u32) -> Self {
        assert!((24..=64).contains(&depth), "depth must be in [24, 64]");
        let mut defaults = vec![EMPTY_LEAF];
        for l in 0..depth as usize {
            let d = defaults[l];
            defaults.push(h.node(&d, &d));
        }
        Self {
            h,
            depth,
            defaults,
            nodes: BTreeMap::new(),
        }
    }

    pub fn depth(&self) -> u32 {
        self.depth
    }
    pub fn hasher(&self) -> &H {
        &self.h
    }

    fn get(&self, level: u32, idx: u64) -> [u8; 32] {
        *self
            .nodes
            .get(&(level, idx))
            .unwrap_or(&self.defaults[level as usize])
    }

    fn key_ok(&self, key: u64) -> bool {
        self.depth == 64 || key < (1u64 << self.depth)
    }

    pub fn root(&self) -> [u8; 32] {
        self.get(self.depth, 0)
    }
    pub fn leaf(&self, key: u64) -> [u8; 32] {
        self.get(0, key)
    }

    pub fn update(&mut self, key: u64, new_leaf: [u8; 32]) -> UpdateWitness {
        assert!(self.key_ok(key), "key outside tree");
        let old_root = self.root();
        let old_leaf = self.leaf(key);
        let mut siblings = Vec::with_capacity(self.depth as usize);
        let mut idx = key;
        let mut cur = new_leaf;
        self.put(0, idx, cur);
        for level in 0..self.depth {
            let sib = self.get(level, idx ^ 1);
            siblings.push(sib);
            cur = if idx & 1 == 0 {
                self.h.node(&cur, &sib)
            } else {
                self.h.node(&sib, &cur)
            };
            idx >>= 1;
            self.put(level + 1, idx, cur);
        }
        UpdateWitness {
            key,
            old_leaf,
            new_leaf,
            siblings,
            old_root,
            new_root: cur,
        }
    }

    fn put(&mut self, level: u32, idx: u64, v: [u8; 32]) {
        if v == self.defaults[level as usize] {
            self.nodes.remove(&(level, idx));
        } else {
            self.nodes.insert((level, idx), v);
        }
    }

    /// Non-empty leaves in key order.
    pub fn leaves(&self) -> impl Iterator<Item = (u64, [u8; 32])> + '_ {
        self.nodes.range((0, 0)..(1, 0)).map(|(&(_, k), &v)| (k, v))
    }
}

/// Root implied by a leaf and its siblings (what the circuit's membership constraint computes).
pub fn root_from_path<H: TreeHasher>(
    h: &H,
    key: u64,
    leaf: &[u8; 32],
    siblings: &[[u8; 32]],
) -> [u8; 32] {
    let mut cur = *leaf;
    let mut idx = key;
    for s in siblings {
        cur = if idx & 1 == 0 {
            h.node(&cur, s)
        } else {
            h.node(s, &cur)
        };
        idx >>= 1;
    }
    cur
}
