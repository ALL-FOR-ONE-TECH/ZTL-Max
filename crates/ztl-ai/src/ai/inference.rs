//! Minimal GBDT inference engine — pure Rust, zero ML dependencies.
//!
//! The model is trained offline in Python (LightGBM), serialized to a compact
//! binary format, then embedded in the binary via `include_bytes![]`.
//! This file contains ONLY inference code — no training, no Python, no ONNX.
//!
//! Two loading paths:
//!   `GBDTModel::from_bytes()`            — raw uncompressed binary (stub / v1)
//!   `GBDTModel::from_compressed_bytes()` — deflate-compressed binary (v2+)
//!     Compression: Python `zlib.compress(data, level=9)` → flate2 DeflateDecoder
//!     Typical ratio: 3:1  →  1.45MB gbdt_v2.bin → ~480KB embedded
//!
//! Binary format (little-endian):
//!   [0..4]   magic: 0x5A544C41 ("ZTLA")
//!   [4..6]   version: u16
//!   [6..8]   n_features: u16
//!   [8..12]  n_outputs: u32  (number of decision heads)
//!   [12..16] n_trees_per_output: u32
//!   [16..]   for each tree: GBDTTree (see below)
//!
//! GBDTTree:
//!   [0..4]   n_nodes: u32
//!   [4..]    GBDTNode × n_nodes
//!
//! GBDTNode (20 bytes each):
//!   [0..4]   feature_idx: u32  (u32::MAX = leaf)
//!   [4..8]   threshold: f32
//!   [8..12]  left_child: u32
//!   [12..16] right_child: u32
//!   [16..20] leaf_value: f32

use flate2::read::DeflateDecoder;
use std::io::Read;


const MAGIC: u32 = 0x5A544C41;
const LEAF_SENTINEL: u32 = u32::MAX;

/// A single node in a GBDT tree.
#[derive(Clone, Copy)]
#[repr(C)]
struct GBDTNode {
    feature_idx: u32,  // LEAF_SENTINEL = this is a leaf
    threshold:   f32,
    left_child:  u32,
    right_child: u32,
    leaf_value:  f32,
}

/// A single regression tree.
struct GBDTTree {
    nodes: Vec<GBDTNode>,
}

impl GBDTTree {
    /// Predict a raw score for one set of features.
    fn predict(&self, features: &[f32]) -> f32 {
        let mut idx = 0usize;
        loop {
            let node = &self.nodes[idx];
            if node.feature_idx == LEAF_SENTINEL {
                return node.leaf_value;
            }
            let feat_val = features.get(node.feature_idx as usize).copied().unwrap_or(0.0);
            idx = if feat_val <= node.threshold {
                node.left_child as usize
            } else {
                node.right_child as usize
            };
        }
    }
}

/// Full GBDT model — multiple output heads, each a forest of trees.
pub struct GBDTModel {
    n_features:          u16,
    n_outputs:           u32,
    trees_per_output:    u32,
    trees:               Vec<GBDTTree>,   // flat: [output0_tree0, output0_tree1, ..., output1_tree0, ...]
    base_scores:         Vec<f32>,        // one per output head
}

impl GBDTModel {
    /// Deserialize from the binary format described above.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut pos = 0usize;

        let magic = read_u32(bytes, &mut pos);
        assert_eq!(magic, MAGIC, "Invalid GBDT model: wrong magic");
        let _version      = read_u16(bytes, &mut pos);
        let n_features    = read_u16(bytes, &mut pos);
        let n_outputs     = read_u32(bytes, &mut pos);
        let n_trees_each  = read_u32(bytes, &mut pos);
        let n_base_scores = n_outputs as usize;

        let mut base_scores = Vec::with_capacity(n_base_scores);
        for _ in 0..n_base_scores {
            base_scores.push(read_f32(bytes, &mut pos));
        }

        let total_trees = (n_outputs * n_trees_each) as usize;
        let mut trees = Vec::with_capacity(total_trees);

        for _ in 0..total_trees {
            let n_nodes = read_u32(bytes, &mut pos) as usize;
            let mut nodes = Vec::with_capacity(n_nodes);
            for _ in 0..n_nodes {
                nodes.push(GBDTNode {
                    feature_idx: read_u32(bytes, &mut pos),
                    threshold:   read_f32(bytes, &mut pos),
                    left_child:  read_u32(bytes, &mut pos),
                    right_child: read_u32(bytes, &mut pos),
                    leaf_value:  read_f32(bytes, &mut pos),
                });
            }
            trees.push(GBDTTree { nodes });
        }

        Self { n_features, n_outputs, trees_per_output: n_trees_each, trees, base_scores }
    }

    /// Load a deflate-compressed model (written by train_v2.py via zlib.compress level=9).
    ///
    /// The embedded binary is `gbdt_v2.bin.deflate` — ~480KB vs the raw 1.45MB.
    /// At runtime this decompresses in <5ms on any modern CPU.
    pub fn from_compressed_bytes(compressed: &[u8]) -> Self {
        let mut decoder = DeflateDecoder::new(compressed);
        let mut raw = Vec::with_capacity(compressed.len() * 3);
        decoder
            .read_to_end(&mut raw)
            .expect("[gbdt] deflate decompression failed — corrupt model binary");
        log::debug!("[gbdt] decompressed {} → {} bytes ({:.1}x)",
            compressed.len(), raw.len(),
            raw.len() as f64 / compressed.len() as f64);
        Self::from_bytes(&raw)
    }

    /// Run inference. Returns one raw score per output head.
    /// Apply sigmoid to get probabilities: p = 1 / (1 + exp(-score))
    pub fn predict_raw(&self, features: &[f32]) -> Vec<f32> {
        let n = self.n_outputs as usize;
        let k = self.trees_per_output as usize;
        let mut scores: Vec<f32> = self.base_scores.clone();

        for output_idx in 0..n {
            let tree_start = output_idx * k;
            for tree_idx in tree_start..(tree_start + k) {
                scores[output_idx] += self.trees[tree_idx].predict(features);
            }
        }
        scores
    }

    /// Run inference and return probabilities (sigmoid applied).
    pub fn predict_proba(&self, features: &[f32]) -> Vec<f32> {
        self.predict_raw(features)
            .into_iter()
            .map(sigmoid)
            .collect()
    }

    /// Apply delta update to model weights (from C2 push).
    /// Delta format: [(tree_idx: u32, node_idx: u32, new_leaf_value: f32)]
    pub fn apply_delta(&mut self, delta: &[u8]) {
        let mut pos = 0;
        while pos + 12 <= delta.len() {
            let tree_idx = read_u32(delta, &mut pos) as usize;
            let node_idx = read_u32(delta, &mut pos) as usize;
            let new_val  = read_f32(delta, &mut pos);
            if let Some(tree) = self.trees.get_mut(tree_idx) {
                if let Some(node) = tree.nodes.get_mut(node_idx) {
                    node.leaf_value = new_val;
                }
            }
        }
        log::debug!("[gbdt] applied delta ({} bytes)", delta.len());
    }
}

// ── Helper readers ────────────────────────────────────────────────────────────

#[inline]
fn read_u16(b: &[u8], pos: &mut usize) -> u16 {
    let v = u16::from_le_bytes([b[*pos], b[*pos+1]]);
    *pos += 2; v
}
#[inline]
fn read_u32(b: &[u8], pos: &mut usize) -> u32 {
    let v = u32::from_le_bytes([b[*pos], b[*pos+1], b[*pos+2], b[*pos+3]]);
    *pos += 4; v
}
#[inline]
fn read_f32(b: &[u8], pos: &mut usize) -> f32 {
    let v = f32::from_le_bytes([b[*pos], b[*pos+1], b[*pos+2], b[*pos+3]]);
    *pos += 4; v
}

#[inline]
fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x).exp())
}
