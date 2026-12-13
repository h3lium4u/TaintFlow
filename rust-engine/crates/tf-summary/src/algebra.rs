//! Closed-form IDE bitmask edge transformer algebra and summary port/edge types.

use serde::{Deserialize, Serialize};
use tf_arena::TaintMask;

use crate::trust::TrustLevel;

/// Closed-form 2-word transformer over a 32-bit taint-class bitmask.
///
/// Semantics: `f(x) = (x & keep_mask) | gen_mask`
/// - `keep_mask` bit = 1: taint class propagates through this edge.
/// - `keep_mask` bit = 0: taint class is killed/sanitized along this edge.
/// - `gen_mask`  bit = 1: taint class is introduced (source) on this edge.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct EdgeTransformer {
    pub keep_mask: TaintMask,
    pub gen_mask: TaintMask,
}

impl Default for EdgeTransformer {
    fn default() -> Self {
        Self::identity()
    }
}

impl EdgeTransformer {
    /// Identity transformer: preserves all taint bits, introduces none.
    #[inline]
    pub const fn identity() -> Self {
        Self {
            keep_mask: TaintMask::ALL,
            gen_mask: TaintMask::EMPTY,
        }
    }

    /// Kill-all / bottom transformer: drops all taint, introduces none.
    #[inline]
    pub const fn bottom() -> Self {
        Self {
            keep_mask: TaintMask::EMPTY,
            gen_mask: TaintMask::EMPTY,
        }
    }

    /// Pure source transformer: introduces `src_mask`, preserves incoming taint.
    #[inline]
    pub const fn source(src_mask: TaintMask) -> Self {
        Self {
            keep_mask: TaintMask::ALL,
            gen_mask: src_mask,
        }
    }

    /// Applies this transformer to an incoming taint mask: `(x & keep_mask) | gen_mask`.
    #[inline]
    pub const fn apply(self, input: TaintMask) -> TaintMask {
        TaintMask((input.0 & self.keep_mask.0) | self.gen_mask.0)
    }

    /// Sequential composition (`second ∘ first`): `x -> second(first(x))`.
    ///
    /// Closed form:
    /// - `keep = first.keep & second.keep`
    /// - `gen  = (first.gen & second.keep) | second.gen`
    #[inline]
    pub const fn compose(first: Self, second: Self) -> Self {
        Self {
            keep_mask: TaintMask(first.keep_mask.0 & second.keep_mask.0),
            gen_mask: TaintMask((first.gen_mask.0 & second.keep_mask.0) | second.gen_mask.0),
        }
    }

    /// Branch join (`a ⊔ b`) over parallel control-flow paths.
    ///
    /// Closed form:
    /// - `keep = a.keep | b.keep` (cleared iff BOTH branches clear it)
    /// - `gen  = a.gen | b.gen`
    #[inline]
    pub const fn join(a: Self, b: Self) -> Self {
        Self {
            keep_mask: TaintMask(a.keep_mask.0 | b.keep_mask.0),
            gen_mask: TaintMask(a.gen_mask.0 | b.gen_mask.0),
        }
    }
}

/// Endpoint port in a `FunctionSummary` graph.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum PortKind {
    /// Entry source port (e.g. HTTP request input inside function body).
    Source { cwe_mask: TaintMask, line: u32 },
    /// Formal parameter at 0-based index `idx` (optionally with `k <= 2` field path).
    Param {
        idx: u16,
        segments: Vec<String>,
        wildcard: bool,
    },
    /// Receiver field port (`self.field` / `this.field`), enabled under `MutationMode::Receiver` and `Aliased`.
    ReceiverField { field: String },
    /// Whole receiver (`self` / `this`).
    Receiver,
    /// Function return port.
    Return,
    /// Security sink invocation reached within the function.
    Sink {
        cwe_mask: TaintMask,
        line: u32,
        callee: String,
    },
}

impl PortKind {
    pub fn param(idx: u16) -> Self {
        Self::Param {
            idx,
            segments: Vec::new(),
            wildcard: false,
        }
    }
}

/// Directed summary edge connecting two ports with an `EdgeTransformer` and `TrustLevel`.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct SummaryEdge {
    pub from: PortKind,
    pub to: PortKind,
    pub transformer: EdgeTransformer,
    pub trust: TrustLevel,
    pub line: u32,
}

/// Parametric call-site record for higher-order/decorator/callback delegation.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct ParamCall {
    pub callee_port: PortKind,
    pub arg_ports: Vec<PortKind>,
    pub ret_port: Option<PortKind>,
    pub line: u32,
}

/// Mutation discipline configuration (Pysa-informed).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum MutationMode {
    /// Default: track direct receiver field mutations (`self.f = param`, `this.f = param`).
    #[default]
    Receiver,
    /// Opt-in: also propagate mutations across arbitrary non-receiver parameter aliases.
    Aliased,
}
