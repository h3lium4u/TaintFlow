//! `tf-gaps`: First-class Knowledge-Gap Ledger & opacity coverage telemetry.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tf_summary::SummaryOpacityEvent;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum GapKind {
    UnresolvedCall,
    UnmodeledExternalApi,
    DynamicDispatchOverApprox,
    ReflectionOrEval,
    AccessPathKLimitTruncated,
    SccWideningCapHit,
    UnhandledAstNode,
    UnhandledIrNode,
    BudgetExceeded,
}

impl GapKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnresolvedCall => "UnresolvedCall",
            Self::UnmodeledExternalApi => "UnmodeledExternalApi",
            Self::DynamicDispatchOverApprox => "DynamicDispatchOverApprox",
            Self::ReflectionOrEval => "ReflectionOrEval",
            Self::AccessPathKLimitTruncated => "AccessPathKLimitTruncated",
            Self::SccWideningCapHit => "SccWideningCapHit",
            Self::UnhandledAstNode => "UnhandledAstNode",
            Self::UnhandledIrNode => "UnhandledIrNode",
            Self::BudgetExceeded => "BudgetExceeded",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GapRecord {
    pub kind: GapKind,
    pub symbol: String,
    pub file_path: String,
    pub line: u32,
    pub assumption: String,
    pub sink_reachable: bool,
    pub tainted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RankedGapEntry {
    pub kind: GapKind,
    pub symbol: String,
    pub sink_reachable_count: usize,
    pub tainted_occurrence_count: usize,
    pub total_count: usize,
    pub sample_file: String,
    pub sample_line: u32,
    pub sample_assumption: String,
}

/// Deterministic Knowledge-Gap Ledger aggregating opacity events across files and summaries.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GapLedger {
    records: Vec<GapRecord>,
}

impl GapLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, record: GapRecord) {
        self.records.push(record);
    }

    pub fn extend(&mut self, records: impl IntoIterator<Item = GapRecord>) {
        self.records.extend(records);
    }

    pub fn records(&self) -> &[GapRecord] {
        &self.records
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Converts a `SummaryOpacityEvent` emitted by `tf-summary` into a `GapRecord`.
    pub fn record_summary_event(
        &mut self,
        file_path: &str,
        sink_reachable: bool,
        ev: &SummaryOpacityEvent,
    ) {
        match ev {
            SummaryOpacityEvent::UnhandledIrNode {
                tag,
                line,
                raw_snippet,
            } => {
                self.push(GapRecord {
                    kind: GapKind::UnhandledIrNode,
                    symbol: tag.clone(),
                    file_path: file_path.to_string(),
                    line: *line,
                    assumption: format!("Default-deny propagation on IR node: {raw_snippet}"),
                    sink_reachable,
                    tainted: true,
                });
            }
            SummaryOpacityEvent::AccessPathKLimitTruncated {
                raw_path,
                collapsed_to,
                line,
            } => {
                self.push(GapRecord {
                    kind: GapKind::AccessPathKLimitTruncated,
                    symbol: collapsed_to.clone(),
                    file_path: file_path.to_string(),
                    line: *line,
                    assumption: format!("Collapsed '{raw_path}' to k=2 wildcard '{collapsed_to}'"),
                    sink_reachable,
                    tainted: true,
                });
            }
            SummaryOpacityEvent::UnresolvedCall {
                callee,
                line,
                on_tainted_input,
            } => {
                let is_reflection = is_reflection_or_eval(callee);
                self.push(GapRecord {
                    kind: if is_reflection {
                        GapKind::ReflectionOrEval
                    } else {
                        GapKind::UnresolvedCall
                    },
                    symbol: callee.clone(),
                    file_path: file_path.to_string(),
                    line: *line,
                    assumption: "Conservative Heuristic may-propagation to return/receiver"
                        .to_string(),
                    sink_reachable: sink_reachable && *on_tainted_input,
                    tainted: *on_tainted_input,
                });
            }
            SummaryOpacityEvent::SccWideningCapHit { fn_name } => {
                self.push(GapRecord {
                    kind: GapKind::SccWideningCapHit,
                    symbol: fn_name.clone(),
                    file_path: file_path.to_string(),
                    line: 0,
                    assumption: "Widened recursive SCC to Heuristic param->return/receiver"
                        .to_string(),
                    sink_reachable,
                    tainted: true,
                });
            }
        }
    }

    /// Aggregates counts per `GapKind` deterministically (for `--stats` telemetry).
    pub fn counts_by_kind(&self) -> BTreeMap<String, usize> {
        let mut out = BTreeMap::new();
        for rec in &self.records {
            *out.entry(rec.kind.as_str().to_string()).or_insert(0) += 1;
        }
        out
    }

    /// Ranks gaps deterministically by:
    /// 1. `sink_reachable_count` descending
    /// 2. `tainted_occurrence_count` descending
    /// 3. `total_count` descending
    /// 4. `symbol` ascending
    /// 5. `kind` ascending
    pub fn ranked(&self) -> Vec<RankedGapEntry> {
        #[derive(Default)]
        struct Acc {
            sink_reachable_count: usize,
            tainted_occurrence_count: usize,
            total_count: usize,
            sample_file: String,
            sample_line: u32,
            sample_assumption: String,
        }

        let mut grouped: BTreeMap<(GapKind, String), Acc> = BTreeMap::new();
        for rec in &self.records {
            let entry = grouped
                .entry((rec.kind, rec.symbol.clone()))
                .or_insert_with(|| Acc {
                    sample_file: rec.file_path.clone(),
                    sample_line: rec.line,
                    sample_assumption: rec.assumption.clone(),
                    ..Acc::default()
                });
            entry.total_count += 1;
            if rec.tainted {
                entry.tainted_occurrence_count += 1;
            }
            if rec.sink_reachable {
                entry.sink_reachable_count += 1;
            }
        }

        let mut ranked: Vec<RankedGapEntry> = grouped
            .into_iter()
            .map(|((kind, symbol), acc)| RankedGapEntry {
                kind,
                symbol,
                sink_reachable_count: acc.sink_reachable_count,
                tainted_occurrence_count: acc.tainted_occurrence_count,
                total_count: acc.total_count,
                sample_file: acc.sample_file,
                sample_line: acc.sample_line,
                sample_assumption: acc.sample_assumption,
            })
            .collect();

        ranked.sort_by(|a, b| {
            b.sink_reachable_count
                .cmp(&a.sink_reachable_count)
                .then_with(|| b.tainted_occurrence_count.cmp(&a.tainted_occurrence_count))
                .then_with(|| b.total_count.cmp(&a.total_count))
                .then_with(|| a.symbol.cmp(&b.symbol))
                .then_with(|| a.kind.cmp(&b.kind))
        });
        ranked
    }

    /// Formats a human-readable ranked gap report for `taintflow gaps <target>`.
    pub fn format_report(&self, limit: usize) -> String {
        let ranked = self.ranked();
        if ranked.is_empty() {
            return "TaintFlow Knowledge Gaps: 0 gaps recorded.".to_string();
        }
        let mut lines = vec![format!(
            "TaintFlow Knowledge Gaps ({} unique symbols, {} total events):",
            ranked.len(),
            self.records.len()
        )];
        for (idx, item) in ranked.iter().take(limit).enumerate() {
            lines.push(format!(
                "{:>3}. [{}] {} | sink_reachable={} tainted={} total={} | {}:{} ({})",
                idx + 1,
                item.kind.as_str(),
                item.symbol,
                item.sink_reachable_count,
                item.tainted_occurrence_count,
                item.total_count,
                item.sample_file,
                item.sample_line,
                item.sample_assumption
            ));
        }
        lines.join("\n")
    }
}

fn is_reflection_or_eval(callee: &str) -> bool {
    let lower = callee.to_lowercase();
    lower == "eval"
        || lower == "exec"
        || lower.ends_with(".eval")
        || lower.contains("class.forname")
        || lower.contains("getdeclaredmethod")
        || lower.contains("method.invoke")
        || lower.contains("__import__")
        || lower.contains("getattr")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranked_ledger_orders_by_sink_reachable_then_tainted_then_symbol() {
        let mut ledger = GapLedger::new();
        ledger.push(GapRecord {
            kind: GapKind::UnresolvedCall,
            symbol: "zeta_api".to_string(),
            file_path: "a.py".to_string(),
            line: 10,
            assumption: "conservative".to_string(),
            sink_reachable: false,
            tainted: true,
        });
        ledger.push(GapRecord {
            kind: GapKind::UnresolvedCall,
            symbol: "alpha_api".to_string(),
            file_path: "a.py".to_string(),
            line: 12,
            assumption: "conservative".to_string(),
            sink_reachable: true,
            tainted: true,
        });
        ledger.push(GapRecord {
            kind: GapKind::UnhandledAstNode,
            symbol: "list_comprehension".to_string(),
            file_path: "b.py".to_string(),
            line: 5,
            assumption: "ast unknown".to_string(),
            sink_reachable: true,
            tainted: true,
        });

        let ranked = ledger.ranked();
        assert_eq!(ranked[0].symbol, "alpha_api");
        assert_eq!(ranked[1].symbol, "list_comprehension");
        assert_eq!(ranked[2].symbol, "zeta_api");
    }
}
