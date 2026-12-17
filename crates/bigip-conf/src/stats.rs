// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Aggregate statistics for one or more BIG-IP configs (powers `f5 stats` /
//! `summary`).
//!
//! Counts come off the objects of a view and the text of the files it was read
//! from; links come from the view.

use std::collections::HashMap;

use bigip_object::{Kind, View};

use crate::graph::{Sources, registry_kind, split_kind};

/// Aggregate stats over a set of configs.
/// Count maps keep insertion order so the JSON preserves that key order.
pub struct StatsReport {
    /// `(category, count)` — pool/virtual/node/… in fixed category order.
    pub object_counts: Vec<(String, usize)>,
    /// `(partition, count)` in first-seen order.
    pub partition_counts: Vec<(String, usize)>,
    /// `(rule_path, non_blank_lines)` in source order.
    pub irule_loc: Vec<(String, usize)>,
    /// `(event, count)` in first-seen order.
    pub irule_event_histogram: Vec<(String, usize)>,
    /// Top-N most-referenced `(identifier, incoming_links)`.
    pub top_referenced: Vec<(String, usize)>,
    /// Count of non-root, deletable objects that nothing links to.
    pub orphan_count: usize,
    /// Sum of [`Self::object_counts`].
    pub total_objects: usize,
    /// Rendered text report.
    pub text_report: String,
}

/// Whether `kind` is a root of the cleanup: an LTM virtual server or any GTM
/// wide IP.
#[must_use]
pub fn is_root_kind(kind: &Kind) -> bool {
    matches!(kind.as_str(), "ltm virtual" | "gtm wideip") || kind.is(&Kind::new("gtm wideip *"))
}

/// Whether the cleanup may delete objects of `kind`: an `ltm` or `gtm` kind
/// that the registry knows, other than a root or a virtual address.
#[must_use]
pub fn is_deletable_kind(kind: &Kind) -> bool {
    let (module, _) = split_kind(kind);
    matches!(module, "ltm" | "gtm")
        && kind.as_str() != "ltm virtual-address"
        && !is_root_kind(kind)
        && registry_kind(kind).is_some()
}

fn count_irule_lines(body: &str) -> usize {
    body.lines()
        .filter(|raw| {
            let line = raw.trim();
            !line.is_empty() && !line.starts_with('#')
        })
        .count()
}

fn partition_of(full_path: &str) -> String {
    if !full_path.starts_with('/') {
        return "(no partition)".to_owned();
    }
    let parts: Vec<&str> = full_path.splitn(3, '/').collect();
    if parts.len() >= 2 {
        format!("/{}/", parts[1])
    } else {
        "(no partition)".to_owned()
    }
}

/// An insertion-ordered counter: increments preserve first-seen key order.
#[derive(Default)]
struct OrderedCounter {
    order: Vec<String>,
    counts: HashMap<String, usize>,
}

impl OrderedCounter {
    fn add(&mut self, key: &str) {
        if let Some(c) = self.counts.get_mut(key) {
            *c += 1;
        } else {
            self.order.push(key.to_owned());
            self.counts.insert(key.to_owned(), 1);
        }
    }
    fn into_pairs(self) -> Vec<(String, usize)> {
        self.order
            .iter()
            .map(|k| (k.clone(), self.counts[k]))
            .collect()
    }
    /// `Counter.most_common`: count desc, ties in first-seen order.
    fn most_common(&self) -> Vec<(String, usize)> {
        let mut pairs: Vec<(String, usize)> = self
            .order
            .iter()
            .map(|k| (k.clone(), self.counts[k]))
            .collect();
        pairs.sort_by_key(|p| std::cmp::Reverse(p.1)); // stable: ties keep first-seen order
        pairs
    }
}

/// The categories of the object counts, each with its kinds.
const CATEGORIES: [(&str, &str); 9] = [
    ("pool", "ltm pool"),
    ("virtual", "ltm virtual"),
    ("node", "ltm node"),
    ("profile", "ltm profile *"),
    ("monitor", "ltm monitor *"),
    ("data-group", "ltm data-group *"),
    ("snatpool", "ltm snatpool"),
    ("persistence", "ltm persistence *"),
    ("rule", "ltm rule"),
];

/// Compute the statistics report over a view. `files` are the `(file, text)`
/// pairs that the view was read from.
#[must_use]
pub fn compute_stats(view: &View, files: &[(&str, &str)], top_n: usize) -> StatsReport {
    let sources = Sources::new(view, files);
    let stanzas = sources.stanzas();

    // Object counts by category; every other object is generic.
    let categories: Vec<(&str, Kind)> = CATEGORIES
        .iter()
        .map(|(name, kind)| (*name, Kind::new(kind)))
        .collect();
    let mut counts = vec![0usize; categories.len()];
    let mut generic = 0usize;
    for stanza in &stanzas {
        let kind = stanza.object.kind();
        match categories.iter().position(|(_, family)| kind.is(family)) {
            Some(at) => counts[at] += 1,
            None => generic += 1,
        }
    }
    let object_counts: Vec<(String, usize)> = categories
        .iter()
        .zip(counts)
        .map(|((name, _), count)| ((*name).to_owned(), count))
        .chain(std::iter::once(("generic".to_owned(), generic)))
        .collect();

    // Partition breakdown over pool / virtual / node names, in source order.
    let mut partition_counter = OrderedCounter::default();
    for family in ["ltm pool", "ltm virtual", "ltm node"] {
        let family = Kind::new(family);
        for stanza in stanzas.iter().filter(|s| *s.object.kind() == family) {
            partition_counter.add(&partition_of(&stanza.name));
        }
    }

    // iRule lines and events, in source order.
    let mut irule_loc: Vec<(String, usize)> = Vec::new();
    let mut irule_events = OrderedCounter::default();
    let rule = Kind::new("ltm rule");
    for stanza in stanzas.iter().filter(|s| *s.object.kind() == rule) {
        irule_loc.push((stanza.name.clone(), count_irule_lines(&stanza.body)));
        for block in tcl_irules::when_blocks(&stanza.body) {
            irule_events.add(&block.event);
        }
    }

    // Links to each object, for the most referenced and the orphans.
    let incoming: Vec<usize> = stanzas
        .iter()
        .map(|stanza| stanza.object.used_by().count())
        .collect();
    let mut ranked: Vec<usize> = (0..stanzas.len()).filter(|&i| incoming[i] > 0).collect();
    ranked.sort_by_key(|&i| std::cmp::Reverse(incoming[i])); // stable: ties keep source order
    let top_referenced: Vec<(String, usize)> = ranked
        .into_iter()
        .take(top_n)
        .map(|i| (stanzas[i].name.clone(), incoming[i]))
        .collect();

    let orphan_count = stanzas
        .iter()
        .zip(&incoming)
        .filter(|(stanza, count)| **count == 0 && is_deletable_kind(stanza.object.kind()))
        .count();

    let partition_counts = partition_counter.into_pairs();
    let irule_event_histogram = irule_events.most_common();
    let total_objects: usize = object_counts.iter().map(|(_, c)| c).sum();

    let text_report = format_text(&TextView {
        object_counts: &object_counts,
        partition_counts: &partition_counts,
        irule_loc: &irule_loc,
        irule_events: &irule_events,
        top: &top_referenced,
        orphans: orphan_count,
        total: total_objects,
    });

    StatsReport {
        object_counts,
        partition_counts,
        irule_loc,
        irule_event_histogram,
        top_referenced,
        orphan_count,
        total_objects,
        text_report,
    }
}

/// Borrowed inputs for [`format_text`]; bundled to keep the arg count low.
struct TextView<'a> {
    object_counts: &'a [(String, usize)],
    partition_counts: &'a [(String, usize)],
    irule_loc: &'a [(String, usize)],
    irule_events: &'a OrderedCounter,
    top: &'a [(String, usize)],
    orphans: usize,
    total: usize,
}

fn format_text(view: &TextView) -> String {
    let &TextView {
        object_counts,
        partition_counts,
        irule_loc,
        irule_events,
        top,
        orphans,
        total,
    } = view;
    let mut lines = vec![format!("objects: {total} total")];
    let mut oc = object_counts.to_vec();
    oc.sort_by(|a, b| a.0.cmp(&b.0));
    for (kind, count) in &oc {
        lines.push(format!("  {kind:<14} {count}"));
    }
    lines.push(String::new());
    lines.push("partitions:".to_owned());
    let mut pc = partition_counts.to_vec();
    pc.sort_by(|a, b| a.0.cmp(&b.0));
    for (partition, count) in &pc {
        lines.push(format!("  {partition:<20} {count}"));
    }
    lines.push(String::new());
    let loc_sum: usize = irule_loc.iter().map(|(_, c)| c).sum();
    lines.push(format!(
        "iRules: {} ({loc_sum} non-blank lines)",
        irule_loc.len()
    ));
    if !irule_loc.is_empty() {
        let mut by_loc = irule_loc.to_vec();
        by_loc.sort_by_key(|p| std::cmp::Reverse(p.1)); // stable: -loc, ties keep order
        for (path, loc) in by_loc.iter().take(10) {
            lines.push(format!("  {path:<40} {loc} loc"));
        }
    }
    let events = irule_events.most_common();
    if !events.is_empty() {
        lines.push(String::new());
        lines.push("iRule events:".to_owned());
        for (event, count) in events.iter().take(15) {
            lines.push(format!("  {event:<32} {count}"));
        }
    }
    lines.push(String::new());
    lines.push("most referenced:".to_owned());
    for (ident, count) in top {
        lines.push(format!("  {ident:<40} {count}"));
    }
    lines.push(String::new());
    lines.push(format!("orphans (no inbound references): {orphans}"));
    lines.join("\n")
}

/// 2-space-indented JSON (built by hand
/// for a deterministic key order, like the graph export).
#[must_use]
pub fn report_to_json(report: &StatsReport) -> String {
    use std::fmt::Write as _;

    use crate::jsonfmt::json_string as q;
    let obj_block = |pairs: &[(String, usize)], indent: &str| -> String {
        if pairs.is_empty() {
            return "{}".to_owned();
        }
        let inner: Vec<String> = pairs
            .iter()
            .map(|(k, v)| format!("{indent}  {}: {v}", q(k)))
            .collect();
        format!("{{\n{}\n{indent}}}", inner.join(",\n"))
    };

    let mut out = String::from("{\n");
    let _ = writeln!(out, "  \"totalObjects\": {},", report.total_objects);
    let _ = writeln!(
        out,
        "  \"objectCounts\": {},",
        obj_block(&report.object_counts, "  ")
    );
    let _ = writeln!(
        out,
        "  \"partitionCounts\": {},",
        obj_block(&report.partition_counts, "  ")
    );
    let _ = writeln!(
        out,
        "  \"iruleLoc\": {},",
        obj_block(&report.irule_loc, "  ")
    );
    let _ = writeln!(
        out,
        "  \"iruleEventHistogram\": {},",
        obj_block(&report.irule_event_histogram, "  ")
    );
    // topReferenced is a list of {identifier, incomingEdges}.
    if report.top_referenced.is_empty() {
        out.push_str("  \"topReferenced\": [],\n");
    } else {
        out.push_str("  \"topReferenced\": [\n");
        let items: Vec<String> = report
            .top_referenced
            .iter()
            .map(|(ident, count)| {
                format!(
                    "    {{\n      \"identifier\": {},\n      \"incomingEdges\": {count}\n    }}",
                    q(ident)
                )
            })
            .collect();
        out.push_str(&items.join(",\n"));
        out.push_str("\n  ],\n");
    }
    let _ = writeln!(out, "  \"orphanCount\": {}", report.orphan_count);
    out.push('}');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_root_kind_matches_virtual_and_wideip() {
        // Cleanup roots are the LTM virtual and any GTM wide IP kind.
        assert!(is_root_kind(&Kind::new("ltm virtual")));
        assert!(is_root_kind(&Kind::new("gtm wideip")));
        assert!(is_root_kind(&Kind::new("gtm wideip a")));
        assert!(!is_root_kind(&Kind::new("ltm pool")));
    }

    #[test]
    fn deletable_kinds_exclude_roots_and_virtual_addresses() {
        assert!(is_deletable_kind(&Kind::new("ltm pool")));
        assert!(is_deletable_kind(&Kind::new("ltm monitor http")));
        assert!(!is_deletable_kind(&Kind::new("ltm virtual"))); // a root
        assert!(!is_deletable_kind(&Kind::new("ltm virtual-address")));
        assert!(!is_deletable_kind(&Kind::new("net vlan"))); // not ltm or gtm
        assert!(!is_deletable_kind(&Kind::new("ltm pool members"))); // a part
    }
}
