// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Cleanup analysis (powers `f5 cleanup` / `clean`).
//!
//! Walks what every `ltm virtual` and GTM wide IP uses, through every kind of
//! link, including names found in text and in iRules code. Any in-scope,
//! deletable object that no walk reaches is a candidate. What the control SDK
//! stores on the device is kept too. The candidates come
//! in the reverse of the order of the links, so each `tmsh delete` runs after
//! the objects that use its target are gone.

use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;

use bigip_object::graph::NodeId;
use bigip_object::{Direction, Object, View, order};

use crate::graph::{Sources, Stanza};
use crate::range::Range;
use crate::stats::{is_deletable_kind, is_root_kind};

/// One BIG-IP object proposed for deletion.
pub struct CleanupCandidate {
    /// Stable object id, `{file}:{line}:{column}:{kind}:{name}`.
    pub node_id: String,
    /// The file it was read from.
    pub uri: String,
    /// tmsh module word.
    pub module: String,
    /// tmsh object-type word(s).
    pub object_type: String,
    /// Object full-path / identifier.
    pub full_path: String,
    /// Resolved registry kind.
    pub kind: Option<&'static str>,
    /// The `delete <module> <type> <path>` command.
    pub delete_command: String,
    /// Why it's a candidate.
    pub reason: String,
    /// Source span.
    pub range: Range,
}

/// Result of [`compute_cleanup`].
pub struct CleanupReport {
    /// Candidates in delete order: users before what they use.
    pub candidates: Vec<CleanupCandidate>,
    /// Kept object ids (reachable from a root), sorted.
    pub kept: Vec<String>,
    /// Root object ids, sorted.
    pub roots: Vec<String>,
    /// Per-kind candidate counts, in first-appearance order.
    pub summary: Vec<(String, usize)>,
    /// The rendered tmsh delete script.
    pub tmsh_script: String,
}

fn matches_keep_filter<S: BuildHasher>(
    stanza: &Stanza<'_>,
    keep_paths: &HashSet<String, S>,
    keep_partitions: &[String],
) -> bool {
    keep_paths.contains(&stanza.name)
        || keep_partitions
            .iter()
            .any(|prefix| stanza.name.starts_with(prefix))
}

/// What the control SDK stores on the device: the start of the name of its
/// locks, their holders, its fences and its records of generations.
const CONTROL_RECORDS: [&str; 5] = [
    "bigip_lock_",
    "bigip_held_",
    "bigip_fence_",
    "bigip_fences",
    "bigip_gen_",
];

/// Whether the control SDK owns the object. Its records are data groups. A copy
/// that it stages has the suffix `_g` and 12 hexadecimal digits, and the copy
/// before the current one has no user but is needed to go back.
fn is_of_control(kind: &str, name: &str) -> bool {
    let leaf = name.rsplit('/').next().unwrap_or(name);
    let copy = leaf.rsplit_once("_g").is_some_and(|(_, digest)| {
        digest.len() == 12 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    });
    copy || (kind.starts_with("ltm data-group")
        && CONTROL_RECORDS.iter().any(|start| leaf.starts_with(start)))
}

/// Compute the cleanup report over a view. `files` are the `(file, text)`
/// pairs that the view was read from.
#[must_use]
pub fn compute_cleanup<S: BuildHasher>(
    view: &View,
    files: &[(&str, &str)],
    keep_paths: &HashSet<String, S>,
    keep_partitions: &[String],
) -> CleanupReport {
    let sources = Sources::new(view, files);
    let stanzas = sources.stanzas();

    // Roots: every virtual and wide IP.
    let roots: Vec<Object<'_>> = stanzas
        .iter()
        .map(|stanza| stanza.object)
        .filter(|object| is_root_kind(object.kind()))
        .collect();

    let of_control = stanzas
        .iter()
        .filter(|stanza| is_of_control(stanza.object.kind().as_str(), &stanza.name))
        .map(|stanza| stanza.object);

    // Everything a root uses, through any link. A walk need not go past an
    // object that an earlier walk kept, since that walk went on from it.
    let mut kept: HashSet<Object<'_>> = HashSet::new();
    for root in roots.iter().copied().chain(of_control) {
        if !kept.insert(root) {
            continue;
        }
        let reached = root.walk(Direction::Uses, &|object| !kept.contains(&object), None);
        kept.extend(reached.into_iter().map(|found| found.object));
    }

    // Candidates: unreached, in ltm/gtm scope, deletable kind, not kept-filtered.
    // Settings such as `ltm persistence global-settings` have no path, and
    // BIG-IP does not delete them.
    let candidates: HashMap<NodeId, &Stanza<'_>> = stanzas
        .iter()
        .filter(|stanza| {
            !kept.contains(&stanza.object)
                && stanza.name.starts_with('/')
                && matches!(stanza.module.as_str(), "ltm" | "gtm")
                && is_deletable_kind(stanza.object.kind())
                && !matches_keep_filter(stanza, keep_paths, keep_partitions)
        })
        .map(|stanza| (stanza.object.id(), stanza))
        .collect();

    // The order of the links puts each object after what it uses, so its
    // reverse deletes users first.
    let order = order::objects(sources.view());
    let mut candidate_list = Vec::new();
    let mut summary_order: Vec<String> = Vec::new();
    let mut summary_counts: HashMap<String, usize> = HashMap::new();
    for id in order.objects.iter().rev() {
        let Some(stanza) = candidates.get(id) else {
            continue;
        };
        candidate_list.push(CleanupCandidate {
            node_id: stanza.id.clone(),
            uri: stanza.file.clone(),
            module: stanza.module.clone(),
            object_type: stanza.object_type.clone(),
            full_path: stanza.name.clone(),
            kind: stanza.kind,
            delete_command: format!(
                "delete {} {} {}",
                stanza.module, stanza.object_type, stanza.name
            ),
            reason: "not reachable from any virtual server / wide-IP".to_owned(),
            range: stanza.range,
        });
        let key = stanza.kind.unwrap_or("<unknown>").to_owned();
        if let Some(c) = summary_counts.get_mut(&key) {
            *c += 1;
        } else {
            summary_order.push(key.clone());
            summary_counts.insert(key, 1);
        }
    }
    let summary: Vec<(String, usize)> = summary_order
        .iter()
        .map(|k| (k.clone(), summary_counts[k]))
        .collect();

    let tmsh_script = format_tmsh_script(
        &candidate_list,
        &summary,
        roots.len(),
        &sources.file_names(),
    );

    let mut kept_ids: Vec<String> = kept
        .iter()
        .filter(|object| object.parent().is_none())
        .map(|object| sources.id(*object).to_owned())
        .collect();
    kept_ids.sort();
    let mut root_ids: Vec<String> = roots
        .iter()
        .map(|object| sources.id(*object).to_owned())
        .collect();
    root_ids.sort();

    CleanupReport {
        candidates: candidate_list,
        kept: kept_ids,
        roots: root_ids,
        summary,
        tmsh_script,
    }
}

fn format_tmsh_script(
    candidates: &[CleanupCandidate],
    summary: &[(String, usize)],
    root_count: usize,
    source_uris: &[String],
) -> String {
    let sources = if source_uris.is_empty() {
        "(none)".to_owned()
    } else {
        source_uris.join(", ")
    };
    if candidates.is_empty() {
        return format!(
            "# tcl-lsp BIG-IP cleanup\n# Sources: {sources}\n# Roots (kept): {root_count} virtual server(s) / wide-IP(s)\n# Candidates: none — no eligible candidates in the supplied graph; unknown kinds and kept objects are excluded.\n"
        );
    }
    let mut lines = vec![
        "# tcl-lsp BIG-IP cleanup".to_owned(),
        format!("# Sources: {sources}"),
        format!("# Roots (kept): {root_count} virtual server(s) / wide-IP(s)"),
        format!("# Candidates: {} unreferenced object(s)", candidates.len()),
    ];
    let mut sorted_summary = summary.to_vec();
    sorted_summary.sort_by(|a, b| a.0.cmp(&b.0));
    for (kind, count) in &sorted_summary {
        lines.push(format!("#   {kind}: {count}"));
    }
    lines.push("#".to_owned());
    lines.push("# Review each delete before running.  Order is reverse-".to_owned());
    lines.push("# topological: referencing objects are deleted before the".to_owned());
    lines.push("# objects they reference, so tmsh accepts each command in turn.".to_owned());
    lines.push(String::new());
    for candidate in candidates {
        lines.push(candidate.delete_command.clone());
    }
    lines.push(String::new());
    lines.join("\n")
}

/// 2-space-indented JSON, built
/// by hand for a deterministic key order.
#[must_use]
pub fn report_to_json(report: &CleanupReport) -> String {
    use std::fmt::Write as _;

    use crate::jsonfmt::json_string as q;
    let mut out = String::from("{\n  \"candidates\": [");
    for (i, c) in report.candidates.iter().enumerate() {
        out.push_str(if i == 0 { "\n" } else { ",\n" });
        let kind = c.kind.map_or_else(|| "null".to_owned(), q);
        let _ = write!(
            out,
            "    {{\n      \"nodeId\": {},\n      \"uri\": {},\n      \"module\": {},\n      \"objectType\": {},\n      \"fullPath\": {},\n      \"kind\": {kind},\n      \"deleteCommand\": {},\n      \"reason\": {},\n      \"range\": {{\n        \"start\": {{\n          \"line\": {},\n          \"character\": {}\n        }},\n        \"end\": {{\n          \"line\": {},\n          \"character\": {}\n        }}\n      }}\n    }}",
            q(&c.node_id),
            q(&c.uri),
            q(&c.module),
            q(&c.object_type),
            q(&c.full_path),
            q(&c.delete_command),
            q(&c.reason),
            c.range.start.line,
            c.range.start.character,
            c.range.end.line,
            c.range.end.character,
        );
    }
    out.push_str(if report.candidates.is_empty() {
        "],\n"
    } else {
        "\n  ],\n"
    });

    let str_list = |items: &[String]| -> String {
        if items.is_empty() {
            "[]".to_owned()
        } else {
            let inner: Vec<String> = items.iter().map(|s| format!("    {}", q(s))).collect();
            format!("[\n{}\n  ]", inner.join(",\n"))
        }
    };
    let _ = writeln!(out, "  \"kept\": {},", str_list(&report.kept));
    let _ = writeln!(out, "  \"roots\": {},", str_list(&report.roots));

    if report.summary.is_empty() {
        out.push_str("  \"summary\": {},\n");
    } else {
        let inner: Vec<String> = report
            .summary
            .iter()
            .map(|(k, v)| format!("    {}: {v}", q(k)))
            .collect();
        let _ = writeln!(out, "  \"summary\": {{\n{}\n  }},", inner.join(",\n"));
    }
    let _ = writeln!(out, "  \"tmshScript\": {}", q(&report.tmsh_script));
    out.push_str("}\n");
    out
}
