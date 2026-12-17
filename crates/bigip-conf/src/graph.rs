// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The objects of a view as stanzas of configuration text, and the export of
//! their links as DOT, JSON or Mermaid (powers `f5 graph`).
//!
//! A stanza is an object that is not part of another. A part, such as a pool
//! member, belongs to the stanza of its owner, and its links count as links of
//! that stanza. The id of a stanza is `{file}:{line}:{column}:{kind}:{name}`,
//! with the 0-based line and column of the first byte of its header.

use std::collections::{HashMap, HashSet};

use bigip_object::graph::NodeId;
use bigip_object::{Direction, Kind, Object, Reached, Via, View};
use tcl_lexer::LineIndex;
use tcl_registry::bigip::default_registry;

use crate::BigipError;
use crate::range::Range;

/// The kind of the registry for a kind of the view, such as `ltm_pool` for
/// `ltm pool`, or `None` if the registry does not know it.
#[must_use]
pub fn registry_kind(kind: &Kind) -> Option<&'static str> {
    let (module, object_type) = split_kind(kind);
    default_registry().kind_for_header(module, object_type)
}

/// The module word and the object type of a kind: `ltm` and `monitor http`.
pub(crate) fn split_kind(kind: &Kind) -> (&str, &str) {
    kind.as_str().split_once(' ').unwrap_or((kind.as_str(), ""))
}

/// The object that is not part of another: the object itself, or its owner.
#[must_use]
pub fn top(object: Object<'_>) -> Object<'_> {
    let mut top = object;
    while let Some(owner) = top.parent() {
        top = owner;
    }
    top
}

/// The steps of a walk that follow a link, not counting the steps between
/// an owner and a part.
fn link_steps(reached: &Reached<'_>) -> usize {
    reached
        .path
        .iter()
        .filter(|hop| hop.field.is_some())
        .count()
}

/// One stanza, with its place in the text it was read from.
#[derive(Debug, Clone)]
pub(crate) struct Stanza<'v> {
    /// The object.
    pub(crate) object: Object<'v>,
    /// `{file}:{line}:{column}:{kind}:{name}`.
    pub(crate) id: String,
    /// The file it was read from, or empty.
    pub(crate) file: String,
    /// The module word, such as `ltm`.
    pub(crate) module: String,
    /// The object type, such as `monitor http`.
    pub(crate) object_type: String,
    /// The full name, or empty for an object without one.
    pub(crate) name: String,
    /// The kind of the registry.
    pub(crate) kind: Option<&'static str>,
    /// The header, without the opening brace.
    pub(crate) header: String,
    /// The text between the outer braces.
    pub(crate) body: String,
    /// From the first byte of the header to the closing brace.
    pub(crate) range: Range,
}

/// One link between two stanzas.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Edge {
    /// The id of the stanza that uses the target.
    pub(crate) source: String,
    /// The id of the stanza it uses.
    pub(crate) target: String,
    /// The field of the link. A link of a part has the path from the owner,
    /// such as `members.node`; a command in iRules code is `irule:<command>`.
    pub(crate) field: String,
    /// The registry kind of the target, or its kind if the registry does not
    /// know it.
    pub(crate) target_kind: String,
}

struct SourceFile<'a> {
    name: &'a str,
    text: &'a str,
    lines: LineIndex,
}

/// A view and the text of each file it was read from.
pub(crate) struct Sources<'a> {
    view: &'a View,
    files: Vec<SourceFile<'a>>,
    ids: HashMap<NodeId, String>,
}

impl<'a> Sources<'a> {
    /// `files` are the `(file, text)` pairs that the view was read from.
    pub(crate) fn new(view: &'a View, files: &[(&'a str, &'a str)]) -> Self {
        let files = files
            .iter()
            .map(|(name, text)| SourceFile {
                name,
                text,
                lines: LineIndex::new(text),
            })
            .collect();
        let mut sources = Self {
            view,
            files,
            ids: HashMap::new(),
        };
        let ids = view
            .objects()
            .filter(|object| object.parent().is_none())
            .map(|object| (object.id(), sources.stanza(object).id))
            .collect();
        sources.ids = ids;
        sources
    }

    /// The view.
    pub(crate) fn view(&self) -> &'a View {
        self.view
    }

    /// The file names, sorted.
    pub(crate) fn file_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.files.iter().map(|f| f.name.to_owned()).collect();
        names.sort();
        names
    }

    fn file(&self, object: Object<'_>) -> Option<(usize, &SourceFile<'a>)> {
        let span = object.span()?;
        match span.file.as_deref() {
            Some(name) => self.files.iter().enumerate().find(|(_, f)| f.name == name),
            None if self.files.len() == 1 => Some((0, &self.files[0])),
            None => None,
        }
    }

    /// Every stanza, in the order of the files and then of the text.
    pub(crate) fn stanzas(&self) -> Vec<Stanza<'a>> {
        let mut tops: Vec<Object<'a>> = self
            .view
            .objects()
            .filter(|object| object.parent().is_none())
            .collect();
        tops.sort_by_key(|object| self.place(*object));
        tops.into_iter().map(|object| self.stanza(object)).collect()
    }

    /// Where an object is: its file and first byte. Objects without a place
    /// come last.
    pub(crate) fn place(&self, object: Object<'_>) -> (usize, usize) {
        let start = object.span().map_or(usize::MAX, |span| span.start);
        let file = self.file(object).map_or(usize::MAX, |(index, _)| index);
        (file, start)
    }

    /// The id of the stanza of an object.
    pub(crate) fn id(&self, object: Object<'_>) -> &str {
        self.ids.get(&top(object).id()).map_or("", String::as_str)
    }

    /// The stanza of an object that is not part of another.
    pub(crate) fn stanza(&self, object: Object<'a>) -> Stanza<'a> {
        let kind = object.kind();
        let (module, object_type) = split_kind(kind);
        let name = object.name().unwrap_or_default().to_owned();
        let found = self.file(object).zip(object.span());
        let (file, header, body, range) = match found {
            Some(((_, file), span)) => {
                let text = file.text.get(span.start..span.end).unwrap_or_default();
                let (header, body) = split_stanza(text);
                let last = span.end.saturating_sub(1).max(span.start);
                let range = Range::from_offsets(file.text, &file.lines, span.start, last);
                (file.name.to_owned(), header, body, range)
            }
            None => (
                String::new(),
                kind.to_string(),
                String::new(),
                Range::zero(),
            ),
        };
        let id = format!(
            "{file}:{}:{}:{kind}:{name}",
            range.start.line, range.start.character
        );
        Stanza {
            object,
            id,
            file,
            module: module.to_owned(),
            object_type: object_type.to_owned(),
            name,
            kind: registry_kind(kind),
            header,
            body,
            range,
        }
    }

    /// Every link of a stanza and its parts to another stanza, in the order of
    /// the source.
    pub(crate) fn edges(&self, stanza: Object<'_>) -> Vec<Edge> {
        let mut edges = vec![];
        let mut stack = vec![(stanza, String::new())];
        while let Some((object, prefix)) = stack.pop() {
            for link in object.links() {
                let Ok(target) = link.target else { continue };
                let target = top(target);
                if target == stanza {
                    continue;
                }
                let field = match link.via {
                    Via::Code => format!("irule:{}", link.field),
                    Via::Field | Via::Text => format!("{prefix}{}", link.field),
                };
                let target_kind = registry_kind(target.kind())
                    .map_or_else(|| target.kind().to_string(), str::to_owned);
                let edge = Edge {
                    source: self.id(stanza).to_owned(),
                    target: self.id(target).to_owned(),
                    field,
                    target_kind,
                };
                if !edges.contains(&edge) {
                    edges.push(edge);
                }
            }
            let parts: Vec<_> = object.parts().collect();
            for part in parts.into_iter().rev() {
                let word = part.kind().as_str().rsplit(' ').next().unwrap_or_default();
                stack.push((part, format!("{prefix}{word}.")));
            }
        }
        edges
    }
}

/// The stanzas that a walk from `start` reaches, each once with the fewest
/// links to it, in the order the walk reached them. The start is not among
/// them. `max_depth` counts links, not the steps between an owner and its
/// parts.
pub(crate) fn reach<'a>(
    start: Object<'a>,
    direction: Direction,
    max_depth: Option<usize>,
) -> Vec<(Object<'a>, usize)> {
    // A link from or to a part takes two steps: one between the owner and
    // the part, and the link.
    let limit = max_depth.map(|depth| depth.saturating_mul(2));
    let mut found: Vec<(Object<'a>, usize)> = vec![];
    let mut index: HashMap<Object<'a>, usize> = HashMap::new();
    for reached in start.walk(direction, &|_| true, limit) {
        let depth = link_steps(&reached);
        if max_depth.is_some_and(|max| depth > max) {
            continue;
        }
        let object = top(reached.object);
        if object == start {
            continue;
        }
        if let Some(&at) = index.get(&object) {
            found[at].1 = found[at].1.min(depth);
        } else {
            index.insert(object, found.len());
            found.push((object, depth));
        }
    }
    found
}

/// The header and the body of the text of a stanza.
fn split_stanza(text: &str) -> (String, String) {
    let mut quoted = false;
    let mut escaped = false;
    let mut brace = None;
    for (at, c) in text.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => quoted = !quoted,
            '{' if !quoted => {
                brace = Some(at);
                break;
            }
            _ => {}
        }
    }
    let Some(brace) = brace else {
        return (text.trim_end().to_owned(), String::new());
    };
    let header = text[..brace].trim_end().to_owned();
    let rest = &text[brace + 1..];
    let body = rest.strip_suffix('}').unwrap_or(rest).to_owned();
    (header, body)
}

/// A serialised graph plus its node and edge counts.
pub struct GraphExport {
    /// The requested format (`"dot"` / `"json"` / `"mermaid"`).
    pub fmt: String,
    /// The serialised graph text.
    pub text: String,
    /// Number of nodes emitted.
    pub node_count: usize,
    /// Number of edges emitted.
    pub edge_count: usize,
}

/// The supported `f5 graph` formats.
pub const GRAPH_FORMATS: [&str; 3] = [
    GraphFormat::Dot.as_str(),
    GraphFormat::Json.as_str(),
    GraphFormat::Mermaid.as_str(),
];

/// The output formats of `f5 graph`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GraphFormat {
    Dot,
    Json,
    Mermaid,
}

impl GraphFormat {
    /// The spelling of the format on the command line.
    const fn as_str(self) -> &'static str {
        match self {
            GraphFormat::Dot => "dot",
            GraphFormat::Json => "json",
            GraphFormat::Mermaid => "mermaid",
        }
    }
}

impl std::str::FromStr for GraphFormat {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "dot" => Ok(GraphFormat::Dot),
            "json" => Ok(GraphFormat::Json),
            "mermaid" => Ok(GraphFormat::Mermaid),
            _ => Err(()),
        }
    }
}

/// Serialise the stanzas of a view and their links to `fmt`. With `seeds`,
/// only the stanzas with those names and what a walk from them reaches: what
/// they use, or with `reverse` what uses them, up to `max_depth` links.
/// `files` are the `(file, text)` pairs that the view was read from.
///
/// # Errors
/// Returns [`BigipError::Graph`] when `fmt` is not one of [`GRAPH_FORMATS`].
pub fn export_graph(
    view: &View,
    files: &[(&str, &str)],
    fmt: &str,
    seeds: &[String],
    reverse: bool,
    max_depth: Option<usize>,
) -> Result<GraphExport, BigipError> {
    let Ok(format) = fmt.parse::<GraphFormat>() else {
        return Err(BigipError::graph(format!(
            "unknown graph format {fmt:?} (expected one of {GRAPH_FORMATS:?})"
        )));
    };
    let sources = Sources::new(view, files);
    let kept = keep(&sources, seeds, reverse, max_depth);
    let kept_ids: HashSet<&str> = kept.iter().map(|s| s.id.as_str()).collect();
    let edges: Vec<Edge> = kept
        .iter()
        .flat_map(|stanza| sources.edges(stanza.object))
        .filter(|edge| kept_ids.contains(edge.target.as_str()))
        .collect();
    let text = match format {
        GraphFormat::Dot => to_dot(&kept, &edges),
        GraphFormat::Json => to_json(&kept, &edges),
        GraphFormat::Mermaid => to_mermaid(&kept, &edges),
    };
    Ok(GraphExport {
        fmt: fmt.to_owned(),
        text,
        node_count: kept.len(),
        edge_count: edges.len(),
    })
}

/// The stanzas to export: every one without seeds, else the seeds and what a
/// walk from them reaches, in the order they were reached.
fn keep<'a>(
    sources: &Sources<'a>,
    seeds: &[String],
    reverse: bool,
    max_depth: Option<usize>,
) -> Vec<Stanza<'a>> {
    let stanzas = sources.stanzas();
    if seeds.is_empty() {
        return stanzas;
    }
    let mut starts: Vec<Object<'a>> = vec![];
    for seed in seeds {
        for stanza in stanzas.iter().filter(|s| &s.name == seed) {
            if !starts.contains(&stanza.object) {
                starts.push(stanza.object);
            }
        }
    }
    let direction = if reverse {
        Direction::UsedBy
    } else {
        Direction::Uses
    };
    let mut order = starts.clone();
    let mut seen: HashSet<Object<'a>> = starts.iter().copied().collect();
    for start in &starts {
        for (object, _) in reach(*start, direction, max_depth) {
            if seen.insert(object) {
                order.push(object);
            }
        }
    }
    order
        .into_iter()
        .map(|object| sources.stanza(object))
        .collect()
}

/// A DOT-safe node id: `n_` + each non-alphanumeric char replaced by `_`.
fn safe_id(node_id: &str) -> String {
    let mut s = String::with_capacity(node_id.len() + 2);
    s.push_str("n_");
    for c in node_id.chars() {
        s.push(if c.is_alphanumeric() { c } else { '_' });
    }
    s
}

fn node_label(stanza: &Stanza<'_>) -> String {
    let head = stanza.kind.unwrap_or(stanza.object_type.as_str());
    format!("{head}\\n{}", stanza.name)
}

fn to_dot(nodes: &[Stanza<'_>], edges: &[Edge]) -> String {
    let mut lines = vec![
        "digraph bigip {".to_owned(),
        "  rankdir=LR;".to_owned(),
        "  node [shape=box, fontname=\"monospace\"];".to_owned(),
    ];
    for node in nodes {
        lines.push(format!(
            "  {} [label=\"{}\"];",
            safe_id(&node.id),
            node_label(node)
        ));
    }
    for edge in edges {
        lines.push(format!(
            "  {} -> {} [label=\"{}\"];",
            safe_id(&edge.source),
            safe_id(&edge.target),
            edge.target_kind
        ));
    }
    lines.push("}".to_owned());
    lines.join("\n") + "\n"
}

fn to_mermaid(nodes: &[Stanza<'_>], edges: &[Edge]) -> String {
    let mut lines = vec!["graph LR".to_owned()];
    for node in nodes {
        let label = node.name.replace('"', "'");
        lines.push(format!("  {}[\"{label}\"]", safe_id(&node.id)));
    }
    for edge in edges {
        lines.push(format!(
            "  {} -->|{}| {}",
            safe_id(&edge.source),
            edge.target_kind,
            safe_id(&edge.target)
        ));
    }
    lines.join("\n") + "\n"
}

/// 2-space-indented JSON, built by hand for a fixed key order.
fn to_json(nodes: &[Stanza<'_>], edges: &[Edge]) -> String {
    use std::fmt::Write as _;

    use crate::jsonfmt::json_string as q;
    let mut out = String::from("{\n  \"nodes\": [");
    for (i, node) in nodes.iter().enumerate() {
        out.push_str(if i == 0 { "\n" } else { ",\n" });
        let kind = node.kind.map_or_else(|| "null".to_owned(), q);
        let _ = write!(
            out,
            "    {{\n      \"id\": {},\n      \"module\": {},\n      \"objectType\": {},\n      \"identifier\": {},\n      \"kind\": {kind},\n      \"uri\": {}\n    }}",
            q(&node.id),
            q(&node.module),
            q(&node.object_type),
            q(&node.name),
            q(&node.file),
        );
    }
    out.push_str(if nodes.is_empty() { "],\n" } else { "\n  ],\n" });

    out.push_str("  \"edges\": [");
    for (i, edge) in edges.iter().enumerate() {
        out.push_str(if i == 0 { "\n" } else { ",\n" });
        let _ = write!(
            out,
            "    {{\n      \"source\": {},\n      \"target\": {},\n      \"viaProperty\": {},\n      \"viaKind\": {}\n    }}",
            q(&edge.source),
            q(&edge.target),
            q(&edge.field),
            q(&edge.target_kind),
        );
    }
    out.push_str(if edges.is_empty() { "]\n" } else { "\n  ]\n" });
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::split_stanza;

    #[test]
    fn a_stanza_splits_at_the_first_brace_outside_quotes() {
        let (header, body) = split_stanza("ltm pool \"/A/a{b\" {\n    x y\n}");
        assert_eq!(header, "ltm pool \"/A/a{b\"");
        assert_eq!(body, "\n    x y\n");
    }
}
