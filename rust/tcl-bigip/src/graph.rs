// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! BIG-IP object graph compatibility API.

pub use bigip_conf_tree::graph::*;

use crate::BigipError;

/// Serialise the graph, optionally filtering to the subgraph reachable from the
/// given seeds. Set `reverse` to walk incoming references.
///
/// # Errors
/// Returns [`BigipError::Graph`] when the format is unsupported.
pub fn export_graph(
    graph: &ObjectGraph,
    fmt: &str,
    seeds: &[String],
    reverse: bool,
    max_depth: Option<usize>,
) -> Result<GraphExport, BigipError> {
    bigip_conf_tree::graph::export_graph(graph, fmt, seeds, reverse, max_depth)
        .map_err(|error| BigipError::graph(error.to_string()))
}
