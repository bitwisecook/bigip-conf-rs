// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Every link of a realistic `bigip.conf`, as the graph export gives it: the
//! fields that the model describes, names in other properties, and the names
//! that commands in iRules code give. The links match the expected set
//! exactly. Self-contained.

use bigip_conf::graph::export_graph;
use bigip_conf_tree::objects::read_view;

/// The edges of a JSON export, one `source\ttarget\tfield\tkind` line each.
pub(crate) fn edge_lines(json: &str) -> Vec<String> {
    let value: serde_json::Value = serde_json::from_str(json).expect("json");
    let edges = value["edges"].as_array().expect("edges");
    edges
        .iter()
        .map(|edge| {
            let field = |key: &str| edge[key].as_str().expect("string").to_owned();
            format!(
                "{}\t{}\t{}\t{}",
                field("source"),
                field("target"),
                field("viaProperty"),
                field("viaKind")
            )
        })
        .collect()
}

#[test]
fn graph_edges() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let source = std::fs::read_to_string(format!("{dir}/bigip.conf")).expect("read config");
    let golden = std::fs::read_to_string(format!("{dir}/graph_edges.golden.tsv")).expect("golden");
    let files = [("test://config", source.as_str())];
    let view = read_view("test", &files).expect("view").view;
    let export = export_graph(&view, &files, "json", &[], false, None).expect("export");

    let got = edge_lines(&export.text);
    let want: Vec<&str> = golden.lines().collect();
    assert_eq!(got, want, "graph edges differ from the expected set");

    let has = |needle: &str| got.iter().any(|edge| edge.contains(needle));
    // A described field, a part's field, properties, and iRules code.
    assert!(has(
        "/Common/www_vs\ttest://config:66:0:ltm pool:/Common/web_pool\tdefault-pool\t"
    ));
    assert!(has("\tmembers.node\tltm_node"));
    assert!(has("\tprofiles\tltm_profile_http"));
    assert!(has("\tpersist\tltm_persistence_cookie"));
    assert!(has("\tsource-address-translation\tltm_snatpool"));
    assert!(has("\tirule:pool\tltm_pool"));
    assert!(has("\tirule:class\tltm_data_group_internal"));
}
