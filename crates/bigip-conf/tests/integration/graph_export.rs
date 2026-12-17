// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Byte-stable fixtures for `export_graph` (DOT / JSON / Mermaid), checked
//! against captured expected output on a fixture (so the serialised text
//! matches exactly).

use bigip_conf::graph::export_graph;
use bigip_conf_tree::objects::read_view;

fn source() -> String {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    std::fs::read_to_string(format!("{dir}/graph_export.conf")).expect("read config")
}

#[test]
fn graph_export() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let source = source();
    let files = [("test://config", source.as_str())];
    let view = read_view("test", &files).expect("view").view;

    for fmt in ["dot", "json", "mermaid"] {
        let want = std::fs::read_to_string(format!("{dir}/graph_export.{fmt}.golden"))
            .expect("read golden");
        let export = export_graph(&view, &files, fmt, &[], false, None).expect("export");
        assert_eq!(
            export.text, want,
            "{fmt} export differs from the expected fixture"
        );
        assert_eq!(export.node_count, 5, "{fmt} node_count");
        // The pool's monitor, the nodes of its two members, and the virtual's pool.
        assert_eq!(export.edge_count, 4, "{fmt} edge_count");
    }
}

#[test]
fn graph_export_seeded_subgraph() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let source = source();
    let files = [("test://config", source.as_str())];
    let view = read_view("test", &files).expect("view").view;

    // One link from the virtual: the virtual and its pool, in walk order.
    let seeds = ["/Common/web_vs".to_owned()];
    let export = export_graph(&view, &files, "json", &seeds, false, Some(1)).expect("export");
    let want = std::fs::read_to_string(format!("{dir}/graph_export_seed.json.golden"))
        .expect("read golden");
    assert_eq!(
        export.text, want,
        "seeded subgraph export differs from the expected fixture"
    );
    assert_eq!(export.node_count, 2);
    assert_eq!(export.edge_count, 1);

    // Two links reach the monitor, and the nodes through the pool's members.
    let export = export_graph(&view, &files, "json", &seeds, false, Some(2)).expect("export");
    assert_eq!(export.node_count, 5);

    // In reverse, a node leads back to the pool and the virtual.
    let seeds = ["/Common/web1".to_owned()];
    let export = export_graph(&view, &files, "mermaid", &seeds, true, None).expect("export");
    assert_eq!(export.node_count, 3);
    assert!(
        export.text.contains("[\"/Common/web_vs\"]"),
        "{}",
        export.text
    );
}

#[test]
fn graph_export_rejects_unknown_format() {
    let view = read_view("test", &[]).expect("view").view;
    assert!(export_graph(&view, &[], "svg", &[], false, None).is_err());
}
