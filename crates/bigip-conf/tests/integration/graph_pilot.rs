// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Links in compound property values: `rules` / `policies` / `vlans` lists,
//! profile and persistence attachments, a `min 1 of` monitor rule, a SNAT
//! pool, a client SSL certificate key chain, and firewall rule source and
//! destination lists. The links match the expected set exactly.
//! Self-contained.

use bigip_conf::graph::export_graph;
use bigip_conf_tree::objects::read_view;

use super::graph_edges::edge_lines;

#[test]
fn graph_pilot_edges() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let source = std::fs::read_to_string(format!("{dir}/graph_pilot.conf")).expect("read config");
    let golden = std::fs::read_to_string(format!("{dir}/graph_pilot.golden.tsv")).expect("golden");
    let files = [("test://config", source.as_str())];
    let view = read_view("test", &files).expect("view").view;
    let export = export_graph(&view, &files, "json", &[], false, None).expect("export");

    let got = edge_lines(&export.text);
    let want: Vec<&str> = golden.lines().collect();
    assert_eq!(got, want, "graph edges differ from the expected set");

    let has = |needle: &str| got.iter().any(|edge| edge.contains(needle));
    assert!(has("\tpersist\tltm_persistence_cookie"), "persist");
    assert!(has("\tvlans\tnet_vlan"), "vlans");
    assert!(has("\tpolicies\tltm_policy"), "policies");
    assert!(
        has("\tmonitor\tltm_monitor_https"),
        "second monitor of a rule"
    );
    assert!(has("\tcert-key-chain\t"), "certificate key chain");
    assert!(
        has("\trules\tsecurity_firewall_address_list"),
        "firewall list"
    );
}
