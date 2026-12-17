// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! The stanzas of a representative `bigip.conf`, as `compute_grep` reports
//! them: each one's identity, registry kind, header, source range and id
//! match a golden. Self-contained.

use bigip_conf::grep::{GrepArgs, compute_grep};
use bigip_conf_tree::objects::read_view;

#[test]
fn graph_nodes() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let source = std::fs::read_to_string(format!("{dir}/bigip.conf")).expect("read config");
    let golden = std::fs::read_to_string(format!("{dir}/graph_nodes.golden.tsv")).expect("golden");
    let files = [("test://config", source.as_str())];
    let view = read_view("test", &files).expect("view").view;

    // An empty pattern matches every name.
    let args = GrepArgs {
        pattern: "",
        recurse: false,
        max_nodes: 10_000,
        ..GrepArgs::default()
    };
    let mut objects = compute_grep(&view, &files, &args).expect("grep").seeds;
    objects.sort_by_key(|o| (o.range.start.line, o.range.start.character));

    let expected: Vec<&str> = golden.lines().collect();
    assert_eq!(objects.len(), expected.len(), "object count differs");

    for (object, want) in objects.iter().zip(expected) {
        let f: Vec<&str> = want.split('\t').collect();
        let got = [
            object.module.clone(),
            object.object_type.clone(),
            object.full_path.clone(),
            object.kind.clone().unwrap_or_else(|| "-".to_owned()),
            object.header.clone(),
            object.range.start.line.to_string(),
            object.range.start.character.to_string(),
            object.range.end.line.to_string(),
            object.range.end.character.to_string(),
            object.node_id.clone(),
        ];
        assert_eq!(
            got.as_slice(),
            f.as_slice(),
            "object mismatch for {:?}",
            object.node_id
        );
        // The body is the text between the outer braces.
        let text = &source[source.find(&object.header).expect("header")..];
        assert!(text[object.header.len()..].trim_start().starts_with('{'));
        assert!(text.contains(&object.body));
    }
}
