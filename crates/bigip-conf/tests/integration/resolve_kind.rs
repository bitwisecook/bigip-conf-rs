// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Name lookup in a view: a broad set of `(kind, reference)` probes over a
//! representative `bigip.conf` each finds the object on the expected line of
//! the source, or nothing. A short name is looked up in `/Common`.
//! Self-contained.

use bigip_conf_tree::objects::read_view;
use bigip_object::name::candidates;
use bigip_object::{Kind, ObjectRef};
use tcl_registry::bigip::default_registry;

/// The kinds of the view for a registry kind, or for a bare object type.
fn kinds(kind: &str) -> Vec<Kind> {
    match default_registry().get(kind) {
        Some(spec) => spec
            .header_types
            .iter()
            .map(|(module, object_type)| Kind::new(&format!("{module} {object_type}")))
            .collect(),
        None => vec![Kind::new(&format!("ltm {kind}"))],
    }
}

#[test]
fn resolve_kind() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let source = std::fs::read_to_string(format!("{dir}/bigip.conf")).expect("read config");
    let golden = std::fs::read_to_string(format!("{dir}/resolve_kind.golden.tsv")).expect("golden");
    let files = [("test://config", source.as_str())];
    let view = read_view("test", &files).expect("view").view;

    let mut checked = 0usize;
    for line in golden.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let (kind, reference) = (f[0], f[1]);
        // The golden gives `file|start line,start column,end line,end column`.
        let want = f[3].split(',').next().unwrap_or_default();

        let found = candidates(reference, "/Common")
            .into_iter()
            .find_map(|name| {
                kinds(kind)
                    .into_iter()
                    .find_map(|kind| view.get(&ObjectRef::new(kind, &name)))
            });
        let got = match found.and_then(|object| object.span().cloned()) {
            None => "-".to_owned(),
            Some(span) => {
                let line = source[..span.start].matches('\n').count();
                format!("{}|{line}", span.file.as_deref().unwrap_or_default())
            }
        };
        assert_eq!(got, want, "lookup of {kind} {reference:?}");
        checked += 1;
    }
    assert!(checked > 50, "golden unexpectedly small: {checked}");
}
