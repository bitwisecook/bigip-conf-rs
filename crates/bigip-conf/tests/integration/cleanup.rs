// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Byte-stable fixtures for `compute_cleanup` (tmsh script + JSON), checked
//! against captured expected output across keep-filter variants, and the
//! order and reach of the cleanup on a small configuration.

use std::collections::HashSet;

use bigip_conf::cleanup::{compute_cleanup, report_to_json};
use bigip_conf_tree::objects::read_view;

fn check(name: &str, keep_paths: &[&str], keep_partitions: &[&str]) {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let source = std::fs::read_to_string(format!("{dir}/bigip.conf")).expect("read config");
    let files = [("test://config", source.as_str())];
    let view = read_view("test", &files).expect("view").view;

    let kp: HashSet<String> = keep_paths.iter().map(|s| (*s).to_owned()).collect();
    let parts: Vec<String> = keep_partitions.iter().map(|s| (*s).to_owned()).collect();
    let report = compute_cleanup(&view, &files, &kp, &parts);

    let mut tmsh = report.tmsh_script.clone();
    if !tmsh.ends_with('\n') {
        tmsh.push('\n');
    }
    let want_tmsh = std::fs::read_to_string(format!("{dir}/cleanup_{name}.tmsh.golden"))
        .expect("read tmsh golden");
    assert_eq!(
        tmsh, want_tmsh,
        "cleanup tmsh ({name}) differs from the expected fixture"
    );

    let json = report_to_json(&report);
    let want_json = std::fs::read_to_string(format!("{dir}/cleanup_{name}.json.golden"))
        .expect("read json golden");
    assert_eq!(
        json, want_json,
        "cleanup JSON ({name}) differs from the expected fixture"
    );
}

#[test]
fn cleanup() {
    check("default", &[], &["/Common/"]);
    check("nokeepcommon", &[], &[]);
    check("keeppath", &["/Common/unused_pool"], &[]);
}

/// A chain that no virtual server uses: an iRule names a pool and a data
/// group in its code, and the pool has a monitor and a member on a node. A
/// virtual server uses a persistence profile and a profile through their
/// properties, and an iRule that names a data group.
const UNUSED_CHAIN: &str = "ltm data-group internal /T/hosts {\n    type string\n}\n\
ltm monitor http /T/check {\n    interval 5\n}\n\
ltm node /T/n1 {\n    address 192.0.2.1\n}\n\
ltm pool /T/old {\n    members {\n        /T/n1:80 { }\n    }\n    monitor /T/check\n}\n\
ltm rule /T/route {\nwhen HTTP_REQUEST {\n    if { [class match [HTTP::host] equals /T/hosts] } {\n        pool /T/old\n    }\n}\n}\n\
ltm persistence cookie /T/sticky {\n    method insert\n}\n\
ltm profile http /T/web {\n    insert-xforwarded-for enabled\n}\n\
ltm data-group internal /T/allowed {\n    type string\n}\n\
ltm rule /T/gate {\nwhen HTTP_REQUEST {\n    if { [class match [HTTP::host] equals /T/allowed] } { return }\n}\n}\n\
ltm virtual /T/front {\n    destination /T/192.0.2.10:80\n    persist {\n        /T/sticky {\n            default yes\n        }\n    }\n    profiles {\n        /T/web { }\n    }\n    rules {\n        /T/gate\n    }\n}\n";

#[test]
fn cleanup_deletes_users_first_and_keeps_what_virtuals_use() {
    let files = [("bigip.conf", UNUSED_CHAIN)];
    let view = read_view("test", &files).expect("view").view;
    let report = compute_cleanup(&view, &files, &HashSet::<String>::new(), &[]);
    let order: Vec<&str> = report
        .candidates
        .iter()
        .map(|c| c.full_path.as_str())
        .collect();
    let at = |name: &str| {
        order
            .iter()
            .position(|n| *n == name)
            .unwrap_or_else(|| panic!("{name} is not a candidate: {order:?}"))
    };
    // A code link, a field link and a link of a pool member.
    assert!(at("/T/route") < at("/T/old"), "{order:?}");
    assert!(at("/T/route") < at("/T/hosts"), "{order:?}");
    assert!(at("/T/old") < at("/T/check"), "{order:?}");
    assert!(at("/T/old") < at("/T/n1"), "{order:?}");
    assert_eq!(order.len(), 5, "{order:?}");
    // Kept through properties (persist, profiles), a field (rules) and code.
    let kept: Vec<&str> = report
        .kept
        .iter()
        .map(|id| id.rsplit(':').next().unwrap_or_default())
        .collect();
    for name in ["/T/front", "/T/sticky", "/T/web", "/T/gate", "/T/allowed"] {
        assert!(kept.contains(&name), "{name} is not kept: {kept:?}");
    }
    assert_eq!(report.roots.len(), 1);
}

#[test]
fn cleanup_keeps_settings_and_what_the_control_sdk_stores() {
    let digest = "0123456789ab";
    let records = [
        "bigip_lock_a1",
        "bigip_held_a1_t",
        "bigip_fence_a1",
        "bigip_fences",
    ]
    .map(|name| format!("ltm data-group internal /T/{name} {{\n    type string\n}}\n"))
    .concat();
    let source = format!(
        "{records}ltm data-group internal /T/bigip_gen_a1 {{\n    records {{\n        previous {{\n            \
         data policy_g{digest}\n        }}\n    }}\n    type string\n}}\n\
         ltm data-group internal /T/bigip_owner {{\n    type string\n}}\n\
         ltm monitor http /T/check {{\n    interval 5\n}}\n\
         ltm pool /T/web_g{digest} {{\n    monitor /T/check\n}}\n\
         ltm pool /T/web_gone {{ }}\n\
         ltm persistence global-settings {{ }}\n\
         ltm default-node-monitor {{\n    rule none\n}}\n\
         ltm classification auto-update settings {{ }}\n\
         ltm global-settings connection {{ }}\n"
    );
    let files = [("bigip.conf", source.as_str())];
    let view = read_view("test", &files).expect("view").view;
    let report = compute_cleanup(&view, &files, &HashSet::<String>::new(), &[]);
    let mut deletes: Vec<&str> = report
        .candidates
        .iter()
        .map(|candidate| candidate.delete_command.as_str())
        .collect();
    deletes.sort_unstable();
    assert_eq!(
        deletes,
        [
            "delete ltm data-group internal /T/bigip_owner",
            "delete ltm pool /T/web_gone",
        ]
    );
}
