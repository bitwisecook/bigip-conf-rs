// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Byte-stable fixtures for `compute_stats` (text report + JSON), checked
//! against captured expected output on a realistic `bigip.conf`. Self-contained.

use bigip_conf::stats::{compute_stats, report_to_json};
use bigip_conf_tree::objects::read_view;

#[test]
fn stats() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let source = std::fs::read_to_string(format!("{dir}/bigip.conf")).expect("read config");
    let files = [("test://config", source.as_str())];
    let view = read_view("test", &files).expect("view").view;

    for top in [10usize, 3] {
        let report = compute_stats(&view, &files, top);

        let mut text = report.text_report.clone();
        if !text.ends_with('\n') {
            text.push('\n');
        }
        let want_text = std::fs::read_to_string(format!("{dir}/stats_top{top}.txt.golden"))
            .expect("read text golden");
        assert_eq!(
            text, want_text,
            "stats text (top {top}) differs from the expected fixture"
        );

        let json = report_to_json(&report) + "\n";
        let want_json = std::fs::read_to_string(format!("{dir}/stats_top{top}.json.golden"))
            .expect("read json golden");
        assert_eq!(
            json, want_json,
            "stats JSON (top {top}) differs from the expected fixture"
        );
    }
}
