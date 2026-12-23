// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use bigip_conf::tmsh_emit::{DEFAULT_ORDER, emit_tmsh};
use bigip_conf_tree::parser::parse_bigip_conf;

#[test]
fn the_text_of_a_monitor_stays_as_the_source_has_it() {
    let source = r#"ltm monitor http /P/m {
    defaults-from /Common/http
    recv a\d+
    send "GET /\r\nHost: \"x\"\r\n"
}
"#;
    let config = parse_bigip_conf(source, "Common");
    let script = emit_tmsh(&config, source, &DEFAULT_ORDER, false).text;
    let expected = r#"tmsh create ltm monitor http /P/m { defaults-from /Common/http recv a\d+ send "GET /\r\nHost: \"x\"\r\n" }"#;
    assert!(script.contains(expected), "{script}");
}
