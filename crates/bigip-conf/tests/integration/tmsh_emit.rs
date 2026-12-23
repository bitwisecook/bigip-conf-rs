// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::process::Command;

use bigip_conf::tmsh_emit::{DEFAULT_ORDER, emit_tmsh};
use bigip_conf_tree::parser::parse_bigip_conf;

/// The words that tmsh gets when bash runs the script.
fn words(script: &str) -> Vec<String> {
    let script = format!("tmsh() {{ printf '%s\\0' \"$@\"; }}\n{script}");
    let output = Command::new("bash").arg("-c").arg(script).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    text.split_terminator('\0').map(str::to_owned).collect()
}

#[test]
fn tmsh_gets_the_text_of_a_monitor_as_the_source_has_it() {
    let send = r#""GET /$HOME/`id` it's\r\nHost: \"x\"\r\n""#;
    let source = format!(
        "ltm monitor http /P/m {{\n    defaults-from /Common/http\n    recv a\\d+\n    send {send}\n}}\n"
    );
    let config = parse_bigip_conf(&source, "Common");
    let script = emit_tmsh(&config, &source, &DEFAULT_ORDER, false).text;
    let words = words(&script);
    let start = words.iter().position(|w| w == "defaults-from").unwrap();
    assert_eq!(
        words[start..],
        [
            "defaults-from",
            "/Common/http",
            "recv",
            r"a\d+",
            "send",
            send,
            "}"
        ],
        "{script}"
    );
}
