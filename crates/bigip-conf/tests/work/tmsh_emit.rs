// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Public TMSH configuration emission contracts.

use bigip_conf::parser::parse_bigip_conf;
use bigip_conf::tmsh_emit::{emit_tmsh, emit_tmsh_delta};

#[test]
fn full_emission_uses_dependency_order_and_exact_include_membership() {
    let source = r"
ltm pool /Common/pool { }
ltm node /Common/node { }
ltm rule /Common/rule { when CLIENT_ACCEPTED { return } }
";
    let config = parse_bigip_conf(source, "Common");
    let script = emit_tmsh(
        &config,
        source,
        &["pool", "Node", "pool", "node", "ltm rule"],
        false,
    );
    assert_eq!(
        script.text,
        concat!(
            "tmsh create ltm node /Common/node\n",
            "tmsh create ltm pool /Common/pool\n",
        ),
    );
    assert_eq!(script.command_count, 2);
}

#[test]
fn delta_keeps_pool_member_changes_and_reverse_include_order() {
    let old = r"
ltm pool /Common/keep {
    members {
        /Common/one:80 {
            address 192.0.2.1
        }
    }
}
ltm pool /Common/old_pool { }
ltm node /Common/old_node { }
";
    let new = r"
ltm pool /Common/new_pool { }
ltm pool /Common/keep {
    members {
        /Common/one:80 {
            address 192.0.2.1
        }
        /Common/two:80 {
            address 192.0.2.2
        }
    }
}
ltm node /Common/new_node { }
";
    let old_config = parse_bigip_conf(old, "Common");
    let new_config = parse_bigip_conf(new, "Common");
    let script = emit_tmsh_delta(
        &old_config,
        &new_config,
        old,
        new,
        &["pool", "unknown", "node", "pool"],
    );
    assert_eq!(
        script.text,
        concat!(
            "tmsh modify ltm pool /Common/keep members add { /Common/two:80 { address 192.0.2.2 } }\n",
            "tmsh delete ltm pool /Common/old_pool\n",
            "tmsh delete ltm node /Common/old_node\n",
            "tmsh delete ltm pool /Common/old_pool\n",
            "tmsh create ltm node /Common/new_node\n",
            "tmsh create ltm pool /Common/new_pool\n",
        ),
    );
    assert_eq!(script.command_count, 6);
}
