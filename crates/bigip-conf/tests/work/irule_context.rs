// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use bigip_conf::irule_context::*;
use bigip_conf::model::ModelObject;

#[test]
fn transitive_context_includes_pool_and_member_monitors() {
    let source = r#"
ltm rule /Tenant/select_pool { when HTTP_REQUEST { pool /Tenant/web } }
ltm monitor https /Common/custom { }
ltm monitor https /Tenant/custom { }
ltm monitor http /Common/http { }
ltm monitor tcp /Common/tcp { }
ltm pool /Tenant/web {
    monitor "custom and /Common/http"
    members {
        /Tenant/node:80 { monitor min 1 of { /Common/tcp /Tenant/missing } }
    }
}
"#;
    let cfg = bigip_conf::parser::parse_bigip_conf(source, "Common");
    let rule = cfg
        .objects
        .iter()
        .find_map(|placed| match &placed.object {
            ModelObject::Rule(rule) => Some(rule),
            _ => None,
        })
        .unwrap();
    let registry = tcl_registry::model::static_context_for("f5-irules").commands();
    let bundle = build_irule_context(rule, &cfg, true, Some(source), registry);
    let monitors: Vec<_> = bundle
        .monitors
        .iter()
        .map(|monitor| monitor.full_path.as_str())
        .collect();
    assert_eq!(monitors, ["/Tenant/custom", "/Common/http", "/Common/tcp"]);
    assert_eq!(
        bundle.unresolved,
        [("monitor".to_owned(), vec!["/Tenant/missing".to_owned()])]
    );
}
