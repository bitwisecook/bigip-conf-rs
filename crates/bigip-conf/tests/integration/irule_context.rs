// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Tests for iRule context resolution that require the executable inventory.

use bigip_conf::irule_context::build_irule_context;
use bigip_conf::model::ModelObject;
use bigip_conf::parser::parse_bigip_conf;

#[test]
fn context_resolves_data_group_in_braced_expression_command() {
    let source = concat!(
        "ltm data-group internal /Common/braced_dg {\n",
        "    type string\n",
        "    records { host { } }\n",
        "}\n",
        "ltm rule /Common/braced_expr {\n",
        "    when HTTP_REQUEST {\n",
        "        if {[class match [HTTP::host] equals /Common/braced_dg]} {\n",
        "            pool /Common/selected_pool\n",
        "        }\n",
        "    }\n",
        "}\n",
    );
    let config = parse_bigip_conf(source, "Common");
    let rule = config
        .objects
        .iter()
        .find_map(|placed| match &placed.object {
            ModelObject::Rule(rule) => Some(rule),
            _ => None,
        })
        .expect("the fixture has its iRule");
    let registry = tcl_registry::model::ingress::static_context_for_profile(
        tcl_dialect::DialectProfile::irules(),
    )
    .commands();
    let bundle = build_irule_context(rule, &config, false, Some(source), registry);

    assert_eq!(
        bundle
            .data_groups
            .iter()
            .map(|data_group| data_group.full_path.as_str())
            .collect::<Vec<_>>(),
        ["/Common/braced_dg"],
    );
}
