// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use bigip_conf::{parser::parse_bigip_conf, wireshark_profile::build_wireshark_profile};

#[test]
fn irule_services_read_literal_endpoints_with_route_domains() {
    let source = "ltm rule /Common/r { when CLIENT_ACCEPTED { node 192.0.2.53:80; pool /Common/probe member 2001:db8::53%2 443; snat 192.0.2.54%2 8080 } }";
    let profile =
        build_wireshark_profile(&[(parse_bigip_conf(source, "Common"), source.to_owned())]);
    let ports: Vec<_> = profile
        .services
        .iter()
        .filter(|(name, _, _)| name.contains("irule"))
        .map(|(_, port, _)| *port)
        .collect();
    assert_eq!(ports, [80, 443, 8080]);
}
