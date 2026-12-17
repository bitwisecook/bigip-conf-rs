// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Linked objects around one or more places in configuration text.
//!
//! Given cursor offsets, the harness finds the object that holds each offset
//! (by its span in that file) and walks the view from those roots in both
//! directions, what they use and what uses them, to a number of links. It
//! notes each object's depth in links and a `sourceOrigin` tag from the base
//! name of its file.
//!
//! Behaviours covered, one `#[test]` each:
//!  * the walk reaches users (vs, rule -> pool) and what is used (members);
//!  * links resolve across `bigip.conf` files;
//!  * a `gtm rule` links to the `gtm pool` that its code names;
//!  * several cursors merge into one result with several roots;
//!  * two cursors in one object give a single root;
//!  * several cursors across files;
//!  * `sourceOrigin` base/synced/script tags;
//!  * a firewall rule list links to the address list its rules name.

use std::collections::{HashMap, HashSet};

use bigip_conf_tree::objects::read_view;
use bigip_object::{Direction, Object, View};

/// One reached object.
struct ReachedNode<'v> {
    object: Object<'v>,
    depth: usize,
}

/// The objects around the roots.
struct LinkResult<'v> {
    /// The roots, in cursor order, without repeats.
    roots: Vec<Object<'v>>,
    /// Every object reached, roots included, by depth then name.
    nodes: Vec<ReachedNode<'v>>,
    /// Links between reached objects, as `(user, used)` names.
    edges: HashSet<(String, String)>,
}

impl<'v> LinkResult<'v> {
    fn node(&self, name: &str) -> &ReachedNode<'v> {
        self.nodes
            .iter()
            .find(|rn| rn.object.to_string() == name)
            .unwrap_or_else(|| panic!("missing node {name:?}"))
    }

    fn names(&self) -> HashSet<String> {
        self.nodes.iter().map(|rn| rn.object.to_string()).collect()
    }

    fn linked(&self, from: &str, to: &str) -> bool {
        self.edges.contains(&(from.to_owned(), to.to_owned()))
    }
}

/// Classify a file by its base name.
fn source_origin_for_uri(uri: &str) -> Option<&'static str> {
    let basename = uri.rsplit('/').next().unwrap_or(uri);
    match basename {
        "bigip_base.conf" => Some("base"),
        "bigip.conf" | "bigip_gtm.conf" | "bigip_user.conf" => Some("synced"),
        "bigip_script.conf" => Some("script"),
        _ => None,
    }
}

/// The file an object was read from.
fn file_of(object: Object<'_>) -> String {
    let span = object.span().expect("span");
    span.file.as_deref().unwrap_or_default().to_owned()
}

/// The object that is not part of another.
fn top(object: Object<'_>) -> Object<'_> {
    let mut top = object;
    while let Some(owner) = top.parent() {
        top = owner;
    }
    top
}

/// The smallest object of `uri` whose span holds `offset`.
fn find_root_at_offset<'v>(view: &'v View, uri: &str, offset: usize) -> Option<Object<'v>> {
    view.objects()
        .filter(|o| {
            o.span().is_some_and(|span| {
                span.file.as_deref() == Some(uri) && span.start <= offset && offset < span.end
            })
        })
        .min_by_key(|o| o.span().map_or(usize::MAX, |span| span.end - span.start))
}

/// Walk from the object at each cursor, both ways, to `max_depth` links.
fn extract_linked<'v>(
    view: &'v View,
    seeds: &[(&str, usize)],
    max_depth: usize,
) -> Option<LinkResult<'v>> {
    let mut roots: Vec<Object<'v>> = vec![];
    for (uri, offset) in seeds {
        if let Some(root) = find_root_at_offset(view, uri, *offset)
            && !roots.contains(&root)
        {
            roots.push(root);
        }
    }
    if roots.is_empty() {
        return None;
    }
    let mut depths: HashMap<Object<'v>, usize> = roots.iter().map(|r| (*r, 0)).collect();
    for root in &roots {
        for direction in [Direction::Uses, Direction::UsedBy] {
            // A link from or to a part takes two steps.
            for reached in root.walk(direction, &|_| true, Some(max_depth * 2)) {
                let depth = reached.path.iter().filter(|h| h.field.is_some()).count();
                if depth > max_depth {
                    continue;
                }
                let depth_now = depths.entry(top(reached.object)).or_insert(depth);
                *depth_now = (*depth_now).min(depth);
            }
        }
    }
    let mut edges = HashSet::new();
    for object in view.objects() {
        let user = top(object);
        for link in object.links() {
            if let Ok(target) = link.target
                && depths.contains_key(&user)
                && depths.contains_key(&top(target))
            {
                edges.insert((user.to_string(), top(target).to_string()));
            }
        }
    }
    let mut nodes: Vec<ReachedNode<'v>> = depths
        .into_iter()
        .map(|(object, depth)| ReachedNode { object, depth })
        .collect();
    nodes.sort_by_key(|rn| (rn.depth, rn.object.to_string()));
    Some(LinkResult {
        roots,
        nodes,
        edges,
    })
}

/// A view of `(uri, source)` pairs.
fn build_view(sources: &[(&str, &str)]) -> View {
    read_view("test", sources).expect("view").view
}

/// Byte offset of `needle` within `hay`, plus `add`.
fn offset_of(hay: &str, needle: &str, add: usize) -> usize {
    hay.find(needle)
        .unwrap_or_else(|| panic!("substring not found: {needle:?}"))
        + add
}

// Tests.

#[test]
fn extract_linked_objects_traverses_incoming_and_outgoing_links() {
    let source = "ltm node /Common/web1 {\n\
        \x20   address 10.0.0.11\n\
        }\n\
        ltm pool /Common/web_pool {\n\
        \x20   members {\n\
        \x20       /Common/web1:80 { }\n\
        \x20   }\n\
        \x20   monitor /Common/http\n\
        }\n\
        ltm profile http /Common/custom_http {\n\
        \x20   defaults-from /Common/http\n\
        }\n\
        ltm rule /Common/r1 {\n\
        \x20   when HTTP_REQUEST {\n\
        \x20       pool /Common/web_pool\n\
        \x20   }\n\
        }\n\
        ltm virtual /Common/www_vs {\n\
        \x20   destination /Common/192.0.2.10:443\n\
        \x20   pool /Common/web_pool\n\
        \x20   profiles {\n\
        \x20       /Common/custom_http { }\n\
        \x20   }\n\
        \x20   rules {\n\
        \x20       /Common/r1\n\
        \x20   }\n\
        }\n";
    let uri = "file:///bigip.conf";
    let view = build_view(&[(uri, source)]);

    let offset = offset_of(source, "ltm pool /Common/web_pool", 5);
    let result = extract_linked(&view, &[(uri, offset)], 4).expect("result is not None");

    let pool = result.node("ltm pool /Common/web_pool");
    let vs = result.node("ltm virtual /Common/www_vs");
    let rule = result.node("ltm rule /Common/r1");
    let node = result.node("ltm node /Common/web1");

    // The pool (containing the cursor) is the root, at depth 0. The virtual
    // and the rule use it, one link away; its member's node is one link away.
    assert_eq!(pool.object, result.roots[0]);
    assert_eq!(pool.depth, 0);
    assert_eq!(vs.depth, 1);
    assert_eq!(rule.depth, 1);
    assert_eq!(node.depth, 1);

    assert!(result.linked("ltm virtual /Common/www_vs", "ltm pool /Common/web_pool"));
    assert!(result.linked("ltm rule /Common/r1", "ltm pool /Common/web_pool"));
    assert!(result.linked("ltm pool /Common/web_pool", "ltm node /Common/web1"));

    // From the virtual, its profile is one link away.
    let offset = offset_of(source, "ltm virtual /Common/www_vs", 5);
    let result = extract_linked(&view, &[(uri, offset)], 4).expect("result is not None");
    let profile = result.node("ltm profile http /Common/custom_http");
    assert_eq!(profile.depth, 1);
    assert!(result.linked(
        "ltm virtual /Common/www_vs",
        "ltm profile http /Common/custom_http"
    ));
}

#[test]
fn extract_linked_objects_resolves_across_bigip_conf_files() {
    let base_source = "ltm pool /Common/web_pool {\n\
        \x20   members {\n\
        \x20       /Common/web1:80 { }\n\
        \x20   }\n\
        }\n";
    let app_source = "ltm virtual /Common/www_vs {\n\
        \x20   destination /Common/192.0.2.10:443\n\
        \x20   pool /Common/web_pool\n\
        }\n";
    let base_uri = "file:///bigip_base.conf";
    let app_uri = "file:///bigip.conf";

    let view = build_view(&[(base_uri, base_source), (app_uri, app_source)]);

    let offset = offset_of(base_source, "ltm pool /Common/web_pool", 8);
    let result = extract_linked(&view, &[(base_uri, offset)], 3).expect("result is not None");

    let pool = result.node("ltm pool /Common/web_pool");
    let vs = result.node("ltm virtual /Common/www_vs");
    assert_eq!(file_of(pool.object), base_uri);
    assert_eq!(file_of(vs.object), app_uri);
    assert!(
        result.linked("ltm virtual /Common/www_vs", "ltm pool /Common/web_pool"),
        "cross-file virtual → pool edge"
    );
}

#[test]
fn extract_linked_objects_links_gtm_rule_to_gtm_pool() {
    let source = "ltm pool /Common/app_pool {\n\
        \x20   members {\n\
        \x20       /Common/10.0.0.11:80 { }\n\
        \x20   }\n\
        }\n\
        gtm pool a /Common/app_pool { }\n\
        gtm rule /Common/geo_rule {\n\
        \x20   when DNS_REQUEST {\n\
        \x20       pool /Common/app_pool\n\
        \x20   }\n\
        }\n";
    let uri = "file:///bigip_gtm.conf";
    let view = build_view(&[(uri, source)]);

    let offset = offset_of(source, "gtm rule /Common/geo_rule", 5);
    let result = extract_linked(&view, &[(uri, offset)], 2).expect("result is not None");

    result.node("gtm rule /Common/geo_rule");
    result.node("gtm pool a /Common/app_pool");
    assert!(
        result.linked("gtm rule /Common/geo_rule", "gtm pool a /Common/app_pool"),
        "gtm rule → gtm pool edge"
    );
    // The analyser reads `pool` in a GTM rule as a GTM pool only.
    assert!(
        !result.linked("gtm rule /Common/geo_rule", "ltm pool /Common/app_pool"),
        "no gtm rule → ltm pool edge"
    );
}

#[test]
fn extract_linked_objects_multi_cursor_merges_graphs() {
    // Multiple cursor offsets seed the BFS from separate roots.
    let source = "ltm pool /Common/pool_a {\n\
        \x20   members {\n\
        \x20       /Common/10.0.0.1:80 { }\n\
        \x20   }\n\
        }\n\
        ltm pool /Common/pool_b {\n\
        \x20   members {\n\
        \x20       /Common/10.0.0.2:80 { }\n\
        \x20   }\n\
        }\n\
        ltm rule /Common/irule_d {\n\
        \x20   when HTTP_REQUEST {\n\
        \x20       pool /Common/pool_a\n\
        \x20   }\n\
        }\n\
        ltm virtual /Common/vs_a {\n\
        \x20   pool /Common/pool_a\n\
        \x20   rules {\n\
        \x20       /Common/irule_d\n\
        \x20   }\n\
        }\n\
        ltm virtual /Common/vs_b {\n\
        \x20   pool /Common/pool_b\n\
        }\n";
    let uri = "file:///bigip.conf";
    let view = build_view(&[(uri, source)]);

    // Cursors in vs_a and irule_d – their combined graphs cover both.
    let offset_vs = offset_of(source, "ltm virtual /Common/vs_a", 5);
    let offset_irule = offset_of(source, "ltm rule /Common/irule_d", 5);

    let result =
        extract_linked(&view, &[(uri, offset_vs), (uri, offset_irule)], 4).expect("not None");

    // Both roots should appear.
    assert_eq!(result.roots.len(), 2);

    let names = result.names();
    assert!(names.contains("ltm virtual /Common/vs_a"));
    assert!(names.contains("ltm rule /Common/irule_d"));
    assert!(names.contains("ltm pool /Common/pool_a"));

    // The first root is the object at the first cursor.
    assert_eq!(result.roots[0].to_string(), "ltm virtual /Common/vs_a");
}

#[test]
fn extract_linked_objects_multi_cursor_deduplicates_same_object() {
    // Two cursors inside the same object produce a single root.
    let source = "ltm pool /Common/my_pool {\n\
        \x20   members {\n\
        \x20       /Common/10.0.0.1:80 { }\n\
        \x20   }\n\
        }\n";
    let uri = "file:///bigip.conf";
    let view = build_view(&[(uri, source)]);

    let offset_a = offset_of(source, "ltm pool", 5);
    let offset_b = offset_of(source, "members", 2);

    let result = extract_linked(&view, &[(uri, offset_a), (uri, offset_b)], 4).expect("not None");
    assert_eq!(result.roots.len(), 1);
}

#[test]
fn extract_linked_objects_multi_cursor_across_files() {
    // Cursors in different config files produce a merged graph.
    let base_source = "ltm pool /Common/web_pool {\n\
        \x20   members {\n\
        \x20       /Common/web1:80 { }\n\
        \x20   }\n\
        }\n";
    let app_source = "ltm virtual /Common/www_vs {\n\
        \x20   destination /Common/192.0.2.10:443\n\
        \x20   pool /Common/web_pool\n\
        }\n";
    let base_uri = "file:///bigip_base.conf";
    let app_uri = "file:///bigip.conf";

    let view = build_view(&[(base_uri, base_source), (app_uri, app_source)]);

    let result = extract_linked(
        &view,
        &[
            (base_uri, offset_of(base_source, "ltm pool", 5)),
            (app_uri, offset_of(app_source, "ltm virtual", 5)),
        ],
        3,
    )
    .expect("not None");

    assert_eq!(result.roots.len(), 2);
    let root_uris: HashSet<String> = result.roots.iter().map(|r| file_of(*r)).collect();
    assert!(root_uris.contains(base_uri));
    assert!(root_uris.contains(app_uri));
}

#[test]
fn extract_linked_objects_source_origin_annotation() {
    // Nodes carry a sourceOrigin tag derived from their URI filename.
    let base_source = "ltm pool /Common/web_pool {\n\
        \x20   members {\n\
        \x20       /Common/web1:80 { }\n\
        \x20   }\n\
        }\n";
    let app_source = "ltm virtual /Common/www_vs {\n\
        \x20   pool /Common/web_pool\n\
        }\n";
    let script_source = "ltm rule /Common/my_rule {\n\
        \x20   when HTTP_REQUEST {\n\
        \x20       pool /Common/web_pool\n\
        \x20   }\n\
        }\n";
    let base_uri = "file:///config/bigip_base.conf";
    let app_uri = "file:///config/bigip.conf";
    let script_uri = "file:///config/bigip_script.conf";

    let view = build_view(&[
        (base_uri, base_source),
        (app_uri, app_source),
        (script_uri, script_source),
    ]);

    // From the pool, the virtual and the rule that use it.
    let result = extract_linked(
        &view,
        &[(base_uri, offset_of(base_source, "ltm pool", 5))],
        4,
    )
    .expect("not None");

    let origin_by_header: HashMap<String, Option<&'static str>> = result
        .nodes
        .iter()
        .map(|rn| {
            let file = file_of(rn.object);
            (rn.object.to_string(), source_origin_for_uri(&file))
        })
        .collect();

    assert_eq!(
        origin_by_header.get("ltm virtual /Common/www_vs"),
        Some(&Some("synced"))
    );
    assert_eq!(
        origin_by_header.get("ltm pool /Common/web_pool"),
        Some(&Some("base"))
    );
    assert_eq!(
        origin_by_header.get("ltm rule /Common/my_rule"),
        Some(&Some("script"))
    );
}

#[test]
fn extract_linked_objects_finds_firewall_rule_address_list() {
    // The rules of a firewall rule list name an address list in their
    // destination, so the rule list uses the address list.
    let source = "security firewall address-list /Common/web_servers { }\n\
        security firewall rule-list /Common/rl_web {\n\
        \x20   rules {\n\
        \x20       allow_https {\n\
        \x20           action accept\n\
        \x20           destination { address-lists { /Common/web_servers } }\n\
        \x20       }\n\
        \x20   }\n\
        }\n";
    let uri = "file:///bigip.conf";
    let view = build_view(&[(uri, source)]);

    let offset = offset_of(
        source,
        "security firewall address-list /Common/web_servers",
        5,
    );
    let result = extract_linked(&view, &[(uri, offset)], 4).expect("not None");

    let names = result.names();
    assert!(
        names.contains("security firewall rule-list /Common/rl_web"),
        "rule-list must be reachable from the address-list it references; got {names:?}"
    );
}
