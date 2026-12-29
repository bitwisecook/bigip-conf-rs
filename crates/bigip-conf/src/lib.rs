// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! BIG-IP configuration operations and compatibility API for the typed tree.
//!
//! The parser turns BIG-IP `.conf` / `.scf` text into a [`model`] of
//! typed objects via `parse_bigip_conf` -> `BigipConfig`. The
//! object/property *schema* is reused from `tcl_bigip_schema`.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod apl;
pub mod cleanup;
pub mod conf_tokens;
pub mod convert;
pub mod error;
pub mod f5_trailer;
pub mod flow;
pub mod graph;
pub mod grep;
pub mod hide;
pub mod hud_chain;
#[cfg(feature = "archive-input")]
pub mod input;
pub mod irule_context;
pub mod lint;
pub mod pcap_enrich;
pub mod pcap_remap;
pub mod pcapng;
pub mod policy_eval;
pub mod redact;
pub mod rule_extract;
pub mod secrets;
pub mod stats;
pub mod tls;
pub mod tmsh_emit;
pub mod validator;
pub mod vex;
pub mod view_text;
pub mod wireshark_profile;

/// Shared object schema and version-scoped native capability evidence.
pub use bigip_conf_tree::schema;

/// The reader for the output of tmsh `show`, with `field-fmt` and without it.
pub use bigip_conf_tree::tmsh::show;
pub use bigip_conf_tree::{
    canonical, jsonfmt, links, model, object_names, parser, profile_graph, range, refs, registry,
    value,
};
pub use error::BigipError;
pub use range::{Position, Range};
