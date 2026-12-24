// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Parse configuration text from files, stdin, and archives.

use std::path::Path;

use crate::parser::{BigipConfig, parse_bigip_conf};
pub use bigip_archive_input::{
    ConfigSource, DEFAULT_PASSPHRASE_ENV, PassphraseOptions, PathError, read_path, read_source,
    resolve_passphrase,
};

/// A resolved config input: its URI key, the post-decode source text (the
/// *extracted* SCF for a UCS), and the parsed model.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    /// `file://` URI (or `stdin://input`) — the canonical key.
    pub uri: String,
    /// The source text fed to the parser.
    pub source: String,
    /// Whether the source is an SCF view extracted from a binary UCS input.
    pub extracted_from_ucs: bool,
    /// The parsed BIG-IP config.
    pub config: BigipConfig,
}

/// Resolve a list of path inputs into ordered [`LoadedConfig`]s. Each path is
/// read via [`read_path`] and parsed with the
/// `Common` default partition.
pub fn load_paths(
    paths: &[impl AsRef<Path>],
    opts: &PassphraseOptions,
) -> Result<Vec<LoadedConfig>, PathError> {
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        let ConfigSource {
            uri,
            source,
            extracted_from_ucs,
            ..
        } = read_source(p, false, opts)?;
        let config = parse_bigip_conf(&source, "Common");
        out.push(LoadedConfig {
            uri,
            source,
            extracted_from_ucs,
            config,
        });
    }
    Ok(out)
}
