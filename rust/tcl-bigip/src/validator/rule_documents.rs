// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

use std::collections::HashMap;

use super::{BigipConfig, LineIndex, RuleRanges};
use crate::model::{BigipRule, ModelObject};
use crate::parser::helpers::scan_blocks;

pub(crate) struct RuleDocument<'a> {
    pub(crate) uri: &'a str,
    pub(crate) text: &'a str,
    pub(crate) lines: LineIndex,
}

pub(crate) struct RuleDocuments<'a> {
    documents: Vec<RuleDocument<'a>>,
    rule_origins: HashMap<&'a str, usize>,
    virtual_origins: HashMap<&'a str, usize>,
    pub(super) version: Option<&'a str>,
}

impl<'a> RuleDocuments<'a> {
    /// Inputs arrive in model merge order. Each rule and virtual server keeps
    /// the source of its winning definition.
    pub(crate) fn new(
        inputs: impl IntoIterator<Item = (&'a BigipConfig, Option<(&'a str, &'a str)>)>,
    ) -> Self {
        let mut documents = Vec::new();
        let mut rule_origins = HashMap::new();
        let mut virtual_origins = HashMap::new();
        let mut all_sources_known = true;
        let mut version = None;
        let mut conflicting_version = false;
        for (config, source) in inputs {
            let origin = source.map(|(uri, text)| {
                scan_source_versions(text, |header| {
                    conflicting_version |=
                        header.is_empty() || *version.get_or_insert(header) != header;
                });
                let index = documents.len();
                documents.push(RuleDocument {
                    uri,
                    text,
                    lines: LineIndex::new(text),
                });
                index
            });
            all_sources_known &= origin.is_some();
            for placed in &config.objects {
                let origins = match &placed.object {
                    ModelObject::Rule(_) => Some(&mut rule_origins),
                    ModelObject::VirtualServer(_) => Some(&mut virtual_origins),
                    _ => None,
                };
                if let Some(origins) = origins {
                    if let Some(index) = origin {
                        origins.insert(placed.full_path.as_str(), index);
                    } else {
                        origins.remove(placed.full_path.as_str());
                    }
                }
            }
        }
        Self {
            documents,
            rule_origins,
            virtual_origins,
            version: version.filter(|_| all_sources_known && !conflicting_version),
        }
    }

    pub(crate) fn origin(&self, rule_path: &str) -> Option<&RuleDocument<'a>> {
        Some(&self.documents[*self.rule_origins.get(rule_path)?])
    }

    pub(crate) fn virtual_origin(&self, virtual_path: &str) -> Option<&RuleDocument<'a>> {
        Some(&self.documents[*self.virtual_origins.get(virtual_path)?])
    }

    pub(super) fn ranges(&self, rule: &BigipRule) -> Option<RuleRanges<'_>> {
        let document = self.origin(&rule.full_path)?;
        RuleRanges::from_document(rule, document.text, &document.lines)
    }
}

fn scan_source_versions<'a>(source: &'a str, mut version: impl FnMut(&'a str)) {
    // Limit the header search while still distinguishing file comments from
    // Tcl comments nested inside a rule.
    let length: usize = source.split_inclusive('\n').take(16).map(str::len).sum();
    let _ = scan_blocks(&source[..length], |comment| {
        if let Some(header) = comment.strip_prefix("#TMSH-VERSION:") {
            version(header.split_ascii_whitespace().next().unwrap_or(""));
        }
    });
}
