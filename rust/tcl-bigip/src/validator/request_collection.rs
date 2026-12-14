// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Check measured request-side pending collection behaviour on plain HTTP virtuals.

use tcl_irules::response_commitment::{
    CollectionConflict, ResponseHandler, find_collection_conflicts,
};

use super::{
    ConfigDiagnostic, ConfigDiagnosticSubject, DiagCode, DiagSeverity, RuleDiagnosticSink,
    RuleDocuments,
};
use crate::model::{BigipRule, BigipVirtualServer};

pub(super) fn check(
    server: &BigipVirtualServer,
    rules: &[&BigipRule],
    handlers: &[&[ResponseHandler]],
    documents: &RuleDocuments<'_>,
    emit: &mut RuleDiagnosticSink<'_>,
) {
    for finding in find_collection_conflicts(handlers) {
        if let Some(diagnostic) = diagnostic(server, rules, documents, &finding) {
            emit(&rules[finding.consumer].full_path, diagnostic);
        }
    }
}

fn diagnostic(
    server: &BigipVirtualServer,
    rules: &[&BigipRule],
    documents: &RuleDocuments<'_>,
    finding: &CollectionConflict,
) -> Option<ConfigDiagnostic> {
    let origin = rules[finding.origin];
    let consumer = documents.ranges(rules[finding.consumer])?;
    let origin_range = documents.ranges(origin)?;
    let line = origin_range
        .range(
            finding.pending.start() as usize,
            finding.pending.end() as usize,
        )
        .start
        .line
        + 1;
    let reach = if finding.certain {
        "raises"
    } else {
        "can raise"
    };
    let consequence = if finding.caught {
        "The call is caught and the four-byte collection stays pending."
    } else {
        "The uncaught error resets the request."
    };
    Some(ConfigDiagnostic {
        code: DiagCode::Bigip6042.as_str().to_owned(),
        message: format!(
            "On virtual server '{}' (BIG-IP 21.1.0.1), HTTP::collect {} {reach} ERR_ARG while HTTP::collect {} from '{}' (line {line}) is pending. {consequence}",
            server.full_path, finding.attempted, finding.pending_threshold, origin.full_path,
        ),
        severity: if finding.caught || !finding.certain {
            DiagSeverity::Hint
        } else {
            DiagSeverity::Warning
        },
        subject: ConfigDiagnosticSubject::IRule,
        range: consumer.range(
            finding.collect.start() as usize,
            finding.collect.end() as usize,
        ),
    })
}
