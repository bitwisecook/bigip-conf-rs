// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Apply the measured HTTP retry cycle to attached rules.

use std::collections::HashMap;

use tcl_irules::retry_reentry::{RetrySite, retry_site};

use super::response_commitment::{attachments, measured_builtin_profiles};
use super::{
    ConfigDiagnostic, ConfigDiagnosticSubject, DiagCode, DiagSeverity, ModelView,
    RuleDiagnosticSink, RuleDocuments,
};

pub(super) fn check(
    view: &ModelView<'_>,
    documents: &RuleDocuments<'_>,
    emit: &mut RuleDiagnosticSink<'_>,
) {
    let registry = tcl_registry::model::ingress::static_context_for("f5-irules").commands();
    let mut cache = HashMap::<&str, Option<RetrySite>>::new();
    for (_, server) in view.virtual_servers.iter() {
        if !measured_builtin_profiles(view, server) {
            continue;
        }
        let Some(rules) = attachments(view, server) else {
            continue;
        };
        let [rule] = rules.as_slice() else {
            continue;
        };
        let Some(ranges) = documents.ranges(rule) else {
            continue;
        };
        let site = cache.entry(rule.full_path.as_str()).or_insert_with(|| {
            let source = tcl_lexer::normalise_lone_cr(&rule.source);
            retry_site(&source, registry)
        });
        if let Some(site) = site {
            let (span, message) = match site {
                RetrySite::RequestReset(span) => (
                    *span,
                    format!(
                        "On virtual server '{}' (BIG-IP 21.1.0.1), if this saved request is a GET and HTTP::retry succeeds, replay re-enters HTTP_REQUEST and resets this counter before the response guard runs again.",
                        server.full_path,
                    ),
                ),
                RetrySite::Unbounded(span) => (
                    *span,
                    format!(
                        "On virtual server '{}' (BIG-IP 21.1.0.1), a successful HTTP::retry can re-enter this response handler, which retries the saved request without an in-rule limit.",
                        server.full_path,
                    ),
                ),
            };
            emit(
                &rule.full_path,
                ConfigDiagnostic {
                    code: DiagCode::Bigip6044.as_str().to_owned(),
                    message,
                    severity: DiagSeverity::Hint,
                    subject: ConfigDiagnosticSubject::IRule,
                    range: ranges.range(span.start() as usize, span.end() as usize),
                },
            );
        }
    }
}
