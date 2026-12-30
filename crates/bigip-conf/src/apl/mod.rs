// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! F5 iApp APL (Application Presentation Language) — structural parser
//! and object model.

pub mod canonical;
pub mod iapp_diagnostics;
pub mod iapp_vars;
pub mod model;
pub mod parser;
pub mod tokens;

pub use canonical::model_to_canonical;
pub use iapp_diagnostics::{validate_iapp_implementation, validate_iapp_presentation};
pub use iapp_vars::{
    IappSourceReferences, IappVarRef, extract_iapp_var_refs, extract_iapp_var_refs_with_context,
};
mod variable_names;
pub use model::{
    AplField, AplInclude, AplModel, AplSection, AplTable, apl_name_to_tcl_var, tcl_var_to_apl_name,
};
pub use parser::parse_apl;
pub use tokens::{AplToken, AplTokenKind, embedded_tcl_regions, tokenise_apl};
