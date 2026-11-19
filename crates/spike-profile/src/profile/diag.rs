//! Shared validation diagnostics.

use serde::Serialize;
use std::path::PathBuf;

/// Diagnostic severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

/// One validation finding.
#[derive(Debug, Clone, Serialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
}

/// Validation result.
#[derive(Debug, Clone, Serialize)]
pub struct ValidationReport {
    pub diagnostics: Vec<Diagnostic>,
    pub error_count: usize,
    pub warning_count: usize,
}

impl ValidationReport {
    pub fn ok(&self) -> bool {
        self.error_count == 0
    }

    pub fn from_diagnostics(diagnostics: Vec<Diagnostic>) -> Self {
        let error_count = diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count();
        let warning_count = diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .count();
        Self {
            diagnostics,
            error_count,
            warning_count,
        }
    }
}

/// Where an entry being validated came from.
#[derive(Clone, Copy)]
pub(crate) struct DiagnosticSite<'a> {
    pub(crate) line: usize,
    pub(crate) file: &'a Option<PathBuf>,
}

/// Whether unknown types and schema violations are errors or warnings.
#[derive(Clone, Copy)]
pub(crate) struct SchemaStrictness {
    pub(crate) unknown_type_as_error: bool,
    pub(crate) schema_as_error: bool,
}
