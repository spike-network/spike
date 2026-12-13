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

impl Diagnostic {
    pub fn new(
        severity: Severity,
        message: impl Into<String>,
        line: Option<usize>,
        file: Option<PathBuf>,
        section: Option<&str>,
    ) -> Self {
        Self {
            severity,
            message: message.into(),
            line,
            file,
            section: section.map(str::to_owned),
        }
    }

    pub fn error(
        message: impl Into<String>,
        line: Option<usize>,
        file: Option<PathBuf>,
        section: Option<&str>,
    ) -> Self {
        Self::new(Severity::Error, message, line, file, section)
    }

    pub fn warning(
        message: impl Into<String>,
        line: Option<usize>,
        file: Option<PathBuf>,
        section: Option<&str>,
    ) -> Self {
        Self::new(Severity::Warning, message, line, file, section)
    }

    pub fn info(
        message: impl Into<String>,
        line: Option<usize>,
        file: Option<PathBuf>,
        section: Option<&str>,
    ) -> Self {
        Self::new(Severity::Info, message, line, file, section)
    }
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

impl DiagnosticSite<'_> {
    pub(crate) fn diag(
        self,
        severity: Severity,
        section: &str,
        message: impl Into<String>,
    ) -> Diagnostic {
        Diagnostic::new(
            severity,
            message,
            Some(self.line),
            self.file.clone(),
            Some(section),
        )
    }
}

/// Whether unknown types and schema violations are errors or warnings.
#[derive(Clone, Copy)]
pub(crate) struct SchemaStrictness {
    pub(crate) unknown_type_as_error: bool,
    pub(crate) schema_as_error: bool,
}

impl SchemaStrictness {
    pub(crate) fn severity(strict: bool) -> Severity {
        if strict {
            Severity::Error
        } else {
            Severity::Warning
        }
    }
}
