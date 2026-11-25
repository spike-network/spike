//! Bound script-source edits. Plans contain unchanged profile snapshots for the
//! host's atomic write/reload transaction; no script is executed or file written.

use super::inspect_script_declaration;
use crate::profile::{Entry, ParseOptions, PolicyFileEdit, Profile, parse_file};
use crate::runtime::provider::remote_cache::{looks_like_url, resolve_local};
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAX_SOURCE_BYTES: usize = 8 * 1024 * 1024;
const MAX_CONTEXT_FILES: usize = 128;
const MAX_CONTEXT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Serialize)]
pub struct ScriptSourceDocument {
    pub path: PathBuf,
    pub content: String,
    pub sha256: String,
    pub read_only: bool,
    pub kind: &'static str,
}

#[derive(Serialize)]
pub struct ScriptSourceEditPlan {
    pub documents: Vec<PolicyFileEdit>,
}

#[derive(Serialize)]
pub struct ScriptSourceCopyPlan {
    pub documents: Vec<PolicyFileEdit>,
    pub creations: Vec<ScriptSourceCreation>,
}

#[derive(Serialize)]
pub struct ScriptSourceCreation {
    pub path: PathBuf,
    pub source: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptSourceCopyRequest {
    pub path: PathBuf,
    pub source_path: PathBuf,
    pub line: usize,
    pub expected_raw_line: String,
    pub expected_script_path: PathBuf,
    pub expected_sha256: String,
    pub original_content: String,
    pub content: String,
    pub destination: PathBuf,
}

impl std::fmt::Debug for ScriptSourceCopyRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScriptSourceCopyRequest")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptSourceReadRequest {
    pub path: PathBuf,
    pub source_path: PathBuf,
    pub line: usize,
    pub expected_raw_line: String,
}

impl std::fmt::Debug for ScriptSourceReadRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScriptSourceReadRequest")
            .finish_non_exhaustive()
    }
}

struct ScriptDeclarationContext {
    snapshots: BTreeMap<PathBuf, String>,
    selected_path: PathBuf,
    name: String,
    body: String,
    source: Option<String>,
    interval: Duration,
    read_only: bool,
}

struct ScriptSourceContext {
    snapshots: BTreeMap<PathBuf, String>,
    source: ScriptSourceDocument,
    inline_definition: Option<crate::profile::ScriptSourceDefinition>,
}

fn read_text(path: &Path) -> Result<String> {
    let file = std::fs::File::open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "script sources must be regular files"
    );
    let mut bytes = Vec::new();
    file.take((MAX_SOURCE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_SOURCE_BYTES,
        "script source exceeds the 8 MiB size limit"
    );
    String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("script source must be UTF-8 text"))
}

fn fingerprint(content: &str) -> String {
    hex::encode(Sha256::digest(content.as_bytes()))
}

fn context_paths(profile_path: &Path, profile: &Profile) -> Result<Vec<PathBuf>> {
    let mut paths = vec![profile_path.canonicalize()?];
    for path in &profile.expanded_includes {
        paths.push(path.canonicalize()?);
    }
    paths.sort();
    paths.dedup();
    ensure!(
        paths.len() <= MAX_CONTEXT_FILES,
        "script source context has too many files"
    );
    Ok(paths)
}

fn load_declaration_context(
    profile_path: &Path,
    selected_path: &Path,
    line: usize,
    raw_line: &str,
) -> Result<ScriptDeclarationContext> {
    ensure!(line > 0, "script declaration line must be positive");
    let discovery = parse_file(profile_path, &ParseOptions::default())?;
    let paths = context_paths(profile_path, &discovery)?;
    let mut snapshots = BTreeMap::new();
    let mut bytes = 0usize;
    for path in &paths {
        let content = read_text(path)?;
        bytes = bytes
            .checked_add(content.len())
            .filter(|bytes| *bytes <= MAX_CONTEXT_BYTES)
            .ok_or_else(|| anyhow::anyhow!("script source context exceeds the size limit"))?;
        snapshots.insert(path.clone(), content);
    }
    let profile = parse_file(profile_path, &ParseOptions::default())?;
    ensure!(
        paths == context_paths(profile_path, &profile)?,
        "profile sources changed; reopen the editor"
    );
    let selected_path = selected_path.canonicalize()?;
    let selected_source = snapshots
        .get(&selected_path)
        .ok_or_else(|| anyhow::anyhow!("script declaration is not part of this profile"))?;
    ensure!(
        selected_source.split_inclusive('\n').nth(line - 1) == Some(raw_line),
        "script declaration changed; reopen the editor"
    );
    let mut declaration = None;
    for section in profile
        .sections
        .iter()
        .filter(|section| matches!(section.name.as_str(), "Script" | "Scripting"))
    {
        for entry in &section.entries {
            if entry.line() != line {
                continue;
            }
            let Some(file) = entry.file() else { continue };
            if file.canonicalize()? != selected_path {
                continue;
            }
            if let Entry::Named { name, body, .. } = entry {
                declaration = Some((name.as_str(), body.as_str(), section.name.as_str()));
            }
        }
    }
    let (name, body, section) =
        declaration.ok_or_else(|| anyhow::anyhow!("script declaration moved or was removed"))?;
    let inspection = inspect_script_declaration(body)?;
    let interval = inspection
        .fields
        .get("script-update-interval")
        .map(|value| super::parse::parse_update_interval(value))
        .transpose()?
        .unwrap_or(Duration::from_secs(
            super::SCRIPT_DEFAULT_UPDATE_INTERVAL_SECS,
        ));
    let catalog = crate::profile::profile_section_source_catalog(profile_path, section, None)
        .map_err(|error| anyhow::anyhow!(error))?;
    ensure!(
        catalog
            .documents
            .iter()
            .all(|document| snapshots.get(&document.path) == Some(&document.original)),
        "profile sources changed; reopen the editor"
    );
    let read_only = catalog
        .sources
        .iter()
        .find(|source| source.path == selected_path)
        .ok_or_else(|| anyhow::anyhow!("script declaration source is missing"))?
        .read_only;
    for (path, content) in &snapshots {
        ensure!(
            &read_text(path)? == content,
            "profile sources changed; reopen the editor"
        );
    }
    Ok(ScriptDeclarationContext {
        snapshots,
        selected_path,
        name: name.into(),
        body: body.into(),
        source: inspection.source,
        interval,
        read_only,
    })
}

fn load_context(
    profile_path: &Path,
    selected_path: &Path,
    line: usize,
    raw_line: &str,
) -> Result<ScriptSourceContext> {
    let context = load_declaration_context(profile_path, selected_path, line, raw_line)?;
    let (path, content, inline_definition) = if let Some(path) = context.source {
        ensure!(
            !looks_like_url(&path),
            "remote script sources cannot be edited as local files"
        );
        let base = profile_path.parent().unwrap_or_else(|| Path::new("."));
        let path = resolve_local(base, &path).canonicalize()?;
        ensure!(
            !context.snapshots.contains_key(&path),
            "a profile document cannot be edited as script source"
        );
        let content = read_text(&path)?;
        (path, content, None)
    } else {
        (
            context.selected_path,
            context.body.clone(),
            Some(crate::profile::ScriptSourceDefinition {
                name: context.name,
                body: context.body,
            }),
        )
    };
    for (path, content) in &context.snapshots {
        ensure!(
            &read_text(path)? == content,
            "profile sources changed; reopen the editor"
        );
    }
    Ok(ScriptSourceContext {
        snapshots: context.snapshots,
        source: ScriptSourceDocument {
            kind: if inline_definition.is_some() {
                "inline"
            } else {
                "local"
            },
            path,
            sha256: fingerprint(&content),
            content,
            read_only: context.read_only,
        },
        inline_definition,
    })
}

pub(crate) async fn read_remote_script_source(
    request: ScriptSourceReadRequest,
    opts: &crate::runtime::provider::remote_cache::RemoteCacheOptions,
    policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
) -> Result<ScriptSourceDocument> {
    let original_request = request.clone();
    let context = tokio::task::spawn_blocking(move || {
        load_declaration_context(
            &original_request.path,
            &original_request.source_path,
            original_request.line,
            &original_request.expected_raw_line,
        )
    })
    .await??;
    let source = context
        .source
        .as_deref()
        .filter(|source| looks_like_url(source))
        .ok_or_else(|| anyhow::anyhow!("selected script source is not remote"))?;
    let options = crate::runtime::provider::remote_cache::RemoteCacheOptions {
        cache_writes: false,
        redact_resource_urls: true,
        max_bytes: opts.max_bytes.min(MAX_SOURCE_BYTES),
        ..opts.clone()
    };
    let (content, _) = crate::runtime::provider::remote_cache::load_text_with_policy(
        source,
        request.path.parent().unwrap_or_else(|| Path::new(".")),
        "scripts",
        "script",
        context.interval,
        &options,
        policy,
    )
    .await
    .map_err(|_| anyhow::anyhow!("unable to load remote script source"))?;
    let current = tokio::task::spawn_blocking(move || {
        load_declaration_context(
            &request.path,
            &request.source_path,
            request.line,
            &request.expected_raw_line,
        )
    })
    .await??;
    ensure!(
        context.snapshots == current.snapshots,
        "profile sources changed while loading the script; reopen the editor"
    );
    Ok(ScriptSourceDocument {
        path: PathBuf::from(source),
        sha256: fingerprint(&content),
        content,
        read_only: true,
        kind: "remote",
    })
}

pub fn read_script_source(
    profile_path: &Path,
    selected_path: &Path,
    line: usize,
    raw_line: &str,
) -> Result<ScriptSourceDocument> {
    Ok(load_context(profile_path, selected_path, line, raw_line)?.source)
}

pub fn plan_script_source_copy(request: ScriptSourceCopyRequest) -> Result<ScriptSourceCopyPlan> {
    let mut context = load_declaration_context(
        &request.path,
        &request.source_path,
        request.line,
        &request.expected_raw_line,
    )?;
    ensure!(
        !context.read_only,
        "managed script declarations are read-only"
    );
    ensure!(
        request.original_content.len() <= MAX_SOURCE_BYTES,
        "script source exceeds the 8 MiB size limit"
    );
    ensure!(
        fingerprint(&request.original_content) == request.expected_sha256,
        "script source fingerprint does not match"
    );
    let inspection = inspect_script_declaration(&context.body)?;
    if context.source.as_deref().is_some_and(looks_like_url) {
        ensure!(
            context.source.as_deref() == request.expected_script_path.to_str(),
            "script source path changed; reopen the editor"
        );
    } else {
        let current = load_context(
            &request.path,
            &request.source_path,
            request.line,
            &request.expected_raw_line,
        )?;
        ensure!(
            current.snapshots == context.snapshots,
            "profile sources changed; reopen the editor"
        );
        ensure!(
            current.source.path == request.expected_script_path
                && current.source.sha256 == request.expected_sha256,
            "script source changed; reopen the editor"
        );
        if current.source.kind == "local" {
            context
                .snapshots
                .insert(current.source.path, current.source.content);
        }
    }
    validate_script_source_syntax(&request.content)?;
    ensure!(
        request.destination.is_absolute(),
        "local script destination must be absolute"
    );
    let parent = request
        .destination
        .parent()
        .ok_or_else(|| anyhow::anyhow!("local script destination has no parent"))?
        .canonicalize()?;
    let filename = request
        .destination
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("local script destination has no filename"))?;
    let destination = parent.join(filename);
    match std::fs::symlink_metadata(&destination) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => bail!("local script destination already exists or cannot be inspected"),
    }
    let script_path = destination
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("local script destination is not UTF-8"))?
        .to_string();
    let mut definition = inspection.definition;
    if definition.raw_body.is_some() {
        definition.raw_body = None;
        definition.parameters = vec![
            ["type".into(), inspection.kind.into()],
            ["script-path".into(), script_path],
        ];
    } else {
        for [key, value] in &mut definition.parameters {
            if key.eq_ignore_ascii_case("script-path") {
                *value = script_path.clone();
            }
        }
    }
    let body = super::serialize_script_editor_definition(&definition)?;
    let updated = inspect_script_declaration(&body)?;
    ensure!(
        updated.kind == inspection.kind,
        "local script copy cannot change the script type"
    );
    let original = context
        .snapshots
        .get(&context.selected_path)
        .ok_or_else(|| anyhow::anyhow!("script declaration source is missing"))?;
    let source = crate::profile::update_script_profile_entry(
        original,
        request.line,
        &request.expected_raw_line,
        &crate::profile::ScriptSourceDefinition {
            name: context.name,
            body,
        },
    )
    .map_err(|_| {
        anyhow::anyhow!("local script copy would change annotations or other declarations")
    })?;
    for (path, original) in &context.snapshots {
        ensure!(
            &read_text(path)? == original,
            "profile sources changed; reopen the editor"
        );
    }
    let documents = context
        .snapshots
        .into_iter()
        .map(|(path, original)| PolicyFileEdit {
            source: if path == context.selected_path {
                source.clone()
            } else {
                original.clone()
            },
            path,
            original,
        })
        .collect();
    Ok(ScriptSourceCopyPlan {
        documents,
        creations: vec![ScriptSourceCreation {
            path: destination,
            source: request.content,
        }],
    })
}

pub fn plan_script_source_edit(
    profile_path: &Path,
    selected_path: &Path,
    line: usize,
    raw_line: &str,
    expected_script_path: &Path,
    expected_sha256: &str,
    source: &str,
) -> Result<ScriptSourceEditPlan> {
    let context = load_context(profile_path, selected_path, line, raw_line)?;
    ensure!(
        context.source.path == expected_script_path,
        "script source path changed; reopen the editor"
    );
    ensure!(
        !context.source.read_only,
        "managed script sources are read-only"
    );
    ensure!(
        context.source.sha256 == expected_sha256,
        "script source changed; reopen the editor"
    );
    ensure!(
        source.len() <= MAX_SOURCE_BYTES,
        "script source exceeds the 8 MiB size limit"
    );
    validate_script_source_syntax(source)?;
    let inline_edit = if let Some(mut definition) = context.inline_definition {
        ensure!(
            !source.contains(['\r', '\n']),
            "inline script source must be single-line text; use a local script file for multiline code"
        );
        let original = inspect_script_declaration(&definition.body)?;
        let updated = inspect_script_declaration(source)?;
        ensure!(
            updated.source.is_none() && updated.kind == original.kind,
            "source edits cannot change the script type or replace code with a file reference"
        );
        definition.body = source.into();
        let original = context
            .snapshots
            .get(&context.source.path)
            .ok_or_else(|| anyhow::anyhow!("inline script source is missing"))?;
        Some(
            crate::profile::update_script_profile_entry(original, line, raw_line, &definition)
                .map_err(|_| {
                    anyhow::anyhow!(
                        "inline script edit would change annotations or other declarations"
                    )
                })?,
        )
    } else {
        None
    };
    let mut documents: Vec<_> = context
        .snapshots
        .into_iter()
        .map(|(path, original)| PolicyFileEdit {
            source: if path == context.source.path {
                inline_edit.clone().unwrap_or_else(|| original.clone())
            } else {
                original.clone()
            },
            path,
            original,
        })
        .collect();
    if inline_edit.is_none() {
        documents.push(PolicyFileEdit {
            path: context.source.path,
            original: context.source.content,
            source: source.into(),
        });
    }
    Ok(ScriptSourceEditPlan { documents })
}

pub fn validate_script_source_syntax(source: &str) -> Result<()> {
    ensure!(
        source.len() <= MAX_SOURCE_BYTES,
        "script source exceeds the 8 MiB size limit"
    );
    ensure!(
        !source.contains('\0'),
        "script source must not contain NUL bytes"
    );
    // Constant scripts are a supported Core extension, not JavaScript syntax.
    if super::parse::constant_body(source).is_some() {
        return Ok(());
    }
    compile_javascript(source)
}

#[cfg(not(feature = "scripting"))]
fn compile_javascript(_: &str) -> Result<()> {
    bail!("JavaScript syntax validation is disabled in this build")
}

#[cfg(feature = "scripting")]
fn compile_javascript(source: &str) -> Result<()> {
    use rquickjs::{Context, Runtime, Value, qjs};
    let runtime = Runtime::new()?;
    runtime.set_memory_limit(64 * 1024 * 1024);
    runtime.set_max_stack_size(512 * 1024);
    let context = Context::full(&runtime)?;
    let source = std::ffi::CString::new(source)?;
    context.with(|ctx| {
        // SAFETY: both C strings are NUL-terminated and alive for the call,
        // the context owns the returned value, and COMPILE_ONLY never runs code.
        let value = unsafe {
            let raw = qjs::JS_Eval(
                ctx.as_raw().as_ptr(),
                source.as_ptr(),
                source.as_bytes().len() as _,
                c"script-editor.js".as_ptr(),
                (qjs::JS_EVAL_TYPE_GLOBAL
                    | qjs::JS_EVAL_FLAG_STRICT
                    | qjs::JS_EVAL_FLAG_COMPILE_ONLY) as i32,
            );
            Value::from_raw(ctx.clone(), raw)
        };
        if value.is_exception() {
            // Discard the exception rather than exposing source snippets/secrets.
            let _ = ctx.catch();
            bail!("script source has invalid JavaScript syntax or exceeds compiler limits");
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "spike-script-editor-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn write(&self, name: &str, content: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, content).unwrap();
            path
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[cfg(feature = "scripting")]
    fn detached_sources_use_root_directory_and_plans_guard_every_document() {
        let fixture = Fixture::new();
        let root = fixture.write(
            "Example.conf",
            "[Script]\n#!include nested/Scripts.dconf\n[Rule]\nFINAL,DIRECT\n",
        );
        let raw = "Example = type=generic,script-path=example.js #!MACOS-ONLY\r\n";
        let selected = fixture.write("nested/Scripts.dconf", &format!("[Script]\r\n{raw}"));
        let script = fixture.write("example.js", "$done({});\n");
        fixture.write("nested/example.js", "wrong directory");
        let document = read_script_source(&root, &selected, 2, raw).unwrap();
        assert_eq!(document.path, script.canonicalize().unwrap());
        assert_eq!(document.sha256.len(), 64);
        assert!(!document.read_only);
        let plan = plan_script_source_edit(
            &root,
            &selected,
            2,
            raw,
            &document.path,
            &document.sha256,
            "$done({updated:true});\n",
        )
        .unwrap();
        assert_eq!(plan.documents.len(), 3);
        assert_eq!(
            plan.documents
                .iter()
                .filter(|doc| doc.original != doc.source)
                .count(),
            1
        );
        for doc in &plan.documents {
            assert_eq!(std::fs::read_to_string(&doc.path).unwrap(), doc.original);
        }
        fixture.write("example.js", "$done({external:true});\n");
        assert!(
            plan_script_source_edit(
                &root,
                &selected,
                2,
                raw,
                &document.path,
                &document.sha256,
                "$done({});"
            )
            .is_err()
        );
        assert!(read_script_source(&root, &selected, 2, raw.trim()).is_err());
    }

    #[test]
    fn bound_absolute_paths_are_allowed_but_profile_aliases_are_rejected() {
        let fixture = Fixture::new();
        let script = fixture.write("example.js", "$done({});");
        let raw = format!("Example = type=generic,script-path={}\n", script.display());
        let root = fixture.write("Example.conf", &format!("[Script]\n{raw}"));
        assert_eq!(
            read_script_source(&root, &root, 2, &raw).unwrap().content,
            "$done({});"
        );
        let alias = "Example = type=generic,script-path=Example.conf\n";
        fixture.write("Example.conf", &format!("[Script]\n{alias}"));
        assert!(read_script_source(&root, &root, 2, alias).is_err());
        let unrelated = fixture.write("Unrelated.conf", &format!("[Script]\n{raw}"));
        assert!(read_script_source(&root, &unrelated, 2, &raw).is_err());
    }

    #[test]
    fn managed_sibling_does_not_protect_an_independent_script_source() {
        let fixture = Fixture::new();
        let root = fixture.write(
            "Example.conf",
            "[Script]\n#!include Protected.dconf, Editable.dconf\n",
        );
        fixture.write(
            "Protected.dconf",
            "#!MANAGED-CONFIG https://config.example.test/profile\n[Script]\nProtected = true\n",
        );
        let raw = "Editable = true\n";
        let selected = fixture.write("Editable.dconf", &format!("[Script]\n{raw}"));
        let document = read_script_source(&root, &selected, 2, raw).unwrap();
        assert!(!document.read_only);
        let plan = plan_script_source_edit(
            &root,
            &selected,
            2,
            raw,
            &document.path,
            &document.sha256,
            "false",
        )
        .unwrap();
        assert_eq!(
            plan.documents
                .iter()
                .filter(|document| document.original != document.source)
                .count(),
            1
        );
    }

    #[test]
    fn managed_intermediate_sources_prevent_edits() {
        let fixture = Fixture::new();
        let root = fixture.write("Example.conf", "[Script]\n#!include Parent.dconf\n");
        fixture.write("Parent.dconf", "#!MANAGED-CONFIG https://config.example.test/profile\n[Script]\n#!include Child.dconf\n");
        let raw = "Example = type=generic,script-path=example.js\n";
        let selected = fixture.write("Child.dconf", &format!("[Script]\n{raw}"));
        fixture.write("example.js", "$done({});");
        let document = read_script_source(&root, &selected, 2, raw).unwrap();
        assert!(document.read_only);
        assert!(
            plan_script_source_edit(
                &root,
                &selected,
                2,
                raw,
                &document.path,
                &document.sha256,
                "$done({});"
            )
            .is_err()
        );
    }

    #[test]
    #[cfg(all(unix, feature = "scripting"))]
    fn changing_a_symlink_target_with_identical_contents_invalidates_the_plan() {
        let fixture = Fixture::new();
        let raw = "Example = type=generic,script-path=example.js\n";
        let root = fixture.write("Example.conf", &format!("[Script]\n{raw}"));
        let first = fixture.write("first.js", "$done({});");
        let second = fixture.write("second.js", "$done({});");
        let link = fixture.0.join("example.js");
        std::os::unix::fs::symlink(&first, &link).unwrap();
        let document = read_script_source(&root, &root, 2, raw).unwrap();
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&second, &link).unwrap();
        assert!(
            plan_script_source_edit(
                &root,
                &root,
                2,
                raw,
                &document.path,
                &document.sha256,
                "$done({updated:true});"
            )
            .is_err()
        );
        assert_eq!(std::fs::read_to_string(second).unwrap(), document.content);
    }

    #[test]
    fn remote_non_utf8_and_oversized_sources_fail_visibly() {
        let fixture = Fixture::new();
        let remote_raw =
            "Example = type=generic,script-path=https://scripts.example.test/example.js\n";
        let remote_root = fixture.write("Example.conf", &format!("[Script]\n{remote_raw}"));
        assert!(read_script_source(&remote_root, &remote_root, 2, remote_raw).is_err());
        let raw = "Example = type=generic,script-path=example.js\n";
        let root = fixture.write("Example.conf", &format!("[Script]\n{raw}"));
        let script = fixture.write("example.js", "");
        std::fs::write(&script, [0xff]).unwrap();
        assert!(read_script_source(&root, &root, 2, raw).is_err());
        std::fs::write(&script, vec![b' '; MAX_SOURCE_BYTES + 1]).unwrap();
        assert!(read_script_source(&root, &root, 2, raw).is_err());
    }

    #[test]
    fn local_copy_preserves_remote_parameters_and_detached_annotations_without_writes() {
        let fixture = Fixture::new();
        let raw = "  Example = type=http-request,pattern=^https://example.test,script-path=https://scripts.example.test/a.js?token=mock-secret,argument=mock-secret,timeout=7,debug=true,custom=value  #!MACOS-ONLY # keep\r\n";
        let root = fixture.write("Example.conf", "[Script]\n#!include Scripts.dconf\n");
        let selected = fixture.write(
            "Scripts.dconf",
            &format!("[Script]\r\n{raw}Other = true\r\n"),
        );
        let destination = fixture.0.join("local,script.js");
        let content = "$done({});\n";
        let request = ScriptSourceCopyRequest {
            path: root.clone(),
            source_path: selected.clone(),
            line: 2,
            expected_raw_line: raw.into(),
            expected_script_path: "https://scripts.example.test/a.js?token=mock-secret".into(),
            expected_sha256: fingerprint(content),
            original_content: content.into(),
            content: content.into(),
            destination: destination.clone(),
        };
        assert!(!format!("{request:?}").contains("mock-secret"));
        let plan = plan_script_source_copy(request).unwrap();
        assert!(!destination.exists());
        let canonical_destination = destination
            .parent()
            .unwrap()
            .canonicalize()
            .unwrap()
            .join(destination.file_name().unwrap());
        assert_eq!(plan.creations[0].path, canonical_destination);
        assert_eq!(plan.creations[0].source, content);
        let edit = plan
            .documents
            .iter()
            .find(|edit| edit.path == selected.canonicalize().unwrap())
            .unwrap();
        assert!(
            edit.source
                .contains("#!MACOS-ONLY # keep\r\nOther = true\r\n")
        );
        let entries = crate::profile::script_profile_entries(&edit.source).unwrap();
        let inspection = inspect_script_declaration(&entries[0].definition.body).unwrap();
        assert_eq!(inspection.kind, "http-request");
        assert_eq!(inspection.fields["argument"], "mock-secret");
        assert_eq!(inspection.fields["timeout"], "7");
        assert_eq!(inspection.fields["custom"], "value");
        assert_eq!(
            inspection.source.unwrap(),
            canonical_destination.to_str().unwrap()
        );
        assert_eq!(std::fs::read_to_string(selected).unwrap(), edit.original);
        assert_eq!(
            std::fs::read_to_string(root).unwrap(),
            "[Script]\n#!include Scripts.dconf\n"
        );
    }

    #[test]
    fn local_copy_supports_multiline_inline_and_guards_sources_and_destination() {
        let fixture = Fixture::new();
        let raw = "Example = $done({});\n";
        let root = fixture.write("Example.conf", &format!("[Script]\n{raw}"));
        let document = read_script_source(&root, &root, 2, raw).unwrap();
        let request = || ScriptSourceCopyRequest {
            path: root.clone(),
            source_path: root.clone(),
            line: 2,
            expected_raw_line: raw.into(),
            expected_script_path: document.path.clone(),
            expected_sha256: document.sha256.clone(),
            original_content: document.content.clone(),
            content: "const result = {};\n$done(result);\n".into(),
            destination: fixture.0.join("local.js"),
        };
        let plan = plan_script_source_copy(request()).unwrap();
        let entries = crate::profile::script_profile_entries(&plan.documents[0].source).unwrap();
        assert_eq!(
            inspect_script_declaration(&entries[0].definition.body)
                .unwrap()
                .kind,
            "generic"
        );
        let mut changed = request();
        changed.expected_sha256 = "stale".into();
        assert!(plan_script_source_copy(changed).is_err());
        let mut invalid = request();
        invalid.content = "function (".into();
        assert!(plan_script_source_copy(invalid).is_err());
        let mut relative = request();
        relative.destination = "local.js".into();
        assert!(plan_script_source_copy(relative).is_err());
        fixture.write("local.js", "existing");
        assert!(plan_script_source_copy(request()).is_err());
        std::fs::remove_file(fixture.0.join("local.js")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(fixture.0.join("missing.js"), fixture.0.join("local.js"))
                .unwrap();
            assert!(plan_script_source_copy(request()).is_err());
            std::fs::remove_file(fixture.0.join("local.js")).unwrap();
        }
        fixture.write(
            "Example.conf",
            &format!("#!MANAGED-CONFIG https://config.example.test/profile\n[Script]\n{raw}"),
        );
        assert!(plan_script_source_copy(request()).is_err());
        fixture.write("Example.conf", "[Script]\nExample = false\n");
        assert!(plan_script_source_copy(request()).is_err());
    }

    #[tokio::test]
    async fn remote_source_uses_bound_cache_without_writing_or_executing_code() {
        use crate::runtime::provider::remote_cache::{
            RemoteCacheOptions, RemoteFetchPolicy, cache_file,
        };
        let fixture = Fixture::new();
        let uri = "https://scripts.example.test/example.js?token=mock-secret";
        let raw = format!("Example = type=generic,script-path={uri}\n");
        let root = fixture.write("Example.conf", "#!MANAGED-CONFIG https://config.example.test/profile\n[Script]\n#!include Scripts.dconf\n");
        let selected = fixture.write("Scripts.dconf", &format!("[Script]\n{raw}"));
        let cache = fixture.0.join("cache");
        let path = cache_file(&cache, "scripts", uri);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let content = "throw new Error('mock-secret');";
        std::fs::write(&path, content).unwrap();
        let request = ScriptSourceReadRequest {
            path: root.clone(),
            source_path: selected.clone(),
            line: 2,
            expected_raw_line: raw.clone(),
        };
        assert!(!format!("{request:?}").contains("mock-secret"));
        let options = RemoteCacheOptions {
            cache_dir: cache,
            cache_only: true,
            cache_writes: true,
            ..Default::default()
        };
        use tracing::instrument::WithSubscriber;
        #[derive(Clone)]
        struct LogWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for LogWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let output = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || LogWriter(output.clone()))
            .finish();
        let document =
            read_remote_script_source(request.clone(), &options, &RemoteFetchPolicy::default())
                .with_subscriber(subscriber)
                .await
                .unwrap();
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("remote cache-only hit"));
        assert!(!logs.contains("mock-secret"));
        assert!(!logs.contains("/example.js"));
        assert_eq!(document.kind, "remote");
        assert!(document.read_only);
        assert_eq!(document.path, PathBuf::from(uri));
        assert_eq!(document.content, content);
        assert!(
            read_remote_script_source(
                request.clone(),
                &RemoteCacheOptions {
                    max_bytes: 1,
                    ..options.clone()
                },
                &RemoteFetchPolicy::default()
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
        assert_eq!(
            std::fs::read_to_string(&selected).unwrap(),
            format!("[Script]\n{raw}")
        );
        let stale = ScriptSourceReadRequest {
            expected_raw_line: "changed\n".into(),
            ..request.clone()
        };
        assert!(
            read_remote_script_source(stale, &options, &RemoteFetchPolicy::default())
                .await
                .is_err()
        );
        let local_raw = "Example = true\n";
        fixture.write("Scripts.dconf", &format!("[Script]\n{local_raw}"));
        let local = ScriptSourceReadRequest {
            expected_raw_line: local_raw.into(),
            ..request
        };
        assert!(
            read_remote_script_source(local, &options, &RemoteFetchPolicy::default())
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("not remote")
        );
    }

    #[tokio::test]
    async fn remote_source_downloads_without_cache_writes_and_rechecks_all_profile_sources() {
        use crate::runtime::provider::remote_cache::{RemoteCacheOptions, RemoteFetchPolicy};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for changed in [false, true] {
            let fixture = Fixture::new();
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let uri = format!(
                "http://127.0.0.1:{}/example.js",
                listener.local_addr().unwrap().port()
            );
            let raw = format!("Example = type=generic,script-path={uri}\n");
            let root = fixture.write("Example.conf", "[Script]\n#!include Scripts.dconf\n");
            let selected = fixture.write("Scripts.dconf", &format!("[Script]\n{raw}"));
            let modified_root = root.clone();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buffer = [0u8; 4096];
                assert!(socket.read(&mut buffer).await.unwrap() > 0);
                if changed {
                    std::fs::write(
                        modified_root,
                        "[Script]\n#!include Scripts.dconf\n# external change\n",
                    )
                    .unwrap();
                }
                let content = "$done({});";
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{content}", content.len()).as_bytes()).await.unwrap();
            });
            let options = RemoteCacheOptions {
                cache_dir: fixture.0.join("cache"),
                cache_writes: true,
                timeout: Duration::from_secs(2),
                allow_stale_on_error: false,
                ..Default::default()
            };
            let request = ScriptSourceReadRequest {
                path: root,
                source_path: selected,
                line: 2,
                expected_raw_line: raw,
            };
            let result =
                read_remote_script_source(request, &options, &RemoteFetchPolicy::default()).await;
            if changed {
                assert!(
                    result
                        .err()
                        .unwrap()
                        .to_string()
                        .contains("profile sources changed")
                );
            } else {
                assert_eq!(result.unwrap().content, "$done({});");
            }
            assert!(!options.cache_dir.exists());
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn remote_source_errors_do_not_echo_sensitive_urls() {
        use crate::runtime::provider::remote_cache::{RemoteCacheOptions, RemoteFetchPolicy};
        let fixture = Fixture::new();
        let raw = "Example = type=generic,script-path=https://mock-user:mock-secret@scripts.example.test/example.js?token=mock-secret\n";
        let root = fixture.write("Example.conf", &format!("[Script]\n{raw}"));
        let request = ScriptSourceReadRequest {
            path: root.clone(),
            source_path: root,
            line: 2,
            expected_raw_line: raw.into(),
        };
        let error = read_remote_script_source(
            request,
            &RemoteCacheOptions {
                cache_dir: fixture.0.join("cache"),
                cache_only: true,
                ..Default::default()
            },
            &RemoteFetchPolicy::default(),
        )
        .await
        .err()
        .unwrap()
        .to_string();
        assert_eq!(error, "unable to load remote script source");
    }

    #[test]
    fn inline_source_plans_preserve_detached_declarations_and_annotations() {
        let fixture = Fixture::new();
        let raw = "  Example = true #!MACOS-ONLY # keep\r\n";
        let root_source = "[Script]\r\n#!include Scripts.dconf\r\n[Rule]\r\nFINAL,DIRECT\r\n";
        let root = fixture.write("Example.conf", root_source);
        let original = format!("[Script]\r\n{raw}Other = false\r\n");
        let selected = fixture.write("Scripts.dconf", &original);
        let document = read_script_source(&root, &selected, 2, raw).unwrap();
        assert_eq!(document.kind, "inline");
        assert_eq!(document.content, "true");
        assert_eq!(document.path, selected.canonicalize().unwrap());
        let plan = plan_script_source_edit(
            &root,
            &selected,
            2,
            raw,
            &document.path,
            &document.sha256,
            "false",
        )
        .unwrap();
        assert_eq!(plan.documents.len(), 2);
        assert_eq!(std::fs::read_to_string(&selected).unwrap(), original);
        for edit in &plan.documents {
            assert_eq!(
                edit.source,
                if edit.path == document.path {
                    original.replacen("Example = true", "Example = false", 1)
                } else {
                    root_source.into()
                }
            );
        }
        for value in [
            "false\n[Rule]\nFINAL,REJECT",
            "type=rule,script-path=other.js",
            "false # changed",
            "true //!REQUIREMENT changed",
        ] {
            assert!(
                plan_script_source_edit(
                    &root,
                    &selected,
                    2,
                    raw,
                    &document.path,
                    &document.sha256,
                    value
                )
                .is_err()
            );
        }
        assert!(
            plan_script_source_edit(&root, &selected, 2, raw, &document.path, "stale", "false")
                .is_err()
        );
        let noop = plan_script_source_edit(
            &root,
            &selected,
            2,
            raw,
            &document.path,
            &document.sha256,
            "true",
        )
        .unwrap();
        assert!(
            noop.documents
                .iter()
                .all(|edit| edit.original == edit.source)
        );
        fixture.write(
            "Example.conf",
            &format!("#!MANAGED-CONFIG https://config.example.test/profile\r\n{root_source}"),
        );
        assert!(
            read_script_source(&root, &selected, 2, raw)
                .unwrap()
                .read_only
        );
        assert!(
            plan_script_source_edit(
                &root,
                &selected,
                2,
                raw,
                &document.path,
                &document.sha256,
                "false"
            )
            .is_err()
        );
    }

    #[test]
    #[cfg(feature = "scripting")]
    fn inline_javascript_is_compiled_without_execution_or_changing_its_type() {
        let fixture = Fixture::new();
        let raw = "Example = $done({});\n";
        let root = fixture.write("Example.conf", &format!("[Scripting]\n{raw}"));
        let document = read_script_source(&root, &root, 2, raw).unwrap();
        let plan = plan_script_source_edit(
            &root,
            &root,
            2,
            raw,
            &document.path,
            &document.sha256,
            "while (true) {} $done({});",
        )
        .unwrap();
        assert_eq!(
            plan.documents[0].source,
            "[Scripting]\nExample = while (true) {} $done({});\n"
        );
        for value in ["const invalid = ; $done({});", "true"] {
            assert!(
                plan_script_source_edit(
                    &root,
                    &root,
                    2,
                    raw,
                    &document.path,
                    &document.sha256,
                    value
                )
                .is_err()
            );
        }
    }

    #[test]
    #[cfg(feature = "scripting")]
    fn syntax_validation_compiles_without_running_code_or_revealing_source() {
        for source in [
            "while (true) {}",
            "$done({});",
            "throw new Error('mock-secret');",
            "globalThis.sideEffect = true;",
        ] {
            validate_script_source_syntax(source).unwrap();
        }
        for source in ["const mockSecret = ;", "return 1;", "with ({}) {}"] {
            let error = validate_script_source_syntax(source)
                .unwrap_err()
                .to_string();
            assert!(!error.contains(source));
        }
        assert!(validate_script_source_syntax("\0").is_err());
        validate_script_source_syntax("return true;").unwrap();
        validate_script_source_syntax("spike-eval:DOMAIN,example.test").unwrap();
    }
}
