//! Read or replace one section in the local file that holds it.
//!
//! A section whose body is a single local `#!include` is followed into the
//! included file, so a replacement changes only that file. Callers write the
//! planned text; these functions never modify files.

use crate::profile::{
    ManagedConfig, ParseOptions, parse_file_with_local_sources, parse_str, resolve_include_path,
    split_section_header,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const MAX_FOLLOWED_INCLUDES: usize = 32;

/// Where a section lives and its physical text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSectionSource {
    /// File that holds the section (or would receive a new one).
    pub path: PathBuf,
    /// Lines after the header, unchanged; `None` when the section is absent.
    pub body: Option<String>,
    /// Why a replacement is refused, for sections spread over several sources.
    pub not_replaceable: Option<String>,
}

/// One planned file write for a section replacement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSectionReplacement {
    pub path: PathBuf,
    pub text: String,
}

/// Find the file holding `section` (for example `Rule` or `WireGuard office`).
pub fn locate_profile_section(
    profile: &Path,
    section: &str,
) -> Result<ProfileSectionSource, String> {
    let target = SectionName::parse(section)?;
    let base = profile.parent().unwrap_or(Path::new("."));
    let base_canonical = base
        .canonicalize()
        .map_err(|error| format!("cannot open {}: {error}", base.display()))?;
    let mut path = profile.to_path_buf();
    for _ in 0..=MAX_FOLLOWED_INCLUDES {
        let source = read(&path)?;
        let Some(block) = find_block(&source, &target, &path)? else {
            return Ok(ProfileSectionSource {
                path,
                body: None,
                not_replaceable: None,
            });
        };
        let body = block.body(&source);
        match body_include(&body) {
            BodyInclude::None => {
                return Ok(ProfileSectionSource {
                    path,
                    body: Some(body),
                    not_replaceable: None,
                });
            }
            BodyInclude::Split(reason) => {
                return Ok(ProfileSectionSource {
                    path,
                    body: Some(body),
                    not_replaceable: Some(reason),
                });
            }
            BodyInclude::Local(include) => {
                let next = resolve_include_path(base, &path, &include);
                let canonical = next
                    .canonicalize()
                    .map_err(|error| format!("cannot open include {include}: {error}"))?;
                if !canonical.starts_with(&base_canonical) {
                    return Err(format!("include escapes the profile directory: {include}"));
                }
                path = next;
            }
        }
    }
    Err("too many nested includes".into())
}

/// Plan replacing `section` with `body` in the file that holds it. A missing
/// section is appended to that file. The complete profile is parsed with the
/// planned text before anything is returned.
pub fn plan_profile_section_replacement(
    profile: &Path,
    section: &str,
    body: &str,
) -> Result<ProfileSectionReplacement, String> {
    let located = locate_profile_section(profile, section)?;
    if let Some(reason) = located.not_replaceable {
        return Err(format!(
            "{reason}; edit {} directly",
            located.path.display()
        ));
    }
    let source = read(&located.path)?;
    let text = replace_section_text(&source, section, body)?;
    let canonical = located
        .path
        .canonicalize()
        .map_err(|error| format!("cannot open {}: {error}", located.path.display()))?;
    parse_file_with_local_sources(
        profile,
        &ParseOptions::default(),
        HashMap::from([(canonical, text.clone())]),
    )
    .map_err(|error| format!("the edited profile does not parse: {error}"))?;
    Ok(ProfileSectionReplacement {
        path: located.path,
        text,
    })
}

/// Replace the body of `section` in one document, keeping its header and
/// every other byte. Appends the section when the document lacks it.
pub fn replace_section_text(source: &str, section: &str, body: &str) -> Result<String, String> {
    let target = SectionName::parse(section)?;
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let parsed =
        parse_str(source, &options).map_err(|error| format!("invalid profile: {error}"))?;
    if ManagedConfig::from_profile(&parsed)
        .ok()
        .flatten()
        .is_some()
    {
        return Err("managed profiles are read-only; create a local copy first".into());
    }
    let header = format!("[{}]", target.raw);
    let checked = parse_str(&format!("{header}\n{body}"), &options)
        .map_err(|error| format!("invalid section text: {error}"))?;
    if checked.sections.len() != 1 {
        return Err("section text must not contain section headers".into());
    }
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut body = body.replace("\r\n", "\n").replace('\n', newline);
    if !body.is_empty() && !body.ends_with(newline) {
        body.push_str(newline);
    }
    let fake = Path::new("<string>");
    Ok(match find_block(source, &target, fake)? {
        Some(block) => {
            let lines: Vec<_> = source.split_inclusive('\n').collect();
            let mut text = String::with_capacity(source.len() + body.len());
            text.extend(lines[..=block.header].iter().copied());
            if !lines[block.header].ends_with('\n') {
                text.push_str(newline);
            }
            text.push_str(&body);
            // Keep the blank lines that separate this block from the next one.
            let separator = lines[block.header + 1..block.end]
                .iter()
                .rev()
                .take_while(|line| line.trim().is_empty())
                .count();
            text.extend(lines[block.end - separator..].iter().copied());
            text
        }
        None => {
            let mut text = source.to_owned();
            if !text.is_empty() && !text.ends_with('\n') {
                text.push_str(newline);
            }
            text.push_str(&header);
            text.push_str(newline);
            text.push_str(&body);
            text
        }
    })
}

struct SectionName {
    raw: String,
    name: String,
    arg: Option<String>,
}

impl SectionName {
    fn parse(section: &str) -> Result<Self, String> {
        let raw = section
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim();
        if raw.is_empty() || raw.contains(['[', ']', '\n', '\r']) {
            return Err("section name is invalid".into());
        }
        let (name, arg) = split_section_header(raw);
        Ok(Self {
            raw: raw.to_owned(),
            name,
            arg,
        })
    }
}

/// Zero-based line indices: the header and the first line after the block.
struct Block {
    header: usize,
    end: usize,
}

impl Block {
    fn body(&self, source: &str) -> String {
        source
            .split_inclusive('\n')
            .skip(self.header + 1)
            .take(self.end - self.header - 1)
            .collect()
    }
}

fn find_block(source: &str, target: &SectionName, path: &Path) -> Result<Option<Block>, String> {
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let parsed = parse_str(source, &options)
        .map_err(|error| format!("cannot parse {}: {error}", path.display()))?;
    let line_count = source.split_inclusive('\n').count();
    let mut found = None;
    for (index, section) in parsed.sections.iter().enumerate() {
        if section.name != target.name || section.arg != target.arg {
            continue;
        }
        if found.is_some() {
            return Err(format!(
                "[{}] appears more than once in {}; edit the file directly",
                target.raw,
                path.display()
            ));
        }
        let end = parsed
            .sections
            .get(index + 1)
            .map_or(line_count, |next| next.line - 1);
        found = Some(Block {
            header: section.line - 1,
            end,
        });
    }
    Ok(found)
}

enum BodyInclude {
    None,
    Local(String),
    Split(String),
}

fn body_include(body: &str) -> BodyInclude {
    let mut includes = Vec::new();
    let mut entries = false;
    for raw_line in body.lines() {
        let trimmed = raw_line.trim();
        let (code, _) = crate::profile::strip_inline_comment(trimmed);
        let (code, _) = crate::profile::comment::split_requirement(code);
        let line = code.trim();
        if line
            .get(..9)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("#!include"))
        {
            includes.extend(
                line[9..]
                    .split(',')
                    .map(str::trim)
                    .filter(|path| !path.is_empty())
                    .map(str::to_owned),
            );
        } else if !(line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with("//"))
        {
            entries = true;
        }
    }
    match (includes.as_slice(), entries) {
        ([], _) => BodyInclude::None,
        ([include], false) => {
            let lower = include.to_ascii_lowercase();
            if lower.starts_with("http://") || lower.starts_with("https://") {
                BodyInclude::Split("the section comes from a remote include".into())
            } else {
                BodyInclude::Local(include.clone())
            }
        }
        _ => BodyInclude::Split("the section combines several sources".into()),
    }
}

fn read(path: &Path) -> Result<String, String> {
    crate::profile::parse::read_bounded_text(
        path,
        crate::profile::parse::MAX_PROFILE_DOCUMENT_BYTES,
    )
    .map_err(|error| format!("cannot read {}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Temp(PathBuf);
    impl Temp {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("mock-section-source-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn write(&self, name: &str, text: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, text).unwrap();
            path
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    const MAIN: &str = "[General]\nloglevel = info\n\n[Proxy]\n#!include proxies.conf\n\n[Rule]\nDOMAIN,example.test,DIRECT\nFINAL,DIRECT\n";

    #[test]
    fn replacement_keeps_other_sections_and_line_endings() {
        let source = MAIN
            .replace("#!include proxies.conf\n", "")
            .replace('\n', "\r\n");
        let text = replace_section_text(&source, "rule", "FINAL,REJECT").unwrap();
        assert_eq!(
            text,
            "[General]\r\nloglevel = info\r\n\r\n[Proxy]\r\n\r\n[Rule]\r\nFINAL,REJECT\r\n"
        );
        let appended =
            replace_section_text("[Rule]\nFINAL,DIRECT", "Host", "example.test = 192.0.2.1\n")
                .unwrap();
        assert_eq!(
            appended,
            "[Rule]\nFINAL,DIRECT\n[Host]\nexample.test = 192.0.2.1\n"
        );
    }

    #[test]
    fn replacement_rejects_headers_duplicates_and_managed_profiles() {
        assert!(replace_section_text(MAIN, "Rule", "[Proxy]\nFINAL,DIRECT").is_err());
        let twice = "[Rule]\nFINAL,DIRECT\n[Rule]\nFINAL,DIRECT\n";
        assert!(replace_section_text(twice, "Rule", "FINAL,DIRECT").is_err());
        let managed =
            "#!MANAGED-CONFIG https://example.test/mock.conf interval=3600\n[Rule]\nFINAL,DIRECT\n";
        assert!(
            replace_section_text(managed, "Rule", "FINAL,DIRECT")
                .unwrap_err()
                .contains("managed")
        );
    }

    #[test]
    fn single_local_include_is_followed_and_split_sections_are_refused() {
        let root = Temp::new("follow");
        let main = root.write("main.conf", MAIN);
        let proxies = root.write("proxies.conf", "[Proxy]\nA = direct\n");
        let located = locate_profile_section(&main, "Proxy").unwrap();
        assert_eq!(located.path, proxies);
        assert_eq!(located.body.as_deref(), Some("A = direct\n"));

        let plan = plan_profile_section_replacement(&main, "Proxy", "B = direct\n").unwrap();
        assert_eq!(plan.path, proxies);
        assert_eq!(plan.text, "[Proxy]\nB = direct\n");
        let rules = plan_profile_section_replacement(&main, "Rule", "FINAL,DIRECT\n").unwrap();
        assert_eq!(rules.path, main);
        let general =
            plan_profile_section_replacement(&main, "General", "loglevel = warning").unwrap();
        assert!(
            general
                .text
                .starts_with("[General]\nloglevel = warning\n\n[Proxy]\n")
        );

        let mixed = root.write(
            "mixed.conf",
            "[Proxy]\n#!include proxies.conf\nC = direct\n[Rule]\nFINAL,DIRECT\n",
        );
        let located = locate_profile_section(&mixed, "Proxy").unwrap();
        assert_eq!(located.path, mixed);
        assert!(located.not_replaceable.is_some());
        assert!(plan_profile_section_replacement(&mixed, "Proxy", "D = direct\n").is_err());
        let missing = plan_profile_section_replacement(&main, "Rule", "#!include missing.conf\n");
        assert!(missing.unwrap_err().contains("does not parse"));
    }

    #[test]
    fn body_include_handles_multibyte_utf8_comments_and_inline_include_annotations() {
        let root = Temp::new("utf8-and-comments");
        let proxies = root.write("proxies.conf", "[Proxy]\nA = direct\n");
        let main = root.write(
            "main.conf",
            "[Proxy]\n# 中文规则说明\n#!include proxies.conf # local\n\n[Rule]\n# 中文规则\nFINAL,DIRECT\n",
        );
        let located = locate_profile_section(&main, "Proxy").unwrap();
        assert_eq!(located.path, proxies);
        assert_eq!(located.body.as_deref(), Some("A = direct\n"));

        let rules = locate_profile_section(&main, "Rule").unwrap();
        assert_eq!(rules.path, main);
        assert_eq!(rules.body.as_deref(), Some("# 中文规则\nFINAL,DIRECT\n"));

        let req = root.write(
            "req.conf",
            "[Proxy]\n#!include proxies.conf #!MACOS-ONLY\n[Rule]\nFINAL,DIRECT\n",
        );
        let located = locate_profile_section(&req, "Proxy").unwrap();
        assert_eq!(located.path, proxies);
    }
}
