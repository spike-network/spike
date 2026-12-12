use super::*;
use crate::profile::profile_section_source_catalog;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "spike-mixed-section-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&directory).unwrap();
        Self(directory.canonicalize().unwrap())
    }

    fn write(&self, name: &str, source: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, source).unwrap();
        path
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join(name)).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const ROOT: &str = "[Proxy]\n# main comment\nMain = socks5, 192.0.2.1, 1080\n#!include Shared.dconf\n[Proxy Group]\nGroup = select, Main, Shared\n#!include Groups.dconf\n[Rule]\nFINAL, Group\n";
const SHARED: &str = "[Proxy]\n// shared comment\nShared = socks5, 192.0.2.2, 1080 #!MACOS-ONLY\n";
const GROUPS: &str = "[Proxy Group]\nAuto = fallback, Main, Shared\n";

fn mixed() -> (Fixture, PathBuf) {
    let fixture = Fixture::new();
    let root = fixture.write("Main.conf", ROOT);
    fixture.write("Shared.dconf", SHARED);
    fixture.write("Groups.dconf", GROUPS);
    (fixture, root)
}

fn plan(root: &Path, section: &str, mutation: MixedSectionMutation) -> Result<(), String> {
    let catalog = profile_section_source_catalog(root, section, None)?;
    for document in plan_mixed_section_edit(&catalog, root, section, &mutation)?.documents {
        if document.source != document.original {
            std::fs::write(&document.path, document.source).unwrap();
        }
    }
    Ok(())
}

fn proxy(body: &str) -> PolicyDefinition {
    PolicyDefinition::Proxy(crate::profile::parse_proxy_definition(body).unwrap())
}

fn group(body: &str) -> PolicyDefinition {
    PolicyDefinition::Group(crate::profile::parse_group_definition(body).unwrap())
}

#[test]
fn lists_entries_in_configuration_order_with_their_files() {
    let (fixture, root) = mixed();
    let catalog = profile_section_source_catalog(&root, "Proxy", None).unwrap();
    let listed = mixed_section_entries(&catalog, &root, "Proxy").unwrap();
    assert!(listed.editable, "{:?}", listed.reason);
    assert_eq!(listed.root, fixture.0.join("Main.conf"));
    let entries: Vec<_> = listed
        .entries
        .iter()
        .map(|entry| match &entry.entry {
            SectionEntry::Proxy(proxy) => (
                proxy.name.as_str(),
                entry.display_path.to_str().unwrap(),
                proxy.line,
            ),
            SectionEntry::Group(_) => unreachable!(),
        })
        .collect();
    assert_eq!(
        entries,
        [("Main", "Main.conf", 3), ("Shared", "Shared.dconf", 3)]
    );

    let catalog = profile_section_source_catalog(&root, "Proxy Group", None).unwrap();
    let groups = mixed_section_entries(&catalog, &root, "Proxy Group").unwrap();
    assert_eq!(groups.entries.len(), 2);
    assert_eq!(groups.entries[1].display_path, Path::new("Groups.dconf"));
}

#[test]
fn edits_go_back_to_their_file_and_new_entries_to_the_main_profile() {
    let (fixture, root) = mixed();
    plan(
        &root,
        "Proxy",
        MixedSectionMutation::Update {
            path: fixture.0.join("Shared.dconf"),
            line: 3,
            expected_raw_line: "Shared = socks5, 192.0.2.2, 1080 #!MACOS-ONLY\n".into(),
            definition: proxy("socks5, 192.0.2.3, 1080"),
        },
    )
    .unwrap();
    assert_eq!(
        fixture.read("Shared.dconf"),
        "[Proxy]\n// shared comment\nShared = socks5, 192.0.2.3, 1080 #!MACOS-ONLY\n"
    );
    assert_eq!(fixture.read("Main.conf"), ROOT);

    plan(
        &root,
        "Proxy",
        MixedSectionMutation::Add {
            name: "Added".into(),
            definition: proxy("socks5, 192.0.2.4, 1080"),
        },
    )
    .unwrap();
    plan(
        &root,
        "Proxy",
        MixedSectionMutation::Duplicate {
            path: fixture.0.join("Shared.dconf"),
            line: 3,
            expected_raw_line: "Shared = socks5, 192.0.2.3, 1080 #!MACOS-ONLY\n".into(),
            name: "Copy".into(),
            definition: proxy("socks5, 192.0.2.3, 1080"),
        },
    )
    .unwrap();
    let main = fixture.read("Main.conf");
    assert!(main.contains("Added = socks5, 192.0.2.4, 1080\n"), "{main}");
    assert!(main.contains("Copy = socks5, 192.0.2.3, 1080\n"), "{main}");
    assert!(main.contains("# main comment\n"));
    assert_eq!(fixture.read("Shared.dconf").matches('=').count(), 1);

    plan(
        &root,
        "Proxy Group",
        MixedSectionMutation::Update {
            path: fixture.0.join("Groups.dconf"),
            line: 2,
            expected_raw_line: "Auto = fallback, Main, Shared\n".into(),
            definition: group("fallback, Shared, Main"),
        },
    )
    .unwrap();
    assert_eq!(
        fixture.read("Groups.dconf"),
        "[Proxy Group]\nAuto = fallback, Shared, Main\n"
    );
}

#[test]
fn new_names_are_unique_across_files() {
    let (fixture, root) = mixed();
    for name in ["Shared", "Auto"] {
        let error = plan(
            &root,
            "Proxy",
            MixedSectionMutation::Add {
                name: name.into(),
                definition: proxy("socks5, 192.0.2.4, 1080"),
            },
        )
        .unwrap_err();
        assert!(error.contains("conflicts"), "{name}: {error}");
    }
    assert_eq!(fixture.read("Main.conf"), ROOT);
}

#[test]
fn deleting_an_included_entry_changes_only_its_file_and_checks_references() {
    let (fixture, root) = mixed();
    fixture.write("Groups.dconf", "[Proxy Group]\nAuto = fallback, Main\n");
    let delete = |raw: &str| MixedSectionMutation::Delete {
        path: fixture.0.join("Shared.dconf"),
        line: 3,
        expected_raw_line: raw.into(),
    };
    // `Group` still names `Shared`.
    let error = plan(
        &root,
        "Proxy",
        delete("Shared = socks5, 192.0.2.2, 1080 #!MACOS-ONLY\n"),
    )
    .unwrap_err();
    assert!(error.contains("undefined policy `Shared`"), "{error}");
    std::fs::write(&root, ROOT.replace("select, Main, Shared", "select, Main")).unwrap();
    let error = plan(&root, "Proxy", delete("Shared = stale\n")).unwrap_err();
    assert!(error.contains("changed outside the editor"), "{error}");
    plan(
        &root,
        "Proxy",
        delete("Shared = socks5, 192.0.2.2, 1080 #!MACOS-ONLY\n"),
    )
    .unwrap();
    assert!(!fixture.read("Shared.dconf").contains("Shared ="));
    assert!(fixture.read("Shared.dconf").contains("// shared comment"));
}

#[test]
fn remote_managed_or_locked_sources_keep_the_section_read_only() {
    let (fixture, root) = mixed();
    let check = |expected: &str| {
        let catalog = profile_section_source_catalog(&root, "Proxy", None).unwrap();
        let listed = mixed_section_entries(&catalog, &root, "Proxy").unwrap();
        assert!(!listed.editable);
        assert!(listed.entries.is_empty());
        let reason = listed.reason.unwrap();
        assert!(reason.contains(expected), "{reason}");
        let error = plan_mixed_section_edit(
            &catalog,
            &root,
            "Proxy",
            &MixedSectionMutation::Add {
                name: "Added".into(),
                definition: proxy("socks5, 192.0.2.4, 1080"),
            },
        )
        .unwrap_err();
        assert!(error.contains(expected), "{error}");
    };

    let shared = fixture.0.join("Shared.dconf");
    let mut permissions = std::fs::metadata(&shared).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&shared, permissions.clone()).unwrap();
    check("not writable");
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(&shared, permissions).unwrap();

    fixture.write(
        "Shared.dconf",
        &format!("#!MANAGED-CONFIG https://config.example.test/mock\n{SHARED}"),
    );
    check("managed");

    fixture.write("Shared.dconf", SHARED);
    std::fs::write(
        &root,
        ROOT.replace(
            "#!include Shared.dconf",
            "#!include Shared.dconf\n#!include https://config.example.test/proxies.conf",
        ),
    )
    .unwrap();
    check("remote");
}

#[test]
fn only_policy_sections_and_matching_definitions_are_accepted() {
    let (fixture, root) = mixed();
    let catalog = profile_section_source_catalog(&root, "Rule", None).unwrap();
    assert!(mixed_section_entries(&catalog, &root, "Rule").is_err());
    let error = plan(
        &root,
        "Proxy",
        MixedSectionMutation::Add {
            name: "Added".into(),
            definition: group("select, Main"),
        },
    )
    .unwrap_err();
    assert!(error.contains("does not belong"), "{error}");
    assert_eq!(fixture.read("Main.conf"), ROOT);
}

#[test]
fn new_entries_land_in_the_main_profile_proxy_section() {
    let (fixture, root) = mixed();
    plan(
        &root,
        "Proxy",
        MixedSectionMutation::Add {
            name: "Added".into(),
            definition: proxy("socks5, 192.0.2.4, 1080"),
        },
    )
    .unwrap();
    let main = fixture.read("Main.conf");
    let proxy_section = &main[..main.find("[Proxy Group]").unwrap()];
    assert!(
        proxy_section.contains("Added = socks5, 192.0.2.4, 1080\n"),
        "{main}"
    );
}

#[test]
fn a_section_of_only_local_includes_is_editable() {
    let fixture = Fixture::new();
    let root = fixture.write(
        "Main.conf",
        "[Proxy]\nMain = socks5, 192.0.2.1, 1080\n[Proxy Group]\n#!include One.dconf\n#!include Two.dconf\n[Rule]\nFINAL, First\n",
    );
    fixture.write("One.dconf", "[Proxy Group]\nFirst = select, Main\n");
    fixture.write("Two.dconf", "[Proxy Group]\nSecond = select, Main, First\n");
    let catalog = profile_section_source_catalog(&root, "Proxy Group", None).unwrap();
    let listed = mixed_section_entries(&catalog, &root, "Proxy Group").unwrap();
    assert!(listed.editable, "{:?}", listed.reason);
    let files: Vec<_> = listed
        .entries
        .iter()
        .map(|entry| entry.display_path.to_str().unwrap())
        .collect();
    assert_eq!(files, ["One.dconf", "Two.dconf"]);

    plan(
        &root,
        "Proxy Group",
        MixedSectionMutation::Update {
            path: fixture.0.join("Two.dconf"),
            line: 2,
            expected_raw_line: "Second = select, Main, First\n".into(),
            definition: group("select, First, Main"),
        },
    )
    .unwrap();
    assert_eq!(
        fixture.read("Two.dconf"),
        "[Proxy Group]\nSecond = select, First, Main\n"
    );
    assert_eq!(
        fixture.read("One.dconf"),
        "[Proxy Group]\nFirst = select, Main\n"
    );
    plan(
        &root,
        "Proxy Group",
        MixedSectionMutation::Add {
            name: "Added".into(),
            definition: group("select, Main"),
        },
    )
    .unwrap();
    let main = fixture.read("Main.conf");
    let groups = &main[main.find("[Proxy Group]").unwrap()..main.find("[Rule]").unwrap()];
    assert!(
        groups.contains("#!include One.dconf\n#!include Two.dconf\n"),
        "{main}"
    );
    assert!(groups.contains("Added = select, Main\n"), "{main}");
}
