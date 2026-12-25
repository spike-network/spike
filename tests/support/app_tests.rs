//! The app crate's integration-test targets, as its manifest declares them.

use std::path::Path;

const APP_MANIFEST: &str = include_str!("../../crates/spike-app/Cargo.toml");

/// `(target name, source)` for every `[[test]]` the app manifest declares.
pub fn app_test_targets() -> Vec<(String, String)> {
    let app = Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/spike-app");
    APP_MANIFEST
        .split("[[test]]")
        .skip(1)
        .map(|block| {
            let field = |key: &str| {
                block
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix(key)?
                            .trim_start()
                            .strip_prefix("= \"")?
                            .strip_suffix('"')
                    })
                    .unwrap_or_else(|| panic!("[[test]] without {key}:{block}"))
            };
            let path = app.join(field("path"));
            let source = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            (field("name").to_owned(), source)
        })
        .collect()
}
