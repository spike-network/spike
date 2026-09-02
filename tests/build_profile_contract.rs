const MANIFEST: &str = include_str!("../Cargo.toml");

#[test]
fn release_and_fast_profiles_keep_distinct_optimization_contracts() {
    for required in [
        "[profile.release]\nlto = true\ncodegen-units = 1",
        "[profile.fast-release]\ninherits = \"release\"\nlto = \"thin\"\ncodegen-units = 16",
    ] {
        assert!(MANIFEST.contains(required), "missing `{required}`");
    }
}
