use spike_core::profile::{
    COMMON_GROUP_PARAMS, COMMON_PROXY_PARAMS, FLAG_MODIFIERS, GENERAL_KEYS, GROUP_TYPES,
    PROXY_TYPES, RULE_TYPES,
};
use spike_core::runtime::{CapabilityCategory, CapabilityStatus, capability_inventory};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Clone, Copy)]
enum StatusDialect {
    Compatibility,
    ProtocolMaturity,
}

#[test]
fn schema_capabilities_have_explicit_registry_entries() {
    let inventory = capability_inventory();
    let mut seen = BTreeSet::new();
    for entry in &inventory {
        assert!(
            seen.insert((category_name(entry.category), entry.name)),
            "duplicate capability inventory entry: {:?} {}",
            entry.category,
            entry.name
        );
    }

    let missing: Vec<_> = inventory
        .iter()
        .filter(|entry| entry.reason.contains("capability registry"))
        .map(|entry| format!("{}:{}", category_name(entry.category), entry.name))
        .collect();
    assert!(
        missing.is_empty(),
        "schema items missing capability registry classifications: {}",
        missing.join(", ")
    );

    assert_schema_matches_registry(
        CapabilityCategory::GeneralKey,
        GENERAL_KEYS.iter().map(|schema| schema.name),
    );
    assert_schema_matches_registry(
        CapabilityCategory::Rule,
        RULE_TYPES.iter().map(|schema| schema.name),
    );
    assert_schema_matches_registry(
        CapabilityCategory::Group,
        GROUP_TYPES.iter().map(|schema| schema.name),
    );
    assert_schema_matches_registry(
        CapabilityCategory::ProxyType,
        PROXY_TYPES.iter().map(|schema| schema.name),
    );
    assert_schema_matches_registry(
        CapabilityCategory::ProxyParameter,
        COMMON_PROXY_PARAMS
            .iter()
            .copied()
            .chain(
                PROXY_TYPES
                    .iter()
                    .flat_map(|schema| {
                        schema
                            .required_params
                            .iter()
                            .chain(schema.optional_params.iter())
                    })
                    .copied(),
            )
            .chain(["username", "password"]),
    );
    assert_schema_matches_registry(
        CapabilityCategory::GroupParameter,
        COMMON_GROUP_PARAMS.iter().copied().chain(
            GROUP_TYPES
                .iter()
                .flat_map(|schema| schema.params.iter())
                .copied(),
        ),
    );
    assert_schema_matches_registry(
        CapabilityCategory::RuleModifier,
        FLAG_MODIFIERS.iter().copied(),
    );
}

fn assert_schema_matches_registry(
    category: CapabilityCategory,
    schema_names: impl IntoIterator<Item = &'static str>,
) {
    let schema: BTreeSet<_> = schema_names.into_iter().map(str::to_string).collect();
    let registered: BTreeSet<_> = capability_inventory()
        .into_iter()
        .filter(|entry| entry.category == category)
        .map(|entry| entry.name.to_string())
        .collect();
    assert_eq!(
        registered,
        schema,
        "{} schema and capability registry inventories differ",
        category_name(category)
    );
}

#[test]
fn customer_facing_matrices_match_capability_inventory() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compatibility = root.join("docs/reference/surge-compatibility.md");
    let maturity = root.join("docs/reference/protocol-maturity.md");

    assert_documented_inventory(
        CapabilityCategory::GeneralKey,
        &compatibility,
        "general",
        1,
        0,
        StatusDialect::Compatibility,
        &[],
    );
    assert_documented_inventory(
        CapabilityCategory::Group,
        &compatibility,
        "group",
        0,
        1,
        StatusDialect::Compatibility,
        &[],
    );
    assert_documented_inventory(
        CapabilityCategory::Rule,
        &compatibility,
        "rule",
        0,
        1,
        StatusDialect::Compatibility,
        // A rule modifier documented next to its rule type.
        &["PROCESS-NAME,...,include-children"],
    );
    assert_documented_inventory(
        CapabilityCategory::ProxyType,
        &maturity,
        "proxy",
        0,
        1,
        StatusDialect::ProtocolMaturity,
        &["REJECT", "REJECT-*"],
    );
}

fn assert_documented_inventory(
    category: CapabilityCategory,
    path: &Path,
    block_name: &str,
    name_column: usize,
    status_column: usize,
    dialect: StatusDialect,
    ignored_names: &[&str],
) {
    let expected: BTreeMap<_, _> = capability_inventory()
        .into_iter()
        .filter(|entry| entry.category == category)
        .map(|entry| (entry.name.to_string(), entry.status))
        .collect();
    let actual = read_markdown_inventory(
        path,
        block_name,
        name_column,
        status_column,
        dialect,
        ignored_names,
    );
    assert_eq!(
        actual,
        expected,
        "{} inventory in {} drifted from the capability registry",
        category_name(category),
        path.display()
    );
}

fn read_markdown_inventory(
    path: &Path,
    block_name: &str,
    name_column: usize,
    status_column: usize,
    dialect: StatusDialect,
    ignored_names: &[&str],
) -> BTreeMap<String, CapabilityStatus> {
    let document = std::fs::read_to_string(path).unwrap();
    let start = format!("<!-- capability-inventory:{block_name}:start -->");
    let end = format!("<!-- capability-inventory:{block_name}:end -->");
    let (_, after_start) = document
        .split_once(&start)
        .unwrap_or_else(|| panic!("missing `{start}` in {}", path.display()));
    let (block, _) = after_start
        .split_once(&end)
        .unwrap_or_else(|| panic!("missing `{end}` in {}", path.display()));

    let mut inventory = BTreeMap::new();
    for line in block.lines().map(str::trim) {
        if !line.starts_with('|') || !line.ends_with('|') {
            continue;
        }
        let columns: Vec<_> = line.trim_matches('|').split('|').map(str::trim).collect();
        let Some(status_cell) = columns.get(status_column) else {
            continue;
        };
        let Some(status) = parse_status(status_cell, dialect) else {
            continue;
        };
        let names = columns
            .get(name_column)
            .unwrap_or_else(|| panic!("inventory row has no name column: `{line}`"));
        for name in inline_code_spans(names) {
            if ignored_names.contains(&name) {
                continue;
            }
            assert!(
                inventory.insert(name.to_string(), status).is_none(),
                "duplicate documented capability `{name}` in {}",
                path.display()
            );
        }
    }
    inventory
}

fn parse_status(cell: &str, dialect: StatusDialect) -> Option<CapabilityStatus> {
    match dialect {
        StatusDialect::Compatibility if cell.contains('✅') => Some(CapabilityStatus::Active),
        StatusDialect::Compatibility if cell.contains('🟡') => Some(CapabilityStatus::Partial),
        StatusDialect::Compatibility if cell.contains('🟠') => Some(CapabilityStatus::ParseOnly),
        StatusDialect::Compatibility if cell.contains('❌') => Some(CapabilityStatus::Unsupported),
        StatusDialect::ProtocolMaturity if cell.contains("Stable") => {
            Some(CapabilityStatus::Active)
        }
        StatusDialect::ProtocolMaturity
            if cell.contains("Beta") || cell.contains("Experimental") =>
        {
            Some(CapabilityStatus::Partial)
        }
        StatusDialect::ProtocolMaturity if cell.contains("Parse-only") => {
            Some(CapabilityStatus::ParseOnly)
        }
        StatusDialect::ProtocolMaturity if cell.contains("Unsupported") => {
            Some(CapabilityStatus::Unsupported)
        }
        _ => None,
    }
}

fn inline_code_spans(cell: &str) -> impl Iterator<Item = &str> {
    cell.split('`')
        .enumerate()
        .filter_map(|(index, value)| (index % 2 == 1).then_some(value))
}

const fn category_name(category: CapabilityCategory) -> &'static str {
    match category {
        CapabilityCategory::Directive => "directive",
        CapabilityCategory::Section => "section",
        CapabilityCategory::GeneralKey => "general",
        CapabilityCategory::Rule => "rule",
        CapabilityCategory::RuleModifier => "rule-modifier",
        CapabilityCategory::Group => "group",
        CapabilityCategory::GroupParameter => "group-parameter",
        CapabilityCategory::ProxyType => "proxy",
        CapabilityCategory::ProxyParameter => "proxy-parameter",
    }
}
