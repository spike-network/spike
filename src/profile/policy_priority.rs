use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, LazyLock, Mutex};

pub(crate) const MAX_POLICY_PRIORITY_BYTES: usize = 64 * 1024;
pub(crate) const MAX_POLICY_PRIORITY_RULES: usize = 256;
pub(crate) const MAX_POLICY_PRIORITY_PATTERN_BYTES: usize = 4 * 1024;

const MAX_CACHED_PATTERNS: usize = 256;
const REGEX_COMPILED_SIZE_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct CompiledPolicyPriorityRule {
    pub(crate) pattern: String,
    pub(crate) adjustment: f64,
    pub(crate) matcher: Arc<fancy_regex::Regex>,
}

#[derive(Default)]
struct RegexCache {
    entries: HashMap<String, Arc<fancy_regex::Regex>>,
    insertion_order: VecDeque<String>,
}

static REGEX_CACHE: LazyLock<Mutex<RegexCache>> =
    LazyLock::new(|| Mutex::new(RegexCache::default()));

pub(crate) fn compile_policy_priority(
    value: &str,
) -> Result<Vec<CompiledPolicyPriorityRule>, String> {
    if value.len() > MAX_POLICY_PRIORITY_BYTES {
        return Err(format!(
            "value exceeds the {MAX_POLICY_PRIORITY_BYTES}-byte limit"
        ));
    }

    let mut compiled = Vec::new();
    for (index, rule) in value
        .split(';')
        .map(str::trim)
        .filter(|rule| !rule.is_empty())
        .enumerate()
    {
        if index >= MAX_POLICY_PRIORITY_RULES {
            return Err(format!(
                "rule count exceeds the {MAX_POLICY_PRIORITY_RULES}-rule limit"
            ));
        }
        let rule_number = index + 1;
        let Some((pattern, adjustment)) = rule.rsplit_once(':') else {
            return Err(format!("rule {rule_number} must use the REGEX:FACTOR form"));
        };
        let pattern = pattern.trim();
        if pattern.is_empty() {
            return Err(format!("rule {rule_number} has an empty regex"));
        }
        if pattern.len() > MAX_POLICY_PRIORITY_PATTERN_BYTES {
            return Err(format!(
                "rule {rule_number} regex exceeds the {MAX_POLICY_PRIORITY_PATTERN_BYTES}-byte limit"
            ));
        }
        let adjustment = adjustment
            .trim()
            .parse::<f64>()
            .map_err(|_| format!("rule {rule_number} factor is not a number"))?;
        if !adjustment.is_finite() || adjustment <= 0.0 {
            return Err(format!(
                "rule {rule_number} factor must be finite and positive"
            ));
        }

        let matcher = compile_pattern(pattern)
            .map_err(|error| format!("rule {rule_number} regex is invalid: {error}"))?;
        compiled.push(CompiledPolicyPriorityRule {
            pattern: pattern.to_string(),
            adjustment,
            matcher,
        });
    }
    Ok(compiled)
}

fn compile_pattern(pattern: &str) -> Result<Arc<fancy_regex::Regex>, fancy_regex::Error> {
    if let Some(matcher) = regex_cache().entries.get(pattern).map(Arc::clone) {
        return Ok(matcher);
    }

    let matcher = Arc::new(
        fancy_regex::RegexBuilder::new(pattern)
            .delegate_size_limit(REGEX_COMPILED_SIZE_LIMIT)
            .delegate_dfa_size_limit(REGEX_COMPILED_SIZE_LIMIT)
            .build()?,
    );
    let mut cache = regex_cache();
    if let Some(existing) = cache.entries.get(pattern) {
        return Ok(Arc::clone(existing));
    }
    while cache.entries.len() >= MAX_CACHED_PATTERNS {
        let Some(oldest) = cache.insertion_order.pop_front() else {
            break;
        };
        cache.entries.remove(&oldest);
    }
    cache.insertion_order.push_back(pattern.to_string());
    cache
        .entries
        .insert(pattern.to_string(), Arc::clone(&matcher));
    Ok(matcher)
}

fn regex_cache() -> std::sync::MutexGuard<'static, RegexCache> {
    REGEX_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_rules_and_reuses_matchers() {
        let first = compile_policy_priority("^(?!Backup).*:0.5;Node:1.2").unwrap();
        let second = compile_policy_priority("^(?!Backup).*:0.5").unwrap();

        assert_eq!(first.len(), 2);
        assert_eq!(first[0].adjustment, 0.5);
        assert!(first[0].matcher.is_match("Primary").unwrap());
        assert!(!first[0].matcher.is_match("Backup 1").unwrap());
        assert!(Arc::ptr_eq(&first[0].matcher, &second[0].matcher));
    }

    #[test]
    fn rejects_invalid_rules() {
        for value in ["missing-factor", ":1", "(:1", "Node:0", "Node:NaN"] {
            assert!(compile_policy_priority(value).is_err(), "{value}");
        }
    }

    #[test]
    fn enforces_input_budgets_before_compilation() {
        let long_pattern = "a".repeat(MAX_POLICY_PRIORITY_PATTERN_BYTES + 1);
        let too_many_rules = std::iter::repeat_n("a:1", MAX_POLICY_PRIORITY_RULES + 1)
            .collect::<Vec<_>>()
            .join(";");
        let oversized_value = "a:1;".repeat(MAX_POLICY_PRIORITY_BYTES / 4 + 1);

        assert!(compile_policy_priority(&format!("{long_pattern}:1")).is_err());
        assert!(compile_policy_priority(&too_many_rules).is_err());
        assert!(compile_policy_priority(&oversized_value).is_err());
    }
}
