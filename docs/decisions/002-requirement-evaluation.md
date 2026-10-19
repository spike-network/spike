# 002: Preserve requirement directives without evaluation

Status: Accepted; the platform-only part is superseded by
[Decision 006](006-platform-only-markers.md)

## Context

Profiles may contain `#!REQUIREMENT`, `//!REQUIREMENT`, `#!MACOS-ONLY`,
`#!IOS-ONLY` and `#!TVOS-ONLY`. Evaluating them changes which declarations are
active and can therefore change routing, policy references and duplicate-name
handling. The required platform model and merge behavior are not yet part of
the Linux headless runtime contract.

## Decision

Spike parses and preserves requirement and platform-only directives but does
not evaluate them at runtime. Parser, validator, include, module and reload
work must retain this behavior.

Compatibility reporting must distinguish preserved directives from active
runtime behavior. A feature must not silently use the host platform to select
one branch.

## Consequences

- Profiles remain inspectable without inventing platform semantics.
- Conditional duplicate declarations may require compatibility diagnostics
  rather than runtime branch selection.
- Implementing evaluation requires an explicit replacement decision covering
  platform identity, expression semantics, merge order, validation and reload.

## References

- [Product scope](../reference/feature-scope.md)
- [Profile compatibility](../reference/surge-compatibility.md)
