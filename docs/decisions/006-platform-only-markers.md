# 006: Evaluate platform-only markers at runtime

Status: Accepted

Supersedes the platform-only part of
[Decision 002](002-requirement-evaluation.md). `#!REQUIREMENT` and
`//!REQUIREMENT` stay frozen as described there.

## Context

`#!MACOS-ONLY`, `#!IOS-ONLY` and `#!TVOS-ONLY` name a fixed platform and carry
no expression, version variable or unknown condition. Shared profiles use them
to keep entries that only make sense on one Apple platform away from the
others. Keeping such entries active on Linux or Windows can add listeners,
rules or duplicate declarations that the profile author never meant to run.

## Decision

- Platform identity is the build target: macOS builds match `#!MACOS-ONLY`;
  no Spike build matches `#!IOS-ONLY` or `#!TVOS-ONLY`; Linux and Windows
  builds match none of the three.
- Runtime loads, `check`, `effective`, capture and TPROXY plans, doctor and
  group listing parse with `ParseOptions::current_platform_only`. Lines whose
  marker does not match are skipped before include expansion, so a skipped
  `#!include` target is not read or fetched. Module overlays and remote
  include documents are filtered the same way.
- A module whose `#!system` lists platforms is applied only when the list
  names the build platform (`mac` or `macos` on macOS). Other runtime loads
  skip the whole module before validating it; an empty value places no
  restriction.
- `parse`, profile diffs and editors keep the default options and see every
  line with its marker, so write-back never drops platform-specific entries.
  Editor candidate and publication namespaces filter entries after loading;
  include scopes are not dropped there.
- Compatibility reports list platform-only markers as active.

## Consequences

- Reload uses the same parse path, so changing a marker takes effect on the
  next snapshot.
- Validation only sees entries for the current platform; an invalid entry
  marked for another platform no longer fails the load.
- Requirement expressions still enter the runtime unconditionally.

## References

- [Decision 002](002-requirement-evaluation.md)
- [Profile compatibility](../reference/surge-compatibility.md)
