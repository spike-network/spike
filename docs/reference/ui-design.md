# UI Design Contract

The embedded UI, Spike Deck and LuCI use versioned semantic tokens from
`ui/design/tokens.json`. Each repository ships a generated `design-tokens.css`;
there is no runtime CDN or sibling-repository build dependency.

## Updating Tokens

Run `node scripts/ui-design.mjs` to regenerate the embedded copy. Pass additional
output paths to regenerate the copies in Deck (`design-tokens.css`) and LuCI
(`luci-app-spike/htdocs/luci-static/resources/design-tokens.css`). Use `--check`
with the same paths to detect drift. Commit each repository independently.

## Visual States

- Accent means selected or primary action, not healthy. A selected member can fail.
- Success, warning and danger use distinct tokens and visible text or an icon.
- Missing measurements stay neutral; a missing value is not a zero-latency result.
- Keep core-provided ordering, selection basis, task progress and failure facts.
- Use system fonts, 14px body text, 13px secondary text and tabular numeric values.
- Desktop controls are 32px; touch targets are at least 44px. Small icon glyphs
  may sit within larger targets. Spacing follows a 4px grid and controls use 6px corners.
- Use unframed sections with separators. Reserve framed surfaces for repeated
  items, dialogs and editors. Avoid decorative gradients, glow and background grids.
- Long names may truncate only with a full-name title or accessible label.

## Platform Boundaries

Deck retains its compact popup and browser proxy ownership. The embedded UI
retains wide-screen navigation and detailed runtime views. LuCI retains host
navigation, UCI forms and Save & Apply. LuCI follows the host theme; Deck and
the embedded UI offer system, light and dark modes stored locally.

## Verification

Compare light/dark groups, selected-but-failed nodes, pending/empty results,
long names, forms and connection details using synthetic data. Check 320px and
390px phone views, the 410px extension popup and wide desktop views. Also test
the installed extension and LuCI host theme: a standalone fixture cannot prove
host integration. Check keyboard focus and reduced motion, not only screenshots.

For local comparison, build `ui/` and run `node scripts/ui-preview.mjs` with
optional Deck and LuCI repository paths, followed by an optional local LuCI
theme CSS path. The loopback-only server at port 8768 loads actual client assets
with synthetic API data and mocked extension APIs. It rejects runtime mutations;
it does not activate a proxy or replace installed extensions. LuCI's preview
uses the shared group fixture when opened through this server.
