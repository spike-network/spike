import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const tokens = JSON.parse(
  readFileSync(new URL("../ui/design/tokens.json", import.meta.url), "utf8"),
);
const declarations = (values) =>
  Object.entries(values)
    .map(([key, value]) => `  --sd-${key}: ${value};`)
    .join("\n");
const css = `/* Generated from Spike ui/design/tokens.json v${tokens.version}; do not edit. */
:root {
${declarations({ ...tokens.common, ...tokens.light })}
}
:root[data-spike-theme="dark"],
:root.spike-theme-dark {
${declarations(tokens.dark)}
}
`;
const args = process.argv.slice(2);
const check = args[0] === "--check";
if (check) args.shift();
const targets = args.length
  ? args
  : [fileURLToPath(new URL("../ui/app/design-tokens.css", import.meta.url))];
for (const target of targets) {
  if (check) {
    if (readFileSync(target, "utf8") !== css)
      throw new Error(`Design tokens drift: ${target}`);
  } else writeFileSync(target, css);
}
console.log(
  `Design tokens v${tokens.version}: ${check ? "checked" : "generated"} ${targets.length} file(s)`,
);
