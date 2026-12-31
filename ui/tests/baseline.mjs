import { execFileSync } from "node:child_process";
import { globSync } from "node:fs";
import { basename, extname } from "node:path";

export const baseline = process.env.UI_BASELINE_REF;
const git = (...args) => execFileSync("git", args, { encoding: "utf8" });
const flat =
  baseline &&
  git("ls-tree", "--full-tree", "--name-only", `${baseline}:ui/app`)
    .split("\n")
    .includes("dashboard-groups.tsx");

// Older benchmarks load just the measured components from Git. Their siblings
// still come from the working tree, where they now live in feature directories.
export function baselineSource(file) {
  if (!flat || !file.endsWith(".tsx")) return git("show", `${baseline}:ui/${file}`);
  const source = git("show", `${baseline}:ui/app/${basename(file)}`);
  const modules = new Map(
    globSync("app/**/*.ts{,x}").map((path) => [
      basename(path, extname(path)),
      path.replaceAll("\\", "/").slice(0, -extname(path).length),
    ]),
  );
  return source.replace(/from "\.\/([\w-]+)"/g, (match, name) =>
    modules.has(name) ? `from "@/${modules.get(name)}"` : match,
  );
}
