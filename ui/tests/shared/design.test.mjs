import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { test } from "node:test";
import { watchTheme, saveTheme } from "../../lib/theme.ts";

const tokens = JSON.parse(readFileSync(new URL("../../design/tokens.json", import.meta.url)));
const luminance = (hex) => {
  const rgb = [1, 3, 5]
    .map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((x) => (x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
  return rgb[0] * 0.2126 + rgb[1] * 0.7152 + rgb[2] * 0.0722;
};
test("shared semantic text colors meet 4.5:1 on their surfaces", () => {
  for (const mode of ["light", "dark"]) {
    const t = tokens[mode];
    const pairs = [
      ["text", "surface"],
      ["muted", "surface"],
      ["muted", "surface-alt"],
      ["accent", "selected"],
      ["on-accent", "accent"],
    ];
    for (const name of ["success", "warning", "danger", "info"]) pairs.push([name, `${name}-soft`]);
    for (const [fg, bg] of pairs) {
      const a = luminance(t[fg]),
        b = luminance(t[bg]);
      assert.ok((Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05) >= 4.5, `${mode} ${fg}/${bg}`);
    }
  }
});
test("generated tokens are current", () => {
  execFileSync(process.execPath, [
    new URL("../../../scripts/ui-design.mjs", import.meta.url).pathname,
    "--check",
  ]);
});
test("theme follows system until explicit choice, survives unavailable storage", () => {
  const events = {};
  const media = { matches: true, addEventListener: (_, fn) => (events.media = fn) };
  const values = new Map();
  globalThis.localStorage = {
    getItem: (key) => values.get(key),
    setItem: (key, value) => values.set(key, value),
  };
  globalThis.document = { documentElement: { dataset: {} } };
  globalThis.window = {
    matchMedia: () => media,
    addEventListener: (name, fn) => (events[name] = fn),
  };
  watchTheme();
  assert.equal(document.documentElement.dataset.spikeTheme, "dark");
  saveTheme("light");
  events.media();
  assert.equal(document.documentElement.dataset.spikeTheme, "light");
  saveTheme("system");
  media.matches = false;
  events.media();
  assert.equal(document.documentElement.dataset.spikeTheme, "light");
  values.set("spike.eui.theme", "dark");
  events.storage({ key: "spike.eui.theme" });
  assert.equal(document.documentElement.dataset.spikeTheme, "dark");
  localStorage.setItem = () => {
    throw Error("blocked");
  };
  saveTheme("light");
  events.media();
  assert.equal(document.documentElement.dataset.spikeTheme, "light");
  for (const key of ["localStorage", "document", "window"]) delete globalThis[key];
});
