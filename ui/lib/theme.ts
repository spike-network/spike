export type Theme = "system" | "light" | "dark";
const key = "spike.eui.theme";
let current: Theme = "system";
export function readTheme(): Theme {
  try {
    const value = localStorage.getItem(key);
    return value === "light" || value === "dark" ? value : "system";
  } catch {
    return "system";
  }
}
export function applyTheme(theme: Theme) {
  document.documentElement.dataset.spikeTheme =
    theme === "system"
      ? window.matchMedia("(prefers-color-scheme: dark)").matches
        ? "dark"
        : "light"
      : theme;
}
export function saveTheme(theme: Theme) {
  current = theme;
  try {
    localStorage.setItem(key, theme);
  } catch {
    /* Session-only when storage is blocked. */
  }
  applyTheme(theme);
}
export function watchTheme() {
  current = readTheme();
  applyTheme(current);
  const media = window.matchMedia("(prefers-color-scheme: dark)");
  media.addEventListener("change", () => {
    if (current === "system") applyTheme(current);
  });
  window.addEventListener("storage", (event) => {
    if (event.key !== key && event.key !== null) return;
    current = readTheme();
    applyTheme(current);
  });
}
