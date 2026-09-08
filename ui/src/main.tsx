import { createRoot } from "react-dom/client";
import { Dashboard } from "../app/dashboard";
import { I18nProvider } from "../app/i18n";
import "../app/globals.css";
import { watchTheme } from "../lib/theme";

watchTheme();

createRoot(document.getElementById("root")!).render(
  <I18nProvider>
    <Dashboard />
  </I18nProvider>,
);
