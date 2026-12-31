import type { Tab } from "../dashboard-model";

export type EventDestination = { tab: Tab; panel?: "providers" };

export function eventDestination(target?: string): EventDestination | null {
  switch (target) {
    case "providers":
      return { tab: "overview", panel: "providers" };
    case "overview":
    case "groups":
    case "connections":
    case "diagnostics":
    case "config":
    case "events":
    case "logs":
      return { tab: target };
    default:
      return null;
  }
}
