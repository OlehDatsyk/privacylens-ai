import { useSyncExternalStore } from "react";

/** Light, dark or the system setting. Only this preference is kept in localStorage. */
export type Theme = "light" | "dark" | "system";

const KEY = "pl.theme";
const media = () => window.matchMedia?.("(prefers-color-scheme: dark)");

export function storedTheme(): Theme {
  try {
    const value = localStorage.getItem(KEY);
    return value === "light" || value === "dark" ? value : "system";
  } catch {
    return "system";
  }
}

export function applyTheme(theme: Theme = storedTheme()) {
  const dark = theme === "dark" || (theme === "system" && Boolean(media()?.matches));
  document.documentElement.classList.toggle("dark", dark);
  listeners.forEach((notify) => notify());
}

const listeners = new Set<() => void>();

/** The theme on screen, for components that cannot use the CSS tokens. */
export const useActiveTheme = () =>
  useSyncExternalStore(
    (notify) => {
      listeners.add(notify);
      return () => listeners.delete(notify);
    },
    () => (document.documentElement.classList.contains("dark") ? "dark" : "light"),
  );

export function setTheme(theme: Theme) {
  try {
    localStorage.setItem(KEY, theme);
  } catch {
    /* storage unavailable: the choice lasts until reload */
  }
  applyTheme(theme);
}

media()?.addEventListener?.("change", () => applyTheme());
