import { useEffect, useState } from "react";

/** Per-viewer display conveniences only. Never credentials, review state or data. */
export interface Prefs {
  density: "comfortable" | "compact";
  wrapSource: boolean;
  reduceMotion: boolean;
  theme: "light" | "dark";
}
const KEY = "workspace.display.v1";
const DEFAULTS: Prefs = {
  density: "comfortable",
  wrapSource: false,
  reduceMotion: false,
  theme: "light",
};

function read(): Prefs {
  try {
    const raw = window.localStorage.getItem(KEY);
    const value = raw ? JSON.parse(raw) : {};
    return {
      density: value.density === "compact" ? "compact" : "comfortable",
      wrapSource: value.wrapSource === true,
      reduceMotion: value.reduceMotion === true,
      theme: value.theme === "dark" ? "dark" : "light",
    };
  } catch {
    return DEFAULTS;
  }
}

const listeners = new Set<(p: Prefs) => void>();
let current: Prefs | undefined;

export function getPrefs(): Prefs {
  return (current ??= read());
}

export function setPrefs(patch: Partial<Prefs>) {
  current = { ...getPrefs(), ...patch };
  try {
    window.localStorage.setItem(KEY, JSON.stringify(current));
  } catch {
    /* storage blocked: preference lasts for this page only */
  }
  applyPrefs(current);
  listeners.forEach((l) => l(current!));
}

export function applyPrefs(p: Prefs = getPrefs()) {
  const root = document.documentElement;
  root.dataset.density = p.density;
  root.dataset.reduceMotion = String(p.reduceMotion);
  root.dataset.theme = p.theme;
}

export function usePrefs(): Prefs {
  const [p, set] = useState(getPrefs);
  useEffect(() => {
    listeners.add(set);
    return () => void listeners.delete(set);
  }, []);
  return p;
}
