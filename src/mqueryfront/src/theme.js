import { useSyncExternalStore } from "react";

// Light or dark: the one picked, or what the system asks for.
const KEY = "theme";
const listeners = new Set();

export function currentTheme() {
    return document.documentElement.getAttribute("data-bs-theme") ?? "light";
}

function show(theme) {
    document.documentElement.setAttribute("data-bs-theme", theme);
    listeners.forEach((listener) => listener());
}

export function initTheme() {
    let stored = null;
    try {
        stored = localStorage.getItem(KEY);
    } catch {
        // Nothing stored.
    }
    const dark = window.matchMedia("(prefers-color-scheme: dark)").matches;
    show(stored ?? (dark ? "dark" : "light"));
}

export function setTheme(theme) {
    try {
        localStorage.setItem(KEY, theme);
    } catch {
        // Not remembered.
    }
    show(theme);
}

function subscribe(listener) {
    listeners.add(listener);
    return () => listeners.delete(listener);
}

export const useTheme = () => useSyncExternalStore(subscribe, currentTheme);
