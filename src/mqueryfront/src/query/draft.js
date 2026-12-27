// The rule being written, kept in the browser so that a reload or a closed
// tab does not lose it. Storage may be full or turned off: then there is
// no draft, and nothing else changes.
const KEY = "ruleDraft";

export function loadDraft() {
    try {
        return localStorage.getItem(KEY) ?? "";
    } catch {
        return "";
    }
}

export function saveDraft(text) {
    try {
        localStorage.setItem(KEY, text);
    } catch {
        // No draft.
    }
}

export function clearDraft() {
    try {
        localStorage.removeItem(KEY);
    } catch {
        // No draft.
    }
}
