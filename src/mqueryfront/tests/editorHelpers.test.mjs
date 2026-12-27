import assert from "node:assert/strict";
import { test } from "node:test";
import { loadDraft, saveDraft, clearDraft } from "../src/query/draft.js";
import { missingImports } from "../src/query/quickFix.js";
import YARA from "../src/query/yara-lang.js";

test("the draft survives until cleared, and storage errors are ignored", () => {
    const items = new Map();
    globalThis.localStorage = {
        getItem: (k) => items.get(k) ?? null,
        setItem: (k, v) => items.set(k, v),
        removeItem: (k) => items.delete(k),
    };
    assert.equal(loadDraft(), "");
    saveDraft("rule a {}");
    assert.equal(loadDraft(), "rule a {}");
    clearDraft();
    assert.equal(loadDraft(), "");

    const denied = () => {
        throw new Error("denied");
    };
    globalThis.localStorage = {
        getItem: denied,
        setItem: denied,
        removeItem: denied,
    };
    saveDraft("x");
    clearDraft();
    assert.equal(loadDraft(), "");
    delete globalThis.localStorage;
});

test("an unknown module name offers its import", () => {
    const marker = (name, code = "E009") => ({
        code,
        message: `unknown identifier \`${name}\`\nthis identifier has not been declared`,
    });
    const modules = { math: {}, pe: null };
    assert.deepEqual(missingImports([marker("math")], modules), ["math"]);
    assert.deepEqual(
        missingImports([marker("math"), marker("math")], modules),
        ["math"],
    );
    assert.deepEqual(missingImports([marker("foo")], modules), []);
    assert.deepEqual(missingImports([marker("pe", "E001")], modules), []);
});

test("the colouring knows every word of the condition language", () => {
    const { keywords, typeKeywords } = YARA.TOKEN_PROVIDER;
    for (const word of ["none", "with", "defined", "base64", "icontains"]) {
        assert.ok(keywords.includes(word), word);
    }
    for (const word of ["uint8", "int64be", "uint16be"]) {
        assert.ok(typeKeywords.includes(word), word);
    }
});
