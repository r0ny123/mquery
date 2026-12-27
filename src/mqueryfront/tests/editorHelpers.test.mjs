import assert from "node:assert/strict";
import { test } from "node:test";
import YARA from "../src/query/yara-lang.js";

test("the colouring knows every word of the condition language", () => {
    const { keywords, typeKeywords } = YARA.TOKEN_PROVIDER;
    for (const word of ["none", "with", "defined", "base64", "icontains"]) {
        assert.ok(keywords.includes(word), word);
    }
    for (const word of ["uint8", "int64be", "uint16be"]) {
        assert.ok(typeKeywords.includes(word), word);
    }
});
