import assert from "node:assert/strict";
import { test } from "node:test";
import { contextLines } from "../src/components/matchContext.js";

const same = (x) => x;

test("splits into lines and marks the match", () => {
    const sample = { before: "abc", matching: "def", after: "gh" };
    assert.deepEqual(contextLines(sample, 4, same), [
        [
            { text: "abc", bold: false },
            { text: "d", bold: true },
        ],
        [
            { text: "ef", bold: true },
            { text: "gh", bold: false },
        ],
    ]);
});

test("markup in the sample stays text", () => {
    const evil = '<a href="javascript:alert(1)">x</a>';
    const sample = { before: "", matching: evil, after: "<b>" };
    const lines = contextLines(sample, 1000, same);
    assert.equal(lines.length, 1);
    assert.deepEqual(lines[0], [
        { text: evil, bold: true },
        { text: "<b>", bold: false },
    ]);
});

test("empty match and empty context", () => {
    assert.deepEqual(
        contextLines({ before: "ab", matching: "", after: "" }, 8, same),
        [[{ text: "ab", bold: false }]],
    );
    assert.deepEqual(
        contextLines({ before: "", matching: "", after: "" }, 8, same),
        [],
    );
});

test("match ending on a line boundary, context a multiple of the width", () => {
    const sample = { before: "abcd", matching: "efgh", after: "ij" };
    assert.deepEqual(contextLines(sample, 4, same), [
        [{ text: "abcd", bold: false }],
        [{ text: "efgh", bold: true }],
        [{ text: "ij", bold: false }],
    ]);
});
