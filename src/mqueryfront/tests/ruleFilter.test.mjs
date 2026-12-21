import assert from "node:assert/strict";
import { test } from "node:test";
import { facetOptions, toggleRule } from "../src/query/ruleFilter.js";

test("a rule badge filters through the workbench", () => {
    const keep = { type: "pe" };
    assert.deepEqual(toggleRule(keep, "a"), { type: "pe", rule: "a" });
    assert.deepEqual(toggleRule({ rule: "a" }, "b"), { rule: "b" });
});

test("a second click shows every rule again", () => {
    assert.deepEqual(toggleRule({ rule: "a", tag: "x" }, "a"), {
        rule: "",
        tag: "x",
    });
});

test("the value filtered on stays listed", () => {
    assert.deepEqual(facetOptions({ a: 3 }, "a"), [["a", 3]]);
    assert.deepEqual(facetOptions({ a: 3 }, "z"), [
        ["a", 3],
        ["z", null],
    ]);
    assert.deepEqual(facetOptions(undefined, ""), []);
});
