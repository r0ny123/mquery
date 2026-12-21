import assert from "node:assert/strict";
import { test } from "node:test";
import { toggleRule } from "../src/query/ruleFilter.js";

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
