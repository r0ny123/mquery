import assert from "node:assert/strict";
import { test } from "node:test";
import { latestOnly } from "../src/query/latest.js";

const later = () => {
    let resolve;
    const promise = new Promise((r) => (resolve = r));
    return { promise, resolve };
};

test("an answer overtaken by a newer load is dropped", async () => {
    const latest = latestOnly();
    const a = later();
    const b = later();
    const first = latest(() => a.promise);
    const second = latest(() => b.promise);
    b.resolve("B");
    a.resolve("A"); // Arrives last, but was asked first.
    assert.equal(await second, "B");
    assert.equal(await first, undefined);
});

test("a load on its own is used", async () => {
    const latest = latestOnly();
    assert.equal(await latest(async () => 1), 1);
    assert.equal(await latest(async () => 2), 2);
});
