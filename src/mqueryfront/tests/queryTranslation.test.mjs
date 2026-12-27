import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import { transformSync } from "esbuild";

const require = createRequire(import.meta.url);
const React = require("react");
const { renderToStaticMarkup } = require("react-dom/server");

function load(react = React, api = {}, name = "QueryTranslation", mocks = {}) {
    const source = readFileSync(
        new URL(`../src/query/${name}.jsx`, import.meta.url),
        "utf8",
    );
    const { code } = transformSync(source, { loader: "jsx", format: "cjs" });
    const module = { exports: {} };
    const mockedRequire = (name) => {
        if (name === "react") return react;
        if (name === "../api") return { __esModule: true, default: api };
        if (name in mocks) return { __esModule: true, default: mocks[name] };
        return require(name);
    };
    new Function("module", "exports", "require", code)(
        module,
        module.exports,
        mockedRequire,
    );
    return module.exports;
}

test("renders rule plans, size terms and the search-wide outcome", () => {
    const { TranslationDetails } = load();
    const translation = {
        query: "{}",
        note: "Combined query exceeded the size limit.",
        rules: [
            {
                rule: "planned",
                all: false,
                query: "({414243} & filesize >= 2 & filesize < 4096)",
            },
            {
                rule: "unplanned",
                all: true,
                query: "{}",
                fallbacks: ["no usable atoms"],
            },
            { rule: "shortened", all: false, omitted: true },
        ],
    };
    const job = { lane: "sweep", lane_reason: "The search is broad." };
    const html = renderToStaticMarkup(
        React.createElement(TranslationDetails, { translation, job }),
    );
    for (const text of [
        "How this search runs",
        "sweep",
        "The search is broad.",
        "Combined query exceeded the size limit.",
        "every file",
        "all selected files are candidates",
    ]) {
        assert.ok(html.includes(text), `missing ${text}`);
    }
    assert.match(html, /<details[^>]*>/);
    assert.doesNotMatch(html, /<details[^>]*\sopen/);
    const rows = html.match(/<tr>.*?<\/tr>/g);
    const row = (name) => rows.find((item) => item.includes(`>${name}</th>`));
    assert.match(
        row("planned"),
        /Planned.*\{414243\}.*filesize &gt;= 2.*filesize &lt; 4096/,
    );
    assert.match(
        row("unplanned"),
        /No index constraint.*no usable atoms.*\{\}/,
    );
    assert.match(row("shortened"), /Planned.*Details omitted.*Unknown/);

    const narrowed = renderToStaticMarkup(
        React.createElement(TranslationDetails, {
            translation: { query: "{414243}", rules: [translation.rules[0]] },
            job: { lane: "interactive" },
        }),
    );
    assert.match(narrowed, /Combined index query:.*\{414243\}/);
    assert.doesNotMatch(narrowed, /every file/);
});

test("hides empty translations and keeps returned text as text", () => {
    const { TranslationDetails } = load();
    const render = (translation) =>
        renderToStaticMarkup(
            React.createElement(TranslationDetails, {
                translation,
                job: { lane: "batch" },
            }),
        );
    for (const translation of [null, undefined, {}, { rules: [] }]) {
        assert.equal(render(translation), "");
    }
    const html = render({ query: "{}", note: "<script>alert(1)</script>" });
    assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert.ok(!html.includes("<script>"));
});

test("caps long rule tables and reports load failures", async () => {
    const { TranslationDetails } = load();
    const rules = Array.from({ length: 205 }, (_, i) => ({
        rule: `r${i}`,
        all: false,
        query: "{01}",
    }));
    const html = renderToStaticMarkup(
        React.createElement(TranslationDetails, {
            translation: { rules },
            job: {},
        }),
    );
    assert.equal((html.match(/<tr>/g) || []).length, 201);
    assert.ok(html.includes("5 more rules not shown."));

    const states = [];
    let effect;
    const react = {
        ...React,
        useState: () => [null, (value) => states.push(value)],
        useEffect: (fn) => (effect = fn),
    };
    const failing = load(react, {
        get: () => Promise.reject(new Error("500")),
    });
    failing.default({ qhash: "x", job: {} });
    effect();
    await new Promise((resolve) => setImmediate(resolve));
    assert.ok(states.some((s) => s?.unavailable));
});

test("discards a translation response after changing jobs", async () => {
    const requests = [];
    const states = [];
    let effect;
    const react = {
        ...React,
        useState: () => [null, (value) => states.push(value)],
        useEffect: (fn) => (effect = fn),
    };
    const api = {
        get: (path) =>
            new Promise((resolve) => requests.push({ path, resolve })),
    };
    const QueryTranslation = load(react, api).default;
    QueryTranslation({ qhash: "first", job: {} });
    const cleanup = effect();
    cleanup();
    QueryTranslation({ qhash: "second", job: {} });
    effect();
    assert.deepEqual(
        requests.map(({ path }) => path),
        ["/job/first/translation", "/job/second/translation"],
    );
    requests[1].resolve({ data: { query: "second" } });
    requests[0].resolve({ data: { query: "first" } });
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(states.filter(Boolean), [{ query: "second" }]);
});

test("the job page shows the panel only for the current job", () => {
    const empty = () => null;
    const panel = ({ qhash, job }) =>
        React.createElement("output", null, `${qhash}: ${job.lane}`);
    const { default: Status } = load(React, {}, "QueryResultsStatus", {
        "../components/QueryProgressBar": empty,
        "./QueryMatches": empty,
        "./QueryExplain": empty,
        "./QueryTranslation": panel,
    });
    const job = { id: "first", lane: "batch", status: "processing" };
    const render = (qhash) =>
        renderToStaticMarkup(React.createElement(Status, { job, qhash }));
    assert.match(render("first"), /first: batch/);
    assert.doesNotMatch(render("second"), /<output>/);
});

test("a canary miss is visible outside the collapsed hunt certificate", () => {
    const empty = () => null;
    const { default: Status } = load(React, {}, "QueryResultsStatus", {
        "../components/QueryProgressBar": empty,
        "./QueryMatches": empty,
        "./QueryExplain": empty,
        "./QueryTranslation": empty,
    });
    const render = (status) =>
        renderToStaticMarkup(
            React.createElement(Status, {
                job: {
                    status: "done",
                    certificate: {
                        coverage_ok: true,
                        canary: { default: { status } },
                    },
                },
            }),
        );
    assert.match(render("miss"), /role="alert">The canary found a match/);
    assert.doesNotMatch(render("pending"), /role="alert"/);
    assert.doesNotMatch(render("complete"), /role="alert"/);
});

test("explains a file's stage and its reason", () => {
    const { Explanation } = load(React, {}, "QueryExplain");
    const html = renderToStaticMarkup(
        React.createElement(Explanation, {
            answer: {
                stage: "match",
                reason: "It matched.",
                error: "the file can't be read",
            },
        }),
    );
    assert.match(html, /<strong>match<\/strong>: It matched\./);
    assert.match(html, /the file can&#x27;t be read/);
    assert.match(
        renderToStaticMarkup(
            React.createElement(Explanation, { answer: { error: "busy" } }),
        ),
        /busy/,
    );
});
