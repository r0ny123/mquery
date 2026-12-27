import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import { transformSync } from "esbuild";
import { suggest } from "../src/query/yaraComplete.js";
import * as latest from "../src/query/latest.js";

const require = createRequire(import.meta.url);
const error = { code: "E009", message: "unknown identifier", start: 0, end: 2 };
const busy = { response: { status: 503 } };

function load(name, mocks, { setTimeout, clearTimeout } = globalThis) {
    const source = readFileSync(
        new URL(`../src/query/${name}.jsx`, import.meta.url),
        "utf8",
    );
    const { code } = transformSync(source, { loader: "jsx", format: "cjs" });
    const module = { exports: {} };
    new Function("module", "require", "setTimeout", "clearTimeout", code)(
        module,
        (id) => (id in mocks ? mocks[id] : require(id)),
        setTimeout,
        clearTimeout,
    );
    return module.exports.default;
}

function editor() {
    const timers = new Map();
    const requests = [];
    const markers = new Map();
    let text = "A";
    let version = 1;
    let timer = 0;
    let contentChanged;
    const model = {
        getValue: () => text,
        getVersionId: () => version,
        getPositionAt: (offset) => ({ lineNumber: 1, column: offset + 1 }),
    };
    const monaco = {
        MarkerSeverity: { Error: 8, Info: 2 },
        KeyMod: { CtrlCmd: 0 },
        KeyCode: { Enter: 0 },
        editor: {
            addEditorAction() {},
            setModelMarkers: (_, owner, next) => markers.set(owner, next),
        },
    };
    const QueryMonaco = load(
        "QueryMonaco",
        {
            "monaco-editor/esm/vs/editor/edcore.main": monaco,
            "@monaco-editor/react": {
                loader: { config() {}, init: () => ({ then() {} }) },
            },
            "../api": {
                post: (_, body, signal) =>
                    new Promise((resolve, reject) => {
                        const request = {
                            text: body.raw_yara,
                            resolve: (errors, error_count) =>
                                resolve({ data: { errors, error_count } }),
                            reject,
                        };
                        signal.addEventListener("abort", () => {
                            request.aborted = true;
                            reject(new Error("canceled"));
                        });
                        requests.push(request);
                    }),
                errorText: (error) => error.message,
            },
            "./yara-lang": {},
            "./yaraComplete": {},
            "./quickFix": {},
        },
        {
            setTimeout: (callback, delay) => {
                timers.set(++timer, { callback, delay });
                return timer;
            },
            clearTimeout: (id) => timers.delete(id),
        },
    );
    const component = new QueryMonaco({ onValueChanged() {} });
    component.handleEditorDidMount(
        {
            getModel: () => model,
            getValue: model.getValue,
            onDidChangeModelContent(callback) {
                contentChanged = callback;
                return { dispose: () => (contentChanged = undefined) };
            },
        },
        monaco,
    );
    return {
        component,
        markers,
        requests,
        texts: () => requests.map((request) => request.text),
        edit(value) {
            text = value;
            version++;
            contentChanged?.();
            component.render().props.onChange(value);
        },
        // Run the timers due within `limit` ms; the request timeout is not.
        tick(limit = 9000) {
            for (const [id, { callback, delay }] of [...timers]) {
                if (delay <= limit && timers.delete(id)) callback();
            }
        },
    };
}

const flush = () => new Promise(setImmediate);

test("a newer edit supersedes a check in flight", async () => {
    const ui = editor();
    ui.component.check();
    ui.edit("B");
    ui.tick();
    assert.deepEqual(ui.texts(), ["A", "B"]);
    assert.ok(ui.requests[0].aborted);
    ui.requests[1].resolve([error]);
    await flush();
    assert.equal(ui.markers.get("yara-x")[0].message, error.message);
});

test("a stalled check is given up on and not retried until an edit", async () => {
    const ui = editor();
    ui.component.check();
    ui.tick(Infinity);
    await flush();
    assert.ok(ui.requests[0].aborted);
    ui.tick();
    assert.deepEqual(ui.texts(), ["A"]);
    ui.edit("B");
    ui.tick();
    assert.deepEqual(ui.texts(), ["A", "B"]);
});

test("busy checks keep being retried while the text stays the same", async () => {
    const ui = editor();
    ui.edit("B");
    for (let i = 0; i < 5; i++) {
        ui.tick();
        ui.requests[i].reject(busy);
        await flush();
    }
    ui.tick();
    ui.requests[5].resolve([error]);
    await flush();
    assert.deepEqual(ui.texts(), Array(6).fill("B"));
    assert.equal(ui.markers.get("yara-x")[0].message, error.message);
});

test("errors past the ones sent are counted in the editor", async () => {
    const ui = editor();
    ui.component.check();
    ui.requests[0].resolve([error], 101);
    await flush();
    const [, more] = ui.markers.get("yara-x");
    assert.equal(more.message, "100 more errors not shown");
    assert.equal(more.severity, 2);
});

test("a stale busy check cannot retry against newer text", async () => {
    const ui = editor();
    ui.component.check();
    ui.edit("B");
    ui.requests[0].reject(busy);
    await flush();
    ui.tick();
    ui.requests[1].resolve([error]);
    await flush();
    ui.tick();
    assert.deepEqual(ui.texts(), ["A", "B"]);
    assert.equal(ui.markers.get("yara-x")[0].message, error.message);
});

test("busy checks preserve markers until the text changes", async () => {
    const ui = editor();
    ui.component.check();
    ui.requests[0].resolve([error]);
    await flush();
    ui.component.check();
    ui.requests[1].reject(busy);
    await flush();
    ui.tick();
    ui.requests[2].reject(busy);
    await flush();
    assert.equal(ui.markers.get("yara-x")[0].message, error.message);
    ui.edit("B");
    assert.deepEqual(ui.markers.get("yara-x"), []);
});

test("returning to earlier text discards the earlier check's markers", async () => {
    const ui = editor();
    ui.component.check();
    ui.edit("B");
    ui.edit("A");
    ui.requests[0].resolve([error]);
    await flush();
    assert.deepEqual(ui.markers.get("yara-x"), []);
});

test("a submission's answer is shown only beside the text it was for", async () => {
    const ui = editor();
    let answer;
    const QueryPage = load("QueryPage", {
        "../api": {
            post: () => new Promise((...settle) => (answer = settle)),
            errorText: (error) => error.message,
        },
        "../utils": {},
        "./latest": latest,
        "./draft": { loadDraft: () => "", saveDraft() {} },
        "./QueryLayoutManager": "layout",
        "../components/ErrorBoundary": "boundary",
        "react-router": {
            useParams: () => ({}),
            useLocation: () => ({}),
            useNavigate: () => () => {},
        },
    });
    const { type: Page, props } = QueryPage();
    const page = new Page(props);
    page.setState = (state) => (page.state = { ...page.state, ...state });
    page.editorRef.current = ui.component;

    let submit = page.submitJob("parse");
    answer[1](new Error("refused"));
    await submit;
    assert.equal(page.state.queryError, "refused");
    assert.deepEqual(ui.texts(), ["A"]);

    submit = page.submitJob("parse");
    ui.edit("B");
    answer[0]({ data: "plan" });
    await submit;
    assert.equal(page.state.queryPlan, null);
    submit = page.submitJob("parse");
    ui.edit("C");
    answer[1](new Error("stale"));
    await submit;
    assert.equal(page.state.queryError, "refused");
});

test("leaving a job for a new search brings the draft back", () => {
    let draft = "mine";
    const QueryPage = load("QueryPage", {
        "../api": {},
        "../utils": {},
        "./latest": latest,
        "./draft": {
            loadDraft: () => draft,
            saveDraft: (text) => (draft = text),
        },
        "./QueryLayoutManager": "layout",
        "../components/ErrorBoundary": "boundary",
        "react-router": {
            useParams: () => ({}),
            useNavigate: () => () => {},
        },
    });
    const { type: Page, props } = QueryPage();
    const page = new Page(props);
    page.setState = (state) => (page.state = { ...page.state, ...state });
    const fromJob = () =>
        page.componentDidUpdate({ params: { hash: "J" }, navigate() {} });

    // "Query" in the menu: the job's rule gives way to the draft.
    page.state.rawYara = "rule of the job";
    fromJob();
    assert.equal(page.state.rawYara, "mine");
    assert.equal(page.state.job, null);

    // "Edit": the job's rule is now the one being written.
    page.state.rawYara = "rule of the job";
    page.handleEditQuery();
    fromJob();
    assert.equal(page.state.rawYara, "rule of the job");
    assert.equal(draft, "rule of the job");
});

test("completion ignores commented imports after strings with slashes", () => {
    const text =
        'rule a { meta: url = "https://example.com" /*\nimport "pe"\n*/ condition: pe';
    const items = suggest(text, text.length, { pe: {} });
    assert.equal(items.find((item) => item.label === "pe").imports, true);
});

test("completion recognises compact imports and rule sections", () => {
    const text =
        'import /* module */ "pe" rule a { condition: /* strings: */ pe';
    const items = suggest(text, text.length, { pe: {} });
    assert.equal(items.find((item) => item.label === "pe").imports, false);
    assert.ok(items.some((item) => item.label === "filesize"));
});

test("an import counts only from where it is", () => {
    const text = "rule a { condition: pe.is_dll() and pe";
    const items = suggest(text + '}\nimport "pe"', text.length, { pe: {} });
    assert.equal(items.find((item) => item.label === "pe").imports, true);
});

test("completion offers module functions with their arguments", () => {
    const pe = { imphash: [""], exports: ["string", "int"], sections: {} };
    const text = "rule a { condition: pe.";
    const items = suggest(text, text.length, { pe });
    assert.deepEqual(items, [
        {
            label: "imphash",
            kind: "function",
            insert: "imphash()",
            detail: "imphash()",
        },
        {
            label: "exports",
            kind: "function",
            insert: "exports($0)",
            detail: "exports(string)\nexports(int)",
        },
        { label: "sections", kind: "field" },
    ]);
});

test("matches shown are those of the latest filter", async () => {
    const asked = [];
    const QueryPage = load("QueryPage", {
        "../api": {
            get: (path, params) =>
                new Promise((resolve) => asked.push({ params, resolve })),
            errorText: (error) => error.message,
        },
        "../utils": {},
        "./latest": latest,
        "./draft": { loadDraft: () => "", saveDraft() {} },
        "./QueryLayoutManager": "layout",
        "../components/ErrorBoundary": "boundary",
        "react-router": {
            useParams: () => ({}),
            useLocation: () => ({}),
            useNavigate: () => () => {},
        },
    });
    const { type: Page, props } = QueryPage();
    const page = new Page(props);
    page.setState = (state, then) => {
        page.state = { ...page.state, ...state };
        then?.();
    };
    page.handleFilter({ rule: "a" });
    page.handleFilter({ rule: "b" });
    const [a, b] = asked;
    assert.deepEqual([a.params.rule, b.params.rule], ["a", "b"]);
    b.resolve({ data: { matches: ["b"] } });
    a.resolve({ data: { matches: ["a"] } }); // Late: overtaken by b.
    await new Promise((resolve) => setTimeout(resolve));
    assert.deepEqual(page.state.matches, ["b"]);
    assert.equal(page.state.keep.rule, "b");
});

function pollingPage() {
    const asked = [];
    const paths = [];
    const polls = [];
    const ticks = [];
    const timers = {
        setTimeout(tick, ms) {
            ticks.push(tick);
            return polls.push(ms);
        },
        clearTimeout() {},
    };
    const QueryPage = load(
        "QueryPage",
        {
            "../api": {
                get: (path, params) => {
                    paths.push({ path, params });
                    return new Promise((resolve) => asked.push(resolve));
                },
                errorText: (error) => error.message,
            },
            "../utils": { isStatusFinished: (status) => status === "done" },
            "./latest": latest,
            "./draft": { loadDraft: () => "", saveDraft() {} },
            "./QueryLayoutManager": "layout",
            "../components/ErrorBoundary": "boundary",
            "react-router": {
                useParams: () => ({ hash: "hunt" }),
                useLocation: () => ({}),
                useNavigate: () => () => {},
            },
        },
        timers,
    );
    const { type: Page, props } = QueryPage();
    const page = new Page(props);
    page.setState = (state, then) => {
        page.state = { ...page.state, ...state };
        then?.();
    };
    return { page, asked, polls, paths, ticks };
}

test("the first results page supplies the rule, job and poll interval", async () => {
    for (const total_files of [0, 5, 400, 40000]) {
        const { page, asked, polls, paths } = pollingPage();
        page.state = { ...page.state, activePage: 2, keep: { tag: "old" } };
        const job = { status: "processing", total_files, raw_yara: "rule r" };
        page.fetchJob();
        assert.deepEqual(paths, [
            { path: "/matches/hunt", params: { offset: 0, limit: 20 } },
        ]);
        asked[0]({ data: { job, matches: ["first"] } });
        await new Promise(setImmediate);
        assert.equal(page.state.job, job);
        assert.equal(page.state.rawYara, job.raw_yara);
        assert.deepEqual(page.state.matches, ["first"]);
        assert.deepEqual(polls, [[5, 400].includes(total_files) ? 15 : 75]);
    }
});

test("a submitted rule stays until its page is here", async () => {
    const { page, asked } = pollingPage();
    page.state.rawYara = "submitted";
    page.fetchJob();
    assert.equal(page.state.rawYara, "submitted");
    assert.equal(page.state.isCollapsed, false);
    const job = { status: "processing", raw_yara: "submitted" };
    asked[0]({ data: { job, matches: [] } });
    await new Promise(setImmediate);
    assert.equal(page.state.isCollapsed, true);
});

test("leaving a search while the page loads stops its polling", async () => {
    const { page, asked, polls } = pollingPage();
    const pending = page.trackJob();
    page.cancelJobReload();
    const job = { status: "processing", raw_yara: "old rule" };
    asked[0]({ data: { job, matches: ["old"] } });
    await pending;
    assert.equal(page.state.job, null);
    assert.equal(page.state.rawYara, "");
    assert.deepEqual(polls, []);
});

test("an early final page catches the certificate and keeps a last check", async () => {
    for (const total_files of [0, 5, 40000]) {
        const { page, asked, polls, ticks } = pollingPage();
        page.loadFacets = () => {};
        const job = { status: "done", total_files };
        const answer = async (pending) => {
            asked.shift()({ data: { job, matches: [] } });
            await pending;
        };
        await answer(page.trackJob());
        const first = total_files === 0 ? 250 : 25;
        if (total_files <= 1000) {
            assert.deepEqual(polls, [first]);
            await answer(ticks.shift()());
            assert.deepEqual(polls, [first, 5000 - first]);
        } else {
            assert.deepEqual(polls, [5000]);
        }
        await answer(ticks.shift()());
        assert.equal(ticks.length, 0);
        job.certificate = { coverage_ok: true };
        await answer(page.trackJob());
        assert.equal(ticks.length, 0);
    }
});

test("late facets do not replace the counts of a different search", async () => {
    const { page, asked } = pollingPage();
    const pending = page.loadFacets();
    const previous = page.props;
    page.props = { ...previous, params: { hash: "another" } };
    page.componentDidUpdate(previous);
    asked[0]({ data: { total: 7 } });
    await pending;
    assert.equal(page.state.facets, null);
});

test("an overtaken poll of the job does not start a second one", async () => {
    const { page, asked, polls } = pollingPage();
    const first = page.trackJob(); // Still loading when kept live:
    const second = page.trackJob(); // a new poll starts.
    const running = { data: { job: { status: "processing" } } };
    asked[1](running);
    asked[0](running);
    await Promise.all([first, second]);
    assert.deepEqual(polls, [75]);
});
