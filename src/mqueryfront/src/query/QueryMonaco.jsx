import React, { Component } from "react";
import * as monaco from "monaco-editor/esm/vs/editor/edcore.main";
import Editor, { loader } from "@monaco-editor/react";
import YARA from "./yara-lang";
import { suggest } from "./yaraComplete";
import { missingImports } from "./quickFix";
import api, { errorText } from "../api";

loader.config({ monaco });

// Milliseconds without typing before the rule is checked, before a
// check is given up on, and before one that failed for want of a server
// is tried again, doubling up to the last.
const CHECK_DELAY = 300;
// Longer than the server's own compile limit, so it gives up first.
const CHECK_TIMEOUT = 40000;
const RETRY_DELAYS = [1000, 2000, 4000, 8000];

function editorTheme(theme, readOnly) {
    if (theme === "dark") return readOnly ? "readOnlyDarkTheme" : "vs-dark";
    return readOnly ? "readOnlyTheme" : "light";
}

// Modules a rule can import and the fields of each, asked for once.
let modules = null;
function loadModules() {
    modules ??= api.get("/yara/modules").then(
        (response) => response.data,
        () => {
            modules = null;
            return {};
        },
    );
    return modules;
}

class QueryMonaco extends Component {
    constructor(props) {
        super(props);
        this.handleEditorDidMount = this.handleEditorDidMount.bind(this);
    }

    getModel() {
        return this.monacoEditor?.getModel();
    }

    // Show YARA-X's errors and its warnings about slow loops under the
    // code they are about, and how many more errors there are past those
    // the server sent.
    setMarkers(errors, count = errors.length, warnings = []) {
        const model = this.getModel();
        if (!model) return;
        const marker = (start, end, message, severity, code) => {
            const from = model.getPositionAt(start);
            const to = model.getPositionAt(Math.max(end, start + 1));
            return {
                severity,
                message,
                code,
                startLineNumber: from.lineNumber,
                startColumn: from.column,
                endLineNumber: to.lineNumber,
                endColumn: to.column,
            };
        };
        const { Error, Warning, Info } = monaco.MarkerSeverity;
        const markers = [
            ...errors.map(({ start, end, message, code }) =>
                marker(start, end, message, Error, code || undefined),
            ),
            ...warnings.map(({ start, end, message, code }) =>
                marker(start, end, message, Warning, code),
            ),
        ];
        if (count > errors.length) {
            const { end } = errors[errors.length - 1];
            const more = `${count - errors.length} more errors not shown`;
            markers.push(marker(end, end, more, Info));
        }
        monaco.editor.setModelMarkers(model, "yara-x", markers);
    }

    // Check the text as it is now. A newer check or edit supersedes this
    // one, which keeps being retried while the text stays the same.
    async check(attempt = 0) {
        const model = this.getModel();
        if (!model) return;
        clearTimeout(this.checkTimer);
        this.request?.abort();
        const request = (this.request = new AbortController());
        let timedOut = false;
        const timeout = setTimeout(() => {
            timedOut = true;
            request.abort();
        }, CHECK_TIMEOUT);
        const version = model.getVersionId();
        const current = () =>
            request === this.request &&
            model === this.getModel() &&
            version === model.getVersionId();
        try {
            const { data } = await api.post(
                "/yara/check",
                { raw_yara: model.getValue() },
                request.signal,
            );
            if (current()) {
                this.setMarkers(data.errors, data.error_count, data.warnings);
                // What a search of the rule would cost now, and why the
                // index is little help.
                this.props.onCheck?.(data);
            }
        } catch (error) {
            if (!current()) return;
            const status = error.response?.status;
            if (status === 422) {
                this.setMarkers([
                    { message: errorText(error), start: 0, end: 0 },
                ]);
            } else if (status === 503 || (!error.response && !timedOut)) {
                const delay = RETRY_DELAYS[attempt] ?? RETRY_DELAYS.at(-1);
                this.checkTimer = setTimeout(
                    () => current() && this.check(attempt + 1),
                    delay,
                );
            }
        } finally {
            clearTimeout(timeout);
        }
    }

    scheduleCheck() {
        clearTimeout(this.checkTimer);
        this.request?.abort();
        this.setMarkers([]);
        this.props.onFormatError?.(null);
        this.checkTimer = setTimeout(() => this.check(), CHECK_DELAY);
    }

    handleEditorDidMount(editor, monaco) {
        this.monacoEditor = editor;
        this.contentListener = editor.onDidChangeModelContent(() =>
            this.scheduleCheck(),
        );
        this.formatAction = monaco.editor.addEditorAction({
            id: "format",
            label: "Format rule",
            keybindings: [monaco.KeyMod.CtrlCmd | monaco.KeyCode.KeyS],
            run: () => this.format(),
        });
        monaco.editor.addEditorAction({
            id: "submit",
            label: "Submit",
            keybindings: [monaco.KeyMod.CtrlCmd | monaco.KeyCode.Enter],
            run: () => {
                this.props.onSubmitQuery("medium");
            },
        });
    }

    // Tidy the layout of the rule, as one edit that undo takes back. An
    // answer about text that has changed since is dropped.
    async format() {
        const editor = this.monacoEditor;
        const model = this.getModel();
        if (!model || this.props.readOnly) return;
        const version = model.getVersionId();
        try {
            const { data } = await api.post("/yara/format", {
                raw_yara: model.getValue(),
            });
            if (model.getVersionId() !== version) return;
            this.props.onFormatError?.(null);
            if (data.raw_yara === model.getValue()) return;
            editor.pushUndoStop();
            editor.executeEdits("format", [
                { range: model.getFullModelRange(), text: data.raw_yara },
            ]);
            editor.pushUndoStop();
        } catch (error) {
            if (model.getVersionId() !== version) return;
            this.props.onFormatError?.(errorText(error));
        }
    }

    componentWillUnmount() {
        clearTimeout(this.checkTimer);
        this.request?.abort();
        this.contentListener?.dispose();
        this.formatAction?.dispose();
        this.monacoEditor = null;
    }

    componentDidUpdate(prevProps) {
        //workaround for clearing editor content
        if (
            prevProps.rawYara !== "" &&
            this.props.rawYara === "" &&
            prevProps.readOnly &&
            !this.props.readOnly
        ) {
            this.monacoEditor?.setValue("");
        }
    }

    render() {
        return (
            <Editor
                name="rawYara"
                height="70vh"
                language="yara"
                theme={editorTheme(this.props.theme, this.props.readOnly)}
                value={this.props.rawYara}
                onMount={this.handleEditorDidMount}
                onChange={this.props.onValueChanged}
                options={{
                    selectOnLineNumber: true,
                    lineNumbersMinChars: 0,
                    readOnly: this.props.readOnly,
                    automaticLayout: true,
                    hover: {
                        enabled: true,
                    },
                }}
            />
        );
    }
}

/**
 * Monaco editor initialization
 */

loader.init().then((monaco) => {
    // Register a new yara language
    monaco.languages.register({ id: "yara" });

    // Register a tokens provider for yara
    monaco.languages.setMonarchTokensProvider("yara", YARA.TOKEN_PROVIDER);

    const kinds = monaco.languages.CompletionItemKind;
    const kindOf = {
        snippet: kinds.Snippet,
        module: kinds.Module,
        field: kinds.Field,
        variable: kinds.Variable,
        function: kinds.Function,
        rule: kinds.Reference,
        keyword: kinds.Keyword,
    };
    monaco.languages.registerCompletionItemProvider("yara", {
        triggerCharacters: [".", "$", "#", "@", "!", '"'],
        provideCompletionItems: async (model, position) => {
            const found = suggest(
                model.getValue(),
                model.getOffsetAt(position),
                await loadModules(),
            );
            const word = model.getWordUntilPosition(position);
            const range = {
                startLineNumber: position.lineNumber,
                endLineNumber: position.lineNumber,
                startColumn: word.startColumn,
                endColumn: word.endColumn,
            };
            const top = new monaco.Range(1, 1, 1, 1);
            const suggestions = found.map((item) => ({
                label: item.label,
                kind: kindOf[item.kind],
                insertText: item.insert ?? item.label,
                // "$a" is offered for the "a" typed after the "$".
                filterText: item.kind === "variable" ? item.insert : undefined,
                detail: item.detail,
                insertTextRules:
                    item.kind === "snippet" || item.kind === "function"
                        ? monaco.languages.CompletionItemInsertTextRule
                              .InsertAsSnippet
                        : undefined,
                range,
                additionalTextEdits: item.imports
                    ? [{ range: top, text: `import "${item.label}"\n` }]
                    : undefined,
            }));
            return { suggestions };
        },
    });

    // "Add import" for a module the rule uses without importing it.
    monaco.languages.registerCodeActionProvider("yara", {
        provideCodeActions: async (model, range, context) => {
            const names = missingImports(context.markers, await loadModules());
            const top = new monaco.Range(1, 1, 1, 1);
            const actions = names.map((name) => ({
                title: `Add import "${name}"`,
                kind: "quickfix",
                isPreferred: true,
                diagnostics: context.markers,
                edit: {
                    edits: [
                        {
                            resource: model.uri,
                            versionId: model.getVersionId(),
                            textEdit: {
                                range: top,
                                text: `import "${name}"\n`,
                            },
                        },
                    ],
                },
            }));
            return { actions, dispose() {} };
        },
    });

    // We want to have a way to indicate the user that the
    // Editor object is currently in read-only mode
    monaco.editor.defineTheme("readOnlyTheme", {
        base: "vs",
        inherit: true,
        rules: [
            {
                token: "",
                foreground: "565656",
                background: "ededed",
            },
        ],
        colors: {
            "editor.background": "#ededed",
            "editor.foreground": "#121212",
        },
    });
    monaco.editor.defineTheme("readOnlyDarkTheme", {
        base: "vs-dark",
        inherit: true,
        rules: [],
        colors: { "editor.background": "#2b3035" },
    });
});

export default QueryMonaco;
