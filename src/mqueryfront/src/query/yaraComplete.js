// Completion for the rule editor, worked out from the text alone. It
// knows nothing of Monaco, so it can be timed and tested on its own.

import YARA from "./yara-lang.js";

const KEYWORDS = [
    "and",
    "or",
    "not",
    "all",
    "any",
    "none",
    "of",
    "them",
    "at",
    "in",
    "for",
    "with",
    "defined",
    "filesize",
    "true",
    "false",
    "contains",
    "icontains",
    "startswith",
    "istartswith",
    "endswith",
    "iendswith",
    "iequals",
    "matches",
];
const FUNCTIONS = ["8", "16", "32", "64"].flatMap((bits) =>
    ["int", "uint"].flatMap((t) => [t + bits, t + bits + "be"]),
);
const MODIFIERS = [
    "ascii",
    "wide",
    "nocase",
    "fullword",
    "private",
    "xor",
    "base64",
    "base64wide",
];
const SECTIONS = ["meta", "strings", "condition"].map((label) => ({
    label,
    kind: "keyword",
    insert: label + ":",
}));
const RULE_HEAD = /\brule\s+(\w+)(?:\s*:\s*\w+(?:\s+\w+)*)?\s*\{/g;
const TOKEN =
    /\/\/[^\r\n]*|\/\*[\s\S]*?(?:\*\/|$)|"(?:\\[^\r\n]|[^"\\\r\n])*(?:(")|\\?(?=[\r\n]|$))|=\s*\{[^}]*\}|\/(?:\\.|[^/\\\r\n])+\/[a-z]*|\$?\w+|[^\s]/g;

const items = (names, kind) => names.map((label) => ({ label, kind }));

// A module's fields, and its functions with the arguments of each
// overload.
const members = (node) =>
    Object.entries(node).map(([label, overloads]) =>
        Array.isArray(overloads)
            ? {
                  label,
                  kind: "function",
                  insert: overloads.some(Boolean)
                      ? `${label}($0)`
                      : `${label}()`,
                  detail: overloads.map((a) => `${label}(${a})`).join("\n"),
              }
            : { label, kind: "field" },
    );

function tokenize(text, offset) {
    const imports = new Set();
    let previous;
    let cursor;
    const code = text.replace(TOKEN, (token, quote, start) => {
        const comment = token.startsWith("//") || token.startsWith("/*");
        const string = token.startsWith('"');
        const importing = string && previous === "import";
        const end = start + token.length;
        // An import counts from where it is: YARA-X rejects a module used
        // before it.
        if (importing && quote && end <= offset)
            imports.add(token.slice(1, -1));
        const closed =
            quote || (token.startsWith("/*") && token.endsWith("*/"));
        if (start < offset && (offset < end || (offset === end && !closed))) {
            if (importing && /^"\w*$/.test(text.slice(start, offset))) {
                cursor = "import";
            } else if (string || comment) {
                cursor = "opaque";
            }
        }
        if (!comment) previous = token;
        // Keep offsets, line breaks and the equals sign before a hex pattern.
        if (token.startsWith("="))
            return "=" + token.slice(1).replace(/[^\r\n]/g, " ");
        return string || token.startsWith("/")
            ? token.replace(/[^\r\n]/g, " ")
            : token;
    });
    return { code, imports, cursor };
}

// The dotted name the cursor is in, with any [index] left out:
// "pe.sections[i + 1].na" is "pe.sections.na".
function memberPath(before) {
    let path = "";
    let depth = 0;
    for (let i = before.length - 1; i >= 0; i--) {
        const c = before[i];
        if (c === "]") depth++;
        else if (c === "[") depth--;
        else if (!depth) {
            if (!/[\w.]/.test(c)) break;
            path = c + path;
        }
    }
    return path;
}

// The rule the cursor is in, up to the cursor, or null outside any rule.
function openRule(before) {
    let head;
    for (const match of before.matchAll(RULE_HEAD)) head = match;
    if (!head) return null;
    const body = before.slice(head.index);
    return body.split("{").length > body.split("}").length
        ? { body, name: head[1] }
        : null;
}

export function suggest(text, offset, modules) {
    const { code, imports, cursor } = tokenize(text, offset);
    if (cursor === "import") return items(Object.keys(modules), "module");
    if (cursor === "opaque") return [];
    const before = code.slice(0, offset);
    const line = before.slice(before.lastIndexOf("\n") + 1);
    const sigil = /([$#@!])\w*$/.exec(before);
    const path = memberPath(before);
    const dot = path.lastIndexOf(".");
    if (!sigil && dot > 0) {
        let node = modules;
        for (const part of path.slice(0, dot).split(".")) {
            node = node && node[part];
        }
        return node ? members(node) : [];
    }
    const rule = openRule(before);
    if (rule === null) {
        return [
            { label: "rule", kind: "snippet", insert: YARA.COMPLETION_RULE },
            { label: "import", kind: "snippet", insert: 'import "$1"' },
            ...items(["private", "global"], "keyword"),
        ];
    }
    const section = [
        ...rule.body.matchAll(/\b(meta|strings|condition)\s*:/g),
    ].pop()?.[1];
    if (sigil) {
        if (section !== "condition") return [];
        const declared = rule.body.matchAll(/\$(\w*)\s*=(?!=)/g);
        return [...declared].map((m) => ({
            label: sigil[1] + m[1],
            kind: "variable",
            insert: m[1],
        }));
    }
    if (section === "strings" && line.includes("=")) {
        return items(MODIFIERS, "keyword");
    }
    if (section !== "condition") {
        return /^\s*\w*$/.test(line) ? SECTIONS : [];
    }
    const rules = [...code.matchAll(RULE_HEAD)]
        .map((m) => m[1])
        .filter((name) => name !== rule.name);
    return [
        ...items(KEYWORDS, "keyword"),
        ...items(FUNCTIONS, "function"),
        ...items(rules, "rule"),
        ...Object.keys(modules).map((name) => ({
            label: name,
            kind: "module",
            // Picking a module that isn't imported yet imports it.
            imports: !imports.has(name),
        })),
    ];
}
