// The modules a rule uses without importing them, from YARA-X's "unknown
// identifier" errors under the editor.
export function missingImports(markers, modules) {
    const names = markers
        .filter((marker) => marker.code === "E009")
        .map(
            (marker) => /^unknown identifier `(\w+)`/.exec(marker.message)?.[1],
        )
        .filter((name) => name && Object.hasOwn(modules, name));
    return [...new Set(names)];
}
