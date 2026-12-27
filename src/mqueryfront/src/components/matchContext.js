// Splits before + matching + after into lines of lineLength characters and
// marks which pieces belong to the match. The text comes from the sample, so
// it is only ever rendered as text, never parsed as markup.
export function contextLines(foundSample, lineLength, transformFunc) {
    const before = transformFunc(foundSample["before"]);
    const matching = transformFunc(foundSample["matching"]);
    const after = transformFunc(foundSample["after"]);
    const text = before + matching + after;
    const matchStart = before.length;
    const matchEnd = matchStart + matching.length;
    const lines = [];
    for (let from = 0; from < text.length; from += lineLength) {
        const to = Math.min(from + lineLength, text.length);
        const cuts = [
            from,
            Math.min(Math.max(matchStart, from), to),
            Math.min(Math.max(matchEnd, from), to),
            to,
        ];
        const pieces = [];
        for (let i = 0; i < 3; i++) {
            if (cuts[i] < cuts[i + 1]) {
                pieces.push({
                    text: text.slice(cuts[i], cuts[i + 1]),
                    bold: i === 1,
                });
            }
        }
        lines.push(pieces);
    }
    return lines;
}

// Where the match starts in the file, as a hex editor counts. Results
// stored before offsets were kept have none.
export function offsetText({ offset }) {
    if (offset === undefined) return "";
    return `at 0x${Number(offset).toString(16).toUpperCase()} (${offset})`;
}
