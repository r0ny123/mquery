// The workbench filter after a click on a rule badge: keep only that
// rule's matches, or show all again on a second click.
export const toggleRule = (keep, rule) => ({
    ...keep,
    rule: keep.rule === rule ? "" : rule,
});

// A facet's options: its top values with their counts, and the value
// filtered on even when it is not among them (its count unknown).
export const facetOptions = (counts, selected) => {
    const options = Object.entries(counts ?? {});
    if (selected && !(selected in (counts ?? {}))) {
        options.push([selected, null]);
    }
    return options;
};
