// The workbench filter after a click on a rule badge: keep only that
// rule's matches, or show all again on a second click.
export const toggleRule = (keep, rule) => ({
    ...keep,
    rule: keep.rule === rule ? "" : rule,
});
