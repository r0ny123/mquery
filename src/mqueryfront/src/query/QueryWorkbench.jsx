import React, { useState } from "react";
import { api_url, errorText } from "../api";
import { facetOptions } from "./ruleFilter";

const FACETS = { size: "Size", type: "File type", rule: "Rule", tag: "Tag" };
const FORMATS = { csv: "CSV", jsonl: "JSON lines", stix: "STIX", misp: "MISP" };

// Facet filters, tags for the selected (or all filtered) matches, and
// exports of the filtered matches.
const QueryWorkbench = ({ qhash, workbench, selected, onTagged }) => {
    const { facets, keep, onFilter, onTag } = workbench;
    const [tag, setTag] = useState("");
    const [error, setError] = useState(null);
    const filtered = new URLSearchParams(keep).toString();

    const tagWith = async (ids, remove = false) => {
        try {
            await onTag(tag, ids, remove);
            setError(null);
            onTagged();
        } catch (e) {
            setError(errorText(e));
        }
    };

    return (
        <div className="d-flex flex-wrap align-items-center gap-2 mb-2">
            {Object.entries(FACETS).map(([facet, label]) => (
                <select
                    key={facet}
                    aria-label={label}
                    className="form-select form-select-sm w-auto"
                    value={keep[facet] ?? ""}
                    onChange={(e) =>
                        onFilter({ ...keep, [facet]: e.target.value })
                    }
                >
                    <option value="">{label}: any</option>
                    {facetOptions(facets?.[facet], keep[facet]).map(
                        ([v, n]) => (
                            <option key={v} value={v}>
                                {n === null ? v : `${v} (${n})`}
                            </option>
                        ),
                    )}
                </select>
            ))}
            <input
                aria-label="Tag name"
                className="form-control form-control-sm w-auto"
                placeholder="tag"
                value={tag}
                onChange={(e) => setTag(e.target.value.trim())}
            />
            <button
                type="button"
                className="btn btn-outline-primary btn-sm"
                disabled={!tag || !selected.length}
                onClick={() => tagWith(selected)}
            >
                Tag selected
            </button>
            <button
                type="button"
                className="btn btn-outline-primary btn-sm"
                disabled={!tag}
                onClick={() => tagWith(null)}
            >
                Tag all filtered
            </button>
            <button
                type="button"
                className="btn btn-outline-secondary btn-sm"
                disabled={!tag}
                onClick={() => tagWith(null, true)}
            >
                Untag all filtered
            </button>
            {error && <span className="text-danger small">{error}</span>}
            <span className="ms-auto small">
                Export:
                {Object.entries(FORMATS).map(([format, label]) => (
                    <a
                        key={format}
                        className="ms-2"
                        download
                        href={`${api_url}/export/${qhash}?format=${format}&${filtered}`}
                    >
                        {label}
                    </a>
                ))}
            </span>
        </div>
    );
};

export default QueryWorkbench;
