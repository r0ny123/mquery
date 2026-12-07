import React, { useEffect, useState } from "react";
import api from "../api";

const MAX_ROWS = 200;

export function TranslationDetails({ translation, job }) {
    const rules = Array.isArray(translation?.rules) ? translation.rules : [];
    if (
        !translation ||
        (!translation.query &&
            !translation.note &&
            !translation.unavailable &&
            !rules.length)
    ) {
        return null;
    }

    const rows = rules.slice(0, MAX_ROWS).map((rule, index) => {
        const sizeTerms = rule.query?.match(
            /\bfilesize\s*(?:<=|>=|<|>)\s*\d+/g,
        );
        const status =
            rule.all === true
                ? "No index constraint"
                : rule.all === false
                  ? "Planned"
                  : "Unknown";
        const fallbacks = rule.fallbacks?.join("; ");
        return (
            <tr key={index}>
                <th scope="row">{rule.rule}</th>
                <td>
                    {status}
                    {fallbacks && <div>{fallbacks}</div>}
                </td>
                <td className="text-break">
                    {rule.query ? <code>{rule.query}</code> : "Details omitted"}
                </td>
                <td>
                    {rule.query ? sizeTerms?.join("; ") || "None" : "Unknown"}
                </td>
            </tr>
        );
    });

    return (
        <details className="border rounded p-2 my-3">
            <summary>How this search runs</summary>
            <div className="mt-2">
                <p className="mb-1">
                    <strong>Lane:</strong> {job.lane || "Unknown"}
                    {job.lane_reason && ` — ${job.lane_reason}`}
                </p>
                {job.lane === "sweep" && (
                    <p className="mb-1">The shared sweep reads every file.</p>
                )}
                {translation.query && (
                    <p className="mb-1 text-break">
                        <strong>Combined index query:</strong>{" "}
                        <code>{translation.query}</code>
                        {translation.query === "{}" &&
                            " (no index constraint; all selected files are candidates)"}
                    </p>
                )}
                {translation.note && (
                    <p className="mb-1">
                        <strong>Translator note:</strong> {translation.note}
                    </p>
                )}
                {translation.unavailable && (
                    <p className="mb-1">{translation.unavailable}</p>
                )}
                {rules.length > 0 && (
                    <div className="table-responsive">
                        <table className="table table-sm mb-0">
                            <thead>
                                <tr>
                                    <th scope="col">Rule</th>
                                    <th scope="col">Translation</th>
                                    <th scope="col">Index query</th>
                                    <th scope="col">File-size terms in plan</th>
                                </tr>
                            </thead>
                            <tbody>{rows}</tbody>
                        </table>
                        {rules.length > MAX_ROWS && (
                            <p className="mb-0">
                                {rules.length - MAX_ROWS} more rules not shown.
                            </p>
                        )}
                    </div>
                )}
            </div>
        </details>
    );
}

export default function QueryTranslation({ qhash, job }) {
    const [translation, setTranslation] = useState(null);

    useEffect(() => {
        let current = true;
        api.get(`/job/${qhash}/translation`)
            .then((response) => {
                if (current) setTranslation(response.data);
            })
            .catch(() => {
                if (current)
                    setTranslation({
                        unavailable: "Could not load how this search runs.",
                    });
            });
        return () => {
            current = false;
            // Don't show the previous job's plan while the next one loads.
            setTranslation(null);
        };
    }, [qhash]);

    return <TranslationDetails translation={translation} job={job} />;
}
