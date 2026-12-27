import React, { useState } from "react";
import api, { errorText } from "../api";
import { Why } from "./QueryExplain";

// The rule quality check: goodware hits and family misses, on request,
// each miss with why the family search left it out.
const QueryQuality = ({ rawYara }) => {
    const [result, setResult] = useState(null);
    const [checked, setChecked] = useState(null);
    const [busy, setBusy] = useState(false);

    const check = async () => {
        setBusy(true);
        setChecked(rawYara);
        try {
            const { data } = await api.post("/yara/quality", {
                raw_yara: rawYara,
            });
            setResult(data);
        } catch (error) {
            setResult({ text: errorText(error) });
        } finally {
            setBusy(false);
        }
    };

    const { goodware, family } = result ?? {};
    const stale = result && checked !== rawYara;
    return (
        <div className="small text-muted mt-1">
            <button
                type="button"
                className="btn btn-sm btn-outline-secondary"
                onClick={check}
                disabled={busy || !rawYara}
                title={rawYara ? undefined : "Write a rule to check it"}
            >
                {busy ? "Checking..." : "Check rule"}
            </button>
            <div
                role="status"
                aria-live="polite"
                className={stale ? "opacity-50" : ""}
            >
                {stale && <div>The rule changed since this check.</div>}
                {[result, goodware, family].filter(Boolean).map((part, i) => (
                    <div key={i}>
                        {part.text}
                        {part.hits?.map(({ path, sha256, rules }, j) => (
                            <div key={j} className="ms-3 text-break">
                                {sha256} {path} ({rules.join(", ")})
                            </div>
                        ))}
                        {part.misses?.map((path, j) => (
                            <div key={j} className="ms-3 text-break">
                                missed: {path}
                                {part.job && (
                                    <Why
                                        qhash={part.job}
                                        file={path}
                                        label={`Why ${path} was missed`}
                                    />
                                )}
                            </div>
                        ))}
                    </div>
                ))}
            </div>
        </div>
    );
};

export default QueryQuality;
