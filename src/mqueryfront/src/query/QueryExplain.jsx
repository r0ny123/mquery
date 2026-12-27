import React, { useState } from "react";
import api, { errorText } from "../api";

export function Explanation({ answer }) {
    if (!answer) return null;
    const error = answer.error && (
        <div className="text-danger small">{answer.error}</div>
    );
    if (!answer.stage) return error;
    return (
        <details className="small" open>
            <summary>
                <strong>{answer.stage}</strong>: {answer.reason}
            </summary>
            {error}
            <pre className="mb-0">{JSON.stringify(answer, null, 2)}</pre>
        </details>
    );
}

function useExplain(qhash) {
    const [answer, setAnswer] = useState(null);
    const ask = (file) =>
        api
            .get(`/job/${qhash}/explain`, { file })
            .then((response) => setAnswer(response.data))
            .catch((error) => setAnswer({ error: errorText(error) }));
    return [answer, ask];
}

// Why the search matched this file: the hits of each pattern.
export function Why({ qhash, file, label }) {
    const [answer, ask] = useExplain(qhash);
    return (
        <div>
            <button
                type="button"
                className="btn btn-link btn-sm p-0"
                aria-label={label}
                onClick={() => ask(file)}
            >
                why?
            </button>
            <Explanation answer={answer} />
        </div>
    );
}

// Why the search did not match a file: the first step that left it out.
export default function WhyNot({ qhash }) {
    const [file, setFile] = useState("");
    const [answer, ask] = useExplain(qhash);
    return (
        <form
            className="my-2"
            onSubmit={(event) => {
                event.preventDefault();
                ask(file);
            }}
        >
            <div className="input-group input-group-sm">
                <input
                    className="form-control"
                    aria-label="Catalog id, sha256 or path of a file"
                    placeholder="Catalog id, sha256 or path of a file"
                    value={file}
                    onChange={(event) => setFile(event.target.value)}
                />
                <button
                    type="submit"
                    className="btn btn-outline-secondary"
                    disabled={!file}
                >
                    Why not?
                </button>
            </div>
            <Explanation answer={answer} />
        </form>
    );
}
