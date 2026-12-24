import React, { useState } from "react";
import api, { errorText } from "../api";

const MODIFIERS = ["ascii", "wide", "nocase"];

// A hex string, a text or a file hash in, the rule that searches for it
// into the editor, to edit and submit as any other.
const QuickSearch = ({ onRule }) => {
    const [kind, setKind] = useState("text");
    const [value, setValue] = useState("");
    const [flags, setFlags] = useState({});
    const [note, setNote] = useState(null);

    const generate = async (event) => {
        event.preventDefault();
        try {
            const body = { kind, value, ...flags };
            const { data } = await api.post("/quick", body);
            onRule(data.rule);
            setNote(
                kind === "hash"
                    ? "The first search for each kind of hash scans every file, as a slow query. Later ones are fast."
                    : null,
            );
        } catch (error) {
            setNote(errorText(error));
        }
    };

    return (
        <form className="mt-2" onSubmit={generate}>
            <div className="input-group input-group-sm">
                <span className="input-group-text">Quick search</span>
                <select
                    aria-label="Quick search kind"
                    className="form-select flex-grow-0 w-auto"
                    value={kind}
                    onChange={(e) => setKind(e.target.value)}
                >
                    <option value="text">text</option>
                    <option value="hex">hex</option>
                    <option value="hash">md5 / sha1 / sha256</option>
                </select>
                <input
                    aria-label="Quick search value"
                    className="form-control"
                    value={value}
                    onChange={(e) => setValue(e.target.value)}
                    placeholder={kind === "hex" ? "4D 5A 90 00" : ""}
                />
                {kind === "text" &&
                    MODIFIERS.map((flag) => (
                        <label className="input-group-text" key={flag}>
                            <input
                                type="checkbox"
                                className="form-check-input mt-0 me-1"
                                checked={!!flags[flag]}
                                onChange={(e) =>
                                    setFlags({
                                        ...flags,
                                        [flag]: e.target.checked,
                                    })
                                }
                            />
                            {flag}
                        </label>
                    ))}
                <button className="btn btn-secondary" type="submit">
                    Make rule
                </button>
            </div>
            {note && <div className="small text-muted mt-1">{note}</div>}
        </form>
    );
};

export default QuickSearch;
