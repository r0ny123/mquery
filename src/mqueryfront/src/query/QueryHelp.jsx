import React, { useState } from "react";

const EXAMPLE = `rule suspicious_download
{
    meta:
        description = "PowerShell that downloads something"

    strings:
        $shell = "powershell" nocase
        $fetch = "DownloadString" nocase
        $url = "http://" ascii wide

    condition:
        filesize < 5MB and $shell and ($fetch or $url)
}
`;

// What a newcomer needs next to the editor.
const QueryHelp = ({ isEmpty, onExample }) => {
    const [open, setOpen] = useState(false);
    return (
        <>
            <button
                type="button"
                className="btn btn-outline-secondary btn-sm ms-2"
                aria-expanded={open}
                onClick={() => setOpen(!open)}
            >
                Help
            </button>
            {open && (
                <div className="border rounded p-3 mt-2 small">
                    <p className="mb-2">
                        <b>Shortcuts.</b> Ctrl or Cmd with Enter runs the
                        search, with S formats the rule. Ctrl+Space completes.
                        Ctrl or Cmd with . applies a quick fix, such as a
                        missing import.
                    </p>
                    <p className="mb-2">
                        <b>Fast and slow rules.</b> The index finds files by
                        fixed bytes. Give every matching condition a plain
                        string or a run of fixed hex bytes: a rule without one
                        reads every file, and is called slow.
                    </p>
                    <p className="mb-2">
                        <b>Buttons.</b> Parse shows what the index is asked for.
                        Your rule is kept in this browser until you log out.
                    </p>
                    <button
                        type="button"
                        className="btn btn-outline-primary btn-sm"
                        disabled={!isEmpty}
                        onClick={() => onExample(EXAMPLE)}
                    >
                        Load an example rule
                    </button>
                    {!isEmpty && (
                        <span className="ms-2 text-muted">
                            Empty the editor to load it.
                        </span>
                    )}
                </div>
            )}
        </>
    );
};

export default QueryHelp;
