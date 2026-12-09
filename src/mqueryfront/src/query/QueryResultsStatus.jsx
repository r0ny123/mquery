import React from "react";
import QueryProgressBar from "../components/QueryProgressBar";
import QueryMatches from "./QueryMatches";
import QueryTranslation from "./QueryTranslation";

const QueryResultsStatus = (props) => {
    const { job, matches, qhash, pagination, onCancel } = props;
    const { status, files_matched, certificate } = job;
    let results = null;

    if (files_matched > 0) {
        results = (
            <QueryMatches
                matches={matches}
                qhash={qhash}
                pagination={pagination}
            />
        );
    } else if (status === "done") {
        results = <div className="alert alert-info">No matches found.</div>;
    }

    return (
        <div>
            <QueryProgressBar job={job} onCancel={onCancel} compact={false} />
            {job.id === qhash && (
                <QueryTranslation key={qhash} qhash={qhash} job={job} />
            )}
            {certificate && (
                <details className="mb-3">
                    <summary>
                        Hunt certificate ·{" "}
                        {certificate.coverage_ok
                            ? "Catalog coverage verified"
                            : "Catalog coverage could not be verified"}
                    </summary>
                    <pre>{JSON.stringify(certificate, null, 2)}</pre>
                </details>
            )}
            {job.error && (
                <div className="alert alert-danger">
                    {status === "incomplete"
                        ? "Query incomplete. Results may be partial."
                        : "Job error."}{" "}
                    {job.error}
                </div>
            )}
            {results}
        </div>
    );
};

export default QueryResultsStatus;
