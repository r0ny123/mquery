import React from "react";
import QueryProgressBar from "../components/QueryProgressBar";
import QueryMatches from "./QueryMatches";
import QueryTranslation from "./QueryTranslation";
import WhyNot from "./QueryExplain";

const QueryResultsStatus = (props) => {
    const { job, matches, qhash, pagination, workbench, onCancel, onKeepLive } =
        props;
    const { status, files_matched, certificate } = job;
    const canaryMiss = Object.values(certificate?.canary ?? {}).some(
        (audit) => audit.status === "miss",
    );
    let results = null;

    if (files_matched > 0) {
        results = (
            <QueryMatches
                matches={matches}
                qhash={qhash}
                pagination={pagination}
                workbench={workbench}
            />
        );
    } else if (status === "done") {
        results = <div className="alert alert-info">No matches found.</div>;
    }

    return (
        <div>
            <QueryProgressBar job={job} onCancel={onCancel} compact={false} />
            {(status === "done" || job.live) && (
                <button
                    type="button"
                    className="btn btn-outline-primary btn-sm my-2"
                    title="Search files added to the index for this search's rules"
                    onClick={() => onKeepLive(!job.live)}
                >
                    {job.live ? "Stop keeping live" : "Keep live"}
                </button>
            )}
            {job.new_matches != null && (
                <span className="ms-2">
                    {job.new_matches} new matches since the last run
                </span>
            )}
            {job.id === qhash && (
                <>
                    <QueryTranslation key={qhash} qhash={qhash} job={job} />
                    <WhyNot key={`why-${qhash}`} qhash={qhash} />
                </>
            )}
            {canaryMiss && (
                <div className="alert alert-danger" role="alert">
                    The canary found a match excluded by the index. See the hunt
                    certificate for the file and rule.
                </div>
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
