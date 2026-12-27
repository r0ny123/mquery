import React, { useEffect, useState } from "react";
import { Link } from "react-router";
import ErrorBoundary from "../components/ErrorBoundary";
import api, { errorText } from "../api";

const when = (seconds) =>
    seconds ? new Date(seconds * 1000).toLocaleString() : "never";

// What the last sync of a source did, in a few words.
const syncStatus = (report) => {
    if (!report) return "not synced yet";
    if (report.error) return report.error;
    const failed = Object.keys(report.failed ?? {}).length;
    return (
        `v${report.version}: ${report.changed.length} changed, ` +
        `${report.removed.length} removed, ${failed} failed to compile`
    );
};

const History = ({ rule, close }) => {
    const [events, setEvents] = useState(null);
    const [error, setError] = useState(null);
    useEffect(() => {
        api.get(`/library/${rule.id}/log`)
            .then((response) => setEvents(response.data))
            .catch((e) => setError(errorText(e)));
    }, [rule.id]);
    return (
        <div className="mb-4">
            <h2>
                History of {rule.name}{" "}
                <button
                    type="button"
                    className="btn btn-sm btn-secondary"
                    onClick={close}
                >
                    Close
                </button>
            </h2>
            {error && <div className="alert alert-danger">{error}</div>}
            {(events ?? []).map((e) => (
                <div key={e.version} className="mb-3">
                    <div>
                        Version {e.version}, {when(e.created)} by {e.actor}
                        {e.rule ? "" : ": deleted"}
                    </div>
                    {e.diff && <pre className="border p-2">{e.diff}</pre>}
                </div>
            ))}
        </div>
    );
};

// Library rule sets with their history, and for an admin the git sources
// they sync from.
const LibraryPage = () => {
    const [library, setLibrary] = useState(null);
    const [error, setError] = useState(null);
    const [note, setNote] = useState(null);
    const [shown, setShown] = useState(null);
    const load = () =>
        api
            .get("/library")
            .then((response) => setLibrary(response.data))
            .catch(setError);
    useEffect(() => {
        load();
    }, []);
    const sync = (source) =>
        api
            .post(`/library/sources/${source.id}/sync`)
            .then(() => setNote(`${source.name} syncs shortly.`))
            .catch((e) => setNote(errorText(e)));
    return (
        <ErrorBoundary error={error}>
            <div className="container-fluid">
                <h1 className="text-center mq-bottom">Library</h1>
                {note && <div className="alert alert-info">{note}</div>}
                {shown && <History rule={shown} close={() => setShown(null)} />}
                {library?.sources && (
                    <>
                        <h2>Git sources</h2>
                        <table className="table table-striped table-bordered table-sm">
                            <thead>
                                <tr>
                                    <th>Name</th>
                                    <th>Repository</th>
                                    <th>Last sync</th>
                                    <th>Commit</th>
                                    <th>Status</th>
                                    <th>Sync</th>
                                </tr>
                            </thead>
                            <tbody>
                                {library.sources.map((s) => (
                                    <tr key={s.id}>
                                        <td>{s.name}</td>
                                        <td>
                                            {s.url} {s.branch} {s.glob}
                                        </td>
                                        <td>{when(s.synced)}</td>
                                        <td>{(s.commit ?? "").slice(0, 12)}</td>
                                        <td>{syncStatus(s.report)}</td>
                                        <td>
                                            <button
                                                type="button"
                                                className="btn btn-sm btn-primary"
                                                onClick={() => sync(s)}
                                            >
                                                Sync now
                                            </button>
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </>
                )}
                <h2>Rule sets (version {library?.ruleset_version ?? "-"})</h2>
                <table className="table table-striped table-bordered table-sm">
                    <thead>
                        <tr>
                            <th>Name</th>
                            <th>Tags</th>
                            <th>Owner</th>
                            <th>On</th>
                            <th>Updated</th>
                            <th>Search</th>
                            <th>History</th>
                        </tr>
                    </thead>
                    <tbody>
                        {(library?.rules ?? []).map((r) => (
                            <tr key={r.id}>
                                <td>{r.name}</td>
                                <td>{(r.tags ?? []).join(", ")}</td>
                                <td>{r.owner}</td>
                                <td>{r.enabled ? "yes" : "no"}</td>
                                <td>{when(r.updated)}</td>
                                <td>
                                    {r.search?.note}
                                    {r.search?.job && (
                                        <Link to={`/query/${r.search.job}`}>
                                            {r.search.job}
                                        </Link>
                                    )}
                                </td>
                                <td>
                                    <button
                                        type="button"
                                        className="btn btn-sm btn-secondary"
                                        onClick={() => setShown(r)}
                                    >
                                        History
                                    </button>
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
        </ErrorBoundary>
    );
};

export default LibraryPage;
