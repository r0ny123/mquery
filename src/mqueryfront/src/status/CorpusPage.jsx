import React, { useEffect, useState } from "react";
import { filesize } from "filesize";
import ErrorBoundary from "../components/ErrorBoundary";
import api from "../api";

const size = (bytes) => (bytes == null ? "-" : filesize(bytes));
const ago = (seconds) =>
    seconds == null ? "-" : `${(seconds / 3600).toFixed(1)} h`;

const Table = ({ head, rows }) => (
    <div className="table-responsive">
        <table className="table table-striped table-bordered table-sm">
            <thead>
                <tr>
                    {head.map((h) => (
                        <th key={h}>{h}</th>
                    ))}
                </tr>
            </thead>
            <tbody>
                {rows.map((row, i) => (
                    <tr key={i}>
                        {row.map((cell, j) => (
                            <td key={j}>{cell}</td>
                        ))}
                    </tr>
                ))}
            </tbody>
        </table>
    </div>
);

const Group = ({ name, group, addedHours }) => {
    const health = group.health ?? {};
    const { files, bytes } = group.added ?? { files: 0, bytes: 0 };
    // Per hour over the time the totals cover: the last 24 h, or less on
    // a younger catalog.
    const rate = addedHours > 0 ? (files / addedHours).toFixed(1) : "-";
    return (
        <div className="mb-4">
            <h2>{name}</h2>
            <Table
                head={[
                    "Id",
                    "Generation",
                    "Watermark",
                    "Files",
                    "Not indexed",
                    "Segments",
                    "Size",
                    "Age",
                    "Current",
                ]}
                rows={group.generations.map((g) => [
                    g.id,
                    g.generation,
                    g.watermark,
                    g.files,
                    g.not_indexed,
                    g.segments,
                    size(g.bytes),
                    ago(g.age_seconds),
                    g.current ? "yes" : "",
                ])}
            />
            <Table
                head={[
                    "Last scrub",
                    "Never scrubbed",
                    "Failed scrub",
                    "Fast copies",
                    "Unindexed tail",
                    "Retired",
                    "Added, last 24 h",
                ]}
                rows={[
                    [
                        health.last_scrub
                            ? new Date(
                                  health.last_scrub * 1000,
                              ).toLocaleString()
                            : "never",
                        health.never_scrubbed ?? "-",
                        (group.failed ?? []).length,
                        health.fast_copies ?? "off",
                        group.tail
                            ? `${group.tail.files} files, ${size(group.tail.bytes)}`
                            : "-",
                        group.retired ?? 0,
                        `${files} files, ${size(bytes)} (${rate} files/h)`,
                    ],
                ]}
            />
        </div>
    );
};

// Index generations, index health, ingest and disk use, from one call.
const CorpusPage = () => {
    const [report, setReport] = useState(null);
    const [error, setError] = useState(null);
    useEffect(() => {
        api.get("/corpus")
            .then((response) => setReport(response.data))
            .catch(setError);
    }, []);
    const disk = report?.disk ?? {};
    return (
        <ErrorBoundary error={error}>
            <div className="container-fluid">
                <h1 className="text-center mq-bottom">Corpus</h1>
                {report &&
                    Object.entries(report.groups).map(([name, group]) => (
                        <Group
                            key={name}
                            name={name}
                            group={group}
                            addedHours={report.added_seconds / 3600}
                        />
                    ))}
                {report?.disk.stores_not_counted.length > 0 && (
                    <div className="small text-muted">
                        Not counted, a file per sample:{" "}
                        {report.disk.stores_not_counted.join(", ")}
                    </div>
                )}
                {report && (
                    <Table
                        head={[
                            "Index",
                            "Fast copies",
                            "Sample store",
                            "Postgres",
                            "Segments overdue for a scrub",
                        ]}
                        rows={[
                            [
                                size(disk.index),
                                size(disk.fast_copies),
                                disk.sample_store == null
                                    ? "not counted"
                                    : size(disk.sample_store),
                                size(disk.postgres),
                                report.overdue_segments,
                            ],
                        ]}
                    />
                )}
            </div>
        </ErrorBoundary>
    );
};

export default CorpusPage;
