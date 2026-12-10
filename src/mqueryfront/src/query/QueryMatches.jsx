import React, { useState } from "react";
import { Pagination } from "replace-js-pagination";
import FilterIcon from "../components/FilterIcon";
import QueryMatchesItem from "./QueryMatchesItem";
import QueryWorkbench from "./QueryWorkbench";
import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import api, { api_url } from "../api";
import {
    faCopy,
    faDownload,
    faFileArchive,
    faFileDownload,
} from "@fortawesome/free-solid-svg-icons";

const copyHashesToClipboard = async (qhash) => {
    api.get(`/download/hashes/${qhash}`).then((response) => {
        navigator.clipboard.writeText(response.data);
    });
};

const DownloadDropdown = (props) => {
    const [show, setShow] = useState(false);

    return (
        <div className="dropdown">
            <button
                type="button"
                className="btn shadow-none text-secondary dropdown-toggle"
                aria-label="Download"
                data-toggle="dropdown"
                onClick={() => setShow(!show)}
            >
                <FontAwesomeIcon icon={faDownload} size="sm" />
            </button>
            <div className={"dropdown-menu " + (show ? "show" : "")}>
                <a
                    className="dropdown-item"
                    download={`${props.qhash}.zip`}
                    href={`${api_url}/download/files/${props.qhash}`}
                >
                    <FontAwesomeIcon icon={faFileDownload} />
                    <span className="ms-3">Download files (.zip)</span>
                </a>
                <a
                    className="dropdown-item"
                    download={`${props.qhash}_sha256.txt`}
                    href={`${api_url}/download/hashes/${props.qhash}`}
                >
                    <FontAwesomeIcon icon={faFileArchive} />
                    <span className="ms-3">Download sha256 hashes (.txt)</span>
                </a>
                <button
                    className="dropdown-item btn"
                    onClick={() => {
                        copyHashesToClipboard(props.qhash);
                    }}
                >
                    <FontAwesomeIcon icon={faCopy} />
                    <span className="ms-3">
                        Copy sha256 hashes to clipboard
                    </span>
                </button>
            </div>
        </div>
    );
};

const QueryMatches = (props) => {
    const { matches, qhash, pagination, workbench } = props;

    const [filters, setFilter] = useState([]);
    // Only what is on screen can be selected: a new page or filter
    // starts with nothing selected.
    const view = `${pagination.activePage} ${JSON.stringify(workbench.keep)}`;
    const [selection, setSelection] = useState({ view, ids: [] });
    const selected = selection.view === view ? selection.ids : [];
    const setSelected = (ids) => setSelection({ view, ids });
    const toggle = (id) =>
        setSelected(
            selected.includes(id)
                ? selected.filter((s) => s !== id)
                : [...selected, id],
        );

    const updateFilter = (name) => {
        if (!filters.includes(name)) {
            setFilter([...filters, name]);
        } else {
            setFilter(filters.filter((e) => e !== name));
        }
    };

    const matchesList = matches
        .filter((match) => {
            if (filters.length > 0) {
                if (match.matches.some((v) => filters.includes(v))) {
                    return match;
                }
            } else {
                return match;
            }
            return null;
        })
        .map((match) => {
            const downloadUrl = new URL(
                `${api_url}/download`,
                document.baseURI,
            );
            const params =
                match.id !== undefined && match.id !== null
                    ? { job_id: qhash, match_id: match.id }
                    : { job_id: qhash, file_path: match.file };
            downloadUrl.search = new URLSearchParams(params);

            return (
                <QueryMatchesItem
                    key={match.id ?? match.file}
                    match={match}
                    qhash={qhash}
                    download_url={downloadUrl.href}
                    filters={filters}
                    setFilter={setFilter}
                    selected={selected.includes(match.id)}
                    onSelect={() => toggle(match.id)}
                    changeFilter={updateFilter}
                />
            );
        });

    const filtersHead = filters.map((v) => (
        <button
            type="button"
            key={v}
            className="badge rounded-pill bg-secondary ms-1 mt-1 border-0"
            onClick={() => updateFilter(v)}
        >
            {v}
        </button>
    ));

    return (
        <div className="mquery-scroll-matches">
            <QueryWorkbench
                qhash={qhash}
                workbench={workbench}
                selected={selected}
                onTagged={() => setSelected([])}
            />
            <table
                className="table table-striped table-bordered"
                style={{ tableLayout: "fixed" }}
            >
                <thead>
                    <tr>
                        <th className="col-md-8">
                            Matches
                            <span className="d-inline-block ms-4">
                                <DownloadDropdown qhash={qhash} />
                            </span>
                            {filters.length > 0 && (
                                <span className="border rounded p-1 pull-right text-secondary">
                                    <FilterIcon tooltipMessage="filter" />
                                    {filtersHead}
                                </span>
                            )}
                        </th>
                    </tr>
                </thead>
                <tbody>{matchesList}</tbody>
            </table>
            <Pagination
                activePage={pagination.activePage}
                itemsCountPerPage={pagination.itemsCountPerPage}
                totalItemsCount={pagination.totalItemsCount}
                pageRangeDisplayed={pagination.pageRangeDisplayed}
                onChange={pagination.onChange}
                itemClass="page-item"
                linkClass="page-link"
            />
        </div>
    );
};

export default QueryMatches;
