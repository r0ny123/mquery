import React, { useState } from "react";
import { Pagination } from "replace-js-pagination";
import QueryMatchesItem from "./QueryMatchesItem";
import QueryWorkbench from "./QueryWorkbench";
import { toggleRule } from "./ruleFilter";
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

    // A rule badge filters through the workbench, so what is shown is
    // what "all filtered" tags and exports.
    const filterRule = (rule) =>
        workbench.onFilter(toggleRule(workbench.keep, rule));

    const matchesList = matches.map((match) => {
        const downloadUrl = new URL(`${api_url}/download`, document.baseURI);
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
                selected={selected.includes(match.id)}
                onSelect={() => toggle(match.id)}
                changeFilter={filterRule}
            />
        );
    });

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
