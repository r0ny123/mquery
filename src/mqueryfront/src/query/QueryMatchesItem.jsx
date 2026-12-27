import React from "react";
import ActionDownload from "../components/ActionDownload";
import ActionCopyToClipboard from "../components/ActionCopyToClipboard";
import ActionShowMatchContext from "../components/ActionShowMatchContext";
import { Why } from "./QueryExplain";

const QueryMatchesItem = (props) => {
    const { match, download_url, qhash } = props;
    const { matches, meta, file, context, tags = [] } = match;

    const fileBasename = file.split("/").pop();

    const metadataBadges = Object.values(meta)
        .filter((v) => !v.hidden)
        .map((v) => (
            <a href={v.url} key={v}>
                <span className="badge rounded-pill bg-warning ms-1 mt-1">
                    {v.display_text}
                </span>
            </a>
        ));

    const matchBadges = (
        <div>
            {Object.values(matches).map((v) => (
                <button
                    type="button"
                    key={v}
                    className="badge rounded-pill bg-primary ms-1 mt-1 border-0 text-wrap"
                    onClick={() => props.changeFilter(v)}
                >
                    {v}
                </button>
            ))}
        </div>
    );

    return (
        <tr>
            <td>
                <div className="d-flex">
                    <input
                        type="checkbox"
                        className="form-check-input me-2"
                        aria-label={`Select ${fileBasename}`}
                        checked={props.selected}
                        onChange={props.onSelect}
                    />
                    <div className="text-truncate" style={{ minWidth: 50 }}>
                        {meta.sha256.display_text}
                    </div>
                    <small className="text-secondary">
                        <div className="btn-group " role="group">
                            <span className="mx-2">
                                <ActionDownload href={download_url} />
                            </span>
                            <ActionCopyToClipboard
                                text={meta.sha256.display_text}
                                tooltipMessage="Copy sha256 to clipboard"
                            />
                        </div>
                    </small>
                </div>
                <div className="d-flex">
                    <div className="text-truncate" style={{ minWidth: 50 }}>
                        <small
                            className="text-secondary"
                            data-toggle="tooltip"
                            title={file}
                        >
                            {fileBasename}
                        </small>
                    </div>
                    <small className="text-secondary ms-2 me-1 mt-1">
                        <ActionCopyToClipboard
                            text={fileBasename}
                            tooltipMessage="Copy file name to clipboard"
                        />
                    </small>
                    <small className="text-secondary ms-2 me-1 mt-1">
                        <ActionShowMatchContext
                            filename={fileBasename}
                            context={context}
                        />
                    </small>
                    {matchBadges}
                    {metadataBadges}
                    {tags.map((t) => (
                        <span
                            key={t}
                            className="badge rounded-pill text-bg-info ms-1 mt-1"
                        >
                            {t}
                        </span>
                    ))}
                </div>
                <Why
                    qhash={qhash}
                    file={String(match.catalog_file_id ?? match.file)}
                />
            </td>
        </tr>
    );
};

export default QueryMatchesItem;
