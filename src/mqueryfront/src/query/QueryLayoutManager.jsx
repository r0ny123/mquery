import React from "react";
import QueryField from "./QueryField";
import QueryResultsStatus from "./QueryResultsStatus";
import QueryParseStatus from "./QueryParseStatus";
import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import { faAlignLeft } from "@fortawesome/free-solid-svg-icons";
import ErrorPage from "../components/ErrorPage";
import LoadingPage from "../components/LoadingPage";

const QueryLayoutManager = (props) => {
    const {
        isCollapsed,
        onCollapsePane,
        job,
        matches,
        pagination,
        workbench,
        onCancel,
        onKeepLive,
        qhash,
        queryPlan,
        queryError,
        onSubmitQuery,
        onEditQuery,
        onParseQuery,
        rawYara,
        editorRef,
        onYaraUpdate,
        forceSlowQueries,
    } = props;

    const queryResults = job ? (
        <div>
            <button
                type="button"
                className="btn btn-primary btn-sm pull-left me-4"
                onClick={onCollapsePane}
            >
                <FontAwesomeIcon icon={faAlignLeft} />
                {isCollapsed ? "Show query" : "Hide query"}
            </button>
            <QueryResultsStatus
                qhash={qhash}
                job={job}
                matches={matches}
                pagination={pagination}
                workbench={workbench}
                onCancel={onCancel}
                onKeepLive={onKeepLive}
            />
        </div>
    ) : (
        <LoadingPage />
    );

    const resultsTab = queryError ? (
        <ErrorPage error={queryError} />
    ) : queryPlan ? (
        <QueryParseStatus queryPlan={queryPlan} />
    ) : qhash ? (
        queryResults
    ) : null;

    const queryFieldPane =
        qhash && isCollapsed ? null : (
            <div className={resultsTab ? "col-md-6" : "col-md-12"}>
                <QueryField
                    readOnly={!!qhash}
                    onSubmitQuery={onSubmitQuery}
                    onEditQuery={onEditQuery}
                    onParseQuery={onParseQuery}
                    rawYara={rawYara}
                    editorRef={editorRef}
                    onYaraUpdate={onYaraUpdate}
                    forceSlowQueries={forceSlowQueries}
                />
            </div>
        );

    return (
        <div className="container-fluid">
            <div className="row wrapper">
                {queryFieldPane}
                <div
                    className={
                        isCollapsed
                            ? "col-md-12"
                            : "col-md-6 order-first order-md-last"
                    }
                >
                    {resultsTab}
                </div>
            </div>
        </div>
    );
};

export default QueryLayoutManager;
