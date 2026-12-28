import React, { useState } from "react";
import QueryHelp from "./QueryHelp";
import { useTheme } from "../theme";
import QueryQuality from "./QueryQuality";
import QueryNavigation from "./QueryNavigation";
import QueryMonaco from "./QueryMonaco";
import QuickSearch from "./QuickSearch";

const QueryField = (props) => {
    const [check, setCheck] = useState(null);
    const [formatError, setFormatError] = useState(null);
    const theme = useTheme();
    return (
        <div>
            <QueryNavigation
                isEditActive={props.readOnly}
                onSubmitQuery={props.onSubmitQuery}
                onEditQuery={props.onEditQuery}
                onParseQuery={props.onParseQuery}
                forceSlowQueries={props.forceSlowQueries}
            />
            {!props.readOnly && (
                <>
                    <button
                        type="button"
                        className="btn btn-outline-secondary btn-sm ms-2"
                        title="Ctrl+S or Cmd+S"
                        onClick={() => props.editorRef.current?.format()}
                    >
                        Format
                    </button>
                    <QueryHelp
                        isEmpty={!props.rawYara}
                        onExample={props.onYaraUpdate}
                    />
                    <QuickSearch onRule={props.onYaraUpdate} />
                </>
            )}
            {formatError && !props.readOnly && (
                <div className="small text-danger mt-1" role="alert">
                    {formatError}
                </div>
            )}
            <div className="mt-2 monaco-container">
                <QueryMonaco
                    ref={props.editorRef}
                    readOnly={props.readOnly}
                    rawYara={props.rawYara}
                    onValueChanged={props.onYaraUpdate}
                    onSubmitQuery={props.onSubmitQuery}
                    onCheck={setCheck}
                    onFormatError={setFormatError}
                    theme={theme}
                />
            </div>
            {check?.cost && !props.readOnly && (
                <div className="small text-muted mt-1">
                    Search cost now: {check.cost.text}
                </div>
            )}
            {check?.weak && !props.readOnly && (
                <div className="small mt-1" role="status">
                    <strong>Slow search:</strong> {check.weak}
                </div>
            )}
            {!props.readOnly && <QueryQuality rawYara={props.rawYara} />}
        </div>
    );
};

export default QueryField;
