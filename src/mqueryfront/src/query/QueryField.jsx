import React, { useState } from "react";
import QueryQuality from "./QueryQuality";
import QueryNavigation from "./QueryNavigation";
import QueryMonaco from "./QueryMonaco";
import QuickSearch from "./QuickSearch";

const QueryField = (props) => {
    const [cost, setCost] = useState(null);
    return (
        <div>
            <QueryNavigation
                isEditActive={props.readOnly}
                onSubmitQuery={props.onSubmitQuery}
                onEditQuery={props.onEditQuery}
                onParseQuery={props.onParseQuery}
                forceSlowQueries={props.forceSlowQueries}
            />
            {!props.readOnly && <QuickSearch onRule={props.onYaraUpdate} />}
            <div className="mt-2 monaco-container">
                <QueryMonaco
                    ref={props.editorRef}
                    readOnly={props.readOnly}
                    rawYara={props.rawYara}
                    onValueChanged={props.onYaraUpdate}
                    onSubmitQuery={props.onSubmitQuery}
                    onCost={setCost}
                />
            </div>
            {cost && !props.readOnly && (
                <div className="small text-muted mt-1">
                    Search cost now: {cost}
                </div>
            )}
            {!props.readOnly && <QueryQuality rawYara={props.rawYara} />}
        </div>
    );
};

export default QueryField;
