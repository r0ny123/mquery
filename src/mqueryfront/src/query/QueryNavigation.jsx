import React from "react";
import QuerySubmitNav from "./QuerySubmitNav";
import QueryEditParseNav from "./QueryEditParseNav";

const QueryNavigation = (props) => {
    const {
        onSubmitQuery,
        onEditQuery,
        onParseQuery,
        isEditActive,
        forceSlowQueries,
    } = props;

    return (
        <div className="btn-group" role="group">
            <QuerySubmitNav
                onClick={onSubmitQuery}
                forceMode={forceSlowQueries}
            />
            <QueryEditParseNav
                isEditActive={isEditActive}
                onEditQuery={onEditQuery}
                onParseQuery={onParseQuery}
            />
        </div>
    );
};

export default QueryNavigation;
