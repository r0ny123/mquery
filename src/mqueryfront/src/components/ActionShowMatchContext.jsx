import React, { useState, useRef, useEffect } from "react";
import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import { faLightbulb } from "@fortawesome/free-solid-svg-icons";
import Draggable from "react-draggable";
import { contextLines, offsetText } from "./matchContext";

const useClickOutsideModal = (ref, callback) => {
    const handleClick = (event) => {
        if (ref.current && !ref.current.contains(event.target)) {
            // lose focus (higher z-index) only if other modal was clicked
            const modals = document.querySelectorAll(".modal");
            const wasClicked = (modal) => modal.contains(event.target);
            if (Array.from(modals).some(wasClicked)) {
                callback();
            }
        }
    };

    useEffect(() => {
        document.addEventListener("click", handleClick);

        return () => {
            document.removeEventListener("click", handleClick);
        };
    });
};

function base64ToHex(str64) {
    return (
        atob(str64)
            .split("")
            .map(function (aChar) {
                return ("0" + aChar.charCodeAt(0).toString(16)).slice(-2);
            })
            .join(" ")
            .toUpperCase() + " "
    );
}

function base64ToSanitizedString(str64) {
    return atob(str64)
        .split("")
        .map(function (aChar) {
            if (32 <= aChar.charCodeAt(0) && aChar.charCodeAt(0) < 127) {
                return aChar;
            }
            return ".";
        })
        .join("");
}

function ContextCell({ foundSample, lineLength, transformFunc }) {
    const lines = contextLines(foundSample, lineLength, transformFunc);
    return lines.map((pieces, line) => (
        <React.Fragment key={line}>
            {line > 0 && <br />}
            {pieces.map((piece, i) =>
                piece.bold ? <b key={i}>{piece.text}</b> : piece.text,
            )}
        </React.Fragment>
    ));
}

const ActionShowMatchContext = (props) => {
    const ref = useRef(null);
    const [showModal, setShowModal] = useState(false);
    const [focus, setFocus] = useState(true);
    useClickOutsideModal(ref, () => setFocus(false));

    const modalHeader = (
        <div className="modal-header d-flex justify-content-between">
            <h6 className="modal-title">{`Match context for ${props.filename}`}</h6>
            <button
                type="button"
                className="btn-close"
                aria-label="Close"
                onClick={() => setShowModal(false)}
            />
        </div>
    );

    const tableRows = Object.keys(props.context).map((rulename) => {
        const rulenameRows = Object.keys(props.context[rulename]).map(
            (identifier) => {
                const foundSample = props.context[rulename][identifier];
                return (
                    <React.Fragment key={identifier}>
                        <td>
                            <span className="badge rounded-pill bg-info ms-1 mt-1">
                                {identifier}
                            </span>
                            <div className="small text-muted text-nowrap">
                                {offsetText(foundSample)}
                            </div>
                        </td>
                        <td className="text-monospace">
                            <ContextCell
                                foundSample={foundSample}
                                lineLength={48}
                                transformFunc={base64ToHex}
                            />
                        </td>
                        <td className="text-monospace">
                            <ContextCell
                                foundSample={foundSample}
                                lineLength={8}
                                transformFunc={base64ToSanitizedString}
                            />
                        </td>
                    </React.Fragment>
                );
            },
        );

        return (
            <React.Fragment key={rulename}>
                <tr>
                    <td rowSpan={Object.keys(props.context[rulename]).length}>
                        <span className="badge rounded-pill bg-primary ms-1 mt-1">
                            {rulename}
                        </span>
                    </td>
                    {rulenameRows[0]}
                </tr>
                {rulenameRows.slice(1).map((row, i) => (
                    <tr key={i}>{row}</tr>
                ))}
            </React.Fragment>
        );
    });

    const modalBody = (
        <div className="modal-body modal-table">
            {!Object.keys(props.context).length ? (
                "No context available"
            ) : (
                <table className="table table-bordered">
                    <tbody>{tableRows}</tbody>
                </table>
            )}
        </div>
    );

    return (
        <div className="d-flex flex-row">
            <button
                title="Show match context"
                className="text-secondary"
                style={{ border: 0, background: 0 }}
                onClick={() => setShowModal(!showModal)}
            >
                <FontAwesomeIcon icon={faLightbulb} size="sm" />
            </button>
            {showModal && (
                <Draggable handle=".modal-header">
                    <div
                        className="modal-container"
                        style={{ zIndex: focus ? 100 : 10 }}
                        ref={ref}
                        role="dialog"
                        aria-label={`Match context for ${props.filename}`}
                        onPointerDown={() => setFocus(true)}
                    >
                        <div
                            className="modal modal-block"
                            style={{ display: showModal ? "block" : "none" }}
                        >
                            <div className="modal-dialog modal-xl">
                                <div className="modal-content">
                                    {modalHeader}
                                    {modalBody}
                                </div>
                            </div>
                        </div>
                    </div>
                </Draggable>
            )}
        </div>
    );
};

export default ActionShowMatchContext;
