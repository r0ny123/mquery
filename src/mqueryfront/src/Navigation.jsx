import React from "react";
import { Link } from "react-router";
import Logo from "./logo.svg?react";
import { isAuthEnabled } from "./utils";
import { setTheme, useTheme } from "./theme";

function Navigation(props) {
    const dark = useTheme() === "dark";
    const authEnabled = isAuthEnabled(props.config);
    const aboutHtml = props.config ? props.config.about : null;
    let loginElm = null;
    let isAdmin = false;
    if (!authEnabled) {
        isAdmin = true; // Auth is disabled - everyone is an admin.
        loginElm = null;
    } else if (props.session != null) {
        try {
            const clientId = props.config["openid_client_id"];
            const roles = props.session["resource_access"][clientId]["roles"];
            isAdmin = roles.includes("admin");
        } catch {
            // In case session is corrupted, don't crash the entire webpage.
            isAdmin = false;
        }
        loginElm = (
            <li className="nav-item nav-right">
                <button
                    type="button"
                    className="nav-link btn btn-link"
                    onClick={props.logout}
                >
                    Logout ({props.session.preferred_username})
                </button>
            </li>
        );
    } else {
        loginElm = (
            <li className="nav-item nav-right">
                <Link className="nav-link" to="/auth">
                    Login
                </Link>
            </li>
        );
    }

    return (
        <nav className="navbar navbar-expand-lg navbar-dark bg-dark mb-3">
            <div className="container-fluid">
                <Link
                    className="navbar-brand"
                    to={"/"}
                    aria-label="mquery home"
                >
                    <Logo width="150" />
                </Link>
                <button
                    className="navbar-toggler"
                    type="button"
                    data-bs-toggle="collapse"
                    data-bs-target="#navbarSupportedContent"
                    aria-controls="navbarSupportedContent"
                    aria-expanded="false"
                    aria-label="Toggle navigation"
                >
                    <span className="navbar-toggler-icon" />
                </button>

                <div
                    className="collapse navbar-collapse"
                    id="navbarSupportedContent"
                >
                    <ul className="navbar-nav me-auto">
                        <li className="nav-item">
                            <Link className="nav-link" to={"/"}>
                                Query
                            </Link>
                        </li>
                        <li className="nav-item">
                            <Link className="nav-link" to={"/recent"}>
                                Recent jobs
                            </Link>
                        </li>
                        <li className="nav-item">
                            <Link className="nav-link" to={"/library"}>
                                Library
                            </Link>
                        </li>
                        {isAdmin ? (
                            <li className="nav-item">
                                <Link className="nav-link" to={"/config"}>
                                    Config
                                </Link>
                            </li>
                        ) : null}
                        {isAdmin ? (
                            <li className="nav-item">
                                <Link className="nav-link" to={"/status"}>
                                    Status
                                </Link>
                            </li>
                        ) : null}
                        {isAdmin ? (
                            <li className="nav-item">
                                <Link className="nav-link" to={"/corpus"}>
                                    Corpus
                                </Link>
                            </li>
                        ) : null}
                        {aboutHtml ? (
                            <li className="nav-item">
                                <Link className="nav-link" to={"/about"}>
                                    About
                                </Link>
                            </li>
                        ) : null}
                    </ul>
                    <ul className="navbar-nav navbar-right">
                        <li className="nav-item nav-right">
                            <button
                                type="button"
                                className="nav-link btn btn-link"
                                onClick={() =>
                                    setTheme(dark ? "light" : "dark")
                                }
                            >
                                {dark ? "Light mode" : "Dark mode"}
                            </button>
                        </li>
                        <li className="nav-item nav-right">
                            <a className="nav-link" href="/docs">
                                API Docs
                            </a>
                        </li>
                        {loginElm}
                    </ul>
                </div>
            </div>
        </nav>
    );
}

export default Navigation;
