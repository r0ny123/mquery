import React, { useState, useEffect } from "react";
import { Routes, Route } from "react-router";
import Navigation from "./Navigation";
import QueryPage from "./query/QueryPage";
import RecentPage from "./recent/RecentPage";
import StatusPage from "./status/StatusPage";
import CorpusPage from "./status/CorpusPage";
import LibraryPage from "./library/LibraryPage";
import ConfigPage from "./config/ConfigPage";
import AboutPage from "./about/AboutPage";
import AuthPage from "./auth/AuthPage";
import api, { parseJWT } from "./api";
import { clearDraft } from "./query/draft";
import "./App.css";

function getCurrentTokenOrNull() {
    // This function handles missing and corrupted token in the same way.
    try {
        return parseJWT(localStorage.getItem("rawToken"));
    } catch {
        return null;
    }
}

function App() {
    const [config, setConfig] = useState(null);

    useEffect(() => {
        api.get("/server").then((response) => {
            setConfig(response.data);
        });
    }, []);

    const login = (rawToken) => {
        localStorage.setItem("rawToken", rawToken);
        window.location.href = "/";
    };

    const logout = () => {
        localStorage.removeItem("rawToken");
        clearDraft();
        if (config !== null) {
            const logout_url = new URL(config["openid_url"] + "/logout");
            logout_url.searchParams.append(
                "redirect_uri",
                window.location.origin,
            );
            window.location.href = logout_url;
        } else {
            // Shouldn't happen, but reload just in case.
            window.location.href = "/";
        }
    };

    const token = getCurrentTokenOrNull();

    return (
        <div className="App">
            <Navigation session={token} config={config} logout={logout} />
            <main>
                <Routes>
                    <Route exact path="/" element={<QueryPage />} />
                    <Route path="/query/:hash" element={<QueryPage />} />
                    <Route exact path="/recent" element={<RecentPage />} />
                    <Route exact path="/config" element={<ConfigPage />} />
                    <Route exact path="/status" element={<StatusPage />} />
                    <Route exact path="/corpus" element={<CorpusPage />} />
                    <Route exact path="/library" element={<LibraryPage />} />
                    <Route
                        exact
                        path="/about"
                        element={<AboutPage config={config} />}
                    />
                    <Route
                        exact
                        path="/auth"
                        element={<AuthPage config={config} login={login} />}
                    />
                </Routes>
            </main>
        </div>
    );
}

export default App;
