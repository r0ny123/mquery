import "bootstrap/dist/css/bootstrap.min.css";
import "bootstrap/dist/js/bootstrap.bundle.min";
import React from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router";
// Vite turns a ?worker import into a worker constructor.
// eslint-disable-next-line import/default
import EditorWorker from "monaco-editor/esm/vs/editor/editor.worker?worker";
import "./index.css";
import App from "./App";
import { initTheme } from "./theme";

// The rule editor's background work runs in a worker that Vite bundles.
self.MonacoEnvironment = { getWorker: () => new EditorWorker() };

initTheme();

createRoot(document.getElementById("root")).render(
    <BrowserRouter>
        <App />
    </BrowserRouter>,
);
