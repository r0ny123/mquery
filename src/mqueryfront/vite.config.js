import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import svgr from "vite-plugin-svgr";

// The dev server forwards API calls to the web container.
const api = { target: process.env.API_URL ?? "http://localhost:5000/" };

export default defineConfig({
    plugins: [react(), svgr()],
    server: {
        port: 3000,
        proxy: { "/api": api, "/docs": api, "/openapi.json": api },
    },
});
