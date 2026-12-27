import axios from "axios";

export const api_url = "/api";

export function parseJWT(token) {
    const base64Url = token.split(".")[1];
    const base64 = base64Url.replace("-", "+").replace("_", "/");
    return JSON.parse(atob(base64));
}

// What a failed request says, as text. FastAPI's validation errors come
// as a list.
export function errorText(error) {
    const detail = error.response?.data?.detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) return detail.map((d) => d.msg).join("; ");
    return error.toString();
}

function request(method, path, payload, params, signal) {
    const rawToken = localStorage.getItem("rawToken");
    const headers = rawToken ? { Authorization: `Bearer ${rawToken}` } : {};
    return axios
        .request(path, {
            method: method,
            data: payload,
            params: params,
            headers: headers,
            signal: signal,
        })
        .catch((error) => {
            if (error.response?.status === 401) {
                window.location = "/auth";
            }
            throw error;
        });
}

function post(path, payload, signal) {
    return request("post", `${api_url}${path}`, payload, undefined, signal);
}

function get(path, params) {
    return request("get", `${api_url}${path}`, {}, params);
}

function delete_(path) {
    return request("delete", `${api_url}${path}`, {});
}

export default {
    post: post,
    get: get,
    delete: delete_,
};
