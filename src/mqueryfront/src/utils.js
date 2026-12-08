export const isStatusFinished = (status, retryAt) =>
    ["done", "cancelled"].includes(status) ||
    (status === "incomplete" && !retryAt);

export const isAuthEnabled = (config) =>
    config && config["auth_enabled"] && config["auth_enabled"] !== "false";
