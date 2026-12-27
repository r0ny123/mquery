import assert from "node:assert/strict";
import { test } from "node:test";
import { createHash } from "node:crypto";
import { authorizationUrl, takeVerifier } from "../src/auth/oidc.js";

const config = {
    openid_url: "https://id.example/realms/m",
    openid_client_id: "mq",
};
const store = () => {
    const items = new Map();
    return {
        getItem: (k) => items.get(k) ?? null,
        setItem: (k, v) => items.set(k, v),
        removeItem: (k) => items.delete(k),
    };
};

test("the login URL carries a state and an S256 challenge of the verifier", async () => {
    const storage = store();
    const url = new URL(
        await authorizationUrl(config, "https://mq.example/auth", storage),
    );
    assert.equal(url.origin + url.pathname, "https://id.example/realms/m/auth");
    assert.equal(url.searchParams.get("code_challenge_method"), "S256");
    const verifier = takeVerifier(
        new URLSearchParams({
            code: "c",
            state: url.searchParams.get("state"),
        }),
        storage,
    );
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    assert.equal(url.searchParams.get("code_challenge"), challenge);
});

test("a code with the wrong state or no saved login is refused, and only once", async () => {
    const storage = store();
    const url = new URL(
        await authorizationUrl(config, "https://mq.example/auth", storage),
    );
    const state = url.searchParams.get("state");
    assert.equal(
        takeVerifier(new URLSearchParams({ state: "other" }), storage),
        null,
    );
    // The attempt above used up the saved login.
    assert.equal(takeVerifier(new URLSearchParams({ state }), storage), null);
});
