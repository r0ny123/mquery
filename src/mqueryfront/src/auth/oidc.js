// The OpenID Connect login: an authorization code flow with a state check
// and PKCE, so a code can only be redeemed by the browser that asked for it.

const KEY = "mquery-oidc-login";

const base64url = (bytes) =>
    btoa(String.fromCharCode(...bytes))
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");

const randomToken = () => base64url(crypto.getRandomValues(new Uint8Array(32)));

export const redirectUri = () => window.location.origin + "/auth";

/** The provider's login URL. Remembers the state and verifier for the way back. */
export async function authorizationUrl(
    config,
    redirect,
    storage = sessionStorage,
) {
    if (!crypto.subtle) {
        throw new Error(
            "Logging in needs HTTPS (or localhost): the browser only offers " +
                "the crypto it needs on secure pages.",
        );
    }
    const state = randomToken();
    const verifier = randomToken();
    const digest = await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(verifier),
    );
    storage.setItem(KEY, JSON.stringify({ state, verifier }));
    const url = new URL(config["openid_url"] + "/auth");
    url.searchParams.set("client_id", config["openid_client_id"]);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("redirect_uri", redirect);
    url.searchParams.set("state", state);
    url.searchParams.set("code_challenge", base64url(new Uint8Array(digest)));
    url.searchParams.set("code_challenge_method", "S256");
    return url.toString();
}

/** The verifier for a login that came back with `params`, or null when the
 * state isn't the one this browser sent. Either way it can be used once. */
export function takeVerifier(params, storage = sessionStorage) {
    let saved = null;
    try {
        saved = JSON.parse(storage.getItem(KEY) ?? "null");
        storage.removeItem(KEY);
    } catch {
        return null;
    }
    if (!saved || params.get("state") !== saved.state) {
        return null;
    }
    return saved.verifier;
}
