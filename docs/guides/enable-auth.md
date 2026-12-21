# Turn on authentication

This page sets up sign-in with an OpenID Connect server and the roles mquery reads from it. With authentication off, which is the default, every visitor has full admin rights. mquery does not manage users itself: it trusts signed tokens from an OpenID Connect server such as Keycloak, and reads the user's roles from them.

## Roles

| Role | Can |
| --- | --- |
| `admin` | Everything, including the Config page and managing other users' searches. |
| `user` | Start searches, view and cancel them, download matched files. |
| `nobody` | Nothing. |

Roles come from the token's `resource_access.<client id>.roles` claim. mquery checks the token's RS256 signature, expiry and that its audience is `account`, which Keycloak sets by default. `auth_default_roles` adds roles to every signed-in user on top of those. If `auth_default_roles` is not set, signed-in users get only the roles in their token, and a user with none gets `403`. Versions before December 2026 gave every signed-in user `admin` in that case; if you relied on that, give your admins the `admin` client role in Keycloak before you upgrade.

## How login works

```mermaid
sequenceDiagram
    actor U as Browser
    participant M as mquery
    participant K as Keycloak
    U->>M: open mquery
    M-->>U: redirect to openid_url
    U->>K: log in
    K-->>U: back to /auth with a code
    U->>K: exchange the code for a token
    K-->>U: signed token with the user's roles
    U->>M: API calls with "Authorization: Bearer token"
    M->>M: check signature, expiry, audience, roles
```

*Notice that mquery never talks to Keycloak: it only checks the token the browser brings.*

The browser talks to Keycloak directly, so users must be able to reach `openid_url`. mquery only checks the token's signature with the public key you give it; it never calls Keycloak itself.

## Set up Keycloak

These steps assume mquery at `http://localhost` and Keycloak at `http://localhost:8080`. For a quick test, the development override starts one:

```sh
docker compose -f compose.yaml -f compose.dev.yaml --profile auth up -d keycloak
```

The admin login is `admin` / `admin`.

1. In the Keycloak admin console, create a realm, for example `myrealm`.
2. Create a client `mquery` (OpenID Connect, public client). Set **Valid redirect URIs** to `http://localhost/*` and **Web origins** to `http://localhost`.
3. In the client, add the roles `admin` and `user`.
4. Create a user, set a password, and give them the `admin` role of the `mquery` client.
5. Copy the realm's RS256 public key from **Realm settings > Keys**.

## Configure mquery

On the Config page (`/config`), set these keys, in this order:

![The Config page, with the authentication keys and an edit button for each](../img/config-page.png)

| Key | Value |
| --- | --- |
| `openid_url` | `http://localhost:8080/realms/myrealm/protocol/openid-connect` |
| `openid_client_id` | `mquery` |
| `openid_secret` | The RS256 public key from step 5 (base64, without the PEM header). |
| `auth_default_roles` | `user` to let every signed-in user search, or leave it unset |
| `auth_enabled` | `true` (last, so you don't lock yourself out half way) |

Reload the page. You are sent to the Keycloak login, and come back signed in.

## If you lock yourself out

Turn authentication off directly in the database:

```sh
docker compose exec postgres psql -U postgres -d mquery \
  -c "DELETE FROM configentry WHERE key = 'auth_enabled'"
```

## Related

- [Auth and roles](../internals/auth-and-roles.md)
- [Configuration](../reference/configuration.md)
- [Deploy for production](deploy.md)
