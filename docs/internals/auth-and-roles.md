# Auth and roles

This page explains who may submit, read and change hunts. The checks run in the web service, so the interface, the HTTP API and the SDK follow the same rules. Read it before you add an endpoint or change `get_user_roles` in `src/app.py`.

!!! info "In short"
    - With authentication off every caller is an admin. With it on, a caller without a valid token has no roles.
    - Tokens are JWTs signed with RS256 for the audience `account`; a user's roles are the token's roles plus `auth_default_roles`.
    - Users see and change only their own hunts unless they hold an all-hunts role; only such a role may set a webhook.

## What it does and where it sits

Each endpoint names the roles that may call it. Before the route runs, the web service reads the caller's token, works out the caller's roles and refuses the request if none fits. See [Web, UI, and HTTP API](web-and-api.md) for where this sits in a request.

## Before and now

The roles and the owner checks on hunts are inherited from the old design. What changed is who gets roles by default.

| | Before | Now |
| --- | --- | --- |
| `auth_default_roles` unset | `admin` for everyone | `admin` with auth off, `nobody` with auth on |
| Caller without a token, auth on | got the default roles, so admin unless configured | no roles: 401 |
| Unknown role name in the setting | error when a request read it | refused when the setting is saved |
| Tags on matches, webhooks | did not exist | tags removable only by their author; a webhook needs an all-hunts role |

## How it works

1. With authentication off, role checks are skipped and every caller may do everything.
2. With it on, a request without an `Authorization` header is anonymous and has no roles. A header that is not `Bearer <token>`, or a token with a bad signature, wrong audience or past expiry, gets 401.
3. A valid token's roles are read from `resource_access.<openid_client_id>.roles` and joined with `auth_default_roles`.
4. Each role expands to the roles it implies (table below). If none of the endpoint's roles is among them, the caller gets 401 when anonymous and 403 otherwise.
5. Routes on one hunt then check ownership: a caller without `can_manage_all_queries` may change only hunts they submitted, and one without `can_list_all_queries` lists only their own.

| Role | Implies |
| --- | --- |
| `nobody` | nothing |
| `user` | `can_view_queries`, `can_manage_queries`, `can_list_queries`, `can_download_files`, `can_view_queues` |
| `admin` | `user`, `can_list_all_queries`, `can_manage_all_queries`, `can_manage_queues` |

```mermaid
flowchart LR
    A[Request] --> B{Auth on?}
    B -->|no| K[Allowed]
    B -->|yes| C{Token?}
    C -->|none| N[No roles]
    C -->|invalid| U[401]
    C -->|valid| R[Token roles plus defaults]
    N --> H{Role fits?}
    R --> H
    H -->|no| F[401 or 403]
    H -->|yes| O{Owner or all-hunts role?}
    O -->|no| F
    O -->|yes| K
```

*Notice that an anonymous caller never gets the default roles when authentication is on.*

## Why it is safer

The flow of a request did not change, so this page has a table rather than a diagram pair. What changed are the defaults: before, a server with authentication on and no `auth_default_roles` made every caller an admin. Now a caller gets only the roles its token carries, a caller without a token gets none, and a role name the server does not know is refused when the setting is saved, not when a request reads it. This is a security change, so there is no speed number.

## Configuration

These keys live in the database and an admin edits them on the Config page; see [Configuration](../reference/configuration.md).

| Key | Default | Meaning |
| --- | --- | --- |
| `auth_enabled` | off | Turn authentication on. |
| `auth_default_roles` | unset | Roles every signed-in user gets on top of the token's. Unset means `nobody` with auth on. |
| `openid_url` | none | OpenID Connect base URL; also allowed in the interface's content security policy. |
| `openid_client_id` | none | The client whose roles are read from the token. |
| `openid_secret` | none | Base64 DER public key that verifies tokens. Required with auth on. |

## Design decisions and trade-offs

- **No roles by default once auth is on.** An install that turns on authentication does not leave anonymous callers as admins. The cost is a 403 for every user until roles are granted in the identity provider or in `auth_default_roles`; this is the most common surprise after turning auth on.
- **Webhooks need an all-hunts role.** A webhook is an outgoing request from the server, so letting any user set one would let them make the server call internal addresses.
- **Tags belong to their author.** Tags are on catalog files and show in every hunt that matched the file, so only the user who set a tag may take it off.

## Edge cases and failure modes

- Auth on without `openid_secret`: every request with a token fails with a server error, because the token cannot be checked. Set the key first.
- A user with a valid token and no roles can call `GET /api/server` and `GET /api/health`, which need none, and gets 403 elsewhere.
- A non-admin who keeps a hunt live with a webhook URL gets 403.

## Related

- [Operate: authentication](../guides/enable-auth.md)
- [Configuration](../reference/configuration.md)
- [HTTP API](../reference/api.md)
- [Webhooks and exports](webhooks-and-exports.md)
