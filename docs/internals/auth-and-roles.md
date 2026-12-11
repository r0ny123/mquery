# Auth and roles

This page explains who may submit, view and change hunts in mquery. Roles are
checked on every request, and the same rules apply to the web UI, the HTTP API
and the SDK.

> In short
> - With authentication off every caller has every role; with it on a signed-in user starts with nobody.
> - Tokens are JWT RS256 with the audience account; roles come from the token plus `auth_default_roles`.
> - Results and tags are owner-scoped, and only an admin may set a webhook URL.

## What it does and where it sits

Authentication answers who the caller is. Roles answer what the caller may do.
Both are checked in the web service before a rule is admitted, before results
are read and before a hunt is changed. In the
[architecture picture](../concepts/architecture.md) this is a gate in the web
box, ahead of the queue and the workers.

## Before and now

| Component | Before | Now |
| --- | --- | --- |
| Default with auth off | Not modelled | Admin, so a fresh install works without setup |
| Default with auth on | Not modelled | Nobody, so a new account gets nothing until roles are granted |
| Role set | Coarse access | nobody, user and admin, plus four action roles |
| Result visibility | Shared list | Owner-scoped hunts, matches and tags unless admin |
| Webhook URL | Any manager | Admin only |

| What changed | Why it matters | Evidence |
| --- | --- | --- |
| Nobody default | A new account cannot read other users' results by accident | Applied when `auth_enabled` is true |
| Action roles | Fine grants without giving away admin | view, manage, list and download actions |
| Owner scope | One user cannot retag another user's matches | `user` implies all four actions on own hunts |
| Admin-only webhook | A URL cannot be set to an internal address by a normal user | Checked on keep-live and rule set changes |

## How it works

1. A request reaches the web service with a bearer token, or without one when
   authentication is off.
2. With authentication on, the token is a JWT signed with RS256. Its audience
   must be `account`, and its signature is checked with the public key from
   `openid_secret`.
3. The roles in the token are combined with `auth_default_roles`. Unknown role
   names are refused when the setting is saved.
4. Each endpoint requires a role. The action roles are `can_view_queries`,
   `can_manage_queries`, `can_list_queries` and `can_download_files`. The `user`
   role implies all four; `admin` implies them too and may manage all hunts and
   library sources.
5. A manager who is not an admin can only change their own hunts, and tags on
   matches are limited to hunts they own.

```mermaid
flowchart LR
    A[Request with bearer token] --> B{Auth enabled?}
    B -->|no| C[All roles]
    B -->|yes| D[Verify RS256 signature and audience account]
    D --> E{Valid token?}
    E -->|no| F[401]
    E -->|yes| G[Token roles plus auth_default_roles]
    G --> H{Role for this endpoint?}
    H -->|no| I[403]
    H -->|yes| J{Owner or admin?}
    J -->|no| I
    J -->|yes| K[Allow]
```

## Why it is safer

The two defaults are chosen so that neither a fresh install nor a new account
is over-privileged by accident. With authentication off, role checks are
skipped and everyone is admin, which is what makes a first search work with no
setup. With authentication on, the default is nobody, so a user gets nothing
until roles are granted.

Owner scope is applied to results and tags, not just to hunt submission. A
user who may manage can cancel and retag only their own hunts. `query_allow_slow`
is a separate admin gate: a rule that would scan the whole collection is
refused unless it is true and the caller confirms the search.

The web service adds security headers to its responses. They are fixed by the
service and have no setting here.

## Configuration

| Key | Default | When to change |
| --- | --- | --- |
| `auth_enabled` | off | Turn on before exposing the service to other users. |
| `auth_default_roles` | none | Grant roles to every signed-in user on top of their token roles. |
| `openid_url` | none | Set the OpenID Connect base URL. |
| `openid_client_id` | none | Set the client whose roles are read from the token. |
| `openid_secret` | none | Set the public key used to verify tokens, required once auth is on. |
| `query_allow_slow` | off | Allow whole-collection searches, with confirmation on each request. |

These keys are stored in the database and edited on the Config page by an
admin, not read from the environment. The full list is in
[Configuration](../reference/configuration.md) and the role required by each
endpoint in [HTTP API](../reference/api.md).

## Design decisions and trade-offs

Roles are attached to actions, not to pages, so the API and the UI enforce the
same rules. The cost is a longer list of names to understand, but a grant can
be narrow, for example download without manage.

Admin is the default only when there is no authentication to bypass. Once tokens
are in use, the safe default is nobody. That change in default is intentional
and is the most common source of a surprising 403 after enabling auth.

Webhook URLs are admin-only because a URL is an outgoing request from the
server. A normal user being able to set one would turn the service into a way
to reach internal addresses.

Upgrading from 1.x: read the [upgrade section](../guides/operate.md) before
turning `auth_enabled` on.

## Edge cases and failure modes

- A token with the wrong audience, a bad signature or an unknown key is refused
  with 401. No roles are granted from it.
- A signed-in user with no roles can still reach the public server info
  endpoint, but gets 403 on hunt and library endpoints.
- Turning auth on without setting `openid_secret` prevents tokens from being
  verified. Set it first.
- An unknown name in `auth_default_roles` is refused when the setting is saved,
  so a typo cannot silently grant nothing.
- A non-admin who sets a webhook on a kept hunt gets 403; the pass itself is
  still allowed.

## Related

- [Operate: authentication](../guides/operate.md)
- [Configuration](../reference/configuration.md)
- [HTTP API](../reference/api.md)
- [Webhooks and exports](webhooks-and-exports.md)
