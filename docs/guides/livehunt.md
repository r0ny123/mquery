# Run live hunts

A livehunt rule set watches files added to the catalog from the moment it is created. A finished search can also be kept live, so it takes another pass over new files when the index publishes a generation. This page covers both and the optional webhooks.

## Add a livehunt rule set

Save the rule to a file and run:

```sh
mquery live add rules.yar --name my_rules
mquery live ls
```

A rule set starts after the newest catalog id of each group, so it sees new files rather than the ones that are already indexed. To search what is already there, submit a normal hunt. All enabled rule sets are compiled into one versioned ruleset. Editing a set publishes a new version. Each set's namespace comes from its id, which is never reused.

## Keep a finished hunt live

On a finished hunt, click **Keep live**. The API call is `POST /api/job/{JOB}/live` with `{"live": true}`, and the SDK method is `Client.keep_live(JOB)`. From the CLI:

```sh
mquery live keep JOB
mquery live keep JOB --off
```

On switch-on the hunt takes a pass if files were added since it ran, and later another when the indexer publishes a generation and the catalog has files past the last pass. Each pass scans only catalog ids above the last pass's end. A pass that ends incomplete is taken again from the same point at the next such check. A sweep-lane hunt cannot be kept live, and neither can a hunt whose matches predate catalog ids: run it again first. Cancelling a pass turns keep-live off. Passing `--webhook` sets a webhook for its passes; only an admin may set one.

![A finished hunt on its job page, with the Keep live button beside the progress bar](../img/live-hunt.png)

## Read the diff

Each pass records the matches that are new and the files whose matches went away because they were retired:

```sh
mquery live diff JOB
```

The same data is at `GET /api/job/{JOB}/diff` and `Client.diff()`. To page, pass `limit` and `after` on the API or to `Client.diff()`, using the `next_cursor` of the previous page as `after`. The owner of a hunt also sees its latest webhook POSTs there.

A pass that found two new files and lost none answers like this (paths shortened):

```json
{
  "status": "done",
  "new_matches": 2,
  "new": [
    {"id": 715, "file": ".../4f1c..._packed", "rules": ["upx_packed"]},
    {"id": 716, "file": ".../9a07..._packed", "rules": ["upx_packed"]}
  ],
  "next_cursor": null,
  "gone": [],
  "webhooks": []
}
```

`next_cursor` is set only when the page is full.

## Send webhooks

A webhook is a JSON POST per pass, with up to 500 matches each. It carries an `Idempotency-Key` header, and a receiver that remembers those keys gets each match once: delivery is at least once, so a crash can send the same POST again. When `webhook.secret_file` is set, `X-Mquery-Signature` holds `sha256=` and the hex HMAC-SHA256 of the exact body bytes. Without a secret there is no signature header.

Connecting has a 10 second timeout, and the POST then has 10 seconds to get its answer. HTTPS uses TLS 1.2 or later and redirects are not followed. Only public addresses are allowed: loopback, private, link-local and cloud metadata addresses are refused unless `webhook.allow_private_networks` is set. The same rule applies to library git sources. A webhook URL may be set only by an admin; the default URL comes from `webhook.url` and the default secret from `webhook.secret_file`.

The gauge `mquery_webhook_posts` counts the POSTs in the outbox by the label `state`: `sent`, `pending`, or `failed` for those it gave up on. See [Monitor](monitor.md).

## Related

- [Livehunt](../internals/livehunt.md)
- [Webhooks and exports](../internals/webhooks-and-exports.md)
