# mquery Python client

Install from the repository with `python -m pip install ./sdk`. Set
`MQUERY_URL` to the server address and `MQUERY_TOKEN` to your Bearer token
if the server requires authentication. The default URL is `http://localhost`.

```sh
mquery hunt rule.yar --wait --json
mquery matches JOB_ID --save samples
mquery live add rule.yar
mquery live ls
mquery check rule.yar --family emotet --fail-on-hits
```

The CLI exits with 0 for a completed operation, 1 on error, and 2 for
an unfinished, cancelled, or incomplete hunt. `matches` writes one JSON
object per line and can return partial results while a hunt is running,
unless you add `--wait`. `--save DIR` also downloads each sample, named by
its sha256. For only the hashes, pipe the output through
`jq -r .meta.sha256.display_text`.

`check` runs the server's rule quality check: it prints how many files of
the goodware set the rule matches and how many of the family set it finds,
and exits with 1 on goodware hits if `--fail-on-hits` is given, or 2 if a
search ran out of time.
