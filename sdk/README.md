# mquery Python client

Install from the repository with `python -m pip install ./sdk`. Set
`MQUERY_URL` to the server address and `MQUERY_TOKEN` to your Bearer token
if the server requires authentication. The default URL is `http://localhost`.

```sh
mquery hunt rule.yar --wait --json
mquery matches JOB_ID
mquery live add rule.yar
mquery live ls
```

The CLI exits with 0 for a completed operation, 1 on error, and 2 for
an unfinished, cancelled, or incomplete hunt. `matches` writes one JSON
object per line and can return partial results while a hunt is running.
