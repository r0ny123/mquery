# Run your first search

This page takes you from an empty stack to a list of matching files. It uses
the one-box Compose setup from [Install](install.md).

![Writing a YARA rule in the mquery web UI, running it, and browsing the matches and recent jobs](../img/interface.gif)

## Start the stack

```sh
git clone https://github.com/r0ny123/mquery.git
cd mquery
install -d -m 700 secrets
openssl rand -hex 24 > secrets/postgres_password && chmod 644 secrets/postgres_password
cp .env.example .env
```

Edit `.env` so `SAMPLES_DIR` points at the files you want to search, then
start the stack:

```sh
docker compose up -d --wait
```

The first build takes a while. When the command returns, the web UI is at
<http://localhost>.

## Add files and index them

Register the files with the indexer, then wait for the first generation:

```sh
docker compose exec indexer sh -c \
  'find /mnt/samples -type f -exec mquery-indexer add default {} +'
docker compose logs -f indexer
```

The line `Published default generation 1` means the files are searchable.

## Write a rule and run it

Open the web UI. The editor accepts YARA rules. For example:

```yara
rule upx_packed {
  strings:
    $a = "UPX0"
    $b = "UPX1"
  condition:
    uint16(0) == 0x5A4D and $a and $b
}
```

Click **Query**. The page follows the job until it ends and shows the
matches as they arrive.

![The query pane with a YARA rule for UPX-packed files beside the matches of the finished hunt](../img/search-rule-results.png)

A search that ends as **done** found exactly what scanning every file with
YARA-X would find. **Incomplete** means some files were not scanned, so
there may be more matches.

## Read the results

The matches table lists each file with its hash, name and the rules that
matched it. Use the facet menus to narrow by size, file type, rule or tag.
The **why?** link on a match explains which strings hit and where.

![The results workbench with size, file type, rule and tag facets, tag buttons, export links and a list of matches](../img/results-workbench.png)

Every finished hunt carries a certificate. Expand **Hunt certificate** on
the job page to see the catalog scope, the candidate digest and the outcome
counts. With the canary enabled, the certificate also records the audit of
files the index left out.

![An expanded hunt certificate showing the scope, candidate digest, outcome counts and canary result](../img/hunt-certificate.png)

All hunts stay listed under **Recent jobs**, with their author, progress,
match count and duration.

![Recent jobs with rule names, authors, progress, match counts and durations](../img/recent-jobs.png)

## Related

- [Search with rules](../guides/search.md)
- [Read and explain results](../guides/read-results.md)
- [Run live hunts](../guides/livehunt.md)
