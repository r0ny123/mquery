# Test 2.0 beside an older mquery

This page takes you from a running mquery 1.x with samples already indexed to a tested 2.0 on the same machine, without changing the old one. It is written so that a coding agent can follow it for you: each step says what to run, what you should see and when to stop.

!!! info "In short"
    - Your samples are used where they are, read-only. The 1.x index can't be reused, so 2.0 builds its own from the samples.
    - The old mquery keeps running with its own index and database. 2.0 gets its own folder, containers, port and database.
    - A script runs the same rules on both and lists every file the old one found and 2.0 did not. Switching over is a separate step, for later.

```mermaid
flowchart LR
    S[(samples)] -->|as before| O[mquery 1.x<br/>port 80]
    S -->|read-only| N[mquery 2.0<br/>port 8080]
    O --> C[compare_old.py]
    N --> C
    O --- OI[(old index<br/>and database)]
    N --- NI[(new index<br/>and database)]
```

*Notice that the samples are the only thing the two share.*

## Rules for the test

If you are an agent, keep to these. If a step can't be done without breaking one, stop and ask the owner.

1. Never run a command that changes the old installation: no `git pull`, `docker compose up`, `down`, `restart` or `build` in its folder, no `ursacli` command other than `status;` and `topology;`, no change to its `.env` or its Config page (so do not turn on `query_allow_slow` there). The comparison adds searches to its job list, and the old index keeps small `iterator.*` and `itermeta.*` files for some of them, as for any search. That is all it changes.
2. Never put 2.0 in the old folder, and never set one of its folders to the old index or database. 2.0 changes the owner of its index folder and upgrades the database it is given, and the old version can't use that database afterwards.
3. Never write to the samples, and never run, open or upload one. They may be live malware. Changing their permissions needs the owner's yes.
4. Do not stop the old mquery or remove its data as part of the test. Both belong to [switching over](#switch-over), which the owner decides.

## 1. Look at what is there

These commands only read. Run them on the machine that runs the old mquery:

```sh
docker compose ls                 # the old project's name and folder
docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}'
curl -s http://localhost/api/server      # its version
uname -m; nproc; free -g; df -h
```

For the old `web` and `ursadb` containers, list where their folders are on the host. Use the names that `docker ps` printed, here and below, if they are not `mquery-web-1` and so on:

```sh
docker inspect -f '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{println}}{{end}}' mquery-web-1 mquery-ursadb-1
```

See whether it uses plugins. The first command prints nothing, or an empty `MQUERY_PLUGINS=`, when none are set in the environment, the second when there is no config file:

```sh
docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' mquery-daemon-1 | grep -i plugins
docker exec mquery-daemon-1 sh -c 'cat mquery.ini ~/.config/mquery/mquery.ini /etc/mquery/mquery.ini 2>/dev/null'
```

Write these down, as the later steps use them:

| What | Usual value in 1.x | Called below |
| --- | --- | --- |
| Folder of the samples on the host, as the full path `docker inspect` printed | `SAMPLES_DIR` in its `.env`, often a relative path that is wrong anywhere else | `/srv/samples` |
| The same folder inside its containers | `/mnt/samples` | `/mnt/samples` |
| Folder of the old index | `INDEX_DIR` in its `.env` | `/srv/old-index` |
| Address of the old web UI | port 80 | `http://localhost` |
| Number and size of the samples | `find /srv/samples -type f \| wc -l`, `du -sh /srv/samples` | |

Stop and ask the owner if any of these is true:

- The samples are in S3 or fetched by a plugin. 2.0 has no S3 plugin and reads files from a folder.
- It uses plugins. Most plugins still exist, but with one that changes files, such as `GzipPlugin`, every search scans every file, and a plugin of your own has to be tried first.
- The old mquery doesn't run in Docker, or runs on several machines. The test still works on one machine that has the samples and Docker, but the paths need care.
- There is less free disk than step 2 asks for.

## 2. Check that there is room

| Needs | How much |
| --- | --- |
| Disk for the new index | About 1.5 times the size of the samples while it is being built and merged. The finished index is usually 0.6 to 0.8 times their size. |
| Disk for the build | About 10 GB for Docker images and build cache |
| Memory | 16 GB available (`free -g`) for 2.0 with its default limits. With 12 to 16 GB, use the lower limits below. With less than 12 GB, stop and ask the owner. |
| Software | Docker with the Compose plugin, Python 3.9 or newer, git and openssl. `yara` helps to check single files in step 6. |

The lower limits, for the new `.env` in step 3:

```sh
DAEMON_MEMORY=3g
POSTGRES_MEMORY=2g
PG_SHARED_BUFFERS=512MB
MQUERY_WORKERS=2
```

The sizes come from collections of malware and of Linux programs of up to 17 GB, measured in a cloud container (estimate). Nobody has tried 2.0 on a much larger collection or on an ARM machine yet. If yours is larger, index one folder first, compare, and then add the rest.

## 3. Start 2.0 in its own folder

Clone it into a new folder, away from the old one:

```sh
git clone https://github.com/r0ny123/mquery.git mquery-2
cd mquery-2
install -d -m 700 secrets
openssl rand -hex 24 > secrets/postgres_password
chmod 644 secrets/postgres_password
cp .env.example .env
```

Set these in the new `.env`, and leave `URSADB_DIR`, `POSTGRES_DIR` and `LIBRARY_DIR` as they are unless you want them on another disk. Those must be new, empty folders.

```sh
COMPOSE_PROJECT_NAME=mquery2
SAMPLES_DIR=/srv/samples
MQUERY_PORT=8080
```

!!! warning "Do not skip `COMPOSE_PROJECT_NAME`"
    Docker Compose names a project after its folder. Two folders called `mquery` are one project to it, and starting 2.0 would then replace the containers of the old mquery.

If the old containers see the samples at another path than `/mnt/samples`, mount them there too, so that both servers call a file by the same name. Put this in a new `compose.override.yaml`, here for `/data/malware`:

```yaml
x-samples: &samples
  volumes:
    - /srv/samples:/data/malware:ro
services:
  web: *samples
  daemon: *samples
  indexer: *samples
```

Check what Compose will do before you start it. The name must be `mquery2`, and no path of the old index or database may appear:

```sh
docker compose config | grep -E '^name:|source:|published:'
```

Then build and start it. The first build compiles YARA-X and takes 5 to 20 minutes:

```sh
docker compose up -d --wait
curl -s http://localhost:8080/api/server     # "version":"2.0.0"
docker compose ls                            # both projects, the old one still running
```

## 4. Index the samples

Use the path the containers see. If you added a mount in step 3, that is the path of the new mount, such as `/data/malware`. Note the time, as you will be asked how long this step took:

```sh
date; docker compose exec indexer mquery-indexer add default /mnt/samples
```

It prints `group=default added=N`. It also prints every file it left out, and then exits with status 1. That is not a failure of the rest. A file is left out if its name has a line break or bytes that are not UTF-8, or if uid 10001 may not read it. Symlinks are skipped without a message. If many files are left out because of their permissions, show the owner the list and ask before changing anything.

The indexer works in the background. Repeat this until the answer has a `tail` and its `files`, the number of files not in the index yet, is 0. Before the first part of the index is built there is no `tail` at all:

```sh
curl -s http://localhost:8080/api/corpus
docker compose logs --tail 5 indexer
```

Now check that 2.0 has every file the old mquery has. This reads the list of files from the old index and from the new database, and prints how many the old one has, the new one has, and only the old one has:

```sh
docker exec mquery-ursadb-1 sh -c 'cat /var/lib/ursadb/files.*' | LC_ALL=C sort -u > old-files.txt
docker compose exec -T postgres psql -U postgres -d mquery -Atc \
    "SELECT convert_from(path, 'UTF8') FROM catalogfile WHERE retired_ns IS NULL" | LC_ALL=C sort -u > new-files.txt
LC_ALL=C comm -23 old-files.txt new-files.txt > not-in-new.txt
wc -l old-files.txt new-files.txt not-in-new.txt
```

Do not go on until you can explain every line of `not-in-new.txt`. Files that are gone from the disk, and files that `add` left out, are fine. If most of the old files are in it, the two servers see the samples at different paths, or `SAMPLES_DIR` is wrong: fix that first, or the comparison means nothing.

## 5. Compare the two

Put the rules to try in a folder, one `.yar` file per search. Take rules the owner uses, and make sure there are some with a rare string, some with a common one, and some with `wide`, `nocase`, hex and regular expressions. Most of them must match something: two servers that both find nothing prove little. The old mquery refuses rules it can't narrow down, unless its owner allowed them. If `query_allow_slow` is on there, such a rule makes it read every sample, so ask the owner before you include one.

```sh
python3 tools/compare_old.py --old http://localhost --new http://localhost:8080 \
    --indexed old-files.txt --out results.json rules/*.yar
```

The script searches with each rule twice on each server, one search at a time. If authentication is on, put a token in `OLD_TOKEN` or `NEW_TOKEN`. It prints a line per rule file:

```text
ok rules/elf_ssl.yar: old 41 matches in [0.61, 0.55] s, new 41 in [0.05, 0.03] s; 0 missing from new, 0 only in new; files with errors: old 0, new 0
```

Compare the second times. The first search also has to read the samples from the disk, and the old mquery goes first. The new one is told not to reuse its earlier results, so its second time is a real search.

## 6. Read the result

| You see | What it means |
| --- | --- |
| `ok`, 0 only in new | Both finished without errors and found the same files. |
| `ok`, some only in new | 2.0 found more. Files that are not in `old-files.txt` were never indexed by the old mquery. `extra_in_old_index` in `results.json` lists those that were. 1.x misses some matches, so scan a few of them with `yara` or `yr` to see who is right. |
| `MISSING` | The old mquery found files that 2.0 did not. This is the result that matters most. `missing` in `results.json` lists them, and `missing_reasons` has the reason 2.0 gives for the first 20. |
| `NOT COMPARED` | One server refused the rule, and the line says why. YARA-X refuses a few things that YARA accepts, such as `entrypoint`. 1.x refuses rules that would scan every file. Try those on 2.0 alone, after turning on `query_allow_slow` on the Config page of 2.0. |
| `UNFINISHED` | A search did not end as `done`, or could not read some files, so the match lists may have gaps. `error` and `errored` in `results.json` say more. Do not count it as a pass. |

Treat every missing file as a bug in 2.0 until you have shown that it is not. The reason starts with a stage:

| Stage | What to check |
| --- | --- |
| `not_found` | The file is not in 2.0's catalog. Fine only if it is in the part of `not-in-new.txt` you explained in step 4. |
| `condition_false` | YARA-X scanned the file and says the rule does not match. Scan it with YARA itself (`yara RULE FILE`). If it matches, report it. If it does not, look at the file's modification time: unless the file changed during the comparison, report it too. |
| `gate`, `no_verdict` | The file is over a size limit (1 GiB by default) or the scan failed. The rest of the reason says which. Report it. |
| `index`, or anything else | Report it. With `index`, 2.0 skipped a file it should have scanned, which must never happen. |

Report these back: the version you tested (`git rev-parse HEAD` in `mquery-2`), the output of the script, `results.json`, the output of step 1 without anything private, how long step 4 took, and the sizes of both indexes (`sudo du -sh /srv/old-index s2`). `results.json` has file paths in it, so let the owner read it before it leaves the machine. Never send samples.

## 7. End the test

To pause 2.0, run `docker compose stop` in `mquery-2`. To remove it, check that you are in the right folder, and then:

```sh
docker compose config | grep '^name:'     # must say mquery2
docker compose down
```

The index and database of the test are in that folder, and can be deleted with it. They belong to the users in the containers, so deleting them needs `sudo`. The old mquery was never touched and needs nothing.

## Switch over

Do this only when the owner is happy with the test. The old installation stays as it is, so that you can go back.

1. Decide whether to keep the old job list. With an empty database, 2.0 starts without the old searches and settings. To bring them along from a 1.6 database, see [Keep the old searches](#keep-the-old-searches).
2. If authentication was on, set it up again on 2.0 and give your admins the `admin` role first: `auth_default_roles` no longer defaults to it. See [Turn on authentication](enable-auth.md).
3. Change scripts that use the API. A query that sends `taints` is refused, `/api/queue` is gone, and a search can end as `incomplete`. New samples are added with [`mquery-indexer add`](add-samples.md), not with `ursacli` or `utils.index`. Tags of the old index are not carried over.
4. In the old folder, run `docker compose stop`. Not `down`, and never `down -v`.
5. In `mquery-2`, set `MQUERY_PORT` to the old port, run `docker compose up -d --wait` and try a search. 2.0 listens on `127.0.0.1` only. If others reached the old one directly, read [Deploy for production](deploy.md#network-and-tls) first.

To go back, run `docker compose stop` in `mquery-2` and `docker compose start` in the old folder. The old mquery then has everything it had, but not the searches and samples added to 2.0 since.

Keep the old folder, index and database until you have used 2.0 for a while.

### Keep the old searches

This copies the old database into 2.0. It replaces 2.0's own database, so the samples have to be added again afterwards. Only 1.6 has been tried. Run it in `mquery-2`; the first command only reads the old database:

```sh
docker exec mquery-postgres-1 pg_dump -U postgres -Fc mquery > old.dump
docker compose down
sudo mv postgres postgres.test && sudo mv s2 s2.test
docker compose up -d --wait postgres
docker compose exec -T postgres pg_restore -U postgres -d mquery --no-owner < old.dump
docker compose up -d --wait
docker compose exec indexer mquery-indexer add default /mnt/samples
```

Finished searches and their matches are kept. Unfinished ones end as incomplete, and files waiting in the old queue have to be added again.

## Related

- [Upgrade and roll back](upgrade.md)
- [Add and index samples](add-samples.md)
- [What changed](../concepts/what-changed.md)
- [Read and explain results](read-results.md)
