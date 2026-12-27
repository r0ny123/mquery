#!/usr/bin/env bash
# Fetch a public corpus slice and rule set, index them, benchmark mquery and
# write the results. From the repository root:
#
#   tools/bench/run.sh [--out DIR] [--count N]
#
# It builds the image mquery:bench-<commit> if it is missing, starts a
# compose stack of its own (project mquerybench, on 127.0.0.1:8123, settings
# from DIR/bench.env only, data under DIR) and removes the stack at the end;
# the data stays under DIR. With --no-docker it uses a stack you already run:
# give --indexer, and --url, --samples, --sample-prefix and --store to match.
# Anything else goes to bench.py run (see --help).
set -euo pipefail

RULES_REPO=https://github.com/malpedia/signator-rules
RULES_COMMIT=eddaf26a30c6daff1b2350f52d0b5c11767f7552

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
out=$repo/bench-results/$(date +%Y%m%d-%H%M%S)
count=1000
docker=1
url=http://127.0.0.1:8123
indexer=
samples=
prefix=/mnt/samples
extra=()

while [ $# -gt 0 ]; do
  case $1 in
    --out) out=$2; shift 2 ;;
    --count) count=$2; shift 2 ;;
    --no-docker) docker=0; shift ;;
    --url) url=$2; shift 2 ;;
    --indexer) indexer=$2; shift 2 ;;
    --samples) samples=$2; shift 2 ;;
    --sample-prefix) prefix=$2; shift 2 ;;
    *) extra+=("$1"); shift ;;
  esac
done
if [ "$docker" = 0 ] && [ -z "$indexer" ]; then
  echo "--no-docker needs --indexer (the command that runs mquery-indexer)" >&2
  exit 2
fi

mkdir -p "$out"
out=$(cd "$out" && pwd)
samples=${samples:-$out/samples}

python3 -I "$here/fetch.py" "$samples" --count "$count"

if [ "$(git -C "$out/rules" rev-parse HEAD 2>/dev/null)" != "$RULES_COMMIT" ]; then
  # Fetch into a fresh directory of our own, then swap it in. Only a
  # checkout this script made is replaced: it is moved aside first and
  # checked there, so nothing put in its place meanwhile is deleted.
  if [ -e "$out/rules" ] && [ ! -f "$out/rules/.git/mquery-bench" ]; then
    echo "$out/rules is not the benchmark's: move it or pick another --out" >&2
    exit 2
  fi
  new=$(mktemp -d "$out/.rules-new.XXXXXX")
  trap 'rm -rf "$new"' EXIT  # a failed fetch leaves nothing behind
  git init -q "$new"
  touch "$new/.git/mquery-bench"
  git -C "$new" fetch -q --depth 1 "$RULES_REPO" "$RULES_COMMIT"
  git -C "$new" checkout -q FETCH_HEAD
  if [ -e "$out/rules" ]; then
    old=$out/.rules-old.$$
    mv "$out/rules" "$old"
    if [ ! -f "$old/.git/mquery-bench" ]; then
      mv "$old" "$out/rules"
      rm -rf "$new"
      echo "$out/rules is not the benchmark's: move it or pick another --out" >&2
      exit 2
    fi
    rm -rf "$old"
  fi
  mv "$new" "$out/rules"
  trap - EXIT
fi

if ! python3 -c 'import httpx, mquery_client' 2>/dev/null; then
  python3 -m venv "$out/venv"
  "$out/venv/bin/pip" install -q "$repo/sdk"
  py=$out/venv/bin/python
else
  py=python3
fi

stack="existing stack at $url"
if [ "$docker" = 1 ]; then
  tag=${MQUERY_TAG:-bench-$(git -C "$repo" rev-parse --short HEAD 2>/dev/null || echo local)}
  # Uncommitted changes get their own image.
  if [ -z "${MQUERY_TAG:-}" ] && [ -n "$(git -C "$repo" status --porcelain 2>/dev/null)" ]; then
    tag=$tag-dirty-$(git -C "$repo" diff HEAD 2>/dev/null | sha256sum | cut -c1-8)
  fi
  mkdir -p -m 700 "$out/secrets"
  [ -f "$out/secrets/postgres_password" ] || openssl rand -hex 24 > "$out/secrets/postgres_password"
  chmod 644 "$out/secrets/postgres_password"
  mkdir -p "$out/data/s2" "$out/data/postgres" "$out/data/library"
  # Compose reads these and the file's defaults only, not the repo's .env
  # or the caller's environment.
  cat > "$out/bench.env" <<ENV
SAMPLES_DIR=$samples
URSADB_DIR=$out/data/s2
POSTGRES_DIR=$out/data/postgres
LIBRARY_DIR=$out/data/library
POSTGRES_PASSWORD_FILE=$out/secrets/postgres_password
MQUERY_PORT=8123
MQUERY_BIND=127.0.0.1
MQUERY_TAG=$tag
CANARY_ENABLED=true
ENV
  # Run docker with only what it needs from the caller's environment.
  denv=(env -i PATH="$PATH" HOME="$HOME")
  for v in $(compgen -e | grep -E '^(DOCKER_(HOST|CONTEXT|CONFIG|TLS_.*|CERT_PATH)|XDG_RUNTIME_DIR|(HTTP|HTTPS|NO|http|https|no)_(PROXY|proxy))$'); do
    denv+=("$v=${!v}")
  done
  compose=("${denv[@]}" docker compose -p mquerybench --env-file "$out/bench.env" -f "$repo/compose.yaml")
  indexer="$(printf '%q ' "${compose[@]}") exec -T indexer mquery-indexer"
  trap 'rc=$?; [ $rc = 0 ] || "${compose[@]}" logs --tail 100; "${compose[@]}" down; exit $rc' EXIT
  # CI builds the image beforehand (it needs the YARA-X wheel as a context).
  "${denv[@]}" docker image inspect "mquery:$tag" >/dev/null 2>&1 || "${compose[@]}" build
  stack="compose image mquery:$tag $("${denv[@]}" docker image inspect -f '{{.Id}}' "mquery:$tag")"
  "${compose[@]}" up -d --wait
fi

"$py" "$here/bench.py" run --url "$url" --samples "$samples" --rules "$out/rules" \
  --out "$out" --count "$count" --indexer "$indexer" --sample-prefix "$prefix" \
  --stack "$stack" ${extra[@]+"${extra[@]}"}
