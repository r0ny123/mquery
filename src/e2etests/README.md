# End-to-end tests

A slow suite that runs searches against a real compose stack and checks the
matches. CI runs it on every pull request (the `e2e` job in
`.github/workflows/ci.yml`). To run it locally, use a separate clone named
`mquery` (the network name below comes from the folder name), not a real
install:

```sh
mkdir -p secrets && echo password > secrets/postgres_password
docker compose up -d --wait
docker build -t mquery_e2e -f src/e2etests/Dockerfile .
docker run --rm --net mquery_default -v "$(readlink -f ./samples):/mnt/samples" mquery_e2e
docker compose down
```

The tests connect to Postgres with the password `password`.
