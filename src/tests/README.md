# Unit tests

Small tests that should execute quickly. It may be useful to run them before
every commit.

To build and run, execute the following:

```bash
$ docker build -t mquery_tests -f ./src/tests/Dockerfile .
$ docker run mquery_tests
```

The tests that touch the database run on Postgres. The image starts a
throwaway one. To run them elsewhere, install Postgres (`initdb` and
`pg_ctl`) and run as a user other than root, or point
`MQUERY_TEST_DATABASE_URL` at a throwaway database (it gets wiped).
