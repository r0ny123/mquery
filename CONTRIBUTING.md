# Contributing

Setup, tests and linting are in
[docs/contributing/develop.md](docs/contributing/develop.md).

1. Fork the repository and branch off `dev`, for example `fix/upload-timeout`.
2. Make the change, with a test in `src/tests/` where it makes sense.
3. Run the formatter, linters and tests listed in the develop guide.
4. Open a pull request against `dev`. Commit messages and the PR title
   follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/),
   for example `fix(daemon): retry a lost lease`.

CI runs the same checks on every pull request.
