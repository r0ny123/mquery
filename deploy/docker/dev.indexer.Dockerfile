FROM ghcr.io/pyo3/maturin:v1.16.0@sha256:50bf2ff99eeff7b09332bad9baf4a5e925e2502304ae2f88f48ce8c06fd9957c AS yara_x
COPY third_party/yara-x /yara-x
RUN /yara-x/build-wheel.sh /wheels

FROM ghcr.io/astral-sh/uv:0.11.32@sha256:df4cae8f3a96d175e2e5f992e597550000edbe78fdc2594d5cd8de1a217f504c AS uv

FROM python:3.12@sha256:b6c8b3cdda79aab46623f5a2c4a2262cc0f01d430dd5aab7f704c6f39d4bb1ba
COPY --from=uv /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_NO_CACHE=1 UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH=/opt/venv/bin:$PATH
WORKDIR /usr/src/app
COPY pyproject.toml uv.lock ./
COPY --from=yara_x /wheels/ third_party/yara-x/dist/
RUN uv sync --locked --no-dev --all-extras --no-install-project
RUN uv pip install --python /opt/venv watchdog

# The source is mounted at /usr/src/app at run time.
WORKDIR /usr/src/app/src
CMD uv pip install --python /opt/venv --no-deps -e /usr/src/app && watchmedo auto-restart --pattern=*.py --recursive -- mquery-indexer
