# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# One image for the web server, the scan daemon and the indexer; compose
# picks the command. Build stages:
#
#   frontend  the React UI (also the dev server in compose.dev.yaml)
#   yara_x    the YARA-X Python binding with our buffer-scan patch
#   yx2ursa   the rule-to-index-query translator
#   engine    the ursadb index: `ursadb` CLI and the Python binding, built
#             from the ursadb repository at URSADB_REF
#   deps      Python and the locked dependencies (the dev image stops here)
#   build     the mquery package on top
#   runtime   the slim image that runs, as an unprivileged user

# ursadb commit the index tools come from. Build against a local checkout with
#   --build-context ursadb=../ursadb
ARG URSADB_REF=5b4c5a788d36ed19812918ff5f179abf7b2708e4

FROM node:22-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS frontend
WORKDIR /app
COPY src/mqueryfront/package.json src/mqueryfront/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --ignore-scripts
COPY src/mqueryfront ./
RUN npm run build
CMD ["npm", "start"]

# manylinux image: the wheels and the ursadb binary run on any glibc distro.
# The three Rust stages build in parallel, so each keeps its own caches:
# cargo can't share one registry directory between concurrent builds.
FROM ghcr.io/pyo3/maturin:v1.16.0@sha256:50bf2ff99eeff7b09332bad9baf4a5e925e2502304ae2f88f48ce8c06fd9957c AS rust
# The toolchain all three Rust projects pin (rust-toolchain.toml), once.
# RUSTUP_TOOLCHAIN also skips the clippy and rustfmt those files ask for.
ENV CARGO_TARGET_DIR=/target RUSTUP_TOOLCHAIN=1.97.0
RUN rustup toolchain install 1.97.0 --profile minimal

FROM rust AS yara_x
COPY third_party/yara-x /yara-x
RUN --mount=type=cache,target=/root/.cargo/registry,id=registry-yara-x,sharing=locked \
    --mount=type=cache,target=/target,id=target-yara-x,sharing=locked \
    /yara-x/build-wheel.sh /wheels

FROM rust AS yx2ursa
COPY yx2ursa /yx2ursa
RUN --mount=type=cache,target=/root/.cargo/registry,id=registry-yx2ursa,sharing=locked \
    --mount=type=cache,target=/target,id=target-yx2ursa,sharing=locked \
    cd /yx2ursa/py && maturin build --release --locked --out /wheels

FROM scratch AS ursadb
ARG URSADB_REF
ADD --keep-git-dir=false https://github.com/r0ny123/ursadb.git#${URSADB_REF} /

FROM rust AS engine
COPY --from=ursadb /Cargo.toml /Cargo.lock /rust-toolchain.toml /ursadb/
COPY --from=ursadb /crates /ursadb/crates
WORKDIR /ursadb
RUN --mount=type=cache,target=/root/.cargo/registry,id=registry-ursadb,sharing=locked \
    --mount=type=cache,target=/target,id=target-ursadb,sharing=locked \
    cargo build --release --locked -p ursadb \
    && install -D -s /target/release/ursadb /out/ursadb \
    && maturin build --release --locked -i python3.12 -m crates/ursadb-py/Cargo.toml --out /wheels

FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS deps
COPY --from=ghcr.io/astral-sh/uv:0.11.32@sha256:df4cae8f3a96d175e2e5f992e597550000edbe78fdc2594d5cd8de1a217f504c /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv PATH=/opt/venv/bin:$PATH
WORKDIR /usr/src/app
COPY pyproject.toml uv.lock ./
COPY sdk/pyproject.toml sdk/
COPY --from=yara_x /wheels/ third_party/yara-x/dist/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --all-extras --no-install-project
RUN --mount=type=bind,from=yx2ursa,source=/wheels,target=/wheels/yx2ursa \
    --mount=type=bind,from=engine,source=/wheels,target=/wheels/ursadb \
    --mount=type=cache,target=/root/.cache/uv \
    uv pip install --python /opt/venv /wheels/yx2ursa/*.whl /wheels/ursadb/*.whl
COPY --from=engine /out/ursadb /usr/local/bin/ursadb

FROM deps AS build
COPY LICENSE ./
COPY src src/
COPY --from=frontend /app/dist src/mqueryfront/dist/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --all-extras --no-editable --inexact

FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime
# git fetches the library's rule sources.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --gid 0 --no-create-home --shell /usr/sbin/nologin mquery \
    && install -d -o 10001 -g 0 /var/lib/mquery /mnt/samples
COPY --from=build /opt/venv /opt/venv
COPY --from=deps /usr/local/bin/ursadb /usr/local/bin/
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 HOME=/tmp
WORKDIR /var/lib/mquery
USER 10001
EXPOSE 5000
CMD ["uvicorn", "mquery.app:app", "--host", "0.0.0.0", "--port", "5000", "--proxy-headers"]
