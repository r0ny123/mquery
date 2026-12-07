FROM ghcr.io/pyo3/maturin:v1.16.0@sha256:50bf2ff99eeff7b09332bad9baf4a5e925e2502304ae2f88f48ce8c06fd9957c AS yara_x
COPY third_party/yara-x /yara-x
RUN /yara-x/build-wheel.sh /wheels

# The YARA-X based query translator, built as a wheel. Its compiler is
# pinned by yx2ursa/rust-toolchain.toml.
FROM ghcr.io/pyo3/maturin:v1.16.0@sha256:50bf2ff99eeff7b09332bad9baf4a5e925e2502304ae2f88f48ce8c06fd9957c AS yx2ursa
COPY yx2ursa /yx2ursa
RUN cd /yx2ursa/py && maturin build --release --locked --out /wheels

FROM ghcr.io/astral-sh/uv:0.11.32@sha256:df4cae8f3a96d175e2e5f992e597550000edbe78fdc2594d5cd8de1a217f504c AS uv

FROM python:3.12@sha256:b6c8b3cdda79aab46623f5a2c4a2262cc0f01d430dd5aab7f704c6f39d4bb1ba
# The tests start a throwaway Postgres of their own (see conftest.py).
RUN apt-get update && apt-get install -y --no-install-recommends postgresql
COPY --from=uv /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_NO_CACHE=1 UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH=/opt/venv/bin:$PATH
COPY pyproject.toml uv.lock /tmp/project/
COPY --from=yara_x /wheels/ /tmp/project/third_party/yara-x/dist/
RUN cd /tmp/project && uv sync --locked --no-install-project --no-default-groups --group test
COPY --from=yx2ursa /wheels /tmp/wheels
RUN uv pip install --python /opt/venv /tmp/wheels/yx2ursa-*.whl
# The translator tests must run here, not skip: the wheel is built in.
ENV MQUERY_REQUIRE_YX2URSA=1
COPY src/ /app/
WORKDIR /app
# Postgres refuses to run as root.
RUN useradd --create-home tester && chown -R tester /app
USER tester
CMD ["python", "-m", "pytest", "--log-cli-level=INFO", "tests/"]
