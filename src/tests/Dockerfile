# The YARA-X based query translator, built as a wheel. Its compiler is
# pinned by yx2ursa/rust-toolchain.toml. The builder image is v1.16.0.
FROM ghcr.io/pyo3/maturin@sha256:50bf2ff99eeff7b09332bad9baf4a5e925e2502304ae2f88f48ce8c06fd9957c AS yx2ursa
COPY yx2ursa /yx2ursa
RUN cd /yx2ursa/py && maturin build --release --locked --out /wheels

FROM python:3.10
# The tests start a throwaway Postgres of their own (see conftest.py).
RUN apt update; apt install -y cmake postgresql
RUN pip install pytest pytest-timeout
COPY requirements.txt /app/requirements.txt
RUN pip3 install -r /app/requirements.txt
COPY --from=yx2ursa /wheels /tmp/wheels
RUN pip --no-cache-dir install /tmp/wheels/yx2ursa-*.whl
# The translator tests must run here, not skip: the wheel is built in.
ENV MQUERY_REQUIRE_YX2URSA=1
COPY src/ /app/
WORKDIR /app
# Postgres refuses to run as root.
RUN useradd --create-home tester && chown -R tester /app
USER tester
CMD ["python", "-m", "pytest", "--log-cli-level=INFO", "tests/"]
