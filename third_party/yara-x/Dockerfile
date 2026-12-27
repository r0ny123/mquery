FROM ghcr.io/pyo3/maturin:v1.16.0@sha256:50bf2ff99eeff7b09332bad9baf4a5e925e2502304ae2f88f48ce8c06fd9957c AS build
COPY third_party/yara-x /yara-x
RUN /yara-x/build-wheel.sh /wheels

FROM scratch
COPY --from=build /wheels /wheels
