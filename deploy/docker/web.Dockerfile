FROM node:18 AS build

RUN npm install -g serve
COPY src/mqueryfront /app
WORKDIR /app
RUN yarn install --legacy-peer-deps && npm run build

# The YARA-X based query translator, built as a wheel. Its compiler is
# pinned by yx2ursa/rust-toolchain.toml. The builder image is v1.16.0.
FROM ghcr.io/pyo3/maturin@sha256:50bf2ff99eeff7b09332bad9baf4a5e925e2502304ae2f88f48ce8c06fd9957c AS yx2ursa
COPY yx2ursa /yx2ursa
RUN cd /yx2ursa/py && maturin build --release --locked --out /wheels

FROM python:3.10

RUN apt update; apt install -y cmake

# mquery and plugin requirements
COPY requirements.txt src/plugins/requirements-*.txt /tmp/
RUN ls /tmp/requirements*.txt | xargs -i,, pip --no-cache-dir install -r ,,
COPY --from=yx2ursa /wheels /tmp/wheels
RUN pip --no-cache-dir install /tmp/wheels/yx2ursa-*.whl

COPY requirements.txt setup.py MANIFEST.in /usr/src/app/
COPY src /usr/src/app/src/
COPY --from=build "/app/dist" "/usr/src/app/src/mqueryfront/dist"
RUN pip3 install /usr/src/app
CMD ["uvicorn", "mquery.app:app", "--host", "0.0.0.0", "--port", "5000"]
