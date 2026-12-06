FROM python:3.10

# mquery and plugin requirements
COPY requirements.txt src/plugins/requirements-*.txt /tmp/
RUN ls /tmp/requirements*.txt | xargs -i,, pip --no-cache-dir install -r ,,

COPY requirements.txt setup.py MANIFEST.in /app/
COPY src /app/src/
RUN pip install /app

ENTRYPOINT ["mquery-indexer"]
