# Holdshort Cloud. Build from the repository root:  docker build -t holdshort-cloud .
FROM python:3.13-slim AS build
WORKDIR /src
COPY . .
RUN pip install --no-cache-dir build && \
    python -c "import sys; sys.path.insert(0, '.'); from holdshort.anchors import write_manifest; write_manifest()" && \
    python -m build --wheel --outdir /dist . && \
    python -m build --wheel --outdir /dist cloud

FROM python:3.13-slim
# /data must belong to the app's account, or the server can't create its database on a fresh volume.
RUN useradd --create-home --uid 10001 holdshort && mkdir /data && chown holdshort:holdshort /data && chmod 700 /data
COPY --from=build /dist /opt/holdshort/dist
RUN pip install --no-cache-dir "$(ls /opt/holdshort/dist/holdshort-*.whl)[cloud]" /opt/holdshort/dist/holdshort_cloud-*.whl
USER holdshort
ENV HOLDSHORT_CLOUD_DATA=/data HOLDSHORT_DIST=/opt/holdshort/dist PYTHONUNBUFFERED=1
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/server-key', timeout=3)"
CMD ["holdshort-cloud", "--host", "0.0.0.0", "--port", "8000"]
