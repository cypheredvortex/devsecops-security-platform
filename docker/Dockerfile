# BASE_IMAGE must provide python3 with the venv module.
#   default:            python:3.12-alpine (official)
#   without Docker Hub: devsecops-base:noble  (see docker/base/build-base.sh)
ARG BASE_IMAGE=python:3.12-alpine

FROM ${BASE_IMAGE} AS build
WORKDIR /build
COPY app/requirements.txt .
# Optional pre-downloaded wheels (docker/wheels). Hashes are enforced in both modes.
COPY docker/wheels/ /wheels/
RUN python3 -m venv /opt/venv \
 && if ls /wheels/*.whl >/dev/null 2>&1; then SRC="--no-index --find-links=/wheels"; else SRC=""; fi \
 && /opt/venv/bin/pip install --no-cache-dir --require-hashes $SRC -r requirements.txt \
 && /opt/venv/bin/pip uninstall -y pip

FROM ${BASE_IMAGE}
LABEL org.opencontainers.image.title="devsecops-app"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH=/opt/venv/bin:$PATH
RUN set -eu; \
    if command -v apk >/dev/null 2>&1; then \
        apk upgrade --no-cache; \
    else \
        apt-get update; \
        apt-get upgrade -y; \
        rm -rf /var/lib/apt/lists/*; \
    fi; \
    if python3 -m pip --version >/dev/null 2>&1; then python3 -m pip uninstall -y pip; fi; \
    rm -f /usr/local/lib/python*/ensurepip/_bundled/pip-*.whl; \
    echo 'app:x:10001:10001::/nonexistent:/bin/false' >> /etc/passwd \
 && echo 'app:x:10001:' >> /etc/group \
 && mkdir /data && chown 10001:10001 /data
COPY --from=build /opt/venv /opt/venv
COPY --chmod=0444 app/src/app.py /srv/app.py
WORKDIR /srv
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s \
  CMD ["python3", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"]
CMD ["gunicorn", "--bind=0.0.0.0:8080", "--workers=2", "--worker-tmp-dir=/dev/shm", "--no-control-socket", "app:create_app()"]
