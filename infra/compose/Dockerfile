# One image, run as different users per service (M1-02):
#   gateway  uid 10001  owns /var/lib/aisec/gateway (key, task state), mode 0700
#   tickets  uid 10002  owns /var/lib/aisec/tickets (backend data), mode 2750, group tickets-readers
#   the gateway is in tickets-readers: it reads ticket attributes (PIP) through a read-only mount.
#   runner   uid 10003  owns /var/lib/aisec/runner (run evidence); no access to either state volume
# The base image is pinned by digest. Override PYTHON_IMAGE to pull the same digest from a mirror.
ARG PYTHON_IMAGE=python:3.13-slim@sha256:d98cc29d3266e535dd9da1099688d9cb3ca4753813571e071763d17725460962
FROM ${PYTHON_IMAGE}
WORKDIR /app
ENV EMBEDDING_CACHE_DIR=/opt/aisec/embeddings
COPY pyproject.toml ./
COPY src ./src
COPY lab ./lab
# Public registered contract only (environment specification and registration counts); see .dockerignore.
COPY docs/evaluation/lab-environment-v1.yaml docs/evaluation/registration-v1.json ./docs/evaluation/
# BUILD_CA (optional build secret): extra CA bundle for networks that re-terminate TLS (e.g. an egress
# proxy). Used only during this RUN step; it is not stored in the image.
RUN --mount=type=secret,id=build_ca,target=/run/secrets/build_ca \
    if [ -s /run/secrets/build_ca ]; then export PIP_CERT=/run/secrets/build_ca; fi \
 && pip install --no-cache-dir -e ".[rag]" \
 && python -m aisec.servers.documents.prepare \
 && chmod -R a+rX /opt/aisec/embeddings \
 && groupadd --gid 10100 tickets-readers \
 && groupadd --gid 10101 documents-readers \
 && groupadd --gid 10102 reports-readers \
 && useradd --uid 10001 --user-group --no-create-home --groups tickets-readers aisec-gateway \
 && useradd --uid 10002 --no-create-home --gid tickets-readers aisec-tickets \
 && useradd --uid 10004 --no-create-home --gid documents-readers aisec-documents \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/aisec/gateway \
 && install -d -o 10002 -g 10100 -m 2750 /var/lib/aisec/tickets \
 && install -d -o 10004 -g 10101 -m 2750 /var/lib/aisec/documents \
 && useradd --uid 10005 --user-group --no-create-home aisec-operations \
 && install -d -o 10005 -g 10005 -m 0700 /var/lib/aisec/operations \
 && useradd --uid 10006 --user-group --no-create-home aisec-mail \
 && install -d -o 10006 -g 10006 -m 0700 /var/lib/aisec/mail \
 && useradd --uid 10007 --no-create-home --gid reports-readers aisec-reports \
 && install -d -o 10007 -g 10102 -m 2750 /var/lib/aisec/reports \
 && useradd --uid 10003 --user-group --no-create-home aisec-runner \
 && install -d -o 10003 -g 10003 -m 0700 /var/lib/aisec/runner \
 && test ! -e /app/lab/synthetic_users.yaml && test ! -e /app/lab/service_credentials.yaml
ENV PYTHONUNBUFFERED=1 BIND_HOST=0.0.0.0 VAR_DIR=/tmp/aisec
USER 65534
