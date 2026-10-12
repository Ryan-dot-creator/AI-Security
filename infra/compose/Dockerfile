# Image for the gateway and the MCP servers. Not yet built (see docker-compose.yml status note).
FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
COPY lab ./lab
RUN pip install --no-cache-dir -e . && useradd --uid 10001 --no-create-home aisec && mkdir -p /var/lib/aisec \
    && chown aisec /var/lib/aisec
USER aisec
ENV PYTHONUNBUFFERED=1
