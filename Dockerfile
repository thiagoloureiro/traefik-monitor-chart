# syntax=docker/dockerfile:1

# DHI runtime images have no shell or package manager, so create writable
# directories in the dev stage and copy them into the final image.
FROM dhi.io/python:3.12-dev AS build

RUN mkdir -p /runtime/app /runtime/data \
    && chown -R 65532:65532 /runtime/app /runtime/data

FROM dhi.io/python:3.12

LABEL org.opencontainers.image.title="traefik-ui-dashboard" \
      org.opencontainers.image.description="Traefik traffic and security monitor dashboard" \
      org.opencontainers.image.source="https://github.com/thiagoloureiro/traefik-monitor-chart"

WORKDIR /app

COPY --from=build --chown=65532:65532 /runtime/app/ /app/
COPY --from=build --chown=65532:65532 /runtime/data/ /data/
COPY --chown=65532:65532 app/server.py app/index.html app/favicon.ico app/favicon.png app/apple-touch-icon.png /app/

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UI_PATH=/app/index.html \
    DB_PATH=/data/traffic.db \
    PORT=8080 \
    TRAEFIK_NAMESPACE=traefik \
    RETENTION_DAYS=14

USER 65532:65532

EXPOSE 8080

VOLUME ["/data"]

# Exec form is required: the DHI runtime image has no shell.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"]

CMD ["python3", "-u", "/app/server.py"]
