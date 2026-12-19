FROM python:3.12-slim
RUN apt-get update && apt-get upgrade -y

LABEL org.opencontainers.image.title="traefik-ui-dashboard" \
      org.opencontainers.image.description="Traefik traffic and security monitor dashboard" \
      org.opencontainers.image.source="https://github.com/thiagoloureiro/traefik-monitor-chart"

RUN groupadd --gid 1000 monitor \
    && useradd --uid 1000 --gid 1000 --home-dir /app --shell /usr/sbin/nologin monitor \
    && mkdir -p /app /data /tmp \
    && chown -R 1000:1000 /app /data /tmp

WORKDIR /app

COPY --chown=1000:1000 app/server.py app/index.html app/favicon.ico app/favicon.png app/apple-touch-icon.png /app/

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UI_PATH=/app/index.html \
    DB_PATH=/data/traffic.db \
    PORT=8080 \
    TRAEFIK_NAMESPACE=traefik \
    RETENTION_DAYS=14

USER 1000:1000

EXPOSE 8080

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"

CMD ["python3", "-u", "/app/server.py"]
