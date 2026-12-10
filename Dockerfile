FROM python:3.12-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONPATH=/app
ENV DATA_DIR=/app/data

# Use UID/GID 1000 to match host user permissions cleanly
RUN groupadd -g 1000 sentinel && useradd -u 1000 -g sentinel -m sentinel && \
    mkdir -p /app/data && chown -R sentinel:sentinel /app

# Runtime dependencies only: tests and dev tooling run in CI / the local venv, not in the daemon image
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/
COPY sources/ ./sources/
COPY filters/ ./filters/
COPY extension/icons/ ./extension/icons/
COPY config.example.yaml ./config.yaml

RUN chown -R sentinel:sentinel /app

USER sentinel

# Liveness of the AdGuard ingestion loop (dashboard /healthz returns 503 when it stalls)
HEALTHCHECK --interval=60s --timeout=30s --start-period=180s --retries=3 \
  CMD ["python", "-m", "src.healthcheck"]

CMD ["python", "-m", "src.main"]
