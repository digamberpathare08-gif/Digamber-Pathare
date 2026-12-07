FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PROMPTSHIELD_HOST=0.0.0.0 \
    PROMPTSHIELD_DB_PATH=/app/data/promptshield.db

WORKDIR /app

# Create non-root user and writable data directory for SQLite persistence.
RUN useradd --create-home --shell /bin/bash promptshield && \
    mkdir -p /app/data && \
    chown -R promptshield:promptshield /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

COPY --chown=promptshield:promptshield main.py .
COPY --chown=promptshield:promptshield promptshield ./promptshield
COPY --chown=promptshield:promptshield static ./static

USER promptshield

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\", \"8000\")}/health')"

CMD ["sh", "-c", "uvicorn promptshield.app:app --host 0.0.0.0 --port ${PORT:-8000}"]
