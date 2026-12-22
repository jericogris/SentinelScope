FROM python:3.11-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

# Install Playwright browser dependencies (Chromium for safe surface audits)
RUN playwright install --with-deps chromium || true

RUN groupadd -g 999 sentinel && \
    useradd -r -u 999 -g sentinel -G audio,video sentinel

COPY --chown=sentinel:sentinel shared /app/shared
COPY --chown=sentinel:sentinel assessment-engine /app/assessment-engine
COPY --chown=sentinel:sentinel backend /app/backend
RUN mkdir -p /app/evidence && chown sentinel:sentinel /app/evidence

USER sentinel
CMD ["celery", "-A", "backend.app.workers.celery_app", "worker", "--loglevel=info"]
