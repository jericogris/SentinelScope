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

RUN groupadd -g 999 sentinel && \
    useradd -r -u 999 -g sentinel sentinel

COPY --chown=sentinel:sentinel alembic.ini /app/alembic.ini
COPY --chown=sentinel:sentinel shared /app/shared
COPY --chown=sentinel:sentinel assessment-engine /app/assessment-engine
COPY --chown=sentinel:sentinel backend /app/backend
RUN mkdir -p /app/evidence && chown sentinel:sentinel /app/evidence

USER sentinel
EXPOSE 8000

CMD ["sh", "-c", "uvicorn backend.app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
