


FROM python:3.11-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN groupadd -g 999 demo && \
    useradd -r -u 999 -g demo demo

COPY demo-target/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY --chown=demo:demo demo-target /app/demo-target

USER demo
EXPOSE 8080

CMD ["uvicorn", "demo-target.main:app", "--host", "0.0.0.0", "--port", "8080"]
