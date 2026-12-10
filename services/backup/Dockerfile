# Build context = repository ROOT
FROM python:3.12-slim-bookworm
# pg_dump/pg_restore match the server major version (postgres:15); bookworm ships client 15
RUN apt-get update && apt-get install -y --no-install-recommends postgresql-client-15 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app
RUN pip install --no-cache-dir "redis>=5.0" "requests>=2.31"
COPY services/backup/*.py ./
COPY services/orchestrator/chroma_backup.py ./chroma_backup.py
RUN useradd -m -u 10001 protego && mkdir -p /backups && chown protego:protego /backups
USER protego
CMD ["python", "backup.py", "schedule"]
