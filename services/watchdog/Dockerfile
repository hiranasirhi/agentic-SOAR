# Build context = repository ROOT (see docker-compose.yml).
# Needs /var/run/docker.sock mounted to restart sibling containers.
FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app
COPY services/watchdog/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY shared ./shared
COPY services/watchdog/watchdog.py .
CMD ["python", "watchdog.py"]
