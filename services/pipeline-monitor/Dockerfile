# Build context = repository ROOT (see docker-compose.yml)
FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app
COPY services/pipeline-monitor/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY shared ./shared
COPY services/pipeline-monitor/monitor.py .
CMD ["python", "monitor.py"]
