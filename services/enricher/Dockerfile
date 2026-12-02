# Build context = repository ROOT (see docker-compose.yml)
FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app
COPY services/enricher/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY shared ./shared
COPY services/enricher/ ./
# assets.json is also bind-mounted by docker-compose so it can be edited without a rebuild
CMD ["python", "main.py"]
