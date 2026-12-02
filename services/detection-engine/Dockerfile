# Build context = repository ROOT (see docker-compose.yml)
FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app
COPY services/detection-engine/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY shared ./shared
COPY services/detection-engine/ ./
# Use the CICIDS2017 model if isolation_forest.pkl was copied in, else build the synthetic bundle
RUN python train_model.py --if-missing --out /app/isolation_forest.pkl
CMD ["python", "main.py"]
