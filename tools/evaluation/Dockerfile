# Evaluation harness - run on demand:
#   docker compose --profile tools run --rm evaluation python harness.py --mode full
# Talks to the local Docker Engine through the mounted /var/run/docker.sock
# (docker SDK) to switch full/baseline mode and to inject agent failures.
FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
CMD ["python", "harness.py", "--help"]
