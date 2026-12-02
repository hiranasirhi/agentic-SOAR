# Build context = repository ROOT (see docker-compose.yml).
# One image, six containers: the compose `command:` picks the agent module.
FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

COPY services/agents/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY shared ./shared
COPY services/agents/agents ./agents
COPY services/agents/tests ./tests

CMD ["python", "-m", "agents.triage_agent"]
