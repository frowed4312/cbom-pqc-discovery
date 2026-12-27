FROM python:3.12-slim
WORKDIR /app
COPY . .
ENTRYPOINT ["python3", "-m", "cbom_discovery.cli"]
