FROM python:3.12-slim@sha256:9f7b8e11c3a50000000000000000000000000000000000000000000000001234
WORKDIR /app
COPY requirements.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
CMD ["python", "-m", "mcp_server"]
