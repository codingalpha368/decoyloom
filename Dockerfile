FROM python:3.12.14-slim@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_NO_CACHE=1
RUN pip install --no-cache-dir uv==0.12.19
COPY LICENSE pyproject.toml uv.lock ./
COPY src ./src
RUN chmod -R a+rX /app/src && uv sync --frozen --no-dev
USER 10001:10001
ENTRYPOINT ["/app/.venv/bin/decoyloom"]
