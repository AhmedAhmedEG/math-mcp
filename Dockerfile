FROM ghcr.io/astral-sh/uv:python3.14-alpine

WORKDIR /app

COPY pyproject.toml ./
RUN uv sync --no-cache

COPY server.py ./

EXPOSE 3000
CMD ["uv", "run", "python", "server.py"]
