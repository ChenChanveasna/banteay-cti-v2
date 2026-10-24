# The backend: FastAPI, the feed scheduler, and the migration runner (ADR 0046).
# Build context is the repo root (see docker-compose.yml). Not a production hardening exercise:
# it runs as a non-root user and holds no secrets (configuration comes from the environment).
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Editable install on purpose: the code finds db/migrations, data/ and .env relative to the source tree
# (config.REPO_ROOT), which a copy into site-packages would break.
COPY pyproject.toml ./
COPY src ./src
RUN pip install -e .

COPY db ./db
COPY data ./data
COPY docker/api/entrypoint.sh /usr/local/bin/banteay-entrypoint
RUN chmod +x /usr/local/bin/banteay-entrypoint \
 && useradd --system --no-create-home banteay \
 && chown -R banteay /app
USER banteay

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4).status == 200 else 1)"
ENTRYPOINT ["banteay-entrypoint"]
