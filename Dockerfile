# FileGuardian container image.
# Monitors /watch inside the container; mount the directory you want to protect there:
#   docker run -p 127.0.0.1:5000:5000 -v /srv/important:/watch:ro fileguardian
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FILEGUARDIAN_HOST=0.0.0.0 \
    FILEGUARDIAN_PORT=5000 \
    FILEGUARDIAN_DATA_DIR=/var/lib/fileguardian \
    FILEGUARDIAN_LOG_DIR=/var/log/fileguardian \
    FILEGUARDIAN_WATCH_DIR=/watch

WORKDIR /app
COPY pyproject.toml README.md ./
COPY . .
RUN pip install --no-cache-dir ".[prod]" \
 && useradd --system --uid 10001 fileguardian \
 && mkdir -p /var/lib/fileguardian /var/log/fileguardian /watch \
 && chown -R fileguardian /var/lib/fileguardian /var/log/fileguardian /watch

USER fileguardian
EXPOSE 5000
VOLUME ["/var/lib/fileguardian"]
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:%s/healthz' % __import__('os').environ.get('FILEGUARDIAN_PORT','5000'))"
CMD ["python", "app.py"]
