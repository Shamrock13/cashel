# Dependabot proposes new digests weekly
FROM python:3.11-slim@sha256:d53230baf257e695b3d3096b8bfe47bb24ebde171eb74b9d3c5164cf017849cf

# The upgrade picks up Debian fixes released after the base image was built.
# libatomic1 is needed by the Node.js runtime bundled with Playwright.
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends curl libatomic1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

# Install dependencies first (layer caching)
COPY requirements.txt .
# PDF generation only needs Chromium's headless shell; --only-shell keeps
# the image smaller while preserving Playwright's bundled browser runtime.
RUN mkdir -p /ms-playwright \
    && pip install -r requirements.txt \
    && pip uninstall -y setuptools wheel \
    && python -m playwright install --with-deps --only-shell chromium

# Copy source
COPY . .

# Persistent data directories (uploads, reports, encryption key)
RUN mkdir -p /data/uploads /data/reports

# Create non-root user and set ownership
RUN useradd -m -u 1000 cashel \
    && chown -R cashel:cashel /app /data /ms-playwright \
    && chmod -R a+rX /ms-playwright
USER cashel

# Environment defaults (overridable via docker-compose or -e flags)
ENV PYTHONPATH=/app/src
ENV UPLOAD_FOLDER=/data/uploads
ENV REPORTS_FOLDER=/data/reports
ENV CASHEL_KEY_FILE=/data/cashel.key
ENV SETTINGS_FILE=/data/settings.json

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD curl -f "http://localhost:${PORT:-5000}/livez" || exit 1

CMD ["gunicorn", "--config", "gunicorn.conf.py", "cashel.web:app"]
