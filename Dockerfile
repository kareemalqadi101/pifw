# pifw demo image: the stdlib-only core (CLI) + the prebuilt static dashboard.
# NOT BUILT OR TESTED on the development laptop (no Docker there); see README "Docker".
# The dashboard is precomputed on the host (`python -m eval.dashboard`, which needs the ml extra and the
# mDeBERTa model); the image only serves the resulting HTML file, so it needs no torch, GPU or model weights.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

# core package only: no third-party dependencies
COPY pyproject.toml README.md ./
COPY pifw/ pifw/
RUN pip install --no-cache-dir . && useradd --create-home --uid 10001 pifw

COPY dashboard/ dashboard/
USER pifw
EXPOSE 8080

# default: serve the dashboard. CLI instead:
#   docker run --rm -v "$PWD/page.html:/in/page.html:ro" pifw-demo:1.0.0 pifw scan /in/page.html
CMD ["python", "-m", "http.server", "8080", "--bind", "0.0.0.0", "--directory", "/app/dashboard"]
