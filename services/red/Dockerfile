# Red agent image (CNC 418, Y-13): the attack engines, the planner, the reporter and the export script.
# Built by docker-compose.yml (profile red); the extra build contexts "libs" and "contracts" bring triad_common and
# the schemas, the same layout as services/grc/Dockerfile. Red has no HTTP server yet, so the container runs one job:
# the Y-11 chain against crAPI, exported to GRC. Every request still goes through the hard-coded scope guard.
FROM python:3.12-slim

ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt .
# Playwright's bundled node needs libatomic1 before "playwright install" can run (python:3.12-slim lacks it).
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir -r requirements.txt \
    && playwright install --with-deps chromium \
    && chmod -R a+rX /ms-playwright
COPY --from=libs triad_common ./triad_common
COPY --from=contracts schemas ./contracts/schemas
COPY red ./red
COPY scripts ./scripts
COPY specs ./specs

# LLM usage log folder (G-14): writable for every service user; compose mounts the llm-usage volume here.
RUN mkdir -p /var/log/triad && chmod 1777 /var/log/triad
RUN useradd --system --uid 10002 red
USER red

# triad_common is installed next to red/; the script adds its own parent folders to the path as well.
ENV PYTHONPATH=/app
CMD ["python", "scripts/export_chain_to_grc.py"]
