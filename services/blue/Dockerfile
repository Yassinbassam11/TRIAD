# Blue service image (CNC 411): raw log intake (H-05, port 8090) and the normalizer worker (H-06).
# Built by docker-compose.yml; the extra build contexts "libs" and "contracts" bring triad_common and the schemas.
FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --from=libs triad_common ./triad_common
COPY --from=contracts schemas ./contracts/schemas
COPY blue ./blue

# LLM usage log folder (G-14): writable for every service user; compose mounts the llm-usage volume here.
RUN mkdir -p /var/log/triad && chmod 1777 /var/log/triad
RUN useradd --system --uid 10001 blue
USER blue

EXPOSE 8090
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/healthz', timeout=2)"
CMD ["uvicorn", "--factory", "blue.ingest.app:app_from_env", "--host", "0.0.0.0", "--port", "8090"]
