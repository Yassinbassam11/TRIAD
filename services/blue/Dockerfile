# Blue service image (CNC 411). For now it runs only the raw log intake (H-05) on port 8090.
FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY blue ./blue

RUN useradd --system --uid 10001 blue
USER blue

EXPOSE 8090
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/healthz', timeout=2)"
CMD ["uvicorn", "--factory", "blue.ingest.app:app_from_env", "--host", "0.0.0.0", "--port", "8090"]
