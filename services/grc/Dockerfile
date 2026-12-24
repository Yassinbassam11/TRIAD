# GRC service image (CNC 419): the GRC API (A-02), port 8000.
# Built by docker-compose.yml; the extra build contexts bring triad_common, the contract schemas and the
# HorusMart data (asset register, SLAs). Same layout as services/blue/Dockerfile.
FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --from=libs triad_common ./triad_common
COPY --from=contracts schemas ./contracts/schemas
COPY --from=data horusmart ./data/horusmart
COPY grc ./grc

# LLM usage log folder (G-14): writable for every service user; compose mounts the llm-usage volume here.
RUN mkdir -p /var/log/triad && chmod 1777 /var/log/triad
RUN useradd --system --uid 10003 grc
USER grc

EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"
CMD ["uvicorn", "--factory", "grc.api.app:app_from_env", "--host", "0.0.0.0", "--port", "8000"]
