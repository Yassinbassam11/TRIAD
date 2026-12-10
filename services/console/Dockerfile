# TRIAD console (H-11). Built by docker-compose.yml: the extra build contexts "libs", "red" and "contracts" bring
# triad_common (audit log), the Red scope module (shown read-only) and the JSON Schemas.
FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --from=libs triad_common ./triad_common
COPY --from=red red/__init__.py red/scope.py ./red/
COPY --from=contracts schemas ./contracts/schemas
COPY console ./console

RUN useradd --system --uid 10002 console
USER console
ENV PYTHONPATH=/app

EXPOSE 8501
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=2)"
CMD ["streamlit", "run", "console/app.py", "--server.port", "8501", "--server.address", "0.0.0.0", \
     "--browser.gatherUsageStats", "false", "--client.toolbarMode", "minimal"]
