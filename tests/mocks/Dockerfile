# Mock peer services (G-02). Built by docker-compose.yml (profile "mocks").
# The build context is tests/mocks; contracts/ comes in as the extra context "contracts".
FROM python:3.12-slim

WORKDIR /app/tests/mocks
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Same layout as the repo, so contract_check.py finds /app/contracts
COPY --from=contracts . /app/contracts
COPY *.py ./

RUN useradd --no-create-home mock
USER mock

EXPOSE 8000
CMD ["uvicorn", "mock_grc:app", "--host", "0.0.0.0", "--port", "8000"]
