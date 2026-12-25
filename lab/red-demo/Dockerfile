# A shell for running Red's demo commands from inside Docker (docker-compose.demo.yml).
# The repo is mounted at /repo, so this image holds only the Python packages: Red's, triad_common's and pytest.
FROM python:3.12-slim

COPY --from=red requirements.txt /tmp/red.txt
COPY --from=libs triad_common/requirements.txt /tmp/common.txt
RUN pip install --no-cache-dir -r /tmp/red.txt -r /tmp/common.txt pytest==8.4.2

ENV PYTHONPATH=/repo/libs:/repo/services/red PYTHONDONTWRITEBYTECODE=1
WORKDIR /repo
RUN useradd --system --uid 10002 red
USER red

# forward.py opens the lab's 127.0.0.1 ports inside this container, then runs the command.
ENTRYPOINT ["python", "/repo/lab/red-demo/forward.py"]
CMD ["bash"]
