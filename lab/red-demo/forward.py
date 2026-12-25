"""Make the lab's 127.0.0.1 ports work inside a container, then run a command.

Red's target URLs (red/lab.py) and its GRC address are ports on 127.0.0.1, which docker-compose.yml
publishes on the laptop. Inside a container 127.0.0.1 is the container itself, so this forwards the
same ports to the same services. The scope guard is unchanged and still checks every request. A
forwarded connection can only go to the lab proxy (172.30.0.10) or, on port 8003, to grc-api, which
is what 127.0.0.1:8003 already means on the laptop.

Usage: python lab/red-demo/forward.py <command> [args...]
"""

import socket
import subprocess
import sys
import threading

PROXY = "172.30.0.10"  # the lab proxy, fixed in docker-compose.yml
# 127.0.0.1 port -> (host, port): the same mapping as the "ports" lines of docker-compose.yml.
FORWARDS = {
    8080: (PROXY, 8080),  # Juice Shop
    8081: (PROXY, 8081),  # crAPI
    8082: (PROXY, 8082),  # chatbot
    8088: (PROXY, 8088),  # OOB listener
    8003: ("grc-api", 8000),  # GRC, where Red sends its findings
}


def pipe(source: socket.socket, sink: socket.socket) -> None:
    try:
        while data := source.recv(65536):
            sink.sendall(data)
        sink.shutdown(socket.SHUT_WR)
    except OSError:
        pass  # one side closed the connection


def handle(client: socket.socket, target: tuple[str, int]) -> None:
    try:
        with client, socket.create_connection(target, timeout=10) as server:
            server.settimeout(None)
            back = threading.Thread(target=pipe, args=(server, client), daemon=True)
            back.start()
            pipe(client, server)
            back.join()
    except OSError as error:
        print(f"forward: cannot reach {target[0]}:{target[1]}: {error}", file=sys.stderr)


def serve(listener: socket.socket, target: tuple[str, int]) -> None:
    while True:
        client, _ = listener.accept()
        threading.Thread(target=handle, args=(client, target), daemon=True).start()


def main(command: list[str]) -> int:
    for port, target in FORWARDS.items():
        listener = socket.create_server(("127.0.0.1", port))
        threading.Thread(target=serve, args=(listener, target), daemon=True).start()
    return subprocess.call(command or ["bash"])  # noqa: S603 - the command the user typed


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
