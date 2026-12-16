"""Send test events through the H-05 collection path and show what reached Postgres.

    docker compose --profile blue up -d --build --wait
    python scripts/lab/send_test_events.py

1. Synthetic firewall syslog lines (UDP) to the aggregator: OPNsense filterlog and Suricata on 5514, FortiGate on 5515, Cisco ASA (simulated) on 5516.
2. Omar's DC01 exports (tests/fixtures/windows/*.jsonl, real lab events) straight to /ingest/raw, like the DC agent.
3. GET /ingest/stats: events per source in the last 10 minutes.

Synthetic data only. The syslog lines below are made up in each vendor's log format.
"""

import json
import socket
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOST = "127.0.0.1"
INGEST_URL = f"http://{HOST}:8090/ingest"
NOW = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())

SYSLOG = {
    5514: [  # OPNsense (RFC 5424): one firewall block and one Suricata alert
        f"<134>1 {NOW}.000Z opnsense.horusmart.lab filterlog 4321 - [meta sequenceId=\"1\"] "
        "96,,,b7e1,vtnet2,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,10.10.30.50,10.10.20.10,51234,445,0,S,1,,64240,,mss",
        f"<33>1 {NOW}.000Z opnsense.horusmart.lab suricata 999 - [meta sequenceId=\"2\"] [1:9000001:1] "
        "TRIAD TEST synthetic alert [Classification: Misc activity] [Priority: 3] {TCP} 10.10.30.50:40000 -> "
        "10.10.20.30:22",
    ],
    5515: [  # FortiGate (key=value)
        f"<189>date={NOW[:10]} time={NOW[11:]} devname=\"FGT-LAB\" logid=\"0000000013\" type=\"traffic\" "
        "subtype=\"forward\" level=\"notice\" srcip=10.10.30.50 srcport=40001 dstip=10.10.10.20 dstport=80 "
        "action=\"deny\" policyid=0 service=\"HTTP\"",
    ],
    5516: [  # Cisco ASA (simulated, H-04): one ACL deny and one login failure
        f"<164>{NOW}Z ASA-LAB : %ASA-4-106023: Deny tcp src outside:10.10.30.50/40000 dst inside:10.10.20.10/445 "
        "by access-group \"OUTSIDE_IN\" [0x0, 0x0]",
        f"<166>{NOW}Z ASA-LAB : %ASA-6-605004: Login denied from 10.10.30.50/40004 to outside:10.10.30.2/ssh "
        "for user \"admin\"",
    ],
}
FIXTURES = {"windows_security.dc01": "DC01_h03-verify_security.jsonl", "sysmon.dc01": "DC01_h03-verify_sysmon.jsonl"}


def read_token() -> str:
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith("INGEST_TOKEN="):
            return line.split("=", 1)[1].strip()
    raise SystemExit("INGEST_TOKEN is not set in .env")


def call(path: str, token: str, body: bytes | None = None, tag: str | None = None) -> dict:
    headers = {"X-Ingest-Token": token, "Content-Type": "application/json"}
    if tag:
        headers["X-Fluent-Tag"] = tag
    request = urllib.request.Request(f"{INGEST_URL}/{path}", data=body, headers=headers)  # noqa: S310
    with urllib.request.urlopen(request, timeout=10) as answer:  # noqa: S310 - fixed http://127.0.0.1 URL
        return json.loads(answer.read())


def main() -> None:
    token = read_token()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        for port, lines in SYSLOG.items():
            for line in lines:
                udp.sendto(line.encode(), (HOST, port))
            print(f"syslog  {len(lines)} line(s) -> udp/{port}")
    for tag, name in FIXTURES.items():
        records = [json.loads(line) for line in (ROOT / "tests/fixtures/windows" / name).read_text("utf-8").splitlines()]
        print(f"ingest  {call('raw', token, json.dumps(records).encode(), tag)}")
    time.sleep(3)  # the aggregator flushes every second
    print(json.dumps(call("stats?minutes=10", token), indent=2))


if __name__ == "__main__":
    main()
