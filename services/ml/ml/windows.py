"""Cut normalized events into fixed time windows per entity (G-03).

Window size and step are both 60 s (no overlap), aligned to the clock, so the same events always give the same
windows. The entity is src_ip, else host_id. It only groups events and finds their label; it is never a feature.

web_proxy events use host_id (the attacked target): through Docker the proxy logs the gateway address (172.17.0.1)
for every client. Events with source "other" (the silence monitor: pipeline health, not host activity) are skipped.
"""

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

WINDOW = timedelta(seconds=60)


@dataclass(frozen=True)
class Window:
    entity: str
    start: datetime
    events: tuple[dict, ...]   # oldest first

    @property
    def end(self) -> datetime:
        """The first moment after the window."""
        return self.start + WINDOW


def entity_of(event: dict) -> str:
    """src_ip, else host_id; always host_id for web_proxy. A loopback address is not used: it would mix all hosts
    into one entity."""
    if event.get("source") != "web_proxy" and (text := event.get("src_ip")):
        address = ipaddress.ip_address(text)
        if not (address.is_loopback or address.is_unspecified):
            return str(address)
    return event["host_id"]


def window_start(moment: datetime) -> datetime:
    seconds = WINDOW.total_seconds()
    return datetime.fromtimestamp(moment.timestamp() // seconds * seconds, tz=timezone.utc)


def make_windows(events: Iterable[dict]) -> list[Window]:
    """Events seen twice (same event_id) count once. Minutes without events give no window."""
    unique = {event["event_id"]: event for event in events if event.get("source") != "other"}
    grouped: dict[tuple[datetime, str], list[tuple[datetime, str, dict]]] = {}
    for event_id, event in unique.items():
        moment = datetime.fromisoformat(event["timestamp_utc"].replace("Z", "+00:00"))
        grouped.setdefault((window_start(moment), entity_of(event)), []).append((moment, event_id, event))
    return [
        Window(entity=entity, start=start, events=tuple(item[2] for item in sorted(items, key=lambda i: i[:2])))
        for (start, entity), items in sorted(grouped.items())
    ]
