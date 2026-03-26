"""Generate benign/attack login events and optional Scapy packets."""
from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone

from faker import Faker
from scapy.all import IP, TCP, wrpcap  # type: ignore

fake = Faker()

HONEY_OBJECTS = ["PROD_DB_KEYS.json", "CEO_PRIVATE_DRAFT.pdf"]


def make_event(user_id: str, attack: bool = False) -> dict:
    now = datetime.now(timezone.utc)
    lat = fake.latitude()
    lon = fake.longitude()
    event = {
        "user_id": user_id,
        "source_ip": fake.ipv4_public(),
        "latitude": float(lat),
        "longitude": float(lon),
        "timestamp": (now - timedelta(seconds=random.randint(0, 600))).isoformat(),
        "keystrokes_per_sec": round(random.uniform(4.2, 5.4), 3),
        "mouse_speed_px_sec": round(random.uniform(900, 1300), 2),
        "error_rate": round(random.uniform(0.005, 0.03), 3),
        "accessed_resources": ["dashboard/home"],
        "device_fingerprint": f"fp-{random.randint(1000, 9999)}",
        "clock_skew_ms": round(random.uniform(2, 20), 2),
        "local_hour": random.randint(8, 20),
    }

    if attack:
        event["keystrokes_per_sec"] = round(random.uniform(0.8, 2.0), 3)
        event["mouse_speed_px_sec"] = round(random.uniform(3000, 7000), 2)
        event["error_rate"] = round(random.uniform(0.2, 0.6), 3)
        event["accessed_resources"] = [random.choice(HONEY_OBJECTS)]
        event["clock_skew_ms"] = round(random.uniform(80, 250), 2)
        event["local_hour"] = random.randint(0, 5)

    return event


def generate_packets(output_pcap: str, count: int = 20) -> None:
    packets = []
    for _ in range(count):
        pkt = (
            IP(src=fake.ipv4_public(), dst=fake.ipv4_public())
            / TCP(sport=random.randint(1024, 65535), dport=443, flags="S")
        )
        packets.append(pkt)
    wrpcap(output_pcap, packets)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--benign", type=int, default=20)
    parser.add_argument("--attack", type=int, default=5)
    parser.add_argument("--output", type=str, default="data/simulated_logs.jsonl")
    parser.add_argument("--pcap", type=str, default="data/session_hijack_simulation.pcap")
    args = parser.parse_args()

    rows = []
    for i in range(args.benign):
        rows.append(make_event(user_id=f"user-{i%5}", attack=False))
    for i in range(args.attack):
        rows.append(make_event(user_id=f"user-{i%3}", attack=True))

    random.shuffle(rows)

    with open(args.output, "w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")

    generate_packets(args.pcap, count=max(10, args.attack * 4))
    print(f"Wrote {len(rows)} events to {args.output}")
    print(f"Wrote Scapy packets to {args.pcap}")


if __name__ == "__main__":
    main()
