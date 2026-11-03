#!/usr/bin/env python3
"""Generate ordinary (benign) login traffic against both apps.

This gives a baseline of legitimate events in Kibana to compare against
whatever you send later with Scapy or Burp.

Usage:  python3 scripts/normal_traffic.py [count]
"""

import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TARGETS = {
    "vulnerable": "http://127.0.0.1:5001",
    "secure": "http://127.0.0.1:5002",
}

ATTEMPTS = [
    ("alice", "wonderland"),   # success
    ("bob", "builder"),        # success
    ("alice", "password123"),  # failure
    ("carol", "letmein"),      # unknown user
    ("bob", "bulider"),        # typo
]


def post(url: str, data: dict) -> int:
    body = urllib.parse.urlencode(data).encode()
    try:
        with urllib.request.urlopen(url, data=body, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def main() -> None:
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 10
    for i in range(count):
        user, pw = random.choice(ATTEMPTS)
        for name, base in TARGETS.items():
            status = post(f"{base}/login", {"username": user, "password": pw})
            print(f"[{name:10}] login {user!r:8} -> {status}")
            if status == 200:
                post(f"{base}/logout", {"username": user})
        time.sleep(0.2)


if __name__ == "__main__":
    main()
