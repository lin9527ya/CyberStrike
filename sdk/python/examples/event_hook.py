#!/usr/bin/env python3
"""Example event hook: on session.online, optionally run a low-noise task.

Usage:
  CS_WEB_URL=http://127.0.0.1:7446 CS_OPERATOR_TOKEN=devtoken \
    python sdk/python/examples/event_hook.py --auto-whoami

The hook uses only the Python standard library and the manual Teamserver; no
AI runtime is involved.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cyberstrike import Client, CyberStrikeError  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default=os.environ.get("CS_WEB_URL", "http://127.0.0.1:7446"))
    parser.add_argument("--token", default=os.environ.get("CS_OPERATOR_TOKEN", ""))
    parser.add_argument("--auto-whoami", action="store_true", help="run linux.whoami on new sessions")
    parser.add_argument("--since", type=int, default=0, help="event seq cursor to start from")
    args = parser.parse_args()
    if not args.token:
        print("set --token or CS_OPERATOR_TOKEN", file=sys.stderr)
        return 2
    client = Client.login(args.url, args.token, "event-hook-example")
    print(f"watching {args.url} from seq {args.since} (Ctrl+C to stop)")
    try:
        for event in client.watch_events(args.since):
            topic = event.get("topic", "")
            print(f"[{event.get('seq')}] {topic} {event.get('aggregate_type')}/{event.get('aggregate_id')}")
            if args.auto_whoami and topic == "session.online":
                session_id = event.get("aggregate_id")
                if session_id:
                    try:
                        task = client.run_task(session_id, "linux.whoami", {}, timeout=30, raise_on_error=True)
                        print(f"  -> whoami task {task.get('task_id')} {task.get('state')}")
                    except (CyberStrikeError, TimeoutError) as exc:
                        print(f"  -> whoami failed: {exc}")
    except KeyboardInterrupt:
        return 0
    except CyberStrikeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
