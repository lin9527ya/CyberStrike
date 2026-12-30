"""Minimal CLI for the Python SDK: python -m cyberstrike <command> ..."""

from __future__ import annotations

import argparse
import json
import sys

from .client import Client, Credentials, CyberStrikeError, default_credentials_path


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m cyberstrike")
    sub = parser.add_subparsers(dest="cmd", required=True)
    login = sub.add_parser("login", help="exchange operator token via Connect-JSON Login")
    login.add_argument("--url", required=True, help="Teamserver Web URL, e.g. http://127.0.0.1:7446")
    login.add_argument("--token", required=True, help="operator bootstrap/account token")
    login.add_argument("--name", default="python-sdk")
    login.add_argument("--save", action="store_true", help="save credentials to the default path")
    events = sub.add_parser("events", help="stream SSE events")
    events.add_argument("--url", help="override saved base_url")
    events.add_argument("--since", type=int, default=0)
    events.add_argument("--limit", type=int, default=0, help="stop after N events (0=unlimited)")
    sessions = sub.add_parser("sessions", help="list sessions")
    sessions.add_argument("--url")
    sessions.add_argument("--closed", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "login":
            save_path = default_credentials_path() if args.save else None
            client = Client.login(args.url, args.token, args.name, save_path=save_path)
            if save_path is not None:
                print(f"logged in to {client.base_url}; credentials saved to {save_path}")
            else:
                print(json.dumps({"base_url": client.base_url, "access_token": client.access_token}, indent=2))
            return 0
        creds = Credentials.load()
        if getattr(args, "url", None):
            creds.base_url = args.url
        client = Client(
            creds.base_url, creds.access_token, operator=creds.operator,
            cert_file=creds.cert_file or None, key_file=creds.key_file or None, ca_file=creds.ca_file or None,
        )
        if args.cmd == "sessions":
            print(json.dumps(client.list_sessions(args.closed), indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "events":
            count = 0
            for event in client.watch_events(args.since):
                print(json.dumps(event, ensure_ascii=False))
                count += 1
                if args.limit and count >= args.limit:
                    break
            return 0
    except (CyberStrikeError, ValueError, TimeoutError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
