"""argparse front end for e2echat: the ``serve``, ``chat`` and ``id`` commands."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys

from client.client import ChatClient, default_identity_path
from crypto import identity
from server import relay


def _cmd_serve(args) -> int:
    try:
        asyncio.run(relay.serve(args.host, args.port))
    except KeyboardInterrupt:
        print("\nrelay stopped")
    return 0


def _cmd_chat(args) -> int:
    ident = identity.Identity.load_or_create(args.identity)
    name = args.name or os.environ.get("USER", "anon")
    client = ChatClient(ident, name=name, room=args.room,
                        host=args.host, port=args.port)
    try:
        asyncio.run(client.run())
    except KeyboardInterrupt:
        pass
    print("\ndisconnected")
    return 0


def _cmd_id(args) -> int:
    ident = identity.Identity.load_or_create(args.identity)
    print(f"identity file : {args.identity}")
    print(f"fingerprint   : {ident.fingerprint}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="chat.py",
        description="End-to-end encrypted chat: relay that never decrypts + client.")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("serve", help="run the relay server")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8765)
    s.set_defaults(func=_cmd_serve)

    c = sub.add_parser("chat", help="join a room as a client")
    c.add_argument("--name", default=None, help="display name (default: $USER)")
    c.add_argument("--room", default="lab", help="room to join (default: lab)")
    c.add_argument("--host", default="127.0.0.1")
    c.add_argument("--port", type=int, default=8765)
    c.add_argument("--identity", default=default_identity_path(),
                   help="path to the long-term identity key")
    c.set_defaults(func=_cmd_chat)

    i = sub.add_parser("id", help="print this machine's identity fingerprint")
    i.add_argument("--identity", default=default_identity_path())
    i.set_defaults(func=_cmd_id)

    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
