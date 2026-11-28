"""fimwatch command line."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

from . import __version__
from .core import TamperError, build_baseline, compare, load_baseline, snapshot

EXIT_CHANGES, EXIT_TAMPER, EXIT_USAGE = 1, 3, 2


def _key(args: argparse.Namespace) -> bytes:
    if args.key_file:
        return Path(args.key_file).read_bytes().strip()
    if os.environ.get("FIMWATCH_KEY"):
        return os.environ["FIMWATCH_KEY"].encode()
    raise SystemExit("fimwatch: set FIMWATCH_KEY or pass --key-file (keep the key off the monitored host if you can)")


def _write(path: Path, doc: dict) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(doc, indent=1, sort_keys=True))
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def cmd_init(args: argparse.Namespace) -> int:
    doc = build_baseline([Path(p) for p in args.paths], _key(args), args.exclude)
    _write(Path(args.baseline), doc)
    print(f"Baseline of {len(doc['files'])} files written to {args.baseline} (HMAC-SHA256 signed)")
    return 0


def check_once(args: argparse.Namespace, key: bytes) -> int:
    try:
        base = load_baseline(Path(args.baseline), key)
    except TamperError as e:
        print(f"CRITICAL baseline tampering: {e}", file=sys.stderr)
        return EXIT_TAMPER
    current = snapshot([Path(r) for r in base["roots"]], base["exclude"])
    changes = compare(base["files"], current)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if not changes:
        print(f"[{stamp}] {len(current)} files checked, no changes since {base['created']}")
    else:
        print(f"[{stamp}] {len(changes)} change(s) since baseline of {base['created']}:")
    for c in changes:
        print(f"  {c.severity.upper():<9}{c.kind:<12}{c.path}\n  {'':21}{c.detail}")
    if args.json:
        Path(args.json).write_text(json.dumps({"checked": stamp, "baseline_created": base["created"], "changes": [c.as_dict() for c in changes]}, indent=2))
    if args.html:
        from .dashboard import write_dashboard

        write_dashboard(changes, len(current), base, args.baseline, args.html)
        print(f"HTML report written to {args.html}")
    if args.update and changes:
        _write(Path(args.baseline), build_baseline([Path(r) for r in base["roots"]], key, base["exclude"]))
        print(f"Baseline updated: {len(changes)} change(s) accepted")
    return EXIT_CHANGES if changes else 0


def cmd_check(args: argparse.Namespace) -> int:
    key = _key(args)
    if not args.watch:
        return check_once(args, key)
    worst = 0
    try:
        while True:
            worst = max(worst, check_once(args, key))
            time.sleep(args.watch)
    except KeyboardInterrupt:
        return worst


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="fimwatch", description="File integrity monitoring with a signed baseline.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-b", "--baseline", default="fimwatch-baseline.json")
    common.add_argument("--key-file", help="file holding the HMAC key (default: $FIMWATCH_KEY)")

    i = sub.add_parser("init", parents=[common], help="record the trusted state of files and directories")
    i.add_argument("paths", nargs="+")
    i.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching paths (repeatable)")
    i.set_defaults(func=cmd_init)

    c = sub.add_parser("check", parents=[common], help="compare current state to the baseline")
    c.add_argument("--json", metavar="FILE", help="write changes as JSON")
    c.add_argument("--html", metavar="FILE", help="write a self-contained HTML dashboard report")
    c.add_argument("--update", action="store_true", help="accept the changes into a new signed baseline")
    c.add_argument("--watch", type=int, metavar="SECONDS", help="keep checking every N seconds")
    c.set_defaults(func=cmd_check)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
