"""genbounty scan | plugins | serve"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from genbounty.orchestrator import scan
from genbounty.plugins.registry import metadata
from genbounty.report.render import to_json, to_markdown, to_pdf
from genbounty.scope.immunefi import load_scope


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="genbounty", description="Propose bug bounty evidence. GenLayer decides it.")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Run detectors and write JSON, Markdown, and PDF")
    scan_cmd.add_argument("--target", required=True, help="HTTPS URL, Solidity file, directory, or 0x address")
    scan_cmd.add_argument("--out", default="reports", help="Output directory")
    scan_cmd.add_argument("--plugins", default="", help="Comma-separated plugin ids. Default: all that apply")
    scan_cmd.add_argument("--scope", default="", help="Immunefi-style scope JSON")
    scan_cmd.add_argument("--detectors", default="high", help="Slither mode: all, high, or a comma-separated list")
    scan_cmd.add_argument("--slither-arg", action="append", default=[], help="Extra Slither argument. Repeatable.")
    scan_cmd.add_argument("--timeout", type=int, default=180)
    scan_cmd.add_argument("--chain", default="ethereum")
    scan_cmd.add_argument("--quiet", action="store_true")

    sub.add_parser("plugins", help="List detectors and whether their tools are installed")
    serve_cmd = sub.add_parser("serve", help="Local scan API for the desk")
    serve_cmd.add_argument("--host", default="127.0.0.1")
    serve_cmd.add_argument("--port", type=int, default=8787)

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    if args.command == "plugins":
        print(json.dumps(metadata(), indent=2))
        return 0
    if args.command == "serve":
        from genbounty.serve import serve

        serve(args.host, args.port)
        return 0
    return _scan(args)


def _scan(args) -> int:
    plugins = [item.strip() for item in args.plugins.split(",") if item.strip()] or None
    scope = load_scope(args.scope) if args.scope else None
    document = scan(
        args.target,
        plugins=plugins,
        scope=scope,
        detectors=args.detectors,
        extra_args=args.slither_arg,
        timeout=args.timeout,
        chain=args.chain,
    )
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(to_json(document), encoding="utf-8")
    (out / "report.md").write_text(to_markdown(document), encoding="utf-8")
    (out / "report.pdf").write_bytes(to_pdf(document))
    if not args.quiet:
        print(f"Wrote {out / 'report.json'}")
        print(f"Tools: " + ", ".join(f"{tool['id']}={tool['status']}" for tool in document["tools"]))
        print(f"Candidates: {len(document['findings'])}")
        if document["submission"].get("title"):
            print("Primary candidate:", document["submission"]["title"])
            print("Claimed severity:", document["submission"]["claimed_severity"])
        print(document["banner"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
