"""Command-line interface for dns-flightcheck."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from dns_flightcheck import __version__
from dns_flightcheck.cutover import DEFAULT_MAX_TTL_READY, run_cutover_plan, run_live_compare
from dns_flightcheck.dns_client import DNSClient
from dns_flightcheck.email_auth import audit_domain
from dns_flightcheck.report import (
    format_audit_markdown,
    format_audit_report,
    format_cutover_markdown,
    format_cutover_report,
    format_snapshot_diff,
    format_spf_report,
)
from dns_flightcheck.spf import analyze_spf
from dns_flightcheck.store import InventoryStore


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dns-flightcheck",
        description="Multi-Client DNS, Email Auth & Cutover Time-Machine for MSPs.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--db",
        default=None,
        help="Path to SQLite state database (default: ~/.dns-flightcheck/state.db or $DNS_FLIGHTCHECK_DB)",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # client
    client_parser = sub.add_parser("client", help="Manage MSP clients")
    client_sub = client_parser.add_subparsers(dest="client_cmd", required=True)

    client_add = client_sub.add_parser("add", help="Add a new client")
    client_add.add_argument("name", help="Client name (e.g. acme-corp)")
    client_add.add_argument("--notes", default="", help="Optional client notes")

    client_sub.add_parser("list", help="List all clients")

    # domain
    domain_parser = sub.add_parser("domain", help="Manage client domains")
    domain_sub = domain_parser.add_subparsers(dest="domain_cmd", required=True)

    domain_add = domain_sub.add_parser("add", help="Add a domain to a client")
    domain_add.add_argument("client", help="Client name")
    domain_add.add_argument("domain", help="Domain name (e.g. example.com)")
    domain_add.add_argument(
        "--create-client",
        action="store_true",
        help="Automatically create the client if it does not exist",
    )

    # inventory
    inv_parser = sub.add_parser("inventory", help="Inspect multi-client inventory")
    inv_sub = inv_parser.add_subparsers(dest="inventory_cmd", required=True)
    inv_list = inv_sub.add_parser("list", help="List clients, domains, and latest audit status")
    inv_list.add_argument("--client", default=None, help="Filter by client name")
    inv_list.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    # spf
    spf_parser = sub.add_parser("spf", help="Run recursive RFC 7208 SPF analyzer")
    spf_parser.add_argument("domain", help="Domain to analyze")
    spf_parser.add_argument("--nameserver", default=None, help="Override DNS resolver IP/host")
    spf_parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    # audit
    audit_parser = sub.add_parser("audit", help="Audit DNS, email auth (MX/SPF/DMARC/DKIM/MTA-STS), and TLS")
    audit_parser.add_argument("target", help="Domain name or registered client name")
    audit_parser.add_argument("--selectors", default=None, help="Comma-separated extra DKIM selectors")
    audit_parser.add_argument("--no-tls", action="store_true", help="Skip TLS certificate checks")
    audit_parser.add_argument("--save", action="store_true", help="Save snapshot to SQLite Time-Machine")
    audit_parser.add_argument("--client", default=None, help="Client name when saving an unregistered domain")
    audit_parser.add_argument("--md", default=None, help="Write Markdown report to file path")
    audit_parser.add_argument("--nameserver", default=None, help="Override DNS resolver IP/host")
    audit_parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    # history
    hist_parser = sub.add_parser("history", help="View historical snapshots and Time-Machine diffs")
    hist_parser.add_argument("domain", help="Domain name")
    hist_parser.add_argument("--limit", type=int, default=10, help="Max snapshots to list")
    hist_parser.add_argument("--diff", action="store_true", help="Show diff between latest two snapshots")
    hist_parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    # cutover
    cut_parser = sub.add_parser("cutover", help="Pre-cutover readiness & DNS diff check")
    cut_parser.add_argument("domain", help="Domain name")
    cut_group = cut_parser.add_mutually_exclusive_group(required=True)
    cut_group.add_argument("--plan", help="Path to target cutover plan JSON")
    cut_group.add_argument("--live-compare", metavar="TARGET_NS", help="Target nameserver IP/host to compare against")
    cut_parser.add_argument("--nameserver", default=None, help="Override live DNS resolver IP/host")
    cut_parser.add_argument(
        "--max-ttl",
        type=int,
        default=None,
        help=f"Max live TTL (seconds) considered cutover-ready (default: {DEFAULT_MAX_TTL_READY})",
    )
    cut_parser.add_argument("--md", default=None, help="Write Markdown cutover report to file path")
    cut_parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "client":
            with InventoryStore(args.db) as store:
                if args.client_cmd == "add":
                    cid = store.add_client(args.name, notes=args.notes)
                    print(f"Added client '{args.name}' (id={cid})")
                    return 0
                if args.client_cmd == "list":
                    clients = store.list_clients()
                    if not clients:
                        print("No clients registered.")
                        return 0
                    for c in clients:
                        notes = f" - {c['notes']}" if c["notes"] else ""
                        print(f"{c['name']} ({c['domain_count']} domain(s)){notes}")
                    return 0

        if args.command == "domain":
            with InventoryStore(args.db) as store:
                if args.domain_cmd == "add":
                    did = store.add_domain(args.client, args.domain, auto_create_client=args.create_client)
                    print(f"Added domain '{args.domain}' to client '{args.client}' (id={did})")
                    return 0

        if args.command == "inventory":
            with InventoryStore(args.db) as store:
                if args.inventory_cmd == "list":
                    rows = store.list_inventory(client_name=args.client)
                    if args.as_json:
                        print(json.dumps(rows, indent=2))
                        return 0
                    if not rows:
                        print("Inventory is empty.")
                        return 0
                    for row in rows:
                        dom = row["domain"] or "(no domains)"
                        snap_info = (
                            f"snaps={row['snapshot_count']} last_score={row['last_score']} status={row['last_status']}"
                            if row["domain"] and row["snapshot_count"]
                            else ("no snapshots" if row["domain"] else "")
                        )
                        print(f"{row['client']:<20} {dom:<30} {snap_info}".rstrip())
                    return 0

        if args.command == "spf":
            client = DNSClient(nameserver=args.nameserver)
            res = analyze_spf(args.domain, client)
            if args.as_json:
                print(json.dumps(res.to_dict(), indent=2))
            else:
                print(format_spf_report(res))
            return 0 if res.status in {"pass", "warn"} else 1

        if args.command == "audit":
            with InventoryStore(args.db) as store:
                client_domains = store.get_client_domains(args.target)
                targets = client_domains if client_domains else [args.target]
                extra_selectors = [s.strip() for s in args.selectors.split(",") if s.strip()] if args.selectors else None
                dns_client = DNSClient(nameserver=args.nameserver)

                audits = []
                md_sections = []
                for dom in targets:
                    audit = audit_domain(
                        dom,
                        dns_client,
                        selectors=extra_selectors,
                        check_tls=not args.no_tls,
                    )
                    audits.append(audit)
                    if args.save:
                        snap_client = args.target if client_domains else args.client
                        store.save_snapshot(dom, audit, client_name=snap_client)
                    if args.md:
                        md_sections.append(format_audit_markdown(audit))

                if args.md:
                    Path(args.md).write_text("\n---\n\n".join(md_sections), encoding="utf-8")
                    print(f"Wrote Markdown report to {args.md}")

                if args.as_json:
                    payload = audits[0].to_dict() if len(audits) == 1 else [a.to_dict() for a in audits]
                    print(json.dumps(payload, indent=2))
                else:
                    for idx, audit in enumerate(audits):
                        if idx > 0:
                            print("\n" + "=" * 60 + "\n")
                        print(format_audit_report(audit))

                return 0 if all(a.status != "fail" for a in audits) else 1

        if args.command == "history":
            with InventoryStore(args.db) as store:
                if args.diff:
                    diff = store.diff_snapshots(args.domain)
                    if args.as_json:
                        print(json.dumps(diff, indent=2))
                    else:
                        print(format_snapshot_diff(diff))
                    return 0

                snaps = store.get_snapshots(args.domain, limit=args.limit)
                if args.as_json:
                    print(json.dumps(snaps, indent=2))
                    return 0
                if not snaps:
                    print(f"No snapshots found for '{args.domain}'.")
                    return 0
                for s in snaps:
                    print(f"#{s['id']} | {s['captured_at']} | client={s['client']} | score={s['score']} ({s['status']})")
                return 0

        if args.command == "cutover":
            live_client = DNSClient(nameserver=args.nameserver)
            if args.plan:
                report = run_cutover_plan(
                    args.domain,
                    args.plan,
                    live_client,
                    max_ttl_override=args.max_ttl,
                )
            else:
                target_client = DNSClient(nameserver=args.live_compare)
                report = run_live_compare(
                    args.domain,
                    live_client,
                    target_client,
                    max_ttl_ready=args.max_ttl if args.max_ttl is not None else DEFAULT_MAX_TTL_READY,
                )

            if args.md:
                Path(args.md).write_text(format_cutover_markdown(report), encoding="utf-8")
                print(f"Wrote Markdown cutover report to {args.md}")

            if args.as_json:
                print(json.dumps(report.to_dict(), indent=2))
            else:
                print(format_cutover_report(report))

            return 0 if (report.ttl_ready and not report.critical_warnings) else 1

    except (ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
