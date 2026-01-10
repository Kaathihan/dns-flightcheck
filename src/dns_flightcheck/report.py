"""Terminal and Markdown report formatters for dns-flightcheck."""

from __future__ import annotations

from typing import Any

from dns_flightcheck.cutover import CutoverReport
from dns_flightcheck.email_auth import DomainAudit
from dns_flightcheck.spf import SPFNode, SPFResult


def _render_spf_tree_lines(node: SPFNode, prefix: str = "", is_last: bool = True, is_root: bool = True) -> list[str]:
    lines: list[str] = []
    if is_root:
        connector = ""
        child_prefix = ""
    else:
        connector = "└── " if is_last else "├── "
        child_prefix = prefix + ("    " if is_last else "│   ")

    ttl_str = f" (TTL {node.ttl}s)" if node.ttl is not None else ""
    lookup_str = f" [{node.lookups_here} lookup(s)]" if node.lookups_here else ""
    err_str = f" [ERROR: {node.error}]" if node.error else ""
    lines.append(f"{prefix}{connector}{node.domain}{ttl_str}{lookup_str}{err_str}")
    if node.record:
        lines.append(f"{child_prefix}    {node.record}")

    for idx, child in enumerate(node.children):
        last_child = idx == len(node.children) - 1
        lines.extend(_render_spf_tree_lines(child, child_prefix, is_last=last_child, is_root=False))
    return lines


def format_spf_report(spf: SPFResult) -> str:
    """Format an SPFResult for terminal output."""
    lines = [
        f"SPF Flightcheck: {spf.domain}",
        f"  Status  : {spf.status.upper()}",
        f"  Lookups : {spf.lookup_count}/{spf.max_lookups} (RFC 7208 limit)",
        f"  All Mech: {spf.all_qualifier + 'all' if spf.all_qualifier else 'none'}",
    ]
    if spf.tree:
        lines.append("  Include Tree:")
        for tree_line in _render_spf_tree_lines(spf.tree):
            lines.append(f"    {tree_line}")

    if spf.issues:
        lines.append("  Findings:")
        for issue in spf.issues:
            lines.append(f"    [{issue.severity.upper()}] {issue.code}: {issue.message}")
    else:
        lines.append("  Findings: None (clean)")
    return "\n".join(lines)


def format_audit_report(audit: DomainAudit) -> str:
    """Format a DomainAudit for terminal output."""
    lines = [
        f"=== DNS & Email Auth Flightcheck: {audit.domain} ===",
        f"Audited At : {audit.audited_at}",
        f"Score      : {audit.score}/100 ({audit.status.upper()})",
        "",
        "DNS Records:",
        f"  A     : {', '.join(audit.a_records) or 'none'} (TTL {audit.ttls.get('A')})",
        f"  AAAA  : {', '.join(audit.aaaa_records) or 'none'} (TTL {audit.ttls.get('AAAA')})",
        f"  NS    : {', '.join(audit.ns_records) or 'none'}",
        f"  MX    : {', '.join(f'{m.priority} {m.host}' for m in audit.mx) or 'none'} (TTL {audit.ttls.get('MX')})",
        "",
        "Email Authentication:",
        f"  SPF     : {audit.spf.status.upper() if audit.spf else 'N/A'} "
        f"({audit.spf.lookup_count}/{audit.spf.max_lookups} lookups)" if audit.spf else "  SPF     : N/A",
        f"  DMARC   : p={audit.dmarc.policy or 'missing'} | pct={audit.dmarc.pct if audit.dmarc.pct is not None else '100'} "
        f"| rua={', '.join(audit.dmarc.rua) or 'none'}",
        f"  DKIM    : {len(audit.dkim.found)} selector(s) found "
        f"({', '.join(audit.dkim.found.keys()) or 'none'})",
        f"  MTA-STS : {audit.mta_sts.record or 'not configured'}",
    ]

    if audit.tls_certs:
        lines.append("")
        lines.append("TLS Certificates:")
        for cert in audit.tls_certs:
            if cert.error:
                lines.append(f"  {cert.host}:{cert.port} -> ERROR: {cert.error}")
            else:
                lines.append(
                    f"  {cert.host}:{cert.port} -> expires in {cert.days_remaining}d ({cert.not_after})"
                )

    if audit.spf and audit.spf.tree:
        lines.append("")
        lines.append("SPF Lookup Tree:")
        for tree_line in _render_spf_tree_lines(audit.spf.tree):
            lines.append(f"  {tree_line}")

    lines.append("")
    if audit.issues:
        lines.append(f"Findings ({len(audit.issues)}):")
        for issue in audit.issues:
            lines.append(f"  [{issue.severity.upper()}] ({issue.category}) {issue.code}: {issue.message}")
    else:
        lines.append("Findings: None (all checks passed)")
    return "\n".join(lines)


def format_audit_markdown(audit: DomainAudit) -> str:
    """Render a DomainAudit as a shareable Markdown report."""
    lines = [
        f"# DNS & Email Auth Audit: `{audit.domain}`",
        "",
        f"- **Audited At:** {audit.audited_at}",
        f"- **Health Score:** **{audit.score}/100** (`{audit.status.upper()}`)",
        "",
        "## DNS & Email Auth Summary",
        "",
        "| Check | Value | TTL |",
        "| --- | --- | --- |",
        f"| **A** | `{', '.join(audit.a_records) or 'none'}` | {audit.ttls.get('A') or '-'} |",
        f"| **AAAA** | `{', '.join(audit.aaaa_records) or 'none'}` | {audit.ttls.get('AAAA') or '-'} |",
        f"| **MX** | `{', '.join(f'{m.priority} {m.host}' for m in audit.mx) or 'none'}` | {audit.ttls.get('MX') or '-'} |",
        f"| **SPF** | `{audit.spf.record if audit.spf and audit.spf.record else 'missing'}` ({audit.spf.lookup_count if audit.spf else 0}/10 lookups) | {audit.spf.ttl if audit.spf else '-'} |",
        f"| **DMARC** | `p={audit.dmarc.policy or 'missing'}` (`{audit.dmarc.record or 'none'}`) | {audit.dmarc.ttl or '-'} |",
        f"| **DKIM** | `{', '.join(audit.dkim.found.keys()) or 'none'}` | - |",
        f"| **MTA-STS** | `{audit.mta_sts.record or 'not configured'}` | {audit.mta_sts.ttl or '-'} |",
        "",
    ]

    if audit.tls_certs:
        lines.extend(["## TLS Certificates", "", "| Host | Port | Days Remaining | Expires | Status |", "| --- | --- | --- | --- | --- |"])
        for cert in audit.tls_certs:
            if cert.error:
                lines.append(f"| `{cert.host}` | {cert.port} | - | - | Error: {cert.error} |")
            else:
                lines.append(f"| `{cert.host}` | {cert.port} | {cert.days_remaining} | {cert.not_after} | OK |")
        lines.append("")

    if audit.issues:
        lines.extend(["## Findings", "", "| Severity | Category | Code | Message |", "| --- | --- | --- | --- |"])
        for issue in audit.issues:
            lines.append(f"| `{issue.severity.upper()}` | {issue.category} | `{issue.code}` | {issue.message} |")
        lines.append("")

    return "\n".join(lines)


def format_cutover_report(report: CutoverReport) -> str:
    """Format a CutoverReport for terminal output."""
    lines = [
        f"=== Cutover Flightcheck: {report.domain} ({report.mode}) ===",
        f"TTL Threshold   : <= {report.max_ttl_ready}s",
        f"TTL Ready       : {'YES' if report.ttl_ready else 'NO'}",
        f"Records In Sync : {'YES' if report.records_in_sync else 'NO (cutover will change DNS)'}",
        "",
    ]

    if report.ttl_warnings:
        lines.append("TTL Readiness Warnings:")
        for w in report.ttl_warnings:
            lines.append(f"  [WARN] {w.message}")
        lines.append("")

    if report.critical_warnings:
        lines.append("Pre-Flip Coverage Warnings:")
        for cw in report.critical_warnings:
            lines.append(f"  [CRITICAL] {cw}")
        lines.append("")

    lines.append("Record Diff:")
    for d in report.diffs:
        ttl_note = f" (live TTL {d.live_ttl}s)" if d.live_ttl is not None else ""
        lines.append(f"  [{d.status.upper()}] {d.fqdn} {d.rdtype}{ttl_note}")
        if d.status == "match":
            lines.append(f"      = {', '.join(d.live_values) or '(empty)'}")
        else:
            for val in d.extra_values:
                lines.append(f"      - {val}  (in live, not in target)")
            for val in d.missing_values:
                lines.append(f"      + {val}  (in target, missing from live)")

    return "\n".join(lines)


def format_cutover_markdown(report: CutoverReport) -> str:
    """Render a CutoverReport as Markdown."""
    lines = [
        f"# Cutover Readiness Report: `{report.domain}`",
        "",
        f"- **Mode:** `{report.mode}`",
        f"- **TTL Threshold:** `<= {report.max_ttl_ready}s`",
        f"- **TTL Ready:** {'YES' if report.ttl_ready else 'NO'}",
        f"- **Records In Sync:** {'YES' if report.records_in_sync else 'NO'}",
        "",
    ]
    if report.ttl_warnings:
        lines.append("## TTL Readiness Warnings")
        lines.append("")
        for w in report.ttl_warnings:
            lines.append(f"- **WARN:** {w.message}")
        lines.append("")

    if report.critical_warnings:
        lines.append("## Pre-Flip Coverage Warnings")
        lines.append("")
        for cw in report.critical_warnings:
            lines.append(f"- **CRITICAL:** {cw}")
        lines.append("")

    lines.extend(["## Record Diff", "", "| FQDN | Type | Status | Live | Target |", "| --- | --- | --- | --- | --- |"])
    for d in report.diffs:
        live_s = "<br>".join(d.live_values) or "_none_"
        target_s = "<br>".join(d.target_values) or "_none_"
        lines.append(f"| `{d.fqdn}` | `{d.rdtype}` | `{d.status.upper()}` | `{live_s}` | `{target_s}` |")
    lines.append("")
    return "\n".join(lines)


def format_snapshot_diff(diff: dict[str, Any]) -> str:
    """Format a Time-Machine snapshot diff for terminal output."""
    f_snap = diff["from_snapshot"]
    t_snap = diff["to_snapshot"]
    lines = [
        f"=== Time-Machine Diff: {diff['domain']} ===",
        f"From : #{f_snap['id']} @ {f_snap['captured_at']} (score {f_snap['score']})",
        f"To   : #{t_snap['id']} @ {t_snap['captured_at']} (score {t_snap['score']}, delta {diff['score_delta']:+d})",
        "",
    ]
    if not diff["changes"]:
        lines.append("No DNS or email-auth changes detected between snapshots.")
    else:
        lines.append("Changes:")
        for ch in diff["changes"]:
            lines.append(f"  * {ch['field']}:")
            lines.append(f"      - before: {ch['before']}")
            lines.append(f"      + after : {ch['after']}")
    return "\n".join(lines)
