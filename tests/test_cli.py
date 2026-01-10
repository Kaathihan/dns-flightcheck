"""Integration tests for the dns-flightcheck CLI."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from dns_flightcheck import cli
from dns_flightcheck.dns_client import DNSResult
from tests.conftest import FakeDNSClient, make_tls_inspector


def test_cli_end_to_end_workflow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    db_path = tmp_path / "cli_state.db"
    md_audit = tmp_path / "audit.md"
    md_cutover = tmp_path / "cutover.md"
    plan_file = tmp_path / "plan.json"

    plan_file.write_text(
        json.dumps(
            {
                "domain": "cli-example.com",
                "max_ttl_ready": 300,
                "records": {
                    "A": ["198.51.100.99"],
                    "MX": ["10 mail.cli-example.com."],
                    "TXT": ["v=spf1 ip4:198.51.100.99 -all"],
                    "_dmarc.TXT": ["v=DMARC1; p=reject; rua=mailto:dmarc@cli-example.com"],
                },
            }
        ),
        encoding="utf-8",
    )

    zone = {
        ("cli-example.com", "A"): DNSResult(records=["192.0.2.10"], ttl=300),
        ("cli-example.com", "MX"): DNSResult(records=["10 mail.cli-example.com."], ttl=300),
        ("cli-example.com", "TXT"): DNSResult(records=["v=spf1 ip4:192.0.2.10 -all"], ttl=300),
        ("_dmarc.cli-example.com", "TXT"): DNSResult(
            records=["v=DMARC1; p=reject; rua=mailto:dmarc@cli-example.com"], ttl=300
        ),
        ("google._domainkey.cli-example.com", "TXT"): DNSResult(records=["v=DKIM1; p=XYZ"], ttl=300),
    }

    monkeypatch.setattr(cli, "DNSClient", lambda nameserver=None: FakeDNSClient(zone))
    monkeypatch.setattr("dns_flightcheck.email_auth.inspect_tls_cert", make_tls_inspector(90))

    assert cli.main(["--db", str(db_path), "client", "add", "globex"]) == 0
    assert cli.main(["--db", str(db_path), "domain", "add", "globex", "cli-example.com"]) == 0
    assert cli.main(["--db", str(db_path), "inventory", "list"]) == 0

    assert cli.main(["--db", str(db_path), "spf", "cli-example.com", "--json"]) == 0
    capsys.readouterr()

    # Audit by client name with --save and --md
    assert cli.main(["--db", str(db_path), "audit", "globex", "--no-tls", "--save", "--md", str(md_audit)]) == 0
    assert md_audit.exists()
    assert "cli-example.com" in md_audit.read_text(encoding="utf-8")

    # Second snapshot after IP change -> Time-Machine diff
    zone[("cli-example.com", "A")] = DNSResult(records=["198.51.100.99"], ttl=300)
    assert cli.main(["--db", str(db_path), "audit", "cli-example.com", "--no-tls", "--save"]) == 0
    capsys.readouterr()

    assert cli.main(["--db", str(db_path), "history", "cli-example.com", "--diff"]) == 0
    diff_out = capsys.readouterr().out
    assert "Time-Machine Diff: cli-example.com" in diff_out
    assert "198.51.100.99" in diff_out

    # Cutover check
    assert cli.main(["--db", str(db_path), "cutover", "cli-example.com", "--plan", str(plan_file), "--md", str(md_cutover)]) == 0
    assert md_cutover.exists()
    assert "Cutover Readiness Report" in md_cutover.read_text(encoding="utf-8")
