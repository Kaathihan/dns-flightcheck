"""Unit tests for DNS cutover readiness, TTL checks, and live-compare mode."""

from __future__ import annotations

import json
from pathlib import Path

from dns_flightcheck.cutover import run_cutover_plan, run_live_compare
from dns_flightcheck.dns_client import DNSResult
from tests.conftest import FakeDNSClient


def test_cutover_plan_warns_on_high_ttl_and_detects_diffs(tmp_path: Path) -> None:
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(
        json.dumps(
            {
                "domain": "acme.com",
                "max_ttl_ready": 300,
                "records": {
                    "A": ["198.51.100.50"],
                    "MX": ["10 aspmx.l.google.com."],
                    "TXT": ["v=spf1 include:_spf.google.com ~all"],
                    "CNAME": {"www": "acme.com."},
                    "_dmarc.TXT": ["v=DMARC1; p=quarantine; rua=mailto:dmarc@acme.com"],
                },
            }
        ),
        encoding="utf-8",
    )

    live_client = FakeDNSClient(
        {
            ("acme.com", "A"): DNSResult(records=["192.0.2.1"], ttl=3600),  # TTL too high!
            ("acme.com", "MX"): DNSResult(records=["10 aspmx.l.google.com."], ttl=300),
            ("acme.com", "TXT"): DNSResult(records=["v=spf1 include:_spf.google.com ~all"], ttl=300),
            ("www.acme.com", "CNAME"): DNSResult(records=["acme.com."], ttl=300),
            ("_dmarc.acme.com", "TXT"): DNSResult(
                records=["v=DMARC1; p=quarantine; rua=mailto:dmarc@acme.com"], ttl=300
            ),
        }
    )

    report = run_cutover_plan("acme.com", plan_file, live_client)
    assert report.ttl_ready is False
    assert len(report.ttl_warnings) == 1
    assert report.ttl_warnings[0].current_ttl == 3600
    assert report.records_in_sync is False
    assert report.critical_warnings == []

    a_diff = next(d for d in report.diffs if d.fqdn == "acme.com" and d.rdtype == "A")
    assert a_diff.status == "changed"
    assert a_diff.missing_values == ["198.51.100.50"]
    assert a_diff.extra_values == ["192.0.2.1"]


def test_cutover_plan_flags_missing_critical_email_records(tmp_path: Path) -> None:
    plan_file = tmp_path / "incomplete_plan.json"
    plan_file.write_text(
        json.dumps(
            {
                "domain": "newsite.com",
                "records": [
                    {"name": "@", "type": "A", "values": ["203.0.113.10"]},
                ],
            }
        ),
        encoding="utf-8",
    )
    live_client = FakeDNSClient({("newsite.com", "A"): DNSResult(records=["203.0.113.10"], ttl=60)})
    report = run_cutover_plan("newsite.com", plan_file, live_client)
    assert report.ttl_ready is True
    assert report.records_in_sync is True
    assert len(report.critical_warnings) == 3  # missing MX, SPF, DMARC


def test_live_compare_between_two_nameservers() -> None:
    live_ns = FakeDNSClient(
        {
            ("mig.com", "A"): DNSResult(records=["192.0.2.1"], ttl=300),
            ("mig.com", "MX"): DNSResult(records=["10 old-mx.mig.com."], ttl=300),
            ("mig.com", "TXT"): DNSResult(records=["v=spf1 ip4:192.0.2.1 ~all"], ttl=300),
            ("_dmarc.mig.com", "TXT"): DNSResult(records=["v=DMARC1; p=reject"], ttl=300),
        }
    )
    target_ns = FakeDNSClient(
        {
            ("mig.com", "A"): DNSResult(records=["198.51.100.2"], ttl=300),
            ("mig.com", "MX"): DNSResult(records=["10 old-mx.mig.com."], ttl=300),
            ("mig.com", "TXT"): DNSResult(records=["v=spf1 ip4:198.51.100.2 ~all"], ttl=300),
            ("_dmarc.mig.com", "TXT"): DNSResult(records=["v=DMARC1; p=reject"], ttl=300),
        }
    )
    report = run_live_compare("mig.com", live_ns, target_ns)
    assert report.mode == "live-compare"
    assert report.ttl_ready is True
    assert report.records_in_sync is False
    assert report.critical_warnings == []
