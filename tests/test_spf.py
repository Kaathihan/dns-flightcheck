"""Unit tests for the recursive RFC 7208 SPF analyzer."""

from __future__ import annotations

from dns_flightcheck.dns_client import DNSResult
from dns_flightcheck.spf import analyze_spf
from tests.conftest import FakeDNSClient


def test_spf_valid_recursive_counts_exact_lookups() -> None:
    client = FakeDNSClient(
        {
            ("acme.com", "TXT"): DNSResult(
                records=["v=spf1 ip4:192.0.2.0/24 a mx include:_spf.google.com ~all"],
                ttl=300,
            ),
            ("_spf.google.com", "TXT"): DNSResult(
                records=["v=spf1 include:_netblocks.google.com ~all"],
                ttl=300,
            ),
            ("_netblocks.google.com", "TXT"): DNSResult(
                records=["v=spf1 ip4:35.190.247.0/24 ~all"],
                ttl=300,
            ),
        }
    )
    res = analyze_spf("acme.com", client)
    # Lookups: a (1) + mx (1) + include:_spf.google.com (1) + include:_netblocks.google.com (1) = 4
    assert res.lookup_count == 4
    assert res.status == "pass"
    assert res.all_qualifier == "~"
    assert res.issues == []


def test_spf_exceeds_10_lookup_limit() -> None:
    zone = {
        ("heavy.com", "TXT"): DNSResult(
            records=[
                "v=spf1 include:i1.com include:i2.com include:i3.com include:i4.com "
                "include:i5.com include:i6.com include:i7.com include:i8.com "
                "include:i9.com include:i10.com a -all"
            ],
            ttl=300,
        )
    }
    for idx in range(1, 11):
        zone[(f"i{idx}.com", "TXT")] = DNSResult(records=["v=spf1 ip4:10.0.0.0/8 ~all"], ttl=300)

    res = analyze_spf("heavy.com", FakeDNSClient(zone))
    assert res.lookup_count == 11
    assert res.status == "permerror"
    assert any(i.code == "SPF_LOOKUP_LIMIT" for i in res.issues)


def test_spf_detects_include_loop() -> None:
    client = FakeDNSClient(
        {
            ("loop1.com", "TXT"): DNSResult(records=["v=spf1 include:loop2.com ~all"], ttl=300),
            ("loop2.com", "TXT"): DNSResult(records=["v=spf1 include:loop1.com ~all"], ttl=300),
        }
    )
    res = analyze_spf("loop1.com", client)
    assert res.status == "permerror"
    assert any(i.code == "SPF_LOOP" for i in res.issues)


def test_spf_detects_multiple_records_and_weak_all() -> None:
    client = FakeDNSClient(
        {
            ("weak.com", "TXT"): DNSResult(
                records=[
                    "v=spf1 ptr +all",
                    "v=spf1 include:other.com -all",
                ],
                ttl=600,
            )
        }
    )
    res = analyze_spf("weak.com", client)
    codes = {i.code for i in res.issues}
    assert "SPF_MULTIPLE_RECORDS" in codes
    assert "SPF_PASS_ALL" in codes
    assert "SPF_DEPRECATED_PTR" in codes
    assert res.status == "permerror"


def test_spf_redirect_and_missing() -> None:
    client = FakeDNSClient(
        {
            ("alias.com", "TXT"): DNSResult(records=["v=spf1 redirect=main.com"], ttl=300),
            ("main.com", "TXT"): DNSResult(records=["v=spf1 ip6:2001:db8::/32 -all"], ttl=300),
        }
    )
    res = analyze_spf("alias.com", client)
    assert res.lookup_count == 1
    assert res.status == "pass"

    missing_res = analyze_spf("missing.com", FakeDNSClient())
    assert missing_res.status == "missing"
    assert any(i.code == "SPF_MISSING" for i in missing_res.issues)
