"""Unit tests for email authentication (MX/SPF/DMARC/DKIM/MTA-STS) and TLS auditing."""

from __future__ import annotations

from dns_flightcheck.dns_client import DNSResult
from dns_flightcheck.email_auth import audit_domain
from tests.conftest import FakeDNSClient, make_tls_inspector


def test_audit_healthy_domain_scores_100() -> None:
    client = FakeDNSClient(
        {
            ("good.com", "A"): DNSResult(records=["93.184.216.34"], ttl=300),
            ("good.com", "AAAA"): DNSResult(records=["2606:2800:220:1:248:1893:25c8:1946"], ttl=300),
            ("good.com", "NS"): DNSResult(records=["ns1.good.com."], ttl=3600),
            ("good.com", "MX"): DNSResult(records=["10 aspmx.l.google.com.", "20 alt1.aspmx.l.google.com."], ttl=300),
            ("good.com", "TXT"): DNSResult(records=["v=spf1 include:_spf.google.com -all"], ttl=300),
            ("_spf.google.com", "TXT"): DNSResult(records=["v=spf1 ip4:35.190.247.0/24 ~all"], ttl=300),
            ("_dmarc.good.com", "TXT"): DNSResult(
                records=["v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc@good.com"],
                ttl=300,
            ),
            ("google._domainkey.good.com", "TXT"): DNSResult(records=["v=DKIM1; k=rsa; p=MIIBIjAN"], ttl=300),
            ("_mta-sts.good.com", "TXT"): DNSResult(records=["v=STSv1; id=20261201"], ttl=300),
        }
    )

    audit = audit_domain("good.com", client, tls_inspector=make_tls_inspector(days_remaining=120))
    assert audit.score == 100
    assert audit.status == "pass"
    assert audit.mx[0].priority == 10
    assert audit.mx[0].host == "aspmx.l.google.com"
    assert audit.dmarc.policy == "reject"
    assert "google" in audit.dkim.found
    assert audit.mta_sts.id == "20261201"
    assert len(audit.tls_certs) == 2


def test_audit_flags_missing_dmarc_cname_dkim_and_expiring_tls() -> None:
    client = FakeDNSClient(
        {
            ("warn.com", "A"): DNSResult(records=["192.0.2.10"], ttl=3600),
            ("warn.com", "MX"): DNSResult(records=["0 warn-com.mail.protection.outlook.com."], ttl=3600),
            ("warn.com", "TXT"): DNSResult(records=["v=spf1 ip4:192.0.2.10 ~all"], ttl=3600),
            ("customsel._domainkey.warn.com", "CNAME"): DNSResult(
                records=["customsel.warn.com.dkim.mail.example."], ttl=300
            ),
        }
    )

    audit = audit_domain(
        "warn.com",
        client,
        selectors=["customsel"],
        tls_inspector=make_tls_inspector(days_remaining=5),
    )
    codes = {i.code for i in audit.issues}
    assert "DMARC_MISSING" in codes
    assert "TLS_EXPIRING_SOON" in codes
    assert "MTA_STS_MISSING" in codes
    assert "customsel" in audit.dkim.found
    assert audit.dkim.found["customsel"].startswith("CNAME ->")
    assert audit.status == "fail"
    assert audit.score < 70
