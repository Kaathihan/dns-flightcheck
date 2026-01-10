"""Shared test fixtures for dns-flightcheck."""

from __future__ import annotations

from dns_flightcheck.dns_client import DNSResult, TLSCertSummary


class FakeDNSClient:
    """Deterministic in-memory DNS resolver for tests."""

    def __init__(self, zone: dict[tuple[str, str], DNSResult] | None = None) -> None:
        self.zone: dict[tuple[str, str], DNSResult] = {}
        if zone:
            for (name, rdtype), res in zone.items():
                self.zone[(name.rstrip(".").lower(), rdtype.upper())] = res

    def query(self, name: str, rdtype: str) -> DNSResult:
        key = (name.rstrip(".").lower(), rdtype.upper())
        if key in self.zone:
            return self.zone[key]
        return DNSResult(status="nxdomain", error=f"NXDOMAIN for {key[0]} ({key[1]})")


def make_tls_inspector(days_remaining: int = 90, error: str | None = None):
    """Return a deterministic TLS inspector callback."""

    def _inspect(host: str, port: int = 443) -> TLSCertSummary:
        if error:
            return TLSCertSummary(host=host, port=port, error=error)
        return TLSCertSummary(
            host=host,
            port=port,
            subject=f"CN={host}",
            issuer="CN=Test CA",
            not_after="2027-01-01T00:00:00+00:00",
            days_remaining=days_remaining,
        )

    return _inspect
