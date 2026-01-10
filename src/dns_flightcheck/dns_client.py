"""DNS resolution and TLS certificate inspection utilities."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import socket
import ssl
from typing import Protocol

import dns.exception
import dns.resolver


@dataclass(slots=True)
class DNSResult:
    """Normalized result of a DNS query."""

    records: list[str] = field(default_factory=list)
    ttl: int | None = None
    status: str = "ok"  # ok | nxdomain | no_answer | timeout | error
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == "ok" and len(self.records) > 0


@dataclass(slots=True)
class TLSCertSummary:
    """Summary of an X.509 TLS certificate retrieved from a host."""

    host: str
    port: int = 443
    subject: str | None = None
    issuer: str | None = None
    not_after: str | None = None
    days_remaining: int | None = None
    error: str | None = None


class ResolverProtocol(Protocol):
    """Protocol for DNS clients to enable deterministic mocking in tests."""

    def query(self, name: str, rdtype: str) -> DNSResult: ...


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


class DNSClient:
    """Thin wrapper around dnspython's Resolver with normalized responses."""

    def __init__(self, nameserver: str | None = None, timeout: float = 5.0) -> None:
        self.timeout = timeout
        self.nameserver = nameserver
        self._resolver = dns.resolver.Resolver(configure=True)
        self._resolver.timeout = timeout
        self._resolver.lifetime = timeout

        if nameserver:
            ns_ip = nameserver
            if not _is_ip_address(nameserver):
                ns_ip = socket.gethostbyname(nameserver)
            self._resolver.nameservers = [ns_ip]

    def query(self, name: str, rdtype: str) -> DNSResult:
        """Query a DNS record type and return a normalized DNSResult."""
        qname = name.rstrip(".")
        rtype = rdtype.upper()
        try:
            answer = self._resolver.resolve(qname, rtype)
            ttl = answer.rrset.ttl if answer.rrset is not None else None
            records: list[str] = []
            for rdata in answer:
                if rtype == "TXT" and hasattr(rdata, "strings"):
                    joined = b"".join(rdata.strings).decode("utf-8", errors="replace")
                    records.append(joined)
                else:
                    records.append(rdata.to_text())
            return DNSResult(records=records, ttl=ttl, status="ok")
        except dns.resolver.NXDOMAIN:
            return DNSResult(status="nxdomain", error=f"NXDOMAIN for {qname} ({rtype})")
        except dns.resolver.NoAnswer:
            return DNSResult(status="no_answer", error=f"No {rtype} answer for {qname}")
        except dns.resolver.LifetimeTimeout as exc:
            return DNSResult(status="timeout", error=f"DNS timeout for {qname} ({rtype}): {exc}")
        except dns.exception.DNSException as exc:
            return DNSResult(status="error", error=f"DNS error for {qname} ({rtype}): {exc}")


def _flatten_x509_name(name_tuple: tuple) -> str:
    parts: list[str] = []
    for rdn in name_tuple:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def inspect_tls_cert(host: str, port: int = 443, timeout: float = 5.0) -> TLSCertSummary:
    """Connect to host:port over TLS and inspect certificate expiry."""
    clean_host = host.rstrip(".")
    context = ssl.create_default_context()
    try:
        with socket.create_connection((clean_host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=clean_host) as ssock:
                cert = ssock.getpeercert()
        if not cert:
            return TLSCertSummary(host=clean_host, port=port, error="No certificate presented")

        not_after_raw = cert.get("notAfter")
        days_remaining: int | None = None
        not_after_iso: str | None = None
        if isinstance(not_after_raw, str):
            ts = ssl.cert_time_to_seconds(not_after_raw)
            expires_at = datetime.fromtimestamp(ts, tz=timezone.utc)
            not_after_iso = expires_at.isoformat()
            days_remaining = int((expires_at - datetime.now(timezone.utc)).total_seconds() // 86400)

        subject = _flatten_x509_name(cert.get("subject", ())) or None
        issuer = _flatten_x509_name(cert.get("issuer", ())) or None
        return TLSCertSummary(
            host=clean_host,
            port=port,
            subject=subject,
            issuer=issuer,
            not_after=not_after_iso,
            days_remaining=days_remaining,
        )
    except Exception as exc:  # noqa: BLE001 - surface network/SSL failures as summary error
        return TLSCertSummary(host=clean_host, port=port, error=str(exc))
