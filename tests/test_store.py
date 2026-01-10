"""Unit tests for SQLite multi-client inventory and Time-Machine diffs."""

from __future__ import annotations

from pathlib import Path
import pytest

from dns_flightcheck.dns_client import DNSResult
from dns_flightcheck.email_auth import audit_domain
from dns_flightcheck.store import InventoryStore
from tests.conftest import FakeDNSClient, make_tls_inspector


def test_inventory_crud_and_snapshot_diff(tmp_path: Path) -> None:
    db_file = tmp_path / "state.db"
    with InventoryStore(db_file) as store:
        cid = store.add_client("acme", notes="Managed tier 1")
        assert cid > 0
        with pytest.raises(ValueError, match="already exists"):
            store.add_client("acme")

        with pytest.raises(ValueError, match="not found"):
            store.add_domain("unknown-client", "acme.com")

        store.add_domain("acme", "acme.com")
        assert store.get_client_domains("acme") == ["acme.com"]

        zone_v1 = {
            ("acme.com", "A"): DNSResult(records=["192.0.2.1"], ttl=300),
            ("acme.com", "MX"): DNSResult(records=["10 mx1.acme.com."], ttl=300),
            ("acme.com", "TXT"): DNSResult(records=["v=spf1 ip4:192.0.2.1 ~all"], ttl=300),
            ("_dmarc.acme.com", "TXT"): DNSResult(records=["v=DMARC1; p=none; rua=mailto:dmarc@acme.com"], ttl=300),
            ("google._domainkey.acme.com", "TXT"): DNSResult(records=["v=DKIM1; p=ABC"], ttl=300),
        }
        audit1 = audit_domain("acme.com", FakeDNSClient(zone_v1), tls_inspector=make_tls_inspector(90))
        store.save_snapshot("acme.com", audit1)

        # Simulate cutover to new IP & stricter DMARC p=reject
        zone_v2 = dict(zone_v1)
        zone_v2[("acme.com", "A")] = DNSResult(records=["198.51.100.50"], ttl=300)
        zone_v2[("_dmarc.acme.com", "TXT")] = DNSResult(
            records=["v=DMARC1; p=reject; rua=mailto:dmarc@acme.com"], ttl=300
        )
        audit2 = audit_domain("acme.com", FakeDNSClient(zone_v2), tls_inspector=make_tls_inspector(90))
        store.save_snapshot("acme.com", audit2)

        inv = store.list_inventory("acme")
        assert len(inv) == 1
        assert inv[0]["snapshot_count"] == 2
        assert inv[0]["last_score"] == audit2.score

        diff = store.diff_snapshots("acme.com")
        changed_fields = {c["field"] for c in diff["changes"]}
        assert "A" in changed_fields
        assert "DMARC" in changed_fields
        assert diff["score_delta"] > 0
