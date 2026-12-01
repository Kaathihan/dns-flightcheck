"""Email authentication (MX, SPF, DMARC, DKIM, MTA-STS) and TLS audit engine."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from dns_flightcheck.dns_client import ResolverProtocol, TLSCertSummary, inspect_tls_cert
from dns_flightcheck.spf import SPFResult, analyze_spf

DEFAULT_DKIM_SELECTORS: tuple[str, ...] = (
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "s1",
    "s2",
    "dkim",
    "mail",
    "mandrill",
    "amazonses",
)


@dataclass(slots=True)
class AuditIssue:
    """Normalized finding produced by domain & email-auth auditing."""

    category: str  # spf | dmarc | dkim | mx | mta_sts | tls | dns
    severity: str  # critical | warning | info
    code: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class MXRecord:
    """Parsed MX record."""

    priority: int
    host: str
    ttl: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DMARCResult:
    """Parsed DMARC record and policy tags."""

    record: str | None = None
    ttl: int | None = None
    policy: str | None = None
    subdomain_policy: str | None = None
    pct: int | None = None
    rua: list[str] = field(default_factory=list)
    ruf: list[str] = field(default_factory=list)
    adkim: str | None = None
    aspf: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DKIMResult:
    """DKIM selector discovery results."""

    selectors_checked: list[str] = field(default_factory=list)
    found: dict[str, str] = field(default_factory=dict)
    ttls: dict[str, int | None] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class MTASTSResult:
    """MTA-STS DNS record discovery."""

    record: str | None = None
    ttl: int | None = None
    version: str | None = None
    id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DomainAudit:
    """Complete DNS, email authentication, and TLS audit for a domain."""

    domain: str
    audited_at: str
    a_records: list[str] = field(default_factory=list)
    aaaa_records: list[str] = field(default_factory=list)
    ns_records: list[str] = field(default_factory=list)
    txt_records: list[str] = field(default_factory=list)
    mx: list[MXRecord] = field(default_factory=list)
    spf: SPFResult | None = None
    dmarc: DMARCResult = field(default_factory=DMARCResult)
    dkim: DKIMResult = field(default_factory=DKIMResult)
    mta_sts: MTASTSResult = field(default_factory=MTASTSResult)
    tls_certs: list[TLSCertSummary] = field(default_factory=list)
    ttls: dict[str, int | None] = field(default_factory=dict)
    issues: list[AuditIssue] = field(default_factory=list)
    score: int = 100
    status: str = "pass"  # pass | warn | fail

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "audited_at": self.audited_at,
            "a_records": list(self.a_records),
            "aaaa_records": list(self.aaaa_records),
            "ns_records": list(self.ns_records),
            "txt_records": list(self.txt_records),
            "mx": [m.to_dict() for m in self.mx],
            "spf": self.spf.to_dict() if self.spf else None,
            "dmarc": self.dmarc.to_dict(),
            "dkim": self.dkim.to_dict(),
            "mta_sts": self.mta_sts.to_dict(),
            "tls_certs": [asdict(c) for c in self.tls_certs],
            "ttls": dict(self.ttls),
            "issues": [i.to_dict() for i in self.issues],
            "score": self.score,
            "status": self.status,
        }


def _parse_tag_value_record(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def _audit_mx(domain: str, client: ResolverProtocol, issues: list[AuditIssue]) -> tuple[list[MXRecord], int | None]:
    res = client.query(domain, "MX")
    mx_list: list[MXRecord] = []
    if res.ok:
        for rec in res.records:
            parts = rec.split(None, 1)
            if len(parts) == 2 and parts[0].isdigit():
                mx_list.append(MXRecord(priority=int(parts[0]), host=parts[1].rstrip("."), ttl=res.ttl))
            else:
                mx_list.append(MXRecord(priority=0, host=rec.rstrip("."), ttl=res.ttl))
        mx_list.sort(key=lambda m: (m.priority, m.host))
    else:
        issues.append(
            AuditIssue("mx", "warning", "MX_MISSING", f"No MX records found for {domain} ({res.status})")
        )
    return mx_list, res.ttl


def _audit_dmarc(domain: str, client: ResolverProtocol, issues: list[AuditIssue]) -> DMARCResult:
    dmarc_host = f"_dmarc.{domain}"
    res = client.query(dmarc_host, "TXT")
    if not res.ok:
        issues.append(
            AuditIssue("dmarc", "critical", "DMARC_MISSING", f"No DMARC record found at {dmarc_host}")
        )
        return DMARCResult()

    dmarc_records = [r.strip() for r in res.records if r.strip().lower().startswith("v=dmarc1")]
    if not dmarc_records:
        issues.append(
            AuditIssue("dmarc", "critical", "DMARC_MISSING", f"No v=DMARC1 TXT record at {dmarc_host}")
        )
        return DMARCResult()

    if len(dmarc_records) > 1:
        issues.append(
            AuditIssue("dmarc", "critical", "DMARC_MULTIPLE", f"Multiple DMARC records found at {dmarc_host}")
        )

    rec = dmarc_records[0]
    tags = _parse_tag_value_record(rec)
    policy = tags.get("p", "").lower() or None
    sp = tags.get("sp", "").lower() or None
    pct_raw = tags.get("pct")
    pct: int | None = int(pct_raw) if pct_raw and pct_raw.isdigit() else None
    rua = [x.strip() for x in tags.get("rua", "").split(",") if x.strip()]
    ruf = [x.strip() for x in tags.get("ruf", "").split(",") if x.strip()]

    if policy is None:
        issues.append(AuditIssue("dmarc", "critical", "DMARC_NO_POLICY", "DMARC record missing required p= tag"))
    elif policy == "none":
        issues.append(
            AuditIssue(
                "dmarc",
                "warning",
                "DMARC_MONITOR_ONLY",
                "DMARC policy is p=none (monitor-only); consider p=quarantine or p=reject",
            )
        )

    if pct is not None and pct < 100:
        issues.append(
            AuditIssue("dmarc", "warning", "DMARC_PARTIAL_PCT", f"DMARC pct={pct} applies policy to <100% of mail")
        )

    if not rua:
        issues.append(
            AuditIssue("dmarc", "info", "DMARC_NO_RUA", "DMARC record has no rua= aggregate reporting address")
        )

    return DMARCResult(
        record=rec,
        ttl=res.ttl,
        policy=policy,
        subdomain_policy=sp,
        pct=pct,
        rua=rua,
        ruf=ruf,
        adkim=tags.get("adkim"),
        aspf=tags.get("aspf"),
    )


def _probe_dkim_selector(
    domain: str,
    client: ResolverProtocol,
    sel: str,
) -> tuple[str, str | None, int | None]:
    qname = f"{sel}._domainkey.{domain}"
    res = client.query(qname, "TXT")
    if res.ok:
        return sel, res.records[0], res.ttl
    # Some providers publish CNAMEs for DKIM selectors (e.g. Microsoft 365 selector1/selector2)
    cname_res = client.query(qname, "CNAME")
    if cname_res.ok:
        return sel, f"CNAME -> {cname_res.records[0]}", cname_res.ttl
    return sel, None, None


def _audit_dkim(
    domain: str,
    client: ResolverProtocol,
    selectors: list[str],
    issues: list[AuditIssue],
) -> DKIMResult:
    found: dict[str, str] = {}
    ttls: dict[str, int | None] = {}
    if selectors:
        with ThreadPoolExecutor(max_workers=min(8, len(selectors))) as pool:
            results = list(
                pool.map(lambda s: _probe_dkim_selector(domain, client, s), selectors)
            )
        for sel, val, ttl in results:
            if val is not None:
                found[sel] = val
                ttls[sel] = ttl

    if not found:
        issues.append(
            AuditIssue(
                "dkim",
                "warning",
                "DKIM_NONE_FOUND",
                f"No DKIM records found for tested selectors: {', '.join(selectors)}",
            )
        )
    return DKIMResult(selectors_checked=list(selectors), found=found, ttls=ttls)


def _audit_mta_sts(domain: str, client: ResolverProtocol, issues: list[AuditIssue]) -> MTASTSResult:
    qname = f"_mta-sts.{domain}"
    res = client.query(qname, "TXT")
    if not res.ok:
        issues.append(
            AuditIssue("mta_sts", "info", "MTA_STS_MISSING", f"No MTA-STS TXT record found at {qname}")
        )
        return MTASTSResult()

    sts_records = [r.strip() for r in res.records if r.strip().lower().startswith("v=stsv1")]
    if not sts_records:
        issues.append(
            AuditIssue("mta_sts", "info", "MTA_STS_MISSING", f"No v=STSv1 record found at {qname}")
        )
        return MTASTSResult()

    rec = sts_records[0]
    tags = _parse_tag_value_record(rec)
    return MTASTSResult(
        record=rec,
        ttl=res.ttl,
        version=tags.get("v"),
        id=tags.get("id"),
    )


def audit_domain(
    domain: str,
    client: ResolverProtocol,
    selectors: list[str] | None = None,
    check_tls: bool = True,
    tls_inspector: Callable[[str, int], TLSCertSummary] = inspect_tls_cert,
) -> DomainAudit:
    """Run a full DNS, email authentication, and TLS audit on a domain."""
    clean_domain = domain.rstrip(".").lower()
    issues: list[AuditIssue] = []

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_a = pool.submit(client.query, clean_domain, "A")
        f_aaaa = pool.submit(client.query, clean_domain, "AAAA")
        f_ns = pool.submit(client.query, clean_domain, "NS")
        f_txt = pool.submit(client.query, clean_domain, "TXT")
        a_res = f_a.result()
        aaaa_res = f_aaaa.result()
        ns_res = f_ns.result()
        txt_res = f_txt.result()

    mx_list, mx_ttl = _audit_mx(clean_domain, client, issues)
    spf_res = analyze_spf(clean_domain, client)
    for spf_issue in spf_res.issues:
        issues.append(AuditIssue("spf", spf_issue.severity, spf_issue.code, spf_issue.message))

    dmarc_res = _audit_dmarc(clean_domain, client, issues)

    merged_selectors: list[str] = []
    for s in list(DEFAULT_DKIM_SELECTORS) + list(selectors or []):
        s_clean = s.strip()
        if s_clean and s_clean not in merged_selectors:
            merged_selectors.append(s_clean)
    dkim_res = _audit_dkim(clean_domain, client, merged_selectors, issues)

    mta_sts_res = _audit_mta_sts(clean_domain, client, issues)

    tls_certs: list[TLSCertSummary] = []
    if check_tls:
        tls_hosts = [clean_domain]
        if mta_sts_res.record:
            tls_hosts.append(f"mta-sts.{clean_domain}")
        for host in tls_hosts:
            cert = tls_inspector(host, 443)
            tls_certs.append(cert)
            if cert.error:
                issues.append(
                    AuditIssue("tls", "warning", "TLS_ERROR", f"TLS check failed for {host}:443 ({cert.error})")
                )
            elif cert.days_remaining is not None:
                if cert.days_remaining < 0:
                    issues.append(
                        AuditIssue(
                            "tls",
                            "critical",
                            "TLS_EXPIRED",
                            f"TLS certificate for {host} expired {-cert.days_remaining} days ago",
                        )
                    )
                elif cert.days_remaining <= 14:
                    issues.append(
                        AuditIssue(
                            "tls",
                            "critical",
                            "TLS_EXPIRING_SOON",
                            f"TLS certificate for {host} expires in {cert.days_remaining} days",
                        )
                    )
                elif cert.days_remaining <= 30:
                    issues.append(
                        AuditIssue(
                            "tls",
                            "warning",
                            "TLS_EXPIRING_WARN",
                            f"TLS certificate for {host} expires in {cert.days_remaining} days",
                        )
                    )

    ttls: dict[str, int | None] = {
        "A": a_res.ttl,
        "AAAA": aaaa_res.ttl,
        "NS": ns_res.ttl,
        "TXT": txt_res.ttl,
        "MX": mx_ttl,
        "DMARC": dmarc_res.ttl,
        "MTA_STS": mta_sts_res.ttl,
    }

    score = 100
    for issue in issues:
        if issue.severity == "critical":
            score -= 20
        elif issue.severity == "warning":
            score -= 8
        elif issue.severity == "info":
            score -= 2
    score = max(0, min(100, score))

    severities = {i.severity for i in issues}
    if "critical" in severities:
        status = "fail"
    elif "warning" in severities:
        status = "warn"
    else:
        status = "pass"

    return DomainAudit(
        domain=clean_domain,
        audited_at=datetime.now(timezone.utc).isoformat(),
        a_records=list(a_res.records),
        aaaa_records=list(aaaa_res.records),
        ns_records=[r.rstrip(".") for r in ns_res.records],
        txt_records=list(txt_res.records),
        mx=mx_list,
        spf=spf_res,
        dmarc=dmarc_res,
        dkim=dkim_res,
        mta_sts=mta_sts_res,
        tls_certs=tls_certs,
        ttls=ttls,
        issues=issues,
        score=score,
        status=status,
    )
