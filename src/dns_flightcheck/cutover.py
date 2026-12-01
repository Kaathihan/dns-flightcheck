"""DNS cutover readiness checker, TTL validator, and live-vs-plan diff engine."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
from typing import Any

from dns_flightcheck.dns_client import ResolverProtocol

DEFAULT_MAX_TTL_READY = 300
_HOSTNAME_RDTYPES = {"CNAME", "MX", "NS", "PTR"}


@dataclass(slots=True)
class PlannedRecord:
    """Normalized target DNS record entry."""

    fqdn: str
    label: str
    rdtype: str
    values: list[str]


@dataclass(slots=True)
class TTLWarning:
    """Warning when live TTL exceeds the pre-cutover threshold."""

    fqdn: str
    rdtype: str
    current_ttl: int
    max_ttl_ready: int
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class CutoverDiffItem:
    """Comparison result for a single (fqdn, rdtype) record set."""

    fqdn: str
    rdtype: str
    status: str  # match | missing | extra | changed
    live_values: list[str] = field(default_factory=list)
    target_values: list[str] = field(default_factory=list)
    live_ttl: int | None = None
    missing_values: list[str] = field(default_factory=list)
    extra_values: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class CutoverReport:
    """Complete pre-cutover readiness and diff report."""

    domain: str
    mode: str  # plan | live-compare
    max_ttl_ready: int
    ttl_ready: bool
    records_in_sync: bool
    ttl_warnings: list[TTLWarning] = field(default_factory=list)
    critical_warnings: list[str] = field(default_factory=list)
    diffs: list[CutoverDiffItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "mode": self.mode,
            "max_ttl_ready": self.max_ttl_ready,
            "ttl_ready": self.ttl_ready,
            "records_in_sync": self.records_in_sync,
            "ttl_warnings": [w.to_dict() for w in self.ttl_warnings],
            "critical_warnings": list(self.critical_warnings),
            "diffs": [d.to_dict() for d in self.diffs],
        }


def _resolve_fqdn(label: str, domain: str) -> tuple[str, str]:
    clean_domain = domain.rstrip(".").lower()
    clean_label = label.strip().rstrip(".")
    if clean_label in ("", "@", clean_domain):
        return "@", clean_domain
    if clean_label.lower().endswith(f".{clean_domain}"):
        rel = clean_label[: -(len(clean_domain) + 1)]
        return rel, clean_label.lower()
    return clean_label, f"{clean_label.lower()}.{clean_domain}"


def _normalize_value(value: str, rdtype: str) -> str:
    val = value.strip()
    if rdtype.upper() in _HOSTNAME_RDTYPES:
        return val.rstrip(".").lower()
    return val


def load_cutover_plan(plan_path: str | Path, domain: str | None = None) -> tuple[str, int, list[PlannedRecord]]:
    """Parse a JSON cutover plan into normalized PlannedRecord entries."""
    raw = json.loads(Path(plan_path).read_text(encoding="utf-8"))
    target_domain = (domain or raw.get("domain") or "").strip().rstrip(".").lower()
    if not target_domain:
        raise ValueError("Domain must be provided via CLI argument or 'domain' key in plan JSON")

    max_ttl = int(raw.get("max_ttl_ready", DEFAULT_MAX_TTL_READY))
    records_raw = raw.get("records", {})
    planned: list[PlannedRecord] = []

    if isinstance(records_raw, list):
        for entry in records_raw:
            label, fqdn = _resolve_fqdn(str(entry.get("name", "@")), target_domain)
            rdtype = str(entry["type"]).upper()
            vals = [_normalize_value(str(v), rdtype) for v in entry.get("values", [])]
            planned.append(PlannedRecord(fqdn=fqdn, label=label, rdtype=rdtype, values=vals))
    elif isinstance(records_raw, dict):
        for key, val in records_raw.items():
            key_str = str(key).strip()
            if isinstance(val, dict):
                # e.g. "CNAME": {"www": "example.com."}
                rdtype = key_str.upper()
                for sub_label, sub_val in val.items():
                    label, fqdn = _resolve_fqdn(str(sub_label), target_domain)
                    vals_list = sub_val if isinstance(sub_val, list) else [sub_val]
                    norm_vals = [_normalize_value(str(v), rdtype) for v in vals_list]
                    planned.append(PlannedRecord(fqdn=fqdn, label=label, rdtype=rdtype, values=norm_vals))
            else:
                # e.g. "A": [...] or "_dmarc.TXT": [...]
                if "." in key_str:
                    sub_label, rdtype_part = key_str.rsplit(".", 1)
                    rdtype = rdtype_part.upper()
                    label, fqdn = _resolve_fqdn(sub_label, target_domain)
                else:
                    rdtype = key_str.upper()
                    label, fqdn = "@", target_domain
                vals_list = val if isinstance(val, list) else [val]
                norm_vals = [_normalize_value(str(v), rdtype) for v in vals_list]
                planned.append(PlannedRecord(fqdn=fqdn, label=label, rdtype=rdtype, values=norm_vals))
    else:
        raise ValueError("Plan 'records' must be a dict or list")

    return target_domain, max_ttl, planned


def _compare_record_sets(
    fqdn: str,
    rdtype: str,
    live_values: list[str],
    target_values: list[str],
    live_ttl: int | None,
) -> CutoverDiffItem:
    live_norm = sorted({_normalize_value(v, rdtype) for v in live_values})
    target_norm = sorted({_normalize_value(v, rdtype) for v in target_values})

    missing = [v for v in target_norm if v not in live_norm]
    extra = [v for v in live_norm if v not in target_norm]

    if not missing and not extra:
        status = "match"
    elif not live_norm and target_norm:
        status = "missing"
    elif live_norm and not target_norm:
        status = "extra"
    else:
        status = "changed"

    return CutoverDiffItem(
        fqdn=fqdn,
        rdtype=rdtype,
        status=status,
        live_values=live_norm,
        target_values=target_norm,
        live_ttl=live_ttl,
        missing_values=missing,
        extra_values=extra,
    )


def _check_critical_coverage(
    domain: str,
    diffs: list[CutoverDiffItem],
    target_client: ResolverProtocol | None = None,
) -> list[str]:
    warnings: list[str] = []
    by_key = {(d.fqdn, d.rdtype): d for d in diffs}

    a_diff = by_key.get((domain, "A"))
    aaaa_diff = by_key.get((domain, "AAAA"))
    cname_diff = by_key.get((domain, "CNAME"))
    if (not a_diff or not a_diff.target_values) and (not aaaa_diff or not aaaa_diff.target_values) and (not cname_diff or not cname_diff.target_values):
        warnings.append(f"Target record set for {domain} has no apex A, AAAA, or CNAME record")

    mx_diff = by_key.get((domain, "MX"))
    if not mx_diff or not mx_diff.target_values:
        warnings.append(f"Target record set for {domain} is missing MX records")

    txt_diff = by_key.get((domain, "TXT"))
    has_spf = bool(txt_diff and any(v.lower().startswith("v=spf1") for v in txt_diff.target_values))
    if not has_spf:
        warnings.append(f"Target record set for {domain} is missing an SPF (v=spf1) TXT record")

    dmarc_diff = by_key.get((f"_dmarc.{domain}", "TXT"))
    has_dmarc = bool(dmarc_diff and any(v.lower().startswith("v=dmarc1") for v in dmarc_diff.target_values))
    if not has_dmarc:
        # In plan mode, check if live DMARC exists when plan omitted _dmarc
        if target_client is None:
            warnings.append(f"Target record set for {domain} does not specify a _dmarc.{domain} TXT record")
        else:
            warnings.append(f"Target nameserver for {domain} is missing _dmarc.{domain} TXT record")

    return warnings


def run_cutover_plan(
    domain: str,
    plan_path: str | Path,
    live_client: ResolverProtocol,
    max_ttl_override: int | None = None,
) -> CutoverReport:
    """Compare live DNS records against a JSON cutover plan."""
    target_domain, plan_max_ttl, planned_records = load_cutover_plan(plan_path, domain=domain)
    max_ttl = max_ttl_override if max_ttl_override is not None else plan_max_ttl

    diffs: list[CutoverDiffItem] = []
    ttl_warnings: list[TTLWarning] = []

    if planned_records:
        with ThreadPoolExecutor(max_workers=min(8, len(planned_records))) as pool:
            live_results = list(
                pool.map(lambda e: live_client.query(e.fqdn, e.rdtype), planned_records)
            )
    else:
        live_results = []

    for entry, live_res in zip(planned_records, live_results):
        if live_res.ttl is not None and live_res.ttl > max_ttl:
            ttl_warnings.append(
                TTLWarning(
                    fqdn=entry.fqdn,
                    rdtype=entry.rdtype,
                    current_ttl=live_res.ttl,
                    max_ttl_ready=max_ttl,
                    message=f"{entry.fqdn} ({entry.rdtype}) live TTL is {live_res.ttl}s (> {max_ttl}s); lower TTL before cutover",
                )
            )
        diffs.append(
            _compare_record_sets(
                fqdn=entry.fqdn,
                rdtype=entry.rdtype,
                live_values=live_res.records,
                target_values=entry.values,
                live_ttl=live_res.ttl,
            )
        )

    critical_warnings = _check_critical_coverage(target_domain, diffs)
    records_in_sync = all(d.status == "match" for d in diffs)

    return CutoverReport(
        domain=target_domain,
        mode="plan",
        max_ttl_ready=max_ttl,
        ttl_ready=len(ttl_warnings) == 0,
        records_in_sync=records_in_sync,
        ttl_warnings=ttl_warnings,
        critical_warnings=critical_warnings,
        diffs=diffs,
    )


def run_live_compare(
    domain: str,
    live_client: ResolverProtocol,
    target_client: ResolverProtocol,
    max_ttl_ready: int = DEFAULT_MAX_TTL_READY,
) -> CutoverReport:
    """Compare current live DNS against a target nameserver before flipping NS."""
    clean_domain = domain.rstrip(".").lower()
    checks: list[tuple[str, str]] = [
        (clean_domain, "A"),
        (clean_domain, "AAAA"),
        (clean_domain, "MX"),
        (clean_domain, "TXT"),
        (clean_domain, "NS"),
        (f"www.{clean_domain}", "CNAME"),
        (f"www.{clean_domain}", "A"),
        (f"_dmarc.{clean_domain}", "TXT"),
        (f"_mta-sts.{clean_domain}", "TXT"),
    ]

    diffs: list[CutoverDiffItem] = []
    ttl_warnings: list[TTLWarning] = []

    with ThreadPoolExecutor(max_workers=min(8, len(checks) * 2)) as pool:
        live_futures = [pool.submit(live_client.query, fqdn, rdtype) for fqdn, rdtype in checks]
        target_futures = [pool.submit(target_client.query, fqdn, rdtype) for fqdn, rdtype in checks]
        paired = [
            (fqdn, rdtype, lf.result(), tf.result())
            for (fqdn, rdtype), lf, tf in zip(checks, live_futures, target_futures)
        ]

    for fqdn, rdtype, live_res, target_res in paired:
        if not live_res.records and not target_res.records:
            continue

        if live_res.ttl is not None and live_res.ttl > max_ttl_ready:
            ttl_warnings.append(
                TTLWarning(
                    fqdn=fqdn,
                    rdtype=rdtype,
                    current_ttl=live_res.ttl,
                    max_ttl_ready=max_ttl_ready,
                    message=f"{fqdn} ({rdtype}) live TTL is {live_res.ttl}s (> {max_ttl_ready}s); lower TTL before cutover",
                )
            )
        diffs.append(
            _compare_record_sets(
                fqdn=fqdn,
                rdtype=rdtype,
                live_values=live_res.records,
                target_values=target_res.records,
                live_ttl=live_res.ttl,
            )
        )

    critical_warnings = _check_critical_coverage(clean_domain, diffs, target_client=target_client)
    records_in_sync = all(d.status == "match" for d in diffs)

    return CutoverReport(
        domain=clean_domain,
        mode="live-compare",
        max_ttl_ready=max_ttl_ready,
        ttl_ready=len(ttl_warnings) == 0,
        records_in_sync=records_in_sync,
        ttl_warnings=ttl_warnings,
        critical_warnings=critical_warnings,
        diffs=diffs,
    )
