"""RFC 7208 recursive SPF analyzer."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import re
from typing import Any

from dns_flightcheck.dns_client import ResolverProtocol

MAX_SPF_LOOKUPS = 10
_SPF_PREFIX_RE = re.compile(r"^v=spf1(?:\s|$)", re.IGNORECASE)


@dataclass(slots=True)
class SPFIssue:
    """A diagnostic finding from SPF analysis."""

    severity: str  # critical | warning | info
    code: str
    message: str
    domain: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SPFNode:
    """Node in the recursive SPF evaluation tree."""

    domain: str
    record: str | None = None
    ttl: int | None = None
    mechanisms: list[str] = field(default_factory=list)
    lookups_here: int = 0
    children: list[SPFNode] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "record": self.record,
            "ttl": self.ttl,
            "mechanisms": list(self.mechanisms),
            "lookups_here": self.lookups_here,
            "children": [c.to_dict() for c in self.children],
            "error": self.error,
        }


@dataclass(slots=True)
class SPFResult:
    """Complete recursive SPF analysis result for a domain."""

    domain: str
    record: str | None = None
    ttl: int | None = None
    lookup_count: int = 0
    max_lookups: int = MAX_SPF_LOOKUPS
    all_qualifier: str | None = None
    status: str = "pass"  # pass | warn | fail | missing | permerror
    issues: list[SPFIssue] = field(default_factory=list)
    tree: SPFNode | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "record": self.record,
            "ttl": self.ttl,
            "lookup_count": self.lookup_count,
            "max_lookups": self.max_lookups,
            "all_qualifier": self.all_qualifier,
            "status": self.status,
            "issues": [i.to_dict() for i in self.issues],
            "tree": self.tree.to_dict() if self.tree else None,
        }


def _extract_spf_records(txt_records: list[str]) -> list[str]:
    return [rec.strip() for rec in txt_records if _SPF_PREFIX_RE.match(rec.strip())]


def _strip_qualifier(token: str) -> tuple[str, str]:
    if token and token[0] in {"+", "-", "~", "?"}:
        return token[0], token[1:]
    return "+", token


def _parse_mechanism_target(body: str, default_domain: str) -> str:
    """Extract domain target from mechanisms like a:example.com/24 or mx/24."""
    without_cidr = body.split("/", 1)[0]
    if ":" in without_cidr:
        _, target = without_cidr.split(":", 1)
        return target.strip() or default_domain
    return default_domain


def analyze_spf(domain: str, client: ResolverProtocol) -> SPFResult:
    """Recursively analyze a domain's SPF record per RFC 7208."""
    clean_domain = domain.rstrip(".").lower()
    issues: list[SPFIssue] = []
    total_lookups = 0
    root_all_qualifier: str | None = None
    root_has_redirect = False

    def _walk(target_domain: str, ancestors: set[str], is_root: bool) -> SPFNode:
        nonlocal total_lookups, root_all_qualifier, root_has_redirect

        norm_domain = target_domain.rstrip(".").lower()
        node = SPFNode(domain=norm_domain)

        if norm_domain in ancestors:
            msg = f"SPF include/redirect loop detected at {norm_domain}"
            node.error = msg
            issues.append(SPFIssue("critical", "SPF_LOOP", msg, norm_domain))
            return node

        dns_res = client.query(norm_domain, "TXT")
        if not dns_res.ok:
            if is_root:
                msg = f"No SPF record found for {norm_domain} ({dns_res.status})"
                issues.append(SPFIssue("critical", "SPF_MISSING", msg, norm_domain))
            else:
                msg = f"Included/redirected SPF domain {norm_domain} has no TXT record ({dns_res.status})"
                issues.append(SPFIssue("critical", "SPF_INCLUDE_MISSING", msg, norm_domain))
            node.error = msg
            return node

        spf_records = _extract_spf_records(dns_res.records)
        node.ttl = dns_res.ttl

        if not spf_records:
            if is_root:
                msg = f"No v=spf1 record found in TXT records for {norm_domain}"
                issues.append(SPFIssue("critical", "SPF_MISSING", msg, norm_domain))
            else:
                msg = f"No v=spf1 record found in included domain {norm_domain}"
                issues.append(SPFIssue("critical", "SPF_INCLUDE_MISSING", msg, norm_domain))
            node.error = msg
            return node

        if len(spf_records) > 1:
            msg = f"Multiple v=spf1 records ({len(spf_records)}) found on {norm_domain} (RFC 7208 PermError)"
            issues.append(SPFIssue("critical", "SPF_MULTIPLE_RECORDS", msg, norm_domain))

        record = spf_records[0]
        node.record = record
        tokens = record.split()[1:]  # skip v=spf1
        node.mechanisms = tokens

        next_ancestors = ancestors | {norm_domain}
        redirect_target: str | None = None

        for token in tokens:
            low = token.lower()

            # Modifiers (contain '=' rather than ':')
            if low.startswith("redirect="):
                redirect_target = token.split("=", 1)[1].strip()
                if is_root:
                    root_has_redirect = True
                continue
            if low.startswith("exp="):
                continue

            qualifier, body = _strip_qualifier(token)
            body_low = body.lower()

            if body_low == "all":
                if is_root:
                    root_all_qualifier = qualifier
                    if qualifier == "+":
                        issues.append(
                            SPFIssue(
                                "critical",
                                "SPF_PASS_ALL",
                                "SPF ends with +all, allowing any server on the internet to spoof this domain",
                                norm_domain,
                            )
                        )
                    elif qualifier == "?":
                        issues.append(
                            SPFIssue(
                                "warning",
                                "SPF_NEUTRAL_ALL",
                                "SPF ends with ?all (neutral); recommend ~all or -all",
                                norm_domain,
                            )
                        )
                continue

            if body_low.startswith("ip4:") or body_low.startswith("ip6:"):
                continue

            if body_low.startswith("include:"):
                inc_domain = body.split(":", 1)[1].strip()
                total_lookups += 1
                node.lookups_here += 1
                if inc_domain:
                    child = _walk(inc_domain, next_ancestors, is_root=False)
                    node.children.append(child)
                else:
                    issues.append(
                        SPFIssue("critical", "SPF_SYNTAX", f"Empty include: mechanism on {norm_domain}", norm_domain)
                    )
                continue

            if body_low == "a" or body_low.startswith("a:") or body_low.startswith("a/"):
                _parse_mechanism_target(body, norm_domain)
                total_lookups += 1
                node.lookups_here += 1
                continue

            if body_low == "mx" or body_low.startswith("mx:") or body_low.startswith("mx/"):
                _parse_mechanism_target(body, norm_domain)
                total_lookups += 1
                node.lookups_here += 1
                continue

            if body_low == "ptr" or body_low.startswith("ptr:"):
                total_lookups += 1
                node.lookups_here += 1
                issues.append(
                    SPFIssue(
                        "warning",
                        "SPF_DEPRECATED_PTR",
                        f"Deprecated 'ptr' mechanism used on {norm_domain} (discouraged by RFC 7208)",
                        norm_domain,
                    )
                )
                continue

            if body_low.startswith("exists:"):
                total_lookups += 1
                node.lookups_here += 1
                continue

            issues.append(
                SPFIssue("warning", "SPF_UNKNOWN_MECHANISM", f"Unrecognized SPF token '{token}' on {norm_domain}", norm_domain)
            )

        if redirect_target:
            total_lookups += 1
            node.lookups_here += 1
            child = _walk(redirect_target, next_ancestors, is_root=False)
            node.children.append(child)

        return node

    tree = _walk(clean_domain, set(), is_root=True)

    if tree.record is not None and root_all_qualifier is None and not root_has_redirect:
        issues.append(
            SPFIssue(
                "warning",
                "SPF_NO_ALL",
                f"SPF record on {clean_domain} has no 'all' mechanism or 'redirect=' modifier",
                clean_domain,
            )
        )

    if total_lookups > MAX_SPF_LOOKUPS:
        issues.append(
            SPFIssue(
                "critical",
                "SPF_LOOKUP_LIMIT",
                f"SPF requires {total_lookups} DNS lookups, exceeding RFC 7208 limit of {MAX_SPF_LOOKUPS} (PermError)",
                clean_domain,
            )
        )
    elif total_lookups >= 8:
        issues.append(
            SPFIssue(
                "warning",
                "SPF_LOOKUP_NEAR_LIMIT",
                f"SPF uses {total_lookups}/{MAX_SPF_LOOKUPS} DNS lookups (approaching RFC 7208 limit)",
                clean_domain,
            )
        )

    # Determine overall status
    codes = {i.code for i in issues}
    severities = {i.severity for i in issues}
    if "SPF_MISSING" in codes:
        status = "missing"
    elif codes & {"SPF_LOOKUP_LIMIT", "SPF_MULTIPLE_RECORDS", "SPF_LOOP", "SPF_INCLUDE_MISSING"}:
        status = "permerror"
    elif "critical" in severities:
        status = "fail"
    elif "warning" in severities:
        status = "warn"
    else:
        status = "pass"

    return SPFResult(
        domain=clean_domain,
        record=tree.record,
        ttl=tree.ttl,
        lookup_count=total_lookups,
        max_lookups=MAX_SPF_LOOKUPS,
        all_qualifier=root_all_qualifier,
        status=status,
        issues=issues,
        tree=tree,
    )
