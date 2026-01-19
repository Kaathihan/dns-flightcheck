# Security Policy — dns-flightcheck

## What needs protecting

`dns-flightcheck` queries public/internal DNS records, evaluates RFC 7208 SPF lookup limits, checks email authentication (SPF/DKIM/DMARC) and TLS, and persists historical snapshots in a local SQLite database.

- **Assets at risk:** Internal domain topologies, pre-cutover DNS plans, local SQLite snapshot history, and report integrity.
- **Threat actors & vectors:** Untrusted or adversarial DNS TXT/SPF records (e.g., deeply nested `include:`/`redirect=` chains causing recursive lookup amplification or DoS); SQL injection via domain/record strings stored in SQLite; spoofed/unauthenticated UDP DNS responses on untrusted networks; supply-chain compromise via `dnspython` or CI.

## Security controls

| Control | How it works | Framework mapping |
|---|---|---|
| RFC 7208 SPF recursion & lookup bounds (`spf.py`) | Enforces lookup caps and cycle detection to prevent infinite recursion or amplification from malicious SPF records. | OWASP A05 (Security Misconfiguration / DoS) |
| Parameterized SQLite queries (`store.py`) | All SQLite reads/writes use parameterized queries, preventing SQL injection from DNS record contents. | OWASP A03 (Injection) |
| Minimal dependency footprint | Only `dnspython` is required at runtime; `pytest` is dev-only. | OWASP A06 (Vulnerable Components) |
| Offline deterministic test suite | Unit and integration tests mock DNS/TLS network calls so CI executes without live external network dependencies. | SLSA |
| CI/CD & supply-chain hardening | SHA-pinned GitHub Actions, `permissions: {}` default-deny, `persist-credentials: false`, CodeQL (`security-extended`), and Dependabot 7-day cooldown. | SLSA, OWASP A05 / A06 |

## Secrets & credentials handling

`dns-flightcheck` does not require cloud or registrar API credentials. Do not store private DKIM signing keys in the SQLite snapshot database or cutover plan files.

## Known limits

- Standard UDP/TCP DNS queries are unauthenticated unless the configured resolver enforces DNSSEC; results on untrusted networks can be spoofed.
- Historical SQLite snapshots are stored unencrypted on local disk.
- Does not perform live nameserver mutations; cutover readiness is advisory only.

## Reporting a vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories rather than opening a public issue:

- **Private advisory:** https://github.com/Kaathihan/dns-flightcheck/security/advisories/new
