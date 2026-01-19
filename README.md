# dns-flightcheck

**Multi-Client DNS, Email Auth & Cutover Time-Machine CLI for MSPs.**

`dns-flightcheck` helps Managed Service Providers (MSPs) and systems engineers audit client domains, catch RFC 7208 SPF lookup-limit failures before they break mail delivery, track historical DNS/email-auth snapshots in SQLite, and validate pre-cutover TTL readiness and record diffs before flipping nameservers.

---

## Architecture

```mermaid
flowchart LR
    CLI["dns-flightcheck CLI"] --> SPF["spf.py<br/>RFC 7208 Recursive Analyzer"]
    CLI --> Auth["email_auth.py<br/>MX / SPF / DMARC / DKIM / MTA-STS / TLS"]
    CLI --> Cut["cutover.py<br/>TTL Readiness & Plan/Live Diff"]
    CLI --> Store["store.py<br/>SQLite Multi-Client Time-Machine"]
    SPF --> DNS["dns_client.py (dnspython)"]
    Auth --> DNS
    Cut --> DNS
    Auth --> Report["report.py<br/>Terminal & Markdown"]
    Cut --> Report
    Store --> Report
```

---

## Features

- **Multi-Client SQLite Inventory (`store.py`)**: Organize domains by MSP client, store point-in-time DNS & email-auth snapshots (`~/.dns-flightcheck/state.db` or `--db`), and run Time-Machine diffs (`history <domain> --diff`).
- **Recursive RFC 7208 SPF Analyzer (`spf.py`)**: Walks `include:`, `redirect=`, `a`, `mx`, `ptr`, and `exists:` mechanisms, computes the exact 10-DNS-lookup count, detects include loops, multiple `v=spf1` PermErrors, and weak `+all` / `?all` qualifiers.
- **Email Auth & TLS Audit (`email_auth.py`)**: Audits MX, SPF, DMARC (`p=`, `sp=`, `pct=`, `rua=`), DKIM selectors (common defaults + `--selectors`), MTA-STS (`_mta-sts.<domain>`), and TLS certificate expiry.
- **Cutover Readiness & Diff Mode (`cutover.py`)**: Compares live DNS against a JSON cutover plan (`--plan`) or a target nameserver (`--live-compare`), flags live TTLs above threshold (`> 300s`), and catches missing MX/SPF/DMARC/A/AAAA records before flipping DNS.

---

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

---

## Usage Examples

### 1. Manage Multi-Client Inventory

```bash
dns-flightcheck client add acme-corp --notes "Tier 1 MSP client"
dns-flightcheck domain add acme-corp example.com
dns-flightcheck inventory list
```

### 2. Recursive SPF Analysis

```bash
dns-flightcheck spf example.com
dns-flightcheck spf example.com --json
```

### 3. Full Email Auth & TLS Audit (with Snapshot & Markdown Report)

```bash
dns-flightcheck audit example.com --save --md report.md
dns-flightcheck audit acme-corp --selectors selector1,selector2 --save
```

### 4. Time-Machine History & Diff

```bash
dns-flightcheck history example.com --limit 10
dns-flightcheck history example.com --diff
```

### 5. Pre-Cutover Readiness Check

```bash
dns-flightcheck cutover example.com --plan examples/sample_cutover_plan.json
dns-flightcheck cutover example.com --live-compare ns1.new-dns-provider.com --max-ttl 300
```

#### Sample Cutover Diff Output

```text
=== Cutover Flightcheck: example.com (plan) ===
TTL Threshold   : <= 300s
TTL Ready       : NO
Records In Sync : NO (cutover will change DNS)

TTL Readiness Warnings:
  [WARN] example.com (A) live TTL is 3600s (> 300s); lower TTL before cutover

Record Diff:
  [CHANGED] example.com A (live TTL 3600s)
      - 192.0.2.1  (in live, not in target)
      + 93.184.216.34  (in target, missing from live)
  [MATCH] example.com MX (live TTL 300s)
      = 10 aspmx.l.google.com
```

---

## Running Tests

```bash
pytest
```

All unit and integration tests mock network DNS and TLS calls so the suite runs deterministically offline.

## Security

See [SECURITY.md](SECURITY.md) for the threat model, security controls, known limits, and private vulnerability reporting.
