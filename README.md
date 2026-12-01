# dns-flightcheck

[![CI](https://github.com/Kaathihan/dns-flightcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/dns-flightcheck/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/dns-flightcheck/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/dns-flightcheck/actions/workflows/codeql.yml)

**Multi-Client DNS, Email Auth & Cutover Time-Machine CLI for MSPs.**

`dns-flightcheck` helps Managed Service Providers (MSPs) and systems engineers audit client domains, catch RFC 7208 SPF lookup-limit failures before they break mail delivery, track historical DNS/email-auth snapshots in SQLite, and validate pre-cutover TTL readiness and record diffs before flipping nameservers.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="dns-flightcheck terminal preview" src="assets/hero-light.svg" width="880">
</picture>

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

## Field Use Cases

### 1. Pre-Cutover Nameserver Migration Readiness
- **Scenario:** An MSP is migrating a client domain to a new DNS provider over the weekend and must ensure TTLs are lowered and no MX/SPF/DMARC records are dropped during the cutover.
- **Command:** `dns-flightcheck cutover example.com --live-compare ns1.new-dns-provider.com --max-ttl 300`
- **Outcome:** Flags any live records with TTLs above `300s` and prints a record-by-record diff against the target nameserver before nameserver delegation is changed.

### 2. Catching RFC 7208 SPF 10-Lookup PermErrors Before Mail Breaks
- **Scenario:** Marketing requests adding a new bulk-email vendor `include:` to an already crowded SPF record.
- **Command:** `dns-flightcheck spf example.com --json`
- **Outcome:** Recursively walks all `include:`, `redirect=`, `a`, `mx`, and `exists:` mechanisms, reports the exact lookup count against the RFC 7208 limit of 10, and flags loops or weak `+all` qualifiers.

### 3. Multi-Client Audit & Time-Machine Drift Investigation
- **Scenario:** A client reports sudden email deliverability drops and suspects an unauthorized DNS change earlier in the week.
- **Command:** `dns-flightcheck audit example.com --save --md report.md && dns-flightcheck history example.com --diff`
- **Outcome:** Audits MX, SPF, DMARC, DKIM, MTA-STS, and TLS expiry, saves a SQLite snapshot, and diffs against the previous known-good state to surface exact record changes.

---

## Runnable Examples

End-to-end runnable scripts and sample output are available in [`examples/`](examples/):

- [`examples/demo.sh`](examples/demo.sh) — Bash demo script (runs SPF check and cutover readiness diff into a temporary directory)
- [`examples/demo.ps1`](examples/demo.ps1) — Windows PowerShell equivalent
- [`examples/sample_cutover_plan.json`](examples/sample_cutover_plan.json) — Sample declarative cutover target plan
- [`examples/sample-cutover-report.md`](examples/sample-cutover-report.md) — Real generated Markdown cutover readiness report

```bash
./examples/demo.sh
```

---

## Running Tests

```bash
pytest
```

All unit and integration tests mock network DNS and TLS calls so the suite runs deterministically offline.

## Security

See [SECURITY.md](SECURITY.md) for the threat model, security controls, known limits, and private vulnerability reporting.
