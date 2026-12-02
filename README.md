# dns-flightcheck

[![CI](https://github.com/Kaathihan/dns-flightcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/dns-flightcheck/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/dns-flightcheck/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/dns-flightcheck/actions/workflows/codeql.yml)

Multi-client DNS, email authentication, and pre-cutover CLI for MSPs.

Audits MX, SPF, DMARC, DKIM, MTA-STS, and TLS certificate expiry; recursively walks RFC 7208 SPF records to catch 10-lookup PermErrors, include loops, and weak `+all`/`?all` qualifiers; stores historical snapshots in SQLite (`~/.dns-flightcheck/state.db` or `--db`); and diffs live DNS against a cutover plan or target nameserver before flipping delegation.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="dns-flightcheck terminal preview" src="assets/hero-light.svg" width="880">
</picture>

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

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate && pip install -e ".[dev]"
```

## Usage

Manage client inventory and check recursive RFC 7208 SPF lookups:

```bash
dns-flightcheck client add acme-corp --notes "Tier 1 MSP client"
dns-flightcheck domain add acme-corp example.com
dns-flightcheck inventory list
dns-flightcheck spf example.com
dns-flightcheck spf example.com --json
```

Run a full email auth and TLS audit, save a snapshot, and export Markdown:

```bash
dns-flightcheck audit example.com --save --md report.md
dns-flightcheck audit acme-corp --selectors selector1,selector2 --save
```

Inspect history and diff against earlier snapshots (pass `--db` to override the SQLite path):

```bash
dns-flightcheck history example.com --limit 10
dns-flightcheck history example.com --diff
```

Check pre-cutover TTL readiness and record diffs against a plan or target nameserver:

```bash
dns-flightcheck cutover example.com --plan examples/sample_cutover_plan.json
dns-flightcheck cutover example.com --live-compare ns1.new-dns-provider.com --max-ttl 300
```

## Examples

- [`examples/demo.sh`](examples/demo.sh) (Bash demo into a temporary directory)
- [`examples/demo.ps1`](examples/demo.ps1) (PowerShell equivalent)
- [`examples/sample_cutover_plan.json`](examples/sample_cutover_plan.json) (sample cutover plan)
- [`examples/sample-cutover-report.md`](examples/sample-cutover-report.md) (generated Markdown cutover report)

## Tests & Security

```bash
.venv/bin/pytest -q
```

12 tests (network DNS and TLS calls are mocked so the suite runs offline).

See [SECURITY.md](SECURITY.md) for the threat model, controls, known limits, and vulnerability reporting.
