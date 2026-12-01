# Cutover Readiness Report: `example.com`

- **Mode:** `plan`
- **TTL Threshold:** `<= 300s`
- **TTL Ready:** YES
- **Records In Sync:** NO

## Record Diff

| FQDN | Type | Status | Live | Target |
| --- | --- | --- | --- | --- |
| `example.com` | `A` | `CHANGED` | `104.20.23.154<br>172.66.147.243` | `93.184.216.34` |
| `example.com` | `AAAA` | `CHANGED` | `2606:4700:10::6814:179a<br>2606:4700:10::ac42:93f3` | `2606:2800:220:1:248:1893:25c8:1946` |
| `example.com` | `MX` | `CHANGED` | `0 ` | `10 aspmx.l.google.com` |
| `example.com` | `TXT` | `CHANGED` | `_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9<br>v=spf1 -all` | `v=spf1 include:_spf.google.com ~all` |
| `www.example.com` | `CNAME` | `MISSING` | `_none_` | `example.com` |
| `_dmarc.example.com` | `TXT` | `CHANGED` | `v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s` | `v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@example.com` |
