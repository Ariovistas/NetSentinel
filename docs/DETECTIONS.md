# Detection families

Every detection stores its policy string (so a changed threshold is visible), its evidence links with a method
and confidence, the coverage of the minutes it covers, and a revision history. A detection is a lead for a person
to review, never a verdict: the console says "rare, not malicious" wherever a score is shown.

| Family | Policy (as stored) | What it looks for | Known look-alikes |
|---|---|---|---|
| `signature` | `corr-v1: group 5 min; community id +/-300 s; eve flow_id same sensor` | Suricata alerts with the same signature, source and 5-minute interval, joined to Zeek connections by Community ID | Test signatures, scanners you run yourself |
| `baseline_anomaly` | `robust-mad-v1: z>=6 and +10 over median; >=10 ok windows; ok coverage only` | A lab host's per-minute connections, ports or peers far above its own median (median/MAD) | Backups, patch nights, a new service |
| `beacon_periodicity` | `beacon-periodicity-v1: >=8 conns, 15 s..1 h median gap, >=80% gaps within 20%, dst used by <=2 lab hosts` | Regular check-ins from one host to a destination few other lab hosts use | Telemetry, sync clients, health checks. A destination many hosts use (an update CDN) is excluded on purpose |
| `dns_tunnel` | `dns-tunnel-v1: >=20 queries/10 min under one parent, first label >=30 chars, entropy >=3.5 bits` | Many long, random-looking first labels under one parent domain | CDNs and anti-virus lookups with hashed names |
| `nxdomain_burst` | `nxdomain-burst-v1: >=15 distinct NXDOMAIN names from one host in 5 min` | Bursts of failed lookups, typical of generated domains | Typos in a script, a misconfigured search domain |
| `tls_legacy` | `tls-legacy-v1: SSLv3/TLSv10/TLSv11 to a server used by <=2 lab hosts` | Old TLS versions to a rarely used server | Printers, old appliances |
| `upload_volume` | `upload-volume-v1: >=100 MB known orig bytes to one external address in 10 min, ratio >=20` | A host sending far more than it receives to one external address | Cloud backups, video uploads. Internal NAS backups are excluded because the destination is not external |
| `ml_anomaly` | `iforest-v1 model <id> threshold <t>` | Minutes the active Isolation Forest scores above its threshold (validation quantile 0.99) | Anything rare: expect most hits to be benign |

## Coverage rules

* Detections that depend on absence (the baseline, the model) only learn from and fire on minutes with `ok`
  coverage. A degraded minute (capture loss) or a minute with no data is never treated as "quiet".
* Each detection lists the coverage of the minutes it spans, so a reviewer can see when a beacon's series
  crossed a gap.
* Unknown byte counts stay unknown (`bytes_unknown`), they are never filled in as zero; the upload rule counts
  only known bytes and says how many connections had none.

## Explaining an ML hit

The forest gives no attribution, so NetSentinel shows the three inputs with the largest robust-scaled deviation
for the peak window (`largest_deviations`), the raw feature values, and any inputs that were imputed with the
training median. This explains the score; it does not prove the cause.

## Evidence links

| Method | Confidence | Meaning |
|---|---|---|
| `community_id` | `unique_candidate` / `ambiguous_candidate` | Zeek connection with the same Community ID within 300 s |
| `eve_flow_id` | `exact` | Suricata flow record with the alert's `flow_id` on the same sensor |
| `series_member` | `member` | A connection or query that is part of the series a rule measured |
| `window_member` | `member` | An event inside a scored window |
