# Evaluation (scenario `office`, seed 27)

19 hosts, 240 minutes, 34800 events. Labels are synthetic; see docs/DETECTIONS.md for what each family looks for.

Incident recall (any family): **1.0**

| Incident | Source | Caught by | Expected family hit |
|---|---|---|---|
| beacon | 192.0.2.41 | beacon_periodicity, signature | yes |
| port_scan | 192.0.2.23 | baseline_anomaly, ml_anomaly, signature | yes |
| dns_tunnel | 192.0.2.27 | dns_tunnel, ml_anomaly | yes |
| dga_nxdomain | 192.0.2.35 | ml_anomaly, nxdomain_burst | yes |
| exfil_upload | 192.0.2.29 | beacon_periodicity, ml_anomaly, upload_volume | yes |
| legacy_tls | 192.0.2.38 | beacon_periodicity, tls_legacy | yes |

| Family | Detections | On an incident | On a benign look-alike | Unmatched | Precision |
|---|---|---|---|---|---|
| signature | 3 | 3 | 0 | 0 | 1.0 |
| baseline_anomaly | 1 | 1 | 0 | 0 | 1.0 |
| beacon_periodicity | 3 | 3 | 0 | 0 | 1.0 |
| dns_tunnel | 1 | 1 | 0 | 0 | 1.0 |
| nxdomain_burst | 1 | 1 | 0 | 0 | 1.0 |
| tls_legacy | 1 | 1 | 0 | 0 | 1.0 |
| upload_volume | 1 | 1 | 0 | 0 | 1.0 |
| ml_anomaly | 18 | 4 | 1 | 13 | 0.222 |

Window ranking (window belongs to a labelled port scan, DNS tunnel, NXDOMAIN burst or upload):

| Subset | Windows | Positives | IF AP | MAD AP | IF recall@thr | MAD recall@thr | IF flagged | MAD flagged |
|---|---|---|---|---|---|---|---|---|
| all_windows | 4336 | 20 | 0.4901 | 0.473 | 0.85 | 0.6 | 36 | 24 |
| held_out | 1734 | 11 | 0.8221 | 1.0 | 0.727 | 1.0 | 12 | 11 |

Timing on the machine that ran it: import 3.43 s (10133 events/s), features and rules 1.02 s, training 0.51 s, scoring and correlation 1.29 s.
