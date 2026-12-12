# Measured results

Generated from raw result summaries; deterministic and live experiments are separate.

| Deterministic metric | Result |
|---|---:|
| DNSSEC classification accuracy | 30/32 (93.75%) |
| Bogus rejection | 26/26 (100.00%) |
| False acceptance of bogus | 0/26 (0.00%) |
| False rejection of legitimate | 2/6 (33.33%) |
| Tested record types | 7/7 (100.00%) |
| iterative: recoverable fault trials | 50/50 (100.00%) |
| iterative: expected success/failure outcomes | 60/60 (100.00%) |
| validating: recoverable fault trials | 50/50 (100.00%) |
| validating: expected success/failure outcomes | 60/60 (100.00%) |

Repeated fault trials reuse five scenarios; repetitions are not distinct bugs or independent statistical samples.

| Mode | Fault | Recovery successes / attempts | Expected outcome correct / attempts | Median local handling ms |
|---|---|---:|---:|---:|
| iterative | timeout | 10/10 | 10/10 | 0.723 |
| iterative | unreachable | 10/10 | 10/10 | 0.647 |
| iterative | missing_glue | 10/10 | 10/10 | 0.775 |
| iterative | servfail | 10/10 | 10/10 | 0.695 |
| iterative | truncated | 10/10 | 10/10 | 0.810 |
| iterative | all_failed | 0/10 | 10/10 | 0.209 |
| validating | timeout | 10/10 | 10/10 | 1.683 |
| validating | unreachable | 10/10 | 10/10 | 1.747 |
| validating | missing_glue | 10/10 | 10/10 | 1.757 |
| validating | servfail | 10/10 | 10/10 | 1.612 |
| validating | truncated | 10/10 | 10/10 | 1.738 |
| validating | all_failed | 0/10 | 10/10 | 0.247 |

Faults are injected immediately at the transport boundary. Handling latency excludes real timeout waits and cannot predict network recovery latency.

| Synthetic uncached signed-A workload | Successful / attempted | Median ms | p95 ms | Median queries |
|---|---:|---:|---:|---:|
| iterative | 50/50 | 0.510 | 0.589 | 2.0 |
| validating | 50/50 | 1.418 | 1.718 | 4.0 |

Median validation overhead (difference of medians): 0.908 ms. Signatures are prepared before timing; transport is in memory. These are local processing measurements, not live DNS latency.

Expected limitations: valid NSEC3 NXDOMAIN and NSEC3 unsigned-delegation fixtures fail closed. See deterministic.json for every expected and observed status.
