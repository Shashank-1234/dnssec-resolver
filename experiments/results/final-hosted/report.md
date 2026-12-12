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
| iterative | timeout | 10/10 | 10/10 | 1.258 |
| iterative | unreachable | 10/10 | 10/10 | 1.252 |
| iterative | missing_glue | 10/10 | 10/10 | 1.421 |
| iterative | servfail | 10/10 | 10/10 | 1.241 |
| iterative | truncated | 10/10 | 10/10 | 1.380 |
| iterative | all_failed | 0/10 | 10/10 | 0.358 |
| validating | timeout | 10/10 | 10/10 | 2.849 |
| validating | unreachable | 10/10 | 10/10 | 2.820 |
| validating | missing_glue | 10/10 | 10/10 | 2.947 |
| validating | servfail | 10/10 | 10/10 | 2.905 |
| validating | truncated | 10/10 | 10/10 | 3.245 |
| validating | all_failed | 0/10 | 10/10 | 0.391 |

Faults are injected immediately at the transport boundary. Handling latency excludes real timeout waits and cannot predict network recovery latency.

| Synthetic uncached signed-A workload | Successful / attempted | Median ms | p95 ms | Median queries |
|---|---:|---:|---:|---:|
| iterative | 50/50 | 0.982 | 1.022 | 2.0 |
| validating | 50/50 | 2.508 | 2.576 | 4.0 |

Median validation overhead (difference of medians): 1.525 ms. Signatures are prepared before timing; transport is in memory. These are local processing measurements, not live DNS latency.

Expected limitations: valid NSEC3 NXDOMAIN and NSEC3 unsigned-delegation fixtures fail closed. See deterministic.json for every expected and observed status.

| Live type | Exact RRset agreement | Protocol structure agreement | Reference-corroborated content | Reference unavailable |
|---|---:|---:|---:|---:|
| A | 95/105 (90.48%) | 103/105 (98.10%) | 95/105 (90.48%) | 1 |
| AAAA | 96/105 (91.43%) | 103/105 (98.10%) | 96/105 (91.43%) | 1 |
| MX | 103/105 (98.10%) | 103/105 (98.10%) | 103/105 (98.10%) | 1 |
| NS | 103/105 (98.10%) | 103/105 (98.10%) | 103/105 (98.10%) | 1 |
| TXT | 103/105 (98.10%) | 103/105 (98.10%) | 103/105 (98.10%) | 1 |
| CNAME | 103/105 (98.10%) | 103/105 (98.10%) | 103/105 (98.10%) | 1 |
| SOA | 100/105 (95.24%) | 103/105 (98.10%) | 100/105 (95.24%) | 1 |

Every domain/type attempt remains in the denominator. Protocol structure is a weaker check than content correctness. Unseen CDN or geographic answers remain indeterminate; a match in shape does not establish the RRset values.

Live security classification with all attempts in denominator: 6/10 (60.00%); independently labeled: 7; unlabeled: 3.

| Live mode | Successful / attempted | Successful median ms | Successful p95 ms | Mean queries, all attempts |
|---|---:|---:|---:|---:|
| iterative | 9/9 | 228.6434710000549 | 684.7344669999984 | 6.666666666666667 |
| validating | 6/9 | 402.04358100004356 | 646.891991000075 | 7 |
| reference | 9/9 | 22.497153000017533 | 31.304615999943053 | 1 |

Paired live validation overhead: -47.84928900005525 ms across 6/9 attempted pairs.

Neither client has a cache. Recursive server cache state is uncontrolled; repeated recursive requests are warm-eligible, not proven cache hits. Fresh iterative and remote recursive workloads are reported separately and never called a speedup. No cold-recursive or cached-iterative metric is available.
