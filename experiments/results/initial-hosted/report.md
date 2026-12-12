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
| iterative | timeout | 10/10 | 10/10 | 0.944 |
| iterative | unreachable | 10/10 | 10/10 | 0.945 |
| iterative | missing_glue | 10/10 | 10/10 | 1.088 |
| iterative | servfail | 10/10 | 10/10 | 0.979 |
| iterative | truncated | 10/10 | 10/10 | 1.056 |
| iterative | all_failed | 0/10 | 10/10 | 0.291 |
| validating | timeout | 10/10 | 10/10 | 2.152 |
| validating | unreachable | 10/10 | 10/10 | 2.095 |
| validating | missing_glue | 10/10 | 10/10 | 2.186 |
| validating | servfail | 10/10 | 10/10 | 2.178 |
| validating | truncated | 10/10 | 10/10 | 2.481 |
| validating | all_failed | 0/10 | 10/10 | 0.315 |

Faults are injected immediately at the transport boundary. Handling latency excludes real timeout waits and cannot predict network recovery latency.

| Synthetic uncached signed-A workload | Successful / attempted | Median ms | p95 ms | Median queries |
|---|---:|---:|---:|---:|
| iterative | 50/50 | 0.731 | 0.777 | 2.0 |
| validating | 50/50 | 1.881 | 1.919 | 4.0 |

Median validation overhead (difference of medians): 1.150 ms. Signatures are prepared before timing; transport is in memory. These are local processing measurements, not live DNS latency.

Expected limitations: valid NSEC3 NXDOMAIN and NSEC3 unsigned-delegation fixtures fail closed. See deterministic.json for every expected and observed status.

| Live type | Exact RRset agreement | Protocol structure agreement | Reference-corroborated content | Reference unavailable |
|---|---:|---:|---:|---:|
| A | 51/105 (48.57%) | 51/105 (48.57%) | 51/105 (48.57%) | 1 |
| AAAA | 52/105 (49.52%) | 52/105 (49.52%) | 52/105 (49.52%) | 1 |
| MX | 51/105 (48.57%) | 51/105 (48.57%) | 51/105 (48.57%) | 1 |
| NS | 51/105 (48.57%) | 51/105 (48.57%) | 51/105 (48.57%) | 1 |
| TXT | 49/105 (46.67%) | 49/105 (46.67%) | 49/105 (46.67%) | 1 |
| CNAME | 51/105 (48.57%) | 51/105 (48.57%) | 51/105 (48.57%) | 1 |
| SOA | 50/105 (47.62%) | 51/105 (48.57%) | 50/105 (47.62%) | 1 |

Every domain/type attempt remains in the denominator. Protocol structure is a weaker check than content correctness. Unseen CDN or geographic answers remain indeterminate; a match in shape does not establish the RRset values.

Live security classification with all attempts in denominator: 2/10 (20.00%); independently labeled: 7; unlabeled: 3.

| Live mode | Successful / attempted | Successful median ms | Successful p95 ms | Mean queries, all attempts |
|---|---:|---:|---:|---:|
| iterative | 3/9 | 81.34898199978124 | 83.88651900031618 | 241.55555555555554 |
| validating | 0/9 | None | None | 238.11111111111111 |
| reference | 9/9 | 5.4893449996598065 | 192.66192399982174 | 1 |

Paired live validation overhead: None ms across 0/9 attempted pairs.

Neither client has a cache. Recursive server cache state is uncontrolled; repeated recursive requests are warm-eligible, not proven cache hits. Fresh iterative and remote recursive workloads are reported separately and never called a speedup. No cold-recursive or cached-iterative metric is available.
