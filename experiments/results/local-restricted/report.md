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

| Live type | Exact RRset agreement | Protocol structure agreement | Reference-corroborated content | Reference unavailable |
|---|---:|---:|---:|---:|
| A | 0/105 (0.00%) | 0/105 (0.00%) | 0/105 (0.00%) | 105 |
| AAAA | 0/105 (0.00%) | 0/105 (0.00%) | 0/105 (0.00%) | 105 |
| MX | 0/105 (0.00%) | 0/105 (0.00%) | 0/105 (0.00%) | 105 |
| NS | 0/105 (0.00%) | 0/105 (0.00%) | 0/105 (0.00%) | 105 |
| TXT | 0/105 (0.00%) | 0/105 (0.00%) | 0/105 (0.00%) | 105 |
| CNAME | 0/105 (0.00%) | 0/105 (0.00%) | 0/105 (0.00%) | 105 |
| SOA | 0/105 (0.00%) | 0/105 (0.00%) | 0/105 (0.00%) | 105 |

Every domain/type attempt remains in the denominator. Protocol structure is a weaker check than content correctness. Unseen CDN or geographic answers remain indeterminate; a match in shape does not establish the RRset values.

Live security classification with all attempts in denominator: 0/10 (0.00%); independently labeled: 0; unlabeled: 10.

| Live mode | Successful / attempted | Successful median ms | Successful p95 ms | Mean queries, all attempts |
|---|---:|---:|---:|---:|
| iterative | 0/9 | None | None | 13 |
| validating | 0/9 | None | None | 13 |
| reference | 0/9 | None | None | 1 |

Paired live validation overhead: None ms across 0/9 attempted pairs.

Neither client has a cache. Recursive server cache state is uncontrolled; repeated recursive requests are warm-eligible, not proven cache hits. Fresh iterative and remote recursive workloads are reported separately and never called a speedup. No cold-recursive or cached-iterative metric is available.

**All reference queries were unavailable. Live correctness is unmeasurable here; the zero agreement rates describe failed attempts, not resolver accuracy.**
