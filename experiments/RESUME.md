# Resume claims supported by measurements

Keep deterministic and live scope explicit. The final hosted run measured exact
reference agreement across all 735 lookups; the local restricted run could not
reach the network. Do not substitute protocol structure for content correctness.
The final report is [results/final-hosted/report.md](results/final-hosted/report.md).
Raw records and response wire bytes are in the linked GitHub Actions artifact;
[provenance](results/final-hosted/provenance.json) records its hash and expiry.

| Requested placeholder | Value / availability | Supporting evidence |
|---|---|---|
| DNS record types N | 7 tested: A, AAAA, MX, NS, TXT, CNAME, SOA | deterministic.json: record_types; 7/7 |
| Resolution domains N | 105 fixed domains, 735 domain/type attempts | domains.csv; local-restricted/live-resolution.jsonl.gz |
| Live resolution X | Exact reference agreement: 703/735 = 95.65% across all seven types and 105 domains; A alone 95/105 = 90.48%. This is agreement, not absolute correctness. | final-hosted/live-summary.json; complete raw hosted artifact |
| Protocol structure | 721/735 = 98.10%; a weaker metric that does not prove record values | final-hosted/live-summary.json |
| DNSSEC cases N | 32 deterministic cases | deterministic.json: security |
| DNSSEC classification X | 30/32 = 93.75% | deterministic-summary.json: classification |
| Bogus/tampered rejection Y | 26/26 = 100% | deterministic-summary.json: bogus_rejection |
| False acceptance | 0/26 = 0% | deterministic-summary.json: false_acceptance |
| False rejection | 2/6 = 33.33% legitimate cases | deterministic-summary.json: false_rejection; valid NSEC3 cases |
| Recovery success X | 50/50 = 100% per path, five deterministic recoverable scenarios repeated ten times | deterministic.json: faults; separate iterative and validating results |
| Failure-outcome correctness | 60/60 per path, including ten total-outage trials | deterministic-summary.json: fault_detection |
| Signed/unsigned/bogus/nonexistent correctness Y | 30/32 = 93.75%, synthetic suite only | deterministic-summary.json: classification |

Historical comparison on the same suite: 15/32 (46.875%) classification and
9/26 (34.615%) clean bogus rejection before fixes. Baseline false acceptance was
17/26 (65.38%). These suite-specific results are not security guarantees.

Recommended bullets (each under 35 words). They avoid unsupported live accuracy
and speedup claims:

- Built an iterative Python DNS resolver supporting seven record types, CNAME traversal, and nameserver failover; achieved 95.65% exact reference agreement across 735 lookups covering 105 domains, including failures in measurements.
- Implemented DNSSEC chain-of-trust validation using IANA root anchors, DS-matched DNSKEY authentication, and RRSIG verification; classified 30/32 deterministic cases correctly (93.75%) and rejected all 26 bogus cases, including tampered responses and untrusted signing keys.

The first bullet uses 703/735 exact comparisons in the final hosted run. Each
lookup is a complete domain/type resolution, not one DNS network packet. There
are 105 domains and seven tested record types. TTL and RR ordering are ignored,
and matching any of three reference samples counts as agreement. Keep all 735
attempts, including reference failures, in the denominator.

The structure numerator exceeds the content numerator by 18. Those additional
structure matches do not establish correct values. The 32 comparisons without
exact agreement include seven with unavailable reference results and 25
indeterminate/disagreeing results; they are not all proven resolver bugs.

Optional reliability alternative (29 words):

- Built an iterative Python DNS resolver supporting seven tested record types, CNAME traversal, and nameserver failover; automated fault injection demonstrated recovery in 50/50 trials across five simulated failure scenarios.

The 50 trials use the non-validating path; the validating path has another 50
successful trials. Repeated trials are not distinct failure modes. DNSSEC
classification includes two known legitimate NSEC3 false rejections.

Live DNSSEC produced six independently confirmed classifications out of ten
attempts, with seven independently labeled and three unlabeled. This is not the
same as deterministic 30/32 classification accuracy. Do not merge the two suites.
Live performance had 9/9 iterative, 6/9 validating, and 9/9 recursive successes;
the noisy paired validation delta is negative and is not evidence of a speedup.
The two recommended bullets avoid a latency or performance-improvement claim.
