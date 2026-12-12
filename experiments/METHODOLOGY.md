# Experimental methodology and implementation audit

## Scope and reproducibility

Audited every source file in original commit
`330283e3af06e9dbaf77fa46a1824cfb21c49c0c`: mydig.py, dnssec.py,
benchmark.py, requirements.txt, README.md, and .gitignore. The original PNG is a
presentation artifact, not independently auditable raw data. No AGENTS.md was
present in the repository tree. Dependencies are pinned in requirements.txt.

Run commands are in README.md. All scripts run from the repository root.
Local results record Python, dnspython, cryptography, OS, source/dataset hashes,
and fixture clock. Exact timing varies across machines. The fixed fixture clock
is 1800000000 Unix seconds; it is used only during tests. Live validation uses
actual current time and the production anchor constants.

## Findings and changes

- Original root/child authentication checked for a matching DS key but then
  verified the DNSKEY RRset with *any* key in that untrusted RRset. An attacker
  could include the trusted public key and sign with a different injected key.
  Root and child RRsets now require a signature from the matching-key subset;
  only afterward is the complete authenticated key set used for ordinary data.
- Missing DS alone previously meant unsigned. Now an exact, signed parent NSEC
  at the delegation must contain NS and exclude DS/SOA. Stripped DS fails closed.
- Original NXDOMAIN accepted any signed NSEC/NSEC3. NSEC now checks signed SOA,
  zone ownership, canonical name intervals, closest-encloser evidence from NSEC
  owners/endpoints and their ancestors, query and wildcard nonexistence,
  existing names/empty nonterminals, delegation boundaries, and DNAME boundaries.
  NSEC3 has no proof implementation and is rejected even with valid signatures.
- Signature verification enforces the authenticated zone as signer, owner scope,
  covered type, and label count. Wildcard expansion requires proofs that this
  implementation does not implement, so it fails closed.
- CNAME loops and non-progressing delegations now have explicit bounds.
  Iterative visit keys include qtype, so missing-glue A lookups do not collide
  with a different requested type. NXDOMAIN after a CNAME is a failure outcome,
  not a successful partial answer.
- Iterative answers must match the current owner and requested type; terminal
  answers and CNAMEs must be authoritative. NODATA requires authoritative SOA.
  Referrals must progress within the current zone toward the query.
- Glue is restricted to listed NS owners within the responding parent zone.
  Root referrals can therefore bootstrap .com using gtld-servers.net addresses.
  Hosts outside the parent zone are resolved independently; unrelated additional A records are ignored.
- SERVFAIL/REFUSED and transport errors try alternate servers. Truncated UDP
  retries over TCP in both resolver paths, including root-key retrieval.
- Removed failure-filtered five-domain averages and zero-height missing-data
  bars. benchmark.py now invokes a structured experiment that retains failures.
  Removed undocumented README latency claims. Added the crypto dependency.

These are targeted correctness changes; no resolver cache, NSEC3 validator,
general DNSSEC record-type API, or replacement architecture was added.

## Experiment 1: live resolution correctness

`domains.csv` has 105 unique domains in seven named groups, 15 per group:
large services, networking/security, education, public institutions, open
source, country-code registries, and aliases/negative controls. Selection was
fixed before observing results and is purposive, not a random population
sample. Includes seven categories of TLDs/organizations, www aliases, and two
negative controls. Names can change or stop existing; none are silently replaced.

Each domain is queried for A, AAAA, MX, NS, TXT, CNAME, and SOA, totaling 735
custom resolutions. A fresh iterative traversal starts at the root for every
query. Three recursive reference queries to Google Public DNS (8.8.8.8) follow
each custom attempt. The reference is configurable; it is a trusted comparison
service, not a proof of global truth. All queries and errors, including server,
qname, qtype, transport, response wire bytes, and elapsed time, are retained.
Timeout and whole-resolution bounds are recorded in metadata. TCP retries count
as additional queries. NS-address lookups and DNSKEY/DS traffic are counted.

Three separate metrics share the complete domain/type denominator:

1. Exact semantic RRset agreement: same status and records in at least one
   reference sample. TTL, ordering, owner case, and canonical embedded DNS name
   case are ignored; RRSIGs are excluded from the non-validating comparison.
2. Protocol-structure agreement: matching NOERROR/NXDOMAIN, syntactically valid
   bounded CNAME traversal, requested type at the terminal owner when present,
   and a matching terminal owner. This is **not content correctness**.
3. Reference-corroborated content: structure agrees and every custom record
   occurs in the union of reference observations. Negative outcomes require
   reference status agreement. This handles observed rotation but does not
   prove every geographically different valid answer.

Unseen CDN/load-balancing/geographic differences are marked
`indeterminate_or_disagreement`, not automatically incorrect or correct.
Reference-unavailable and custom-error cases score zero and remain in the
complete denominator; summaries distinguish these causes. There is no
post-hoc exclusion of inconvenient domains. Do not substitute the weaker
structure metric for resume resolution correctness. Valid CNAME terminal paths
may differ across reference samples and remain indeterminate.

`results/local-restricted/live-resolution.jsonl.gz` contains the local raw
attempts (gzip-compressed JSON Lines). Outbound sockets returned permission
errors; all 735 custom/reference comparisons are unmeasurable. The reported
0/105 agreement per type is failed-attempt accounting, not measured resolver
accuracy. These results cannot fill the live resume correctness placeholder.
The report states this explicitly. Decompress with `gzip -dc FILE`.

The hosted runner records two connectivity probes in preflight.json. If neither
responds it selects 0.02-second query timeouts and a 0.05-second whole-resolution
budget, still executing every domain/type. Otherwise it uses 0.5 and 5 seconds.
A failed probe does not prove a network policy block, so the report must be
interpreted with the raw errors and bounds. Tight budgets can cause failures.

## Experiment 2: DNSSEC classification

32 named synthetic scenarios use reproducible ECDSA P-256 keys and actual
DNSKEY, DS, RRSIG, SOA, NSEC, and NSEC3 records. Test-only private keys and
injected root anchors are intentionally public and never used as live anchors.
Wire responses are serialized and parsed; cryptographic verification is real.
Signatures are constructed in fixture preparation, outside performance timing.
Only transport and the validation clock are replaced.

Expected labels are scenario specifications, not hardcoded observed results.
The suite executes the real resolver entry point. It covers valid signatures,
unsigned delegations, expired/not-yet-valid signatures, answer/DS/CNAME/NSEC
mutation, wrong signers, DS mismatch, untrusted root and child signers, stripped
DS, missing signatures, signed CNAME traversal/loops, valid NSEC denial, irrelevant
and incomplete denial records, empty nonterminals, delegation boundaries, valid
NSEC3 denial, irrelevant NSEC3, and opt-out rejection.

- Overall classification accuracy: exact expected status / all 32 cases.
- Bogus rejection: explicit `failed` / all 26 bogus cases. Exceptions do not
  count as successful classification or clean rejection.
- False acceptance: bogus cases returned `verified`, `not_supported`, or
  `nxdomain` / all 26 bogus cases.
- False rejection: legitimate cases returned neither an accepted secure,
  insecure, nor authenticated-negative classification / all six legitimate
  cases. Overall classification additionally penalizes wrong accepted statuses.

The valid NSEC3 denial and NSEC3 insecure-delegation cases currently fail closed.
They remain in the accuracy and false-rejection denominators. Known unsupported
cases are explicit in the experiment exit criteria; an unexpected regression
in another case fails the command. These are regression coverage metrics, not
an estimate of real-world DNSSEC accuracy or a security certification.

Ten real domains are also queried in live-security.json, including signed and
unsigned candidates, dnssec-failed.org, a negative name, and www aliases. Expected
secure/NXDOMAIN labels require the reference AD bit; an unsigned candidate is
not automatically labeled insecure from AD absence. The deliberate broken-domain
control is labeled bogus only if normal validation returns SERVFAIL and CD=1
returns NOERROR. Other outcomes remain unlabeled and still in the all-attempt
accuracy denominator. This avoids mislabeling network outages as bogus DNSSEC.
A broader live bogus/unsigned ground truth is unavailable; do not combine those
rows with deterministic rejection percentages. Live CNAME candidates are not
assumed to remain CNAMEs; raw records show what was actually served.

For a historical comparison, create an original checkout and run
`python -m experiments.baseline /path/to/original-checkout`.
Locally the baseline files came from the exact original GitHub revision.
The same fixture inputs and expected labels were used before/after; a two-second
execution budget bounds old recursive loops. Baseline results are in baseline.json.
They measure this synthetic suite, not a claim about historical production attacks.

## Experiment 3: fault tolerance

For each resolver path, ten trials of five recoverable scenarios inject timeout,
unreachable first nameserver, absent glue, SERVFAIL first nameserver, and UDP TC
requiring TCP. A sixth scenario makes all upstream attempts fail (ten trials).
The intended outcome is declared separately from the observed result. Raw rows
include every attempted query and whether the injection fired.

Recovery success uses all 50 recoverable trials per path; all-upstream-failed
trials are not recoverable and are separately included in 60-trial expected
success/failure correctness. The aggregate 100/100 recovery count spans both
paths and is **not 100 independent scenarios**. Failures are raised immediately
at the DNS transport boundary. Timings measure local handling, not actual
network timeout waits or recovery latency under packet loss. This tests policy
and control flow, not kernel sockets, retransmission timing, packet corruption,
or production fault rates. Missing-glue fixtures isolate address lookup and do
not represent every cyclic or mixed-glue delegation layout.

## Experiment 4: performance

Both clients have no cache. Synthetic signed-A resolutions use the same two-zone
fixture and 50 fresh invocations per mode; outputs include median, nearest-rank
p95, success/attempt counts, and query counts. Fixture signing is not timed.
Local validation overhead is the difference of these local-processing medians.
It does not represent Internet RTT or a speed advantage over another resolver.

Live performance uses the same three domains, A qtype, three repetitions per
mode, and alternating order. Each mode records failure-inclusive query counts,
all-attempt medians and success-conditioned median/p95 latencies with success
and attempt counts. Validation overhead uses successful same-domain/trial
iterative and validated pairs, records the complete attempted-pair count, and
remains unavailable when no pair succeeds. Nine samples per mode provide only
a coarse p95 (the maximum under nearest rank), not a stable tail estimate.

Recursive upstream cache state cannot be flushed or verified: these are
cache-uncontrolled/warm-eligible requests, not measured cache hits. No cached
iterative or demonstrably cold recursive workload exists here. Therefore no
cold-vs-cached speedup or performance-improvement claim is made. Local restricted
live latency is time-to-error and is never presented as resolution latency.

## Limitations and standards

NSEC3, authenticated NODATA in the validating resolver, wildcard/DNAME expansion,
IPv6 nameserver transport, automatic RFC 5011 anchor maintenance, mixed-glue
recovery, retrying every server after cryptographically invalid child data,
and complete RFC edge cases are not implemented or exhaustively tested.
The DNSSEC API resolves A and returns the first address; it does not expose a
complete validated RRset. Insecure classification stops at the authenticated
insecure delegation; it is not a successful unsigned A lookup.
The live matrix separately exercises generic non-validating record types.
No claim of full DNSSEC compliance, comprehensive security, scalability,
production readiness, or population-representative accuracy is supported.

Standards consulted: [RFC 4035, validation](https://www.rfc-editor.org/rfc/rfc4035)
and [RFC 5155, NSEC3 proofs](https://www.rfc-editor.org/rfc/rfc5155).
Anchor provenance: [IANA trust-anchor information](https://www.iana.org/dnssec/files)
and [normative XML location](https://data.iana.org/root-anchors/root-anchors.xml).
The existing pinned digest values were retained; no automatic anchor-fetch or
XML/CMS verification was implemented. Review anchors before future live runs.

## Initial hosted run and follow-up

The first hosted run (commit af4c9fc28777f359fc82187b332c0097d88a27e4,
[run 48907654569](https://github.com/Shashank-1234/dnssec-resolver/actions/runs/48907654569))
completed all 735 live comparisons but exposed overly strict glue scoping:
using the child zone for root referrals rejected .com bootstrap addresses under
.net. The original report is preserved in results/initial-hosted/report.md;
[its complete raw artifact](https://github.com/Shashank-1234/dnssec-resolver/actions/runs/48907654569/artifacts/16588982795)
records every failed attempt. A focused root-bootstrap regression test and a
parent-zone glue filter address this issue. The branch was amended to retain
one commit. Both run reports remain evidence; do not select only successful
measurements from either run. Resume bullets continue to use deterministic
results unless a subsequent full live run provides defensible content agreement.

## Final hosted measurement

[Run 48924531312](https://github.com/Shashank-1234/dnssec-resolver/actions/runs/48924531312)
passed all 14 regressions and the deterministic command, then completed every
live comparison after the glue correction. Exact agreement was 703/735 (95.65%)
and protocol structure 721/735 (98.10%). The final report has each type's exact
numerator/denominator. Raw JSON/JSONL and DNS wire responses remain in the
[complete artifact](https://github.com/Shashank-1234/dnssec-resolver/actions/runs/48924531312/artifacts/16595517414).
results/final-hosted/provenance.json records the measured revision, artifact SHA256,
and retention expiry. The final commit amendment adds reports/documentation only;
no measured resolver or experiment code changed after this run.

Live security confirmed 6/10 attempted classifications, with only seven
independently labelable. Three unlabeled attempts are not silently discarded or
called known incorrect responses. Keep coverage distinct from accuracy among
labeled cases and from the deterministic security accuracy.

The paired live validation overhead was -47.85 ms over 6/9 attempted pairs,
while successful-run medians were 228.64 ms iterative, 402.04 ms validating,
and 22.50 ms recursive. Different successful subsets, round-trip variability,
small sample size, and uncontrolled upstream caching prevent any speedup claim.
This negative paired delta is reported as observed noise, not an improvement.

Archived local metadata used CRLF CSV bytes; GitHub's text upload normalized
the dataset to LF. Domain/type inputs are identical. Each run records the hash
of the exact dataset bytes it read; differing newline hashes are not changes
in selected domains. The final hosted data uses the committed LF dataset.
