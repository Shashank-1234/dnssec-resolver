# Iterative DNS and DNSSEC resolver

Python iterative DNS resolution with CNAME traversal, nameserver failover, and
UDP-to-TCP fallback. Seven record types are exercised by deterministic tests:
A, AAAA, MX, NS, TXT, CNAME, and SOA. Queries use IPv4 nameserver transport.

The DNSSEC A resolver authenticates the root DNSKEY RRset against pinned IANA
DS anchors, authenticates child DNSKEY RRsets using only DS-matching keys,
verifies answer/CNAME signatures, and supports conservative NSEC denial proofs.
It fails closed for NSEC3, wildcard expansion, and unsupported negative cases.
This is an educational implementation with known limitations, not a claim of
full RFC compliance or production readiness.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python mydig.py www.example.com A
python dnssec.py cloudflare.com
```

Reproduce the deterministic suite and measurements:

```sh
python -m unittest tests.test_regressions -v
python -m experiments.deterministic
python -m experiments.report
```

Run the full live experiment on a network permitting outbound UDP/TCP 53:

```sh
python benchmark.py --out experiments/results/my-live-run
python -m experiments.deterministic --out experiments/results/my-live-run
python -m experiments.report experiments/results/my-live-run
```

See [methodology and implementation changes](experiments/METHODOLOGY.md),
[final live and deterministic results](experiments/results/final-hosted/report.md), and
[resume metrics and bullets](experiments/RESUME.md).
The live dataset contains 105 fixed domains and 735 domain/type combinations.
Every failed attempt remains in the denominator. Archived restricted-environment
results have no usable reference responses and cannot establish live accuracy.

[GitHub Actions](.github/workflows/measure.yml) runs the same experiments on the
`resume-measurements` branch and publishes raw results and a generated report
as the `resolver-measurements` artifact. Its live results must be reviewed before
using a live correctness or performance claim. The historical plot is retained
only as an original repository artifact; its failure-filtered numbers are superseded.

Final hosted run: 703/735 exact reference matches (95.65%) across 105 domains and
seven record types. Protocol structure agreed in 721/735 (98.10%); this weaker
check does not establish content accuracy. See the report and raw artifact link
for all failures, disagreements, and performance limitations.
