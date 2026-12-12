"""Generate reviewable tables directly from experimental results."""
import argparse
import json
from pathlib import Path


def fmt(r):
    return f"{r['numerator']}/{r['denominator']} ({r['percent']:.2f}%)" if r['denominator'] else 'N/A (0 cases)'


def generate(root):
    deterministic_root = root if (root/'deterministic-summary.json').exists() else root.parent
    d = json.loads((deterministic_root/'deterministic-summary.json').read_text())
    lines=['# Measured results', '', 'Generated from raw result summaries; deterministic and live experiments are separate.', '',
           '| Deterministic metric | Result |','|---|---:|']
    for title,k in [('DNSSEC classification accuracy','classification'),('Bogus rejection','bogus_rejection'),
                    ('False acceptance of bogus','false_acceptance'),('False rejection of legitimate','false_rejection'),
                    ('Tested record types','types')]:
        lines.append(f'| {title} | {fmt(d[k])} |')
    for mode in ('iterative','validating'):
        lines.append(f"| {mode}: recoverable fault trials | {fmt(d['fault_recovery'][mode])} |")
        lines.append(f"| {mode}: expected success/failure outcomes | {fmt(d['fault_detection'][mode])} |")
    raw=json.loads((deterministic_root/'deterministic.json').read_text())
    lines += ['', 'Repeated fault trials reuse five scenarios; repetitions are not distinct bugs or independent statistical samples.', '',
              '| Mode | Fault | Recovery successes / attempts | Expected outcome correct / attempts | Median local handling ms |',
              '|---|---|---:|---:|---:|']
    import statistics
    for mode in ('iterative','validating'):
        for fault in ('timeout','unreachable','missing_glue','servfail','truncated','all_failed'):
            selected=[r for r in raw['faults'] if r['mode']==mode and r['fault']==fault]
            lines.append(f"| {mode} | {fault} | {sum(r['success'] for r in selected)}/{len(selected)} | "
                         f"{sum(r['correct'] for r in selected)}/{len(selected)} | "
                         f"{statistics.median(r['elapsed_ms'] for r in selected):.3f} |")
    lines += ['', 'Faults are injected immediately at the transport boundary. Handling latency excludes real timeout waits and cannot predict network recovery latency.', '',
              '| Synthetic uncached signed-A workload | Successful / attempted | Median ms | p95 ms | Median queries |',
              '|---|---:|---:|---:|---:|']
    for mode in ('iterative','validating'):
        p=d['performance'][mode]
        lines.append(f"| {mode} | {p['successes']}/{p['attempts']} | {p['median_ms']:.3f} | {p['p95_ms']:.3f} | {p['median_queries']} |")
    lines += ['', f"Median validation overhead (difference of medians): {d['performance']['median_validation_overhead_ms']:.3f} ms. "
              'Signatures are prepared before timing; transport is in memory. These are local processing measurements, not live DNS latency.', '',
              'Expected limitations: valid NSEC3 NXDOMAIN and NSEC3 unsigned-delegation fixtures fail closed. See deterministic.json for every expected and observed status.']
    live_path=root/'live-summary.json'
    if live_path.exists():
        s=json.loads(live_path.read_text())
        lines += ['', '| Live type | Exact RRset agreement | Protocol structure agreement | Reference-corroborated content | Reference unavailable |',
                  '|---|---:|---:|---:|---:|']
        for kind,m in s['resolution'].items():
            lines.append(f"| {kind} | {fmt(m['exact'])} | {fmt(m['protocol_structural'])} | {fmt(m['corroborated'])} | {m['outcomes']['reference_unavailable']} |")
        lines += ['', 'Every domain/type attempt remains in the denominator. Protocol structure is a weaker check than content correctness. '
                  'Unseen CDN or geographic answers remain indeterminate; a match in shape does not establish the RRset values.', '',
                  f"Live security classification with all attempts in denominator: {fmt(s['security']['classification'])}; "
                  f"independently labeled: {s['security']['independently_labeled']}; unlabeled: {s['security']['unlabeled']}.", '',
                  '| Live mode | Successful / attempted | Successful median ms | Successful p95 ms | Mean queries, all attempts |',
                  '|---|---:|---:|---:|---:|']
        for mode in ('iterative','validating','reference'):
            p=s['performance'][mode]
            lines.append(f"| {mode} | {p['successes']}/{p['attempts']} | {p['successful_latency_median_ms']} | {p['successful_latency_p95_ms']} | {p['mean_queries_all_attempts']} |")
        p=s['performance']['paired_validation_overhead']
        lines += ['', f"Paired live validation overhead: {p['median_ms']} ms across {p['successful_pairs']}/{p['attempted_pairs']} attempted pairs.", '',
                  'Neither client has a cache. Recursive server cache state is uncontrolled; repeated recursive requests are warm-eligible, '
                  'not proven cache hits. Fresh iterative and remote recursive workloads are reported separately and never called a speedup. '
                  'No cold-recursive or cached-iterative metric is available.']
        if all(m['outcomes']['reference_unavailable']==m['exact']['denominator'] for m in s['resolution'].values()):
            lines += ['', '**All reference queries were unavailable. Live correctness is unmeasurable here; the zero agreement rates describe failed attempts, not resolver accuracy.**']
    (root/'report.md').write_text('\n'.join(lines)+'\n')
    print('\n'.join(lines))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path,nargs='?',default=Path('experiments/results'))
    generate(p.parse_args().root)
