"""Bounded live comparison. Run only where outbound UDP/TCP port 53 is allowed."""
import argparse
import csv
import hashlib
import json
import math
import platform
import signal
import socket
import statistics
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver
import cryptography
import dnssec
import mydig
from experiments.deterministic import rate

TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']
SECURITY_DOMAINS = [
    'cloudflare.com', 'dnssec.works', 'ietf.org', 'nic.cz', 'verisign.com',
    'google.com', 'github.com', 'dnssec-failed.org',
    'nonexistent-resume-test.cloudflare.com', 'www.ietf.org',
]


class BudgetExceeded(BaseException):
    pass


@contextmanager
def budget(seconds):
    def expired(*_):
        raise BudgetExceeded('per-resolution wall time budget exceeded')
    old = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


@contextmanager
def instrument():
    events = []
    udp, tcp = dns.query.udp, dns.query.tcp
    def wrapper(original, transport):
        def query(q, where, *args, **kwargs):
            event = dict(server=where, transport=transport,
                         qname=str(q.question[0].name), qtype=dns.rdatatype.to_text(q.question[0].rdtype))
            events.append(event)
            try:
                result = original(q, where, *args, **kwargs)
                event['rcode'] = dns.rcode.to_text(result.rcode())
                event['response_wire_hex'] = result.to_wire().hex()
                return result
            except BudgetExceeded:
                raise
            except Exception as exc:
                event['error'] = repr(exc)
                raise
        return query
    with patch('dns.query.udp', wrapper(udp, 'udp')), patch('dns.query.tcp', wrapper(tcp, 'tcp')):
        yield events


def canonical(rrsets):
    # TTL and RR ordering are not semantic differences. Names use canonical wire.
    return sorted({(rrset.name.canonicalize().to_text(), dns.rdatatype.to_text(rrset.rdtype),
                    r.to_digestable().hex()) for rrset in rrsets
                   if rrset.rdtype != dns.rdatatype.RRSIG for r in rrset})


def shape(rrsets, name, kind):
    owner = dns.name.from_text(name)
    seen = set()
    for _ in range(32):
        if owner in seen:
            return False, str(owner)
        seen.add(owner)
        terminal = [rr for rr in rrsets if rr.name == owner and rr.rdtype == dns.rdatatype.from_text(kind)]
        if terminal:
            return True, str(owner.canonicalize())
        aliases = [rr for rr in rrsets if rr.name == owner and rr.rdtype == dns.rdatatype.CNAME]
        if not aliases:
            return not rrsets or all(rr.rdtype == dns.rdatatype.CNAME for rr in rrsets), str(owner.canonicalize())
        if len(aliases[0]) != 1:
            return False, str(owner)
        owner = aliases[0][0].target
    return False, str(owner)


def attempt(domain, kind, mode, args):
    started, rrsets, status, error = time.perf_counter(), [], 'error', None
    flags = 0
    with instrument() as events:
        try:
            with budget(args.budget):
                if mode == 'iterative':
                    rrsets, _, _ = mydig.resolve(domain, kind)
                    status = 'NOERROR'
                elif mode == 'validating':
                    address, status = dnssec.verify_trust_chain(domain)
                    if address:
                        rrsets = [dns.rrset.from_text(domain, 60, 'IN', 'A', address)]
                else:
                    query = dns.message.make_query(domain, kind, want_dnssec=True)
                    if mode == 'reference_cd': query.flags |= dns.flags.CD
                    result = dns.query.udp(query, args.reference, timeout=args.timeout)
                    if result.flags & dns.flags.TC:
                        result = dns.query.tcp(query, args.reference, timeout=args.timeout)
                    rrsets, status, flags = result.answer, dns.rcode.to_text(result.rcode()), result.flags
        except BudgetExceeded as exc:
            error = str(exc)
        except mydig.NXDomain:
            status = 'NXDOMAIN'
        except Exception as exc:
            error = repr(exc)
    valid_shape, terminal = shape(rrsets, domain, kind)
    return dict(domain=domain, type=kind, mode=mode, status=status, error=error,
                elapsed_ms=(time.perf_counter()-started)*1000, queries=len(events), events=events,
                records=canonical(rrsets), terminal_owner=terminal, structural=valid_shape,
                answer_kind=('positive' if any(rr.rdtype == dns.rdatatype.from_text(kind) for rr in rrsets)
                             else 'nodata' if status == 'NOERROR' else status),
                authenticated_data=bool(flags & dns.flags.AD),
                cache='none in client; upstream cache uncontrolled' if mode.startswith('reference') else 'none in client')


def compare(custom, refs):
    usable = [r for r in refs if r['status'] in ('NOERROR', 'NXDOMAIN')]
    exact = any(custom['status'] == r['status'] and custom['records'] == r['records'] for r in usable)
    structural = any(custom['status'] == r['status'] and custom['structural']
                     and custom['terminal_owner'] == r['terminal_owner']
                     and custom.get('answer_kind', bool(custom['records'])) == r.get('answer_kind', bool(r['records']))
                     for r in usable)
    # Corroboration allows rotation across multiple reference samples. Unseen
    # CDN/geo answers remain indeterminate; shape alone does not prove content.
    custom_data = {tuple(r) for r in custom['records']}
    observed = {tuple(r) for ref in usable for r in ref['records']}
    corroborated = structural and (not custom_data or custom_data <= observed)
    return dict(exact=exact, protocol_structural=structural, corroborated=corroborated,
        outcome='reference_unavailable' if not usable else
                'custom_failure' if custom['status'] not in ('NOERROR', 'NXDOMAIN') else
                'corroborated' if corroborated else 'indeterminate_or_disagreement')


def percentiles(rows):
    good = [r for r in rows if r['status'] in ('NOERROR', 'NXDOMAIN', 'verified', 'nxdomain', 'not_supported')]
    times = sorted(r['elapsed_ms'] for r in good)
    return dict(attempts=len(rows), successes=len(good), failures=len(rows)-len(good),
        successful_latency_median_ms=statistics.median(times) if times else None,
        successful_latency_p95_ms=times[math.ceil(.95*len(times))-1] if times else None,
        all_attempt_latency_median_ms=statistics.median(r['elapsed_ms'] for r in rows) if rows else None,
        mean_queries_all_attempts=statistics.mean(r['queries'] for r in rows) if rows else None)


def run(args):
    args.out.mkdir(parents=True, exist_ok=True)
    mydig.TIMEOUT = dnssec.TIMEOUT = args.timeout
    domains = list(csv.DictReader(Path(args.dataset).open()))
    if len({r['domain'] for r in domains}) < 100:
        raise ValueError('At least 100 distinct domains required')
    metadata = dict(started_utc=datetime.now(timezone.utc).isoformat(),
        python=platform.python_version(), platform=platform.platform(), dnspython=dns.__version__,
        cryptography=cryptography.__version__, reference=args.reference, timeout=args.timeout,
        budget=args.budget, reference_samples=args.reference_samples,
        dataset_sha256=hashlib.sha256(Path(args.dataset).read_bytes()).hexdigest(),
        dataset_domains=len(domains), cache_policy='fresh iterative resolution; recursive cache uncontrolled',
        source_sha256={p:hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in ('mydig.py','dnssec.py','experiments/live.py')})
    (args.out/'live-metadata.json').write_text(json.dumps(metadata, indent=2)+'\n')
    rows = []
    with (args.out/'live-resolution.jsonl').open('w') as f:
        for index, entry in enumerate(domains):
            for kind in TYPES:
                custom = attempt(entry['domain'], kind, 'iterative', args)
                refs = [attempt(entry['domain'], kind, 'reference', args) for _ in range(args.reference_samples)]
                row = dict(**entry, type=kind, custom=custom, references=refs, **compare(custom, refs))
                rows.append(row)
                f.write(json.dumps(row)+'\n'); f.flush()
            print(f"{index+1}/{len(domains)} {entry['domain']}", flush=True)
    security=[]
    for domain in SECURITY_DOMAINS:
        ref = attempt(domain, 'A', 'reference', args)
        cd = attempt(domain, 'A', 'reference_cd', args)
        custom = attempt(domain, 'A', 'validating', args)
        expected = None
        if ref['authenticated_data']:
            if ref['status'] == 'NXDOMAIN': expected = 'nxdomain'
            elif ref['status'] == 'NOERROR' and any(r[1] == 'A' for r in ref['records']): expected = 'verified'
        # AD absence alone cannot authenticate an insecure delegation. Do not
        # assign a ground-truth insecure label merely because AD is clear.
        if domain == 'dnssec-failed.org' and ref['status'] == 'SERVFAIL' and cd['status'] == 'NOERROR':
            expected = 'failed'
        security.append(dict(domain=domain, expected=expected, custom=custom, reference=ref,
            checking_disabled_reference=cd, correct=expected is not None and custom['status'] == expected))
    (args.out/'live-security.json').write_text(json.dumps(security, indent=2)+'\n')
    # Pair same signed-A workload, fresh iterative clients. Preserve failures.
    performance=[]
    for domain in ('cloudflare.com', 'ietf.org', 'nic.cz'):
        for trial in range(args.performance_repeats):
            modes = ['iterative','validating','reference']
            if trial % 2: modes.reverse()
            for mode in modes:
                performance.append(dict(trial=trial, **attempt(domain,'A',mode,args)))
    (args.out/'live-performance.json').write_text(json.dumps(performance, indent=2)+'\n')
    summary=dict(resolution={}, security=dict(
        classification=rate(sum(r['correct'] for r in security),len(security)),
        independently_labeled=sum(r['expected'] is not None for r in security),
        unlabeled=sum(r['expected'] is None for r in security)), performance={})
    for kind in TYPES:
        selected = [r for r in rows if r['type'] == kind]
        summary['resolution'][kind] = {metric:rate(sum(r[metric] for r in selected),len(selected))
                                       for metric in ('exact','protocol_structural','corroborated')}
        summary['resolution'][kind]['outcomes'] = {k:sum(r['outcome']==k for r in selected)
            for k in ('reference_unavailable','custom_failure','corroborated','indeterminate_or_disagreement')}
    for mode in ('iterative','validating','reference'):
        summary['performance'][mode] = percentiles([r for r in performance if r['mode'] == mode])
    paired = []
    for domain in ('cloudflare.com','ietf.org','nic.cz'):
        for trial in range(args.performance_repeats):
            pair={r['mode']:r for r in performance if r['domain']==domain and r['trial']==trial}
            if pair['iterative']['status']=='NOERROR' and pair['validating']['status']=='verified':
                paired.append(pair['validating']['elapsed_ms']-pair['iterative']['elapsed_ms'])
    summary['performance']['paired_validation_overhead'] = dict(successful_pairs=len(paired),
        attempted_pairs=3*args.performance_repeats, median_ms=statistics.median(paired) if paired else None)
    (args.out/'live-summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary,indent=2))


if __name__ == '__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--dataset',default='experiments/domains.csv')
    p.add_argument('--out',type=Path,default=Path('experiments/results'))
    p.add_argument('--reference',default='8.8.8.8')
    p.add_argument('--reference-samples',type=int,default=3)
    p.add_argument('--timeout',type=float,default=.5)
    p.add_argument('--budget',type=float,default=8)
    p.add_argument('--performance-repeats',type=int,default=3)
    run(p.parse_args())
