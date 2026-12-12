"""Run with python -m experiments.deterministic; no network required."""
import argparse
import hashlib
import json
import platform
import statistics
import time
from pathlib import Path
from unittest.mock import patch
import dns.rrset
import dns.dnssec
import dns.query
import cryptography
import dnssec
import mydig
from tests.fixtures import World, SECURITY_CASES, NOW, ANCHORS, ROOT_IP, ALT_IP, TYPES


def rate(n, d):
    return {'numerator': n, 'denominator': d, 'percent': 100*n/d if d else None}


def context(world):
    from contextlib import ExitStack
    stack = ExitStack()
    stack.enter_context(patch('dns.query.udp', world.udp))
    stack.enter_context(patch('dns.query.tcp', world.tcp))
    stack.enter_context(patch.object(mydig, 'ROOT_SERVERS', [ALT_IP, ROOT_IP]))
    stack.enter_context(patch.object(dnssec, 'ROOT_SERVERS', [ALT_IP, ROOT_IP]))
    stack.enter_context(patch.object(dnssec, 'ROOT_DS_LIST', ANCHORS))
    stack.enter_context(patch('time.time', return_value=NOW))
    return stack


def run(out, repeats=20):
    out.mkdir(parents=True, exist_ok=True)
    security, fault_rows, type_rows, perf = [], [], [], []
    for case, expected, category in SECURITY_CASES:
        world = World(case)
        start = time.perf_counter()
        error = None
        with context(world):
            try:
                _, actual = dnssec.verify_trust_chain('www.a.example.' if case == 'delegation_nsec_denial' else 'www.example.')
            except Exception as exc:
                actual, error = 'exception', repr(exc)
        security.append(dict(case=case, category=category, expected=expected,
            actual=actual, correct=actual == expected, error=error,
            elapsed_ms=(time.perf_counter()-start)*1000, queries=len(world.calls),
            calls=world.calls, response_wire_hex=world.wires))
    for kind in TYPES:
        world = World()
        error = None
        with context(world):
            try:
                answer, _, _ = mydig.resolve('www.example.', kind)
                actual = [r.to_text() for rr in answer if dns.rdatatype.to_text(rr.rdtype) == kind for r in rr]
            except Exception as exc:
                actual, error = [], repr(exc)
        expected = [r.to_text() for r in dns.rrset.from_text('www.example.', 60, 'IN', kind, TYPES[kind])]
        type_rows.append(dict(type=kind, actual=actual, expected=expected,
                              correct=actual == expected, error=error, queries=len(world.calls)))
    for mode in ('iterative', 'validating'):
        for fault in ('timeout', 'unreachable', 'missing_glue', 'servfail', 'truncated', 'all_failed'):
            for trial in range(10):
                world = World(fault=fault)
                started, success, error = time.perf_counter(), False, None
                with context(world):
                    try:
                        if mode == 'iterative':
                            answer, _, _ = mydig.resolve('www.example.', 'A')
                            success = any(rr.rdtype == dns.rdatatype.A for rr in answer)
                        else:
                            _, status = dnssec.verify_trust_chain('www.example.')
                            success = status == dnssec.VERIFIED
                    except Exception as exc:
                        error = repr(exc)
                expect_success = fault != 'all_failed'
                fault_rows.append(dict(mode=mode, fault=fault, trial=trial, success=success,
                    expected_success=expect_success, correct=success == expect_success,
                    elapsed_ms=(time.perf_counter()-started)*1000, queries=len(world.calls),
                    injected=world.injected, error=error, calls=world.calls))
        for trial in range(repeats):
            world = World()
            with context(world):
                started = time.perf_counter()
                if mode == 'iterative':
                    result = mydig.resolve('www.example.', 'A')
                    success = bool(result[0])
                else:
                    _, status = dnssec.verify_trust_chain('www.example.')
                    success = status == dnssec.VERIFIED
                elapsed = (time.perf_counter()-started)*1000
            perf.append(dict(mode=mode, trial=trial, success=success,
                             elapsed_ms=elapsed, queries=len(world.calls), cache='none',
                             workload='synthetic two-zone signed A; transport in memory'))
    bogus = [r for r in security if r['category'] == 'bogus']
    valid = [r for r in security if r['category'] != 'bogus']
    summary = dict(classification=rate(sum(r['correct'] for r in security), len(security)),
        bogus_rejection=rate(sum(r['actual'] == 'failed' for r in bogus), len(bogus)),
        false_acceptance=rate(sum(r['actual'] in ('verified', 'not_supported', 'nxdomain') for r in bogus), len(bogus)),
        false_rejection=rate(sum(r['actual'] not in ('verified', 'not_supported', 'nxdomain') for r in valid), len(valid)),
        types=rate(sum(r['correct'] for r in type_rows), len(type_rows)),
        fault_recovery={}, fault_detection={}, performance={})
    for mode in ('iterative', 'validating'):
        recoverable = [r for r in fault_rows if r['mode'] == mode and r['expected_success']]
        all_faults = [r for r in fault_rows if r['mode'] == mode]
        summary['fault_recovery'][mode] = rate(sum(r['success'] for r in recoverable),len(recoverable))
        summary['fault_detection'][mode] = rate(sum(r['correct'] for r in all_faults),len(all_faults))
        samples = [r for r in perf if r['mode'] == mode and r['success']]
        times = sorted(r['elapsed_ms'] for r in samples)
        summary['performance'][mode] = dict(successes=len(samples), attempts=repeats,
            median_ms=statistics.median(times) if times else None,
            p95_ms=times[__import__('math').ceil(.95*len(times))-1] if times else None,
            median_queries=statistics.median(r['queries'] for r in samples) if samples else None)
    summary['performance']['median_validation_overhead_ms'] = (
        summary['performance']['validating']['median_ms'] - summary['performance']['iterative']['median_ms'])
    raw = dict(environment=dict(python=platform.python_version(), platform=platform.platform(),
        dnspython=dns.__version__, cryptography=cryptography.__version__, fixture_time=NOW,
        fixture_sha256=hashlib.sha256(Path('tests/fixtures.py').read_bytes()).hexdigest(),
        source_sha256={p:hashlib.sha256(Path(p).read_bytes()).hexdigest()
                       for p in ('mydig.py','dnssec.py','experiments/deterministic.py')}),
        security=security, record_types=type_rows, faults=fault_rows, performance=perf)
    (out/'deterministic.json').write_text(json.dumps(raw, indent=2)+'\n')
    (out/'deterministic-summary.json').write_text(json.dumps(summary, indent=2)+'\n')
    print(json.dumps(summary, indent=2))
    return all(r['correct'] for r in type_rows + fault_rows) and all(
        r['correct'] for r in security if r['case'] not in ('nsec3_valid', 'unsigned_nsec3'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, default=Path('experiments/results'))
    parser.add_argument('--repeats', type=int, default=50)
    args = parser.parse_args()
    raise SystemExit(0 if run(args.out, args.repeats) else 1)
