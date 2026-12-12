"""Evaluate a historical checkout with the same synthetic security fixtures.

python -m experiments.baseline /path/to/original-checkout --out results/baseline.json
The supplied directory must contain the original mydig.py and dnssec.py.
"""
import argparse
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from unittest.mock import patch
import experiments.deterministic as runner
from experiments.live import budget, BudgetExceeded
from tests.fixtures import World, SECURITY_CASES


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(source, output):
    md = load('baseline_mydig', source/'mydig.py')
    with patch.dict(sys.modules, mydig=md):
        sec = load('baseline_dnssec', source/'dnssec.py')
    rows=[]
    with patch.object(runner,'mydig',md), patch.object(runner,'dnssec',sec):
        for case, expected, category in SECURITY_CASES:
            world = World(case)
            error=None
            with runner.context(world):
                try:
                    with budget(2):
                        _, actual=sec.verify_trust_chain('www.a.example.' if case=='delegation_nsec_denial' else 'www.example.')
                except BudgetExceeded:
                    actual,error='budget_exceeded','2 second execution budget exceeded'
                except Exception as exc:
                    actual,error='exception',repr(exc)
            rows.append(dict(case=case, expected=expected, actual=actual,
                category=category, correct=actual==expected, queries=len(world.calls),error=error))
    bogus=[r for r in rows if r['category']=='bogus']
    summary=dict(classification=runner.rate(sum(r['correct'] for r in rows),len(rows)),
        bogus_rejection=runner.rate(sum(r['actual']=='failed' for r in bogus),len(bogus)),
        false_acceptance=runner.rate(sum(r['actual'] in ('verified','not_supported','nxdomain') for r in bogus),len(bogus)))
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(dict(source='330283e3af06e9dbaf77fa46a1824cfb21c49c0c; supplied checkout',
                                     source_sha256={p:hashlib.sha256((source/p).read_bytes()).hexdigest()
                                                    for p in ('mydig.py','dnssec.py')},
                                     security=rows,summary=summary),indent=2)+'\n')
    print(json.dumps(summary,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('source',type=Path)
    p.add_argument('--out',type=Path,default=Path('experiments/results/baseline.json'))
    a=p.parse_args();run(a.source,a.out)
