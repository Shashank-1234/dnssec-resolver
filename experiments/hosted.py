"""Run live experiments with explicit preflight-based timeout selection."""
import json
import subprocess
import sys
from pathlib import Path
import dns.message
import dns.query

out=Path(sys.argv[1] if len(sys.argv)>1 else 'experiments/results/hosted')
out.mkdir(parents=True,exist_ok=True)
probes=[]
for server in ('198.41.0.4','8.8.8.8'):
    try:
        reply=dns.query.udp(dns.message.make_query('example.com.','A'),server,timeout=.5)
        probes.append(dict(server=server,received=True,rcode=reply.rcode()))
    except Exception as exc:
        probes.append(dict(server=server,received=False,error=repr(exc)))
# Still attempt every domain/type when neither probe succeeds. Short bounds
# keep an inaccessible network from consuming minutes of repeated timeouts.
blocked=not any(r['received'] for r in probes)
(out/'preflight.json').write_text(json.dumps(dict(probes=probes,short_bounds=blocked),indent=2)+'\n')
command=[sys.executable,'-m','experiments.live','--out',str(out)]
if blocked:
    command += ['--timeout','.02','--budget','.05']
else:
    command += ['--timeout','.5','--budget','5']
subprocess.run(command,check=True)
