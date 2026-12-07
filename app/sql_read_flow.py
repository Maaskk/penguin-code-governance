"""Link known collection reads to SQL arguments as narrow may-dependencies."""
from collections import Counter
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile

from .collection_evidence import inventory
from .sql_evidence import inventory as sql_inventory


def trace(folder, manifest):
    # Re-run both trusted inventories; no supplied claims or labels used as features.
    reads = inventory(folder, manifest)
    sinks = sql_inventory(folder, manifest)
    counts = Counter((r['file'], r['line']) for r in reads)
    unique = {(r['file'], r['line']): r for r in reads if counts[r['file'], r['line']] == 1}
    sink_counts = Counter((r['file'], r['line'], r['detail']) for r in sinks if r['kind'] in ('jdbc_call', 'framework_call'))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        paths = []
        for entry in manifest:
            name = entry['file']
            if not re.fullmatch(r'[A-Za-z0-9_$.-]{1,200}\.java', name):
                raise ValueError('Invalid source identity')
            path = Path(folder)/name
            if path.is_symlink() or not path.is_file():
                raise ValueError('Expected regular source')
            with path.open('rb') as stream:
                raw = stream.read(256*1024+1)
            if len(raw)>256*1024 or hashlib.sha256(raw).hexdigest()!=entry['sha256']:
                raise ValueError('Source changed between tools')
            target = root/name
            target.write_bytes(raw)
            paths.append(str(target))
        scope = root/'reads.tsv'
        scope.write_text(''.join(f'{name}\t{line}\n' for name,line in sorted(unique)))
        helper = Path(__file__).with_name('java')/'SqlReadFlow.java'
        subprocess.run(['javac','-proc:none','-d',tmp,str(helper)],check=True,capture_output=True,timeout=45)
        run = subprocess.run(['java','-Xmx192m','-cp',tmp,'SqlReadFlow',str(scope),*paths],check=True,capture_output=True,text=True,timeout=45)
        if len(run.stdout.encode())>1024*1024:
            raise ValueError('Output budget exceeded')
        links = []
        seen = set()
        for text in run.stdout.splitlines():
            name, sink, read, method = text.split('\t')
            key = (name,int(read))
            loc = (name,int(sink),method)
            if key not in unique or loc not in sink_counts:
                raise ValueError('Unbound flow evidence')
            if sink_counts[loc] != 1 or (key,loc) in seen:
                continue
            seen.add((key,loc))
            links.append(dict(file=name,read_line=key[1],sink_line=loc[1],method=method,
                              origin=unique[key]['kind'],sha256=unique[key]['sha256'],status='local_may_dependency'))
        return sorted(links,key=lambda r:(r['file'],r['sink_line'],r['read_line'],r['method']))
