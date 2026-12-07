"""Bounded label-independent Java evidence inventory; no target execution."""
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile

KINDS = {'jdbc_call', 'framework_call', 'constant_condition', 'constant_char_selector'}


def inventory(folder, manifest):
    if not 1 <= len(manifest) <= 100:
        raise ValueError('Invalid scope size')
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        sources = {}
        for entry in manifest:
            name = entry['file']
            if not re.fullmatch(r'[A-Za-z0-9_$.-]{1,200}\.java', name) or name in sources:
                raise ValueError('Invalid source identity')
            path = Path(folder)/name
            if path.is_symlink() or not path.is_file():
                raise ValueError('Expected regular source')
            with path.open('rb') as stream:
                raw = stream.read(256*1024+1)
            checksum = hashlib.sha256(raw).hexdigest()
            if len(raw)>256*1024 or checksum!=entry['sha256'] or b'\0' in raw or b'\r' in raw.replace(b'\r\n',b'') or re.search(rb'\\u+[0-9a-fA-F]{4}',raw):
                raise ValueError('Source digest, size or encoding mismatch')
            sources[name] = (checksum, raw.decode('utf-8').splitlines())
            (root/name).write_bytes(raw)
        helper = Path(__file__).with_name('java')/'SqlEvidence.java'
        subprocess.run(['javac','-proc:none','-d',tmp,str(helper)],check=True,capture_output=True,timeout=45)
        run = subprocess.run(['java','-Xmx192m','-cp',tmp,'SqlEvidence',*[str(root/n) for n in sources]],check=True,capture_output=True,text=True,timeout=45)
        rows = []
        if len(run.stdout.encode()) > 1024*1024:
            raise ValueError('Output budget exceeded')
        for text in run.stdout.splitlines():
            name, number, kind, detail = text.split('\t')
            if name not in sources or kind not in KINDS or not number.isdecimal() or not re.fullmatch(r'[A-Za-z0-9_]{1,80}',detail):
                raise ValueError('Invalid evidence response')
            line = int(number)
            checksum, lines = sources[name]
            if not 1<=line<=len(lines):
                raise ValueError('Evidence outside source')
            rows.append(dict(file=name,line=line,kind=kind,detail=detail,sha256=checksum))
        return sorted(rows,key=lambda r:(r['file'],r['line'],r['kind'],r['detail']))
