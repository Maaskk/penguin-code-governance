"""Immutable Java SQL first-argument syntax observation, not parameterization proof."""
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile

from .source_evidence import EvidenceError
from .sql_role_control import SOURCE, CALLS, require

KINDS={"string_literal_question_mark","string_literal","other_literal","plus_expression",
       "identifier","member_select","method_invocation","other_expression"}
METHODS={"execute","executeQuery","executeUpdate","executeLargeUpdate","addBatch",
         "prepareStatement","prepareCall","batchUpdate","query","queryForObject",
         "queryForMap","queryForRowSet","queryForList","update"}


def inspect_argument(source, call, source_hash):
    unknown={"status":"insufficient_evidence","observation":"unknown","argument_range":None,
             "citation_ids":[],"review_required":True}
    name,line,method=call["file"],call["line"],call["detail"]
    require(re.fullmatch(r"BenchmarkTest[0-9]{5}\.java",name) is not None)
    require(call["kind"] in CALLS and method in METHODS)
    anchor=source.lookup(SOURCE+name,line,line)
    require(anchor["sha256"]==source_hash and anchor["id"]==call["citation_id"])
    raw=source._git("cat-file","blob",anchor["blob"])
    require(hashlib.sha256(raw).hexdigest()==source_hash)
    if b"\r" in raw.replace(b"\r\n",b"") or re.search(rb"\\u+[0-9a-fA-F]{4}",raw):
        return unknown
    helper=Path(__file__).with_name("java")/"InspectSqlArgument.java"
    try:
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/name
            target.write_bytes(raw)
            subprocess.run(["javac","-proc:none","-d",tmp,str(helper)],
                           check=True,capture_output=True,timeout=45)
            run=subprocess.run(["java","-Xmx128m","-cp",tmp,"InspectSqlArgument",
                                str(target),str(line),method],check=True,capture_output=True,
                               text=True,timeout=15)
        parts=run.stdout.strip().split("\t")
        if len(parts)!=3 or parts[0] not in KINDS or not all(re.fullmatch(r"[0-9]{1,9}",n) for n in parts[1:]):
            return unknown
        start,end=map(int,parts[1:])
        if not line<=start<=end or end-start>=80:
            return unknown
        citation=source.lookup(SOURCE+name,start,end)
        require(citation["sha256"]==source_hash and source.verify(citation))
        return {"status":"syntactic_observation","observation":parts[0],"argument_range":[start,end],
                "citation_ids":sorted({anchor["id"],citation["id"]}),"review_required":True}
    except (EvidenceError, OSError, subprocess.SubprocessError, UnicodeError):
        return unknown
