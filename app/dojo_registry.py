"""Anonymous public Docker Distribution v2 metadata, using system curl TLS.

Only the two reviewed DefectDojo repositories and release tags are allowed.
No Docker login, local credential store, redirects, insecure TLS, layer
downloads or arbitrary registry. Token stays in process memory and stdin.
"""
import hashlib
import json
import os
import re
import subprocess
from urllib.parse import urlencode

from .dojo_config_guard import VERSION,DIGEST,require

TAGS={"django":VERSION+"-debian","nginx":VERSION+"-alpine"}
MAX_METADATA=256*1024
INDEX_TYPES={"application/vnd.oci.image.index.v1+json",
             "application/vnd.docker.distribution.manifest.list.v2+json"}
MANIFEST_TYPES={"application/vnd.oci.image.manifest.v1+json",
                "application/vnd.docker.distribution.manifest.v2+json"}
TOKEN=re.compile(r"[A-Za-z0-9._~-]{20,16384}")


class RegistryTransportError(ValueError):
    def __init__(self,phase,code):
        self.phase=phase
        self.curl_exit_code=code
        self.category={6:"dns_resolution",7:"connection",22:"http_error",
                       28:"timeout",35:"tls_handshake",60:"certificate_verification",
                       63:"response_budget",77:"certificate_store"}.get(code,"transport_failure")
        super().__init__("Public registry metadata unavailable")


def curl(url,phase,*,accept=None,token=None,runner=subprocess.run):
    # Internal callers construct only exact HTTPS URLs from fixed repository,
    # tag and verified digest values. No proxy or user curl configuration.
    cmd=["curl","--disable","--silent","--show-error","--fail","--proto","=https",
         "--noproxy","*","--connect-timeout","10","--max-time","30",
         "--max-filesize",str(MAX_METADATA)]
    header=None
    if accept:
        cmd+=["--header","Accept: "+accept]
    if token is not None:
        require(TOKEN.fullmatch(token),"Invalid anonymous token")
        cmd+=["--header","@-"]
        header=("Authorization: Bearer "+token+"\n").encode()
    cmd+=["--write-out","\n%{http_code}",url]
    env={k:v for k,v in os.environ.items() if k in ("PATH","HOME","TMPDIR","LANG","LC_ALL")}
    p=runner(cmd,input=header,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
             env=env,timeout=40,check=False)
    if p.returncode:
        raise RegistryTransportError(phase,p.returncode)
    body,sep,status=p.stdout.rpartition(b"\n")
    require(sep and status==b"200" and 0<len(body)<=MAX_METADATA,
            "Unexpected registry metadata response")
    return body


def strict_json(raw):
    def pairs(rows):
        out={}
        for k,v in rows:
            require(k not in out,"Duplicate registry field")
            out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=pairs)


def metadata(kind,tag,*,read=curl):
    require(kind in TAGS and tag==TAGS[kind],"Exact reviewed release required")
    repo="defectdojo/defectdojo-"+kind
    query=urlencode({"service":"registry.docker.io","scope":"repository:"+repo+":pull"})
    response=strict_json(read("https://auth.docker.io/token?"+query,"anonymous_token"))
    token=response.get("token") or response.get("access_token")
    require(isinstance(token,str) and TOKEN.fullmatch(token),"Invalid anonymous registry token")
    base="https://registry-1.docker.io/v2/"+repo+"/manifests/"
    raw=read(base+tag,"release_index",accept=", ".join(sorted(INDEX_TYPES)),token=token)
    doc=strict_json(raw)
    require(doc.get("schemaVersion")==2 and doc.get("mediaType") in INDEX_TYPES,
            "Expected OCI or Docker manifest index")
    rows=doc.get("manifests")
    require(isinstance(rows,list) and 1<=len(rows)<=64,"Invalid manifest index")
    matches=[r for r in rows if isinstance(r,dict) and isinstance(r.get("platform"),dict)
             and r["platform"].get("os")=="linux" and r["platform"].get("architecture")=="amd64"
             and r["platform"].get("variant") in (None,"")]
    require(len(matches)==1,"Expected exactly one Linux AMD64 manifest")
    row=matches[0]
    digest=row.get("digest")
    require(isinstance(digest,str) and DIGEST.fullmatch(digest)
            and row.get("mediaType") in MANIFEST_TYPES
            and type(row.get("size")) is int and 0<row["size"]<=MAX_METADATA,
            "Invalid platform manifest descriptor")
    body=read(base+digest,"platform_manifest",accept=", ".join(sorted(MANIFEST_TYPES)),token=token)
    require(len(body)==row["size"] and "sha256:"+hashlib.sha256(body).hexdigest()==digest,
            "Platform manifest bytes differ from registry descriptor")
    manifest=strict_json(body)
    require(manifest.get("schemaVersion")==2 and manifest.get("mediaType")==row["mediaType"],
            "Unexpected platform manifest schema")
    layers=manifest.get("layers")
    require(isinstance(layers,list) and 1<=len(layers)<=200,"Invalid manifest layers")
    for layer in layers:
        require(isinstance(layer,dict) and isinstance(layer.get("digest"),str)
                and DIGEST.fullmatch(layer["digest"]) and type(layer.get("size")) is int
                and 0<=layer["size"]<2**40,"Invalid layer descriptor")
    size=sum(layer["size"] for layer in layers)
    require(0<size<2**40,"Invalid compressed layer size")
    # Adapt to existing resolver; size is sum of compressed layer descriptors.
    return {"name":tag,"images":[{"os":"linux","architecture":"amd64","digest":digest,"size":size}]}
