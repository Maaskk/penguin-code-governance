"""Hand-authored paired semantic cases, independent of OWASP names, files and labels."""
import json
from pathlib import Path
import subprocess
import tempfile
from configuration_eval import scores
ANALYZER=Path(__file__).resolve().parents[1]/"app/java/ConfigDigest.java"
# One member of each pair differs in the selected algorithm. Last pair deliberately
# uses an unsupported intervening call. Include those attempts in strict scores.
PAIRS = [
    ("Invoice", "this.getClass().getClassLoader()", "tenants/blue.properties", "signing.choice", "", "MD5", "SHA-256"),
    ("Receipt", "getClass()", "/us-west.properties", "payment.digest", "", "SHA-1", "SHA-512"),
    ("Ledger", "this.getClass()", "ledger.properties", "seal.algorithm", "", "MD2", "SHA3-256"),
    ("Shipping","getClass()", "/shipping.properties", "output.digest", "observe();", "MD5","SHA-384"),
]


def run():
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp).resolve()
        truth={}
        for stem,loader,resource,key,barrier,weak,strong in PAIRS:
            for pos,value in ((True,weak),(False,strong)):
                # Both classes use identical code; only the resource value differs.
                package=("a" if pos else "b")+stem.lower()
                unit=root/package/(stem+".java");unit.parent.mkdir()
                base=("" if "ClassLoader" in loader or resource.startswith("/") else package+"/")
                filename=resource.lstrip("/").replace(".properties",package+".properties")
                lookup=("/" if resource.startswith("/") else "")+filename
                file=root/"resources"/base/filename
                file.parent.mkdir(parents=True,exist_ok=True)
                file.write_text(key+"="+value+"\n")
                unit.write_text(f'''package {package};
import java.util.Properties;
import java.security.MessageDigest;
class {stem} {{
    void observe() {{}}
    void fingerprint() throws Exception {{
        Properties prefs = new Properties();
        prefs.load({loader}.getResourceAsStream("{lookup}"));
        String selected = prefs.getProperty("{key}", "SHA-512");
        {barrier}
        MessageDigest hash = MessageDigest.getInstance(selected);
    }}
}}''')
                truth[unit.relative_to(root).as_posix()]=pos
        result=subprocess.run(["java",str(ANALYZER),str(root),"resources"],capture_output=True,text=True,check=True)
        rows=[line.split("\t") for line in result.stdout.splitlines()]
        predicted={r[0] for r in rows if r[-1]=="weak_digest_candidate"}
        decided={r[0] for r in rows}
        return {"strict": scores(truth,predicted), "decided_only":scores({k:v for k,v in truth.items() if k in decided},predicted),
                "resolved":len(decided),"attempted":len(truth),
                "unresolved":sorted(set(truth)-decided), "diagnostics":result.stderr.strip()}


if __name__=="__main__":
    print(json.dumps(run(),indent=2))
