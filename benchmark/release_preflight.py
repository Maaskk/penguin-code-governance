"""Read-only local release prerequisites. No generation, downloads or writes."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

from app.benchmark_preflight import check_images
from app.local_role_model import model_identity,read_http
from app.gitleaks_scan import image_ref


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inspect-local-models",action="store_true")
    a=p.parse_args()
    result={"schema":"appsec.release-preflight.v1",
            "java_available":bool(shutil.which("java") and shutil.which("javac")),
            "ollama_cli_available":bool(shutil.which("ollama")),
            "docker":check_images({}),
            "gitleaks":{"status":"not_configured"},
            "local_models":{"status":"not_requested"},
            "defectdojo":{"configured_url":bool(os.getenv("APPSEC_DOJO_BASE_URL")),
                          "configured_token":bool(os.getenv("APPSEC_DOJO_TOKEN")),
                          "status":"live_acceptance_not_performed"},
            "model_generations":0,"scanner_runs":0,"external_requests":0}
    image=os.getenv("PENGUIN_GITLEAKS_IMAGE")
    if image:
        try:
            result["gitleaks"]=check_images({"gitleaks":image_ref(image)})
        except ValueError:
            result["gitleaks"]={"status":"invalid_image_reference"}
    if a.inspect_local_models:
        try:
            rows=read_http("GET","/api/tags")["models"]
            models=[]
            for r in rows:
                try:
                    ident=model_identity(r["name"],r["digest"].removeprefix("sha256:"))
                except (ValueError,KeyError,TypeError,AttributeError):
                    continue
                models.append({"name":ident["model"],"digest":ident["model_digest"]})
            result["local_models"]={"status":"ready" if models else "no_eligible_installed_models",
                                    "models":models}
        except (OSError,ValueError,KeyError,TypeError,AttributeError):
            result["local_models"]={"status":"unavailable"}
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    main()
