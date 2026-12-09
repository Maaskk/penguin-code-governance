"""Generate a private, dedicated DefectDojo pilot Compose configuration.

Based on the reviewed OSS 3.6.0 Compose service layout. Operator supplies
independently verified image digests; no registry request or Docker start.
Credentials are generated locally and never returned in the receipt.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import re

from .dojo_config_guard import (audit,app_image,PROJECT,VERSION,UPSTREAM,
                                POSTGRES,VALKEY,VOLUMES,DJANGO,require)
from .workspace_recovery import private_dir


def new_credentials():
    return {"database":secrets.token_hex(24),"django":secrets.token_hex(32),
            "aes":secrets.token_hex(16),"admin":secrets.token_hex(24),
            "jira":secrets.token_hex(24)}


def configuration(source,project,django,nginx,http_port,tls_port,*,credentials=None):
    require(PROJECT.fullmatch(project) is not None,"Dedicated project required")
    require(type(http_port) is int and type(tls_port) is int and
            1024<=http_port<=65535 and 1024<=tls_port<=65535 and http_port!=tls_port,
            "Distinct local ports required")
    django=app_image(django,"django")
    nginx=app_image(nginx,"nginx")
    credentials=new_credentials() if credentials is None else credentials
    require(isinstance(credentials,dict) and set(credentials)=={"database","django","aes","admin","jira"}
            and all(isinstance(credentials[k],str) and re.fullmatch(r"[0-9a-f]{%d}"%n,credentials[k])
                    for k,n in (("database",48),("django",64),("aes",32),("admin",48),("jira",48)))
            and len(set(credentials.values()))==5,"Invalid generated pilot credentials")
    password=credentials["database"]
    shared={"DD_DATABASE_URL":"postgresql://defectdojo:"+password+"@postgres:5432/defectdojo",
            "DD_SECRET_KEY":credentials["django"],
            "DD_CREDENTIAL_AES_256_KEY":credentials["aes"],
            "DD_TRACK_IMPORT_HISTORY":"True",
            "DD_DATABASE_READINESS_TIMEOUT":"30"}
    cache={"DD_CELERY_BROKER_URL":"redis://valkey:6379/0","DD_CACHE_URL":"redis://valkey:6379/1"}
    settings={"type":"bind","source":str(source/"docker/extra_settings"),
              "target":"/app/docker/extra_settings","read_only":True}
    def volume(name,target):
        return {"type":"volume","source":name,"target":target}
    def svc(image,**kw):
        return dict(image=image,networks={"default":None},**kw)
    def depends(*names):
        return {name:{"condition":"service_completed_successfully" if name=="initializer"
                      else "service_started"} for name in names}
    def wait(command,timeout=True):
        return ["/wait-for-it.sh","postgres:5432"]+(["-t","30"] if timeout else [])+["--",command]
    media=volume("defectdojo_media","/app/media")
    services={}
    services["nginx"]=svc(nginx,depends_on=depends("uwsgi"),
        environment={"NGINX_METRICS_ENABLED":"false","DD_UWSGI_HOST":"uwsgi","DD_UWSGI_PORT":"3031"},
        volumes=[volume("defectdojo_media","/usr/share/nginx/html/media")],
        ports=[{"target":t,"published":str(p),"host_ip":"127.0.0.1","protocol":"tcp","mode":"host"}
               for t,p in ((8080,http_port),(8443,tls_port))])
    for name,entry in (("uwsgi","/entrypoint-uwsgi.sh"),("celerybeat","/entrypoint-celery-beat.sh"),
                       ("celeryworker","/entrypoint-celery-worker.sh")):
        env=dict(shared,**cache)
        if name=="uwsgi":
            env.update(DD_DEBUG="False",DD_ALLOWED_HOSTS="localhost,127.0.0.1",
                       DD_DJANGO_METRICS_ENABLED="False")
        services[name]=svc(django,depends_on=depends("initializer","postgres","valkey"),
                           entrypoint=wait(entry),environment=env,
                           volumes=[dict(settings)]+([dict(media)] if name!="celerybeat" else []))
    services["initializer"]=svc(django,depends_on=depends("postgres"),
        entrypoint=wait("/entrypoint-initializer.sh",False),
        environment=dict(shared,DD_ADMIN_USER="admin",DD_ADMIN_MAIL="admin@defectdojo.local",
                         DD_ADMIN_FIRST_NAME="Admin",DD_ADMIN_LAST_NAME="User",DD_INITIALIZE="true",
                         DD_ADMIN_PASSWORD=credentials["admin"],DD_JIRA_WEBHOOK_SECRET=credentials["jira"]),
        volumes=[dict(settings)])
    services["postgres"]=svc(POSTGRES,environment={"PGDATA":"/var/lib/postgresql/data",
        "POSTGRES_DB":"defectdojo","POSTGRES_USER":"defectdojo","POSTGRES_PASSWORD":password},
        volumes=[volume("defectdojo_postgres","/var/lib/postgresql/data")])
    services["valkey"]=svc(VALKEY,volumes=[volume("defectdojo_redis","/data")])
    return {"name":project,"services":services,
            "volumes":{v:{"name":project+"_"+v} for v in sorted(VOLUMES)},
            "networks":{"default":{"name":project+"_default"}}}


def validate_generated(config,source,project):
    """Reconstruct the entire source template; no arbitrary executable options."""
    source=private_dir(source)
    services=config["services"]
    initializer=services["initializer"]["environment"]
    credentials={"database":services["postgres"]["environment"]["POSTGRES_PASSWORD"],
                 "django":initializer["DD_SECRET_KEY"],"aes":initializer["DD_CREDENTIAL_AES_256_KEY"],
                 "admin":initializer["DD_ADMIN_PASSWORD"],"jira":initializer["DD_JIRA_WEBHOOK_SECRET"]}
    ports={p["target"]:int(p["published"]) for p in services["nginx"]["ports"]}
    expected=configuration(source,project,services["uwsgi"]["image"],services["nginx"]["image"],
                           ports[8080],ports[8443],credentials=credentials)
    require(config==expected,"Generated source configuration differs")
    return audit(config,source,project)


def create(directory,project,django,nginx,http_port=18080,tls_port=18443):
    directory=Path(directory).absolute()
    directory=private_dir(directory.parent)/directory.name
    require(not directory.exists() and not directory.is_symlink(),"New pilot directory required")
    config=configuration(directory,project,django,nginx,http_port,tls_port)
    directory.mkdir(mode=0o700)
    settings=directory/"docker/extra_settings"
    settings.mkdir(mode=0o700,parents=True)
    report=validate_generated(config,directory,project)
    raw=(json.dumps(config,indent=2,sort_keys=True)+"\n").encode()
    fd=os.open(directory/"compose.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(raw)
    result={"schema":"appsec.dojo-pilot-config.v1","status":"prepared_not_started",
            "directory":str(directory),"project":project,"planned_version":VERSION,
            "reviewed_upstream_commit":UPSTREAM,"config_sha256":hashlib.sha256(raw).hexdigest(),
            "shape":report,"downloads":0,"container_mutations":0,"external_requests":0,
            "production_approved":False,"limitations":["operator_image_provenance_required",
            "effective_compose_config_not_yet_rendered","resource_preflight_required",
            "no_runtime_acceptance","credentials_in_private_compose_file"]}
    with (directory/"plan.json").open("x") as f:
        json.dump(result,f,indent=2)
    (directory/"plan.json").chmod(0o600)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory",type=Path,required=True)
    p.add_argument("--project",required=True)
    p.add_argument("--django-image",required=True)
    p.add_argument("--nginx-image",required=True)
    p.add_argument("--http-port",type=int,default=18080)
    p.add_argument("--tls-port",type=int,default=18443)
    a=p.parse_args()
    os.umask(0o077)
    try:
        r=create(a.directory,a.project,a.django_image,a.nginx_image,a.http_port,a.tls_port)
    except Exception as e:
        r={"status":"incomplete","reason":type(e).__name__,"production_approved":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"]=="prepared_not_started" else 2


if __name__=="__main__":
    raise SystemExit(main())
