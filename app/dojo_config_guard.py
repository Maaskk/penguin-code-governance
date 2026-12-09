"""Offline audit of effective Compose JSON for a dedicated Dojo 3.6.0 pilot.

No Docker command, downloads, provisioning or start. A shape check is not
authorization or a proof of image provenance, isolation or application safety.
The operator must separately verify trusted upstream source and image digests.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

UPSTREAM="8b772b7e26b58e00b81bcdde641138492dc2e885"
VERSION="3.6.0"
PROJECT=re.compile(r"penguin-dojo-pilot-[a-z0-9]{6,24}")
DIGEST=re.compile(r"sha256:[0-9a-f]{64}")
DJANGO={"uwsgi","celerybeat","celeryworker","initializer"}
SERVICES=DJANGO|{"nginx","postgres","valkey"}
VOLUMES={"defectdojo_postgres","defectdojo_media","defectdojo_redis"}
POSTGRES="postgres:18.6-alpine@sha256:9ba53c7d41ea093baf5c1ba635ba5434c4f979880527d49bb7d9237d3193085b"
VALKEY="valkey/valkey:9.1.2-alpine@sha256:48332870af354a799964c0012ae1194a0bf2bf894eb508f945810596dc2d8d11"
MAX_CONFIG=512*1024


def require(ok,message):
    if not ok:
        raise ValueError(message)


def app_image(value,kind):
    require(isinstance(value,str) and "@" in value,"Application image must be digest-pinned")
    name,checksum=value.rsplit("@",1)
    allowed=(f"docker.io/defectdojo/defectdojo-{kind}",f"registry.defectdojo.com/defectdojo/defectdojo-{kind}")
    require(any(name==n or name.startswith(n+":") for n in allowed)
            and DIGEST.fullmatch(checksum),"Unexpected application image identity")
    return value


def local_service_url(value,scheme,host,port):
    require(isinstance(value,str) and len(value)<=4096,"Missing local service URL")
    u=urlsplit(value)
    require(u.scheme==scheme and u.hostname==host and u.port==port and not u.query and not u.fragment,
            "Service URL leaves dedicated Compose context")


def audit(config,source,project):
    require(isinstance(project,str) and PROJECT.fullmatch(project),"Dedicated pilot project name required")
    source=Path(source).resolve(strict=True)
    settings=(source/"docker/extra_settings").resolve(strict=True)
    require(settings.is_dir() and source in settings.parents,"Invalid dedicated settings directory")
    require(isinstance(config,dict) and config.get("name")==project
            and set(config.get("services",{}))==SERVICES,"Unexpected effective project or service inventory")
    volumes=config.get("volumes",{})
    require(isinstance(volumes,dict) and set(volumes)==VOLUMES,"Unexpected volume inventory")
    for key,row in volumes.items():
        require(isinstance(row,dict) and row.get("name")==project+"_"+key and not row.get("external")
                and row.get("driver","local")=="local" and not row.get("driver_opts"),
                "Volume is not dedicated local storage")
    networks=config.get("networks",{})
    require(set(networks)=={"default"} and networks["default"].get("name")==project+"_default"
            and not networks["default"].get("external") and not networks["default"].get("driver_opts")
            and networks["default"].get("driver","bridge")=="bridge",
            "Network is not dedicated Compose bridge")
    require(not config.get("secrets") and not config.get("configs"),"External config injection unsupported")
    images={}
    ports=[]
    mount_count=0
    for name,row in config["services"].items():
        require(isinstance(row,dict) and not any(row.get(k) for k in (
            "privileged","cap_add","devices","device_cgroup_rules","network_mode","pid","ipc",
            "uts","userns_mode","volumes_from","external_links","extra_hosts","links",
            "container_name","build","env_file","secrets","configs","develop","extends","include",
            "security_opt","use_api_socket","provider","credential_spec")),
            "Unsafe or unsupported effective service option")
        require(set(row.get("networks",{}))=={"default"},"Unexpected service network")
        image=row.get("image")
        if name in DJANGO:
            images[name]=app_image(image,"django")
        elif name=="nginx":
            images[name]=app_image(image,"nginx")
        else:
            require(image==(POSTGRES if name=="postgres" else VALKEY),"Database/broker image differs from pinned release")
            images[name]=image
        published=row.get("ports",[])
        require(isinstance(published,list),"Invalid ports")
        if name!="nginx":
            require(not published,"Only nginx may publish ports")
        for port in published:
            require(isinstance(port,dict) and port.get("host_ip")=="127.0.0.1"
                    and port.get("protocol","tcp")=="tcp" and port.get("target") in (8080,8443)
                    and type(port.get("target")) is int
                    and str(port.get("published","")).isdigit()
                    and 1024<=int(port["published"])<=65535,"Published port must be literal loopback")
            ports.append({"target":port["target"],"published":int(port["published"])})
        env=row.get("environment",{})
        require(isinstance(env,dict) and not any(k.lower() in ("http_proxy","https_proxy","all_proxy") for k in env),
                "Unexpected environment or proxy")
        if name in DJANGO:
            local_service_url(env.get("DD_DATABASE_URL"),"postgresql","postgres",5432)
            if name!="initializer":
                local_service_url(env.get("DD_CELERY_BROKER_URL"),"redis","valkey",6379)
                local_service_url(env.get("DD_CACHE_URL"),"redis","valkey",6379)
        if name=="uwsgi":
            require(env.get("DD_ALLOWED_HOSTS") in ("127.0.0.1","localhost,127.0.0.1","127.0.0.1,localhost")
                    and env.get("DD_DEBUG") in ("False","false"),"Explicit local hosts and disabled debug required")
        if name=="nginx":
            require(env.get("DD_UWSGI_HOST","uwsgi")=="uwsgi" and str(env.get("DD_UWSGI_PORT","3031"))=="3031",
                    "Nginx must address dedicated backend")
        mounts=row.get("volumes",[])
        require(isinstance(mounts,list),"Invalid mounts")
        targets=set()
        allowed_targets={
            "nginx":{"/usr/share/nginx/html/media":"defectdojo_media"},
            "uwsgi":{"/app/media":"defectdojo_media"},
            "celeryworker":{"/app/media":"defectdojo_media"},
            "postgres":{"/var/lib/postgresql/data":"defectdojo_postgres"},
            "valkey":{"/data":"defectdojo_redis"},
            "celerybeat":{},"initializer":{}}
        for mount in mounts:
            require(isinstance(mount,dict) and mount.get("target") not in targets,"Duplicate or invalid mount")
            target=mount["target"];targets.add(target)
            if mount.get("type")=="volume":
                require(target in allowed_targets[name] and mount.get("source")==allowed_targets[name][target],
                        "Unexpected named volume mount")
            elif mount.get("type")=="bind":
                require(name in DJANGO and target=="/app/docker/extra_settings"
                        and Path(mount["source"]).resolve(strict=True)==settings
                        and mount.get("read_only") is True,"Only dedicated read-only settings bind permitted")
            else:
                raise ValueError("Unsupported mount type")
            mount_count+=1
        require(set(allowed_targets[name])<=targets,"Required persistent mount missing")
    require(len({images[n] for n in DJANGO})==1,"Django image differs between services")
    require(len(ports)==2 and {p["target"] for p in ports}=={8080,8443}
            and len({p["published"] for p in ports})==2,"Expected two distinct loopback nginx ports")
    return {"schema":"appsec.dojo-config-audit.v1","status":"configuration_shape_verified",
            "planned_version":VERSION,"planned_upstream_commit":UPSTREAM,
            "project":project,"services":len(SERVICES),"dedicated_volumes":len(VOLUMES),
            "mounts":mount_count,"loopback_ports":sorted(ports,key=lambda p:p["target"]),
            "images":dict(sorted(images.items())),"production_approved":False,
            "downloads":0,"container_mutations":0,"external_requests":0,
            "limitations":["source_and_image_provenance_not_verified","no_runtime_or_parser_acceptance",
                           "environment_not_persisted","not_complete_compose_security_policy",
                           "egress_isolation_not_established","operator_review_required"]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",type=Path,required=True)
    p.add_argument("--source",type=Path,required=True)
    p.add_argument("--project",required=True)
    a=p.parse_args()
    try:
        path=a.config.absolute()
        require(path.is_file() and not path.is_symlink() and not path.stat().st_mode&0o077
                and not path.parent.stat().st_mode&0o077 and 0<path.stat().st_size<=MAX_CONFIG,
                "Private bounded effective config required")
        with path.open("rb") as f:
            raw=f.read(MAX_CONFIG+1)
        require(len(raw)<=MAX_CONFIG,"Config exceeds byte budget")
        r=audit(json.loads(raw),a.source,a.project)
        r["config_sha256"]=hashlib.sha256(raw).hexdigest()
    except (ValueError,KeyError,TypeError,AttributeError,OSError,RecursionError) as exc:
        r={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"]=="configuration_shape_verified" else 2


if __name__=="__main__":
    raise SystemExit(main())
